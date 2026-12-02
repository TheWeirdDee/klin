/* SPDX-License-Identifier: Apache-2.0
 * Device-side verification logic: quorum, set transitions, beacon, release acceptance (spec section 14.7). */
#include <stdio.h>
#include <string.h>

#include "kiln_core.h"

int kiln_parse_release_ex(const uint8_t *data, size_t len, kiln_release_stmt_t *s);

void kiln_state_init(kiln_state_t *st, const char *chain, const uint8_t registry[20], const uint8_t fleet[8],
                     const uint8_t genesis_sha256[32]) {
    memset(st, 0, sizeof *st);
    strncpy(st->chain, chain, sizeof st->chain - 1);
    memcpy(st->registry, registry, 20);
    memcpy(st->fleet, fleet, 8);
    memcpy(st->genesis_sha256, genesis_sha256, 32);
}

static int domain_matches(const kiln_state_t *st, const kiln_domain_t *d) {
    return strcmp(st->chain, d->chain) == 0 && memcmp(st->registry, d->registry, 20) == 0 &&
           memcmp(st->fleet, d->fleet, 8) == 0;
}

/* Verifies `sigs` over `m` against a member list. Counts distinct valid signers. */
typedef struct {
    uint8_t n;
    const uint8_t (*pk)[KILN_PK_LEN]; /* n member keys, as pointer to rows */
} members_view_t;

static unsigned count_valid(const kiln_crypto_t *c, const uint8_t *flat_pk, uint8_t n, const kiln_sig_t *sigs,
                            size_t nsigs, const uint8_t *m, size_t ml, unsigned *bad, uint8_t *seen_out) {
    uint8_t seen = 0;
    unsigned ok = 0, badc = 0;
    for (size_t i = 0; i < nsigs; i++) {
        if (sigs[i].idx >= n || (seen & (1u << sigs[i].idx)) || sigs[i].sig == NULL) {
            badc++;
            continue;
        }
        seen |= (uint8_t)(1u << sigs[i].idx);
        if (c->mldsa87_verify(sigs[i].sig, m, ml, flat_pk + (size_t)sigs[i].idx * KILN_PK_LEN)) {
            ok++;
        } else {
            seen &= (uint8_t)~(1u << sigs[i].idx); /* a failed signature does not consume the member's slot */
            badc++;
        }
    }
    if (bad) *bad = badc;
    if (seen_out) *seen_out = seen;
    return ok;
}

static int pk_hash_matches(const kiln_crypto_t *c, const uint8_t *pk, const uint8_t want[32]) {
    uint8_t h[32];
    c->sha256(pk, KILN_PK_LEN, h);
    return memcmp(h, want, 32) == 0;
}

static kiln_code_t load_set(kiln_state_t *st, const kiln_crypto_t *c, const kiln_set_stmt_t *s, const uint8_t data_sha[32],
                            const kiln_keys_t *keys, kiln_code_t fail) {
    for (unsigned i = 0; i < s->n; i++)
        if (!pk_hash_matches(c, keys->member_pk + (size_t)i * KILN_PK_LEN, s->member_key[i])) return fail;
    if (!pk_hash_matches(c, keys->beacon_pk, s->beacon)) return fail;
    st->has_set = 1;
    st->set_version = s->set_version;
    strcpy(st->name, s->d.name);
    st->threshold = s->threshold;
    st->n = s->n;
    for (unsigned i = 0; i < s->n; i++) {
        memcpy(st->member_addr[i], s->member_addr[i], 20);
        memcpy(st->member_key_hash[i], s->member_key[i], 32);
        memcpy(st->member_pk[i], keys->member_pk + (size_t)i * KILN_PK_LEN, KILN_PK_LEN);
    }
    memcpy(st->beacon_key_hash, s->beacon, 32);
    memcpy(st->beacon_pk, keys->beacon_pk, KILN_PK_LEN);
    memcpy(st->set_data_sha256, data_sha, 32);
    return KILN_OK;
}

kiln_code_t kiln_load_genesis(kiln_state_t *st, const kiln_crypto_t *c, const uint8_t *data, size_t len,
                              const kiln_keys_t *keys, const kiln_sig_t *sigs, size_t nsigs) {
    uint8_t h[32];
    c->sha256(data, len, h);
    if (memcmp(h, st->genesis_sha256, 32) != 0) return KILN_E_GENESIS;
    kiln_set_stmt_t s;
    if (kiln_parse_set(data, len, &s) != KILN_OK) return KILN_E_GENESIS;
    if (s.set_version != 1 || !domain_matches(st, &s.d)) return KILN_E_GENESIS;
    uint8_t m[KILN_MSG_MAX];
    size_t ml = kiln_signed_message(st->chain, data, len, m, sizeof m);
    if (!ml) return KILN_E_GENESIS;
    /* verify key hashes first (cheap), then every member's signature (genesis needs all n) */
    kiln_state_t tmp = *st;
    kiln_code_t r = load_set(&tmp, c, &s, h, keys, KILN_E_GENESIS);
    if (r != KILN_OK) return r;
    unsigned ok = count_valid(c, keys->member_pk, s.n, sigs, nsigs, m, ml, NULL, NULL);
    if (ok != s.n) return KILN_E_GENESIS;
    *st = tmp;
    return KILN_OK;
}

kiln_code_t kiln_apply_set_update(kiln_state_t *st, const kiln_crypto_t *c, const uint8_t *data, size_t len,
                                  const kiln_keys_t *keys, const kiln_sig_t *old_sigs, size_t n_old,
                                  const kiln_sig_t *new_sigs, size_t n_new) {
    if (!st->has_set) return KILN_E_SET_CHAIN;
    kiln_set_stmt_t s;
    if (kiln_parse_set(data, len, &s) != KILN_OK) return KILN_E_SET_CHAIN;
    if (!domain_matches(st, &s.d) || strcmp(s.d.name, st->name) != 0) return KILN_E_SET_CHAIN;
    if (s.set_version != st->set_version + 1 || memcmp(s.previous, st->set_data_sha256, 32) != 0) return KILN_E_SET_CHAIN;
    uint8_t h[32];
    c->sha256(data, len, h);
    uint8_t m[KILN_MSG_MAX];
    size_t ml = kiln_signed_message(st->chain, data, len, m, sizeof m);
    if (!ml) return KILN_E_SET_CHAIN;
    kiln_state_t tmp = *st;
    /* old quorum against the keys of the CURRENT set */
    if (count_valid(c, (const uint8_t *)st->member_pk, st->n, old_sigs, n_old, m, ml, NULL, NULL) < st->threshold)
        return KILN_E_SET_CHAIN;
    kiln_code_t r = load_set(&tmp, c, &s, h, keys, KILN_E_SET_CHAIN);
    if (r != KILN_OK) return r;
    /* new quorum against the keys of the NEW set */
    if (count_valid(c, keys->member_pk, s.n, new_sigs, n_new, m, ml, NULL, NULL) < s.threshold) return KILN_E_SET_CHAIN;
    /* a set change resets freshness: the next beacon must be signed by the new set's beacon key */
    tmp.has_beacon = 0;
    *st = tmp;
    return KILN_OK;
}

kiln_code_t kiln_verify_beacon(kiln_state_t *st, const kiln_crypto_t *c, const uint8_t *data, size_t len,
                               const uint8_t *sig, const char *revoked_text, uint64_t now) {
    if (!st->has_set) return KILN_E_SET_VERSION;
    kiln_beacon_stmt_t b;
    if (kiln_parse_beacon(data, len, &b) != KILN_OK) return KILN_E_PARSE;
    if (!domain_matches(st, &b.d) || strcmp(b.d.name, st->name) != 0) return KILN_E_DOMAIN;
    if (b.set_version != st->set_version) return KILN_E_SET_VERSION;
    uint8_t m[KILN_MSG_MAX];
    size_t ml = kiln_signed_message(st->chain, data, len, m, sizeof m);
    if (!ml || !c->mldsa87_verify(sig, m, ml, st->beacon_pk)) return KILN_E_BEACON_SIG;
    if (b.beacon_seq <= st->beacon_seq) return KILN_E_BEACON_REPLAY; /* seq is monotonic across set versions */
    if (now == 0 || now > b.expires) return KILN_E_BEACON_EXPIRED; /* unknown time fails closed */
    /* revoked list text must hash to revoked-sha256, and parse as ascending decimals */
    uint8_t rh[32];
    size_t rl = revoked_text ? strlen(revoked_text) : 0;
    c->sha256((const uint8_t *)(revoked_text ? revoked_text : ""), rl, rh);
    if (memcmp(rh, b.revoked_sha256, 32) != 0) return KILN_E_BEACON_SIG;
    uint32_t list[KILN_MAX_REVOKED];
    uint32_t cnt = 0;
    const char *p = revoked_text ? revoked_text : "";
    uint32_t prev = 0;
    while (*p) {
        if (cnt >= KILN_MAX_REVOKED) return KILN_E_PARSE;
        if (*p == '0' && p[1] != ',' && p[1] != 0) return KILN_E_PARSE;
        unsigned long long v = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (unsigned)(*p - '0');
            if (v > 0xffffffffULL) return KILN_E_PARSE;
            p++;
            digits++;
        }
        if (!digits || v == 0 || (cnt && v <= prev)) return KILN_E_PARSE;
        list[cnt++] = (uint32_t)v;
        prev = (uint32_t)v;
        if (*p == ',') {
            p++;
            if (!*p) return KILN_E_PARSE;
        } else if (*p) {
            return KILN_E_PARSE;
        }
    }
    st->has_beacon = 1;
    st->beacon_seq = b.beacon_seq;
    st->latest_counter = b.latest_counter;
    st->paused = b.paused;
    st->epoch = b.epoch;
    st->beacon_expires = b.expires;
    st->n_revoked = cnt;
    memcpy(st->revoked, list, cnt * sizeof(uint32_t));
    return KILN_OK;
}

int kiln_is_revoked(const kiln_state_t *st, uint32_t counter) {
    for (uint32_t i = 0; i < st->n_revoked; i++)
        if (st->revoked[i] == counter) return 1;
    return 0;
}

kiln_code_t kiln_accept_release(const kiln_state_t *st, const kiln_crypto_t *c, const uint8_t *data, size_t len,
                                const kiln_sig_t *sigs, size_t nsigs, uint64_t now,
                                const kiln_accept_opts_t *opts, kiln_release_stmt_t *out, uint8_t *have,
                                uint8_t *need) {
    kiln_release_stmt_t r;
    if (kiln_parse_release_ex(data, len, &r) != KILN_OK) return KILN_E_PARSE;
    if (!st->has_set || !domain_matches(st, &r.d) || strcmp(r.d.name, st->name) != 0) return KILN_E_DOMAIN;
    if (strcmp(r.target, "esp32c3") != 0) return KILN_E_TARGET;
    if (r.set_version != st->set_version) return KILN_E_SET_VERSION;
    /* freshness: a beacon for this set version must be known and not expired (unknown time fails closed) */
    if (!st->has_beacon) return KILN_E_BEACON_EXPIRED;
    if (now == 0 || now > st->beacon_expires) return KILN_E_BEACON_EXPIRED;
    if (st->paused) return KILN_E_PAUSED;
    if (r.counter <= st->installed_counter) return KILN_E_ROLLBACK;
    if (r.counter > st->latest_counter) return KILN_E_NOT_LATEST;
    if (kiln_is_revoked(st, r.counter)) return KILN_E_REVOKED;
    uint8_t m[KILN_MSG_MAX];
    size_t ml = kiln_signed_message(st->chain, data, len, m, sizeof m);
    if (!ml) return KILN_E_PARSE;
    unsigned bad = 0;
    uint8_t seen = 0;
    unsigned ok = count_valid(c, (const uint8_t *)st->member_pk, st->n, sigs, nsigs, m, ml, &bad, &seen);
    if (have) *have = (uint8_t)ok;
    if (need) *need = st->threshold;
    if (ok < st->threshold) {
        /* E_SIGNER when a presented signature verifies under no key of the set; else plain E_QUORUM */
        for (size_t i = 0; i < nsigs; i++) {
            if (sigs[i].sig == NULL) continue;
            int known = 0;
            if (sigs[i].idx < st->n && c->mldsa87_verify(sigs[i].sig, m, ml, st->member_pk[sigs[i].idx])) continue;
            for (unsigned k = 0; k < st->n && !known; k++) {
                if (k == sigs[i].idx) continue;
                if (c->mldsa87_verify(sigs[i].sig, m, ml, st->member_pk[k])) known = 1;
            }
            if (!known) return KILN_E_SIGNER;
        }
        return KILN_E_QUORUM;
    }
    if (r.sealed && (!opts || !opts->has_epoch_key || !opts->has_epoch_key(opts->user, r.epoch))) return KILN_E_SEAL_NO_KEY;
    if (out) *out = r;
    return KILN_OK;
}

kiln_code_t kiln_check_download(const kiln_release_stmt_t *r, uint32_t payload_size, const uint8_t payload_sha256[32]) {
    uint32_t want = r->sealed ? r->image_size + 44u : r->image_size; /* 16 header + 12 nonce + 16 tag */
    if (payload_size != want) return KILN_E_SIZE;
    if (memcmp(payload_sha256, r->payload_sha256, 32) != 0) return KILN_E_HASH;
    return KILN_OK;
}

void kiln_mark_installed(kiln_state_t *st, uint32_t counter) {
    if (counter > st->installed_counter) st->installed_counter = counter;
}

size_t kiln_state_json(const kiln_state_t *st, char *out, size_t cap) {
    char fleet[17], reg[41];
    kiln_hex_encode(st->fleet, 8, fleet);
    kiln_hex_encode(st->registry, 20, reg);
    int n = snprintf(out, cap,
                     "{\"chain\":\"%s\",\"registry\":\"0x%s\",\"fleet\":\"%s\",\"name\":\"%s\",\"hasSet\":%d,"
                     "\"setVersion\":%u,\"threshold\":%u,\"members\":%u,\"installedCounter\":%u,\"hasBeacon\":%d,"
                     "\"beaconSeq\":%llu,\"latestCounter\":%u,\"paused\":%d,\"epoch\":%u,\"beaconExpires\":%llu,"
                     "\"revokedCount\":%u}",
                     st->chain, reg, fleet, st->name, st->has_set, (unsigned)st->set_version, st->threshold, st->n,
                     (unsigned)st->installed_counter, st->has_beacon, (unsigned long long)st->beacon_seq, (unsigned)st->latest_counter,
                     st->paused, (unsigned)st->epoch, (unsigned long long)st->beacon_expires, (unsigned)st->n_revoked);
    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}
