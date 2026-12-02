/* SPDX-License-Identifier: Apache-2.0
 * Browser virtual device: the same kiln_core and mldsa-native as the firmware, compiled to WebAssembly.
 * Every outcome comes from kiln_core; JavaScript only moves bytes in and out. Verify-only (no signing keys). */
#include <emscripten/emscripten.h>
#include <stdlib.h>
#include <string.h>

#include "kiln_crypto.h"

static kiln_state_t ST;
static kiln_release_stmt_t LAST_REL;
static int HAVE_LAST;
static uint8_t HAVE, NEED;

#define EXPORT EMSCRIPTEN_KEEPALIVE

EXPORT uint8_t *kw_alloc(size_t n) { return (uint8_t *)malloc(n ? n : 1); }
EXPORT void kw_free(void *p) { free(p); }
EXPORT int kw_pk_len(void) { return KILN_PK_LEN; }
EXPORT int kw_sig_len(void) { return KILN_SIG_LEN; }

EXPORT void kw_reset(const char *chain, const uint8_t *registry20, const uint8_t *fleet8, const uint8_t *genesis32) {
    kiln_state_init(&ST, chain, registry20, fleet8, genesis32);
    HAVE_LAST = 0;
    HAVE = NEED = 0;
}

/* signature blob: nsigs entries of [idx:1][sig:4627] */
static size_t decode_sigs(const uint8_t *blob, size_t n, kiln_sig_t *out) {
    if (n > KILN_MAX_MEMBERS) n = KILN_MAX_MEMBERS;
    for (size_t i = 0; i < n; i++) {
        const uint8_t *e = blob + i * (1 + KILN_SIG_LEN);
        out[i].idx = e[0];
        out[i].sig = e + 1;
    }
    return n;
}

EXPORT int kw_load_genesis(const uint8_t *data, size_t len, const uint8_t *member_pks, const uint8_t *beacon_pk,
                           const uint8_t *sigs, size_t nsigs) {
    kiln_sig_t s[KILN_MAX_MEMBERS];
    size_t n = decode_sigs(sigs, nsigs, s);
    kiln_keys_t k = {member_pks, beacon_pk};
    return (int)kiln_load_genesis(&ST, kiln_crypto_default(), data, len, &k, s, n);
}

EXPORT int kw_apply_set(const uint8_t *data, size_t len, const uint8_t *member_pks, const uint8_t *beacon_pk,
                        const uint8_t *old_sigs, size_t n_old, const uint8_t *new_sigs, size_t n_new) {
    kiln_sig_t o[KILN_MAX_MEMBERS], nw[KILN_MAX_MEMBERS];
    size_t a = decode_sigs(old_sigs, n_old, o), b = decode_sigs(new_sigs, n_new, nw);
    kiln_keys_t k = {member_pks, beacon_pk};
    return (int)kiln_apply_set_update(&ST, kiln_crypto_default(), data, len, &k, o, a, nw, b);
}

/* now_s: unix seconds as a double (0 = unknown, fails closed) */
EXPORT int kw_verify_beacon(const uint8_t *data, size_t len, const uint8_t *sig, const char *revoked, double now_s) {
    return (int)kiln_verify_beacon(&ST, kiln_crypto_default(), data, len, sig, revoked, (uint64_t)now_s);
}

static int has_key(void *u, uint32_t e) { (void)u; (void)e; return 0; } /* no epoch secrets in the browser */

EXPORT int kw_accept_release(const uint8_t *data, size_t len, const uint8_t *sigs, size_t nsigs, double now_s) {
    kiln_sig_t s[KILN_MAX_MEMBERS];
    size_t n = decode_sigs(sigs, nsigs, s);
    kiln_accept_opts_t o = {has_key, NULL};
    kiln_code_t r = kiln_accept_release(&ST, kiln_crypto_default(), data, len, s, n, (uint64_t)now_s, &o, &LAST_REL, &HAVE, &NEED);
    HAVE_LAST = (r == KILN_OK);
    return (int)r;
}
EXPORT int kw_last_have(void) { return HAVE; }
EXPORT int kw_last_need(void) { return NEED; }

/* After kw_accept_release succeeded: size and hash of the downloaded image (plain payloads only). */
EXPORT int kw_check_image(const uint8_t *img, size_t len) {
    if (!HAVE_LAST) return (int)KILN_E_PARSE;
    uint8_t h[32];
    kiln_sha256(img, len, h);
    return (int)kiln_check_download(&LAST_REL, (uint32_t)len, h);
}

/* Records the install (the browser device has no self-test; the page labels this as emulation). */
EXPORT int kw_install(void) {
    if (!HAVE_LAST) return -1;
    kiln_mark_installed(&ST, LAST_REL.counter);
    HAVE_LAST = 0;
    return (int)ST.installed_counter;
}

EXPORT int kw_state_json(char *out, size_t cap) { return (int)kiln_state_json(&ST, out, cap); }
EXPORT void kw_set_installed(uint32_t counter) { ST.installed_counter = counter; }
EXPORT const char *kw_code_name(int code) { return kiln_code_name((kiln_code_t)code); }

/* ----- helpers for /verify: statements and signatures checked with the same code */
EXPORT int kw_sha256(const uint8_t *data, size_t len, uint8_t *out32) { kiln_sha256(data, len, out32); return 0; }

/* 1 if `sig` is a valid ML-DSA-87 signature by `pk` over "qorechain-msg-v1|chain|data". */
EXPORT int kw_verify_statement_sig(const char *chain, const uint8_t *data, size_t len, const uint8_t *sig, size_t siglen,
                                   const uint8_t *pk) {
    uint8_t m[KILN_MSG_MAX];
    size_t ml = kiln_signed_message(chain, data, len, m, sizeof m);
    if (!ml) return 0;
    return kiln_mldsa87_verify(sig, siglen, m, ml, pk);
}

/* Canonical check: 1 if `data` parses as a Kiln statement and re-renders to identical bytes. Type is written to out. */
EXPORT int kw_check_canonical(const uint8_t *data, size_t len, char *type_out, size_t cap) {
    const char *t = kiln_statement_type(data, len);
    if (!t) return 0;
    kiln_set_stmt_t a; kiln_release_stmt_t b; kiln_revoke_stmt_t c; kiln_pause_stmt_t d; kiln_enroll_stmt_t e;
    kiln_remove_stmt_t f; kiln_install_stmt_t g; kiln_beacon_stmt_t h;
    int ok;
    if (!strcmp(t, "fleet-set")) ok = kiln_parse_set(data, len, &a);
    else if (!strcmp(t, "release")) ok = kiln_parse_release(data, len, &b);
    else if (!strcmp(t, "revoke")) ok = kiln_parse_revoke(data, len, &c);
    else if (!strcmp(t, "pause")) ok = kiln_parse_pause(data, len, &d);
    else if (!strcmp(t, "device-enroll")) ok = kiln_parse_enroll(data, len, &e);
    else if (!strcmp(t, "device-remove")) ok = kiln_parse_remove(data, len, &f);
    else if (!strcmp(t, "install")) ok = kiln_parse_install(data, len, &g);
    else ok = kiln_parse_beacon(data, len, &h);
    if (ok != KILN_OK) return 0;
    strncpy(type_out, t, cap - 1);
    type_out[cap - 1] = 0;
    return 1;
}
