#define _POSIX_C_SOURCE 200809L
/* Device logic against real ML-DSA-87 signatures (QoreSign): genesis, set transitions, beacons, release
 * acceptance in the section 14.7 order, download checks. Every refusal is checked for the exact code. */
#include "testutil.h"
#include "kiln_crypto.h"
#include "scenario_data.h"

static const kiln_crypto_t *C;

static const char *find(const char *name) {
    for (size_t i = 0; i < sizeof SC_ITEMS / sizeof SC_ITEMS[0]; i++)
        if (!strcmp(SC_ITEMS[i].name, name)) return SC_ITEMS[i].hex;
    fprintf(stderr, "missing scenario item %s\n", name);
    exit(2);
}
static uint8_t *bytes(const char *name, size_t *len) {
    const char *h = find(name);
    return hex_alloc(h, strlen(h), len);
}
static char *text(const char *name) { /* hex of a text value */
    size_t n;
    uint8_t *b = bytes(name, &n);
    char *s = malloc(n + 1);
    memcpy(s, b, n);
    s[n] = 0;
    free(b);
    return s;
}

static uint8_t *sigof(const char *label, const char *who) {
    char k[96];
    snprintf(k, sizeof k, "%s.%s", label, who);
    size_t n;
    uint8_t *b = bytes(k, &n);
    if (n != KILN_SIG_LEN) { fprintf(stderr, "bad sig %s\n", k); exit(2); }
    return b;
}

static int idx_in(const char *order, const char *who) {
    char buf[64], *sp = NULL;
    strcpy(buf, order);
    int i = 0;
    for (char *t = strtok_r(buf, ",", &sp); t; t = strtok_r(NULL, ",", &sp), i++)
        if (!strcmp(t, who)) return i;
    return -1;
}

static uint8_t PK_V1[3 * KILN_PK_LEN], PK_V2[3 * KILN_PK_LEN], PK_B1[KILN_PK_LEN], PK_B2[KILN_PK_LEN];
static void load_keys(void) {
    char *o1 = text("order.v1"), *o2 = text("order.v2");
    char b1[64], b2[64], *sp1 = NULL, *sp2 = NULL;
    strcpy(b1, o1); strcpy(b2, o2);
    int i = 0;
    for (char *t = strtok_r(b1, ",", &sp1); t; t = strtok_r(NULL, ",", &sp1), i++) {
        char k[32]; snprintf(k, sizeof k, "pk.%s", t);
        size_t n; uint8_t *p = bytes(k, &n); memcpy(PK_V1 + i * KILN_PK_LEN, p, KILN_PK_LEN); free(p);
    }
    i = 0;
    for (char *t = strtok_r(b2, ",", &sp2); t; t = strtok_r(NULL, ",", &sp2), i++) {
        char k[32]; snprintf(k, sizeof k, "pk.%s", t);
        size_t n; uint8_t *p = bytes(k, &n); memcpy(PK_V2 + i * KILN_PK_LEN, p, KILN_PK_LEN); free(p);
    }
    size_t n;
    uint8_t *p = bytes("pk.beacon", &n); memcpy(PK_B1, p, KILN_PK_LEN); free(p);
    p = bytes("pk.beacon2", &n); memcpy(PK_B2, p, KILN_PK_LEN); free(p);
    free(o1); free(o2);
}

static uint8_t REG[20], FLEET[8], GEN[32];
static void fresh(kiln_state_t *st) { kiln_state_init(st, SC_CHAIN, REG, FLEET, GEN); }

/* signature list helper: names listed in `who`, indices looked up in `order` (or forced with idx override) */
typedef struct { uint8_t *mem[8]; kiln_sig_t s[8]; size_t n; } sl_t;
static sl_t sigs(const char *label, const char *order, const char *who /* comma list */) {
    sl_t l; memset(&l, 0, sizeof l);
    char buf[128], *sp = NULL; strcpy(buf, who);
    char *o = text(order); (void)o;
    char *ord = text(order);
    for (char *t = strtok_r(buf, ",", &sp); t; t = strtok_r(NULL, ",", &sp)) {
        int idx = idx_in(ord, t);
        l.mem[l.n] = sigof(label, t);
        l.s[l.n].idx = (uint8_t)(idx < 0 ? 0 : idx);
        l.s[l.n].sig = l.mem[l.n];
        l.n++;
    }
    free(ord); free(o);
    return l;
}
static void sl_free(sl_t *l) { for (size_t i = 0; i < l->n; i++) free(l->mem[i]); }

static kiln_state_t *genesis(kiln_state_t *st) {
    fresh(st);
    size_t n; uint8_t *d = bytes("gen", &n);
    sl_t s = sigs("gen", "order.v1", "ada,tolu,musa");
    kiln_keys_t k = {PK_V1, PK_B1};
    kiln_code_t r = kiln_load_genesis(st, C, d, n, &k, s.s, s.n);
    CHECK(r == KILN_OK, "genesis loads (%s)", kiln_code_name(r));
    sl_free(&s); free(d);
    return st;
}
static kiln_code_t beacon(kiln_state_t *st, const char *label, uint64_t now) {
    size_t n; uint8_t *d = bytes(label, &n);
    char rk[96]; snprintf(rk, sizeof rk, "%s.revoked", label);
    char *list = text(rk);
    uint8_t *sig = sigof(label, !strncmp(label, "bea.v2", 6) ? "beacon2" : (strstr(label, "badsig") ? "mallory" : "beacon"));
    kiln_code_t r = kiln_verify_beacon(st, C, d, n, sig, list, now);
    free(d); free(list); free(sig);
    return r;
}
static kiln_code_t accept(kiln_state_t *st, const char *label, const char *order, const char *who, uint64_t now,
                          uint8_t *have, uint8_t *need, kiln_accept_opts_t *opts) {
    size_t n; uint8_t *d = bytes(label, &n);
    sl_t s = sigs(label, order, who);
    kiln_release_stmt_t out;
    kiln_code_t r = kiln_accept_release(st, C, d, n, s.s, s.n, now, opts, &out, have, need);
    sl_free(&s); free(d);
    return r;
}
#define NOW (SC_T0 + 100)
#define EXPECT(expr, code, what) do { kiln_code_t _r = (expr); CHECK(_r == (code), "%s: got %s want %s", what, kiln_code_name(_r), kiln_code_name(code)); } while (0)

static int has_key_yes(void *u, uint32_t e) { (void)u; return e == 1; }
static int has_key_no(void *u, uint32_t e) { (void)u; (void)e; return 0; }

int main(void) {
    C = kiln_crypto_default();
    kiln_hex_decode(SC_REGISTRY_HEX, 40, REG, 20);
    kiln_hex_decode(SC_FLEET_HEX, 16, FLEET, 8);
    size_t gl; uint8_t *gh = bytes("gen.sha256", &gl); memcpy(GEN, gh, 32); free(gh);
    load_keys();
    kiln_state_t st;
    uint8_t have, need;

    /* ---- genesis */
    genesis(&st);
    CHECK(st.has_set && st.set_version == 1 && st.threshold == 2 && st.n == 3, "genesis state");
    { /* wrong provisioned hash */
        kiln_state_t s2; uint8_t bad[32]; memcpy(bad, GEN, 32); bad[0] ^= 1;
        kiln_state_init(&s2, SC_CHAIN, REG, FLEET, bad);
        size_t n; uint8_t *d = bytes("gen", &n); sl_t s = sigs("gen", "order.v1", "ada,tolu,musa"); kiln_keys_t k = {PK_V1, PK_B1};
        EXPECT(kiln_load_genesis(&s2, C, d, n, &k, s.s, s.n), KILN_E_GENESIS, "genesis hash mismatch");
        CHECK(!s2.has_set, "failed genesis leaves state empty");
        sl_free(&s); free(d);
    }
    { /* missing a member signature: genesis needs every member */
        kiln_state_t s2; fresh(&s2);
        size_t n; uint8_t *d = bytes("gen", &n); sl_t s = sigs("gen", "order.v1", "ada,tolu"); kiln_keys_t k = {PK_V1, PK_B1};
        EXPECT(kiln_load_genesis(&s2, C, d, n, &k, s.s, s.n), KILN_E_GENESIS, "genesis with 2 of 3 signatures");
        sl_free(&s); free(d);
    }
    { /* a member key that does not match its pinned hash */
        kiln_state_t s2; fresh(&s2);
        size_t n; uint8_t *d = bytes("gen", &n); sl_t s = sigs("gen", "order.v1", "ada,tolu,musa");
        static uint8_t wrong[3 * KILN_PK_LEN]; memcpy(wrong, PK_V1, sizeof wrong); wrong[5] ^= 1;
        kiln_keys_t k = {wrong, PK_B1};
        EXPECT(kiln_load_genesis(&s2, C, d, n, &k, s.s, s.n), KILN_E_GENESIS, "genesis with a wrong member key");
        sl_free(&s); free(d);
    }
    { /* wrong registry in provisioning config */
        kiln_state_t s2; uint8_t reg2[20]; memcpy(reg2, REG, 20); reg2[0] ^= 1; kiln_state_init(&s2, SC_CHAIN, reg2, FLEET, GEN);
        size_t n; uint8_t *d = bytes("gen", &n); sl_t s = sigs("gen", "order.v1", "ada,tolu,musa"); kiln_keys_t k = {PK_V1, PK_B1};
        EXPECT(kiln_load_genesis(&s2, C, d, n, &k, s.s, s.n), KILN_E_GENESIS, "genesis for another registry");
        sl_free(&s); free(d);
    }

    /* ---- beacon */
    EXPECT(accept(&st, "rel3", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_BEACON_EXPIRED, "no beacon yet fails closed");
    EXPECT(beacon(&st, "bea.s5", 0), KILN_E_BEACON_EXPIRED, "unknown time fails closed");
    CHECK(!st.has_beacon, "no beacon state after refusal");
    EXPECT(beacon(&st, "bea.s20exp", NOW), KILN_E_BEACON_EXPIRED, "expired beacon (trusted time)");
    EXPECT(beacon(&st, "bea.s21badsig", NOW), KILN_E_BEACON_SIG, "beacon signed by a key that is not the beacon key");
    EXPECT(beacon(&st, "bea.s24badlist", NOW), KILN_E_BEACON_SIG, "revoked list does not match its hash");
    EXPECT(beacon(&st, "bea.s23v2", NOW), KILN_E_SET_VERSION, "beacon for another set version");
    EXPECT(beacon(&st, "bea.s5", NOW), KILN_OK, "fresh beacon accepted");
    CHECK(st.beacon_seq == 5 && st.latest_counter == 7 && !st.paused, "beacon state");
    EXPECT(beacon(&st, "bea.s5", NOW), KILN_E_BEACON_REPLAY, "same beacon replayed");
    EXPECT(beacon(&st, "bea.s4old", NOW), KILN_E_BEACON_REPLAY, "older beacon replayed");

    /* ---- release acceptance */
    EXPECT(accept(&st, "rel3", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_OK, "2 of 3 signatures install");
    EXPECT(accept(&st, "rel3", "order.v1", "ada,musa", NOW, &have, &need, NULL), KILN_OK, "any 2 of 3 (ada, musa)");
    EXPECT(accept(&st, "rel3", "order.v1", "ada,tolu,musa", NOW, &have, &need, NULL), KILN_OK, "3 of 3");
    EXPECT(accept(&st, "rel3", "order.v1", "musa", NOW, &have, &need, NULL), KILN_E_QUORUM, "one signature");
    CHECK(have == 1 && need == 2, "quorum counts have=1 need=2 (have=%u need=%u)", have, need);
    EXPECT(accept(&st, "rel3", "order.v1", "", NOW, &have, &need, NULL), KILN_E_QUORUM, "no signatures");
    CHECK(have == 0 && need == 2, "no signatures count");
    { /* the same member's signature twice counts once */
        size_t n; uint8_t *d = bytes("rel3", &n); uint8_t *s1 = sigof("rel3", "ada");
        kiln_sig_t two[2] = {{(uint8_t)idx_in("ada,tolu,musa", "ada") /* whatever order */, s1}, {0, s1}};
        char *o = text("order.v1"); two[0].idx = two[1].idx = (uint8_t)idx_in(o, "ada"); free(o);
        kiln_release_stmt_t out;
        EXPECT(kiln_accept_release(&st, C, d, n, two, 2, NOW, NULL, &out, &have, &need), KILN_E_QUORUM, "duplicate signature");
        CHECK(have == 1, "duplicate counted once (%u)", have);
        free(d); free(s1);
    }
    EXPECT(accept(&st, "rel3", "order.v1", "ada,mallory", NOW, &have, &need, NULL), KILN_E_SIGNER, "signer outside the set");
    { /* ada's signature presented under tolu's index */
        size_t n; uint8_t *d = bytes("rel3", &n); uint8_t *s1 = sigof("rel3", "ada"), *s2 = sigof("rel3", "musa");
        char *o = text("order.v1");
        kiln_sig_t l[2] = {{(uint8_t)idx_in(o, "tolu"), s1}, {(uint8_t)idx_in(o, "musa"), s2}}; free(o);
        kiln_release_stmt_t out;
        EXPECT(kiln_accept_release(&st, C, d, n, l, 2, NOW, NULL, &out, &have, &need), KILN_E_QUORUM, "signature under the wrong index");
        CHECK(have == 1, "only the correctly indexed signature counts");
        l[0].idx = 9;
        EXPECT(kiln_accept_release(&st, C, d, n, l, 2, NOW, NULL, &out, &have, &need), KILN_E_QUORUM, "index out of range");
        free(d); free(s1); free(s2);
    }
    { /* image-sha256 changed in a plain release: payload-sha256 no longer matches, the statement is malformed */
        size_t n; uint8_t *d = bytes("rel3", &n);
        char *p = strstr((char *)d, "image-sha256: "); p[14] = (p[14] == '0') ? '1' : '0';
        sl_t s = sigs("rel3", "order.v1", "ada,tolu"); kiln_release_stmt_t out;
        EXPECT(kiln_accept_release(&st, C, d, n, s.s, s.n, NOW, NULL, &out, &have, &need), KILN_E_PARSE, "inconsistent statement");
        sl_free(&s); free(d);
    }
    { /* a well-formed statement with one digit of image-size changed: signatures verify under no key */
        size_t n; uint8_t *d = bytes("rel3", &n);
        char *p = strstr((char *)d, "image-size: "); char *e = strchr(p, '\n'); e[-1] = (e[-1] == '9') ? '8' : (char)(e[-1] + 1);
        sl_t s = sigs("rel3", "order.v1", "ada,tolu"); kiln_release_stmt_t out;
        EXPECT(kiln_accept_release(&st, C, d, n, s.s, s.n, NOW, NULL, &out, &have, &need), KILN_E_SIGNER, "tampered statement");
        sl_free(&s); free(d);
    }
    { /* garbage and truncation */
        kiln_release_stmt_t out; kiln_sig_t none[1] = {{0, NULL}};
        EXPECT(kiln_accept_release(&st, C, (const uint8_t *)"garbage", 7, none, 0, NOW, NULL, &out, NULL, NULL), KILN_E_PARSE, "garbage");
        size_t n; uint8_t *d = bytes("rel3", &n);
        EXPECT(kiln_accept_release(&st, C, d, n - 1, none, 0, NOW, NULL, &out, NULL, NULL), KILN_E_PARSE, "truncated statement");
        free(d);
    }
    EXPECT(accept(&st, "rel.vladi", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_DOMAIN, "statement for another chain");
    EXPECT(accept(&st, "rel.otherreg", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_DOMAIN, "statement for another registry");
    EXPECT(accept(&st, "rel.otherfleet", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_DOMAIN, "statement for another fleet");
    EXPECT(accept(&st, "rel.s3target", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_TARGET, "wrong chip target");
    EXPECT(accept(&st, "rel6v2", "order.v2", "ada,tolu", NOW, &have, &need, NULL), KILN_E_SET_VERSION, "statement for another set version");
    EXPECT(accept(&st, "rel8", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_NOT_LATEST, "counter above the beacon's latest");
    EXPECT(accept(&st, "rel3", "order.v1", "ada,tolu", SC_T0 + 21600 + 1, &have, &need, NULL), KILN_E_BEACON_EXPIRED, "beacon expired at install time");
    EXPECT(accept(&st, "rel3", "order.v1", "ada,tolu", 0, &have, &need, NULL), KILN_E_BEACON_EXPIRED, "unknown time fails closed at install");
    /* sealed */
    { kiln_accept_opts_t yes = {has_key_yes, NULL}, no = {has_key_no, NULL};
      /* rel.sealed has counter 8, above latest 7: use the beacon with latest 9 */
      EXPECT(beacon(&st, "bea.s22latest9", NOW), KILN_OK, "beacon with latest 9");
      EXPECT(accept(&st, "rel.sealed", "order.v1", "ada,tolu", NOW, &have, &need, &no), KILN_E_SEAL_NO_KEY, "sealed release without an epoch key");
      EXPECT(accept(&st, "rel.sealed", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_SEAL_NO_KEY, "sealed release without options");
      EXPECT(accept(&st, "rel.sealed", "order.v1", "ada,tolu", NOW, &have, &need, &yes), KILN_OK, "sealed release with the epoch key");
      EXPECT(accept(&st, "rel.sealed", "order.v1", "ada", NOW, &have, &need, &yes), KILN_E_QUORUM, "sealed release with one signature");
    }

    /* ---- anti-rollback, revocation, pause (fresh state each) */
    genesis(&st);
    EXPECT(beacon(&st, "bea.s5", NOW), KILN_OK, "beacon");
    kiln_mark_installed(&st, 3);
    EXPECT(accept(&st, "rel3", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_ROLLBACK, "same counter again");
    EXPECT(accept(&st, "rel2", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_ROLLBACK, "older counter");
    EXPECT(accept(&st, "rel4", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_OK, "newer counter");
    kiln_mark_installed(&st, 2);
    CHECK(st.installed_counter == 3, "installed counter never decreases");
    EXPECT(beacon(&st, "bea.s6", NOW), KILN_OK, "beacon revoking 3 and 5");
    CHECK(kiln_is_revoked(&st, 5) && kiln_is_revoked(&st, 3) && !kiln_is_revoked(&st, 4), "revoked list");
    EXPECT(accept(&st, "rel5", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_REVOKED, "revoked release with valid quorum");
    EXPECT(accept(&st, "rel4", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_OK, "not revoked");
    EXPECT(beacon(&st, "bea.s7paused", NOW), KILN_OK, "paused beacon");
    EXPECT(accept(&st, "rel4", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_PAUSED, "paused fleet");

    /* ---- download checks */
    {
        kiln_release_stmt_t r; size_t n; uint8_t *d = bytes("rel5", &n);
        CHECK(kiln_parse_release(d, n, &r) == KILN_OK, "parse rel5");
        uint8_t h[32]; size_t hl; uint8_t *hh = bytes("img.5.sha256", &hl); memcpy(h, hh, 32); free(hh);
        EXPECT(kiln_check_download(&r, r.image_size, h), KILN_OK, "download matches");
        EXPECT(kiln_check_download(&r, r.image_size - 1, h), KILN_E_SIZE, "size mismatch");
        h[3] ^= 1;
        EXPECT(kiln_check_download(&r, r.image_size, h), KILN_E_HASH, "hash mismatch (one bit)");
        free(d);
    }

    /* ---- set transition */
    genesis(&st);
    EXPECT(beacon(&st, "bea.s5", NOW), KILN_OK, "beacon before rotation");
    {
        kiln_keys_t k2 = {PK_V2, PK_B2};
        size_t n; uint8_t *d = bytes("set2", &n);
        sl_t old1 = sigs("set2", "order.v1", "ada");
        sl_t old2 = sigs("set2", "order.v1", "ada,tolu");
        sl_t new1 = sigs("set2", "order.v2", "ada");
        sl_t new2 = sigs("set2", "order.v2", "ada,musa2");
        EXPECT(kiln_apply_set_update(&st, C, d, n, &k2, old1.s, old1.n, new2.s, new2.n), KILN_E_SET_CHAIN, "old quorum 1 of 2");
        EXPECT(kiln_apply_set_update(&st, C, d, n, &k2, old2.s, old2.n, new1.s, new1.n), KILN_E_SET_CHAIN, "new quorum 1 of 2");
        CHECK(st.set_version == 1, "failed transitions leave the set unchanged");
        { /* the removed member's signature cannot stand in for a new member: ada + musa as the new quorum */
            sl_t am = sigs("set2", "order.v1", "ada,musa");
            EXPECT(kiln_apply_set_update(&st, C, d, n, &k2, old2.s, old2.n, am.s, am.n), KILN_E_SET_CHAIN, "removed member in the new quorum");
            sl_free(&am);
        }
        { /* new members' keys that do not match the statement */
            static uint8_t wrong[3 * KILN_PK_LEN]; memcpy(wrong, PK_V2, sizeof wrong); wrong[100] ^= 1;
            kiln_keys_t kw = {wrong, PK_B2};
            EXPECT(kiln_apply_set_update(&st, C, d, n, &kw, old2.s, old2.n, new2.s, new2.n), KILN_E_SET_CHAIN, "member key hash mismatch");
        }
        { /* wrong beacon key */
            kiln_keys_t kb = {PK_V2, PK_B1};
            EXPECT(kiln_apply_set_update(&st, C, d, n, &kb, old2.s, old2.n, new2.s, new2.n), KILN_E_SET_CHAIN, "beacon key hash mismatch");
        }
        free(d);
        uint8_t *dp = bytes("set2.badprev", &n);
        sl_t nb = sigs("set2.badprev", "order.v2", "ada,musa2"), ob = sigs("set2.badprev", "order.v1", "ada,tolu");
        (void)nb; (void)ob;
        EXPECT(kiln_apply_set_update(&st, C, dp, n, &k2, old2.s, old2.n, new2.s, new2.n), KILN_E_SET_CHAIN, "previous hash does not match");
        free(dp);
        dp = bytes("set3.skip", &n);
        EXPECT(kiln_apply_set_update(&st, C, dp, n, &k2, old2.s, old2.n, new2.s, new2.n), KILN_E_SET_CHAIN, "skipped version");
        free(dp);
        dp = bytes("set2.otherchain", &n);
        EXPECT(kiln_apply_set_update(&st, C, dp, n, &k2, old2.s, old2.n, new2.s, new2.n), KILN_E_SET_CHAIN, "set update for another chain");
        free(dp);
        sl_free(&old1); sl_free(&old2); sl_free(&new1); sl_free(&new2); sl_free(&nb); sl_free(&ob);

        /* valid transition; sigs for set2 are signed by ada,tolu,musa (old) and ada,tolu,musa2 (new) */
        d = bytes("set2", &n);
        sl_t o = sigs("set2", "order.v1", "ada,tolu"), nw = sigs("set2", "order.v2", "ada,musa2");
        EXPECT(kiln_apply_set_update(&st, C, d, n, &k2, o.s, o.n, nw.s, nw.n), KILN_OK, "valid transition v1 -> v2");
        CHECK(st.set_version == 2 && st.n == 3, "state moved to v2");
        CHECK(!st.has_beacon, "freshness reset after a set change");
        /* applying it again is not a valid v2 -> v3 transition */
        EXPECT(kiln_apply_set_update(&st, C, d, n, &k2, o.s, o.n, nw.s, nw.n), KILN_E_SET_CHAIN, "same update twice");
        sl_free(&o); sl_free(&nw); free(d);
    }
    EXPECT(accept(&st, "rel6v2", "order.v2", "ada,tolu", NOW, &have, &need, NULL), KILN_E_BEACON_EXPIRED, "no v2 beacon yet");
    EXPECT(beacon(&st, "bea.s6", NOW), KILN_E_SET_VERSION, "old-set beacon is refused after rotation");
    EXPECT(beacon(&st, "bea.v2.s30", NOW), KILN_OK, "v2 beacon signed by the new beacon key");
    EXPECT(accept(&st, "rel6v2", "order.v2", "ada,tolu", NOW, &have, &need, NULL), KILN_OK, "v2 release with the new set's keys");
    EXPECT(accept(&st, "rel6v2", "order.v2", "ada,musa2", NOW, &have, &need, NULL), KILN_OK, "new member's approval counts");
    { /* the removed key (musa) can no longer reach quorum: its signature verifies under no key of set 2 */
        EXPECT(accept(&st, "rel6v2", "order.v2", "ada,musa", NOW, &have, &need, NULL), KILN_E_SIGNER, "removed maintainer's approval refused");
    }
    EXPECT(accept(&st, "rel6", "order.v1", "ada,tolu", NOW, &have, &need, NULL), KILN_E_SET_VERSION, "release approved under the old set");
    EXPECT(beacon(&st, "bea.v2.s31", NOW), KILN_OK, "newer v2 beacon");
    EXPECT(beacon(&st, "bea.v2.s30", NOW), KILN_E_BEACON_REPLAY, "older v2 beacon replayed");

    /* ---- state snapshot for the browser device */
    char js[1024];
    size_t jl = kiln_state_json(&st, js, sizeof js);
    CHECK(jl > 0 && strstr(js, "\"setVersion\":2") && strstr(js, "\"name\":\"Pond Sensors\""), "state json: %s", js);
    CHECK(kiln_state_json(&st, js, 10) == 0, "state json too small");
    SUMMARY("test_core");
}
