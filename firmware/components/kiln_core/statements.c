/* SPDX-License-Identifier: Apache-2.0
 * Canonical statement renderer and strict parser (spec/STATEMENTS.md). */
#include <stdio.h>
#include <string.h>

#include "kiln_core.h"

static const char *const CODE_NAMES[KILN_CODE_COUNT] = {
    "OK", "E_PARSE", "E_DOMAIN", "E_TARGET", "E_SET_VERSION", "E_SET_CHAIN", "E_GENESIS", "E_BEACON_SIG",
    "E_BEACON_REPLAY", "E_BEACON_EXPIRED", "E_PAUSED", "E_ROLLBACK", "E_NOT_LATEST", "E_REVOKED", "E_QUORUM",
    "E_SIGNER", "E_SEAL_NO_KEY", "E_SIZE", "E_HASH", "E_NET", "E_FLASH", "E_SELFTEST", "E_RECEIPT_INVALID"};
static const char *const RESULT_NAMES[4] = {"installed", "refused", "rolled-back", "running-revoked"};

const char *kiln_code_name(kiln_code_t c) { return (unsigned)c < KILN_CODE_COUNT ? CODE_NAMES[c] : "E_UNKNOWN"; }

/* ---------------------------------------------------------------- hex */
void kiln_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char a[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = a[in[i] >> 4];
        out[2 * i + 1] = a[in[i] & 15];
    }
    out[2 * len] = 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1; /* uppercase is not canonical */
}

int kiln_hex_decode(const char *hex, size_t hexlen, uint8_t *out, size_t outlen) {
    if (hexlen != outlen * 2) return -1;
    for (size_t i = 0; i < outlen; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return 0;
}

/* ---------------------------------------------------------------- field validators */
static int is_alnum(char c) { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }

static int valid_chain(const char *s) {
    size_t n = strlen(s);
    if (n < 3 || n > 32) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '-')) return 0;
    }
    return 1;
}
static int valid_name(const char *s) {
    size_t n = strlen(s);
    if (n < 1 || n > 48 || s[0] == ' ' || s[n - 1] == ' ') return 0;
    for (size_t i = 0; i < n; i++)
        if (!(is_alnum(s[i]) || s[i] == ' ' || s[i] == '.' || s[i] == '_' || s[i] == '-')) return 0;
    return 1;
}
static int valid_project(const char *s) {
    size_t n = strlen(s);
    if (n < 1 || n > 32) return 0;
    for (size_t i = 0; i < n; i++)
        if (!(is_alnum(s[i]) || s[i] == '.' || s[i] == '_' || s[i] == '-')) return 0;
    return 1;
}
static int valid_version(const char *s) {
    size_t n = strlen(s);
    if (n < 1 || n > 32) return 0;
    for (size_t i = 0; i < n; i++)
        if (!(is_alnum(s[i]) || s[i] == '.' || s[i] == '+' || s[i] == '-')) return 0;
    return 1;
}
static int valid_reason(const char *s) {
    size_t n = strlen(s);
    if (n < 1 || n > 120 || s[0] == ' ' || s[n - 1] == ' ') return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!(is_alnum(c) || c == ' ' || c == '.' || c == ',' || c == ':' || c == ';' || c == '(' || c == ')' ||
              c == '_' || c == '-'))
            return 0;
    }
    return 1;
}
static int valid_target(const char *s) {
    size_t n = strlen(s);
    if (n < 2 || n > 16) return 0;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'z'))) return 0;
    return 1;
}
static int valid_domain(const kiln_domain_t *d) { return valid_chain(d->chain) && valid_name(d->name); }

static int all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i]) return 0;
    return 1;
}

static int addr_less(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 20) < 0; }

/* ---------------------------------------------------------------- string builder */
typedef struct {
    char *p;
    size_t cap, len;
    int err;
} sb_t;

static void sb_raw(sb_t *s, const char *t, size_t n) {
    if (s->err || s->len + n + 1 > s->cap) {
        s->err = 1;
        return;
    }
    memcpy(s->p + s->len, t, n);
    s->len += n;
    s->p[s->len] = 0;
}
static void sb_s(sb_t *s, const char *t) { sb_raw(s, t, strlen(t)); }
static void sb_u(sb_t *s, unsigned long long v) {
    char b[24];
    int n = snprintf(b, sizeof b, "%llu", v);
    sb_raw(s, b, (size_t)n);
}
static void sb_hex(sb_t *s, const uint8_t *in, size_t n) {
    char b[65];
    if (n > 32) {
        s->err = 1;
        return;
    }
    kiln_hex_encode(in, n, b);
    sb_raw(s, b, n * 2);
}
static void sb_line(sb_t *s, const char *key, const char *val) {
    sb_s(s, "\n");
    sb_s(s, key);
    sb_s(s, ": ");
    sb_s(s, val);
}
static void sb_line_u(sb_t *s, const char *key, unsigned long long v) {
    sb_s(s, "\n");
    sb_s(s, key);
    sb_s(s, ": ");
    sb_u(s, v);
}
static void sb_line_h(sb_t *s, const char *key, const uint8_t *h, size_t n) {
    sb_s(s, "\n");
    sb_s(s, key);
    sb_s(s, ": ");
    sb_hex(s, h, n);
}
static void sb_domain(sb_t *s, const kiln_domain_t *d) {
    sb_line(s, "chain", d->chain);
    sb_s(s, "\nregistry: 0x");
    sb_hex(s, d->registry, 20);
    sb_s(s, "\nfleet: ");
    sb_hex(s, d->fleet, 8);
    sb_line(s, "name", d->name);
}
static int sb_finish(sb_t *s, size_t *len) {
    if (s->err || s->len > KILN_MAX_STMT) return KILN_E_PARSE;
    if (len) *len = s->len;
    return KILN_OK;
}

/* ---------------------------------------------------------------- renderers */
int kiln_render_set(const kiln_set_stmt_t *s, char *out, size_t cap, size_t *len) {
    if (!valid_domain(&s->d) || s->set_version < 1 || s->n < 2 || s->n > KILN_MAX_MEMBERS || s->threshold < 2 ||
        s->threshold > s->n)
        return KILN_E_PARSE;
    for (unsigned i = 1; i < s->n; i++)
        if (!addr_less(s->member_addr[i - 1], s->member_addr[i])) return KILN_E_PARSE;
    if ((s->set_version == 1) != all_zero(s->previous, 32)) return KILN_E_PARSE;
    sb_t b = {out, cap, 0, 0};
    if (cap) out[0] = 0;
    sb_s(&b, "kiln/fleet-set/v1");
    sb_domain(&b, &s->d);
    sb_line_u(&b, "set-version", s->set_version);
    sb_line_u(&b, "threshold", s->threshold);
    for (unsigned i = 0; i < s->n; i++) {
        sb_s(&b, "\nmember: 0x");
        sb_hex(&b, s->member_addr[i], 20);
        sb_s(&b, " ");
        sb_hex(&b, s->member_key[i], 32);
    }
    sb_line_h(&b, "beacon", s->beacon, 32);
    sb_line_h(&b, "previous", s->previous, 32);
    return sb_finish(&b, len);
}

int kiln_render_release(const kiln_release_stmt_t *r, char *out, size_t cap, size_t *len) {
    if (!valid_domain(&r->d) || r->set_version < 1 || !valid_project(r->project) || !valid_version(r->version) ||
        r->counter < 1 || !valid_target(r->target) || r->image_size < 1 || r->sealed > 1)
        return KILN_E_PARSE;
    if (!r->sealed) {
        if (memcmp(r->payload_sha256, r->image_sha256, 32) != 0 || r->epoch != 0) return KILN_E_PARSE;
    } else if (r->epoch < 1) {
        return KILN_E_PARSE;
    }
    sb_t b = {out, cap, 0, 0};
    if (cap) out[0] = 0;
    sb_s(&b, "kiln/release/v1");
    sb_domain(&b, &r->d);
    sb_line_u(&b, "set-version", r->set_version);
    sb_s(&b, "\nsummary: approve ");
    sb_s(&b, r->project);
    sb_s(&b, " ");
    sb_s(&b, r->version);
    sb_s(&b, " (counter ");
    sb_u(&b, r->counter);
    sb_s(&b, ") for ");
    sb_s(&b, r->d.name);
    sb_line(&b, "project", r->project);
    sb_line(&b, "version", r->version);
    sb_line_u(&b, "counter", r->counter);
    sb_line(&b, "target", r->target);
    sb_line_h(&b, "image-sha256", r->image_sha256, 32);
    sb_line_u(&b, "image-size", r->image_size);
    sb_line(&b, "payload", r->sealed ? "sealed" : "plain");
    sb_line_h(&b, "payload-sha256", r->payload_sha256, 32);
    sb_line_u(&b, "epoch", r->epoch);
    return sb_finish(&b, len);
}

int kiln_render_revoke(const kiln_revoke_stmt_t *r, char *out, size_t cap, size_t *len) {
    if (!valid_domain(&r->d) || r->set_version < 1 || r->counter < 1 || !valid_reason(r->reason)) return KILN_E_PARSE;
    sb_t b = {out, cap, 0, 0};
    if (cap) out[0] = 0;
    sb_s(&b, "kiln/revoke/v1");
    sb_domain(&b, &r->d);
    sb_line_u(&b, "set-version", r->set_version);
    sb_line_u(&b, "counter", r->counter);
    sb_line(&b, "reason", r->reason);
    return sb_finish(&b, len);
}

int kiln_render_pause(const kiln_pause_stmt_t *p, char *out, size_t cap, size_t *len) {
    if (!valid_domain(&p->d) || p->set_version < 1 || p->pause_seq < 1 || p->paused > 1) return KILN_E_PARSE;
    sb_t b = {out, cap, 0, 0};
    if (cap) out[0] = 0;
    sb_s(&b, "kiln/pause/v1");
    sb_domain(&b, &p->d);
    sb_line_u(&b, "set-version", p->set_version);
    sb_line(&b, "state", p->paused ? "paused" : "active");
    sb_line_u(&b, "pause-seq", p->pause_seq);
    return sb_finish(&b, len);
}

int kiln_render_enroll(const kiln_enroll_stmt_t *e, char *out, size_t cap, size_t *len) {
    if (!valid_domain(&e->d) || e->set_version < 1 || e->enroll_seq < 1) return KILN_E_PARSE;
    sb_t b = {out, cap, 0, 0};
    if (cap) out[0] = 0;
    sb_s(&b, "kiln/device-enroll/v1");
    sb_domain(&b, &e->d);
    sb_line_u(&b, "set-version", e->set_version);
    sb_s(&b, "\ndevice: 0x");
    sb_hex(&b, e->device, 20);
    sb_line_h(&b, "device-key", e->device_key, 32);
    sb_line_h(&b, "kem-key", e->kem_key, 32);
    sb_line_u(&b, "enroll-seq", e->enroll_seq);
    return sb_finish(&b, len);
}

int kiln_render_remove(const kiln_remove_stmt_t *r, char *out, size_t cap, size_t *len) {
    if (!valid_domain(&r->d) || r->set_version < 1 || r->new_epoch < 2) return KILN_E_PARSE;
    sb_t b = {out, cap, 0, 0};
    if (cap) out[0] = 0;
    sb_s(&b, "kiln/device-remove/v1");
    sb_domain(&b, &r->d);
    sb_line_u(&b, "set-version", r->set_version);
    sb_s(&b, "\ndevice: 0x");
    sb_hex(&b, r->device, 20);
    sb_line_u(&b, "new-epoch", r->new_epoch);
    return sb_finish(&b, len);
}

int kiln_render_install(const kiln_install_stmt_t *r, char *out, size_t cap, size_t *len) {
    if (!valid_domain(&r->d) || !valid_version(r->version) || r->boot_seq < 1 || (unsigned)r->result > 3 ||
        (unsigned)r->code >= KILN_CODE_COUNT || ((r->result == KILN_RES_INSTALLED) != (r->code == KILN_OK)))
        return KILN_E_PARSE;
    sb_t b = {out, cap, 0, 0};
    if (cap) out[0] = 0;
    sb_s(&b, "kiln/install/v1");
    sb_domain(&b, &r->d);
    sb_s(&b, "\ndevice: 0x");
    sb_hex(&b, r->device, 20);
    sb_line_u(&b, "set-version", r->set_version);
    sb_line_u(&b, "counter", r->counter);
    sb_line(&b, "version", r->version);
    sb_line_h(&b, "image-sha256", r->image_sha256, 32);
    sb_line(&b, "result", RESULT_NAMES[r->result]);
    sb_line(&b, "code", CODE_NAMES[r->code]);
    sb_line_u(&b, "boot-seq", r->boot_seq);
    return sb_finish(&b, len);
}

int kiln_render_beacon(const kiln_beacon_stmt_t *x, char *out, size_t cap, size_t *len) {
    if (!valid_domain(&x->d) || x->set_version < 1 || x->beacon_seq < 1 || x->paused > 1 ||
        x->expires < x->issued || x->expires - x->issued != KILN_BEACON_TTL)
        return KILN_E_PARSE;
    sb_t b = {out, cap, 0, 0};
    if (cap) out[0] = 0;
    sb_s(&b, "kiln/beacon/v1");
    sb_domain(&b, &x->d);
    sb_line_u(&b, "set-version", x->set_version);
    sb_line_u(&b, "beacon-seq", x->beacon_seq);
    sb_line_u(&b, "latest-counter", x->latest_counter);
    sb_line_h(&b, "revoked-sha256", x->revoked_sha256, 32);
    sb_line(&b, "paused", x->paused ? "yes" : "no");
    sb_line_u(&b, "epoch", x->epoch);
    sb_line_u(&b, "registry-block", x->registry_block);
    sb_line_u(&b, "issued", x->issued);
    sb_line_u(&b, "expires", x->expires);
    return sb_finish(&b, len);
}

/* ---------------------------------------------------------------- strict parser */
typedef struct {
    const char *p, *end;
} cur_t;

static int prescan(const uint8_t *d, size_t n) {
    if (n == 0 || n > KILN_MAX_STMT) return -1;
    for (size_t i = 0; i < n; i++)
        if (!((d[i] >= 0x20 && d[i] <= 0x7e) || d[i] == '\n')) return -1;
    if (d[n - 1] == '\n') return -1;
    return 0;
}

/* Reads the next line; verifies it starts with `key: `. Value must be non-empty with no leading/trailing space. */
static int take(cur_t *c, const char *key, const char **v, size_t *vl) {
    if (c->p >= c->end) return -1;
    const char *nl = memchr(c->p, '\n', (size_t)(c->end - c->p));
    const char *e = nl ? nl : c->end;
    size_t kl = strlen(key);
    if ((size_t)(e - c->p) < kl + 3 || memcmp(c->p, key, kl) != 0 || c->p[kl] != ':' || c->p[kl + 1] != ' ') return -1;
    const char *val = c->p + kl + 2;
    size_t n = (size_t)(e - val);
    if (n == 0 || val[0] == ' ' || val[n - 1] == ' ') return -1;
    *v = val;
    *vl = n;
    c->p = nl ? nl + 1 : c->end;
    if (!nl) c->p = c->end;
    return 0;
}
/* `take` for the last line leaves p == end; a line followed by "\n" and nothing is excluded by prescan. */

static int p_u64(const char *v, size_t n, unsigned long long max, unsigned long long *out) {
    if (n == 0 || n > 20 || (n > 1 && v[0] == '0')) return -1;
    unsigned long long x = 0;
    for (size_t i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9') return -1;
        unsigned d = (unsigned)(v[i] - '0');
        if (x > (0xffffffffffffffffULL - d) / 10) return -1;
        x = x * 10 + d;
    }
    if (x > max) return -1;
    *out = x;
    return 0;
}
static int p_u32(const char *v, size_t n, uint32_t *out) {
    unsigned long long x;
    if (p_u64(v, n, 0xffffffffULL, &x)) return -1;
    *out = (uint32_t)x;
    return 0;
}
static int p_str(const char *v, size_t n, char *out, size_t cap) {
    if (n + 1 > cap) return -1;
    memcpy(out, v, n);
    out[n] = 0;
    return 0;
}
static int p_hex(const char *v, size_t n, uint8_t *out, size_t outlen) { return kiln_hex_decode(v, n, out, outlen); }
static int p_addr(const char *v, size_t n, uint8_t out[20]) {
    if (n != 42 || v[0] != '0' || v[1] != 'x') return -1;
    return kiln_hex_decode(v + 2, 40, out, 20);
}

static int p_domain(cur_t *c, kiln_domain_t *d) {
    const char *v;
    size_t n;
    if (take(c, "chain", &v, &n) || p_str(v, n, d->chain, sizeof d->chain)) return -1;
    if (take(c, "registry", &v, &n) || p_addr(v, n, d->registry)) return -1;
    if (take(c, "fleet", &v, &n) || p_hex(v, n, d->fleet, 8)) return -1;
    if (take(c, "name", &v, &n) || p_str(v, n, d->name, sizeof d->name)) return -1;
    return 0;
}

static int header(cur_t *c, const char *h) {
    size_t n = strlen(h);
    if ((size_t)(c->end - c->p) < n || memcmp(c->p, h, n) != 0) return -1;
    c->p += n;
    if (c->p < c->end) {
        if (*c->p != '\n') return -1;
        c->p++;
    }
    return 0;
}

#define NEED(x) do { if (x) return KILN_E_PARSE; } while (0)
#define KV(key, v, n) NEED(take(&c, key, &v, &n))

/* After a successful parse the text is re-rendered; any difference means it was not canonical. */
#define CANON(TYPE, NAME)                                                                                   \
    do {                                                                                                    \
        char buf[KILN_MAX_STMT + 8];                                                                        \
        size_t bl = 0;                                                                                      \
        if (kiln_render_##NAME(s, buf, sizeof buf, &bl) != KILN_OK || bl != len || memcmp(buf, data, len)) \
            return KILN_E_PARSE;                                                                            \
    } while (0)

int kiln_parse_set(const uint8_t *data, size_t len, kiln_set_stmt_t *s) {
    if (prescan(data, len)) return KILN_E_PARSE;
    cur_t c = {(const char *)data, (const char *)data + len};
    const char *v;
    size_t n;
    memset(s, 0, sizeof *s);
    NEED(header(&c, "kiln/fleet-set/v1"));
    NEED(p_domain(&c, &s->d));
    KV("set-version", v, n);
    NEED(p_u32(v, n, &s->set_version));
    KV("threshold", v, n);
    uint32_t t;
    NEED(p_u32(v, n, &t) || t > 255);
    s->threshold = (uint8_t)t;
    while (c.p < c.end && (size_t)(c.end - c.p) >= 8 && memcmp(c.p, "member: ", 8) == 0) {
        if (s->n >= KILN_MAX_MEMBERS) return KILN_E_PARSE;
        KV("member", v, n);
        if (n != 42 + 1 + 64 || p_addr(v, 42, s->member_addr[s->n]) || v[42] != ' ' ||
            p_hex(v + 43, 64, s->member_key[s->n], 32))
            return KILN_E_PARSE;
        s->n++;
    }
    KV("beacon", v, n);
    NEED(p_hex(v, n, s->beacon, 32));
    KV("previous", v, n);
    NEED(p_hex(v, n, s->previous, 32));
    NEED(c.p != c.end);
    CANON(kiln_set_stmt_t, set);
    return KILN_OK;
}

/* allow_other_target lets kiln_accept_release report E_TARGET instead of E_PARSE. */
int kiln_parse_release_ex(const uint8_t *data, size_t len, kiln_release_stmt_t *s);
static int parse_release(const uint8_t *data, size_t len, kiln_release_stmt_t *s, int strict_target) {
    if (prescan(data, len)) return KILN_E_PARSE;
    cur_t c = {(const char *)data, (const char *)data + len};
    const char *v;
    size_t n;
    memset(s, 0, sizeof *s);
    NEED(header(&c, "kiln/release/v1"));
    NEED(p_domain(&c, &s->d));
    KV("set-version", v, n);
    NEED(p_u32(v, n, &s->set_version));
    KV("summary", v, n); /* checked after the other fields */
    const char *summary = v;
    size_t summary_len = n;
    KV("project", v, n);
    NEED(p_str(v, n, s->project, sizeof s->project));
    KV("version", v, n);
    NEED(p_str(v, n, s->version, sizeof s->version));
    KV("counter", v, n);
    NEED(p_u32(v, n, &s->counter));
    KV("target", v, n);
    NEED(p_str(v, n, s->target, sizeof s->target));
    KV("image-sha256", v, n);
    NEED(p_hex(v, n, s->image_sha256, 32));
    KV("image-size", v, n);
    NEED(p_u32(v, n, &s->image_size));
    KV("payload", v, n);
    if (n == 5 && memcmp(v, "plain", 5) == 0) s->sealed = 0;
    else if (n == 6 && memcmp(v, "sealed", 6) == 0) s->sealed = 1;
    else return KILN_E_PARSE;
    KV("payload-sha256", v, n);
    NEED(p_hex(v, n, s->payload_sha256, 32));
    KV("epoch", v, n);
    NEED(p_u32(v, n, &s->epoch));
    NEED(c.p != c.end);
    char want[256];
    int wl = snprintf(want, sizeof want, "approve %s %s (counter %u) for %s", s->project, s->version, (unsigned)s->counter,
                      s->d.name);
    NEED(wl < 0 || (size_t)wl != summary_len || memcmp(want, summary, summary_len) != 0);
    if (strict_target && strcmp(s->target, "esp32c3") != 0) return KILN_E_PARSE;
    kiln_release_stmt_t *sp = s;
    (void)sp;
    CANON(kiln_release_stmt_t, release);
    return KILN_OK;
}
int kiln_parse_release(const uint8_t *data, size_t len, kiln_release_stmt_t *s) { return parse_release(data, len, s, 1); }
int kiln_parse_release_ex(const uint8_t *data, size_t len, kiln_release_stmt_t *s) { return parse_release(data, len, s, 0); }

int kiln_parse_revoke(const uint8_t *data, size_t len, kiln_revoke_stmt_t *s) {
    if (prescan(data, len)) return KILN_E_PARSE;
    cur_t c = {(const char *)data, (const char *)data + len};
    const char *v;
    size_t n;
    memset(s, 0, sizeof *s);
    NEED(header(&c, "kiln/revoke/v1"));
    NEED(p_domain(&c, &s->d));
    KV("set-version", v, n);
    NEED(p_u32(v, n, &s->set_version));
    KV("counter", v, n);
    NEED(p_u32(v, n, &s->counter));
    KV("reason", v, n);
    NEED(p_str(v, n, s->reason, sizeof s->reason));
    NEED(c.p != c.end);
    CANON(kiln_revoke_stmt_t, revoke);
    return KILN_OK;
}

int kiln_parse_pause(const uint8_t *data, size_t len, kiln_pause_stmt_t *s) {
    if (prescan(data, len)) return KILN_E_PARSE;
    cur_t c = {(const char *)data, (const char *)data + len};
    const char *v;
    size_t n;
    memset(s, 0, sizeof *s);
    NEED(header(&c, "kiln/pause/v1"));
    NEED(p_domain(&c, &s->d));
    KV("set-version", v, n);
    NEED(p_u32(v, n, &s->set_version));
    KV("state", v, n);
    if (n == 6 && memcmp(v, "paused", 6) == 0) s->paused = 1;
    else if (n == 6 && memcmp(v, "active", 6) == 0) s->paused = 0;
    else return KILN_E_PARSE;
    KV("pause-seq", v, n);
    NEED(p_u32(v, n, &s->pause_seq));
    NEED(c.p != c.end);
    CANON(kiln_pause_stmt_t, pause);
    return KILN_OK;
}

int kiln_parse_enroll(const uint8_t *data, size_t len, kiln_enroll_stmt_t *s) {
    if (prescan(data, len)) return KILN_E_PARSE;
    cur_t c = {(const char *)data, (const char *)data + len};
    const char *v;
    size_t n;
    memset(s, 0, sizeof *s);
    NEED(header(&c, "kiln/device-enroll/v1"));
    NEED(p_domain(&c, &s->d));
    KV("set-version", v, n);
    NEED(p_u32(v, n, &s->set_version));
    KV("device", v, n);
    NEED(p_addr(v, n, s->device));
    KV("device-key", v, n);
    NEED(p_hex(v, n, s->device_key, 32));
    KV("kem-key", v, n);
    NEED(p_hex(v, n, s->kem_key, 32));
    KV("enroll-seq", v, n);
    NEED(p_u32(v, n, &s->enroll_seq));
    NEED(c.p != c.end);
    CANON(kiln_enroll_stmt_t, enroll);
    return KILN_OK;
}

int kiln_parse_remove(const uint8_t *data, size_t len, kiln_remove_stmt_t *s) {
    if (prescan(data, len)) return KILN_E_PARSE;
    cur_t c = {(const char *)data, (const char *)data + len};
    const char *v;
    size_t n;
    memset(s, 0, sizeof *s);
    NEED(header(&c, "kiln/device-remove/v1"));
    NEED(p_domain(&c, &s->d));
    KV("set-version", v, n);
    NEED(p_u32(v, n, &s->set_version));
    KV("device", v, n);
    NEED(p_addr(v, n, s->device));
    KV("new-epoch", v, n);
    NEED(p_u32(v, n, &s->new_epoch));
    NEED(c.p != c.end);
    CANON(kiln_remove_stmt_t, remove);
    return KILN_OK;
}

int kiln_parse_install(const uint8_t *data, size_t len, kiln_install_stmt_t *s) {
    if (prescan(data, len)) return KILN_E_PARSE;
    cur_t c = {(const char *)data, (const char *)data + len};
    const char *v;
    size_t n;
    memset(s, 0, sizeof *s);
    NEED(header(&c, "kiln/install/v1"));
    NEED(p_domain(&c, &s->d));
    KV("device", v, n);
    NEED(p_addr(v, n, s->device));
    KV("set-version", v, n);
    NEED(p_u32(v, n, &s->set_version));
    KV("counter", v, n);
    NEED(p_u32(v, n, &s->counter));
    KV("version", v, n);
    NEED(p_str(v, n, s->version, sizeof s->version));
    KV("image-sha256", v, n);
    NEED(p_hex(v, n, s->image_sha256, 32));
    KV("result", v, n);
    int found = 0;
    for (int i = 0; i < 4; i++)
        if (strlen(RESULT_NAMES[i]) == n && memcmp(RESULT_NAMES[i], v, n) == 0) {
            s->result = (kiln_result_t)i;
            found = 1;
        }
    NEED(!found);
    KV("code", v, n);
    found = 0;
    for (int i = 0; i < KILN_CODE_COUNT; i++)
        if (strlen(CODE_NAMES[i]) == n && memcmp(CODE_NAMES[i], v, n) == 0) {
            s->code = (kiln_code_t)i;
            found = 1;
        }
    NEED(!found);
    KV("boot-seq", v, n);
    NEED(p_u32(v, n, &s->boot_seq));
    NEED(c.p != c.end);
    CANON(kiln_install_stmt_t, install);
    return KILN_OK;
}

int kiln_parse_beacon(const uint8_t *data, size_t len, kiln_beacon_stmt_t *s) {
    if (prescan(data, len)) return KILN_E_PARSE;
    cur_t c = {(const char *)data, (const char *)data + len};
    const char *v;
    size_t n;
    unsigned long long x;
    memset(s, 0, sizeof *s);
    NEED(header(&c, "kiln/beacon/v1"));
    NEED(p_domain(&c, &s->d));
    KV("set-version", v, n);
    NEED(p_u32(v, n, &s->set_version));
    KV("beacon-seq", v, n);
    NEED(p_u64(v, n, 0xffffffffffffffffULL, &x));
    s->beacon_seq = x;
    KV("latest-counter", v, n);
    NEED(p_u32(v, n, &s->latest_counter));
    KV("revoked-sha256", v, n);
    NEED(p_hex(v, n, s->revoked_sha256, 32));
    KV("paused", v, n);
    if (n == 3 && memcmp(v, "yes", 3) == 0) s->paused = 1;
    else if (n == 2 && memcmp(v, "no", 2) == 0) s->paused = 0;
    else return KILN_E_PARSE;
    KV("epoch", v, n);
    NEED(p_u32(v, n, &s->epoch));
    KV("registry-block", v, n);
    NEED(p_u64(v, n, 0xffffffffffffffffULL, &x));
    s->registry_block = x;
    KV("issued", v, n);
    NEED(p_u64(v, n, 0xffffffffffffffffULL, &x));
    s->issued = x;
    KV("expires", v, n);
    NEED(p_u64(v, n, 0xffffffffffffffffULL, &x));
    s->expires = x;
    NEED(c.p != c.end);
    CANON(kiln_beacon_stmt_t, beacon);
    return KILN_OK;
}

const char *kiln_statement_type(const uint8_t *data, size_t len) {
    static const struct { const char *h, *t; } T[] = {
        {"kiln/fleet-set/v1", "fleet-set"}, {"kiln/release/v1", "release"}, {"kiln/revoke/v1", "revoke"},
        {"kiln/pause/v1", "pause"}, {"kiln/device-enroll/v1", "device-enroll"},
        {"kiln/device-remove/v1", "device-remove"}, {"kiln/install/v1", "install"}, {"kiln/beacon/v1", "beacon"}};
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        size_t hl = strlen(T[i].h);
        if (len >= hl && memcmp(data, T[i].h, hl) == 0 && (len == hl || data[hl] == '\n')) return T[i].t;
    }
    return NULL;
}

size_t kiln_signed_message(const char *chain, const uint8_t *data, size_t len, uint8_t *out, size_t cap) {
    static const char P[] = "qorechain-msg-v1|";
    size_t pl = sizeof P - 1, cl = strlen(chain);
    if (len < 1 || len > KILN_MAX_STMT || pl + cl + 1 + len > cap) return 0;
    memcpy(out, P, pl);
    memcpy(out + pl, chain, cl);
    out[pl + cl] = '|';
    memcpy(out + pl + cl + 1, data, len);
    return pl + cl + 1 + len;
}
