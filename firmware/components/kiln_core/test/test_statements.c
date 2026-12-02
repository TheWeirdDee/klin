/* T-X02: the C renderer and parser reproduce every shared vector; every invalid vector is rejected. */
#include "testutil.h"

typedef int (*render_fn)(const void *, char *, size_t, size_t *);
typedef int (*parse_fn)(const uint8_t *, size_t, void *);

static union {
    kiln_set_stmt_t set; kiln_release_stmt_t rel; kiln_revoke_stmt_t rev; kiln_pause_stmt_t pause;
    kiln_enroll_stmt_t enr; kiln_remove_stmt_t rem; kiln_install_stmt_t inst; kiln_beacon_stmt_t bea;
} U;

static int do_parse(const char *type, const uint8_t *d, size_t n) {
    if (!strcmp(type, "fleet-set")) return kiln_parse_set(d, n, &U.set);
    if (!strcmp(type, "release")) return kiln_parse_release(d, n, &U.rel);
    if (!strcmp(type, "revoke")) return kiln_parse_revoke(d, n, &U.rev);
    if (!strcmp(type, "pause")) return kiln_parse_pause(d, n, &U.pause);
    if (!strcmp(type, "device-enroll")) return kiln_parse_enroll(d, n, &U.enr);
    if (!strcmp(type, "device-remove")) return kiln_parse_remove(d, n, &U.rem);
    if (!strcmp(type, "install")) return kiln_parse_install(d, n, &U.inst);
    if (!strcmp(type, "beacon")) return kiln_parse_beacon(d, n, &U.bea);
    return KILN_E_PARSE;
}
static int do_render(const char *type, char *out, size_t cap, size_t *len) {
    if (!strcmp(type, "fleet-set")) return kiln_render_set(&U.set, out, cap, len);
    if (!strcmp(type, "release")) return kiln_render_release(&U.rel, out, cap, len);
    if (!strcmp(type, "revoke")) return kiln_render_revoke(&U.rev, out, cap, len);
    if (!strcmp(type, "pause")) return kiln_render_pause(&U.pause, out, cap, len);
    if (!strcmp(type, "device-enroll")) return kiln_render_enroll(&U.enr, out, cap, len);
    if (!strcmp(type, "device-remove")) return kiln_render_remove(&U.rem, out, cap, len);
    if (!strcmp(type, "install")) return kiln_render_install(&U.inst, out, cap, len);
    return kiln_render_beacon(&U.bea, out, cap, len);
}

int main(void) {
    size_t n;
    char *valid = read_file(VEC_DIR "statements-v1.tsv", &n);
    int count = 0;
    for (char *line = strtok(valid, "\n"); line; line = strtok(NULL, "\n")) {
        char *id = line, *tab1 = strchr(line, '\t');
        *tab1 = 0;
        char *type = tab1 + 1, *tab2 = strchr(type, '\t');
        *tab2 = 0;
        char *hex = tab2 + 1;
        size_t dl;
        uint8_t *data = hex_alloc(hex, strlen(hex), &dl);
        const char *st = kiln_statement_type(data, dl);
        CHECK(st && !strcmp(st, type), "%s: statement type", id);
        CHECK(do_parse(type, data, dl) == KILN_OK, "%s: parse", id);
        char out[KILN_MAX_STMT + 8];
        size_t ol = 0;
        CHECK(do_render(type, out, sizeof out, &ol) == KILN_OK, "%s: render", id);
        CHECK(ol == dl && memcmp(out, data, dl) == 0, "%s: rendered bytes differ from vector", id);
        free(data);
        count++;
    }
    CHECK(count >= 40, "at least 40 valid vectors (%d)", count);
    free(valid);

    char *inv = read_file(VEC_DIR "statements-invalid-v1.tsv", &n);
    int icount = 0;
    for (char *line = strtok(inv, "\n"); line; line = strtok(NULL, "\n")) {
        char *id = line, *tab1 = strchr(line, '\t');
        *tab1 = 0;
        char *tab2 = strchr(tab1 + 1, '\t');
        char *hex = tab2 + 1;
        size_t dl;
        uint8_t *data = hex_alloc(hex, strlen(hex), &dl);
        const char *st = dl ? kiln_statement_type(data, dl) : NULL;
        int rejected = (st == NULL) || do_parse(st, data, dl) != KILN_OK;
        CHECK(rejected, "%s: invalid statement was accepted", id);
        free(data);
        icount++;
    }
    CHECK(icount >= 40, "at least 40 invalid vectors (%d)", icount);
    free(inv);

    /* boundary behaviour of the output buffer: a too-small buffer fails cleanly */
    kiln_pause_stmt_t p;
    memset(&p, 0, sizeof p);
    strcpy(p.d.chain, "qorechain-diana"); strcpy(p.d.name, "x"); p.set_version = 1; p.pause_seq = 1; p.paused = 1;
    char tiny[16];
    CHECK(kiln_render_pause(&p, tiny, sizeof tiny, NULL) == KILN_E_PARSE, "render into a tiny buffer fails");
    uint8_t m[KILN_MSG_MAX];
    CHECK(kiln_signed_message("qorechain-diana", (const uint8_t *)"abc", 3, m, sizeof m) == 17 + 15 + 1 + 3, "signed message length");
    CHECK(kiln_signed_message("qorechain-diana", (const uint8_t *)"abc", 3, m, 10) == 0, "signed message rejects small buffer");
    CHECK(kiln_signed_message("qorechain-diana", (const uint8_t *)"", 0, m, sizeof m) == 0, "signed message rejects empty data");
    SUMMARY("test_statements");
}
