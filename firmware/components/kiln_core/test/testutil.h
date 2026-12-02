/* SPDX-License-Identifier: Apache-2.0 */
#ifndef TESTUTIL_H
#define TESTUTIL_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kiln_core.h"

static int t_pass = 0, t_fail = 0;
#define CHECK(cond, ...)                                                                   \
    do {                                                                                   \
        if (cond) t_pass++;                                                                \
        else { t_fail++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
    } while (0)
#define SUMMARY(name)                                                                      \
    do { printf("%s: %d passed, %d failed\n", name, t_pass, t_fail); return t_fail ? 1 : 0; } while (0)

static char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)n + 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) exit(2);
    b[n] = 0;
    fclose(f);
    if (len) *len = (size_t)n;
    return b;
}
static uint8_t *hex_alloc(const char *h, size_t hl, size_t *out_len) {
    uint8_t *b = malloc(hl / 2 + 1);
    if (kiln_hex_decode(h, hl, b, hl / 2) != 0) { fprintf(stderr, "bad hex\n"); exit(2); }
    if (out_len) *out_len = hl / 2;
    return b;
}
#endif
