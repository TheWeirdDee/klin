/* SPDX-License-Identifier: Apache-2.0
 * Minimal strict JSON tokenizer for the device API responses. No allocation, bounded token count, bounded depth.
 * String tokens keep their raw (escaped) text; kj_unescape decodes \n \t \" \\ \/ and rejects everything else. */
#ifndef KILN_JSON_H
#define KILN_JSON_H
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { KJ_OBJ = 1, KJ_ARR, KJ_STR, KJ_NUM, KJ_BOOL, KJ_NULL } kj_type;
typedef struct {
    kj_type type;
    int start, end; /* byte range of the value (strings: inside the quotes) */
    int size;       /* objects: number of keys; arrays: number of elements */
    int next;       /* index of the next token that is not inside this one (subtree end) */
} kj_tok;

#define KJ_MAX_DEPTH 12

/* Returns the number of tokens (>= 1) or -1 on any syntax error, overflow, trailing data or invalid UTF-8-free input. */
int kj_parse(const char *js, size_t len, kj_tok *toks, int max);
/* Index of the value token of `key` in object token `obj`, or -1. */
int kj_get(const char *js, const kj_tok *toks, int obj, const char *key);
/* Index of the i-th element of array token `arr`, or -1. */
int kj_at(const kj_tok *toks, int arr, int i);
/* Decodes a string token into out (NUL-terminated). Returns length or -1 (bad escape or does not fit). */
int kj_unescape(const char *js, const kj_tok *t, char *out, size_t cap);
/* Parses a non-negative integer token. Returns 0 on success. */
int kj_u64(const char *js, const kj_tok *t, unsigned long long *out);

#ifdef __cplusplus
}
#endif
#endif
