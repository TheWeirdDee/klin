/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#include "kiln_json.h"

typedef struct {
    const char *js;
    size_t len, pos;
    kj_tok *toks;
    int max, n;
} P;

static void ws(P *p) {
    while (p->pos < p->len && (p->js[p->pos] == ' ' || p->js[p->pos] == '\n' || p->js[p->pos] == '\t' || p->js[p->pos] == '\r')) p->pos++;
}

static int new_tok(P *p, kj_type t, int s, int e) {
    if (p->n >= p->max) return -1;
    kj_tok *k = &p->toks[p->n];
    k->type = t; k->start = s; k->end = e; k->size = 0; k->next = p->n + 1;
    return p->n++;
}

static int value(P *p, int depth);

static int str(P *p) {
    if (p->pos >= p->len || p->js[p->pos] != '"') return -1;
    size_t s = ++p->pos;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->js[p->pos];
        if (c == '"') {
            int t = new_tok(p, KJ_STR, (int)s, (int)p->pos);
            p->pos++;
            return t;
        }
        if (c < 0x20 || c > 0x7e) return -1; /* ASCII only */
        if (c == '\\') {
            p->pos++;
            if (p->pos >= p->len) return -1;
            char e = p->js[p->pos];
            if (e != 'n' && e != 't' && e != '"' && e != '\\' && e != '/') return -1; /* only the escapes kj_unescape decodes */
        }
        p->pos++;
    }
    return -1;
}

static int value(P *p, int depth) {
    if (depth > KJ_MAX_DEPTH) return -1;
    ws(p);
    if (p->pos >= p->len) return -1;
    char c = p->js[p->pos];
    if (c == '"') return str(p);
    if (c == '{') {
        int t = new_tok(p, KJ_OBJ, (int)p->pos, 0);
        if (t < 0) return -1;
        p->pos++;
        ws(p);
        if (p->pos < p->len && p->js[p->pos] == '}') { p->pos++; p->toks[t].end = (int)p->pos; p->toks[t].next = p->n; return t; }
        for (;;) {
            ws(p);
            if (str(p) < 0) return -1;
            ws(p);
            if (p->pos >= p->len || p->js[p->pos] != ':') return -1;
            p->pos++;
            if (value(p, depth + 1) < 0) return -1;
            p->toks[t].size++;
            ws(p);
            if (p->pos >= p->len) return -1;
            if (p->js[p->pos] == ',') { p->pos++; continue; }
            if (p->js[p->pos] == '}') { p->pos++; break; }
            return -1;
        }
        p->toks[t].end = (int)p->pos;
        p->toks[t].next = p->n;
        return t;
    }
    if (c == '[') {
        int t = new_tok(p, KJ_ARR, (int)p->pos, 0);
        if (t < 0) return -1;
        p->pos++;
        ws(p);
        if (p->pos < p->len && p->js[p->pos] == ']') { p->pos++; p->toks[t].end = (int)p->pos; p->toks[t].next = p->n; return t; }
        for (;;) {
            if (value(p, depth + 1) < 0) return -1;
            p->toks[t].size++;
            ws(p);
            if (p->pos >= p->len) return -1;
            if (p->js[p->pos] == ',') { p->pos++; continue; }
            if (p->js[p->pos] == ']') { p->pos++; break; }
            return -1;
        }
        p->toks[t].end = (int)p->pos;
        p->toks[t].next = p->n;
        return t;
    }
    size_t s = p->pos;
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (c == '-') p->pos++;
        size_t d = p->pos;
        while (p->pos < p->len && p->js[p->pos] >= '0' && p->js[p->pos] <= '9') p->pos++;
        if (p->pos == d) return -1;
        if (p->js[d] == '0' && p->pos - d > 1) return -1;
        if (p->pos < p->len && (p->js[p->pos] == '.' || p->js[p->pos] == 'e' || p->js[p->pos] == 'E')) return -1; /* integers only */
        return new_tok(p, KJ_NUM, (int)s, (int)p->pos);
    }
    if (p->len - p->pos >= 4 && !memcmp(p->js + p->pos, "true", 4)) { p->pos += 4; return new_tok(p, KJ_BOOL, (int)s, (int)p->pos); }
    if (p->len - p->pos >= 5 && !memcmp(p->js + p->pos, "false", 5)) { p->pos += 5; return new_tok(p, KJ_BOOL, (int)s, (int)p->pos); }
    if (p->len - p->pos >= 4 && !memcmp(p->js + p->pos, "null", 4)) { p->pos += 4; return new_tok(p, KJ_NULL, (int)s, (int)p->pos); }
    return -1;
}

int kj_parse(const char *js, size_t len, kj_tok *toks, int max) {
    P p = {js, len, 0, toks, max, 0};
    if (value(&p, 0) < 0) return -1;
    ws(&p);
    if (p.pos != p.len) return -1;
    return p.n;
}

int kj_get(const char *js, const kj_tok *toks, int obj, const char *key) {
    if (obj < 0 || toks[obj].type != KJ_OBJ) return -1;
    size_t kl = strlen(key);
    int i = obj + 1;
    for (int k = 0; k < toks[obj].size; k++) {
        const kj_tok *kt = &toks[i];
        int v = i + 1;
        if (kt->type == KJ_STR && (size_t)(kt->end - kt->start) == kl && !memcmp(js + kt->start, key, kl)) return v;
        i = toks[v].next;
    }
    return -1;
}

int kj_at(const kj_tok *toks, int arr, int i) {
    if (arr < 0 || toks[arr].type != KJ_ARR || i < 0 || i >= toks[arr].size) return -1;
    int idx = arr + 1;
    for (int k = 0; k < i; k++) idx = toks[idx].next;
    return idx;
}

int kj_unescape(const char *js, const kj_tok *t, char *out, size_t cap) {
    if (t->type != KJ_STR) return -1;
    size_t o = 0;
    for (int i = t->start; i < t->end; i++) {
        char c = js[i];
        if (c == '\\') {
            if (++i >= t->end) return -1;
            switch (js[i]) {
                case 'n': c = '\n'; break;
                case 't': c = '\t'; break;
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                case '/': c = '/'; break;
                default: return -1;
            }
        }
        if (o + 1 >= cap) return -1;
        out[o++] = c;
    }
    out[o] = 0;
    return (int)o;
}

int kj_u64(const char *js, const kj_tok *t, unsigned long long *out) {
    if (t->type != KJ_NUM || t->end == t->start || js[t->start] == '-') return -1;
    unsigned long long x = 0;
    for (int i = t->start; i < t->end; i++) {
        unsigned d = (unsigned)(js[i] - '0');
        if (x > (0xffffffffffffffffULL - d) / 10) return -1;
        x = x * 10 + d;
    }
    *out = x;
    return 0;
}
