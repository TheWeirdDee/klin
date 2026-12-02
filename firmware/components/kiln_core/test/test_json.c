#include "testutil.h"
#include "kiln_json.h"

static int parse(const char *s) { kj_tok t[64]; return kj_parse(s, strlen(s), t, 64); }

int main(void) {
    const char *doc = "{\"a\":[1,2,{\"x\":\"v\\nw\"}],\"b\":true,\"c\":null,\"d\":{},\"n\":18446744073709551615}";
    kj_tok t[64];
    int n = kj_parse(doc, strlen(doc), t, 64);
    CHECK(n > 0, "parses a document");
    int a = kj_get(doc, t, 0, "a");
    CHECK(a > 0 && t[a].type == KJ_ARR && t[a].size == 3, "array of three");
    int third = kj_at(t, a, 2);
    int x = kj_get(doc, t, third, "x");
    char out[16];
    CHECK(x > 0 && kj_unescape(doc, &t[x], out, sizeof out) == 3 && !strcmp(out, "v\nw"), "unescape \\n");
    CHECK(kj_get(doc, t, 0, "missing") == -1, "missing key");
    int b = kj_get(doc, t, 0, "b"), nn = kj_get(doc, t, 0, "n");
    unsigned long long u = 0;
    CHECK(t[b].type == KJ_BOOL && kj_u64(doc, &t[nn], &u) == 0 && u == 18446744073709551615ULL, "u64 max");
    CHECK(kj_get(doc, t, 0, "d") > 0 && t[kj_get(doc, t, 0, "d")].size == 0, "empty object");
    const char *bad[] = {"", "{", "{\"a\":}", "[1,]", "{\"a\":1,}", "[1 2]", "{\"a\" 1}", "\"abc", "01", "1.5", "-", "tru", "{\"a\":1} x",
                         "[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]", "\"\\u0041\"", "{\"a\":\"\xc3\xa9\"}", "[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65]"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) CHECK(parse(bad[i]) < 0, "rejects %zu: %s", i, bad[i]);
    kj_tok one;
    CHECK(kj_parse("{\"a\":1}", 7, &one, 1) < 0, "token overflow is an error");
    const char *esc = "\"a\\u0041\"";
    kj_tok e[2];
    int en = kj_parse(esc, strlen(esc), e, 2);
    CHECK(en < 0 || kj_unescape(esc, &e[0], out, sizeof out) < 0, "\\u escapes are rejected");
    SUMMARY("test_json");
}
