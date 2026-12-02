/* SPDX-License-Identifier: Apache-2.0 */
#include "kiln_b64.h"

static int val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int kiln_b64_decode(const char *in, size_t inlen, uint8_t *out, size_t cap) {
    if (inlen == 0 || inlen % 4 != 0) return inlen == 0 ? 0 : -1;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i += 4) {
        int a = val(in[i]), b = val(in[i + 1]);
        int c = in[i + 2] == '=' ? -2 : val(in[i + 2]);
        int d = in[i + 3] == '=' ? -2 : val(in[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return -1;
        int last = (i + 4 == inlen);
        if ((c == -2 || d == -2) && !last) return -1;
        if (c == -2 && d != -2) return -1;
        size_t need = (c == -2) ? 1 : (d == -2) ? 2 : 3;
        if (o + need > cap) return -1;
        if (c == -2 && (b & 15)) return -1;              /* non-canonical trailing bits */
        if (c != -2 && d == -2 && (c & 3)) return -1;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        if (c != -2) out[o++] = (uint8_t)(((b & 15) << 4) | (c >> 2));
        if (c != -2 && d != -2) out[o++] = (uint8_t)(((c & 3) << 6) | d);
    }
    return (int)o;
}
