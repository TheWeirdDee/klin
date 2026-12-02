/* SPDX-License-Identifier: Apache-2.0 - strict standard base64 (RFC 4648, padded) decoder. */
#ifndef KILN_B64_H
#define KILN_B64_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Decodes exactly `inlen` base64 characters into out. Returns the decoded length or -1 (bad character, bad padding, not
 * a multiple of 4, does not fit in cap). */
int kiln_b64_decode(const char *in, size_t inlen, uint8_t *out, size_t cap);
#ifdef __cplusplus
}
#endif
#endif
