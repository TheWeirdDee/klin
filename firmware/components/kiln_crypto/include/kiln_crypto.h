/* SPDX-License-Identifier: Apache-2.0
 * Crypto glue: ML-DSA-87 through mldsa-native (pinned, FIPS 204 pure signing, empty context) and SHA-256. */
#ifndef KILN_CRYPTO_H
#define KILN_CRYPTO_H
#include "kiln_core.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KILN_SK_LEN 4896
#define KILN_SEED_LEN 32

/* Provider for kiln_core: SHA-256 and ML-DSA-87 verify. */
const kiln_crypto_t *kiln_crypto_default(void);

/* ML-DSA-87 verify with explicit signature length (a wrong length is simply invalid). 1 = valid. */
int kiln_mldsa87_verify(const uint8_t *sig, size_t siglen, const uint8_t *msg, size_t msglen, const uint8_t *pk);
/* Same with a context string (tests only: Kiln always signs with the empty context). */
int kiln_mldsa87_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *msg, size_t msglen,
                            const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
/* FIPS 204 ML-DSA.KeyGen_internal(seed). Returns 0 on success. */
int kiln_mldsa87_keypair(uint8_t pk[KILN_PK_LEN], uint8_t sk[KILN_SK_LEN], const uint8_t seed[KILN_SEED_LEN]);
/* Deterministic pure ML-DSA-87 signature with empty context (rnd = 32 zero bytes). Returns 0 on success. */
int kiln_mldsa87_sign(uint8_t sig[KILN_SIG_LEN], const uint8_t *msg, size_t msglen, const uint8_t sk[KILN_SK_LEN]);

void kiln_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

#ifdef __cplusplus
}
#endif
#endif
