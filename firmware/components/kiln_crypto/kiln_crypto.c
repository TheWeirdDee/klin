/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#define MLD_CONFIG_FILE "kiln_mldsa_config.h"
#include "mldsa_native.c" /* monolithic build of the pinned mldsa-native; ML-DSA-87 only */
#include "mldsa_native.h"

#include "kiln_crypto.h"

#ifdef KILN_SHA256_PSA
#include "psa/crypto.h" /* mbedTLS 4 / TF-PSA-Crypto (ESP-IDF v6); psa_crypto_init() runs at boot */
void kiln_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    size_t l = 0;
    (void)psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32, &l);
}
#else
#include "sha256.h" /* B-Con/crypto-algorithms (public domain), host and WASM builds */
void kiln_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}
#endif

int kiln_mldsa87_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *msg, size_t msglen,
                            const uint8_t *ctx, size_t ctxlen, const uint8_t *pk) {
    if (siglen != KILN_SIG_LEN || ctxlen > 255) return 0;
    return mldsa87_verify(sig, msg, msglen, ctx, ctxlen, pk) == 0;
}

int kiln_mldsa87_verify(const uint8_t *sig, size_t siglen, const uint8_t *msg, size_t msglen, const uint8_t *pk) {
    return kiln_mldsa87_verify_ctx(sig, siglen, msg, msglen, NULL, 0, pk);
}

static int verify_adapter(const uint8_t sig[KILN_SIG_LEN], const uint8_t *msg, size_t msglen, const uint8_t pk[KILN_PK_LEN]) {
    return kiln_mldsa87_verify(sig, KILN_SIG_LEN, msg, msglen, pk);
}

#ifndef KILN_VERIFY_ONLY
int kiln_mldsa87_keypair(uint8_t pk[KILN_PK_LEN], uint8_t sk[KILN_SK_LEN], const uint8_t seed[KILN_SEED_LEN]) {
    return mldsa87_keypair_internal(pk, sk, seed);
}

int kiln_mldsa87_sign(uint8_t sig[KILN_SIG_LEN], const uint8_t *msg, size_t msglen, const uint8_t sk[KILN_SK_LEN]) {
    /* FIPS 204 pure ML-DSA with empty context: M' = 0x00 || 0x00 || M, deterministic variant rnd = 0^32. */
    static const uint8_t pre[2] = {0, 0};
    static const uint8_t rnd[32] = {0};
    return mldsa87_signature_internal(sig, msg, msglen, pre, 2, rnd, sk, 0);
}
#endif

const kiln_crypto_t *kiln_crypto_default(void) {
    static const kiln_crypto_t c = {kiln_sha256, verify_adapter};
    return &c;
}
