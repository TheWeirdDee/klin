/* SPDX-License-Identifier: Apache-2.0
 * kiln_core: portable C99 core shared by the ESP32-C3 firmware, host tests and the browser (WASM) device.
 * Statement rendering/parsing, quorum logic, maintainer-set transitions, beacon rules, refusal codes.
 * No heap allocation, no I/O. Crypto is supplied through kiln_crypto_t. See spec/STATEMENTS.md. */
#ifndef KILN_CORE_H
#define KILN_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KILN_MAX_MEMBERS 7
#define KILN_PK_LEN 2592
#define KILN_SIG_LEN 4627
#define KILN_MAX_STMT 4096
#define KILN_BEACON_TTL 21600u
#define KILN_MAX_REVOKED 64
#define KILN_MSG_MAX (KILN_MAX_STMT + 64)

/* Stable refusal codes. Order and numbering match the TypeScript CODES list and the registry's code index. */
typedef enum {
    KILN_OK = 0, KILN_E_PARSE, KILN_E_DOMAIN, KILN_E_TARGET, KILN_E_SET_VERSION, KILN_E_SET_CHAIN, KILN_E_GENESIS,
    KILN_E_BEACON_SIG, KILN_E_BEACON_REPLAY, KILN_E_BEACON_EXPIRED, KILN_E_PAUSED, KILN_E_ROLLBACK,
    KILN_E_NOT_LATEST, KILN_E_REVOKED, KILN_E_QUORUM, KILN_E_SIGNER, KILN_E_SEAL_NO_KEY, KILN_E_SIZE, KILN_E_HASH,
    KILN_E_NET, KILN_E_FLASH, KILN_E_SELFTEST, KILN_E_RECEIPT_INVALID, KILN_CODE_COUNT
} kiln_code_t;

const char *kiln_code_name(kiln_code_t c);

/* Crypto provider. mldsa87_verify returns 1 when valid (pure ML-DSA-87, empty context), 0 otherwise. */
typedef struct {
    void (*sha256)(const uint8_t *data, size_t len, uint8_t out[32]);
    int (*mldsa87_verify)(const uint8_t sig[KILN_SIG_LEN], const uint8_t *msg, size_t msglen,
                          const uint8_t pk[KILN_PK_LEN]);
} kiln_crypto_t;

/* ------------------------------------------------------------------ statements */

typedef struct {
    char chain[33];
    uint8_t registry[20];
    uint8_t fleet[8];
    char name[49];
} kiln_domain_t;

typedef struct {
    kiln_domain_t d;
    uint32_t set_version;
    uint8_t threshold;
    uint8_t n;
    uint8_t member_addr[KILN_MAX_MEMBERS][20];
    uint8_t member_key[KILN_MAX_MEMBERS][32];
    uint8_t beacon[32];
    uint8_t previous[32];
} kiln_set_stmt_t;

typedef struct {
    kiln_domain_t d;
    uint32_t set_version;
    char project[33];
    char version[33];
    uint32_t counter;
    char target[17];
    uint8_t image_sha256[32];
    uint32_t image_size;
    uint8_t sealed; /* 0 plain, 1 sealed */
    uint8_t payload_sha256[32];
    uint32_t epoch;
} kiln_release_stmt_t;

typedef struct { kiln_domain_t d; uint32_t set_version; uint32_t counter; char reason[121]; } kiln_revoke_stmt_t;
typedef struct { kiln_domain_t d; uint32_t set_version; uint8_t paused; uint32_t pause_seq; } kiln_pause_stmt_t;
typedef struct {
    kiln_domain_t d; uint32_t set_version; uint8_t device[20]; uint8_t device_key[32]; uint8_t kem_key[32];
    uint32_t enroll_seq;
} kiln_enroll_stmt_t;
typedef struct { kiln_domain_t d; uint32_t set_version; uint8_t device[20]; uint32_t new_epoch; } kiln_remove_stmt_t;

typedef enum { KILN_RES_INSTALLED = 0, KILN_RES_REFUSED, KILN_RES_ROLLED_BACK, KILN_RES_RUNNING_REVOKED } kiln_result_t;
typedef struct {
    kiln_domain_t d; uint8_t device[20]; uint32_t set_version; uint32_t counter; char version[33];
    uint8_t image_sha256[32]; kiln_result_t result; kiln_code_t code; uint32_t boot_seq;
} kiln_install_stmt_t;

typedef struct {
    kiln_domain_t d; uint32_t set_version; uint64_t beacon_seq; uint32_t latest_counter; uint8_t revoked_sha256[32];
    uint8_t paused; uint32_t epoch; uint64_t registry_block; uint64_t issued; uint64_t expires;
} kiln_beacon_stmt_t;

/* Render: returns KILN_OK or KILN_E_PARSE (invalid field values). `out` receives the canonical text (no NUL
 * counted in *len). Parse: strict; returns KILN_OK or KILN_E_PARSE. A parsed statement always re-renders to
 * the identical bytes. */
#define KILN_DECL(T, NAME)                                                                                  \
    int kiln_render_##NAME(const T *s, char *out, size_t cap, size_t *len);                                \
    int kiln_parse_##NAME(const uint8_t *data, size_t len, T *s)
KILN_DECL(kiln_set_stmt_t, set);
KILN_DECL(kiln_release_stmt_t, release);
KILN_DECL(kiln_revoke_stmt_t, revoke);
KILN_DECL(kiln_pause_stmt_t, pause);
KILN_DECL(kiln_enroll_stmt_t, enroll);
KILN_DECL(kiln_remove_stmt_t, remove);
KILN_DECL(kiln_install_stmt_t, install);
KILN_DECL(kiln_beacon_stmt_t, beacon);

/* Statement type from the first line: "fleet-set", "release", ... or NULL. */
const char *kiln_statement_type(const uint8_t *data, size_t len);

/* M = "qorechain-msg-v1|" + chain + "|" + data. Returns length or 0 if it does not fit. */
size_t kiln_signed_message(const char *chain, const uint8_t *data, size_t len, uint8_t *out, size_t cap);

/* ------------------------------------------------------------------ device state and checks */

typedef struct {
    uint8_t idx;
    const uint8_t *sig; /* KILN_SIG_LEN bytes */
} kiln_sig_t;

typedef struct {
    /* provisioned configuration */
    char chain[33];
    uint8_t registry[20];
    uint8_t fleet[8];
    uint8_t genesis_sha256[32];
    /* current maintainer set */
    int has_set;
    uint32_t set_version;
    char name[49];
    uint8_t threshold;
    uint8_t n;
    uint8_t member_addr[KILN_MAX_MEMBERS][20];
    uint8_t member_key_hash[KILN_MAX_MEMBERS][32];
    uint8_t member_pk[KILN_MAX_MEMBERS][KILN_PK_LEN];
    uint8_t beacon_key_hash[32];
    uint8_t beacon_pk[KILN_PK_LEN];
    uint8_t set_data_sha256[32];
    /* freshness */
    uint64_t beacon_seq;
    int has_beacon;
    uint32_t latest_counter;
    uint8_t paused;
    uint32_t epoch;
    uint64_t beacon_expires;
    uint32_t n_revoked;
    uint32_t revoked[KILN_MAX_REVOKED];
    /* anti-rollback */
    uint32_t installed_counter;
} kiln_state_t;

void kiln_state_init(kiln_state_t *st, const char *chain, const uint8_t registry[20], const uint8_t fleet[8],
                     const uint8_t genesis_sha256[32]);

/* Member public keys for a set (n entries of KILN_PK_LEN) and the beacon public key. */
typedef struct {
    const uint8_t *member_pk; /* n * KILN_PK_LEN contiguous */
    const uint8_t *beacon_pk; /* KILN_PK_LEN */
} kiln_keys_t;

/* Genesis: SHA-256(data) must equal the provisioned hash [E_GENESIS]; every member signs; key hashes match. */
kiln_code_t kiln_load_genesis(kiln_state_t *st, const kiln_crypto_t *c, const uint8_t *data, size_t len,
                              const kiln_keys_t *keys, const kiln_sig_t *sigs, size_t nsigs);

/* Set transition v -> v+1: previous = SHA-256(data of v), same chain/registry/fleet/name, >= threshold(v) old and
 * >= threshold(v+1) new distinct signers. Any failure leaves `st` unchanged [E_SET_CHAIN]. */
kiln_code_t kiln_apply_set_update(kiln_state_t *st, const kiln_crypto_t *c, const uint8_t *data, size_t len,
                                  const kiln_keys_t *keys, const kiln_sig_t *old_sigs, size_t n_old,
                                  const kiln_sig_t *new_sigs, size_t n_new);

/* Beacon: signed by the pinned beacon key, bound to the current set, seq strictly greater than stored,
 * revoked list hash matches. `now` is trusted unix time; 0 means unknown, which fails closed. */
kiln_code_t kiln_verify_beacon(kiln_state_t *st, const kiln_crypto_t *c, const uint8_t *data, size_t len,
                               const uint8_t *sig, const char *revoked_text, uint64_t now);

typedef struct {
    int (*has_epoch_key)(void *user, uint32_t epoch);
    void *user;
} kiln_accept_opts_t;

/* AcceptRelease in the order of spec section 14.7. On success *out holds the parsed statement. On refusal,
 * *have and *need (if non-NULL) carry the quorum count for E_QUORUM. */
kiln_code_t kiln_accept_release(const kiln_state_t *st, const kiln_crypto_t *c, const uint8_t *data, size_t len,
                                const kiln_sig_t *sigs, size_t nsigs, uint64_t now,
                                const kiln_accept_opts_t *opts, kiln_release_stmt_t *out, uint8_t *have,
                                uint8_t *need);

/* After the download: size and hash checks against the statement. */
kiln_code_t kiln_check_download(const kiln_release_stmt_t *r, uint32_t payload_size, const uint8_t payload_sha256[32]);

/* True if `counter` is in the revoked list of the last accepted beacon. */
int kiln_is_revoked(const kiln_state_t *st, uint32_t counter);

/* Records a completed install (call only after the self-test passed). */
void kiln_mark_installed(kiln_state_t *st, uint32_t counter);

/* JSON snapshot for the browser virtual device. Returns length or 0 if it does not fit. */
size_t kiln_state_json(const kiln_state_t *st, char *out, size_t cap);

/* Hex helpers. */
int kiln_hex_decode(const char *hex, size_t hexlen, uint8_t *out, size_t outlen);
void kiln_hex_encode(const uint8_t *in, size_t len, char *out);

#ifdef __cplusplus
}
#endif
#endif
