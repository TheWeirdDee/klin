/* ML-DSA-87 and SHA-256 vectors: positive, negative, wrong context, wrong length, keygen and signing parity. */
#include "testutil.h"
#include "kiln_crypto.h"

static uint8_t SK[KILN_SK_LEN];

int main(void) {
    /* SHA-256 known answers (FIPS 180-4 examples) */
    uint8_t h[32];
    char hex[65];
    kiln_sha256((const uint8_t *)"abc", 3, h);
    kiln_hex_encode(h, 32, hex);
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256(abc)");
    kiln_sha256((const uint8_t *)"", 0, h);
    kiln_hex_encode(h, 32, hex);
    CHECK(!strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256(empty)");
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    kiln_sha256((const uint8_t *)two, strlen(two), h);
    kiln_hex_encode(h, 32, hex);
    CHECK(!strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "sha256(448-bit)");

    size_t n;
    char *v = read_file(VEC_DIR "mldsa87-v1.tsv", &n);
    int count = 0, valid_count = 0;
    for (char *line = strtok(v, "\n"); line; line = strtok(NULL, "\n")) {
        char *f[5];
        f[0] = line;
        for (int i = 1; i < 5; i++) { char *t = strchr(f[i - 1], '\t'); *t = 0; f[i] = t + 1; }
        int want = f[1][0] == '1';
        size_t pl, ml, sl;
        uint8_t *pk = hex_alloc(f[2], strlen(f[2]), &pl);
        uint8_t *msg = hex_alloc(f[3], strlen(f[3]), &ml);
        uint8_t *sig = hex_alloc(f[4], strlen(f[4]), &sl);
        CHECK(pl == KILN_PK_LEN, "%s: pk length", f[0]);
        int got = kiln_mldsa87_verify(sig, sl, msg, ml, pk);
        CHECK(got == want, "%s: verify=%d want %d", f[0], got, want);
        count++;
        valid_count += want;
        free(pk); free(msg); free(sig);
    }
    CHECK(count >= 20, "at least 20 ML-DSA-87 cases (%d)", count);
    CHECK(valid_count >= 5, "valid cases present (%d)", valid_count);
    free(v);

    /* keygen from seed and deterministic signing must equal QoreSign byte for byte */
    char *kg = read_file(VEC_DIR "mldsa87-keygen-v1.tsv", &n);
    int kc = 0;
    for (char *line = strtok(kg, "\n"); line; line = strtok(NULL, "\n")) {
        char *f[4];
        f[0] = line;
        for (int i = 1; i < 4; i++) { char *t = strchr(f[i - 1], '\t'); *t = 0; f[i] = t + 1; }
        size_t sl, pl, ml, gl;
        uint8_t *seed = hex_alloc(f[0], strlen(f[0]), &sl);
        uint8_t *pk = hex_alloc(f[1], strlen(f[1]), &pl);
        uint8_t *msg = hex_alloc(f[2], strlen(f[2]), &ml);
        uint8_t *sig = hex_alloc(f[3], strlen(f[3]), &gl);
        uint8_t mypk[KILN_PK_LEN], mysig[KILN_SIG_LEN];
        CHECK(kiln_mldsa87_keypair(mypk, SK, seed) == 0, "keypair");
        CHECK(memcmp(mypk, pk, KILN_PK_LEN) == 0, "keygen %d: public key equals QoreSign", kc);
        CHECK(kiln_mldsa87_sign(mysig, msg, ml, SK) == 0, "sign");
        CHECK(gl == KILN_SIG_LEN && memcmp(mysig, sig, KILN_SIG_LEN) == 0, "keygen %d: deterministic signature equals QoreSign", kc);
        CHECK(kiln_mldsa87_verify(mysig, KILN_SIG_LEN, msg, ml, mypk) == 1, "own signature verifies");
        CHECK(kiln_mldsa87_verify_ctx(mysig, KILN_SIG_LEN, msg, ml, (const uint8_t *)"kiln", 4, mypk) == 0,
              "signature does not verify under a non-empty context");
        free(seed); free(pk); free(msg); free(sig);
        kc++;
    }
    CHECK(kc >= 5, "keygen vectors (%d)", kc);
    free(kg);
    SUMMARY("test_crypto");
}
