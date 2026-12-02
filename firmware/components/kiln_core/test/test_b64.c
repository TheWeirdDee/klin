#include "testutil.h"
#include "kiln_b64.h"

int main(void) {
    uint8_t o[16];
    CHECK(kiln_b64_decode("", 0, o, 16) == 0, "empty");
    CHECK(kiln_b64_decode("Zg==", 4, o, 16) == 1 && o[0] == 'f', "f");
    CHECK(kiln_b64_decode("Zm8=", 4, o, 16) == 2 && !memcmp(o, "fo", 2), "fo");
    CHECK(kiln_b64_decode("Zm9v", 4, o, 16) == 3 && !memcmp(o, "foo", 3), "foo");
    CHECK(kiln_b64_decode("Zm9vYmFy", 8, o, 16) == 6 && !memcmp(o, "foobar", 6), "foobar");
    CHECK(kiln_b64_decode("+/8=", 4, o, 16) == 2 && o[0] == 0xfb && o[1] == 0xff, "alphabet");
    const char *bad[] = {"Zg=", "Zg", "Zg=a", "Z===", "Zh==", "Zm9=", "Zm9v!A==", "Zg==Zg==", "=g==", "Zm 8", "Zm9vYmF"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) CHECK(kiln_b64_decode(bad[i], strlen(bad[i]), o, 16) < 0, "rejects %s", bad[i]);
    CHECK(kiln_b64_decode("Zm9vYmFy", 8, o, 5) < 0, "output too small");
    SUMMARY("test_b64");
}
