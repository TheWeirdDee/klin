/* SPDX-License-Identifier: Apache-2.0 - libFuzzer harness for the device-response JSON tokenizer (T-F60). */
#include <stdint.h>
#include <string.h>
#include "kiln_json.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    kj_tok t[128];
    int n = kj_parse((const char *)data, size, t, 128);
    if (n > 0) {
        char out[256];
        for (int i = 0; i < n; i++) {
            if (t[i].type == KJ_STR) (void)kj_unescape((const char *)data, &t[i], out, sizeof out);
            if (t[i].start < 0 || t[i].end < t[i].start || (size_t)t[i].end > size || t[i].next > n) __builtin_trap();
        }
        (void)kj_get((const char *)data, t, 0, "offer");
    }
    return 0;
}
