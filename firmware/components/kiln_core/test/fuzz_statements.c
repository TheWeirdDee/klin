/* SPDX-License-Identifier: Apache-2.0
 * libFuzzer harness (T-F60): every statement parser and the signed-message builder on arbitrary bytes.
 * A statement that parses must re-render to the identical bytes. Build and run: `make fuzz`. */
#include <stdint.h>
#include <string.h>

#include "kiln_core.h"

#define ROUNDTRIP(PARSE, RENDER, T)                                                              \
    do {                                                                                         \
        T v;                                                                                     \
        if (PARSE(data, size, &v) == KILN_OK) {                                                  \
            if (RENDER(&v, out, sizeof out, &ol) != KILN_OK || ol != size || memcmp(out, data, size)) \
                __builtin_trap();                                                                \
        }                                                                                        \
    } while (0)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char out[KILN_MAX_STMT + 8];
    size_t ol = 0;
    uint8_t msg[KILN_MSG_MAX];
    (void)kiln_statement_type(data, size);
    ROUNDTRIP(kiln_parse_set, kiln_render_set, kiln_set_stmt_t);
    ROUNDTRIP(kiln_parse_release, kiln_render_release, kiln_release_stmt_t);
    ROUNDTRIP(kiln_parse_revoke, kiln_render_revoke, kiln_revoke_stmt_t);
    ROUNDTRIP(kiln_parse_pause, kiln_render_pause, kiln_pause_stmt_t);
    ROUNDTRIP(kiln_parse_enroll, kiln_render_enroll, kiln_enroll_stmt_t);
    ROUNDTRIP(kiln_parse_remove, kiln_render_remove, kiln_remove_stmt_t);
    ROUNDTRIP(kiln_parse_install, kiln_render_install, kiln_install_stmt_t);
    ROUNDTRIP(kiln_parse_beacon, kiln_render_beacon, kiln_beacon_stmt_t);
    (void)kiln_signed_message("qorechain-diana", data, size, msg, sizeof msg);
    return 0;
}
