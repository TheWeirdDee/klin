/* SPDX-License-Identifier: Apache-2.0
 * A/B update with streaming SHA-256. The boot partition is changed only by kiln_ota_activate, which the agent calls only
 * after the streamed hash matched the approved statement. An aborted or failed download is never booted. */
#ifndef KILN_OTA_H
#define KILN_OTA_H
#include <stdint.h>
#include <stddef.h>
#include "esp_err.h"
#include "esp_ota_ops.h"
#include "psa/crypto.h"

typedef struct {
    esp_ota_handle_t handle;
    const esp_partition_t *part;
    psa_hash_operation_t sha;
    size_t written;
    int open;
} kiln_ota_t;

esp_err_t kiln_ota_begin(kiln_ota_t *o, size_t image_size);
esp_err_t kiln_ota_write(kiln_ota_t *o, const uint8_t *data, size_t len);
esp_err_t kiln_ota_finish(kiln_ota_t *o, uint8_t sha256_out[32]); /* esp_ota_end: validates the image structure, does not boot it */
esp_err_t kiln_ota_activate(kiln_ota_t *o);
void kiln_ota_abort(kiln_ota_t *o);
/* SHA-256 of the first `size` bytes of the running partition (self-test). */
esp_err_t kiln_ota_running_sha256(size_t size, uint8_t out[32]);
const char *kiln_ota_slot_name(const esp_partition_t *p);
#endif
