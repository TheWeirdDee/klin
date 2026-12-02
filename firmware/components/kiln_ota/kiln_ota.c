/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>

#include "esp_log.h"
#include "esp_partition.h"

#include "kiln_ota.h"

static const char *TAG = "kiln";

esp_err_t kiln_ota_begin(kiln_ota_t *o, size_t image_size) {
    memset(o, 0, sizeof *o);
    o->part = esp_ota_get_next_update_partition(NULL);
    if (!o->part) return ESP_ERR_NOT_FOUND;
    esp_err_t e = esp_ota_begin(o->part, image_size, &o->handle);
    if (e != ESP_OK) return e;
    o->sha = psa_hash_operation_init();
    if (psa_hash_setup(&o->sha, PSA_ALG_SHA_256) != PSA_SUCCESS) { esp_ota_abort(o->handle); return ESP_FAIL; }
    o->open = 1;
    return ESP_OK;
}

esp_err_t kiln_ota_write(kiln_ota_t *o, const uint8_t *data, size_t len) {
    if (psa_hash_update(&o->sha, data, len) != PSA_SUCCESS) return ESP_FAIL;
    esp_err_t e = esp_ota_write(o->handle, data, len);
    if (e == ESP_OK) o->written += len;
    return e;
}

esp_err_t kiln_ota_finish(kiln_ota_t *o, uint8_t out[32]) {
    size_t hl = 0;
    if (psa_hash_finish(&o->sha, out, 32, &hl) != PSA_SUCCESS) { esp_ota_abort(o->handle); o->open = 0; return ESP_FAIL; }
    esp_err_t e = esp_ota_end(o->handle);
    o->open = 0;
    return e;
}

esp_err_t kiln_ota_activate(kiln_ota_t *o) { return esp_ota_set_boot_partition(o->part); }

void kiln_ota_abort(kiln_ota_t *o) {
    if (o->open) {
        esp_ota_abort(o->handle);
        psa_hash_abort(&o->sha);
        o->open = 0;
    }
}

const char *kiln_ota_slot_name(const esp_partition_t *p) { return p ? p->label : "?"; }

esp_err_t kiln_ota_running_sha256(size_t size, uint8_t out[32]) {
    const esp_partition_t *run = esp_ota_get_running_partition();
    if (!run || size > run->size) return ESP_ERR_INVALID_SIZE;
    psa_hash_operation_t c = psa_hash_operation_init();
    if (psa_hash_setup(&c, PSA_ALG_SHA_256) != PSA_SUCCESS) return ESP_FAIL;
    uint8_t buf[1024];
    for (size_t off = 0; off < size;) {
        size_t n = size - off < sizeof buf ? size - off : sizeof buf;
        esp_err_t e = esp_partition_read(run, off, buf, n);
        if (e != ESP_OK) { psa_hash_abort(&c); ESP_LOGE(TAG, "partition read failed"); return e; }
        if (psa_hash_update(&c, buf, n) != PSA_SUCCESS) { psa_hash_abort(&c); return ESP_FAIL; }
        off += n;
    }
    size_t hl = 0;
    return psa_hash_finish(&c, out, 32, &hl) == PSA_SUCCESS ? ESP_OK : ESP_FAIL;
}
