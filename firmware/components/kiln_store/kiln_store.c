/* SPDX-License-Identifier: Apache-2.0 */
#include <stddef.h>
#include <string.h>

#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "kiln_store.h"

#define PART "kiln"
#define NS "kiln"
#define LAYOUT 1u /* bump when kiln_state_t changes */

static const char *TAG = "kiln";
static nvs_handle_t H;

#define SET_OFF offsetof(kiln_state_t, has_set)
#define SET_LEN (offsetof(kiln_state_t, beacon_seq) - SET_OFF)
#define FRESH_OFF offsetof(kiln_state_t, beacon_seq)
#define FRESH_LEN (offsetof(kiln_state_t, installed_counter) - FRESH_OFF)

esp_err_t kiln_store_init(void) {
    esp_err_t e = nvs_flash_init_partition(PART);
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase_partition(PART));
        e = nvs_flash_init_partition(PART);
    }
    if (e != ESP_OK) return e;
    return nvs_open_from_partition(PART, NS, NVS_READWRITE, &H);
}

esp_err_t kiln_store_load(kiln_state_t *st, int *have_set) {
    *have_set = 0;
    uint32_t layout = 0;
    if (nvs_get_u32(H, "layout", &layout) != ESP_OK || layout != LAYOUT) return ESP_OK; /* nothing (or incompatible) stored */
    size_t n = SET_LEN;
    if (nvs_get_blob(H, "set", (uint8_t *)st + SET_OFF, &n) == ESP_OK && n == SET_LEN && st->has_set) {
        *have_set = 1;
        n = FRESH_LEN;
        if (nvs_get_blob(H, "fresh", (uint8_t *)st + FRESH_OFF, &n) != ESP_OK || n != FRESH_LEN) {
            memset((uint8_t *)st + FRESH_OFF, 0, FRESH_LEN);
        }
        /* a beacon is only valid for the set version it was verified under */
        uint32_t fresh_set = 0;
        if (nvs_get_u32(H, "fresh_set", &fresh_set) != ESP_OK || fresh_set != st->set_version) st->has_beacon = 0;
    }
    uint32_t c = 0;
    if (nvs_get_u32(H, "counter", &c) == ESP_OK) st->installed_counter = c;
    return ESP_OK;
}

esp_err_t kiln_store_save_set(const kiln_state_t *st) {
    ESP_ERROR_CHECK_WITHOUT_ABORT(nvs_set_u32(H, "layout", LAYOUT));
    esp_err_t e = nvs_set_blob(H, "set", (const uint8_t *)st + SET_OFF, SET_LEN);
    if (e == ESP_OK) e = nvs_commit(H);
    if (e != ESP_OK) ESP_LOGE(TAG, "save set failed: %s", esp_err_to_name(e));
    return e;
}

esp_err_t kiln_store_save_fresh(const kiln_state_t *st) {
    esp_err_t e = nvs_set_blob(H, "fresh", (const uint8_t *)st + FRESH_OFF, FRESH_LEN);
    if (e == ESP_OK) e = nvs_set_u32(H, "fresh_set", st->set_version);
    if (e == ESP_OK) e = nvs_commit(H);
    return e;
}

esp_err_t kiln_store_save_counter(uint32_t counter) {
    esp_err_t e = nvs_set_u32(H, "counter", counter);
    if (e == ESP_OK) e = nvs_commit(H);
    return e;
}

esp_err_t kiln_store_get_pending(kiln_pending_t *p) {
    size_t n = sizeof *p;
    esp_err_t e = nvs_get_blob(H, "pending", p, &n);
    return (e == ESP_OK && n != sizeof *p) ? ESP_ERR_NVS_NOT_FOUND : e;
}
esp_err_t kiln_store_set_pending(const kiln_pending_t *p) {
    esp_err_t e = nvs_set_blob(H, "pending", p, sizeof *p);
    if (e == ESP_OK) e = nvs_commit(H);
    return e;
}
esp_err_t kiln_store_clear_pending(void) {
    esp_err_t e = nvs_erase_key(H, "pending");
    if (e == ESP_ERR_NVS_NOT_FOUND) e = ESP_OK;
    if (e == ESP_OK) e = nvs_commit(H);
    return e;
}

uint32_t kiln_store_next_boot_seq(void) {
    uint32_t b = 0;
    nvs_get_u32(H, "boot_seq", &b);
    b++;
    nvs_set_u32(H, "boot_seq", b);
    nvs_commit(H);
    return b;
}
