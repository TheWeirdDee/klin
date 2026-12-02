/* SPDX-License-Identifier: Apache-2.0
 * Persistent device state in the dedicated `kiln` NVS partition. The set (large) and the freshness data (small)
 * are separate blobs so a beacon update never rewrites the 20 KB of member keys; the counter is its own key and is
 * written only after the self-test passed. Each blob update is atomic (NVS), so a reset leaves old or new, never a mix. */
#ifndef KILN_STORE_H
#define KILN_STORE_H
#include <stdint.h>
#include "esp_err.h"
#include "kiln_core.h"

typedef struct {
    uint32_t counter;           /* counter of the approved image that was written to the inactive slot */
    uint32_t image_size;
    uint32_t set_version;
    uint8_t image_sha256[32];
    char version[33];
} kiln_pending_t;

esp_err_t kiln_store_init(void);
/* Loads whatever is stored into st (which must already be kiln_state_init-ed). Sets *have_set. */
esp_err_t kiln_store_load(kiln_state_t *st, int *have_set);
esp_err_t kiln_store_save_set(const kiln_state_t *st);
esp_err_t kiln_store_save_fresh(const kiln_state_t *st);
esp_err_t kiln_store_save_counter(uint32_t counter);
esp_err_t kiln_store_get_pending(kiln_pending_t *p);   /* ESP_ERR_NVS_NOT_FOUND if none */
esp_err_t kiln_store_set_pending(const kiln_pending_t *p);
esp_err_t kiln_store_clear_pending(void);
uint32_t kiln_store_next_boot_seq(void);               /* incremented and persisted on every call */
#endif
