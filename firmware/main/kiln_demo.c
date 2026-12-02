/* SPDX-License-Identifier: Apache-2.0
 * kiln-demo-sensor: a temperature-sensor app whose reading is SIMULATED (labelled as such) plus the Kiln OTA agent. */
#include <math.h>
#include <stdio.h>

#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "psa/crypto.h"
#include "kiln_agent.h"
#include "kiln_net.h"
#include "kiln_store.h"

static const char *TAG = "demo";

static void sensor_task(void *arg) {
    (void)arg;
    const esp_app_desc_t *d = esp_app_get_description();
    for (;;) {
        double t = 21.0 + 2.5 * sin((double)esp_timer_get_time() / 6.0e7);
        ESP_LOGI(TAG, "%s %s: temperature %.1f C (simulated)", d->project_name, d->version, t);
        vTaskDelay(pdMS_TO_TICKS(30000));
    }
}

void app_main(void) {
    ESP_ERROR_CHECK(psa_crypto_init() == PSA_SUCCESS ? ESP_OK : ESP_FAIL);
    ESP_ERROR_CHECK(kiln_store_init());
    const esp_app_desc_t *d = esp_app_get_description();
    ESP_LOGI("kiln", "%s %s, ESP-IDF %s, time source: %s", d->project_name, d->version, d->idf_ver, kiln_time_source());
    kiln_agent_boot();
    xTaskCreate(sensor_task, "sensor", 4096, NULL, 3, NULL);
    /* ML-DSA-87 verification needs a large stack: a dedicated task with a fixed, measured size (see the stack high-water log) */
    xTaskCreate(kiln_agent_task, "kiln_verify", 65536, NULL, 5, NULL);
}
