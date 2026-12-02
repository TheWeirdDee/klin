/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "esp_event.h"
#include "esp_eth.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_netif_sntp.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "sdkconfig.h"

#include "kiln_net.h"

static const char *TAG = "kiln";
static EventGroupHandle_t EG;
#define GOT_IP BIT0

static void on_ip(void *arg, esp_event_base_t base, int32_t id, void *data) {
    (void)arg; (void)base; (void)id;
    ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
    ESP_LOGI(TAG, "network up, ip " IPSTR, IP2STR(&e->ip_info.ip));
    xEventGroupSetBits(EG, GOT_IP);
}

esp_err_t kiln_net_start(int timeout_ms) {
    EG = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, on_ip, NULL));
#if CONFIG_KILN_NET_ETH
    esp_netif_config_t ncfg = ESP_NETIF_DEFAULT_ETH();
    esp_netif_t *netif = esp_netif_new(&ncfg);
    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.phy_addr = 1;
    phy_cfg.reset_gpio_num = -1;
    esp_eth_mac_t *mac = esp_eth_mac_new_openeth(&mac_cfg);
    esp_eth_phy_t *phy = esp_eth_phy_new_generic(&phy_cfg);
    esp_eth_config_t cfg = ETH_DEFAULT_CONFIG(mac, phy);
    esp_eth_handle_t h = NULL;
    ESP_ERROR_CHECK(esp_eth_driver_install(&cfg, &h));
    ESP_ERROR_CHECK(esp_netif_attach(netif, esp_eth_new_netif_glue(h)));
    ESP_ERROR_CHECK(esp_eth_start(h));
#else
#error "Wi-Fi bring-up lives in the hardware build profile (sdkconfig.defaults.hw); this tree ships the QEMU Ethernet path"
#endif
    EventBits_t b = xEventGroupWaitBits(EG, GOT_IP, pdFALSE, pdTRUE, pdMS_TO_TICKS(timeout_ms));
    return (b & GOT_IP) ? ESP_OK : ESP_ERR_TIMEOUT;
}

int kiln_http_get(const char *url, uint8_t **body, size_t *len, size_t max) {
    esp_http_client_config_t cfg = {.url = url, .timeout_ms = 15000, .buffer_size = 2048, .disable_auto_redirect = true};
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (!c) return -1;
    int status = -1;
    uint8_t *buf = NULL;
    size_t n = 0, cap = 8192;
    if (esp_http_client_open(c, 0) != ESP_OK) goto out;
    int64_t cl = esp_http_client_fetch_headers(c);
    status = esp_http_client_get_status_code(c);
    if (cl > 0 && (size_t)cl > max) { status = -1; goto out; }
    if (cl > 0) cap = (size_t)cl + 1;
    buf = malloc(cap);
    if (!buf) { status = -1; goto out; }
    for (;;) {
        if (n + 1 >= cap) {
            if (cap >= max + 1) { status = -1; goto out; }
            size_t nc = cap * 2 > max + 1 ? max + 1 : cap * 2;
            uint8_t *nb = realloc(buf, nc);
            if (!nb) { status = -1; goto out; }
            buf = nb; cap = nc;
        }
        int r = esp_http_client_read(c, (char *)buf + n, (int)(cap - n - 1));
        if (r < 0) { status = -1; goto out; }
        if (r == 0) break;
        n += (size_t)r;
    }
    buf[n] = 0;
    *body = buf; *len = n;
    buf = NULL;
out:
    free(buf);
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
    return status;
}

int kiln_http_post_json(const char *url, const char *body, size_t len) {
    esp_http_client_config_t cfg = {.url = url, .method = HTTP_METHOD_POST, .timeout_ms = 15000};
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (!c) return -1;
    esp_http_client_set_header(c, "content-type", "application/json");
    esp_http_client_set_post_field(c, body, (int)len);
    int status = esp_http_client_perform(c) == ESP_OK ? esp_http_client_get_status_code(c) : -1;
    esp_http_client_cleanup(c);
    return status;
}

int kiln_http_download(const char *url, size_t offset, kiln_chunk_cb cb, void *ctx, size_t *total) {
    esp_http_client_config_t cfg = {.url = url, .timeout_ms = 20000, .buffer_size = 2048, .disable_auto_redirect = true};
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (!c) return -1;
    char range[40];
    if (offset) { snprintf(range, sizeof range, "bytes=%u-", (unsigned)offset); esp_http_client_set_header(c, "Range", range); }
    int status = -1;
    uint8_t *chunk = malloc(2048);
    if (!chunk || esp_http_client_open(c, 0) != ESP_OK) goto out;
    esp_http_client_fetch_headers(c);
    status = esp_http_client_get_status_code(c);
    if (!(status == 200 || status == 206) || (offset && status != 206)) goto out;
    if (total) {
        char *cr = NULL;
        if (status == 206 && esp_http_client_get_header(c, "Content-Range", &cr) == ESP_OK && cr) {
            const char *sl = strchr(cr, '/');
            if (sl) *total = (size_t)strtoul(sl + 1, NULL, 10);
        } else {
            *total = offset + (size_t)(esp_http_client_get_content_length(c) > 0 ? esp_http_client_get_content_length(c) : 0);
        }
    }
    for (;;) {
        int r = esp_http_client_read(c, (char *)chunk, 2048);
        if (r < 0) { status = -1; break; }
        if (r == 0) break;
        if (cb(chunk, (size_t)r, ctx)) { status = -2; break; }
    }
out:
    free(chunk);
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
    return status;
}

#if CONFIG_KILN_TIME_BUILD
const char *kiln_time_source(void) { return "build-time (emulated)"; }
uint64_t kiln_time_now(void) { return (uint64_t)CONFIG_KILN_BUILD_UNIX_TIME + (uint64_t)(esp_timer_get_time() / 1000000); }
#else
static int sntp_started;
const char *kiln_time_source(void) { return "SNTP"; }
uint64_t kiln_time_now(void) {
    if (!sntp_started) {
        esp_sntp_config_t c = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
        if (esp_netif_sntp_init(&c) != ESP_OK) return 0;
        sntp_started = 1;
    }
    if (esp_netif_sntp_sync_wait(pdMS_TO_TICKS(10000)) != ESP_OK) return 0; /* unknown time fails closed */
    time_t t;
    time(&t);
    return t > 1700000000 ? (uint64_t)t : 0;
}
#endif
