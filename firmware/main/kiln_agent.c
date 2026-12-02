/* SPDX-License-Identifier: Apache-2.0
 * Kiln OTA agent: verifies maintainer sets, beacons and releases itself (kiln_core + ML-DSA-87) and refuses to write a
 * single byte to the update partition unless the quorum checks out. The service, the network and the chain RPC are untrusted. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include "kiln_agent.h"
#include "kiln_b64.h"
#include "kiln_core.h"
#include "kiln_crypto.h"
#include "kiln_json.h"
#include "kiln_net.h"
#include "kiln_ota.h"
#include "kiln_store.h"

static const char *TAG = "kiln";
static kiln_state_t ST;
static char FLEET_HEX[17], DEVICE_HEX[43];
#define MAX_BODY (192 * 1024)
#define MAX_TOKS 1024

/* ---------------------------------------------------------------- helpers */
static int b64_tok(const char *js, const kj_tok *t, uint8_t *out, size_t cap, size_t *len) {
    if (t->type != KJ_STR) return -1;
    int n = kiln_b64_decode(js + t->start, (size_t)(t->end - t->start), out, cap);
    if (n < 0) return -1;
    *len = (size_t)n;
    return 0;
}

/* [{"idx":n,"sig":"b64"}, ...] -> kiln_sig_t array backed by *buf (allocated here, caller frees) */
static int sig_array(const char *js, const kj_tok *tk, int arr, kiln_sig_t *out, uint8_t **buf) {
    *buf = NULL;
    if (arr < 0) return 0;
    if (tk[arr].type != KJ_ARR || tk[arr].size > KILN_MAX_MEMBERS) return -1;
    int n = tk[arr].size;
    if (n == 0) return 0;
    *buf = malloc((size_t)n * KILN_SIG_LEN);
    if (!*buf) return -1;
    for (int i = 0; i < n; i++) {
        int e = kj_at(tk, arr, i);
        int ti = kj_get(js, tk, e, "idx"), ts = kj_get(js, tk, e, "sig");
        unsigned long long idx;
        size_t l;
        if (ti < 0 || ts < 0 || kj_u64(js, &tk[ti], &idx) || idx > 255 || b64_tok(js, &tk[ts], *buf + (size_t)i * KILN_SIG_LEN, KILN_SIG_LEN, &l) || l != KILN_SIG_LEN) return -1;
        out[i].idx = (uint8_t)idx;
        out[i].sig = *buf + (size_t)i * KILN_SIG_LEN;
    }
    return n;
}

/* members:[{"idx":n,"pubkey":"b64"}] (idx in order) + beaconPubkey -> flat key buffers */
static int key_arrays(const char *js, const kj_tok *tk, int entry, uint8_t **pks, uint8_t **bpk, int *n_out) {
    *pks = NULL; *bpk = NULL;
    int ma = kj_get(js, tk, entry, "members"), bp = kj_get(js, tk, entry, "beaconPubkey");
    if (ma < 0 || bp < 0 || tk[ma].type != KJ_ARR || tk[ma].size < 2 || tk[ma].size > KILN_MAX_MEMBERS) return -1;
    int n = tk[ma].size;
    *pks = malloc((size_t)n * KILN_PK_LEN);
    *bpk = malloc(KILN_PK_LEN);
    if (!*pks || !*bpk) return -1;
    size_t l;
    for (int i = 0; i < n; i++) {
        int m = kj_at(tk, ma, i);
        int ti = kj_get(js, tk, m, "idx"), tp = kj_get(js, tk, m, "pubkey");
        unsigned long long idx;
        if (ti < 0 || tp < 0 || kj_u64(js, &tk[ti], &idx) || idx != (unsigned long long)i || b64_tok(js, &tk[tp], *pks + (size_t)i * KILN_PK_LEN, KILN_PK_LEN, &l) || l != KILN_PK_LEN) return -1;
    }
    if (b64_tok(js, &tk[bp], *bpk, KILN_PK_LEN, &l) || l != KILN_PK_LEN) return -1;
    *n_out = n;
    return 0;
}

static void log_state(void) {
    const esp_app_desc_t *d = esp_app_get_description();
    ESP_LOGI(TAG, "fleet=%s set=v%" PRIu32 " quorum=%u/%u running=%s counter=%" PRIu32, ST.name, ST.set_version, ST.threshold, ST.n, d->version, ST.installed_counter);
}

static void derive_ids(void) {
    uint8_t mac[6], h[32];
    esp_read_mac(mac, ESP_MAC_ETH);
    uint8_t in[32] = "kiln/unenrolled/v1";
    memcpy(in + 18, mac, 6);
    kiln_sha256(in, 24, h);
    snprintf(DEVICE_HEX, sizeof DEVICE_HEX, "0x");
    kiln_hex_encode(h, 20, DEVICE_HEX + 2);
    snprintf(FLEET_HEX, sizeof FLEET_HEX, "%s", CONFIG_KILN_FLEET_ID);
}

/* ---------------------------------------------------------------- genesis */
static int load_genesis(void) {
    char url[200];
    snprintf(url, sizeof url, "%s/v1/fleets/%s/genesis", CONFIG_KILN_SERVICE_URL, FLEET_HEX);
    uint8_t *body = NULL;
    size_t blen = 0;
    int st = kiln_http_get(url, &body, &blen, MAX_BODY);
    if (st != 200) { ESP_LOGW(TAG, "genesis fetch failed (http %d); the device keeps waiting, it trusts nothing yet", st); free(body); return -1; }
    kj_tok *tk = malloc(sizeof(kj_tok) * MAX_TOKS);
    char *data = malloc(KILN_MAX_STMT + 1);
    uint8_t *pks = NULL, *bpk = NULL, *sigbuf = NULL;
    kiln_sig_t sigs[KILN_MAX_MEMBERS];
    int ok = -1, n = 0;
    const char *js = (const char *)body;
    if (!tk || !data) goto out;
    int nt = kj_parse(js, blen, tk, MAX_TOKS);
    if (nt < 1) goto out;
    int td = kj_get(js, tk, 0, "data");
    if (td < 0 || kj_unescape(js, &tk[td], data, KILN_MAX_STMT + 1) < 0) goto out;
    if (key_arrays(js, tk, 0, &pks, &bpk, &n)) goto out;
    int ns = sig_array(js, tk, kj_get(js, tk, 0, "sigs"), sigs, &sigbuf);
    if (ns < 0) goto out;
    kiln_keys_t keys = {pks, bpk};
    kiln_code_t r = kiln_load_genesis(&ST, kiln_crypto_default(), (const uint8_t *)data, strlen(data), &keys, sigs, (size_t)ns);
    if (r != KILN_OK) { ESP_LOGE(TAG, "REFUSED %s — genesis set does not match the provisioned hash", kiln_code_name(r)); goto out; }
    kiln_store_save_set(&ST);
    ESP_LOGI(TAG, "genesis set v1 accepted: %u maintainers, quorum %u (matches the provisioned SHA-256)", ST.n, ST.threshold);
    ok = 0;
out:
    free(tk); free(data); free(pks); free(bpk); free(sigbuf); free(body);
    return ok;
}

/* ---------------------------------------------------------------- download + install */
typedef struct { kiln_ota_t ota; size_t size; int failed; } dl_t;
static int on_chunk(const uint8_t *d, size_t l, void *ctx) {
    dl_t *dl = ctx;
    if (dl->ota.written + l > dl->size) { dl->failed = 1; return 1; }
    if (kiln_ota_write(&dl->ota, d, l) != ESP_OK) { dl->failed = 2; return 1; }
    return 0;
}

static void install(const kiln_release_stmt_t *r, const char *url, uint32_t payload_size) {
    if (r->sealed) { ESP_LOGW(TAG, "REFUSED E_SEAL_NO_KEY — sealed payloads need the epoch key"); return; }
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    if (!next || payload_size > next->size || payload_size == 0) { ESP_LOGW(TAG, "REFUSED E_SIZE size=%" PRIu32 " — no bytes written", payload_size); return; }
    dl_t dl = {.size = payload_size};
    if (kiln_ota_begin(&dl.ota, payload_size) != ESP_OK) { ESP_LOGE(TAG, "REFUSED E_FLASH — cannot open the update partition"); return; }
    int64_t t0 = esp_timer_get_time();
    int status = -1;
    for (int attempt = 0; attempt < 5 && dl.ota.written < payload_size; attempt++) {
        size_t total = 0;
        status = kiln_http_download(url, dl.ota.written, on_chunk, &dl, &total); /* resumes with a Range request after an interruption */
        if (dl.failed) break;
        if (status < 0 && dl.ota.written < payload_size) { ESP_LOGW(TAG, "download interrupted at %u/%u, resuming", (unsigned)dl.ota.written, (unsigned)payload_size); vTaskDelay(pdMS_TO_TICKS(500)); }
    }
    ESP_LOGI(TAG, "download %u/%u bytes (%lld ms, emulated)", (unsigned)dl.ota.written, (unsigned)payload_size, (long long)((esp_timer_get_time() - t0) / 1000));
    if (dl.failed || dl.ota.written != payload_size) {
        kiln_ota_abort(&dl.ota);
        ESP_LOGW(TAG, "REFUSED E_NET — download incomplete (%s); the partition is left unbootable", dl.failed == 1 ? "more data than approved" : "interrupted");
        return;
    }
    uint8_t sha[32];
    esp_err_t e = kiln_ota_finish(&dl.ota, sha);
    kiln_code_t chk = kiln_check_download(r, (uint32_t)dl.ota.written, sha);
    if (chk != KILN_OK) { ESP_LOGW(TAG, "REFUSED %s — image does not match the approved release; not booted", kiln_code_name(chk)); return; }
    if (e != ESP_OK) { ESP_LOGW(TAG, "REFUSED E_FLASH — image failed ESP-IDF validation (%s); not booted", esp_err_to_name(e)); return; }
    ESP_LOGI(TAG, "download %u/%u bytes sha256 OK", (unsigned)dl.ota.written, (unsigned)payload_size);
    kiln_pending_t p = {.counter = r->counter, .image_size = r->image_size, .set_version = r->set_version};
    memcpy(p.image_sha256, r->image_sha256, 32);
    snprintf(p.version, sizeof p.version, "%s", r->version);
    if (kiln_store_set_pending(&p) != ESP_OK || kiln_ota_activate(&dl.ota) != ESP_OK) { ESP_LOGE(TAG, "REFUSED E_FLASH — could not select the new boot partition"); return; }
    ESP_LOGI(TAG, "INSTALLED %s counter=%" PRIu32 " — rebooting into %s", r->version, r->counter, kiln_ota_slot_name(dl.ota.part));
    vTaskDelay(pdMS_TO_TICKS(300));
    esp_restart();
}

/* ---------------------------------------------------------------- check-in */
static void checkin(void) {
    char url[300];
    uint64_t now = kiln_time_now();
    snprintf(url, sizeof url, "%s/v1/device/next?fleet=%s&device=%s&set=%" PRIu32 "&counter=%" PRIu32 "&beacon=%" PRIu64 "&boot=0", CONFIG_KILN_SERVICE_URL, FLEET_HEX, DEVICE_HEX, ST.set_version, ST.installed_counter, ST.beacon_seq);
    uint8_t *body = NULL;
    size_t blen = 0;
    int st = kiln_http_get(url, &body, &blen, MAX_BODY);
    if (st != 200) { ESP_LOGW(TAG, "check-in failed (http %d); keeping the last trusted state", st); free(body); return; }
    const char *js = (const char *)body;
    kj_tok *tk = malloc(sizeof(kj_tok) * MAX_TOKS);
    char *data = malloc(KILN_MAX_STMT + 1), *revoked = malloc(512);
    if (!tk || !data || !revoked) goto out;
    int nt = kj_parse(js, blen, tk, MAX_TOKS);
    if (nt < 1) { ESP_LOGW(TAG, "REFUSED E_PARSE — service response is not valid"); goto out; }

    /* 1. set transitions, in order, each needing the old and the new quorum */
    int sa = kj_get(js, tk, 0, "sets");
    for (int i = 0; sa >= 0 && i < tk[sa].size; i++) {
        int e = kj_at(tk, sa, i);
        uint8_t *pks, *bpk, *ob, *nb;
        int n;
        kiln_sig_t so[KILN_MAX_MEMBERS], sn[KILN_MAX_MEMBERS];
        int td = kj_get(js, tk, e, "data");
        if (td < 0 || kj_unescape(js, &tk[td], data, KILN_MAX_STMT + 1) < 0 || key_arrays(js, tk, e, &pks, &bpk, &n)) { ESP_LOGW(TAG, "REFUSED E_SET_CHAIN — malformed set update"); goto out; }
        int no = sig_array(js, tk, kj_get(js, tk, e, "sigsOld"), so, &ob), nn = sig_array(js, tk, kj_get(js, tk, e, "sigsNew"), sn, &nb);
        kiln_keys_t keys = {pks, bpk};
        kiln_code_t r = (no < 0 || nn < 0) ? KILN_E_SET_CHAIN : kiln_apply_set_update(&ST, kiln_crypto_default(), (const uint8_t *)data, strlen(data), &keys, so, (size_t)no, sn, (size_t)nn);
        free(pks); free(bpk); free(ob); free(nb);
        if (r != KILN_OK) { ESP_LOGW(TAG, "REFUSED %s — maintainer set update rejected; keeping set v%" PRIu32, kiln_code_name(r), ST.set_version); goto out; }
        kiln_store_save_set(&ST);
        kiln_store_save_fresh(&ST);
        ESP_LOGI(TAG, "set v%" PRIu32 " accepted (old and new quorum verified), quorum=%u/%u", ST.set_version, ST.threshold, ST.n);
    }

    /* 2. beacon (freshness) */
    int bt = kj_get(js, tk, 0, "beacon");
    if (bt >= 0 && tk[bt].type == KJ_OBJ) {
        uint8_t sig[KILN_SIG_LEN];
        size_t sl;
        int td = kj_get(js, tk, bt, "data"), ts = kj_get(js, tk, bt, "sig"), tr = kj_get(js, tk, bt, "revoked");
        if (td < 0 || ts < 0 || tr < 0 || kj_unescape(js, &tk[td], data, KILN_MAX_STMT + 1) < 0 || kj_unescape(js, &tk[tr], revoked, 512) < 0 || b64_tok(js, &tk[ts], sig, sizeof sig, &sl) || sl != KILN_SIG_LEN) {
            ESP_LOGW(TAG, "REFUSED E_PARSE — malformed beacon");
        } else {
            kiln_code_t r = kiln_verify_beacon(&ST, kiln_crypto_default(), (const uint8_t *)data, strlen(data), sig, revoked, now);
            if (r == KILN_OK) { kiln_store_save_fresh(&ST); ESP_LOGI(TAG, "beacon seq=%" PRIu64 " OK latest=%" PRIu32 " paused=%d revoked=%u", ST.beacon_seq, ST.latest_counter, ST.paused, (unsigned)ST.n_revoked); }
            else ESP_LOGW(TAG, "REFUSED %s — beacon not accepted%s", kiln_code_name(r), now == 0 ? " (time unknown: failing closed)" : "");
        }
    }

    /* 3. offer: verify the quorum BEFORE a single byte is written */
    int ot = kj_get(js, tk, 0, "offer");
    if (ot < 0 || tk[ot].type != KJ_OBJ) goto out;
    {
        uint8_t *ab;
        kiln_sig_t as[KILN_MAX_MEMBERS];
        int td = kj_get(js, tk, ot, "data"), dl = kj_get(js, tk, ot, "download");
        if (td < 0 || dl < 0 || kj_unescape(js, &tk[td], data, KILN_MAX_STMT + 1) < 0) { ESP_LOGW(TAG, "REFUSED E_PARSE — malformed offer"); goto out; }
        int na = sig_array(js, tk, kj_get(js, tk, ot, "approvals"), as, &ab);
        if (na < 0) { ESP_LOGW(TAG, "REFUSED E_PARSE — malformed approvals"); free(ab); goto out; }
        kiln_release_stmt_t r;
        uint8_t have = 0, need = 0;
        int64_t t0 = esp_timer_get_time();
        kiln_code_t v = kiln_accept_release(&ST, kiln_crypto_default(), (const uint8_t *)data, strlen(data), as, (size_t)na, now, NULL, &r, &have, &need);
        int64_t ms = (esp_timer_get_time() - t0) / 1000;
        kiln_release_stmt_t shown;
        int parsed = kiln_parse_release((const uint8_t *)data, strlen(data), &shown) == KILN_OK;
        ESP_LOGI(TAG, "offer %s counter=%" PRIu32 " approvals=%d payload=%s", parsed ? shown.version : "?", parsed ? shown.counter : 0, na, parsed && shown.sealed ? "sealed" : "plain");
        if (v == KILN_E_QUORUM) ESP_LOGW(TAG, "REFUSED E_QUORUM have=%u need=%u — no bytes written", have, need);
        else if (v != KILN_OK) ESP_LOGW(TAG, "REFUSED %s — no bytes written", kiln_code_name(v));
        else {
            ESP_LOGI(TAG, "quorum OK signers=%u verify_ms=%lld (emulated)", have, (long long)ms);
            ESP_LOGI(TAG, "kiln_verify task: stack never below %u bytes free of 65536, min free heap %u bytes", (unsigned)uxTaskGetStackHighWaterMark(NULL), (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_DEFAULT));
            char *durl = malloc(300), *psha = NULL;
            int tu = kj_get(js, tk, dl, "url"), tp = kj_get(js, tk, dl, "payloadSha256"), tsz = kj_get(js, tk, dl, "size");
            unsigned long long sz = 0;
            uint8_t want[32];
            if (durl && tu >= 0 && tp >= 0 && tsz >= 0 && kj_unescape(js, &tk[tu], durl, 300) > 0 && !kj_u64(js, &tk[tsz], &sz) && (tk[tp].end - tk[tp].start) == 64 && !kiln_hex_decode(js + tk[tp].start, 64, want, 32) && !memcmp(want, r.payload_sha256, 32)) {
                install(&r, durl, (uint32_t)sz);
            } else ESP_LOGW(TAG, "REFUSED E_PARSE — download descriptor does not match the approved release");
            free(durl); (void)psha;
        }
        free(ab);
    }
out:
    free(tk); free(data); free(revoked); free(body);
}

/* ---------------------------------------------------------------- boot */
void kiln_agent_boot(void) {
    derive_ids();
    uint8_t reg[20], fleet[8], gen[32];
    kiln_hex_decode(CONFIG_KILN_REGISTRY + 2, 40, reg, 20);
    kiln_hex_decode(FLEET_HEX, 16, fleet, 8);
    kiln_hex_decode(CONFIG_KILN_GENESIS_SET_SHA256, 64, gen, 32);
    kiln_state_init(&ST, CONFIG_KILN_CHAIN_ID, reg, fleet, gen);
    ST.installed_counter = CONFIG_KILN_INITIAL_COUNTER;
    int have = 0;
    kiln_store_load(&ST, &have);

    /* boot self-test of a freshly installed image (PENDING_VERIFY) and rollback handling */
    const esp_partition_t *run = esp_ota_get_running_partition();
    esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
    kiln_pending_t p;
    int has_p = kiln_store_get_pending(&p) == ESP_OK;
    if (esp_ota_get_state_partition(run, &state) == ESP_OK && state == ESP_OTA_IMG_PENDING_VERIFY) {
        uint8_t sha[32];
        int ok = has_p && kiln_ota_running_sha256(p.image_size, sha) == ESP_OK && memcmp(sha, p.image_sha256, 32) == 0;
#if CONFIG_KILN_TEST_FAIL_SELFTEST
        ok = 0; /* TEST BUILD ONLY: exercises the rollback path */
#endif
        if (ok) {
            esp_ota_mark_app_valid_cancel_rollback();
            ST.installed_counter = p.counter;
            kiln_store_save_counter(p.counter);
            kiln_store_clear_pending();
            ESP_LOGI(TAG, "self-test OK — marked valid (running image hash equals the approved image-sha256); counter=%" PRIu32, p.counter);
        } else {
            ESP_LOGE(TAG, "REFUSED E_SELFTEST — self-test failed; rolling back to the previous image");
            esp_ota_mark_app_invalid_rollback_and_reboot();
        }
    } else if (has_p) {
        ESP_LOGW(TAG, "ROLLED BACK E_SELFTEST — the update to %s (counter %" PRIu32 ") failed its self-test; running the previous image, counter stays %" PRIu32, p.version, p.counter, ST.installed_counter);
        kiln_store_clear_pending();
    }
    if (have) log_state();
    else ESP_LOGI(TAG, "provisioned fleet=%s registry=%s; no maintainer set yet", FLEET_HEX, CONFIG_KILN_REGISTRY);
}

void kiln_agent_task(void *arg) {
    (void)arg;
    ESP_LOGI(TAG, "device %s", DEVICE_HEX);
    for (;;) {
        if (kiln_net_start(30000) == ESP_OK) break;
        ESP_LOGW(TAG, "waiting for the network…");
    }
    for (;;) {
        if (!ST.has_set) {
            if (load_genesis() == 0) log_state();
        }
        if (ST.has_set) checkin();
        vTaskDelay(pdMS_TO_TICKS(CONFIG_KILN_CHECKIN_SEC * 1000));
    }
}
