/* SPDX-License-Identifier: Apache-2.0
 * Networking glue. The network is untrusted for authenticity: everything fetched is signature- or hash-checked
 * by kiln_core. TLS (when the service URL is https) protects privacy and availability only. */
#ifndef KILN_NET_H
#define KILN_NET_H
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t kiln_net_start(int timeout_ms);                        /* link up and DHCP */
/* GET into a freshly allocated buffer (caller frees). Fails if the body exceeds max. Returns HTTP status or -1. */
int kiln_http_get(const char *url, uint8_t **body, size_t *len, size_t max);
int kiln_http_post_json(const char *url, const char *body, size_t len);
typedef int (*kiln_chunk_cb)(const uint8_t *data, size_t len, void *ctx); /* return non-zero to abort */
/* Streams `url` starting at byte `offset` using an HTTP Range request. *total receives the full object size when known. */
int kiln_http_download(const char *url, size_t offset, kiln_chunk_cb cb, void *ctx, size_t *total);
uint64_t kiln_time_now(void);                                   /* trusted unix time, 0 = unknown (fails closed) */
const char *kiln_time_source(void);
#endif
