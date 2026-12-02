idf_component_register(SRCS "kiln_net.c" INCLUDE_DIRS "include"
                       REQUIRES esp_http_client esp_netif esp_eth esp_event esp_timer lwip esp_wifi nvs_flash)
