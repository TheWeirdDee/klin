idf_component_register(SRCS "kiln_demo.c" "kiln_agent.c"
                       INCLUDE_DIRS "."
                       REQUIRES kiln_core kiln_crypto kiln_store kiln_net kiln_ota nvs_flash esp_timer app_update esp_app_format esp_system esp_hw_support mbedtls)
