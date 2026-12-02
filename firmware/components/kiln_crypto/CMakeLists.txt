# ESP-IDF component: mldsa-native monolithic build + mbedTLS SHA-256.
if(COMMAND idf_component_register)
    set(KILN_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../..")
    idf_component_register(SRCS "kiln_crypto.c"
                            INCLUDE_DIRS "include"
                            PRIV_INCLUDE_DIRS "." "${KILN_ROOT}/third_party/mldsa-native/mldsa"
                            REQUIRES kiln_core mbedtls)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE KILN_SHA256_MBEDTLS=1 KILN_REDUCE_RAM=1)
endif()
