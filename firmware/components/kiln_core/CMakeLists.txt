# ESP-IDF component registration; on the host and for WASM the sources are compiled directly (see test/Makefile).
if(COMMAND idf_component_register)
    idf_component_register(SRCS "statements.c" "core.c" "json.c" INCLUDE_DIRS "include")
endif()
