# Host tests for kiln_core + kiln_crypto. `make test` builds with ASan+UBSan and runs every test binary.
ROOT := ../../../..
TP := $(ROOT)/third_party
CC ?= gcc
SAN := -fsanitize=address,undefined -fno-sanitize-recover=undefined
CFLAGS := -std=c99 -O1 -g -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion -Wno-unused-function $(SAN) $(EXTRA)
INC := -I../include -I../../kiln_crypto/include -I../../kiln_crypto -I$(TP)/mldsa-native/mldsa -I$(TP)/crypto-algorithms
SRC_CORE := ../statements.c ../core.c ../json.c ../b64.c
# third-party sources are compiled without -Wconversion noise
THIRD := ../../kiln_crypto/kiln_crypto.c $(TP)/crypto-algorithms/sha256.c

BUILD := build
.PHONY: test clean
test: $(BUILD)/test_statements $(BUILD)/test_crypto $(BUILD)/test_core $(BUILD)/test_json $(BUILD)/test_b64
	cd $(CURDIR) && for t in test_statements test_crypto test_core test_json test_b64; do echo "== $$t"; ./$(BUILD)/$$t || exit 1; done

$(BUILD)/%: %.c $(wildcard *.h) ../include/kiln_core.h $(SRC_CORE) $(THIRD) | $(BUILD)
	$(CC) $(CFLAGS) $(INC) -DVEC_DIR='"$(ROOT)/spec/vectors/"' $< $(SRC_CORE) $(THIRD) -o $@

$(BUILD):
	mkdir -p $(BUILD)
clean:
	rm -rf $(BUILD)
