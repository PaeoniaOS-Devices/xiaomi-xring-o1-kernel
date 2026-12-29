# SPDX-License-Identifier: GPL-2.0
HOST_CC ?= clang
CFLAGS_COMMON := -std=c11 -Wall -Wextra -Wpedantic -Werror -D_GNU_SOURCE -I../../kmod/dijun_hmos_code_decrypt
LDLIBS := -lcrypto
BUILD_DIR ?= build
BIN_OPT := $(BUILD_DIR)/test_page_slice_o2
BIN_SAN := $(BUILD_DIR)/test_page_slice_san
PYTHON ?= python3

.PHONY: all test test-o2 test-san test-patch clean

all: $(BIN_OPT) $(BIN_SAN)

$(BUILD_DIR):
	@mkdir -p $@

$(BIN_OPT): test_page_slice.c ../../kmod/dijun_hmos_code_decrypt/hmos_code_decrypt_core.h ../../kmod/dijun_hmos_code_decrypt/hmos_code_decrypt_uapi.h | $(BUILD_DIR)
	$(HOST_CC) $(CFLAGS_COMMON) -O2 -o $@ test_page_slice.c $(LDLIBS)

$(BIN_SAN): test_page_slice.c ../../kmod/dijun_hmos_code_decrypt/hmos_code_decrypt_core.h ../../kmod/dijun_hmos_code_decrypt/hmos_code_decrypt_uapi.h | $(BUILD_DIR)
	$(HOST_CC) $(CFLAGS_COMMON) -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -o $@ test_page_slice.c $(LDLIBS)

test-o2: $(BIN_OPT)
	$(abspath $(BIN_OPT))

test-san: $(BIN_SAN)
	$(abspath $(BIN_SAN))

test-patch:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B test_code_decrypt_patch_and_uapi.py

test: test-o2 test-san test-patch

clean:
	rm -f $(BIN_OPT) $(BIN_SAN)
	rmdir $(BUILD_DIR) 2>/dev/null || true
