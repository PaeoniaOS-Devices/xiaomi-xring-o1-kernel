# SPDX-License-Identifier: GPL-2.0-only
# PaeoniaOS-Devices/xiaomi-xring-o1-kernel HarmonyOS Kernel Adaptation, Overlays & Custom Kmod Makefile
# Upstream generic DeviceTree baseline lives in https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree

export PYTHONDONTWRITEBYTECODE := 1

ROOT     := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
B        := $(ROOT)/build
DTC      ?= dtc
CPP      ?= cpp

OVL_CPPFLAGS := -nostdinc -undef -D__DTS__ -x assembler-with-cpp -I$(ROOT)/include

OVL_ROOT_SRCS := $(sort $(wildcard $(ROOT)/overlays/*.dts))
OVL_ROOT_TARGETS := $(patsubst $(ROOT)/overlays/%.dts,$(B)/overlays/%.dtbo,$(OVL_ROOT_SRCS))
OVL_CUST_SRCS := $(sort $(wildcard $(ROOT)/overlays/custom/*.dtso))
OVL_CUST_TARGETS := $(patsubst $(ROOT)/overlays/custom/%.dtso,$(B)/overlays/%.dtbo,$(OVL_CUST_SRCS))
OVL_TARGETS := $(OVL_ROOT_TARGETS) $(OVL_CUST_TARGETS)

.PHONY: all overlays dtboimg dtboimg-hmos verify check audit clean

.DEFAULT_GOAL := overlays

all: overlays

overlays: $(OVL_TARGETS)

$(B)/overlays/%.dtbo: $(ROOT)/overlays/%.dts
	@mkdir -p $(@D)
	$(CPP) $(OVL_CPPFLAGS) $< -o $@.pp
	$(DTC) -q -@ -I dts -O dtb -o $@ $@.pp 2>$@.dtc.log

$(B)/overlays/%.dtbo: $(ROOT)/overlays/custom/%.dtso
	@mkdir -p $(@D)
	$(CPP) $(OVL_CPPFLAGS) $< -o $@.pp
	$(DTC) -q -@ -I dts -O dtb -o $@ $@.pp 2>$@.dtc.log

dtboimg: dtboimg-hmos

dtboimg-hmos: overlays
	@mkdir -p $(B)
	@DT_ROOT="$${DIJUN_DT_DIR:-}"; \
	for cand in "$$DT_ROOT" "$(ROOT)/.devicetree" "$(ROOT)/../xiaomi-dijun-devicetree"; do \
	    if [ -n "$$cand" ] && [ -d "$$cand/dts-reconstructed/6.18.21-os4.0.5.0/dtbo" ]; then DT_ROOT="$$cand"; break; fi; \
	done; \
	test -d "$$DT_ROOT/dts-reconstructed/6.18.21-os4.0.5.0/dtbo" || { echo "ERROR: clone https://github.com/Hi-Jiajun/xiaomi-dijun-devicetree to .devicetree or set DIJUN_DT_DIR" >&2; exit 1; }; \
	unset PYTHONHOME PYTHONPATH && python3 -B $(ROOT)/tools/build-dtbo-hmos.py \
	  --dts-dir "$$DT_ROOT/dts-reconstructed/6.18.21-os4.0.5.0/dtbo" \
	  --overlay $(ROOT)/overlays/hmos-usb-peripheral.dts \
	  --dtc $(DTC) \
	  --work $(B)/dtbo-hmos \
	  --out $(B)/dtbo-os4050-hmos.img

verify:
	bash $(ROOT)/scripts/verify.sh

check: verify

audit:
	bash $(ROOT)/scripts/audit-public-ready.sh --check-history

clean:
	unset PYTHONHOME PYTHONPATH && python3 -B -c "import os, shutil; p='$(B)'; os.path.isdir(p) and shutil.rmtree(p)"
