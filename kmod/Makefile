# SPDX-License-Identifier: MIT
# Convenience wrapper to build and 5-gate verify all 12 HarmonyOS NEXT companion .ko modules
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
KERNEL_SRC ?=
OUT ?= $(ROOT)/build/kmods

.PHONY: all clean

all:
	@test -n "$(KERNEL_SRC)" || { echo "用法: make -C kmod KERNEL_SRC=<6.18.32 源码树> CLANG_BIN=<llvm/bin> [OUT=<输出目录>]"; exit 2; }
	bash $(ROOT)/scripts/build-extmod.sh \
	  --kernel-src "$(KERNEL_SRC)" \
	  --mod-src "$(ROOT)/kmod" \
	  --out "$(OUT)" \
	  --profile hmos-opt4 \
	  --vmlinux-symvers "$(ROOT)/symvers/vmlinux-hmos-opt4-v338.symvers" \
	  --vendor-symvers \
	  --make-arg 'KCFLAGS=-g0 -fno-ident'

clean:
	python3 -B -c "import os, shutil; p='$(OUT)'; os.path.isdir(p) and shutil.rmtree(p)"
