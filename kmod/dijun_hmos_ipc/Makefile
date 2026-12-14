# SPDX-License-Identifier: GPL-2.0
obj-m += dijun_hmos_ipc.o
dijun_hmos_ipc-y := ace5_tokens.o access_tokenid.o binder.o binder_alloc.o private_api.o
ccflags-y += -I$(src) -include $(src)/hmos_config.h -g0 -ffile-prefix-map=$(src)=. -fno-ident -Wno-declaration-after-statement -Wno-missing-prototypes
