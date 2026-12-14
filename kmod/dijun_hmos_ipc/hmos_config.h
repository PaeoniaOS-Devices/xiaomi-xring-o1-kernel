/* SPDX-License-Identifier: GPL-2.0 */
/* Standalone misc devices; do not register another stock binderfs. */
#undef CONFIG_ANDROID_BINDERFS
#include <linux/version.h>
#include <uapi/linux/android/binder.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
#ifndef BINDER_GET_EXTENDED_ERROR
struct binder_extended_error {
    __u32 id;
    __u32 command;
    __s32 param;
};
#define BINDER_GET_EXTENDED_ERROR _IOWR('b', 17, struct binder_extended_error)
#endif
#endif
