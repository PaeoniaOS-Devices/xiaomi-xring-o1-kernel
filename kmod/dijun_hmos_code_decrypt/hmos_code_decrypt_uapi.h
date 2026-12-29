/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef HMOS_CODE_DECRYPT_UAPI_H
#define HMOS_CODE_DECRYPT_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <linux/types.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#endif

#define HMOS_CD_XATTR_NAME "security.code_decrypt_metadata.m"
#define HMOS_CD_XATTR_VERSION 2U
#define HMOS_CD_XATTR_HEADER_SIZE 32U
#define HMOS_CD_XATTR_MAX_SIZE 65500U
#define HMOS_CD_APP_ID_MAX 32U
#define HMOS_CD_KEY_SIZE 64U
#define HMOS_CD_IV_SIZE 16U
#define HMOS_CD_XTS_MIN_UNIT 16U
#define HMOS_CD_DATA_UNIT_SIZE 4096U
#define HMOS_CD_DATA_UNIT_SHIFT 12U
#define HMOS_CD_O_CODE_DECRYPT 0x40000000U

#define HMOS_CD_IOC_MAGIC 'c'

struct hmos_cd_xattr_header {
	__u32 version;
	__u32 total_size;
	__u32 app_id_off;
	__u32 app_id_len;
	__u32 version_code_off;
	__u32 version_code_len;
	__u32 ranges_off;
	__u32 ranges_len;
};

struct hmos_cd_xattr_range {
	__u8 iv[HMOS_CD_IV_SIZE];
	__u64 offset;
	__u64 size;
};

struct code_decrypt_ioctl_arg {
	__u32 len1;
	__u32 len2;
	__u64 ptr1;
	__u64 ptr2;
};

struct hmos_cd_protect_range_hdr {
	__s32 fd;
	char app_id[HMOS_CD_APP_ID_MAX];
	__u32 version_code;
};

struct hmos_cd_inject_key {
	char app_id[HMOS_CD_APP_ID_MAX];
	__u32 app_id_len;
	__u32 version_code;
	__u8 key64[HMOS_CD_KEY_SIZE];
};

#define HMOS_CD_IOC_SET_KEY _IOW(HMOS_CD_IOC_MAGIC, 1, struct code_decrypt_ioctl_arg)
#define HMOS_CD_IOC_REMOVE_KEY _IOW(HMOS_CD_IOC_MAGIC, 2, struct code_decrypt_ioctl_arg)
#define HMOS_CD_IOC_BIND_INSTALL_UID _IOW(HMOS_CD_IOC_MAGIC, 3, struct code_decrypt_ioctl_arg)
#define HMOS_CD_IOC_SET_PROTECT_RANGE _IOW(HMOS_CD_IOC_MAGIC, 8, struct code_decrypt_ioctl_arg)
#define HMOS_CD_IOC_INJECT_WORKING_KEY _IOW(HMOS_CD_IOC_MAGIC, 0x10, struct code_decrypt_ioctl_arg)
#define HMOS_CD_IOC_CLEAR_KEYS _IOW(HMOS_CD_IOC_MAGIC, 0x11, struct code_decrypt_ioctl_arg)

_Static_assert(sizeof(struct hmos_cd_xattr_header) == 32, "hmos_cd_xattr_header size mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_header, version) == 0, "xattr version offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_header, total_size) == 4, "xattr total_size offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_header, app_id_off) == 8, "xattr app_id_off offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_header, app_id_len) == 12, "xattr app_id_len offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_header, version_code_off) == 16, "xattr version_code_off offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_header, version_code_len) == 20, "xattr version_code_len offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_header, ranges_off) == 24, "xattr ranges_off offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_header, ranges_len) == 28, "xattr ranges_len offset mismatch");

_Static_assert(sizeof(struct hmos_cd_xattr_range) == 32, "hmos_cd_xattr_range size mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_range, iv) == 0, "range iv offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_range, offset) == 16, "range offset offset mismatch");
_Static_assert(offsetof(struct hmos_cd_xattr_range, size) == 24, "range size offset mismatch");

_Static_assert(sizeof(struct code_decrypt_ioctl_arg) == 24, "code_decrypt_ioctl_arg size mismatch");
_Static_assert(offsetof(struct code_decrypt_ioctl_arg, len1) == 0, "ioctl len1 offset mismatch");
_Static_assert(offsetof(struct code_decrypt_ioctl_arg, len2) == 4, "ioctl len2 offset mismatch");
_Static_assert(offsetof(struct code_decrypt_ioctl_arg, ptr1) == 8, "ioctl ptr1 offset mismatch");
_Static_assert(offsetof(struct code_decrypt_ioctl_arg, ptr2) == 16, "ioctl ptr2 offset mismatch");

_Static_assert(sizeof(struct hmos_cd_protect_range_hdr) == 40, "hmos_cd_protect_range_hdr size mismatch");
_Static_assert(offsetof(struct hmos_cd_protect_range_hdr, fd) == 0, "protect_range fd offset mismatch");
_Static_assert(offsetof(struct hmos_cd_protect_range_hdr, app_id) == 4, "protect_range app_id offset mismatch");
_Static_assert(offsetof(struct hmos_cd_protect_range_hdr, version_code) == 36, "protect_range version_code offset mismatch");

_Static_assert(sizeof(struct hmos_cd_inject_key) == 104, "hmos_cd_inject_key size mismatch");
_Static_assert(offsetof(struct hmos_cd_inject_key, app_id) == 0, "inject_key app_id offset mismatch");
_Static_assert(offsetof(struct hmos_cd_inject_key, app_id_len) == 32, "inject_key app_id_len offset mismatch");
_Static_assert(offsetof(struct hmos_cd_inject_key, version_code) == 36, "inject_key version_code offset mismatch");
_Static_assert(offsetof(struct hmos_cd_inject_key, key64) == 40, "inject_key key64 offset mismatch");

_Static_assert(HMOS_CD_IOC_SET_KEY == 0x40186301U, "HMOS_CD_IOC_SET_KEY mismatch");
_Static_assert(HMOS_CD_IOC_REMOVE_KEY == 0x40186302U, "HMOS_CD_IOC_REMOVE_KEY mismatch");
_Static_assert(HMOS_CD_IOC_BIND_INSTALL_UID == 0x40186303U, "HMOS_CD_IOC_BIND_INSTALL_UID mismatch");
_Static_assert(HMOS_CD_IOC_SET_PROTECT_RANGE == 0x40186308U, "HMOS_CD_IOC_SET_PROTECT_RANGE mismatch");
_Static_assert(HMOS_CD_IOC_INJECT_WORKING_KEY == 0x40186310U, "HMOS_CD_IOC_INJECT_WORKING_KEY mismatch");
_Static_assert(HMOS_CD_IOC_CLEAR_KEYS == 0x40186311U, "HMOS_CD_IOC_CLEAR_KEYS mismatch");

#endif
