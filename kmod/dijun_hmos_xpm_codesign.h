/* SPDX-License-Identifier: GPL-2.0 */
/*
 * dijun_hmos_xpm_codesign.h - Shared kernel/userspace UAPI contract and
 * portable validator/ASN.1 X.509 DER parser core for HarmonyOS NEXT 7.0
 * (207.0.0.115 / SGT-AL10 6.1.0) /dev/xpm, /dev/code_sign, and
 * xpm_mode / jitfort_mode sysctls on Linux 6.18.32-4k.
 *
 * Authoritative five-source contracts verified byte-for-byte:
 *   1. SGT-AL10_HarmonyOS6.1.0 vfs_dev_xpm.h:
 *      - Magic 'x' (0x78), cmds 1..7: SET_XPM_REGION_CMD(1),
 *        SET_XPM_OWNERID_CMD(2), SET_XPM_JITFORT_ENABLE_CMD(3),
 *        SET_XPM_JITFORT_DISABLE_CMD(4), SET_XPM_PROCESS_OWNERID_CMD(5),
 *        SET_XPM_JITFORT_WHITELIST_CMD(6),
 *        SET_XPM_SECURITY_POLICY_FROM_CLOUD_CFG(7)
 *      - xpm_mode.h: enum xpm_ctrl_level 0..5 (XPM_CTRL_LEVEL_OWNERID = 5)
 *      - jitfort.h: JITFORT_PROTECT_OFF(0) / JITFORT_PROTECT_ON(1)
 *   2. SGT-AL10_HarmonyOS6.1.0 vfs_dev_codesign.h:
 *      - Magic 'k' (0x6b), cmds 1..5, 0x10/0x11, 0x20:
 *        CODESIGN_ADD_CERT_CHAIN_CMD(1), CODESIGN_REMOVE_CERT_CHAIN_CMD(2),
 *        CODESIGN_MANAGE_VERITY_CMD(3), CODESIGN_ADD_ENP_RESIGN_CERT(4),
 *        CODESIGN_RM_ENP_RESIGN_CERT(5),
 *        CODESIGN_ACTIVATE_KEYRING_CERT_CMD(0x10),
 *        CODESIGN_DEACTIVATE_KEYRING_CERT_CMD(0x11),
 *        CODESIGN_SET_ENP_DEVICE_FLAG(0x20)
 *   3. OpenHarmony kernel_linux_common_modules & kernel_linux_6.6:
 *      - MISC_DYNAMIC_MINOR for "xpm" (/dev/xpm) and "code_sign" (/dev/code_sign)
 *        avoiding minor 0x20 collision with /dev/encaps in dijun_hmos_syscompat
 *      - include/linux/code_sign.h RELEASE_*_CODE (1..4), DEBUG_*_CODE
 *        (0x101..0x105), MAY_LOCAL_CODE (0x201)
 *   4. Donor 207.0.0.115 SELinux & init/key_enable disassembly:
 *      - file_contexts: /dev/xpm (dev_xpm), /dev/code_sign (dev_code_sign)
 *      - key_enable.cfg: writes 5 to /proc/sys/kernel/xpm/xpm_mode and 1 to
 *        /proc/sys/kernel/jitfort/jitfort_mode
 *      - libkey_enable.z.so (@0x34d10..0x34e60): 64-byte cert_chain_info_s
 *        ioctls 0x40406b01, 0x40406b02, 0x40406b04, 0x40406b05
 */
#ifndef DIJUN_HMOS_XPM_CODESIGN_H
#define DIJUN_HMOS_XPM_CODESIGN_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/ioctl.h>
#include <linux/limits.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#endif

/* -------------------------------------------------------------------------
 * 1. /dev/xpm UAPI & sysctl constants (vfs_dev_xpm.h + xpm_mode.h + jitfort.h)
 * ------------------------------------------------------------------------- */
#define MAX_OWNERID_LEN              64U
#define MAX_ROSEAL_LEN               15U
#define MAX_JITFORT_WHITELIST_SIZE   360U

/* Microkernel VFS minor kept only as reference constant; Linux uses MISC_DYNAMIC_MINOR */
#define DEV_XPM_VFS_MINOR_REF        0x20

#define HM_XPM_REGION_IOCTL_BASE     'x'
#define HM_SET_XPM_REGION_ID         1
#define HM_SET_XPM_OWNERID_ID        2
#define HM_SET_JITFORT_ENABLE        3
#define HM_SET_JITFORT_DISABLE       4
#define HM_SET_XPM_PROCESS_OWNERID_ID 5
#define HM_SET_JITFORT_WHITELIST     6
#define HM_SET_CLOUD_POLICY          7
#define HM_SET_XPM_APP_DIST_TYPE_ID  8

#define DIJUN_XPM_DIST_BUF_LEN       64U
#define DIJUN_XPM_APP_DIST_MAX       7U
#define DIJUN_XPM_PROC_REGION_SAFE_ZERO "0-0\n"

struct xpm_ownerid_info_s {
	uint32_t pid;
	uint32_t id_type;
	char ownerid[MAX_OWNERID_LEN];
};

/*
 * Exact 88-byte (0x58) layout on LP64, ABI-compatible with both
 * SGT-AL10 6.1.0 struct xpm_region_info_s and oh-common-mods struct xpm_config.
 */
struct xpm_region_info_s {
	uintptr_t addr_base;
	size_t length;
	uint32_t id_type;
	char ownerid[MAX_OWNERID_LEN];
	uint32_t api_version;
};

struct jitfort_whitelist_s {
	size_t len;
	uint64_t ownerids[MAX_JITFORT_WHITELIST_SIZE];
};

enum xpm_cloud_module_id {
	XPM_MODULE_ID_RO_SEAL = 0,
	XPM_MODULE_ID_MAX
};

struct xpm_cloud_cfg_info_s {
	uint32_t module_id;
	uint32_t cmd_id;
	void *cmd_args;
	uint32_t cmd_args_size;
};

struct ro_seal_cmd_info {
	uint32_t cmd_id;
	uint32_t start_api_version;
	uint64_t __reserved1[MAX_ROSEAL_LEN];
};

/*
 * HarmonyOS NEXT 7.0 (207.0.0.115) cmd 0x40407808 = _IOW('x', 8, char[64]).
 * Verified by disassembly of both system callers (libappspawn_common.z.so
 * DoSetXpmOwnerId @0x258a0..0x258c8 and /system/bin/init @0x9f2e8..0x9f310):
 * 64-byte zero-filled buffer with byte[0] = appDistributionType (0..7) and
 * bytes[1..63] strictly zero-padded reserved fields.
 */
enum dijun_xpm_app_dist_type {
	DIJUN_XPM_APP_DIST_NONE              = 0,
	DIJUN_XPM_APP_DIST_APP_GALLERY       = 1,
	DIJUN_XPM_APP_DIST_INTERNALTESTING   = 2,
	DIJUN_XPM_APP_DIST_CROWDTESTING      = 3,
	DIJUN_XPM_APP_DIST_OS_INTEGRATION    = 4,
	DIJUN_XPM_APP_DIST_ENTERPRISE        = 5,
	DIJUN_XPM_APP_DIST_ENTERPRISE_NORMAL = 6,
	DIJUN_XPM_APP_DIST_ENTERPRISE_MDM    = 7,
};

struct xpm_app_dist_info_s {
	uint8_t app_dist_type;
	uint8_t reserved[DIJUN_XPM_DIST_BUF_LEN - 1U];
};

#define SET_XPM_REGION_CMD \
	_IOW(HM_XPM_REGION_IOCTL_BASE, HM_SET_XPM_REGION_ID, struct xpm_region_info_s)
#define SET_XPM_OWNERID_CMD \
	_IOW(HM_XPM_REGION_IOCTL_BASE, HM_SET_XPM_OWNERID_ID, struct xpm_region_info_s)
#define SET_XPM_JITFORT_ENABLE_CMD \
	_IOW(HM_XPM_REGION_IOCTL_BASE, HM_SET_JITFORT_ENABLE, unsigned long)
#define SET_XPM_JITFORT_DISABLE_CMD \
	_IOW(HM_XPM_REGION_IOCTL_BASE, HM_SET_JITFORT_DISABLE, unsigned long)
#define SET_XPM_PROCESS_OWNERID_CMD \
	_IOW(HM_XPM_REGION_IOCTL_BASE, HM_SET_XPM_PROCESS_OWNERID_ID, struct xpm_ownerid_info_s)
#define SET_XPM_JITFORT_WHITELIST_CMD \
	_IOW(HM_XPM_REGION_IOCTL_BASE, HM_SET_JITFORT_WHITELIST, struct jitfort_whitelist_s)
#define SET_XPM_SECURITY_POLICY_FROM_CLOUD_CFG \
	_IOW(HM_XPM_REGION_IOCTL_BASE, HM_SET_CLOUD_POLICY, struct xpm_cloud_cfg_info_s)
#define SET_XPM_APP_DIST_TYPE_CMD \
	_IOW(HM_XPM_REGION_IOCTL_BASE, HM_SET_XPM_APP_DIST_TYPE_ID, struct xpm_app_dist_info_s)

enum dijun_xpm_ctrl_mode {
	DIJUN_XPM_MODE_PERMISSIVE          = 0,
	DIJUN_XPM_CTRL_LEVEL_SIGNATURE     = 1,
	DIJUN_XPM_CTRL_LEVEL_DATA          = 2,
	DIJUN_XPM_CTRL_LEVEL_INTEGRITY     = 3,
	DIJUN_XPM_CTRL_LEVEL_PROT          = 4,
	DIJUN_XPM_CTRL_LEVEL_OWNERID       = 5,
	DIJUN_XPM_MODE_MAX                 = DIJUN_XPM_CTRL_LEVEL_OWNERID,
};

#define DIJUN_JITFORT_MODE_OFF             0
#define DIJUN_JITFORT_MODE_ON              1
#define DIJUN_JITFORT_MODE_MAX             1

enum dijun_process_ownerid_type {
	PROCESS_OWNERID_UNINIT         = 0,
	PROCESS_OWNERID_SYSTEM         = 1,
	PROCESS_OWNERID_APP            = 2,
	PROCESS_OWNERID_DEBUG          = 3,
	PROCESS_OWNERID_COMPAT         = 4,
	PROCESS_OWNERID_EXTEND         = 5,
	PROCESS_OWNERID_NWEB                = 6,
	PROCESS_OWNERID_SHARED              = 7,
	PROCESS_OWNERID_APP_TEMP_ALLOW      = 8,
	PROCESS_OWNERID_NWEB_130            = 9,
	PROCESS_OWNERID_APP_TEMP_ALLOW_130  = 10,
	PROCESS_OWNERID_ENTERPRISE_RESIGN   = 11,
	PROCESS_OWNERID_PROD_MAX            = 11,
	DIJUN_XPM_OWNERID_TYPE_MAX          = 32,
};

#define DIJUN_XPM_PAGE_SIZE                4096ULL
#define DIJUN_XPM_MAX_REGION_LEN           (4ULL << 30)
#define DIJUN_XPM_DEFAULT_USER_VA_LIMIT    (1ULL << 48)
#define DIJUN_XPM_MAX_REGIONS_PER_PROC     8U
#define DIJUN_XPM_HASH_BITS                6U
#define DIJUN_XPM_HASH_BUCKETS             (1U << DIJUN_XPM_HASH_BITS)
#define DIJUN_XPM_MAX_TRACKED_PROCS        4096U

_Static_assert(sizeof(struct xpm_region_info_s) == 0x58U,
	       "xpm_region_info_s must be 88 bytes (0x58) matching xpm_config");
_Static_assert(offsetof(struct xpm_region_info_s, api_version) == 0x54U,
	       "api_version must sit at offset 0x54");
_Static_assert(sizeof(struct xpm_ownerid_info_s) == 0x48U,
	       "xpm_ownerid_info_s must be 72 bytes (0x48)");
_Static_assert(sizeof(struct jitfort_whitelist_s) == 0x0b48U,
	       "jitfort_whitelist_s must be 2888 bytes (0x0b48)");
_Static_assert(sizeof(struct xpm_cloud_cfg_info_s) == 0x18U,
	       "xpm_cloud_cfg_info_s must be 24 bytes (0x18)");
_Static_assert(sizeof(struct ro_seal_cmd_info) == 0x80U,
	       "ro_seal_cmd_info must be 128 bytes (0x80)");
_Static_assert(SET_XPM_REGION_CMD == 0x40587801UL,
	       "SET_XPM_REGION_CMD must equal 0x40587801");
_Static_assert(SET_XPM_OWNERID_CMD == 0x40587802UL,
	       "SET_XPM_OWNERID_CMD must equal 0x40587802");
_Static_assert(SET_XPM_JITFORT_ENABLE_CMD == 0x40087803UL,
	       "SET_XPM_JITFORT_ENABLE_CMD must equal 0x40087803");
_Static_assert(SET_XPM_JITFORT_DISABLE_CMD == 0x40087804UL,
	       "SET_XPM_JITFORT_DISABLE_CMD must equal 0x40087804");
_Static_assert(SET_XPM_PROCESS_OWNERID_CMD == 0x40487805UL,
	       "SET_XPM_PROCESS_OWNERID_CMD must equal 0x40487805");
_Static_assert(SET_XPM_JITFORT_WHITELIST_CMD == 0x4b487806UL,
	       "SET_XPM_JITFORT_WHITELIST_CMD must equal 0x4b487806");
_Static_assert(SET_XPM_SECURITY_POLICY_FROM_CLOUD_CFG == 0x40187807UL,
	       "SET_XPM_SECURITY_POLICY_FROM_CLOUD_CFG must equal 0x40187807");
_Static_assert(sizeof(struct xpm_app_dist_info_s) == 0x40U,
	       "xpm_app_dist_info_s must be 64 bytes (0x40)");
_Static_assert(SET_XPM_APP_DIST_TYPE_CMD == 0x40407808UL,
	       "SET_XPM_APP_DIST_TYPE_CMD must equal 0x40407808");

/* -------------------------------------------------------------------------
 * 2. /dev/code_sign UAPI constants (vfs_dev_codesign.h + linux/code_sign.h)
 * ------------------------------------------------------------------------- */
#define DEV_CODESIGN_VFS_MINOR_REF             0x21
#define HM_CODESIGN_IOCTL_BASE                 'k'
#define HM_CODESIGN_ADD_CERT_CHAIN_ID          1
#define HM_CODESIGN_RM_CERT_CHAIN_ID           2
#define HM_CODESIGN_MANAGE_VERITY_ID           3
#define HM_CODESIGN_ADD_ENP_RESIGN_CERT_ID     4
#define HM_CODESIGN_RM_ENP_RESIGN_CERT_ID      5
#define HM_CODESIGN_ACTIVATE_KEYRING_CERT_ID   0x10
#define HM_CODESIGN_DEACTIVATE_KEYRING_CERT_ID 0x11
#define HM_CODESIGN_SET_ENP_DEVICE_FLAG_ID     0x20

struct cert_chain_info_s {
	uint32_t signing_length;
	uint32_t issuer_length;
	uint64_t signing_ptr;
	uint64_t issuer_ptr;
	uint32_t path_len;
	uint32_t cert_type;
	uint64_t appid_ptr;
	uint32_t appid_len;
	uint32_t cert_size;
	uint64_t cert_ptr;
	uint8_t __reserved[8];
};

struct manage_verity_arg_s {
	uint32_t op;
	uint64_t buf_ptr;
};

struct cert_toggle_info_s {
	uint64_t cert_ptr;
	uint32_t cert_length;
	uint8_t status; /* 0: before AFU, 1: under AFU */
	uint8_t type;   /* 1: local cert, 0: other types */
};

#define CODESIGN_ADD_CERT_CHAIN_CMD \
	_IOW(HM_CODESIGN_IOCTL_BASE, HM_CODESIGN_ADD_CERT_CHAIN_ID, struct cert_chain_info_s)
#define CODESIGN_REMOVE_CERT_CHAIN_CMD \
	_IOW(HM_CODESIGN_IOCTL_BASE, HM_CODESIGN_RM_CERT_CHAIN_ID, struct cert_chain_info_s)
#define CODESIGN_MANAGE_VERITY_CMD \
	_IOW(HM_CODESIGN_IOCTL_BASE, HM_CODESIGN_MANAGE_VERITY_ID, struct manage_verity_arg_s)
#define CODESIGN_ADD_ENP_RESIGN_CERT \
	_IOW(HM_CODESIGN_IOCTL_BASE, HM_CODESIGN_ADD_ENP_RESIGN_CERT_ID, struct cert_chain_info_s)
#define CODESIGN_RM_ENP_RESIGN_CERT \
	_IOW(HM_CODESIGN_IOCTL_BASE, HM_CODESIGN_RM_ENP_RESIGN_CERT_ID, struct cert_chain_info_s)
#define CODESIGN_ACTIVATE_KEYRING_CERT_CMD \
	_IOW(HM_CODESIGN_IOCTL_BASE, HM_CODESIGN_ACTIVATE_KEYRING_CERT_ID, struct cert_toggle_info_s)
#define CODESIGN_DEACTIVATE_KEYRING_CERT_CMD \
	_IOW(HM_CODESIGN_IOCTL_BASE, HM_CODESIGN_DEACTIVATE_KEYRING_CERT_ID, struct cert_toggle_info_s)
#define CODESIGN_SET_ENP_DEVICE_FLAG \
	_IOW(HM_CODESIGN_IOCTL_BASE, HM_CODESIGN_SET_ENP_DEVICE_FLAG_ID, uint8_t)

#define CODESIGN_AFU_ON                    1U
#define CODESIGN_AFU_OFF                   0U
#define CODESIGN_KEY_TYPE_LOCAL            1U
#define CODESIGN_KEY_TYPE_OTHER            0U

#define FS_VERITY_OP_GET_QUOTA_STAT        1U
#define FS_VERITY_OP_GET_QUOTA_CONFIG      2U
#define FS_VERITY_OP_SET_QUOTA_CONFIG      3U

enum dijun_codesign_cert_code_type {
	RELEASE_CODE_START     = 0x0,
	RELEASE_PLATFORM_CODE  = 0x1,
	RELEASE_AUTHED_CODE    = 0x2,
	RELEASE_DEVELOPER_CODE = 0x3,
	RELEASE_BLOCK_CODE     = 0x4,
	RELEASE_CODE_END       = 0x5,

	DEBUG_CODE_START       = 0x100,
	DEBUG_PLATFORM_CODE    = 0x101,
	DEBUG_AUTHED_CODE      = 0x102,
	DEBUG_DEVELOPER_CODE   = 0x103,
	DEBUG_BLOCK_CODE       = 0x104,
	DEBUG_DEBUG_CODE       = 0x105,
	DEBUG_CODE_END         = 0x106,

	MAY_LOCAL_CODE         = 0x201,
};

#define CERT_CHAIN_PATH_LEN_MAX            3U
#define DIJUN_CODESIGN_MAX_DN_LEN          2048U
#define DIJUN_CODESIGN_MAX_APPID_LEN       512U
#define DIJUN_CODESIGN_MAX_CERT_DER_LEN    16384U
#define DIJUN_CODESIGN_SHA256_LEN          32U
#define DIJUN_CODESIGN_SUMMARY_DN_LEN      256U
#define DIJUN_CODESIGN_HASH_BITS           6U
#define DIJUN_CODESIGN_HASH_BUCKETS        (1U << DIJUN_CODESIGN_HASH_BITS)

#define DIJUN_VERITY_QUOTA_DEFAULT_BYTES   (64ULL << 20)
#define DIJUN_VERITY_QUOTA_MIN_BYTES       4096ULL
#define DIJUN_VERITY_QUOTA_MAX_BYTES       (1ULL << 30)
#define DIJUN_VERITY_QUOTA_DEFAULT_FILES   65536U
#define DIJUN_VERITY_QUOTA_MAX_FILES       (1U << 20)

struct dijun_verity_quota_config {
	uint64_t max_bytes;
	uint32_t max_files;
	uint32_t reserved;
};

struct dijun_verity_quota_stat {
	uint64_t used_bytes;
	uint64_t max_bytes;
	uint32_t used_files;
	uint32_t max_files;
	uint32_t active_certs;
	uint32_t afu_active;
};

_Static_assert(sizeof(struct cert_chain_info_s) == 0x40U,
	       "cert_chain_info_s must be 64 bytes (0x40) matching libkey_enable.z.so");
_Static_assert(offsetof(struct cert_chain_info_s, signing_ptr) == 0x08U,
	       "signing_ptr offset must be 0x08");
_Static_assert(offsetof(struct cert_chain_info_s, appid_ptr) == 0x20U,
	       "appid_ptr offset must be 0x20");
_Static_assert(offsetof(struct cert_chain_info_s, cert_size) == 0x2cU,
	       "cert_size offset must be 0x2c");
_Static_assert(offsetof(struct cert_chain_info_s, cert_ptr) == 0x30U,
	       "cert_ptr offset must be 0x30");
_Static_assert(sizeof(struct manage_verity_arg_s) == 0x10U,
	       "manage_verity_arg_s must be 16 bytes (0x10)");
_Static_assert(sizeof(struct cert_toggle_info_s) == 0x10U,
	       "cert_toggle_info_s must be 16 bytes (0x10)");
_Static_assert(sizeof(struct dijun_verity_quota_config) == 0x10U,
	       "dijun_verity_quota_config must be 16 bytes");
_Static_assert(sizeof(struct dijun_verity_quota_stat) == 0x20U,
	       "dijun_verity_quota_stat must be 32 bytes");
_Static_assert(CODESIGN_ADD_CERT_CHAIN_CMD == 0x40406b01UL,
	       "CODESIGN_ADD_CERT_CHAIN_CMD must equal 0x40406b01");
_Static_assert(CODESIGN_REMOVE_CERT_CHAIN_CMD == 0x40406b02UL,
	       "CODESIGN_REMOVE_CERT_CHAIN_CMD must equal 0x40406b02");
_Static_assert(CODESIGN_MANAGE_VERITY_CMD == 0x40106b03UL,
	       "CODESIGN_MANAGE_VERITY_CMD must equal 0x40106b03");
_Static_assert(CODESIGN_ADD_ENP_RESIGN_CERT == 0x40406b04UL,
	       "CODESIGN_ADD_ENP_RESIGN_CERT must equal 0x40406b04");
_Static_assert(CODESIGN_RM_ENP_RESIGN_CERT == 0x40406b05UL,
	       "CODESIGN_RM_ENP_RESIGN_CERT must equal 0x40406b05");
_Static_assert(CODESIGN_ACTIVATE_KEYRING_CERT_CMD == 0x40106b10UL,
	       "CODESIGN_ACTIVATE_KEYRING_CERT_CMD must equal 0x40106b10");
_Static_assert(CODESIGN_DEACTIVATE_KEYRING_CERT_CMD == 0x40106b11UL,
	       "CODESIGN_DEACTIVATE_KEYRING_CERT_CMD must equal 0x40106b11");
_Static_assert(CODESIGN_SET_ENP_DEVICE_FLAG == 0x40016b20UL,
	       "CODESIGN_SET_ENP_DEVICE_FLAG must equal 0x40016b20");

/* -------------------------------------------------------------------------
 * 3. Shared XPM state structures & pure validation helpers
 * ------------------------------------------------------------------------- */
struct dijun_xpm_range {
	uint64_t start;
	uint64_t end;
};

struct dijun_xpm_proc_state {
	struct dijun_xpm_range regions[DIJUN_XPM_MAX_REGIONS_PER_PROC];
	uint32_t region_count;
	uint32_t id_type;
	uint32_t api_version;
	bool auto_region_bound;
	bool ownerid_bound;
	bool app_dist_bound;
	bool jitfort_enabled;
	uint8_t app_dist_type;
	uint64_t auto_region_len;
	uint64_t jitfort_param;
	char ownerid[MAX_OWNERID_LEN];
};

static inline uint32_t dijun_hash_u64_bucket(uint64_t val, uint32_t bits)
{
	if (bits == 0U || bits > 32U)
		return 0U;
	return (uint32_t)((val * 0x9e3779b97f4a7c15ULL) >> (64U - bits));
}

static inline int dijun_xpm_validate_region(uint64_t addr_base,
					    uint64_t length,
					    uint64_t user_va_limit,
					    uint64_t *out_end)
{
	uint64_t end;

	/*
	 * addr_base == 0 requests a kernel-deferred auto-base XPM region
	 * (libappspawn_common.z.so::InitXpmWithParam sends base=0, len=4 GiB).
	 * Non-zero addresses must be page-aligned (rejects 1..4095).
	 */
	if ((addr_base & (DIJUN_XPM_PAGE_SIZE - 1ULL)) != 0ULL)
		return -EINVAL;
	if (length == 0ULL || (length & (DIJUN_XPM_PAGE_SIZE - 1ULL)) != 0ULL)
		return -EINVAL;
	if (length > DIJUN_XPM_MAX_REGION_LEN)
		return -EINVAL;
	if ((~(uint64_t)0U) - addr_base < length)
		return -EINVAL;
	end = addr_base + length;
	if (end <= addr_base || end > user_va_limit)
		return -EINVAL;
	if (out_end)
		*out_end = end;
	return 0;
}

static inline int dijun_xpm_apply_region(struct dijun_xpm_proc_state *st,
					 uint64_t addr_base,
					 uint64_t length,
					 uint32_t api_version,
					 uint64_t user_va_limit)
{
	uint64_t end = 0ULL;
	uint32_t i;
	int rc;

	if (!st)
		return -EINVAL;
	rc = dijun_xpm_validate_region(addr_base, length, user_va_limit, &end);
	if (rc != 0)
		return rc;

	/*
	 * Keep deferred auto-base reservation separate from fixed [start, end)
	 * intervals so base=0 len=4GiB does not falsely shadow fixed regions
	 * below 4 GiB, and never gets exposed as a fake VA to /proc/<pid>/xpm_region.
	 */
	if (addr_base == 0ULL) {
		if (st->auto_region_bound) {
			if (st->auto_region_len != length)
				return -EEXIST;
			if (api_version != 0U)
				st->api_version = api_version;
			return 0;
		}
		st->auto_region_len = length;
		st->auto_region_bound = true;
		if (api_version != 0U)
			st->api_version = api_version;
		return 0;
	}

	for (i = 0U; i < st->region_count; i++) {
		if (addr_base < st->regions[i].end && end > st->regions[i].start)
			return -EEXIST;
	}
	if (st->region_count >= DIJUN_XPM_MAX_REGIONS_PER_PROC)
		return -ENOSPC;

	st->regions[st->region_count].start = addr_base;
	st->regions[st->region_count].end = end;
	st->region_count++;
	if (api_version != 0U)
		st->api_version = api_version;
	return 0;
}

static inline int dijun_xpm_validate_ownerid_fields(uint32_t id_type,
						    const char *ownerid_buf)
{
	const void *nul;

	if (!ownerid_buf)
		return -EINVAL;
	if (id_type >= DIJUN_XPM_OWNERID_TYPE_MAX)
		return -EINVAL;
	nul = memchr(ownerid_buf, '\0', MAX_OWNERID_LEN);
	if (!nul)
		return -EINVAL;
	return 0;
}

static inline int dijun_xpm_apply_ownerid(struct dijun_xpm_proc_state *st,
					  uint32_t id_type,
					  const char *ownerid_buf,
					  uint32_t api_version)
{
	size_t slen;
	int rc;

	if (!st)
		return -EINVAL;
	rc = dijun_xpm_validate_ownerid_fields(id_type, ownerid_buf);
	if (rc != 0)
		return rc;

	slen = strlen(ownerid_buf);
	if (st->ownerid_bound && st->id_type != PROCESS_OWNERID_UNINIT) {
		if (st->id_type != id_type || strcmp(st->ownerid, ownerid_buf) != 0)
			return -EEXIST;
		if (api_version != 0U)
			st->api_version = api_version;
		return 0;
	}

	st->id_type = id_type;
	memset(st->ownerid, 0, sizeof(st->ownerid));
	if (slen > 0U)
		memcpy(st->ownerid, ownerid_buf, slen);
	st->ownerid_bound = (id_type != PROCESS_OWNERID_UNINIT || slen > 0U);
	if (api_version != 0U)
		st->api_version = api_version;
	return 0;
}

enum dijun_xpm_jitfort_arg_kind {
	DIJUN_XPM_JITFORT_ARG_SCALAR = 0,
	DIJUN_XPM_JITFORT_ARG_UPTR   = 1,
};

static inline int
dijun_xpm_classify_jitfort_arg(uint64_t raw_arg,
			       enum dijun_xpm_jitfort_arg_kind *out_kind)
{
	if (raw_arg <= 1ULL) {
		if (out_kind)
			*out_kind = DIJUN_XPM_JITFORT_ARG_SCALAR;
		return 0;
	}
	if (raw_arg < DIJUN_XPM_PAGE_SIZE)
		return -EINVAL;
	if (out_kind)
		*out_kind = DIJUN_XPM_JITFORT_ARG_UPTR;
	return 0;
}

static inline int dijun_xpm_validate_jitfort_val(uint64_t val)
{
	return (val <= 1ULL) ? 0 : -EINVAL;
}

static inline int
dijun_xpm_validate_app_dist(const struct xpm_app_dist_info_s *info)
{
	size_t i;

	if (!info)
		return -EINVAL;
	if (info->app_dist_type > DIJUN_XPM_APP_DIST_MAX)
		return -EINVAL;
	for (i = 0U; i < sizeof(info->reserved); i++) {
		if (info->reserved[i] != 0U)
			return -EINVAL;
	}
	return 0;
}

static inline int
dijun_xpm_apply_app_dist(struct dijun_xpm_proc_state *st,
			 const struct xpm_app_dist_info_s *info)
{
	int rc;

	if (!st)
		return -EINVAL;
	rc = dijun_xpm_validate_app_dist(info);
	if (rc != 0)
		return rc;

	if (st->app_dist_bound &&
	    st->app_dist_type != DIJUN_XPM_APP_DIST_NONE) {
		if (st->app_dist_type != info->app_dist_type)
			return -EEXIST;
		return 0;
	}

	st->app_dist_type = info->app_dist_type;
	st->app_dist_bound = (info->app_dist_type != DIJUN_XPM_APP_DIST_NONE);
	return 0;
}

static inline int dijun_xpm_validate_ro_seal(const struct xpm_cloud_cfg_info_s *cfg,
					     const struct ro_seal_cmd_info *ro)
{
	uint32_t i;

	if (!cfg || !ro)
		return -EINVAL;
	if (cfg->module_id >= XPM_MODULE_ID_MAX)
		return -EINVAL;
	if (cfg->cmd_args_size != sizeof(struct ro_seal_cmd_info))
		return -EINVAL;
	if (ro->cmd_id != cfg->cmd_id)
		return -EINVAL;
	for (i = 0U; i < MAX_ROSEAL_LEN; i++) {
		if (ro->__reserved1[i] != 0ULL)
			return -EINVAL;
	}
	return 0;
}

/* -------------------------------------------------------------------------
 * 4. Strict Canonical ASN.1 X.509 v1/v2/v3 DER Parser & Validator
 * ------------------------------------------------------------------------- */
struct dijun_x509_parsed {
	uint8_t version; /* 0=v1, 1=v2, 2=v3 */
	uint32_t rdn_subject_count;
	uint32_t rdn_issuer_count;
	size_t serial_len;
	size_t spki_bits_len;
	size_t sig_bits_len;
	char subject_dn[DIJUN_CODESIGN_SUMMARY_DN_LEN];
	char issuer_dn[DIJUN_CODESIGN_SUMMARY_DN_LEN];
};

static inline int dijun_der_read_tlv(const uint8_t *buf,
				     size_t len,
				     size_t *off,
				     uint8_t *out_tag,
				     const uint8_t **out_val,
				     size_t *out_vlen)
{
	size_t pos;
	uint8_t tag;
	uint8_t lb;
	size_t vlen = 0U;

	if (!buf || !off || !out_tag || !out_val || !out_vlen)
		return -EINVAL;
	pos = *off;
	if (pos >= len || len - pos < 2U)
		return -EBADMSG;

	tag = buf[pos++];
	lb = buf[pos++];
	if ((lb & 0x80U) == 0U) {
		vlen = (size_t)lb;
	} else {
		uint8_t nbytes = (uint8_t)(lb & 0x7fU);
		uint8_t i;

		/* Indefinite length (0x80) and >3-octet lengths are invalid in X.509 DER */
		if (nbytes == 0U || nbytes > 3U)
			return -EBADMSG;
		if (len - pos < (size_t)nbytes)
			return -EBADMSG;
		/* Canonical DER forbids leading 0x00 padding in multi-byte length */
		if (buf[pos] == 0x00U)
			return -EBADMSG;
		for (i = 0U; i < nbytes; i++)
			vlen = (vlen << 8U) | (size_t)buf[pos++];
		/* Canonical DER requires short form for lengths < 128 */
		if (vlen < 128U)
			return -EBADMSG;
	}

	if (vlen > len - pos)
		return -EBADMSG;

	*out_tag = tag;
	*out_val = buf + pos;
	*out_vlen = vlen;
	*off = pos + vlen;
	return 0;
}

static inline void dijun_dn_append_str(char *dst,
				       size_t cap,
				       size_t *cur,
				       const char *src,
				       size_t slen)
{
	size_t i;

	if (!dst || !cur || cap == 0U)
		return;
	for (i = 0U; i < slen && *cur + 1U < cap; i++) {
		uint8_t ch = (uint8_t)src[i];

		dst[*cur] = (ch >= 0x20U && ch <= 0x7eU) ? (char)ch : '?';
		(*cur)++;
	}
	dst[*cur] = '\0';
}

static inline const char *dijun_oid_short_attr(const uint8_t *oid, size_t olen)
{
	/* X.520 Name attributes: 2.5.4.x -> 0x55, 0x04, x */
	if (olen == 3U && oid[0] == 0x55U && oid[1] == 0x04U) {
		switch (oid[2]) {
		case 0x03U:
			return "CN";
		case 0x06U:
			return "C";
		case 0x07U:
			return "L";
		case 0x08U:
			return "ST";
		case 0x0aU:
			return "O";
		case 0x0bU:
			return "OU";
		default:
			break;
		}
	}
	return "OID";
}

static inline int dijun_x509_parse_alg_id(const uint8_t *buf, size_t len)
{
	size_t off = 0U;
	uint8_t tag = 0U;
	const uint8_t *oid = NULL;
	size_t olen = 0U;
	int rc;

	if (len == 0U)
		return -EBADMSG;
	rc = dijun_der_read_tlv(buf, len, &off, &tag, &oid, &olen);
	if (rc != 0 || tag != 0x06U || olen == 0U)
		return -EBADMSG;
	if (off < len) {
		const uint8_t *param = NULL;
		size_t plen = 0U;

		rc = dijun_der_read_tlv(buf, len, &off, &tag, &param, &plen);
		if (rc != 0 || off != len)
			return -EBADMSG;
	}
	return 0;
}

static inline int dijun_x509_parse_name(const uint8_t *buf,
					size_t len,
					char *out_dn,
					size_t dn_cap,
					uint32_t *out_rdn_cnt)
{
	size_t off = 0U;
	size_t dpos = 0U;
	uint32_t rdn_cnt = 0U;

	if (!buf || len == 0U || !out_dn || dn_cap < 2U)
		return -EBADMSG;
	out_dn[0] = '\0';

	while (off < len) {
		uint8_t set_tag = 0U;
		const uint8_t *set_val = NULL;
		size_t set_len = 0U;
		size_t soff = 0U;
		uint32_t atv_cnt = 0U;
		int rc;

		rc = dijun_der_read_tlv(buf, len, &off, &set_tag, &set_val, &set_len);
		if (rc != 0 || set_tag != 0x31U || set_len == 0U)
			return -EBADMSG;

		while (soff < set_len) {
			uint8_t seq_tag = 0U;
			const uint8_t *seq_val = NULL;
			size_t seq_len = 0U;
			size_t aoff = 0U;
			uint8_t oid_tag = 0U;
			const uint8_t *oid_val = NULL;
			size_t oid_len = 0U;
			uint8_t val_tag = 0U;
			const uint8_t *val_ptr = NULL;
			size_t val_len = 0U;
			const char *attr_name;

			rc = dijun_der_read_tlv(set_val, set_len, &soff,
						&seq_tag, &seq_val, &seq_len);
			if (rc != 0 || seq_tag != 0x30U || seq_len == 0U)
				return -EBADMSG;

			rc = dijun_der_read_tlv(seq_val, seq_len, &aoff,
						&oid_tag, &oid_val, &oid_len);
			if (rc != 0 || oid_tag != 0x06U || oid_len == 0U)
				return -EBADMSG;

			rc = dijun_der_read_tlv(seq_val, seq_len, &aoff,
						&val_tag, &val_ptr, &val_len);
			if (rc != 0 || aoff != seq_len || val_len == 0U)
				return -EBADMSG;

			/* Standard ASN.1 DirectoryString / IA5String / PrintableString tags */
			if (val_tag != 0x0cU && val_tag != 0x13U &&
			    val_tag != 0x14U && val_tag != 0x16U &&
			    val_tag != 0x1cU && val_tag != 0x1eU)
				return -EBADMSG;

			attr_name = dijun_oid_short_attr(oid_val, oid_len);
			if (dpos > 0U)
				dijun_dn_append_str(out_dn, dn_cap, &dpos, ", ", 2U);
			dijun_dn_append_str(out_dn, dn_cap, &dpos,
					    attr_name, strlen(attr_name));
			dijun_dn_append_str(out_dn, dn_cap, &dpos, "=", 1U);
			dijun_dn_append_str(out_dn, dn_cap, &dpos,
					    (const char *)val_ptr, val_len);
			atv_cnt++;
		}
		if (atv_cnt == 0U)
			return -EBADMSG;
		rdn_cnt++;
	}

	if (rdn_cnt == 0U || out_dn[0] == '\0')
		return -EBADMSG;
	if (out_rdn_cnt)
		*out_rdn_cnt = rdn_cnt;
	return 0;
}

static inline int dijun_x509_parse_der_into(const uint8_t *der,
					    size_t der_len,
					    struct dijun_x509_parsed *parsed)
{
	size_t top_off = 0U;
	uint8_t top_tag = 0U;
	const uint8_t *cert_body = NULL;
	size_t cert_len = 0U;
	size_t coff = 0U;
	uint8_t tbs_tag = 0U;
	const uint8_t *tbs = NULL;
	size_t tbs_len = 0U;
	uint8_t sig_alg_tag = 0U;
	const uint8_t *sig_alg = NULL;
	size_t sig_alg_len = 0U;
	uint8_t sig_val_tag = 0U;
	const uint8_t *sig_val = NULL;
	size_t sig_val_len = 0U;
	size_t toff = 0U;
	uint8_t ttag = 0U;
	const uint8_t *tval = NULL;
	size_t tlen = 0U;
	size_t voff = 0U;
	size_t spki_off = 0U;
	uint8_t last_opt_tag = 0U;
	int rc;

	if (!der)
		return -EFAULT;
	if (!parsed || der_len == 0U || der_len > DIJUN_CODESIGN_MAX_CERT_DER_LEN)
		return -EINVAL;

	memset(parsed, 0, sizeof(*parsed));

	/* 1. Outer Certificate ::= SEQUENCE (exact length consumption required) */
	rc = dijun_der_read_tlv(der, der_len, &top_off,
				&top_tag, &cert_body, &cert_len);
	if (rc != 0 || top_tag != 0x30U || top_off != der_len || cert_len == 0U)
		goto err_bad;

	/* 2. Certificate children: tbsCertificate, signatureAlgorithm, signatureValue */
	rc = dijun_der_read_tlv(cert_body, cert_len, &coff,
				&tbs_tag, &tbs, &tbs_len);
	if (rc != 0 || tbs_tag != 0x30U || tbs_len == 0U)
		goto err_bad;

	rc = dijun_der_read_tlv(cert_body, cert_len, &coff,
				&sig_alg_tag, &sig_alg, &sig_alg_len);
	if (rc != 0 || sig_alg_tag != 0x30U)
		goto err_bad;
	rc = dijun_x509_parse_alg_id(sig_alg, sig_alg_len);
	if (rc != 0)
		goto err_rc;

	rc = dijun_der_read_tlv(cert_body, cert_len, &coff,
				&sig_val_tag, &sig_val, &sig_val_len);
	if (rc != 0 || sig_val_tag != 0x03U || coff != cert_len ||
	    sig_val_len < 2U || sig_val[0] > 7U)
		goto err_bad;
	parsed->sig_bits_len = sig_val_len - 1U;

	/* 3. TBSCertificate: optional [0] Version + serialNumber */
	rc = dijun_der_read_tlv(tbs, tbs_len, &toff, &ttag, &tval, &tlen);
	if (rc != 0)
		goto err_bad;
	if (ttag == 0xa0U) {
		size_t ver_off = 0U;
		uint8_t ver_tag = 0U;
		const uint8_t *ver_val = NULL;
		size_t ver_len = 0U;

		rc = dijun_der_read_tlv(tval, tlen, &ver_off,
					&ver_tag, &ver_val, &ver_len);
		if (rc != 0 || ver_tag != 0x02U || ver_off != tlen ||
		    ver_len != 1U || ver_val[0] > 2U)
			goto err_bad;
		parsed->version = ver_val[0];

		rc = dijun_der_read_tlv(tbs, tbs_len, &toff, &ttag, &tval, &tlen);
		if (rc != 0)
			goto err_bad;
	}
	if (ttag != 0x02U || tlen == 0U || tlen > 64U)
		goto err_bad;
	parsed->serial_len = tlen;

	/* 4. TBSCertificate.signature AlgorithmIdentifier */
	rc = dijun_der_read_tlv(tbs, tbs_len, &toff, &ttag, &tval, &tlen);
	if (rc != 0 || ttag != 0x30U)
		goto err_bad;
	rc = dijun_x509_parse_alg_id(tval, tlen);
	if (rc != 0)
		goto err_rc;

	/* 5. TBSCertificate.issuer Name (must be non-empty!) */
	rc = dijun_der_read_tlv(tbs, tbs_len, &toff, &ttag, &tval, &tlen);
	if (rc != 0 || ttag != 0x30U)
		goto err_bad;
	rc = dijun_x509_parse_name(tval, tlen, parsed->issuer_dn,
				   sizeof(parsed->issuer_dn),
				   &parsed->rdn_issuer_count);
	if (rc != 0)
		goto err_rc;

	/* 6. TBSCertificate.validity ::= SEQUENCE { notBefore, notAfter } */
	rc = dijun_der_read_tlv(tbs, tbs_len, &toff, &ttag, &tval, &tlen);
	if (rc != 0 || ttag != 0x30U || tlen == 0U)
		goto err_bad;
	{
		uint8_t nb_tag = 0U, na_tag = 0U;
		const uint8_t *nb_val = NULL, *na_val = NULL;
		size_t nb_len = 0U, na_len = 0U;

		rc = dijun_der_read_tlv(tval, tlen, &voff, &nb_tag, &nb_val, &nb_len);
		if (rc != 0 || (nb_tag != 0x17U && nb_tag != 0x18U) || nb_len < 10U)
			goto err_bad;
		rc = dijun_der_read_tlv(tval, tlen, &voff, &na_tag, &na_val, &na_len);
		if (rc != 0 || (na_tag != 0x17U && na_tag != 0x18U) ||
		    na_len < 10U || voff != tlen)
			goto err_bad;
	}

	/* 7. TBSCertificate.subject Name (must be non-empty!) */
	rc = dijun_der_read_tlv(tbs, tbs_len, &toff, &ttag, &tval, &tlen);
	if (rc != 0 || ttag != 0x30U)
		goto err_bad;
	rc = dijun_x509_parse_name(tval, tlen, parsed->subject_dn,
				   sizeof(parsed->subject_dn),
				   &parsed->rdn_subject_count);
	if (rc != 0)
		goto err_rc;

	/* 8. TBSCertificate.subjectPublicKeyInfo ::= SEQUENCE { alg, BIT STRING } */
	rc = dijun_der_read_tlv(tbs, tbs_len, &toff, &ttag, &tval, &tlen);
	if (rc != 0 || ttag != 0x30U || tlen == 0U)
		goto err_bad;
	{
		uint8_t pk_alg_tag = 0U, pk_bs_tag = 0U;
		const uint8_t *pk_alg = NULL, *pk_bs = NULL;
		size_t pk_alg_len = 0U, pk_bs_len = 0U;

		rc = dijun_der_read_tlv(tval, tlen, &spki_off,
					&pk_alg_tag, &pk_alg, &pk_alg_len);
		if (rc != 0 || pk_alg_tag != 0x30U)
			goto err_bad;
		rc = dijun_x509_parse_alg_id(pk_alg, pk_alg_len);
		if (rc != 0)
			goto err_rc;

		rc = dijun_der_read_tlv(tval, tlen, &spki_off,
					&pk_bs_tag, &pk_bs, &pk_bs_len);
		if (rc != 0 || pk_bs_tag != 0x03U || spki_off != tlen ||
		    pk_bs_len < 2U || pk_bs[0] > 7U)
			goto err_bad;
		parsed->spki_bits_len = pk_bs_len - 1U;
	}

	/* 9. Optional [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions (strict order) */
	while (toff < tbs_len) {
		uint8_t opt_tag = 0U;
		const uint8_t *opt_val = NULL;
		size_t opt_len = 0U;

		rc = dijun_der_read_tlv(tbs, tbs_len, &toff,
					&opt_tag, &opt_val, &opt_len);
		if (rc != 0 || opt_tag <= last_opt_tag)
			goto err_bad;
		if (opt_tag == 0x81U || opt_tag == 0x82U) {
			if (parsed->version < 1U || opt_len == 0U)
				goto err_bad;
		} else if (opt_tag == 0xa3U) {
			size_t eoff = 0U;
			uint8_t eseq_tag = 0U;
			const uint8_t *eseq = NULL;
			size_t eseq_len = 0U;

			if (parsed->version != 2U || opt_len == 0U)
				goto err_bad;
			rc = dijun_der_read_tlv(opt_val, opt_len, &eoff,
						&eseq_tag, &eseq, &eseq_len);
			if (rc != 0 || eseq_tag != 0x30U ||
			    eoff != opt_len || eseq_len == 0U)
				goto err_bad;
		} else {
			goto err_bad;
		}
		last_opt_tag = opt_tag;
	}

	return 0;

err_bad:
	rc = -EBADMSG;
err_rc:
	memset(parsed, 0, sizeof(*parsed));
	return rc;
}

static inline int dijun_x509_parse_der(const uint8_t *der,
				       size_t der_len,
				       struct dijun_x509_parsed *out)
{
	if (!der)
		return -EFAULT;
	if (der_len == 0U || der_len > DIJUN_CODESIGN_MAX_CERT_DER_LEN)
		return -EINVAL;
	if (out)
		return dijun_x509_parse_der_into(der, der_len, out);
	{
		struct dijun_x509_parsed scratch;

		return dijun_x509_parse_der_into(der, der_len, &scratch);
	}
}

/* -------------------------------------------------------------------------
 * 5. Shared CodeSign Metadata & Quota Validation Helpers
 * ------------------------------------------------------------------------- */
static inline int dijun_codesign_check_cert_type(uint32_t cert_type,
						 bool *out_is_debug)
{
	if (cert_type > RELEASE_CODE_START && cert_type < RELEASE_CODE_END) {
		if (out_is_debug)
			*out_is_debug = false;
		return 0;
	}
	if (cert_type > DEBUG_CODE_START && cert_type < DEBUG_CODE_END) {
		if (out_is_debug)
			*out_is_debug = true;
		return 0;
	}
	if (cert_type == MAY_LOCAL_CODE) {
		if (out_is_debug)
			*out_is_debug = false;
		return 0;
	}
	return -EINVAL;
}

static inline int dijun_codesign_validate_chain_meta(const struct cert_chain_info_s *info,
						     bool require_der,
						     bool *out_is_debug)
{
	uint32_t i;

	if (!info)
		return -EFAULT;
	if (info->path_len == 0U || info->path_len > CERT_CHAIN_PATH_LEN_MAX)
		return -EINVAL;
	if (info->signing_length == 0U ||
	    info->signing_length > DIJUN_CODESIGN_MAX_DN_LEN)
		return -EINVAL;
	if (info->issuer_length == 0U ||
	    info->issuer_length > DIJUN_CODESIGN_MAX_DN_LEN)
		return -EINVAL;
	if (info->signing_ptr == 0ULL || info->issuer_ptr == 0ULL)
		return -EFAULT;
	if (info->appid_len > DIJUN_CODESIGN_MAX_APPID_LEN)
		return -EINVAL;
	if (info->appid_len > 0U && info->appid_ptr == 0ULL)
		return -EFAULT;

	if (require_der) {
		if (info->cert_size == 0U ||
		    info->cert_size > DIJUN_CODESIGN_MAX_CERT_DER_LEN)
			return -EINVAL;
		if (info->cert_ptr == 0ULL)
			return -EFAULT;
	} else {
		if (info->cert_size > DIJUN_CODESIGN_MAX_CERT_DER_LEN)
			return -EINVAL;
		if (info->cert_size == 0U && info->cert_ptr != 0ULL)
			return -EINVAL;
		if (info->cert_size > 0U && info->cert_ptr == 0ULL)
			return -EFAULT;
	}

	for (i = 0U; i < sizeof(info->__reserved); i++) {
		if (info->__reserved[i] != 0U)
			return -EINVAL;
	}
	return dijun_codesign_check_cert_type(info->cert_type, out_is_debug);
}

static inline int dijun_codesign_normalize_dn_buf(char *buf, uint32_t raw_len)
{
	uint32_t eff_len = raw_len;
	uint32_t i;

	if (!buf || raw_len == 0U)
		return -EINVAL;
	buf[raw_len] = '\0';
	if (buf[raw_len - 1U] == '\0')
		eff_len = raw_len - 1U;
	if (eff_len == 0U)
		return -EINVAL;
	for (i = 0U; i < eff_len; i++) {
		if (buf[i] == '\0')
			return -EINVAL;
	}
	return 0;
}

static inline int dijun_codesign_validate_toggle_meta(const struct cert_toggle_info_s *tog)
{
	if (!tog)
		return -EFAULT;
	if (tog->status != CODESIGN_AFU_OFF && tog->status != CODESIGN_AFU_ON)
		return -EINVAL;
	if (tog->type != CODESIGN_KEY_TYPE_OTHER &&
	    tog->type != CODESIGN_KEY_TYPE_LOCAL)
		return -EINVAL;
	if (tog->cert_length == 0U ||
	    tog->cert_length > DIJUN_CODESIGN_MAX_CERT_DER_LEN)
		return -EINVAL;
	if (tog->cert_ptr == 0ULL)
		return -EFAULT;
	return 0;
}

static inline int dijun_codesign_validate_quota_cfg(const struct dijun_verity_quota_config *cfg)
{
	if (!cfg)
		return -EFAULT;
	if (cfg->reserved != 0U)
		return -EINVAL;
	if (cfg->max_bytes < DIJUN_VERITY_QUOTA_MIN_BYTES ||
	    cfg->max_bytes > DIJUN_VERITY_QUOTA_MAX_BYTES)
		return -EINVAL;
	if (cfg->max_files == 0U ||
	    cfg->max_files > DIJUN_VERITY_QUOTA_MAX_FILES)
		return -EINVAL;
	return 0;
}

/* -------------------------------------------------------------------------
 * 5b. Production XPM owner policy, FS_IOC_ENABLE_CODE_SIGN ABI, and
 *     canonical DER PKCS#7 signedAttrs OwnerId extractor (shared host+kernel)
 * ------------------------------------------------------------------------- */
#define DIJUN_FS_VERITY_CS_FLAG_MERKLE_INLINED	0x00000001U
#define DIJUN_FS_VERITY_CS_FLAG_DESC_MASK	0x0000000fU
#define DIJUN_FS_VERITY_CS_FLAG_ALL_MASK	0x0000006fU

struct dijun_code_sign_enable_arg_abi {
	uint32_t version;
	uint32_t hash_algorithm;
	uint32_t block_size;
	uint32_t salt_size;
	uint64_t salt_ptr;
	uint32_t sig_size;
	uint32_t __reserved1;
	uint64_t sig_ptr;
	uint64_t __reserved2[5];
	uint32_t __reserved3;
	uint32_t pgtypeinfo_size;
	uint64_t pgtypeinfo_off;
	uint64_t tree_offset;
	uint64_t root_hash_ptr;
	uint64_t data_size;
	uint32_t flags;
	uint32_t cs_version;
};

#define DIJUN_FS_IOC_ENABLE_CODE_SIGN \
	_IOW('f', 200, struct dijun_code_sign_enable_arg_abi)

_Static_assert(sizeof(struct dijun_code_sign_enable_arg_abi) == 128U,
	       "code_sign_enable_arg ABI must be 128 bytes");
_Static_assert(DIJUN_FS_IOC_ENABLE_CODE_SIGN == 0x408066c8UL,
	       "FS_IOC_ENABLE_CODE_SIGN must equal 0x408066c8");

static inline int dijun_codesign_validate_enable_arg(
	const struct dijun_code_sign_enable_arg_abi *arg,
	uint64_t file_size)
{
	uint64_t data_size;
	uint32_t desc_flags;
	size_t i;

	if (!arg)
		return -EFAULT;
	if (arg->version != 1U || arg->cs_version > 2U)
		return -EINVAL;
	if (arg->__reserved1 != 0U || arg->__reserved3 != 0U)
		return -EINVAL;
	for (i = 0U; i < 5U; i++) {
		if (arg->__reserved2[i] != 0ULL)
			return -EINVAL;
	}
	if ((arg->flags & ~DIJUN_FS_VERITY_CS_FLAG_ALL_MASK) != 0U)
		return -EINVAL;
	if (arg->block_size < 1024U || arg->block_size > 4096U ||
	    (arg->block_size & (arg->block_size - 1U)) != 0U)
		return -EINVAL;
	if (arg->hash_algorithm != 1U && arg->hash_algorithm != 2U)
		return -EINVAL;
	if (arg->salt_size > 32U)
		return -EMSGSIZE;
	if (arg->sig_size == 0U)
		return -EINVAL;
	if (arg->sig_size > (16384U - 256U))
		return -EMSGSIZE;
	if (arg->sig_ptr == 0ULL)
		return -EFAULT;

	desc_flags = arg->flags & DIJUN_FS_VERITY_CS_FLAG_DESC_MASK;
	if (arg->data_size == 0ULL &&
	    (desc_flags & DIJUN_FS_VERITY_CS_FLAG_MERKLE_INLINED) == 0U) {
		data_size = file_size;
	} else {
		if (arg->data_size == 0ULL || arg->data_size > file_size)
			return -EINVAL;
		if (arg->data_size < file_size) {
			if ((desc_flags & DIJUN_FS_VERITY_CS_FLAG_MERKLE_INLINED) == 0U)
				return -EINVAL;
			if ((arg->data_size & (DIJUN_XPM_PAGE_SIZE - 1ULL)) != 0ULL)
				return -EINVAL;
			if ((arg->data_size & ((uint64_t)arg->block_size - 1ULL)) != 0ULL)
				return -EINVAL;
		}
		data_size = arg->data_size;
	}

	if (data_size < file_size) {
		if ((arg->tree_offset & ((uint64_t)arg->block_size - 1ULL)) != 0ULL)
			return -EINVAL;
		if (arg->tree_offset < data_size || arg->tree_offset > file_size)
			return -EINVAL;
	} else if (arg->tree_offset != 0ULL) {
		return -EINVAL;
	}

	if (arg->cs_version == 2U) {
		if (arg->pgtypeinfo_off > file_size ||
		    (uint64_t)arg->pgtypeinfo_size > file_size - arg->pgtypeinfo_off)
			return -EINVAL;
	} else if (arg->pgtypeinfo_off != 0ULL || arg->pgtypeinfo_size != 0U) {
		return -EINVAL;
	}

	return 0;
}

static inline int dijun_der_read_tlv_portable(const uint8_t *buf, size_t len,
					      size_t *pos, uint8_t *tag_out,
					      const uint8_t **val_out,
					      size_t *vlen_out)
{
	size_t p = *pos;
	uint8_t tag, lb;
	size_t vlen = 0U;

	if (p + 2U > len)
		return -EBADMSG;
	tag = buf[p++];
	lb = buf[p++];
	if ((lb & 0x80U) == 0U) {
		vlen = (size_t)lb;
	} else {
		unsigned int nbytes = (unsigned int)(lb & 0x7fU);
		unsigned int i;

		if (nbytes == 0U || nbytes > 4U || p + nbytes > len)
			return -EBADMSG;
		if (buf[p] == 0U)
			return -EBADMSG;
		for (i = 0U; i < nbytes; i++)
			vlen = (vlen << 8U) | (size_t)buf[p++];
		if (vlen < 128U)
			return -EBADMSG;
	}
	if (vlen > len - p)
		return -EBADMSG;
	*tag_out = tag;
	*val_out = buf + p;
	*vlen_out = vlen;
	*pos = p + vlen;
	return 0;
}

/*
 * Canonical DER CMS/PKCS#7 signedAttrs Huawei OwnerId extractor.
 * Mirrors fs/verity/signature.c::fsverity_extract_pkcs7_ownerid().
 * Only inspects SignerInfo.[0] signedAttrs (0xa0); never unsignedAttrs (0xa1).
 */
static inline int dijun_pkcs7_extract_ownerid(const uint8_t *sig, size_t sig_len,
					      char *out, size_t out_cap)
{
	static const uint8_t oid_signed_data[] = {
		0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
	};
	static const uint8_t oid_ownerid[] = {
		0x2b, 0x06, 0x01, 0x04, 0x01, 0x8f, 0x5b,
		0x02, 0x82, 0x78, 0x01, 0x04, 0x01,
	};
	size_t pos = 0U, ci_pos = 0U, sd_pos = 0U, sis_pos = 0U;
	uint8_t tag = 0U;
	const uint8_t *ci = NULL, *oid = NULL, *c0 = NULL, *sd = NULL;
	const uint8_t *sis = NULL, *val = NULL;
	size_t ci_len = 0U, oid_len = 0U, c0_len = 0U, sd_len = 0U;
	size_t sis_len = 0U, vlen = 0U;
	unsigned int signer_count = 0U;
	bool found = false;

	if (!out || out_cap == 0U)
		return -EINVAL;
	out[0] = '\0';
	if (!sig || sig_len == 0U)
		return -EBADMSG;

	if (dijun_der_read_tlv_portable(sig, sig_len, &pos, &tag, &ci, &ci_len) ||
	    tag != 0x30U || pos != sig_len)
		return -EBADMSG;
	if (dijun_der_read_tlv_portable(ci, ci_len, &ci_pos, &tag, &oid, &oid_len) ||
	    tag != 0x06U || oid_len != sizeof(oid_signed_data) ||
	    memcmp(oid, oid_signed_data, sizeof(oid_signed_data)) != 0)
		return -EBADMSG;
	if (dijun_der_read_tlv_portable(ci, ci_len, &ci_pos, &tag, &c0, &c0_len) ||
	    tag != 0xa0U || ci_pos != ci_len)
		return -EBADMSG;

	pos = 0U;
	if (dijun_der_read_tlv_portable(c0, c0_len, &pos, &tag, &sd, &sd_len) ||
	    tag != 0x30U || pos != c0_len)
		return -EBADMSG;
	if (dijun_der_read_tlv_portable(sd, sd_len, &sd_pos, &tag, &val, &vlen) ||
	    tag != 0x02U)
		return -EBADMSG;
	if (dijun_der_read_tlv_portable(sd, sd_len, &sd_pos, &tag, &val, &vlen) ||
	    tag != 0x31U)
		return -EBADMSG;
	if (dijun_der_read_tlv_portable(sd, sd_len, &sd_pos, &tag, &val, &vlen) ||
	    tag != 0x30U)
		return -EBADMSG;
	while (sd_pos < sd_len) {
		if (dijun_der_read_tlv_portable(sd, sd_len, &sd_pos, &tag, &val, &vlen))
			return -EBADMSG;
		if (tag == 0xa0U || tag == 0xa1U)
			continue;
		if (tag == 0x31U && sd_pos == sd_len) {
			sis = val;
			sis_len = vlen;
			break;
		}
		return -EBADMSG;
	}
	if (!sis || sis_len == 0U)
		return -EBADMSG;

	while (sis_pos < sis_len) {
		const uint8_t *si = NULL;
		size_t si_len = 0U, si_pos = 0U;

		signer_count++;
		if (signer_count > 1U)
			return -EBADMSG;

		if (dijun_der_read_tlv_portable(sis, sis_len, &sis_pos, &tag, &si, &si_len) ||
		    tag != 0x30U)
			return -EBADMSG;
		if (dijun_der_read_tlv_portable(si, si_len, &si_pos, &tag, &val, &vlen) ||
		    tag != 0x02U)
			return -EBADMSG;
		if (dijun_der_read_tlv_portable(si, si_len, &si_pos, &tag, &val, &vlen) ||
		    (tag != 0x30U && tag != 0x80U))
			return -EBADMSG;
		if (dijun_der_read_tlv_portable(si, si_len, &si_pos, &tag, &val, &vlen) ||
		    tag != 0x30U)
			return -EBADMSG;
		if (dijun_der_read_tlv_portable(si, si_len, &si_pos, &tag, &val, &vlen))
			return -EBADMSG;
		if (tag == 0xa0U) {
			const uint8_t *sa = val;
			size_t sa_len = vlen, sa_pos = 0U;

			while (sa_pos < sa_len) {
				const uint8_t *attr = NULL, *aoid = NULL;
				const uint8_t *aset = NULL, *astr = NULL;
				size_t attr_len = 0U, aoid_len = 0U;
				size_t aset_len = 0U, astr_len = 0U;
				size_t attr_pos = 0U, aset_pos = 0U, i;

				if (dijun_der_read_tlv_portable(sa, sa_len, &sa_pos, &tag,
								&attr, &attr_len) ||
				    tag != 0x30U)
					return -EBADMSG;
				if (dijun_der_read_tlv_portable(attr, attr_len, &attr_pos,
								&tag, &aoid, &aoid_len) ||
				    tag != 0x06U)
					return -EBADMSG;
				if (aoid_len != sizeof(oid_ownerid) ||
				    memcmp(aoid, oid_ownerid, sizeof(oid_ownerid)) != 0)
					continue;
				if (dijun_der_read_tlv_portable(attr, attr_len, &attr_pos,
								&tag, &aset, &aset_len) ||
				    tag != 0x31U || attr_pos != attr_len)
					return -EBADMSG;
				if (dijun_der_read_tlv_portable(aset, aset_len, &aset_pos,
								&tag, &astr, &astr_len) ||
				    tag != 0x0cU || aset_pos != aset_len)
					return -EBADMSG;
				if (astr_len == 0U || astr_len >= out_cap)
					return -EBADMSG;
				for (i = 0U; i < astr_len; i++) {
					if (astr[i] < 0x21U || astr[i] > 0x7eU)
						return -EBADMSG;
				}
				if (found) {
					if (strlen(out) != astr_len ||
					    memcmp(out, astr, astr_len) != 0)
						return -EBADMSG;
				} else {
					memcpy(out, astr, astr_len);
					out[astr_len] = '\0';
					found = true;
				}
			}
			if (dijun_der_read_tlv_portable(si, si_len, &si_pos, &tag, &val, &vlen))
				return -EBADMSG;
		}
		if (tag != 0x30U)
			return -EBADMSG;
		if (dijun_der_read_tlv_portable(si, si_len, &si_pos, &tag, &val, &vlen) ||
		    tag != 0x04U || vlen == 0U)
			return -EBADMSG;
		if (si_pos < si_len) {
			if (dijun_der_read_tlv_portable(si, si_len, &si_pos, &tag, &val, &vlen) ||
			    tag != 0xa1U || si_pos != si_len)
				return -EBADMSG;
		}
	}
	return signer_count == 1U ? 0 : -EBADMSG;
}

static inline int dijun_xpm_validate_prod_owner(uint32_t id_type,
						const char owner[MAX_OWNERID_LEN])
{
	size_t len, i;

	if (!owner)
		return -EINVAL;
	if (id_type < PROCESS_OWNERID_SYSTEM || id_type > PROCESS_OWNERID_PROD_MAX)
		return -EINVAL;
	len = strnlen(owner, MAX_OWNERID_LEN);
	if (len >= MAX_OWNERID_LEN)
		return -EINVAL;
	for (i = len; i < MAX_OWNERID_LEN; i++) {
		if (owner[i] != '\0')
			return -EINVAL;
	}
	if (len == 0U &&
	    (id_type == PROCESS_OWNERID_APP ||
	     id_type == PROCESS_OWNERID_APP_TEMP_ALLOW ||
	     id_type == PROCESS_OWNERID_APP_TEMP_ALLOW_130 ||
	     id_type == PROCESS_OWNERID_ENTERPRISE_RESIGN))
		return -EINVAL;
	for (i = 0U; i < len; i++) {
		unsigned char c = (unsigned char)owner[i];

		if (c < 0x21U || c > 0x7eU)
			return -EINVAL;
	}
	return 0;
}

/*
 * Production XPM owner-policy decision model mirroring mm/dijun_xpm.c.
 * Returns 0 on admit, -EACCES on owner/trust denial, -EKEYREJECTED on unsigned.
 */
static inline int dijun_xpm_eval_owner_policy(bool trust_root_ready,
					      bool is_verity_signed,
					      bool is_system_ro_erofs,
					      uint32_t proc_id_type,
					      bool proc_owner_locked,
					      const char *proc_owner,
					      const char *file_owner)
{
	if (!trust_root_ready)
		return -EACCES;
	if (is_system_ro_erofs)
		return 0;
	if (!is_verity_signed)
		return -EKEYREJECTED;

	if (!file_owner || file_owner[0] == '\0' ||
	    strcmp(file_owner, "SHARED_LIB_ID") == 0 ||
	    strcmp(file_owner, "SYSTEM_LIB_ID") == 0)
		return 0;

	if (!proc_owner_locked)
		return -EACCES;
	if (strcmp(file_owner, "DEBUG_LIB_ID") == 0)
		return proc_id_type == PROCESS_OWNERID_DEBUG ? 0 : -EACCES;

	if (proc_id_type < PROCESS_OWNERID_SYSTEM ||
	    proc_id_type > PROCESS_OWNERID_PROD_MAX)
		return -EACCES;
	if (!proc_owner || proc_owner[0] == '\0')
		return -EACCES;
	return strcmp(proc_owner, file_owner) == 0 ? 0 : -EACCES;
}

static inline bool dijun_codesign_caller_allowed(uint32_t euid, bool has_cap_sys_admin)
{
	return euid == 0U || has_cap_sys_admin;
}

static inline bool dijun_xpm_ioctl_caller_allowed(bool trust_root_ready,
						  bool has_cap_sys_admin)
{
	return trust_root_ready && has_cap_sys_admin;
}

/* -------------------------------------------------------------------------
 * 6. Portable FIPS 180-4 SHA-256 for userspace tests (kernel uses vmlinux sha256)
 * ------------------------------------------------------------------------- */
#ifndef __KERNEL__
static inline uint32_t dijun_rotr32(uint32_t x, unsigned int n)
{
	return (x >> n) | (x << (32U - n));
}

static inline void dijun_sha256_block(uint32_t st[8], const uint8_t blk[64])
{
	static const uint32_t k[64] = {
		0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
		0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
		0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
		0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
		0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
		0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
		0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
		0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
		0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
		0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
		0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
		0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
		0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
		0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
		0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
		0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
	};
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;
	unsigned int i;

	for (i = 0U; i < 16U; i++) {
		w[i] = ((uint32_t)blk[i * 4U] << 24U) |
		       ((uint32_t)blk[i * 4U + 1U] << 16U) |
		       ((uint32_t)blk[i * 4U + 2U] << 8U) |
		       (uint32_t)blk[i * 4U + 3U];
	}
	for (i = 16U; i < 64U; i++) {
		uint32_t s0 = dijun_rotr32(w[i - 15U], 7U) ^
			      dijun_rotr32(w[i - 15U], 18U) ^
			      (w[i - 15U] >> 3U);
		uint32_t s1 = dijun_rotr32(w[i - 2U], 17U) ^
			      dijun_rotr32(w[i - 2U], 19U) ^
			      (w[i - 2U] >> 10U);
		w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
	}

	a = st[0];
	b = st[1];
	c = st[2];
	d = st[3];
	e = st[4];
	f = st[5];
	g = st[6];
	h = st[7];

	for (i = 0U; i < 64U; i++) {
		uint32_t S1 = dijun_rotr32(e, 6U) ^ dijun_rotr32(e, 11U) ^ dijun_rotr32(e, 25U);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + k[i] + w[i];
		uint32_t S0 = dijun_rotr32(a, 2U) ^ dijun_rotr32(a, 13U) ^ dijun_rotr32(a, 22U);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	st[0] += a;
	st[1] += b;
	st[2] += c;
	st[3] += d;
	st[4] += e;
	st[5] += f;
	st[6] += g;
	st[7] += h;
}

static inline void dijun_sha256_calc(const uint8_t *data,
				     size_t len,
				     uint8_t out[DIJUN_CODESIGN_SHA256_LEN])
{
	uint32_t st[8] = {
		0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
		0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
	};
	uint8_t tail[128];
	uint64_t bit_len = (uint64_t)len * 8ULL;
	size_t off = 0U;
	size_t rem;
	size_t pad_len;
	unsigned int i;

	while (len - off >= 64U) {
		dijun_sha256_block(st, data + off);
		off += 64U;
	}
	rem = len - off;
	memset(tail, 0, sizeof(tail));
	if (rem > 0U && data)
		memcpy(tail, data + off, rem);
	tail[rem] = 0x80U;
	pad_len = (rem < 56U) ? 64U : 128U;
	for (i = 0U; i < 8U; i++)
		tail[pad_len - 1U - i] = (uint8_t)(bit_len >> (i * 8U));

	dijun_sha256_block(st, tail);
	if (pad_len == 128U)
		dijun_sha256_block(st, tail + 64U);

	for (i = 0U; i < 8U; i++) {
		out[i * 4U] = (uint8_t)(st[i] >> 24U);
		out[i * 4U + 1U] = (uint8_t)(st[i] >> 16U);
		out[i * 4U + 2U] = (uint8_t)(st[i] >> 8U);
		out[i * 4U + 3U] = (uint8_t)st[i];
	}
}
#endif /* !__KERNEL__ */

#endif /* DIJUN_HMOS_XPM_CODESIGN_H */
