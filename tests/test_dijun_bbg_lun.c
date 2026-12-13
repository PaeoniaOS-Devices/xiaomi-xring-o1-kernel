/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host 3-mode (Normal / ASan+UBSan+LSan / TSan) unit test suite for
 * Dijun-BBG stable SCSI sdev->lun locking (0006-bbg-lock-by-stable-sdev-lun.patch).
 *
 * Build against patched drivers/android/dijun_opt4_security_core.h:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I<patched_drivers_android> \
 *      tests/test_dijun_bbg_lun.c -o test_dijun_bbg_lun
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <dirent.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "dijun_opt4_security_core.h"

/* Exact bit-for-bit equivalent of Linux drivers/scsi/scsi_common.c:scsilun_to_int() */
static u64 test_scsilun_to_int(const u8 scsi_lun[8])
{
	u64 lun = 0;
	size_t i;

	for (i = 0; i < sizeof(lun); i += 2) {
		lun |= (((u64)scsi_lun[i] << ((i + 1U) * 8U)) |
			((u64)scsi_lun[i + 1U] << (i * 8U)));
	}
	return lun;
}

/* Mock of kernel dijun_bbg_resolve_disk_lun() decision logic for host tests */
struct mock_scsi_host {
	bool has_hostt;
	const char *hostt_name;
	const char *hostt_proc;
	const char *parent_dev_name;
};

struct mock_scsi_device {
	u64 lun;
	const struct mock_scsi_host *host;
};

struct mock_gendisk {
	const char *disk_name;
	bool has_part0;
	bool parent_is_sdev;
	const struct mock_scsi_device *sdev;
};

static enum dijun_bbg_disk_kind
mock_resolve_disk_lun_major(const struct mock_gendisk *disk, int major,
			    u64 *out_lun)
{
	bool is_sd_name;

	*out_lun = DIJUN_BBG_LUN_UNKNOWN;
	if (!disk)
		return DIJUN_BBG_DISK_UFS_UNRESOLVED;
	is_sd_name = dijun_bbg_is_scsi_sd_name(disk->disk_name);
	if (!is_sd_name)
		return DIJUN_BBG_DISK_NON_UFS;
	if (!disk->has_part0 || !dijun_bbg_is_scsi_sd_major(major) ||
	    !disk->parent_is_sdev || !disk->sdev)
		return DIJUN_BBG_DISK_UFS_UNRESOLVED;
	if (!disk->sdev->host || !disk->sdev->host->has_hostt)
		return DIJUN_BBG_DISK_UFS_UNRESOLVED;
	if (dijun_bbg_is_usb_mass_storage_host(disk->sdev->host->hostt_name,
					       disk->sdev->host->hostt_proc,
					       disk->sdev->host->parent_dev_name))
		return DIJUN_BBG_DISK_NON_UFS;
	*out_lun = disk->sdev->lun;
	return DIJUN_BBG_DISK_UFS_KNOWN_LUN;
}

static enum dijun_bbg_disk_kind
mock_resolve_disk_lun(const struct mock_gendisk *disk, u64 *out_lun)
{
	return mock_resolve_disk_lun_major(disk, 8, out_lun);
}

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	struct dirent *de;
	int cnt = 0;

	if (!d)
		return -1;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] != '.')
			cnt++;
	}
	closedir(d);
	return cnt - 1;
}

static void test_lun_0_to_5_and_scsilun_boundaries(void)
{
	/* Regular LUNs 0..5 */
	assert(dijun_bbg_is_whole_locked_lun(0ULL));
	assert(dijun_bbg_is_whole_locked_lun(1ULL));
	assert(!dijun_bbg_is_whole_locked_lun(2ULL));
	assert(dijun_bbg_is_whole_locked_lun(3ULL));
	assert(!dijun_bbg_is_whole_locked_lun(4ULL));
	assert(!dijun_bbg_is_whole_locked_lun(5ULL));
	assert(!dijun_bbg_is_whole_locked_lun(0x7fULL));

	/* Above UFS_UPIU_MAX_UNIT_NUM_ID (0x7F) -> Fail-Closed locked */
	assert(dijun_bbg_is_whole_locked_lun(0x80ULL));
	assert(dijun_bbg_is_whole_locked_lun(0x4002ULL));
	assert(dijun_bbg_is_whole_locked_lun(0xc100ULL));
	assert(dijun_bbg_is_whole_locked_lun(0xc101ULL)); /* REPORT_LUNS W-LUN */
	assert(dijun_bbg_is_whole_locked_lun(0xc130ULL)); /* BOOT W-LUN */
	assert(dijun_bbg_is_whole_locked_lun(0xc144ULL)); /* RPMB W-LUN (49476) */
	assert(dijun_bbg_is_whole_locked_lun(0xc150ULL)); /* UFS_DEVICE W-LUN */
	/* Guard against 32-bit truncation of multi-level 64-bit LUN to 2 */
	assert(dijun_bbg_is_whole_locked_lun(0x0000000100000002ULL));
	assert(dijun_bbg_is_whole_locked_lun(0xffffffff00000002ULL));
	assert(dijun_bbg_is_whole_locked_lun(DIJUN_BBG_LUN_UNKNOWN));

	/* SAM 8-byte wire scsi_lun -> scsilun_to_int() conversions */
	const struct {
		u8 wire[8];
		u64 expected_lun;
		bool expect_locked;
	} vecs[] = {
		{ { 0x00, 0x00, 0, 0, 0, 0, 0, 0 }, 0ULL, true },
		{ { 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, 1ULL, true },
		{ { 0x00, 0x02, 0, 0, 0, 0, 0, 0 }, 2ULL, false },
		{ { 0x00, 0x03, 0, 0, 0, 0, 0, 0 }, 3ULL, true },
		{ { 0x00, 0x04, 0, 0, 0, 0, 0, 0 }, 4ULL, false },
		{ { 0x00, 0x05, 0, 0, 0, 0, 0, 0 }, 5ULL, false },
		{ { 0x00, 0x7f, 0, 0, 0, 0, 0, 0 }, 0x7fULL, false },
		{ { 0x00, 0x80, 0, 0, 0, 0, 0, 0 }, 0x80ULL, true },
		{ { 0x40, 0x02, 0, 0, 0, 0, 0, 0 }, 0x4002ULL, true },
		{ { 0xc1, 0x01, 0, 0, 0, 0, 0, 0 }, 0xc101ULL, true },
		{ { 0xc1, 0x30, 0, 0, 0, 0, 0, 0 }, 0xc130ULL, true },
		{ { 0xc1, 0x44, 0, 0, 0, 0, 0, 0 }, 0xc144ULL, true },
		{ { 0xc1, 0x50, 0, 0, 0, 0, 0, 0 }, 0xc150ULL, true },
		{ { 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 },
		  0x0000000100000002ULL, true },
		{ { 0xd2, 0x04, 0x0b, 0x03, 0, 0, 0, 0 }, 0x0b03d204ULL, true },
		{ { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
		  ~(u64)0, true },
	};
	for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
		u64 decoded = test_scsilun_to_int(vecs[i].wire);

		assert(decoded == vecs[i].expected_lun);
		assert(dijun_bbg_is_whole_locked_lun(decoded) == vecs[i].expect_locked);
	}
}

static void test_sdc_sdd_swap_and_all_24_permutations(void)
{
	static const struct mock_scsi_host ufs_host = {
		true, "ufshcd", "ufshcd", "e1a40000.dwc_ufs"
	};
	static const char * const names[4] = { "sda", "sdb", "sdc", "sdd" };
	static const char * const writable_main_parts[] = {
		"super", "misc", "userdata", "metadata", "cache",
		"boot_b", "init_boot_b", "vendor_boot_b", "dtbo_b", "recovery_b",
		"boot_a", "init_boot_a", "vendor_boot_a", "dtbo_a", "recovery_a",
	};
	static const char * const l2_parts[] = {
		"xloader", "xloader_a", "xloader_b",
		"bl2", "bl2_a", "bl2_b", "bl31_a",
		"uefi", "uefi_a", "uefi_b",
		"tee", "tee_a", "tee_b",
		"xrse_a", "xhee_b", "xspm_a", "xsps_b",
		"vbmeta", "vbmeta_a", "vbmeta_b",
		"ddr_param_a", "xctrl_cpu_a", "xctrl_ddr_b", "xctrl_aux",
		"sec_dtbo_a", "hdcp_a", "pvmfw_b",
	};
	static const char * const calib_parts[] = {
		"nvdata", "nvcfg", "protect_f", "protect_s",
		"persist", "modem_a", "modem_b", "sap", "mcf_ota",
		"protect1", "protect2", "frp", "proinfo", "devinfo",
		"sec_efs", "nvmem", "nvram", "gsort",
	};
	const u64 disk_secs = 2000000000ULL;
	int perm_count = 0;

	/* Exhaustively verify all 4! = 24 async SCSI disk_name permutations */
	for (int a = 0; a < 4; a++) {
		for (int b = 0; b < 4; b++) {
			if (b == a)
				continue;
			for (int c = 0; c < 4; c++) {
				if (c == a || c == b)
					continue;
				int d = 6 - a - b - c;
				int map[4] = { a, b, c, d };

				perm_count++;
				for (int i = 0; i < 4; i++) {
					struct mock_scsi_device sdev = {
						(u64)map[i], &ufs_host
					};
					struct mock_gendisk gd = {
						names[i], true, true, &sdev
					};
					u64 lun = 0;
					enum dijun_bbg_disk_kind kind =
						mock_resolve_disk_lun(&gd, &lun);

					assert(kind == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
					assert(lun == (u64)map[i]);

					if (lun == 2ULL) {
						for (size_t k = 0; k < sizeof(writable_main_parts) / sizeof(writable_main_parts[0]); k++) {
							assert(dijun_bbg_check_write(
								true, kind, lun, true,
								writable_main_parts[k],
								128ULL, 8ULL, disk_secs,
								NULL, 0) == DIJUN_BBG_ALLOW);
						}
						for (size_t k = 0; k < sizeof(l2_parts) / sizeof(l2_parts[0]); k++) {
							assert(dijun_bbg_check_write(
								true, kind, lun, true,
								l2_parts[k],
								128ULL, 8ULL, disk_secs,
								NULL, 0) == DIJUN_BBG_DENY_L2_BOOTCHAIN);
						}
						for (size_t k = 0; k < sizeof(calib_parts) / sizeof(calib_parts[0]); k++) {
							assert(dijun_bbg_check_write(
								true, kind, lun, true,
								calib_parts[k],
								128ULL, 8ULL, disk_secs,
								NULL, 0) == DIJUN_BBG_DENY_UFS_CALIB_8OF8);
						}
					} else {
						/* LUN 0, 1, 3 must be hard-locked regardless of sd[a-d] letter */
						assert(dijun_bbg_check_write(
							true, kind, lun, false, NULL,
							1024ULL, 8ULL, disk_secs,
							NULL, 0) == DIJUN_BBG_DENY_WHOLE_BOOT_LUN);
						assert(dijun_bbg_check_write(
							true, kind, lun, true, "misc",
							1024ULL, 8ULL, disk_secs,
							NULL, 0) == DIJUN_BBG_DENY_WHOLE_BOOT_LUN);
						assert(dijun_bbg_check_write(
							true, kind, lun, true, "persist",
							1024ULL, 8ULL, disk_secs,
							NULL, 0) == DIJUN_BBG_DENY_UFS_CALIB_8OF8);
						/* Reads must still be allowed */
						assert(dijun_bbg_check_write(
							false, kind, lun, false, NULL,
							0ULL, 8ULL, disk_secs,
							NULL, 0) == DIJUN_BBG_ALLOW);
					}
				}
			}
		}
	}
	assert(perm_count == 24);

	/* Explicit R3.7 incident reproduction: sd 0:0:0:3 -> sdc, sd 0:0:0:2 -> sdd */
	{
		struct mock_scsi_device sdev_lun3 = { 3ULL, &ufs_host };
		struct mock_scsi_device sdev_lun2 = { 2ULL, &ufs_host };
		struct mock_gendisk gd_sdc = { "sdc", true, true, &sdev_lun3 };
		struct mock_gendisk gd_sdd = { "sdd", true, true, &sdev_lun2 };
		u64 lun_c = 0, lun_d = 0;
		enum dijun_bbg_disk_kind kc = mock_resolve_disk_lun(&gd_sdc, &lun_c);
		enum dijun_bbg_disk_kind kd = mock_resolve_disk_lun(&gd_sdd, &lun_d);

		/* sdd is LUN 2 -> misc, super, userdata allowed; bl2_b denied */
		assert(dijun_bbg_check_write(true, kd, lun_d, true, "misc",
					     7680ULL, 8ULL, disk_secs, NULL, 0) == DIJUN_BBG_ALLOW);
		assert(dijun_bbg_check_write(true, kd, lun_d, true, "super",
					     152ULL, 8ULL, disk_secs, NULL, 0) == DIJUN_BBG_ALLOW);
		assert(dijun_bbg_check_write(true, kd, lun_d, true, "userdata",
					     4096ULL, 64ULL, disk_secs, NULL, 0) == DIJUN_BBG_ALLOW);
		assert(dijun_bbg_check_write(true, kd, lun_d, true, "bl2_b",
					     0ULL, 8ULL, disk_secs, NULL, 0) == DIJUN_BBG_DENY_L2_BOOTCHAIN);
		/* sdc is LUN 3 -> whole-LUN locked (closes reverse-swap bypass) */
		assert(dijun_bbg_check_write(true, kc, lun_c, true, "custom_nv",
					     128ULL, 8ULL, 655360ULL, NULL, 0) == DIJUN_BBG_DENY_WHOLE_BOOT_LUN);
		assert(dijun_bbg_check_write(true, kc, lun_c, false, NULL,
					     512ULL, 8ULL, 655360ULL, NULL, 0) == DIJUN_BBG_DENY_WHOLE_BOOT_LUN);
	}
}

static void test_null_sdev_non_ufs_and_usb_otg(void)
{
	u64 lun = 0;

	/* Disk name recognizer */
	assert(dijun_bbg_is_scsi_sd_name("sda"));
	assert(dijun_bbg_is_scsi_sd_name("sdd"));
	assert(dijun_bbg_is_scsi_sd_name("sdz"));
	assert(dijun_bbg_is_scsi_sd_name("sdaa"));
	assert(!dijun_bbg_is_scsi_sd_name(NULL));
	assert(!dijun_bbg_is_scsi_sd_name(""));
	assert(!dijun_bbg_is_scsi_sd_name("sd"));
	assert(!dijun_bbg_is_scsi_sd_name("sd1"));
	assert(!dijun_bbg_is_scsi_sd_name("sdd86"));
	assert(!dijun_bbg_is_scsi_sd_name("dm-0"));
	assert(!dijun_bbg_is_scsi_sd_name("loop0"));
	assert(!dijun_bbg_is_scsi_sd_name("zram0"));
	assert(!dijun_bbg_is_scsi_sd_name("ram0"));

	/* Non-UFS block devices: always allowed */
	const char *non_ufs[] = { "loop0", "dm-0", "dm-9", "zram0", "ram0", "nbd0" };
	for (size_t i = 0; i < sizeof(non_ufs) / sizeof(non_ufs[0]); i++) {
		struct mock_gendisk gd = { non_ufs[i], true, false, NULL };
		enum dijun_bbg_disk_kind k = mock_resolve_disk_lun(&gd, &lun);

		assert(k == DIJUN_BBG_DISK_NON_UFS);
		assert(dijun_bbg_check_write(true, k, lun, false, NULL,
					     0ULL, 8ULL, 1024ULL, NULL, 0) == DIJUN_BBG_ALLOW);
	}

	/* USB 3.2 OTG flash drive (sde, LUN 0) via usb-storage, uas, or ums-* subdriver: allowed */
	const struct mock_scsi_host usb_stor = { true, "usb-storage", "usb-storage", "2-1:1.0" };
	const struct mock_scsi_host usb_uas = { true, "uas", NULL, "2-1:1.0" };
	const struct mock_scsi_host usb_ums = { true, "ums-realtek", "ums-realtek", "2-1:1.0" };
	const struct mock_scsi_device usb_sdev0 = { 0ULL, &usb_stor };
	const struct mock_scsi_device uas_sdev0 = { 0ULL, &usb_uas };
	const struct mock_scsi_device ums_sdev0 = { 0ULL, &usb_ums };
	const struct mock_gendisk gd_usb = { "sde", true, true, &usb_sdev0 };
	const struct mock_gendisk gd_uas = { "sdf", true, true, &uas_sdev0 };
	const struct mock_gendisk gd_ums = { "sdg", true, true, &ums_sdev0 };

	assert(mock_resolve_disk_lun(&gd_usb, &lun) == DIJUN_BBG_DISK_NON_UFS);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_NON_UFS, 0ULL, false, NULL,
				     0ULL, 8ULL, 65536ULL, NULL, 0) == DIJUN_BBG_ALLOW);
	assert(mock_resolve_disk_lun(&gd_uas, &lun) == DIJUN_BBG_DISK_NON_UFS);
	assert(mock_resolve_disk_lun(&gd_ums, &lun) == DIJUN_BBG_DISK_NON_UFS);

	/* Fail-Closed when USB-named host lacks a valid parent device name */
	const struct mock_scsi_host usb_noparent = { true, "usb-storage", "usb-storage", NULL };
	const struct mock_scsi_host usb_emptyparent = { true, "uas", "uas", "" };
	const struct mock_scsi_device usb_np_sdev = { 0ULL, &usb_noparent };
	const struct mock_scsi_device usb_ep_sdev = { 0ULL, &usb_emptyparent };
	const struct mock_gendisk gd_np = { "sda", true, true, &usb_np_sdev };
	const struct mock_gendisk gd_ep = { "sdb", true, true, &usb_ep_sdev };

	assert(mock_resolve_disk_lun(&gd_np, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(dijun_bbg_is_whole_locked_lun(lun));
	assert(mock_resolve_disk_lun(&gd_ep, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);

	/* Spoof guard: parent device mentioning dwc_ufs must NEVER be treated as USB */
	const struct mock_scsi_host spoof_ufs = { true, "usb-storage", "usb-storage", "e1a40000.dwc_ufs" };
	const struct mock_scsi_host spoof_ums = { true, "ums-realtek", "ums-realtek", "e1a40000.dwc_ufs" };
	const struct mock_scsi_device spoof_sdev = { 0ULL, &spoof_ufs };
	const struct mock_scsi_device spoof_ums_sdev = { 3ULL, &spoof_ums };
	const struct mock_gendisk gd_spoof = { "sda", true, true, &spoof_sdev };
	const struct mock_gendisk gd_spoof_ums = { "sdd", true, true, &spoof_ums_sdev };

	assert(mock_resolve_disk_lun(&gd_spoof, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(lun == 0ULL);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, lun, false, NULL,
				     100ULL, 8ULL, 8192ULL, NULL, 0) == DIJUN_BBG_DENY_WHOLE_BOOT_LUN);
	assert(mock_resolve_disk_lun(&gd_spoof_ums, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(dijun_bbg_is_whole_locked_lun(lun));

	/* Future custom UFS hostt name (e.g. xr_ufs) still protected */
	const struct mock_scsi_host xr_host = { true, "xr_ufs", "xr_ufs", "e1a40000.dwc_ufs" };
	const struct mock_scsi_device xr_sdev3 = { 3ULL, &xr_host };
	const struct mock_gendisk gd_xr = { "sdc", true, true, &xr_sdev3 };

	assert(mock_resolve_disk_lun(&gd_xr, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, lun, true, "foo",
				     100ULL, 8ULL, 65536ULL, NULL, 0) == DIJUN_BBG_DENY_WHOLE_BOOT_LUN);

	/* NULL disk / NULL part0 / NULL sdev / NULL host / NULL hostt -> Fail-Closed */
	assert(mock_resolve_disk_lun(NULL, &lun) == DIJUN_BBG_DISK_UFS_UNRESOLVED);
	const struct mock_gendisk sd_no_part0 = { "sdc", false, false, NULL };
	const struct mock_gendisk sd_no_sdev = { "sdc", true, false, NULL };
	const struct mock_gendisk sd_null_sdev = { "sdd", true, true, NULL };
	const struct mock_scsi_device sdev_no_host = { 2ULL, NULL };
	const struct mock_gendisk sd_no_host = { "sdc", true, true, &sdev_no_host };
	const struct mock_scsi_host null_hostt = { false, NULL, NULL, "e1a40000.dwc_ufs" };
	const struct mock_scsi_device sdev_null_hostt = { 2ULL, &null_hostt };
	const struct mock_gendisk sd_empty_host = { "sdc", true, true, &sdev_null_hostt };
	/* Non-NULL hostt with NULL name/proc_name stays guarded as onboard UFS */
	const struct mock_scsi_host anon_hostt = { true, NULL, NULL, "e1a40000.dwc_ufs" };
	const struct mock_scsi_device sdev_anon_hostt = { 3ULL, &anon_hostt };
	const struct mock_gendisk sd_anon_hostt = { "sdc", true, true, &sdev_anon_hostt };

	assert(mock_resolve_disk_lun(&sd_no_part0, &lun) == DIJUN_BBG_DISK_UFS_UNRESOLVED);
	assert(mock_resolve_disk_lun(&sd_no_sdev, &lun) == DIJUN_BBG_DISK_UFS_UNRESOLVED);
	assert(mock_resolve_disk_lun(&sd_null_sdev, &lun) == DIJUN_BBG_DISK_UFS_UNRESOLVED);
	assert(mock_resolve_disk_lun(&sd_no_host, &lun) == DIJUN_BBG_DISK_UFS_UNRESOLVED);
	assert(mock_resolve_disk_lun(&sd_empty_host, &lun) == DIJUN_BBG_DISK_UFS_UNRESOLVED);
	assert(mock_resolve_disk_lun(&sd_anon_hostt, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(dijun_bbg_is_whole_locked_lun(lun));

	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_UNRESOLVED, 2ULL, true, "userdata",
				     128ULL, 8ULL, 100000ULL, NULL, 0) == DIJUN_BBG_DENY_UNRESOLVED_LUN);
	assert(dijun_bbg_check_write(true, (enum dijun_bbg_disk_kind)99, 2ULL, true, "userdata",
				     128ULL, 8ULL, 100000ULL, NULL, 0) == DIJUN_BBG_DENY_UNRESOLVED_LUN);
	/* Reads on unresolved disks remain allowed */
	assert(dijun_bbg_check_write(false, DIJUN_BBG_DISK_UFS_UNRESOLVED, DIJUN_BBG_LUN_UNKNOWN,
				     false, NULL, 0ULL, 8ULL, 100000ULL, NULL, 0) == DIJUN_BBG_ALLOW);
}

static void test_gpt_overflow_spans_and_anon_part_and_lun45(void)
{
	const struct dijun_bbg_part_span spans[] = {
		{ "bl2_a", 1000ULL, 200ULL },
		{ "uefi_b", 2000ULL, 500ULL },
		{ "super", 3000ULL, 1000ULL },
		{ "nvdata", 5000ULL, 400ULL },
		{ "tee_a", (~(u64)0) - 8ULL, 32ULL }, /* intentional overflow clamp check */
	};
	const u64 disk_sz = 10000ULL;

	/* Primary & backup GPT boundaries on LUN 2, 4, 5 */
	const u64 unwhole_luns[] = { 2ULL, 4ULL, 5ULL };
	for (size_t i = 0; i < 3; i++) {
		u64 l = unwhole_luns[i];

		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     false, NULL, 0ULL, 1ULL, disk_sz,
					     spans, 5) == DIJUN_BBG_DENY_GPT_TABLE);
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     false, NULL, 63ULL, 1ULL, disk_sz,
					     spans, 5) == DIJUN_BBG_DENY_GPT_TABLE);
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     false, NULL, 64ULL, 1ULL, disk_sz,
					     spans, 5) == DIJUN_BBG_ALLOW);
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     false, NULL, 9935ULL, 1ULL, disk_sz,
					     spans, 5) == DIJUN_BBG_ALLOW);
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     false, NULL, 9935ULL, 2ULL, disk_sz,
					     spans, 5) == DIJUN_BBG_DENY_GPT_TABLE);
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     false, NULL, 9936ULL, 0ULL, disk_sz,
					     spans, 5) == DIJUN_BBG_DENY_GPT_TABLE);
		/* Tiny disk <= 2 * 64 sectors -> denied */
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     false, NULL, 64ULL, 1ULL, 128ULL,
					     NULL, 0) == DIJUN_BBG_DENY_GPT_TABLE);
		/* L2 partition name still denied on LUN 4 & 5 */
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     true, "uefi_a", 0ULL, 8ULL, disk_sz,
					     NULL, 0) == DIJUN_BBG_DENY_L2_BOOTCHAIN);
		/* Normal named partition allowed on LUN 2, 4, 5 */
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					     true, "userdata", 0ULL, 8ULL, disk_sz,
					     NULL, 0) == DIJUN_BBG_ALLOW);
	}

	/* 64-bit sector wraparound checks (including nr == 0 at U64_MAX) */
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, ~(u64)0, 0ULL, ~(u64)0,
				     spans, 5) == DIJUN_BBG_DENY_GPT_TABLE);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, (~(u64)0) - 5ULL, 10ULL, ~(u64)0,
				     spans, 5) == DIJUN_BBG_DENY_GPT_TABLE);

	/* Raw span overlaps */
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, 995ULL, 6ULL, disk_sz,
				     spans, 5) == DIJUN_BBG_DENY_RAW_PART_SPAN);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, 995ULL, 5ULL, disk_sz,
				     spans, 5) == DIJUN_BBG_ALLOW);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, 1200ULL, 4ULL, disk_sz,
				     spans, 5) == DIJUN_BBG_ALLOW);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, 3100ULL, 64ULL, disk_sz,
				     spans, 5) == DIJUN_BBG_ALLOW);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, 5399ULL, 2ULL, disk_sz,
				     spans, 5) == DIJUN_BBG_DENY_RAW_PART_SPAN);

	/* Anonymous partition (BLKPG_ADD_PARTITION bypass guard) */
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     true, NULL, 0ULL, 8ULL, disk_sz,
				     spans, 5) == DIJUN_BBG_DENY_GPT_TABLE);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     true, "", 1050ULL, 8ULL, disk_sz,
				     spans, 5) == DIJUN_BBG_DENY_RAW_PART_SPAN);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     true, NULL, 3200ULL, 8ULL, disk_sz,
				     spans, 5) == DIJUN_BBG_ALLOW);

	/* Real dijun LUN 2 GPT geometry (258,234,368 x 4KB LBAs = 2,065,874,944 x 512B sectors) */
	const u64 dijun_lun2_secs = 2065874944ULL;
	const u64 userdata_last_4k_sec = 258234359ULL * 8ULL; /* 2,065,874,872..2,065,874,879 */

	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, userdata_last_4k_sec, 8ULL,
				     dijun_lun2_secs, NULL, 0) == DIJUN_BBG_ALLOW);
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, userdata_last_4k_sec + 8ULL, 1ULL,
				     dijun_lun2_secs, NULL, 0) == DIJUN_BBG_DENY_GPT_TABLE);

	/* Span end overflow clamp test */
	const struct dijun_bbg_part_span huge_spans[] = {
		{ "tee_a", (~(u64)0) - 200ULL, 500ULL },
	};
	assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				     false, NULL, (~(u64)0) - 150ULL, 10ULL,
				     ~(u64)0, huge_spans, 1) == DIJUN_BBG_DENY_RAW_PART_SPAN);
}

#define BBG_MT_THREADS 8
#define BBG_MT_ITERS   20000

struct mt_arg {
	int tid;
	pthread_barrier_t *barrier;
	atomic_int *active;
	atomic_int *max_overlap;
};

static void *mt_worker(void *p)
{
	struct mt_arg *a = (struct mt_arg *)p;

	pthread_barrier_wait(a->barrier);
	int cur = atomic_fetch_add(a->active, 1) + 1;
	int prev = atomic_load(a->max_overlap);

	while (cur > prev &&
	       !atomic_compare_exchange_weak(a->max_overlap, &prev, cur)) {
	}

	pthread_barrier_wait(a->barrier);

	for (int i = 0; i < BBG_MT_ITERS; i++) {
		u64 lun = (u64)((a->tid + i) & 3);
		int v = dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN,
					      lun, true, "super", 152ULL, 8ULL,
					      2000000000ULL, NULL, 0);
		assert(v == ((lun == 2ULL) ? DIJUN_BBG_ALLOW :
					     DIJUN_BBG_DENY_WHOLE_BOOT_LUN));
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN,
					     0xc101ULL + (u64)(i & 0x3f),
					     false, NULL, 128ULL, 8ULL,
					     8192ULL, NULL, 0) ==
		       DIJUN_BBG_DENY_WHOLE_BOOT_LUN);
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_UNRESOLVED,
					     2ULL, true, "userdata", 128ULL, 8ULL,
					     8192ULL, NULL, 0) ==
		       DIJUN_BBG_DENY_UNRESOLVED_LUN);
	}

	atomic_fetch_sub(a->active, 1);
	return NULL;
}

static void test_mt_concurrency(void)
{
	pthread_t th[BBG_MT_THREADS];
	struct mt_arg args[BBG_MT_THREADS];
	pthread_barrier_t barrier;
	atomic_int active = 0;
	atomic_int max_ov = 0;

	assert(pthread_barrier_init(&barrier, NULL, BBG_MT_THREADS) == 0);
	for (int t = 0; t < BBG_MT_THREADS; t++) {
		args[t].tid = t;
		args[t].barrier = &barrier;
		args[t].active = &active;
		args[t].max_overlap = &max_ov;
		assert(pthread_create(&th[t], NULL, mt_worker, &args[t]) == 0);
	}
	for (int t = 0; t < BBG_MT_THREADS; t++)
		assert(pthread_join(th[t], NULL) == 0);
	pthread_barrier_destroy(&barrier);
	assert(atomic_load(&max_ov) == BBG_MT_THREADS);
	printf("DIJUN_BBG_MT_PASS threads=%d iters=%d max_overlap=%d race=0\n",
	       BBG_MT_THREADS, BBG_MT_ITERS, atomic_load(&max_ov));
}

static void test_hot_unplug_major_and_all_15_usb_drivers(void)
{
	u64 lun = 0;

	/* Exact SCSI_DISK0..15_MAJOR whitelist boundaries */
	assert(!dijun_bbg_is_scsi_sd_major(-1));
	assert(!dijun_bbg_is_scsi_sd_major(0));
	assert(!dijun_bbg_is_scsi_sd_major(7));
	assert(dijun_bbg_is_scsi_sd_major(8));
	assert(!dijun_bbg_is_scsi_sd_major(9));
	assert(!dijun_bbg_is_scsi_sd_major(64));
	for (int m = 65; m <= 71; m++)
		assert(dijun_bbg_is_scsi_sd_major(m));
	assert(!dijun_bbg_is_scsi_sd_major(72));
	assert(!dijun_bbg_is_scsi_sd_major(127));
	for (int m = 128; m <= 135; m++)
		assert(dijun_bbg_is_scsi_sd_major(m));
	assert(!dijun_bbg_is_scsi_sd_major(136));
	assert(!dijun_bbg_is_scsi_sd_major(253));
	assert(!dijun_bbg_is_scsi_sd_major(254));
	assert(!dijun_bbg_is_scsi_sd_major(259)); /* BLOCK_EXT_MAJOR (part > 15, disk->major is still 8) */

	/*
	 * Simulate unmapped/freed parent device via PROT_NONE guard page:
	 * any dereference immediately triggers SIGSEGV under all 3 modes
	 * (Normal, ASan+UBSan+LSan, TSan). Non-sd hot-unplugged disks and
	 * bogus sd* disks with non-SCSI major must never touch sdev/parent.
	 */
	void *guard_page = mmap(NULL, 4096, PROT_NONE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert(guard_page != MAP_FAILED);
	const struct mock_scsi_device *poison_sdev =
		(const struct mock_scsi_device *)guard_page;

	const char *nonsd_hot[] = {
		"vda", "nvme0n1", "mmcblk0", "sr0", "dm-0", "loop0", "zram0", "ublkb0"
	};
	for (size_t i = 0; i < sizeof(nonsd_hot) / sizeof(nonsd_hot[0]); i++) {
		struct mock_gendisk gd = { nonsd_hot[i], true, true, poison_sdev };

		assert(mock_resolve_disk_lun_major(&gd, 254, &lun) == DIJUN_BBG_DISK_NON_UFS);
		assert(lun == DIJUN_BBG_LUN_UNKNOWN);
	}
	/* sd* with non-SCSI major -> Fail-Closed without dereferencing poison_sdev */
	{
		struct mock_gendisk fake_sd = { "sdc", true, true, poison_sdev };

		assert(mock_resolve_disk_lun_major(&fake_sd, 254, &lun) ==
		       DIJUN_BBG_DISK_UFS_UNRESOLVED);
		assert(mock_resolve_disk_lun_major(&fake_sd, 259, &lun) ==
		       DIJUN_BBG_DISK_UFS_UNRESOLVED);
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_UNRESOLVED,
					     2ULL, true, "userdata", 128ULL, 8ULL,
					     100000ULL, NULL, 0) ==
		       DIJUN_BBG_DENY_UNRESOLVED_LUN);
	}
	assert(munmap(guard_page, 4096) == 0);

	/* All 15/15 Linux 6.18 drivers/usb/storage/ host template names (incl. ums_eneub6250) */
	const char *usb_drivers[] = {
		"usb-storage", "uas",
		"ums-alauda", "ums-cypress", "ums-datafab", "ums_eneub6250",
		"ums-freecom", "ums-isd200", "ums-jumpshot", "ums-karma",
		"ums-onetouch", "ums-realtek", "ums-sddr09", "ums-sddr55",
		"ums-usbat",
	};
	for (size_t i = 0; i < sizeof(usb_drivers) / sizeof(usb_drivers[0]); i++) {
		const u64 usb_luns[] = { 0ULL, 1ULL, 2ULL, 3ULL };
		struct mock_scsi_host h = {
			true, usb_drivers[i],
			strcmp(usb_drivers[i], "uas") == 0 ? NULL : usb_drivers[i],
			"2-1.4:1.0"
		};

		for (size_t j = 0; j < sizeof(usb_luns) / sizeof(usb_luns[0]); j++) {
			struct mock_scsi_device sd = { usb_luns[j], &h };
			struct mock_gendisk gd = { "sde", true, true, &sd };
			enum dijun_bbg_disk_kind k = mock_resolve_disk_lun_major(&gd, 8, &lun);

			assert(k == DIJUN_BBG_DISK_NON_UFS);
			assert(dijun_bbg_check_write(true, k, usb_luns[j], false, NULL,
						     0ULL, 8ULL, 65536ULL, NULL, 0) ==
			       DIJUN_BBG_ALLOW);
		}
	}

	/* Case-insensitive UFS parent spoof guard & short-string edge cases */
	assert(!dijun_bbg_contains_ufs_icase(NULL));
	assert(!dijun_bbg_contains_ufs_icase(""));
	assert(!dijun_bbg_contains_ufs_icase("u"));
	assert(!dijun_bbg_contains_ufs_icase("uf"));
	assert(!dijun_bbg_contains_ufs_icase("1-1:1.0"));
	assert(!dijun_bbg_contains_ufs_icase("2-1.4.2:1.0"));
	assert(!dijun_bbg_contains_ufs_icase("0000:00:02.0"));
	assert(dijun_bbg_contains_ufs_icase("ufs"));
	assert(dijun_bbg_contains_ufs_icase("UFS"));
	assert(dijun_bbg_contains_ufs_icase("UfS"));
	assert(dijun_bbg_contains_ufs_icase("e1a40000.dwc_ufs"));
	assert(dijun_bbg_contains_ufs_icase("e1a40000.DWC_UFS"));
	assert(dijun_bbg_contains_ufs_icase("e0200000.UFSHCI"));

	const struct mock_scsi_host spoof_upper = {
		true, "ums_eneub6250", "ums_eneub6250", "E1A40000.DWC_UFS"
	};
	const struct mock_scsi_device spoof_sd0 = { 0ULL, &spoof_upper };
	const struct mock_gendisk gd_spoof_up = { "sda", true, true, &spoof_sd0 };

	assert(mock_resolve_disk_lun_major(&gd_spoof_up, 8, &lun) ==
	       DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(lun == 0ULL);
	assert(dijun_bbg_is_whole_locked_lun(lun));

	/* Real PCI ufshcd controller (e.g. QEMU -device ufs at 0000:00:02.0) */
	const struct mock_scsi_host pci_ufs = { true, "ufshcd", "ufshcd", "0000:00:02.0" };
	const struct mock_scsi_device pci_l3 = { 3ULL, &pci_ufs };
	const struct mock_scsi_device pci_l2 = { 2ULL, &pci_ufs };
	const struct mock_gendisk gd_pci_c = { "sdc", true, true, &pci_l3 };
	const struct mock_gendisk gd_pci_d = { "sdd", true, true, &pci_l2 };

	assert(mock_resolve_disk_lun_major(&gd_pci_c, 8, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(lun == 3ULL && dijun_bbg_is_whole_locked_lun(lun));
	assert(mock_resolve_disk_lun_major(&gd_pci_d, 8, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(lun == 2ULL && !dijun_bbg_is_whole_locked_lun(lun));

	/* Real dijun LUN 0/1/3 factory partition names (all locked at LUN level) */
	const char *dijun_lun01_parts[] = {
		"auth_cert_a", "rom_ext_a", "xloader_a", "xrse_a", "boot_reserve_a",
		"auth_cert_b", "rom_ext_b", "xloader_b", "xrse_b", "boot_reserve_b",
	};
	for (size_t i = 0; i < sizeof(dijun_lun01_parts) / sizeof(dijun_lun01_parts[0]); i++) {
		u64 l = (i < 5) ? 0ULL : 1ULL;
		int v = dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, l,
					      true, dijun_lun01_parts[i], 0ULL, 8ULL,
					      8192ULL, NULL, 0);
		assert(v != DIJUN_BBG_ALLOW);
	}
	const char *dijun_lun3_parts[] = {
		"nvmem", "persist", "proinfo", "nvram",
		"protect_f", "protect_s", "nvcfg", "gsort",
	};
	for (size_t i = 0; i < sizeof(dijun_lun3_parts) / sizeof(dijun_lun3_parts[0]); i++) {
		assert(dijun_bbg_check_write(true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 3ULL,
					     true, dijun_lun3_parts[i], 0ULL, 8ULL,
					     655360ULL, NULL, 0) ==
		       DIJUN_BBG_DENY_UFS_CALIB_8OF8);
	}
	/* Real high SCSI disk major (sdq -> major 65, sds -> major 128) still resolved */
	assert(mock_resolve_disk_lun_major(&gd_pci_d, 65, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
	assert(mock_resolve_disk_lun_major(&gd_pci_d, 135, &lun) == DIJUN_BBG_DISK_UFS_KNOWN_LUN);
}

/* End-to-end mirror of kernel dijun_opt4_bbg_deny_bio() policy path */
static int mock_deny_bio_policy(bool is_write_op, bool is_flush_flag,
				enum dijun_bbg_disk_kind kind, u64 sdev_lun,
				bool is_part, const char *volname,
				bool bio_remapped, u64 part_start,
				u64 bio_sec, u64 bio_bytes, u64 disk_nr,
				const struct dijun_bbg_part_span *spans,
				size_t span_count)
{
	bool is_anon_part = is_part && (!volname || !volname[0]);
	u64 bio_nr = dijun_bbg_bytes_to_sectors_ceil(bio_bytes);
	u64 bio_secs_floor = bio_bytes >> 9;
	u64 check_sec = bio_sec;
	int verdict;

	if (kind == DIJUN_BBG_DISK_NON_UFS)
		return DIJUN_BBG_ALLOW;

	if (is_write_op && bio_bytes == 0 && is_flush_flag &&
	    dijun_bbg_allow_empty_flush(kind, sdev_lun, is_part, volname))
		return DIJUN_BBG_ALLOW;

	if (is_part && (!bio_remapped || bio_secs_floor == 0)) {
		if (part_start > (~(u64)0) - bio_sec)
			return DIJUN_BBG_DENY_GPT_TABLE;
		check_sec = part_start + bio_sec;
	}

	verdict = dijun_bbg_check_write(true, kind, sdev_lun, is_part, volname,
					check_sec, bio_nr, disk_nr, spans,
					span_count);
	if (verdict == DIJUN_BBG_ALLOW && is_part && !is_anon_part &&
	    dijun_bbg_hits_gpt_guard(check_sec, bio_nr, disk_nr))
		verdict = DIJUN_BBG_DENY_GPT_TABLE;
	return verdict;
}

static void test_empty_flush_named_gpt_resize_and_subsector(void)
{
	const u64 dijun_lun2_secs = 2065874944ULL;
	const u64 userdata_start = 3439112ULL * 8ULL;  /* 27,512,896 */
	const u64 userdata_len = 2038361984ULL;        /* ends at 2,065,874,880 == disk_nr - 64 */
	const struct dijun_bbg_part_span spans[] = {
		{ "bl2_b", 256ULL, 256ULL },
		{ "nvdata", 512ULL, 256ULL },
	};

	/* 1. Sub-sector ceiling rounding (prevents 513B tail escaping GPT/span boundary) */
	assert(dijun_bbg_bytes_to_sectors_ceil(0ULL) == 0ULL);
	assert(dijun_bbg_bytes_to_sectors_ceil(1ULL) == 1ULL);
	assert(dijun_bbg_bytes_to_sectors_ceil(511ULL) == 1ULL);
	assert(dijun_bbg_bytes_to_sectors_ceil(512ULL) == 1ULL);
	assert(dijun_bbg_bytes_to_sectors_ceil(513ULL) == 2ULL);
	assert(dijun_bbg_bytes_to_sectors_ceil(4096ULL) == 8ULL);
	assert(dijun_bbg_bytes_to_sectors_ceil(4097ULL) == 9ULL);
	assert(dijun_bbg_bytes_to_sectors_ceil(0xffffffffULL) == 8388608ULL);
	assert(dijun_bbg_bytes_to_sectors_ceil(~(u64)0) == ~(u64)0);
	assert(dijun_bbg_bytes_to_sectors_ceil((~(u64)0) - 510ULL) == ~(u64)0);
	assert(dijun_bbg_bytes_to_sectors_ceil((~(u64)0) - 511ULL) == ((~(u64)0) >> 9));

	/* 513B write starting at disk_nr - 65 crosses into backup GPT [disk_nr - 64, disk_nr) */
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    false, NULL, false, 0ULL, 9935ULL, 512ULL,
				    10000ULL, spans, 2) == DIJUN_BBG_ALLOW);
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    false, NULL, false, 0ULL, 9935ULL, 513ULL,
				    10000ULL, spans, 2) == DIJUN_BBG_DENY_GPT_TABLE);

	/* 2. dijun_bbg_allow_empty_flush() exhaustive matrix */
	assert(dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_NON_UFS, 0ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_UNRESOLVED, 2ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_UNRESOLVED, 2ULL, true, "userdata"));
	assert(!dijun_bbg_allow_empty_flush((enum dijun_bbg_disk_kind)99, 2ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 0ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 1ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 3ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 0x80ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 0xc130ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 0xc144ULL, false, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 0xc150ULL, false, NULL));
	/* Unlocked LUN 2: whole disk part0 & writable named partitions allowed */
	assert(dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, false, NULL));
	assert(dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, true, "userdata"));
	assert(dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, true, "super"));
	assert(dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, true, "misc"));
	/* Unlocked LUN 2: locked named partitions & anonymous partitions NOT bypassed */
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, true, "bl2_b"));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, true, "uefi_a"));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, true, "nvdata"));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, true, NULL));
	assert(!dijun_bbg_allow_empty_flush(DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL, true, ""));

	/* Empty REQ_OP_WRITE|REQ_PREFLUSH at sec=0 on LUN 2 part0 -> ALLOW */
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    false, NULL, false, 0ULL, 0ULL, 0ULL,
				    dijun_lun2_secs, spans, 2) == DIJUN_BBG_ALLOW);
	/* Non-flush zero-byte REQ_OP_WRITE at sec=0 on LUN 2 part0 -> DENY */
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    false, NULL, false, 0ULL, 0ULL, 0ULL,
				    dijun_lun2_secs, spans, 2) == DIJUN_BBG_DENY_GPT_TABLE);
	/* Zero-byte DISCARD/WRITE_ZEROES (is_write_op=false) at sec=0 even with flush flag -> DENY */
	assert(mock_deny_bio_policy(false, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    false, NULL, false, 0ULL, 0ULL, 0ULL,
				    dijun_lun2_secs, spans, 2) == DIJUN_BBG_DENY_GPT_TABLE);
	/* Non-empty write with PREFLUSH/FUA at sec=0 on LUN 2 part0 -> DENY */
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    false, NULL, false, 0ULL, 0ULL, 4096ULL,
				    dijun_lun2_secs, spans, 2) == DIJUN_BBG_DENY_GPT_TABLE);
	/* Sub-sector 1B write with PREFLUSH at sec=0 -> NOT an empty flush -> DENY */
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    false, NULL, false, 0ULL, 0ULL, 1ULL,
				    dijun_lun2_secs, spans, 2) == DIJUN_BBG_DENY_GPT_TABLE);
	/* Empty flush on locked LUN 0/1/3 & locked part bl2_b -> DENY */
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 0ULL,
				    false, NULL, false, 0ULL, 0ULL, 0ULL,
				    8192ULL, NULL, 0) == DIJUN_BBG_DENY_WHOLE_BOOT_LUN);
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 3ULL,
				    false, NULL, false, 0ULL, 0ULL, 0ULL,
				    655360ULL, NULL, 0) == DIJUN_BBG_DENY_WHOLE_BOOT_LUN);
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "bl2_b", false, 256ULL, 0ULL, 0ULL,
				    dijun_lun2_secs, spans, 2) == DIJUN_BBG_DENY_L2_BOOTCHAIN);
	/* Empty flush on anon part over GPT vs safe gap */
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, NULL, false, 0ULL, 0ULL, 0ULL,
				    dijun_lun2_secs, spans, 2) == DIJUN_BBG_DENY_GPT_TABLE);
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, NULL, true, 8192ULL, 0ULL, 0ULL,
				    dijun_lun2_secs, spans, 2) == DIJUN_BBG_ALLOW);

	/* 3. Named partition disk-absolute GPT guard (closes BLKPG_RESIZE_PARTITION bypass) */
	assert(userdata_start + userdata_len == dijun_lun2_secs - DIJUN_BBG_GPT_GUARD_SECTORS);
	/* Exact last 4 KiB LBA of real dijun userdata (258,234,359) -> ALLOW */
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "userdata", false, userdata_start,
				    userdata_len - 8ULL, 4096ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_ALLOW);
	/* Remapped exact last 4 KiB LBA of userdata -> ALLOW */
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "userdata", true, userdata_start,
				    userdata_start + userdata_len - 8ULL, 4096ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_ALLOW);
	/* Empty flush on userdata (bi_sector=0 even with BIO_REMAPPED) -> ALLOW */
	assert(mock_deny_bio_policy(true, true, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "userdata", true, userdata_start,
				    0ULL, 0ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_ALLOW);
	/* Resized userdata crossing into Backup GPT (unremapped & remapped) -> DENY */
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "userdata", false, userdata_start,
				    userdata_len, 4096ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_DENY_GPT_TABLE);
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "userdata", false, userdata_start,
				    userdata_len - 4ULL, 4096ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_DENY_GPT_TABLE);
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "userdata", true, userdata_start,
				    dijun_lun2_secs - 8ULL, 4096ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_DENY_GPT_TABLE);
	/* Sub-sector write with BIO_REMAPPED (bio_sectors == 0 -> not remapped by kernel) */
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "userdata", true, userdata_start,
				    userdata_len, 128ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_DENY_GPT_TABLE);
	/* Named writable partition placed inside Primary GPT (< 64 sectors) -> DENY */
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "misc", false, 8ULL, 0ULL, 4096ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_DENY_GPT_TABLE);
	/* part_start + bio_sec wraparound overflow -> DENY */
	assert(mock_deny_bio_policy(true, false, DIJUN_BBG_DISK_UFS_KNOWN_LUN, 2ULL,
				    true, "userdata", false, userdata_start,
				    (~(u64)0) - 4ULL, 4096ULL,
				    dijun_lun2_secs, NULL, 0) == DIJUN_BBG_DENY_GPT_TABLE);

	/* Direct dijun_bbg_hits_gpt_guard() boundaries */
	assert(dijun_bbg_hits_gpt_guard(0ULL, 1ULL, 10000ULL));
	assert(dijun_bbg_hits_gpt_guard(63ULL, 1ULL, 10000ULL));
	assert(!dijun_bbg_hits_gpt_guard(64ULL, 1ULL, 10000ULL));
	assert(!dijun_bbg_hits_gpt_guard(9935ULL, 1ULL, 10000ULL));
	assert(dijun_bbg_hits_gpt_guard(9935ULL, 2ULL, 10000ULL));
	assert(dijun_bbg_hits_gpt_guard(9936ULL, 0ULL, 10000ULL));
	assert(dijun_bbg_hits_gpt_guard(64ULL, 1ULL, 128ULL));
	assert(dijun_bbg_hits_gpt_guard(~(u64)0, 0ULL, ~(u64)0));
}

int main(void)
{
	int fd_before = count_open_fds();

	test_lun_0_to_5_and_scsilun_boundaries();
	test_sdc_sdd_swap_and_all_24_permutations();
	test_null_sdev_non_ufs_and_usb_otg();
	test_gpt_overflow_spans_and_anon_part_and_lun45();
	test_hot_unplug_major_and_all_15_usb_drivers();
	test_empty_flush_named_gpt_resize_and_subsector();
	test_mt_concurrency();

	int fd_after = count_open_fds();
	int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;

	assert(fd_delta == 0);
	printf("ALL_DIJUN_BBG_LUN_TESTS_PASS fail=0 fd_delta=%d race=0\n", fd_delta);
	return 0;
}
