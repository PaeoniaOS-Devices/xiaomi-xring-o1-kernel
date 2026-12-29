/* SPDX-License-Identifier: GPL-2.0 */
/*
 * dijun_hmos_syscompat.h - Shared kernel/userspace UAPI contract and portable
 * parser/validator core for HarmonyOS NEXT 7.0 (207.0.0.115) early-boot system
 * state, OHOS process encapsulation (/dev/encaps), and native container
 * handshake nodes on Linux 6.18.32-4k.
 *
 * Authoritative contract sources verified byte-for-byte:
 *   1. /proc/dsmm/developer & /proc/dsmm/dsl:
 *      - libload_policy.z.so (0x3fb8..0x4d28): std::getline('\n') + cmp x9, #0x27
 *        requires exact 39-byte line "const.security.developermode.state=true"
 *      - /system/bin/init (@0xdfd2, @0xf4a3): LoadDefaultParams(..., 0)
 *      - libdslm_service_ext.z.so (@0x51ac, @0x7d54): GetIntParameter on
 *        "const.security.device_security_level" (valid SL range 0..5, TEE SL4=4)
 *      - system_common.cil: genfscon proc_developer_file / proc_dsl_file
 *   2. /dev/encaps:
 *      - HongMeng-Kernel SGT-AL10 6.1.0 vfs_dev_encaps.h (magic 'E', minor 0x20,
 *        cmds 0x15..0x1C, 0x1E struct user_lv_encaps, and 0x1F SET_ULV_PROC_TYPE_CMD)
 *      - libhmencaps/encaps_str2int.cfg (core IDs 1..18 + extended IDs 19..29,
 *        10000..10002; verified 1.13.0 sysmgr.elf encaps_ioctl @ 0x8fa38c handles
 *        exact 6 cmds 0x40044518, 0x4008451a, 0x4008451b, 0x4008451c, 0x4010451e,
 *        0x4004451f, all implemented with zero omissions) & encaps_parser.c
 *   3. Native container (aoco) handshake 3 nodes:
 *      - /proc/hongmeng_version (seq_file read + ioctl 0x4400 per CIL allowx;
 *        defaults to 1.9.3 to preserve aoco contract tests, overridable via
 *        module param hm_version)
 *      - /proc/sys/kernel/container_info (liblxc.so.1 pidns registration)
 *      - /proc/sys/kernel/hw_futex_pi_enabled (IS_ENABLED(CONFIG_FUTEX_PI))
 */
#ifndef DIJUN_HMOS_SYSCOMPAT_H
#define DIJUN_HMOS_SYSCOMPAT_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/stddef.h>
#else
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <string.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#endif

/* -------------------------------------------------------------------------
 * 1. /proc/dsmm/developer & /proc/dsmm/dsl exact byte-level contracts
 * ------------------------------------------------------------------------- */
#define DIJUN_DSMM_DEV_KEY        "const.security.developermode.state"
#define DIJUN_DSMM_DEV_TRUE_STR   "const.security.developermode.state=true"
#define DIJUN_DSMM_DEV_FALSE_STR  "const.security.developermode.state=false"
#define DIJUN_DSMM_DEV_TRUE_LINE  "const.security.developermode.state=true\n"
#define DIJUN_DSMM_DEV_FALSE_LINE "const.security.developermode.state=false\n"

#define DIJUN_DSMM_DSL_KEY           "const.security.device_security_level"
#define DIJUN_DSMM_DSL_MIN_LEVEL     0
#define DIJUN_DSMM_DSL_MAX_LEVEL     5
#define DIJUN_DSMM_DSL_DEFAULT_LEVEL 4

_Static_assert(sizeof(DIJUN_DSMM_DEV_TRUE_STR) - 1U == 0x27U,
	       "libload_policy.z.so requires exact 39-byte (0x27) developer=true string");
_Static_assert(sizeof(DIJUN_DSMM_DEV_TRUE_LINE) - 1U == 40U,
	       "developer=true procfs output with LF must be 40 bytes");
_Static_assert(sizeof(DIJUN_DSMM_DEV_FALSE_LINE) - 1U == 41U,
	       "developer=false procfs output with LF must be 41 bytes");

/* -------------------------------------------------------------------------
 * 2. /dev/encaps UAPI (vfs_dev_encaps.h + encaps_common_struct.h)
 * ------------------------------------------------------------------------- */
#define DEV_ENCAPS_PROC_TYPE_MINOR          0x20
#define HM_ENCAPS_MAGIC                     'E'
#define HM_ENCAPS_GET_PSL_BY_PID            0x15
#define HM_ENCAPS_SET_PSL_BY_PID            0x16
#define HM_ENCAPS_ASSIGN_PROC_ENCAPS_BY_PID 0x17
#define HM_ENCAPS_PROC_TYPE_BASE            0x18
#define HM_ENCAPS_SYNC_BASE                 0x19
#define HM_ENCAPS_ASSIGN_BASE               0x1A
#define HM_ENCAPS_CHECK_TEST_BASE           0x1B
#define HM_ENCAPS_GET_TEST_BASE             0x1C
#define HM_ENCAPS_ASSIGN_STRUCT_BASE        0x1E
#define HM_ENCAPS_ULV_PROC_TYPE_BASE        0x1F

#define CUSTOM_SANDBOX_PROCESS_TYPE         (1U << 0)
#define DIJUN_ENCAPS_ULV_VALID_MASK         0x000000ffU
#define DIJUN_ENCAPS_PSL_ASSIGNED_LEVEL     1U

#define DIJUN_MAX_ENCAPS_COUNT         64U
#define DIJUN_ENCAPS_MAX_KEY_LEN       63U
#define DIJUN_ENCAPS_JSON_MAX_LEN      4096U
#define DIJUN_ENCAPS_QUERY_MAX_LEN     128U
#define DIJUN_ENCAPS_IOBUF_LEN         64U
#define DIJUN_ENCAPS_CORE_PERM_COUNT   18U
#define DIJUN_ENCAPS_CORE_PERM_MASK    ((1U << DIJUN_ENCAPS_CORE_PERM_COUNT) - 1U)
#define DIJUN_ENCAPS_HASH_BITS         6U
#define DIJUN_ENCAPS_HASH_BUCKETS      (1U << DIJUN_ENCAPS_HASH_BITS)
#define DIJUN_ENCAPS_MAX_PROCS         4096U
#define DIJUN_ENCAPS_MAX_ARRAY_VAL_LEN 512U

enum dijun_encaps_value_type {
	DIJUN_ENCAPS_BOOL_VALUE       = 1,
	DIJUN_ENCAPS_INT_VALUE        = 2,
	DIJUN_ENCAPS_ARRAY_TYPE_START = 10,
	DIJUN_ENCAPS_BOOL_ARRAY       = 11,
	DIJUN_ENCAPS_INT_ARRAY        = 12,
	DIJUN_ENCAPS_CHAR_ARRAY       = 13,
	DIJUN_ENCAPS_ARRAY_TYPE_END   = 14,
};

enum dijun_encaps_proc_type {
	DIJUN_ENCAPS_UNKNOWN_PROC = 0,
	DIJUN_ENCAPS_NO_SET_PROC  = 1,
	DIJUN_ENCAPS_KERNEL_PROC  = 2,
	DIJUN_ENCAPS_SYS_PROC     = 3,
	DIJUN_ENCAPS_HAP_PROC     = 4,
	DIJUN_ENCAPS_BIN_PROC        = 5,
	DIJUN_ENCAPS_SA_PROC         = 6,
	DIJUN_ENCAPS_AFTER_EXEC_PROC = 7,
	DIJUN_ENCAPS_MAX_PROC_TYPE   = DIJUN_ENCAPS_AFTER_EXEC_PROC,
};

/*
 * SGT-AL10 6.1.0 vfs_dev_encaps.h struct encaps_info for ASSIGN_PROC_ENCAPS_CMD
 * (16 bytes on LP64, 12 bytes on ILP32 compat).
 */
struct encaps_info {
#ifdef __KERNEL__
	char __user *encaps_str;
#else
	char *encaps_str;
#endif
	uint32_t str_len;
	pid_t pid;
};

struct dijun_compat_encaps_info {
	uint32_t encaps_str;
	uint32_t str_len;
	int32_t pid;
};

/*
 * Exact 88-byte (0x58) element layout verified against 207.0.0.115
 * libappspawn_common.z.so @0x18ecc..0x18f04:
 *   offset 0x00: char key[64]
 *   offset 0x40: uint32_t type (enum encaps_type)
 *   offset 0x48: union { uint64_t value; void *value_ptr; }
 *   offset 0x50: uint32_t value_len
 */
struct dijun_user_lv_encap {
	char key[DIJUN_ENCAPS_MAX_KEY_LEN + 1U];
	uint32_t type;
	uint32_t reserved_pad0;
	union {
		uint64_t value;
		uint64_t value_ptr;
	};
	uint32_t value_len;
	uint32_t reserved_pad1;
};

/* Exact 16-byte (0x10) wrapper passed to ioctl 0x4010451e */
struct dijun_user_lv_encaps {
	uint64_t ulv_encaps_ptr;
	uint32_t ulv_encaps_count;
	uint32_t reserved_pad;
};

#define GET_PSL_CMD              _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_GET_PSL_BY_PID, pid_t)
#define SET_PSL_CMD              _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_SET_PSL_BY_PID, pid_t)
#define ASSIGN_PROC_ENCAPS_CMD   _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_ASSIGN_PROC_ENCAPS_BY_PID, struct encaps_info)
#define ASSIGN_PROC_ENCAPS_COMPAT_CMD \
	_IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_ASSIGN_PROC_ENCAPS_BY_PID, struct dijun_compat_encaps_info)
#define SET_PROC_TYPE_CMD        _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_PROC_TYPE_BASE, uint32_t)
#define SYNC_ENCAPS_CMD          _IO(HM_ENCAPS_MAGIC, HM_ENCAPS_SYNC_BASE)
#define ASSIGN_ENCAPS_CMD        _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_ASSIGN_BASE, uint64_t)
#define CHECK_ENCAPS_TEST_CMD    _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_CHECK_TEST_BASE, uint64_t)
#define GET_ENCAPS_TEST_CMD      _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_GET_TEST_BASE, uint64_t)
#define ASSIGN_ENCAPS_STRUCT_CMD _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_ASSIGN_STRUCT_BASE, struct dijun_user_lv_encaps)
#define SET_ULV_PROC_TYPE_CMD    _IOW(HM_ENCAPS_MAGIC, HM_ENCAPS_ULV_PROC_TYPE_BASE, uint32_t)

_Static_assert(DEV_ENCAPS_PROC_TYPE_MINOR == 0x20, "DEV_ENCAPS_PROC_TYPE_MINOR must be 0x20");
_Static_assert(GET_PSL_CMD == 0x40044515U, "GET_PSL_CMD must equal 0x40044515");
_Static_assert(SET_PSL_CMD == 0x40044516U, "SET_PSL_CMD must equal 0x40044516");
#if defined(__LP64__) || (defined(__SIZEOF_POINTER__) && __SIZEOF_POINTER__ == 8)
_Static_assert(sizeof(struct encaps_info) == 0x10U, "LP64 encaps_info must be 16 bytes");
_Static_assert(ASSIGN_PROC_ENCAPS_CMD == 0x40104517U, "ASSIGN_PROC_ENCAPS_CMD must equal 0x40104517");
#endif
_Static_assert(sizeof(struct dijun_compat_encaps_info) == 0x0cU, "compat encaps_info must be 12 bytes");
_Static_assert(ASSIGN_PROC_ENCAPS_COMPAT_CMD == 0x400c4517U, "ASSIGN_PROC_ENCAPS_COMPAT_CMD must equal 0x400c4517");
_Static_assert(SET_PROC_TYPE_CMD == 0x40044518U, "SET_PROC_TYPE_CMD must equal 0x40044518");
_Static_assert(SYNC_ENCAPS_CMD == 0x00004519U, "SYNC_ENCAPS_CMD must equal 0x00004519");
_Static_assert(ASSIGN_ENCAPS_CMD == 0x4008451aU, "ASSIGN_ENCAPS_CMD must equal 0x4008451a");
_Static_assert(CHECK_ENCAPS_TEST_CMD == 0x4008451bU, "CHECK_ENCAPS_TEST_CMD must equal 0x4008451b");
_Static_assert(GET_ENCAPS_TEST_CMD == 0x4008451cU, "GET_ENCAPS_TEST_CMD must equal 0x4008451c");
_Static_assert(ASSIGN_ENCAPS_STRUCT_CMD == 0x4010451eU, "ASSIGN_ENCAPS_STRUCT_CMD must equal 0x4010451e");
_Static_assert(SET_ULV_PROC_TYPE_CMD == 0x4004451fU, "SET_ULV_PROC_TYPE_CMD must equal 0x4004451f");
_Static_assert(sizeof(struct dijun_user_lv_encap) == 0x58U, "dijun_user_lv_encap must be 88 bytes");
_Static_assert(offsetof(struct dijun_user_lv_encap, type) == 0x40U, "type offset must be 0x40");
_Static_assert(offsetof(struct dijun_user_lv_encap, value) == 0x48U, "value offset must be 0x48");
_Static_assert(offsetof(struct dijun_user_lv_encap, value_len) == 0x50U, "value_len offset must be 0x50");
_Static_assert(sizeof(struct dijun_user_lv_encaps) == 0x10U, "dijun_user_lv_encaps must be 16 bytes");

/* -------------------------------------------------------------------------
 * 3. Native container (aoco) handshake constants
 * ------------------------------------------------------------------------- */
#define DIJUN_HM_VERSION_IOCTL_CHECK  _IO('D', 0x00)
#ifdef __KERNEL__
#include <generated/utsrelease.h>
#define DIJUN_HM_VERSION_DEFAULT_STR \
	"HongMeng Kernel 1.9.3 (Linux " UTS_RELEASE ") #1 SMP PREEMPT\n"
#else
#ifndef DIJUN_HM_KERNEL_RELEASE
#define DIJUN_HM_KERNEL_RELEASE "6.18-4k"
#endif
#define DIJUN_HM_VERSION_DEFAULT_STR \
	"HongMeng Kernel 1.9.3 (Linux " DIJUN_HM_KERNEL_RELEASE ") #1 SMP PREEMPT\n"
#endif

#define DIJUN_HM_VERSION_DEFAULT_VER  "1.9.3"
#define DIJUN_HM_VERSION_MAX_LEN      32U

#define DIJUN_CONTAINER_SLOTS         16U
#define DIJUN_CONTAINER_NAME_MAX      64U

static inline size_t dijun_hm_version_format(
	const char *ver, const char *uts, char *out, size_t cap)
{
	const char *use_ver = DIJUN_HM_VERSION_DEFAULT_VER;
	const char *use_uts = (uts && uts[0] != '\0') ? uts : "6.18-4k";
	static const char prefix[] = "HongMeng Kernel ";
	static const char mid[] = " (Linux ";
	static const char suffix[] = ") #1 SMP PREEMPT\n";
	size_t vlen = 0U;
	size_t ulen;
	size_t pos = 0U;
	size_t i;

	if (!out || cap == 0U)
		return 0U;
	if (ver && ver[0] != '\0') {
		size_t cand_len = strnlen(ver, DIJUN_HM_VERSION_MAX_LEN + 1U);
		bool ok = (cand_len > 0U && cand_len <= DIJUN_HM_VERSION_MAX_LEN);

		for (i = 0U; ok && i < cand_len; i++) {
			unsigned char c = (unsigned char)ver[i];

			if (c < 0x21U || c > 0x7eU)
				ok = false;
		}
		if (ok) {
			use_ver = ver;
			vlen = cand_len;
		}
	}
	if (vlen == 0U)
		vlen = strlen(use_ver);
	ulen = strlen(use_uts);
	if ((sizeof(prefix) - 1U) + vlen + (sizeof(mid) - 1U) + ulen +
	    (sizeof(suffix) - 1U) + 1U > cap) {
		out[0] = '\0';
		return 0U;
	}
	memcpy(out + pos, prefix, sizeof(prefix) - 1U);
	pos += sizeof(prefix) - 1U;
	memcpy(out + pos, use_ver, vlen);
	pos += vlen;
	memcpy(out + pos, mid, sizeof(mid) - 1U);
	pos += sizeof(mid) - 1U;
	memcpy(out + pos, use_uts, ulen);
	pos += ulen;
	memcpy(out + pos, suffix, sizeof(suffix) - 1U);
	pos += sizeof(suffix) - 1U;
	out[pos] = '\0';
	return pos;
}

_Static_assert(DIJUN_HM_VERSION_IOCTL_CHECK == 0x4400U,
	       "aoco /proc/hongmeng_version allowx ioctl must equal 0x4400");

/* -------------------------------------------------------------------------
 * 4. encaps_str2int.cfg complete permission key dictionary (IDs 1..18 + ext)
 * ------------------------------------------------------------------------- */
enum dijun_encaps_key_id {
	DIJUN_ENCAPS_KEY_TEST_MUNMAP                 = 1,
	DIJUN_ENCAPS_KEY_TEST_FILESYSTEM             = 2,
	DIJUN_ENCAPS_KEY_TEST_EXEC                   = 3,
	DIJUN_ENCAPS_KEY_TEST_CLONE                  = 4,
	DIJUN_ENCAPS_KEY_TEST_FORK                   = 5,
	DIJUN_ENCAPS_KEY_TEST_IOCTL                  = 6,
	DIJUN_ENCAPS_KEY_TEST_GETPID                 = 7,
	DIJUN_ENCAPS_KEY_TEST_CHMOD                  = 8,
	DIJUN_ENCAPS_KEY_TEST_STAT                   = 9,
	DIJUN_ENCAPS_KEY_TEST_DUP                    = 10,
	DIJUN_ENCAPS_KEY_OHOS_FILESYSTEM_DFS         = 11,
	DIJUN_ENCAPS_KEY_OHOS_FILEGUARD_RWDEV        = 12,
	DIJUN_ENCAPS_KEY_OHOS_FORK_COUNT             = 13,
	DIJUN_ENCAPS_KEY_OHOS_FORK_SOURCE            = 14,
	DIJUN_ENCAPS_KEY_ALLOW_WRITABLE_CODE_MEMORY  = 15,
	DIJUN_ENCAPS_KEY_DISABLE_CODE_MEM_PROTECTION = 16,
	DIJUN_ENCAPS_KEY_ALLOW_EXEC_FORT_MEMORY      = 17,
	DIJUN_ENCAPS_KEY_DISABLE_GOTPLT_RO           = 18,
	/* HarmonyOS 6.0 / 7.0 (.115) extended kernel permission IDs */
	DIJUN_ENCAPS_KEY_SUPPORT_PLUGIN              = 19,
	DIJUN_ENCAPS_KEY_AUTH_AUDIT_EVENT            = 20,
	DIJUN_ENCAPS_KEY_ALLOW_APP_CODE_DECRYPT      = 21,
	DIJUN_ENCAPS_KEY_CODE_PROTECT_MANAGE         = 22,
	DIJUN_ENCAPS_KEY_READ_PROTECT_RANGE          = 23,
	DIJUN_ENCAPS_KEY_IGNORE_LIB_VALIDATION       = 24,
	DIJUN_ENCAPS_KEY_LOAD_INDEPENDENT_LIB        = 25,
	DIJUN_ENCAPS_KEY_EXEMPT_ANON_EXEC_MEM        = 26,
	/* HongMeng 1.13.0 (.130) sysmgr.elf VA 0xf24928/0xf24808/0xf247c8 */
	DIJUN_ENCAPS_KEY_ALLOW_USE_JITFORT_INTERFACE = 27,
	DIJUN_ENCAPS_KEY_LOAD_CERTSIGN_LIBRARY_FOR_WEB = 28,
	DIJUN_ENCAPS_KEY_SUPPORT_LOCAL_PLUGIN        = 29,
	DIJUN_ENCAPS_KEY_NET_RAW                     = 10000,
	DIJUN_ENCAPS_KEY_DEBUGGER                    = 10001,
	DIJUN_ENCAPS_KEY_ALLOW_DEBUG                 = 10002,
};

struct dijun_encaps_key_map {
	const char *name;
	uint32_t id;
};

static const struct dijun_encaps_key_map g_dijun_encaps_key_table[] = {
	{ "test.encaps.munmap",                                    1U },
	{ "test.encaps.filesystem",                                2U },
	{ "test.encaps.exec",                                      3U },
	{ "test.encaps.clone",                                     4U },
	{ "test.encaps.fork",                                      5U },
	{ "test.encaps.ioctl",                                     6U },
	{ "test.encaps.getpid",                                    7U },
	{ "test.encaps.chmod",                                     8U },
	{ "test.encaps.stat",                                      9U },
	{ "test.encaps.dup",                                      10U },
	{ "ohos.filesystem.dfs",                                  11U },
	{ "ohos.fileguard.rwdev",                                 12U },
	{ "ohos.encaps.fork.count",                               13U },
	{ "ohos.encaps.fork.source",                              14U },
	{ "ohos.permission.kernel.ALLOW_WRITABLE_CODE_MEMORY",    15U },
	{ "ohos.permission.kernel.DISABLE_CODE_MEMORY_PROTECTION",16U },
	{ "ohos.permission.kernel.ALLOW_EXECUTABLE_FORT_MEMORY",  17U },
	{ "ohos.permission.kernel.DISABLE_GOTPLT_RO_PROTECTION",  18U },
	{ "ohos.permission.kernel.SUPPORT_PLUGIN",                19U },
	{ "ohos.permission.kernel.AUTH_AUDIT_EVENT",              20U },
	{ "ohos.permission.kernel.ALLOW_APP_CODE_DECRYPT",        21U },
	{ "ohos.permission.kernel.CODE_PROTECT_MANAGE",           22U },
	{ "ohos.permission.kernel.READ_PROTECT_RANGE",            23U },
	{ "ohos.permission.kernel.IGNORE_LIBRARY_VALIDATION",     24U },
	{ "ohos.permission.kernel.LOAD_INDEPENDENT_LIBRARY",       25U },
	{ "ohos.permission.kernel.EXEMPT_ANONYMOUS_EXECUTABLE_MEMORY", 26U },
	{ "ohos.permission.kernel.ALLOW_USE_JITFORT_INTERFACE",       27U },
	{ "ohos.permission.kernel.LOAD_CERTSIGN_LIBRARY_FOR_WEB",     28U },
	{ "ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN",              29U },
	{ "ohos.permission.kernel.NET_RAW",                    10000U },
	{ "ohos.permission.kernel.DEBUGGER",                   10001U },
	{ "ohos.permission.kernel.ALLOW_DEBUG",                10002U },
};

#define DIJUN_ENCAPS_KEY_TABLE_LEN \
	(sizeof(g_dijun_encaps_key_table) / sizeof(g_dijun_encaps_key_table[0]))

struct dijun_encaps_kv {
	uint32_t key;
	uint32_t type;
	uint64_t value;
};

struct dijun_encaps_parsed {
	uint32_t count;
	uint32_t perm_mask_18;
	uint32_t present_mask_18;
	struct dijun_encaps_kv items[DIJUN_MAX_ENCAPS_COUNT];
};

struct dijun_container_slot {
	bool active;
	uint32_t pidns_id;
	uint32_t init_pid;
	char name[DIJUN_CONTAINER_NAME_MAX];
};

struct dijun_container_table {
	struct dijun_container_slot slots[DIJUN_CONTAINER_SLOTS];
	uint32_t active_count;
};

/* -------------------------------------------------------------------------
 * 5. Portable pure-C helpers shared by kernel module & host 3-mode tests
 * ------------------------------------------------------------------------- */
static inline bool dijun_syscompat_is_space(char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
	       c == '\f' || c == '\v';
}

static inline void dijun_syscompat_skip_ws(const char *s, size_t *idx)
{
	while (s[*idx] != '\0' && dijun_syscompat_is_space(s[*idx]))
		(*idx)++;
}

static inline uint32_t dijun_encaps_lookup_key_len(const char *key, size_t len)
{
	size_t i;

	if (!key || len == 0U || len > DIJUN_ENCAPS_MAX_KEY_LEN)
		return 0U;
	for (i = 0U; i < DIJUN_ENCAPS_KEY_TABLE_LEN; i++) {
		const char *cand = g_dijun_encaps_key_table[i].name;

		if (strlen(cand) == len && memcmp(cand, key, len) == 0)
			return g_dijun_encaps_key_table[i].id;
	}
	return 0U;
}

static inline uint32_t dijun_encaps_lookup_key(const char *key)
{
	if (!key)
		return 0U;
	return dijun_encaps_lookup_key_len(key, strlen(key));
}

static inline void dijun_encaps_recompute_masks(struct dijun_encaps_parsed *p)
{
	uint32_t i;
	uint32_t pmask = 0U;
	uint32_t vmask = 0U;

	for (i = 0U; i < p->count; i++) {
		uint32_t kid = p->items[i].key;

		if (kid >= 1U && kid <= DIJUN_ENCAPS_CORE_PERM_COUNT) {
			uint32_t bit = 1U << (kid - 1U);

			pmask |= bit;
			if (p->items[i].type == DIJUN_ENCAPS_BOOL_VALUE) {
				if (p->items[i].value != 0ULL)
					vmask |= bit;
			} else {
				vmask |= bit;
			}
		}
	}
	p->present_mask_18 = pmask;
	p->perm_mask_18 = vmask;
}

/*
 * Insert or update a single (key, type, value) in sorted order by key ID.
 * If reject_dup is true (JSON ASSIGN_ENCAPS_CMD contract per encaps_parser.c
 * encap_redund_check), duplicate keys return -EINVAL.
 */
static inline int dijun_encaps_sorted_upsert(
	struct dijun_encaps_parsed *p,
	uint32_t key_id,
	uint32_t type,
	uint64_t value,
	bool reject_dup)
{
	uint32_t left = 0U;
	uint32_t right = p->count;

	while (left < right) {
		uint32_t mid = left + ((right - left) >> 1);

		if (p->items[mid].key == key_id) {
			if (reject_dup)
				return -EINVAL;
			p->items[mid].type = type;
			p->items[mid].value = value;
			dijun_encaps_recompute_masks(p);
			return 0;
		}
		if (p->items[mid].key < key_id)
			left = mid + 1U;
		else
			right = mid;
	}

	if (p->count >= DIJUN_MAX_ENCAPS_COUNT)
		return -EINVAL;

	if (left < p->count) {
		memmove(&p->items[left + 1U],
			&p->items[left],
			(size_t)(p->count - left) * sizeof(p->items[0]));
	}
	p->items[left].key = key_id;
	p->items[left].type = type;
	p->items[left].value = value;
	p->count++;
	dijun_encaps_recompute_masks(p);
	return 0;
}

static inline int dijun_encaps_parse_u32_token(
	const char *s, size_t len, uint32_t *out_val)
{
	uint64_t acc = 0ULL;
	size_t i;

	if (!s || !out_val || len == 0U || len > 10U)
		return -EINVAL;
	for (i = 0U; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -EINVAL;
		acc = acc * 10ULL + (uint64_t)(s[i] - '0');
		if (acc >= (uint64_t)UINT_MAX)
			return -EINVAL;
	}
	*out_val = (uint32_t)acc;
	return 0;
}

static inline int dijun_encaps_parse_quoted_str(
	const char *s, size_t *idx, const char **out_ptr, size_t *out_len)
{
	size_t start;
	size_t len;

	if (s[*idx] != '"')
		return -EINVAL;
	(*idx)++;
	start = *idx;
	while (s[*idx] != '\0' && s[*idx] != '"')
		(*idx)++;
	if (s[*idx] != '"')
		return -EINVAL;
	len = *idx - start;
	if (len == 0U || len > DIJUN_ENCAPS_MAX_KEY_LEN)
		return -EINVAL;
	*out_ptr = s + start;
	*out_len = len;
	(*idx)++;
	return 0;
}

/*
 * Parse Huawei ASSIGN_ENCAPS_CMD JSON string:
 *   {"encaps":{"ohos.encaps.count":N,"<key>":<true|false|uint32>,...}}
 * Enforces exact declared count, known encaps_str2int keys, no duplicate keys,
 * and zero trailing garbage.
 */
static inline int dijun_encaps_parse_json(
	const char *json, struct dijun_encaps_parsed *out)
{
	size_t idx = 0U;
	size_t json_len;
	const char *kptr = NULL;
	size_t klen = 0U;
	size_t vstart;
	size_t vlen;
	uint32_t declared_count = 0U;
	uint32_t actual_count = 0U;

	if (!json || !out)
		return -EINVAL;
	json_len = strlen(json);
	if (json_len == 0U || json_len >= DIJUN_ENCAPS_JSON_MAX_LEN)
		return -EINVAL;

	memset(out, 0, sizeof(*out));

	dijun_syscompat_skip_ws(json, &idx);
	if (json[idx] != '{')
		return -EINVAL;
	idx++;

	dijun_syscompat_skip_ws(json, &idx);
	if (strncmp(json + idx, "\"encaps\"", 8U) != 0)
		return -EINVAL;
	idx += 8U;

	dijun_syscompat_skip_ws(json, &idx);
	if (json[idx] != ':')
		return -EINVAL;
	idx++;

	dijun_syscompat_skip_ws(json, &idx);
	if (json[idx] != '{')
		return -EINVAL;
	idx++;

	dijun_syscompat_skip_ws(json, &idx);
	if (strncmp(json + idx, "\"ohos.encaps.count\"", 19U) != 0)
		return -EINVAL;
	idx += 19U;

	dijun_syscompat_skip_ws(json, &idx);
	if (json[idx] != ':')
		return -EINVAL;
	idx++;

	dijun_syscompat_skip_ws(json, &idx);
	vstart = idx;
	while (json[idx] != '\0' && !dijun_syscompat_is_space(json[idx]) &&
	       json[idx] != ',' && json[idx] != '}')
		idx++;
	vlen = idx - vstart;
	if (dijun_encaps_parse_u32_token(json + vstart, vlen, &declared_count) != 0)
		return -EINVAL;
	if (declared_count > DIJUN_MAX_ENCAPS_COUNT)
		return -EINVAL;

	for (;;) {
		uint32_t key_id;
		uint32_t val_type;
		uint32_t parsed_u32 = 0U;
		int rc;

		dijun_syscompat_skip_ws(json, &idx);
		if (json[idx] == '}') {
			idx++;
			break;
		}
		if (json[idx] != ',')
			return -EINVAL;
		idx++;

		if (actual_count >= declared_count)
			return -EINVAL;

		dijun_syscompat_skip_ws(json, &idx);
		if (dijun_encaps_parse_quoted_str(json, &idx, &kptr, &klen) != 0)
			return -EINVAL;
		key_id = dijun_encaps_lookup_key_len(kptr, klen);
		if (key_id == 0U)
			return -EINVAL;

		dijun_syscompat_skip_ws(json, &idx);
		if (json[idx] != ':')
			return -EINVAL;
		idx++;

		dijun_syscompat_skip_ws(json, &idx);
		vstart = idx;
		while (json[idx] != '\0' && !dijun_syscompat_is_space(json[idx]) &&
		       json[idx] != ',' && json[idx] != '}')
			idx++;
		vlen = idx - vstart;
		if (vlen == 0U)
			return -EINVAL;

		if (vlen == 4U && memcmp(json + vstart, "true", 4U) == 0) {
			val_type = DIJUN_ENCAPS_BOOL_VALUE;
			parsed_u32 = 1U;
		} else if (vlen == 5U && memcmp(json + vstart, "false", 5U) == 0) {
			val_type = DIJUN_ENCAPS_BOOL_VALUE;
			parsed_u32 = 0U;
		} else if (json[vstart] >= '0' && json[vstart] <= '9') {
			if (dijun_encaps_parse_u32_token(json + vstart, vlen, &parsed_u32) != 0)
				return -EINVAL;
			val_type = DIJUN_ENCAPS_INT_VALUE;
		} else {
			return -EINVAL;
		}

		rc = dijun_encaps_sorted_upsert(out, key_id, val_type,
						(uint64_t)parsed_u32, true);
		if (rc != 0)
			return rc;
		actual_count++;
	}

	if (actual_count != declared_count)
		return -EINVAL;

	dijun_syscompat_skip_ws(json, &idx);
	if (json[idx] != '}')
		return -EINVAL;
	idx++;

	dijun_syscompat_skip_ws(json, &idx);
	if (json[idx] != '\0')
		return -EINVAL;

	return 0;
}

/*
 * Parse HarmonyOS 6.0 / 7.0 (.115) ASSIGN_ENCAPS_STRUCT_CMD array.
 * Per Huawei encaps_transform.c::sort_ulv_encaps, unsupported keys are skipped
 * while duplicate keys update in sorted order.
 */
static inline int dijun_encaps_parse_ulv_array(
	const struct dijun_user_lv_encap *arr,
	uint32_t count,
	struct dijun_encaps_parsed *out)
{
	uint32_t i;

	if (!out || count > DIJUN_MAX_ENCAPS_COUNT)
		return -EINVAL;
	if (count > 0U && !arr)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	for (i = 0U; i < count; i++) {
		const struct dijun_user_lv_encap *src = &arr[i];
		size_t klen = strnlen(src->key, sizeof(src->key));
		uint32_t key_id;
		uint32_t norm_type;
		uint64_t norm_val;
		int rc;

		if (klen == 0U || klen == sizeof(src->key))
			return -EINVAL;
		if (src->type != DIJUN_ENCAPS_BOOL_VALUE &&
		    src->type != DIJUN_ENCAPS_INT_VALUE &&
		    !(src->type > DIJUN_ENCAPS_ARRAY_TYPE_START &&
		      src->type < DIJUN_ENCAPS_ARRAY_TYPE_END))
			return -EINVAL;
		if (src->type > DIJUN_ENCAPS_ARRAY_TYPE_START &&
		    src->value_len > DIJUN_ENCAPS_MAX_ARRAY_VAL_LEN)
			return -EINVAL;

		key_id = dijun_encaps_lookup_key_len(src->key, klen);
		if (key_id == 0U)
			continue;

		if (src->type == DIJUN_ENCAPS_BOOL_VALUE) {
			norm_type = DIJUN_ENCAPS_BOOL_VALUE;
			norm_val = (src->value != 0ULL) ? 1ULL : 0ULL;
		} else if (src->type == DIJUN_ENCAPS_INT_VALUE) {
			norm_type = DIJUN_ENCAPS_INT_VALUE;
			norm_val = src->value;
		} else {
			norm_type = src->type;
			norm_val = (uint64_t)src->value_len;
		}

		rc = dijun_encaps_sorted_upsert(out, key_id, norm_type,
						norm_val, false);
		if (rc != 0)
			return rc;
	}
	return 0;
}

static inline void dijun_encaps_merge_into(
	struct dijun_encaps_parsed *dst,
	const struct dijun_encaps_parsed * delta)
{
	uint32_t i;

	if (!dst || !delta)
		return;
	for (i = 0U; i < delta->count; i++) {
		(void)dijun_encaps_sorted_upsert(
			dst,
			delta->items[i].key,
			delta->items[i].type,
			delta->items[i].value,
			false);
	}
}

static inline const struct dijun_encaps_kv *dijun_encaps_find_kv(
	const struct dijun_encaps_parsed *p, uint32_t key_id)
{
	uint32_t left = 0U;
	uint32_t right;

	if (!p || key_id == 0U)
		return NULL;
	right = p->count;
	while (left < right) {
		uint32_t mid = left + ((right - left) >> 1);

		if (p->items[mid].key == key_id)
			return &p->items[mid];
		if (p->items[mid].key < key_id)
			left = mid + 1U;
		else
			right = mid;
	}
	return NULL;
}

static inline int dijun_encaps_validate_ulv_proc_flags(uint32_t flags)
{
	if ((flags & ~DIJUN_ENCAPS_ULV_VALID_MASK) != 0U)
		return -EINVAL;
	return 0;
}

/*
 * Evaluate CHECK_ENCAPS_TEST_CMD query string:
 *   - "<key>": returns 1 if key is present and (non-bool or bool == true), else 0
 *   - "b#<key>" / "i#<key>": typed boolean/integer check
 *   - "<key>=<true|false|u32>" or "<key>:<true|false|u32>": returns 1 on exact
 *     type and value match, else 0
 *   - Unknown/malformed key or value returns -EINVAL.
 */
static inline int dijun_encaps_eval_check_query(
	const struct dijun_encaps_parsed *p, const char *query)
{
	const char *sep = NULL;
	const char *kstart;
	uint32_t req_prefix_type = 0U;
	size_t klen;
	uint32_t key_id;
	const struct dijun_encaps_kv *kv;

	if (!query || query[0] == '\0')
		return -EINVAL;

	kstart = query;
	if ((query[0] == 'b' || query[0] == 'i') && query[1] == '#') {
		req_prefix_type = (query[0] == 'b') ?
			DIJUN_ENCAPS_BOOL_VALUE : DIJUN_ENCAPS_INT_VALUE;
		kstart = query + 2;
		if (kstart[0] == '\0')
			return -EINVAL;
	}

	sep = strchr(kstart, '=');
	if (!sep)
		sep = strchr(kstart, ':');

	klen = sep ? (size_t)(sep - kstart) : strlen(kstart);
	key_id = dijun_encaps_lookup_key_len(kstart, klen);
	if (key_id == 0U)
		return -EINVAL;

	if (!sep) {
		if (!p)
			return 0;
		kv = dijun_encaps_find_kv(p, key_id);
		if (!kv)
			return 0;
		if (req_prefix_type != 0U && kv->type != req_prefix_type)
			return 0;
		if (kv->type == DIJUN_ENCAPS_BOOL_VALUE)
			return (kv->value != 0ULL) ? 1 : 0;
		if (kv->type == DIJUN_ENCAPS_INT_VALUE)
			return (kv->value > 0ULL) ? 1 : 0;
		return 1;
	} else {
		const char *vstr = sep + 1;
		size_t vlen = strlen(vstr);
		uint32_t exp_type;
		uint64_t exp_val;
		uint32_t tmp_u32 = 0U;

		if (vlen == 0U)
			return -EINVAL;
		if (vlen == 4U && memcmp(vstr, "true", 4U) == 0) {
			exp_type = DIJUN_ENCAPS_BOOL_VALUE;
			exp_val = 1ULL;
		} else if (vlen == 5U && memcmp(vstr, "false", 5U) == 0) {
			exp_type = DIJUN_ENCAPS_BOOL_VALUE;
			exp_val = 0ULL;
		} else {
			if (dijun_encaps_parse_u32_token(vstr, vlen, &tmp_u32) != 0)
				return -EINVAL;
			exp_type = DIJUN_ENCAPS_INT_VALUE;
			exp_val = (uint64_t)tmp_u32;
		}
		if (req_prefix_type != 0U && req_prefix_type != exp_type)
			return -EINVAL;
		if (!p)
			return 0;
		kv = dijun_encaps_find_kv(p, key_id);
		if (!kv)
			return 0;
		return (kv->type == exp_type && kv->value == exp_val) ? 1 : 0;
	}
}

static inline size_t dijun_u64_to_dec(uint64_t val, char *out, size_t cap)
{
	char rev[24];
	size_t n = 0U;
	size_t i;

	if (!out || cap < 2U)
		return 0U;
	if (val == 0ULL) {
		out[0] = '0';
		out[1] = '\0';
		return 1U;
	}
	while (val > 0ULL && n < sizeof(rev)) {
		rev[n++] = (char)('0' + (val % 10ULL));
		val /= 10ULL;
	}
	if (n + 1U > cap)
		n = cap - 1U;
	for (i = 0U; i < n; i++)
		out[i] = rev[n - 1U - i];
	out[n] = '\0';
	return n;
}

/*
 * Evaluate GET_ENCAPS_TEST_CMD:
 *   - Validates key in encaps_str2int.cfg (-EINVAL if unknown/empty)
 *   - Returns -ENOENT if process has no entry or key not assigned
 *   - Formats "true"/"false" or decimal u64 into out_buf (<= DIJUN_ENCAPS_IOBUF_LEN)
 */
static inline int dijun_encaps_eval_get_query(
	const struct dijun_encaps_parsed *p,
	const char *key,
	char *out_buf,
	size_t out_cap)
{
	uint32_t key_id;
	const struct dijun_encaps_kv *kv;

	if (!key || !out_buf || out_cap < 8U)
		return -EINVAL;
	key_id = dijun_encaps_lookup_key(key);
	if (key_id == 0U)
		return -EINVAL;
	if (!p)
		return -ENOENT;
	kv = dijun_encaps_find_kv(p, key_id);
	if (!kv)
		return -ENOENT;

	if (kv->type == DIJUN_ENCAPS_BOOL_VALUE) {
		const char *s = (kv->value != 0ULL) ? "true" : "false";
		size_t sl = strlen(s);

		if (sl + 1U > out_cap)
			return -ENOSPC;
		memcpy(out_buf, s, sl + 1U);
		return 0;
	}
	if (dijun_u64_to_dec(kv->value, out_buf, out_cap) == 0U)
		return -ENOSPC;
	return 0;
}

/* Format /proc/dsmm/developer output (exact 40B true / 41B false) */
static inline const char *dijun_dsmm_developer_line(int dev_mode)
{
	return (dev_mode != 0) ? DIJUN_DSMM_DEV_TRUE_LINE : DIJUN_DSMM_DEV_FALSE_LINE;
}

/* Format /proc/dsmm/dsl output ("const.security.device_security_level=<0..5>\n") */
static inline size_t dijun_dsmm_dsl_format(int dsl_level, char *buf, size_t cap)
{
	static const char prefix[] = DIJUN_DSMM_DSL_KEY "=";
	const size_t plen = sizeof(prefix) - 1U;
	int clamped = dsl_level;

	if (!buf || cap < plen + 3U)
		return 0U;
	if (clamped < DIJUN_DSMM_DSL_MIN_LEVEL)
		clamped = DIJUN_DSMM_DSL_MIN_LEVEL;
	else if (clamped > DIJUN_DSMM_DSL_MAX_LEVEL)
		clamped = DIJUN_DSMM_DSL_MAX_LEVEL;

	memcpy(buf, prefix, plen);
	buf[plen] = (char)('0' + clamped);
	buf[plen + 1U] = '\n';
	buf[plen + 2U] = '\0';
	return plen + 2U;
}

/*
 * Container info registration helper matching 207.0.0.115 liblxc.so.1
 * lxc_write_container_info ("<pidns_id> <init_pid> <name>"):
 *   - Writing "0" or "clear" clears the table;
 *   - Writing "<pidns_u32> <pid_u32> <name>" inserts a new slot and returns
 *     -EEXIST if the same non-zero pidns_id is already registered.
 */
static inline int dijun_container_info_write(
	struct dijun_container_table *tbl, const char *input)
{
	size_t idx = 0U;
	size_t start;
	uint32_t pidns_id = 0U;
	uint32_t init_pid = 0U;
	char cname[DIJUN_CONTAINER_NAME_MAX];
	size_t nlen = 0U;
	uint32_t i;
	int free_idx = -1;

	if (!tbl || !input)
		return -EINVAL;

	dijun_syscompat_skip_ws(input, &idx);
	if (input[idx] == '\0')
		return -EINVAL;

	if (strncmp(input + idx, "clear", 5U) == 0) {
		size_t tail = idx + 5U;

		dijun_syscompat_skip_ws(input, &tail);
		if (input[tail] == '\0') {
			memset(tbl, 0, sizeof(*tbl));
			return 0;
		}
	}
	if (input[idx] == '0') {
		size_t tail = idx + 1U;

		dijun_syscompat_skip_ws(input, &tail);
		if (input[tail] == '\0') {
			memset(tbl, 0, sizeof(*tbl));
			return 0;
		}
	}

	start = idx;
	while (input[idx] >= '0' && input[idx] <= '9')
		idx++;
	if (dijun_encaps_parse_u32_token(input + start, idx - start, &pidns_id) != 0 ||
	    pidns_id == 0U)
		return -EINVAL;

	if (!dijun_syscompat_is_space(input[idx]))
		return -EINVAL;
	dijun_syscompat_skip_ws(input, &idx);

	start = idx;
	while (input[idx] >= '0' && input[idx] <= '9')
		idx++;
	if (dijun_encaps_parse_u32_token(input + start, idx - start, &init_pid) != 0 ||
	    init_pid == 0U)
		return -EINVAL;

	if (!dijun_syscompat_is_space(input[idx]))
		return -EINVAL;
	dijun_syscompat_skip_ws(input, &idx);

	while (input[idx] != '\0' && !dijun_syscompat_is_space(input[idx])) {
		char ch = input[idx];

		if (ch < 0x21 || ch > 0x7e || nlen + 1U >= sizeof(cname))
			return -EINVAL;
		cname[nlen++] = ch;
		idx++;
	}
	if (nlen == 0U)
		return -EINVAL;
	cname[nlen] = '\0';

	dijun_syscompat_skip_ws(input, &idx);
	if (input[idx] != '\0')
		return -EINVAL;

	for (i = 0U; i < DIJUN_CONTAINER_SLOTS; i++) {
		if (tbl->slots[i].active) {
			if (tbl->slots[i].pidns_id == pidns_id)
				return -EEXIST;
		} else if (free_idx < 0) {
			free_idx = (int)i;
		}
	}
	if (free_idx < 0)
		return -ENOSPC;

	tbl->slots[free_idx].active = true;
	tbl->slots[free_idx].pidns_id = pidns_id;
	tbl->slots[free_idx].init_pid = init_pid;
	memcpy(tbl->slots[free_idx].name, cname, nlen + 1U);
	tbl->active_count++;
	return 0;
}

static inline size_t dijun_container_info_format(
	const struct dijun_container_table *tbl, char *out, size_t cap)
{
	size_t pos = 0U;
	uint32_t i;

	if (!tbl || !out || cap < 4U)
		return 0U;

	if (tbl->active_count == 0U) {
		out[0] = '0';
		out[1] = '\n';
		out[2] = '\0';
		return 2U;
	}

	for (i = 0U; i < DIJUN_CONTAINER_SLOTS; i++) {
		char num1[16];
		char num2[16];
		size_t l1;
		size_t l2;
		size_t ln;

		if (!tbl->slots[i].active)
			continue;
		l1 = dijun_u64_to_dec(tbl->slots[i].pidns_id, num1, sizeof(num1));
		l2 = dijun_u64_to_dec(tbl->slots[i].init_pid, num2, sizeof(num2));
		ln = strlen(tbl->slots[i].name);
		if (pos + l1 + 1U + l2 + 1U + ln + 2U > cap)
			break;
		memcpy(out + pos, num1, l1);
		pos += l1;
		out[pos++] = ' ';
		memcpy(out + pos, num2, l2);
		pos += l2;
		out[pos++] = ' ';
		memcpy(out + pos, tbl->slots[i].name, ln);
		pos += ln;
		out[pos++] = '\n';
	}
	out[pos] = '\0';
	return pos;
}

static inline uint32_t dijun_encaps_hash_tgid(int32_t tgid)
{
	uint32_t x = (uint32_t)tgid * 0x9e3779b1U;

	return x >> (32U - DIJUN_ENCAPS_HASH_BITS);
}

#endif /* DIJUN_HMOS_SYSCOMPAT_H */
