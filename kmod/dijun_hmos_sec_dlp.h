/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * dijun_hmos_sec_dlp.h - HarmonyOS Native .dlp / Sandbox Path Mandatory Access
 * Control (/dev/dec + dec_mode + /proc/checkpoint/ nodes) and Pure-Local Container
 * Escape Detection (ced + /proc/kernel_sg + /proc/sys/hguard/ nodes) Contract.
 *
 * Authoritative contract sources:
 *   1. OpenHarmony official kernel modules oh-common-mods/dec/ &
 *      oh-common-mods/container_escape_detection/ (GPL-2.0)
 *   2. Huawei Mate 80 Pro Max (SGT-AL10 6.1.0) dec.h, vfs_dev_hkids.h, hkids.h
 *   3. Donor 207.0.0.115 SELinux system_common.cil & disassembled callers
 *      (libsandbox_manager_service.z.so, libappspawn_sandbox.z.so,
 *       libsg_detect_security_event_plugin.z.so)
 *
 * Strict security & privacy guarantees:
 *   - Zero faking of /dev/hmv or /dev/code_decrypt hardware nodes.
 *   - 100% local enforcement and telemetry; zero network/cloud outbound code.
 */
#ifndef DIJUN_HMOS_SEC_DLP_H
#define DIJUN_HMOS_SEC_DLP_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/ioctl.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#if !defined(_LINUX_TYPES_H) && !defined(__LINUX_TYPES_H)
typedef int32_t  __s32;
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif
#endif

/* =========================================================================
 * 1. /dev/dec UAPI Structures & ioctl Commands (Exact 0x2e0 = 736B Layout)
 * ========================================================================= */
#define DEC_IOCTL_BASE                  's'
#define MAX_POLICY_NUM                  8U
#define DEC_RESERVED_NUM                64U
#define DEC_TOKENID_MASK                0x00000000FFFFFFFFULL
#define DIJUN_DEC_MAX_PATH_LEN          1024U
#define DIJUN_DEC_USER_COPY_MAX         4096U
#define DIJUN_DEC_HASH_BUCKETS          64U
#define DIJUN_DEC_MAX_RULES             2048U
#define DIJUN_DEC_MAX_CONSTRAINTS       64U
#define DIJUN_DEC_MAX_DENIES            64U
#define DIJUN_CP_MAX_WHITELIST          64U

#define SANDBOX_MODE_READ               (1U << 0)
#define SANDBOX_MODE_WRITE              (1U << 1)
#define SANDBOX_MODE_RW_MASK            (SANDBOX_MODE_READ | SANDBOX_MODE_WRITE)
#define DEC_DENY_RENAME                 (1U << 7)
#define DEC_DENY_REMOVE                 (1U << 8)
#define DEC_PREFIX_FLAG                 (1U << 9)
#define DEC_DENY_INHERIT                (1U << 9)
#define DEC_IGNORE_CASE_FLAG            (1U << 10)
#define DEC_DENY_OP_MASK                (SANDBOX_MODE_RW_MASK | DEC_DENY_RENAME | DEC_DENY_REMOVE)

struct dec_path_info {
	__u64 path;
	__u32 path_len;
	__u32 mode;
	__u8  ret_flag;
	__u8  pad[7];
};

struct dec_rule_s {
	__u64 tokenid;
	__u64 timestamp;
	struct dec_path_info path[MAX_POLICY_NUM];
	__u32 path_num;
	__s32 user_id;
	__u64 reserved[DEC_RESERVED_NUM];
	__u8  persist_flag;
	__u8  tail_pad[7];
};

struct dec_path_info_32 {
	__u32 path;
	__u32 path_len;
	__u32 mode;
	__u8  ret_flag;
	__u8  pad[3];
};

struct dec_rule_s_32 {
	__u64 tokenid;
	__u64 timestamp;
	struct dec_path_info_32 path[MAX_POLICY_NUM];
	__u32 path_num;
	__s32 user_id;
	__u64 reserved[DEC_RESERVED_NUM];
	__u8  persist_flag;
	__u8  tail_pad[7];
};

struct dec_max_token_info {
	__u64 tokenid;
	__u32 count;
	__u32 reserved;
};

#define SET_DEC_RULE_CMD                _IOWR(DEC_IOCTL_BASE, 1, struct dec_rule_s)
#define DEL_DEC_RULE_CMD                _IOWR(DEC_IOCTL_BASE, 2, struct dec_rule_s)
#define QUERY_DEC_RULE_CMD              _IOWR(DEC_IOCTL_BASE, 3, struct dec_rule_s)
#define CHECK_DEC_RULE_CMD              _IOWR(DEC_IOCTL_BASE, 4, struct dec_rule_s)
#define DESTROY_DEC_RULE_CMD            _IOWR(DEC_IOCTL_BASE, 5, struct dec_rule_s)
#define CONSTRAINT_DEC_RULE_CMD         _IOW(DEC_IOCTL_BASE, 6, struct dec_rule_s)
#define CONSTRAINT_DEC_RULE_IOWR_CMD    _IOWR(DEC_IOCTL_BASE, 6, struct dec_rule_s)
#define DEL_DEC_RULE_BY_USER_CMD        _IOWR(DEC_IOCTL_BASE, 7, struct dec_rule_s)
#define SET_DEC_PREFIX_CMD              _IOWR(DEC_IOCTL_BASE, 8, struct dec_rule_s)
#define DENY_DEC_RULE_CMD               _IOWR(DEC_IOCTL_BASE, 9, struct dec_rule_s)
#define DEL_DENY_DEC_RULE_CMD           _IOWR(DEC_IOCTL_BASE, 10, struct dec_rule_s)
#define DEL_DEC_IGNORE_CASE_CMD         _IOWR(DEC_IOCTL_BASE, 11, struct dec_rule_s)
#define SET_DEC_IGNORE_CASE_CMD         _IOWR(DEC_IOCTL_BASE, 12, struct dec_rule_s)
#define GET_MAX_AUTH_TOKEN_CMD          _IOR(DEC_IOCTL_BASE, 13, struct dec_max_token_info)

#define SET_DEC_RULE_32_CMD             _IOWR(DEC_IOCTL_BASE, 1, struct dec_rule_s_32)
#define DEL_DEC_RULE_32_CMD             _IOWR(DEC_IOCTL_BASE, 2, struct dec_rule_s_32)
#define QUERY_DEC_RULE_32_CMD           _IOWR(DEC_IOCTL_BASE, 3, struct dec_rule_s_32)
#define CHECK_DEC_RULE_32_CMD           _IOWR(DEC_IOCTL_BASE, 4, struct dec_rule_s_32)
#define DESTROY_DEC_RULE_32_CMD         _IOWR(DEC_IOCTL_BASE, 5, struct dec_rule_s_32)
#define CONSTRAINT_DEC_RULE_32_CMD      _IOW(DEC_IOCTL_BASE, 6, struct dec_rule_s_32)
#define CONSTRAINT_DEC_RULE_32_IOWR_CMD _IOWR(DEC_IOCTL_BASE, 6, struct dec_rule_s_32)
#define DEL_DEC_RULE_BY_USER_32_CMD     _IOWR(DEC_IOCTL_BASE, 7, struct dec_rule_s_32)
#define SET_DEC_PREFIX_32_CMD           _IOWR(DEC_IOCTL_BASE, 8, struct dec_rule_s_32)
#define DENY_DEC_RULE_32_CMD            _IOWR(DEC_IOCTL_BASE, 9, struct dec_rule_s_32)
#define DEL_DENY_DEC_RULE_32_CMD        _IOWR(DEC_IOCTL_BASE, 10, struct dec_rule_s_32)
#define DEL_DEC_IGNORE_CASE_32_CMD      _IOWR(DEC_IOCTL_BASE, 11, struct dec_rule_s_32)
#define SET_DEC_IGNORE_CASE_32_CMD      _IOWR(DEC_IOCTL_BASE, 12, struct dec_rule_s_32)

_Static_assert(sizeof(struct dec_path_info) == 24U,
	       "dec_path_info must be 24 bytes");
_Static_assert(sizeof(struct dec_rule_s) == 0x2e0U,
	       "dec_rule_s must be 736 (0x2e0) bytes");
_Static_assert(sizeof(struct dec_path_info_32) == 16U,
	       "dec_path_info_32 must be 16 bytes");
_Static_assert(sizeof(struct dec_rule_s_32) == 0x2a0U,
	       "dec_rule_s_32 must be 672 (0x2a0) bytes");
_Static_assert(sizeof(struct dec_max_token_info) == 16U,
	       "dec_max_token_info must be 16 bytes");
_Static_assert(SET_DEC_RULE_CMD == 0xc2e07301U,
	       "SET_DEC_RULE_CMD mismatch");
_Static_assert(CONSTRAINT_DEC_RULE_CMD == 0x42e07306U,
	       "CONSTRAINT_DEC_RULE_CMD mismatch");
_Static_assert(SET_DEC_IGNORE_CASE_CMD == 0xc2e0730cU,
	       "SET_DEC_IGNORE_CASE_CMD mismatch");
_Static_assert(GET_MAX_AUTH_TOKEN_CMD == 0x8010730dU,
	       "GET_MAX_AUTH_TOKEN_CMD mismatch");

/* =========================================================================
 * 2. /proc/checkpoint/ nodes Revocation & Open-Handle Verification ABI
 *    (Aligned with donor .115 system_common.cil allowx 0xe000..0xe00b)
 * ========================================================================= */
#define DIJUN_CP_IOCTL_GET_STATUS       0xe000U
#define DIJUN_CP_IOCTL_REVOKE_TOKEN     0xe001U
#define DIJUN_CP_IOCTL_VERIFY_FD        0xe002U
#define DIJUN_CP_IOCTL_SWEEP_NONPERSIST 0xe003U

struct dijun_checkpoint_status {
	__u32 revoke_switch;
	__u32 dec_mode;
	__u64 revoke_epoch;
	__u64 revoked_rules;
	__u64 revoked_fds;
};

struct dijun_checkpoint_fd_req {
	__u64 tokenid;
	__s32 fd;
	__u32 close_on_deny;
	__s32 result;
	__u32 reserved;
};

_Static_assert(sizeof(struct dijun_checkpoint_status) == 32U,
	       "dijun_checkpoint_status must be 32 bytes");
_Static_assert(sizeof(struct dijun_checkpoint_fd_req) == 24U,
	       "dijun_checkpoint_fd_req must be 24 bytes");

/* =========================================================================
 * 3. Local Container Escape Detection (ced) & /proc/kernel_sg Ring Buffer
 * ========================================================================= */
#define HKIDS_IOC_BASE                  'H'
#define HKIDS_IOC_INIT                  _IO(HKIDS_IOC_BASE, 0x00)
#define HKIDS_IOC_RESET                 _IO(HKIDS_IOC_BASE, 0x01)
#define HKIDS_IOC_SCAN                  _IO(HKIDS_IOC_BASE, 0x02)

#define DIJUN_SG_RING_CAP               128U
#define DIJUN_CED_HASH_BUCKETS          64U
#define DIJUN_CED_MAX_TRACKED           2048U
#define DIJUN_CED_MAX_WHITELIST         32U
#define DIJUN_CED_COMM_LEN              16U
#define DIJUN_HGUARD_USER_LIST_MAX      512U

#define DIJUN_SG_EVENT_ID_CRED_ESCAPE   1011015001ULL
#define DIJUN_SG_EVENT_ID_NS_ESCAPE     1011015002ULL
#define DIJUN_SG_EVENT_ID_FD_REVOKED    1011015003ULL

enum dijun_ced_event_type {
	DIJUN_CED_EV_NONE        = 0,
	DIJUN_CED_EV_CRED_ESCAPE = 1,
	DIJUN_CED_EV_NS_ESCAPE   = 2,
	DIJUN_CED_EV_FD_REVOKED  = 3,
};

#define DIJUN_CED_ALERT_CRED            (1U << 0)
#define DIJUN_CED_ALERT_NS              (1U << 1)

struct dijun_ced_snap {
	__u32 uid;
	__u32 euid;
	__u32 fsuid;
	__u32 egid;
	__u64 cap_eff;
	__u64 nsproxy_id;
	__u64 mnt_ns_id;
	__u64 pid_ns_id;
	__u64 uts_ns_id;
	__u64 net_ns_id;
	__u8  is_container;
	__u8  pad[7];
};

struct dijun_sg_event {
	__u64 seq;
	__u64 event_id;
	__u64 timestamp_sec;
	__u32 type;
	__s32 pid;
	__s32 tgid;
	__s32 ppid;
	__u32 base_uid;
	__u32 cur_uid;
	__u32 cur_euid;
	__u32 cur_fsuid;
	__u32 cur_egid;
	__u32 ns_changed;
	__u64 cap_eff;
	char  comm[DIJUN_CED_COMM_LEN];
};

struct dijun_sg_ring {
	struct dijun_sg_event slots[DIJUN_SG_RING_CAP];
	__u32 head;
	__u32 count;
	__u64 next_seq;
	__u64 total_pushed;
	__u64 total_popped;
	__u64 overwritten;
};

/* =========================================================================
 * 4. Pure-C Path Normalization & Segment-Boundary Prefix Policy Engine
 * ========================================================================= */
static inline char dijun_dec_ascii_lower(char c)
{
	if (c >= 'A' && c <= 'Z')
		return (char)(c - 'A' + 'a');
	return c;
}

static inline __u32 dijun_dec_hash_u32(__u32 val, __u32 buckets)
{
	__u32 h = val * 2654435761U;

	return (h ^ (h >> 16)) & (buckets - 1U);
}

/*
 * Canonicalizes an absolute path:
 *   - Must begin with '/' and contain no embedded NUL;
 *   - Collapses consecutive '/' into single '/';
 *   - Strips trailing '/' (preserving root "/");
 *   - Rejects "." and ".." path traversal components with -EINVAL.
 */
static inline int dijun_dec_normalize_path(const char *in,
					   size_t in_max,
					   char *out,
					   size_t out_cap,
					   __u32 *out_len)
{
	size_t r = 0U;
	size_t w = 0U;

	if (!in || !out || out_cap < 2U || in_max == 0U)
		return -EINVAL;
	if (!memchr(in, '\0', in_max))
		return -ENAMETOOLONG;
	if (in[0] != '/')
		return -EINVAL;

	while (r < in_max && in[r] != '\0') {
		size_t seg_start;
		size_t seg_len;

		while (r < in_max && in[r] == '/')
			r++;
		if (r >= in_max || in[r] == '\0')
			break;

		seg_start = r;
		while (r < in_max && in[r] != '\0' && in[r] != '/')
			r++;
		if (r >= in_max && in[r - 1U] != '\0') {
			/* Reached in_max without seeing NUL terminator */
			if (r == in_max)
				return -ENAMETOOLONG;
		}

		seg_len = r - seg_start;
		if ((seg_len == 1U && in[seg_start] == '.') ||
		    (seg_len == 2U && in[seg_start] == '.' && in[seg_start + 1U] == '.'))
			return -EINVAL;

		if (w + 1U + seg_len >= out_cap)
			return -ENAMETOOLONG;

		out[w++] = '/';
		memcpy(out + w, in + seg_start, seg_len);
		w += seg_len;
	}

	if (w == 0U)
		out[w++] = '/';
	out[w] = '\0';
	if (out_len)
		*out_len = (__u32)w;
	return 0;
}

static inline bool dijun_dec_path_equals(const char *a,
					 __u32 alen,
					 const char *b,
					 __u32 blen,
					 bool ignore_case)
{
	__u32 i;

	if (alen != blen)
		return false;
	if (!ignore_case)
		return memcmp(a, b, alen) == 0;
	for (i = 0U; i < alen; i++) {
		if (dijun_dec_ascii_lower(a[i]) != dijun_dec_ascii_lower(b[i]))
			return false;
	}
	return true;
}

static inline bool dijun_dec_path_is_prefix(const char *prefix,
					    __u32 plen,
					    const char *path,
					    __u32 path_len,
					    bool ignore_case)
{
	__u32 i;

	if (!prefix || !path || plen == 0U || path_len < plen)
		return false;
	if (plen == 1U && prefix[0] == '/')
		return path[0] == '/';

	if (!ignore_case) {
		if (memcmp(prefix, path, plen) != 0)
			return false;
	} else {
		for (i = 0U; i < plen; i++) {
			if (dijun_dec_ascii_lower(prefix[i]) !=
			    dijun_dec_ascii_lower(path[i]))
				return false;
		}
	}

	return path[plen] == '\0' || path[plen] == '/';
}

struct dijun_dec_eval_ctx {
	__u64       tokenid;
	const char *path;
	__u32       path_len;
	__u32       req_mode;
	int         dec_mode;
	bool        only_persist;
	bool        regulated;
	bool        ignore_case;
	__u32       deepest_constraint_len;
	__u32       deepest_forced_prefix_len;
	__u32       deepest_deny_len;
	__u32       deny_mask;
	__u32       deepest_deny_read;
	__u32       deepest_deny_write;
	__u32       deepest_deny_rename;
	__u32       deepest_deny_remove;
	__u32       deepest_allow_len;
	__u32       allow_mode;
};

static inline void dijun_dec_eval_begin(struct dijun_dec_eval_ctx *ctx,
					__u64 tokenid,
					const char *norm_path,
					__u32 path_len,
					__u32 req_mode,
					int dec_mode,
					bool only_persist)
{
	memset(ctx, 0, sizeof(*ctx));
	ctx->tokenid = tokenid & DEC_TOKENID_MASK;
	ctx->path = norm_path;
	ctx->path_len = path_len;
	ctx->req_mode = req_mode ? req_mode : SANDBOX_MODE_READ;
	ctx->dec_mode = dec_mode;
	ctx->only_persist = only_persist;
}

static inline void dijun_dec_eval_feed_constraint(struct dijun_dec_eval_ctx *ctx,
						  const char *c_path,
						  __u32 c_len,
						  __u32 c_flags)
{
	bool ic = (c_flags & DEC_IGNORE_CASE_FLAG) != 0U;

	if (!dijun_dec_path_is_prefix(c_path, c_len, ctx->path, ctx->path_len, ic))
		return;

	ctx->regulated = true;
	if (ic)
		ctx->ignore_case = true;
	if (c_len > ctx->deepest_constraint_len)
		ctx->deepest_constraint_len = c_len;
	if ((c_flags & DEC_PREFIX_FLAG) != 0U &&
	    c_len > ctx->deepest_forced_prefix_len)
		ctx->deepest_forced_prefix_len = c_len;
}

static inline void dijun_dec_eval_feed_deny(struct dijun_dec_eval_ctx *ctx,
					    const char *d_path,
					    __u32 d_len,
					    __u32 d_mode)
{
	bool exact = dijun_dec_path_equals(d_path, d_len,
					   ctx->path, ctx->path_len,
					   ctx->ignore_case);
	bool inherit = (d_mode & DEC_DENY_INHERIT) != 0U;

	if (!exact) {
		if (!inherit)
			return;
		if (!dijun_dec_path_is_prefix(d_path, d_len,
					      ctx->path, ctx->path_len,
					      ctx->ignore_case))
			return;
	}

	{
		__u32 eff = (d_mode & DEC_DENY_OP_MASK);

		if (eff == 0U)
			eff = SANDBOX_MODE_RW_MASK;
		if ((eff & SANDBOX_MODE_READ) != 0U && d_len > ctx->deepest_deny_read)
			ctx->deepest_deny_read = d_len;
		if ((eff & SANDBOX_MODE_WRITE) != 0U && d_len > ctx->deepest_deny_write)
			ctx->deepest_deny_write = d_len;
		if ((eff & DEC_DENY_RENAME) != 0U && d_len > ctx->deepest_deny_rename)
			ctx->deepest_deny_rename = d_len;
		if ((eff & DEC_DENY_REMOVE) != 0U && d_len > ctx->deepest_deny_remove)
			ctx->deepest_deny_remove = d_len;
		if (d_len >= ctx->deepest_deny_len) {
			if (d_len > ctx->deepest_deny_len)
				ctx->deny_mask = 0U;
			ctx->deepest_deny_len = d_len;
			ctx->deny_mask |= eff;
		}
	}
}

static inline void dijun_dec_eval_feed_allow(struct dijun_dec_eval_ctx *ctx,
					     __u64 a_tokenid,
					     const char *a_path,
					     __u32 a_len,
					     __u32 a_mode,
					     __u8 a_persist,
					     bool a_revoked)
{
	if ((a_tokenid & DEC_TOKENID_MASK) != ctx->tokenid)
		return;
	if (a_revoked)
		return;
	if (ctx->only_persist) {
		if (a_persist == 0U)
			return;
		/* QUERY_DEC_RULE_CMD checks exact persisted rule entry */
		if (!dijun_dec_path_equals(a_path, a_len,
					   ctx->path, ctx->path_len,
					   ctx->ignore_case))
			return;
		ctx->deepest_allow_len = a_len;
		ctx->allow_mode |= (a_mode & SANDBOX_MODE_RW_MASK);
		return;
	}

	if (!dijun_dec_path_is_prefix(a_path, a_len,
				      ctx->path, ctx->path_len,
				      ctx->ignore_case))
		return;

	/* Forced prefix boundary blocks ancestor inheritance from above it */
	if (ctx->deepest_forced_prefix_len > 0U &&
	    a_len < ctx->deepest_forced_prefix_len)
		return;

	if (a_len > ctx->deepest_allow_len) {
		ctx->deepest_allow_len = a_len;
		ctx->allow_mode = (a_mode & SANDBOX_MODE_RW_MASK);
	} else if (a_len == ctx->deepest_allow_len) {
		ctx->allow_mode |= (a_mode & SANDBOX_MODE_RW_MASK);
	}
}

static inline int dijun_dec_eval_finish(const struct dijun_dec_eval_ctx *ctx)
{
	__u32 need_rw = ctx->req_mode & SANDBOX_MODE_RW_MASK;
	__u32 need_deny_ops = ctx->req_mode & DEC_DENY_OP_MASK;

	if (ctx->only_persist) {
		if (ctx->deepest_allow_len == 0U)
			return -EACCES;
		if (need_rw != 0U && (ctx->allow_mode & need_rw) != need_rw)
			return -EACCES;
		return 0;
	}

	if (ctx->dec_mode == 0)
		return 0;

	/* Explicit per-operation deny at or deeper than allow rule always blocks */
	if (ctx->deepest_deny_len > 0U) {
		__u32 eff_req = need_deny_ops ? need_deny_ops : SANDBOX_MODE_READ;

		if (((eff_req & SANDBOX_MODE_READ) != 0U &&
		     ctx->deepest_deny_read > 0U &&
		     (ctx->deepest_deny_read >= ctx->deepest_allow_len ||
		      (ctx->allow_mode & SANDBOX_MODE_READ) == 0U)) ||
		    ((eff_req & SANDBOX_MODE_WRITE) != 0U &&
		     ctx->deepest_deny_write > 0U &&
		     (ctx->deepest_deny_write >= ctx->deepest_allow_len ||
		      (ctx->allow_mode & SANDBOX_MODE_WRITE) == 0U)) ||
		    ((eff_req & DEC_DENY_RENAME) != 0U &&
		     ctx->deepest_deny_rename > 0U &&
		     (ctx->deepest_deny_rename >= ctx->deepest_allow_len ||
		      (ctx->allow_mode & SANDBOX_MODE_WRITE) == 0U)) ||
		    ((eff_req & DEC_DENY_REMOVE) != 0U &&
		     ctx->deepest_deny_remove > 0U &&
		     (ctx->deepest_deny_remove >= ctx->deepest_allow_len ||
		      (ctx->allow_mode & SANDBOX_MODE_WRITE) == 0U)))
			return -EACCES;
	}

	if (!ctx->regulated)
		return 0;

	if (ctx->tokenid == 0ULL || ctx->deepest_allow_len == 0U)
		return -EACCES;

	if (need_rw == 0U)
		need_rw = SANDBOX_MODE_READ;
	if ((ctx->allow_mode & need_rw) != need_rw)
		return -EACCES;

	return 0;
}

/* =========================================================================
 * 5. Pure-C CED Escape Evaluator & Ring Buffer Operations
 * ========================================================================= */
/*
 * Evaluates credential & namespace transitions against task baseline.
 * Fixes the inverted memcmp(!=0) capability check bug in upstream
 * oh-common-mods/container_escape_detection/core/ced_detection.c.
 */
static inline __u32 dijun_ced_eval_transition(const struct dijun_ced_snap *base,
					      const struct dijun_ced_snap *cur,
					      __u64 host_nsproxy_id,
					      __u64 host_mnt_ns_id,
					      __u64 host_pid_ns_id)
{
	__u32 alerts = 0U;

	if (!base || !cur)
		return 0U;

	/* 1. Unauthorized non-root -> root or capability gain */
	if (base->uid != 0U && base->euid != 0U && base->fsuid != 0U) {
		if (cur->uid == 0U || cur->euid == 0U || cur->fsuid == 0U)
			alerts |= DIJUN_CED_ALERT_CRED;
	}
	if ((cur->cap_eff & ~base->cap_eff) != 0ULL) {
		if (base->euid != 0U || base->is_container != 0U)
			alerts |= DIJUN_CED_ALERT_CRED;
	}

	/* 2. Container namespace illegal escape back to host or foreign ns */
	if (base->is_container != 0U) {
		if (host_nsproxy_id != 0ULL && cur->nsproxy_id == host_nsproxy_id)
			alerts |= DIJUN_CED_ALERT_NS;
		if (host_mnt_ns_id != 0ULL &&
		    base->mnt_ns_id != host_mnt_ns_id &&
		    cur->mnt_ns_id == host_mnt_ns_id)
			alerts |= DIJUN_CED_ALERT_NS;
		if (host_pid_ns_id != 0ULL &&
		    base->pid_ns_id != host_pid_ns_id &&
		    cur->pid_ns_id == host_pid_ns_id)
			alerts |= DIJUN_CED_ALERT_NS;
		if (cur->nsproxy_id != 0ULL &&
		    base->nsproxy_id != 0ULL &&
		    cur->nsproxy_id != base->nsproxy_id &&
		    cur->euid == 0U && base->euid != 0U)
			alerts |= DIJUN_CED_ALERT_NS;
	}

	return alerts;
}

static inline void dijun_sg_ring_init(struct dijun_sg_ring *ring)
{
	if (!ring)
		return;
	memset(ring, 0, sizeof(*ring));
	ring->next_seq = 1ULL;
}

static inline void dijun_sg_ring_reset(struct dijun_sg_ring *ring)
{
	if (!ring)
		return;
	ring->head = 0U;
	ring->count = 0U;
}

static inline void dijun_sg_ring_push(struct dijun_sg_ring *ring,
				      const struct dijun_sg_event *ev)
{
	__u32 idx;

	if (!ring || !ev)
		return;

	if (ring->count < DIJUN_SG_RING_CAP) {
		idx = (ring->head + ring->count) % DIJUN_SG_RING_CAP;
		ring->count++;
	} else {
		idx = ring->head;
		ring->head = (ring->head + 1U) % DIJUN_SG_RING_CAP;
		ring->overwritten++;
	}

	ring->slots[idx] = *ev;
	ring->slots[idx].seq = ring->next_seq++;
	ring->slots[idx].comm[DIJUN_CED_COMM_LEN - 1U] = '\0';
	ring->total_pushed++;
}

static inline bool dijun_sg_ring_pop(struct dijun_sg_ring *ring,
				     struct dijun_sg_event *out_ev)
{
	if (!ring || ring->count == 0U)
		return false;

	if (out_ev)
		*out_ev = ring->slots[ring->head];
	ring->head = (ring->head + 1U) % DIJUN_SG_RING_CAP;
	ring->count--;
	ring->total_popped++;
	return true;
}

static inline void dijun_sg_append_str(char *dst, size_t cap, size_t *pos, const char *s)
{
	while (s && *s && *pos + 1U < cap) {
		dst[*pos] = *s++;
		(*pos)++;
	}
	if (cap > 0U)
		dst[*pos < cap ? *pos : cap - 1U] = '\0';
}

static inline void dijun_sg_append_u64(char *dst, size_t cap, size_t *pos, __u64 val)
{
	char rev[24];
	size_t n = 0U;

	if (val == 0ULL) {
		rev[n++] = '0';
	} else {
		while (val > 0ULL && n < sizeof(rev)) {
			rev[n++] = (char)('0' + (val % 10ULL));
			val /= 10ULL;
		}
	}
	while (n > 0U && *pos + 1U < cap)
		dst[(*pos)++] = rev[--n];
	if (cap > 0U)
		dst[*pos < cap ? *pos : cap - 1U] = '\0';
}

static inline void dijun_sg_append_s32(char *dst, size_t cap, size_t *pos, __s32 val)
{
	__u64 mag;

	if (val < 0) {
		if (*pos + 1U < cap)
			dst[(*pos)++] = '-';
		mag = (__u64)(-(int64_t)val);
	} else {
		mag = (__u64)val;
	}
	dijun_sg_append_u64(dst, cap, pos, mag);
}

static inline void dijun_sg_append_hex64(char *dst, size_t cap, size_t *pos, __u64 val)
{
	static const char hex[] = "0123456789abcdef";
	char rev[20];
	size_t n = 0U;

	dijun_sg_append_str(dst, cap, pos, "0x");
	if (val == 0ULL) {
		rev[n++] = '0';
	} else {
		while (val > 0ULL && n < sizeof(rev)) {
			rev[n++] = hex[val & 0xFULL];
			val >>= 4;
		}
	}
	while (n > 0U && *pos + 1U < cap)
		dst[(*pos)++] = rev[--n];
	if (cap > 0U)
		dst[*pos < cap ? *pos : cap - 1U] = '\0';
}

static inline void dijun_sg_append_json_escaped(char *dst, size_t cap, size_t *pos, const char *s)
{
	size_t i;

	for (i = 0U; s && s[i] != '\0' && i < DIJUN_CED_COMM_LEN; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c == '"' || c == '\\') {
			if (*pos + 2U >= cap)
				break;
			dst[(*pos)++] = '\\';
			dst[(*pos)++] = (char)c;
		} else if (c >= 0x20U && c <= 0x7eU) {
			if (*pos + 1U >= cap)
				break;
			dst[(*pos)++] = (char)c;
		} else {
			if (*pos + 1U >= cap)
				break;
			dst[(*pos)++] = '_';
		}
	}
	if (cap > 0U)
		dst[*pos < cap ? *pos : cap - 1U] = '\0';
}

static inline size_t dijun_sg_format_event_json(const struct dijun_sg_event *ev,
						char *out,
						size_t out_cap)
{
	size_t pos = 0U;
	const char *subtype = "unknown";

	if (!ev || !out || out_cap < 64U)
		return 0U;

	if (ev->type == DIJUN_CED_EV_CRED_ESCAPE)
		subtype = "cred_escalation";
	else if (ev->type == DIJUN_CED_EV_NS_ESCAPE)
		subtype = "nsproxy_escape";
	else if (ev->type == DIJUN_CED_EV_FD_REVOKED)
		subtype = "dlp_fd_revoked";

	dijun_sg_append_str(out, out_cap, &pos, "{\"eventId\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->event_id);
	dijun_sg_append_str(out, out_cap, &pos, ",\"version\":\"1.0\",\"seq\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->seq);
	dijun_sg_append_str(out, out_cap, &pos, ",\"type\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->type);
	dijun_sg_append_str(out, out_cap, &pos, ",\"subtype\":\"");
	dijun_sg_append_str(out, out_cap, &pos, subtype);
	dijun_sg_append_str(out, out_cap, &pos, "\",\"pid\":");
	dijun_sg_append_s32(out, out_cap, &pos, ev->pid);
	dijun_sg_append_str(out, out_cap, &pos, ",\"tgid\":");
	dijun_sg_append_s32(out, out_cap, &pos, ev->tgid);
	dijun_sg_append_str(out, out_cap, &pos, ",\"ppid\":");
	dijun_sg_append_s32(out, out_cap, &pos, ev->ppid);
	dijun_sg_append_str(out, out_cap, &pos, ",\"baseUid\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->base_uid);
	dijun_sg_append_str(out, out_cap, &pos, ",\"uid\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->cur_uid);
	dijun_sg_append_str(out, out_cap, &pos, ",\"euid\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->cur_euid);
	dijun_sg_append_str(out, out_cap, &pos, ",\"fsuid\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->cur_fsuid);
	dijun_sg_append_str(out, out_cap, &pos, ",\"egid\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->cur_egid);
	dijun_sg_append_str(out, out_cap, &pos, ",\"capEff\":\"");
	dijun_sg_append_hex64(out, out_cap, &pos, ev->cap_eff);
	dijun_sg_append_str(out, out_cap, &pos, "\",\"nsChanged\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->ns_changed);
	dijun_sg_append_str(out, out_cap, &pos, ",\"comm\":\"");
	dijun_sg_append_json_escaped(out, out_cap, &pos, ev->comm);
	dijun_sg_append_str(out, out_cap, &pos, "\",\"eventTimestamp\":");
	dijun_sg_append_u64(out, out_cap, &pos, ev->timestamp_sec);
	dijun_sg_append_str(out, out_cap, &pos, ",\"localOnly\":true}\n");

	return pos;
}

static inline int dijun_hguard_validate_userlist(const char *buf,
						 size_t wlen,
						 char *out,
						 size_t out_cap)
{
	size_t eff_len;
	size_t i;

	if (!buf || !out || out_cap < 2U)
		return -EINVAL;
	if (wlen >= out_cap)
		return -EINVAL;
	eff_len = wlen;
	while (eff_len > 0U && (buf[eff_len - 1U] == '\n' || buf[eff_len - 1U] == '\r'))
		eff_len--;
	if (eff_len > 0U && memchr(buf, '\0', eff_len) != NULL)
		return -EINVAL;
	for (i = 0U; i < eff_len; i++) {
		unsigned char c = (unsigned char)buf[i];

		if (c < 0x20U || c > 0x7eU)
			return -EINVAL;
	}
	if (eff_len > 0U)
		memcpy(out, buf, eff_len);
	out[eff_len] = '\0';
	return 0;
}

#endif /* DIJUN_HMOS_SEC_DLP_H */
