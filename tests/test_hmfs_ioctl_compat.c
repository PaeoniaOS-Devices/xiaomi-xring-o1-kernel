/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host sanitizer test suite for 20-hmos/0002-f2fs-flexible-ssr-and-hmfs-ioctl-compat.patch
 * (P2-04: decouple hot/cold temperature semantics from F2FS_NOCOMP_FL).
 *
 * Build against patched fs/f2fs/hmfs_ioctl_compat.h:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -I<patched_f2fs_dir> \
 *      tests/test_hmfs_ioctl_compat.c -o test_hmfs_ioctl_compat
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "hmfs_ioctl_compat.h"

static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
		g_fail++; \
	} \
} while (0)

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
	return cnt;
}

static __u32 encode_state(const struct hmfs_compat_inode_state *st, bool pinned)
{
	return hmfs_compat_encode_node_flags(st->is_hot, st->is_nocomp,
					     st->is_cold, st->is_compressed,
					     pinned);
}

static int apply_req(struct hmfs_compat_inode_state *st, __u32 req_flags,
		     bool *out_dirty)
{
	bool want_hot = false;
	bool want_cold = false;
	bool want_nocomp = false;
	int rc;

	rc = hmfs_compat_validate_node_flags_ex(req_flags, &want_hot,
						&want_cold, &want_nocomp);
	if (rc != 0)
		return rc;
	if (out_dirty)
		*out_dirty = hmfs_compat_apply_node_flags_state(
			st, want_hot, want_cold, want_nocomp);
	else
		(void)hmfs_compat_apply_node_flags_state(
			st, want_hot, want_cold, want_nocomp);
	return 0;
}

static void test_validation_matrix(void)
{
	bool hot = false, cold = false, nocomp = false;

	CHECK(hmfs_compat_validate_node_flags_ex(
		HMFS_NODE_FL_HOT_NOCOMP | HMFS_NODE_FL_COLD_STREAM,
		&hot, &cold, &nocomp) == -22,
	      "reject mutually exclusive HOT_NOCOMP | COLD_STREAM");
	CHECK(hmfs_compat_validate_node_flags_ex(
		HMFS_NODE_FL_HOT_NOCOMP | HMFS_NODE_FL_COMPRESSED,
		&hot, &cold, &nocomp) == -22,
	      "reject HOT_NOCOMP | COMPRESSED");
	CHECK(hmfs_compat_validate_node_flags_ex(
		HMFS_NODE_FL_NOCOMP | HMFS_NODE_FL_COMPRESSED,
		&hot, &cold, &nocomp) == -22,
	      "reject NOCOMP | COMPRESSED");
	CHECK(hmfs_compat_validate_node_flags_ex(
		0x80000000U, &hot, &cold, &nocomp) == -22,
	      "reject unknown upper flag bits");
	CHECK(hmfs_compat_validate_node_flags_ex(
		HMFS_NODE_FL_COLD_STREAM | HMFS_NODE_FL_NOCOMP,
		&hot, &cold, &nocomp) == 0 &&
	      !hot && cold && nocomp,
	      "accept COLD_STREAM | NOCOMP cleanly");
	CHECK(hmfs_compat_validate_node_flags(
		HMFS_NODE_FL_HOT_NOCOMP, &hot, &cold) == 0 &&
	      hot && !cold,
	      "legacy 3-arg validate wrapper preserves HOT_NOCOMP");
}

static void test_bidirectional_empty_file_transitions(void)
{
	struct hmfs_compat_inode_state st;
	bool dirty = false;
	__u32 got;

	memset(&st, 0, sizeof(st));
	st.is_reg = true;
	st.sb_has_compression = true;

	/* 1. Empty regular file -> HOT_NOCOMP sets both hot and NOCOMP */
	CHECK(apply_req(&st, HMFS_NODE_FL_HOT_NOCOMP, &dirty) == 0 && dirty,
	      "empty file: set HOT_NOCOMP succeeds and marks dirty");
	got = encode_state(&st, false);
	CHECK(st.is_hot && !st.is_cold && st.is_nocomp &&
	      (got & HMFS_NODE_FL_HOT_NOCOMP) != 0U &&
	      (got & HMFS_NODE_FL_NOCOMP) != 0U &&
	      (got & HMFS_NODE_FL_COLD_STREAM) == 0U,
	      "empty file: HOT_NOCOMP encodes HOT_NOCOMP | NOCOMP without COLD_STREAM");

	/* 2. Empty file HOT_NOCOMP -> COLD_STREAM clears hot & NOCOMP, sets cold */
	CHECK(apply_req(&st, HMFS_NODE_FL_COLD_STREAM, &dirty) == 0 && dirty,
	      "empty file: HOT_NOCOMP -> COLD_STREAM succeeds");
	got = encode_state(&st, false);
	CHECK(!st.is_hot && st.is_cold && !st.is_nocomp &&
	      got == HMFS_NODE_FL_COLD_STREAM,
	      "empty file: HOT_NOCOMP -> COLD_STREAM reports pure COLD_STREAM");

	/* 3. Empty file COLD_STREAM -> HOT_NOCOMP clears cold, restores hot & NOCOMP */
	CHECK(apply_req(&st, HMFS_NODE_FL_HOT_NOCOMP, &dirty) == 0 && dirty,
	      "empty file: COLD_STREAM -> HOT_NOCOMP succeeds");
	got = encode_state(&st, false);
	CHECK(st.is_hot && !st.is_cold && st.is_nocomp &&
	      got == (HMFS_NODE_FL_HOT_NOCOMP | HMFS_NODE_FL_NOCOMP),
	      "empty file: COLD_STREAM -> HOT_NOCOMP restores HOT_NOCOMP | NOCOMP");

	/* 4. Empty file clear (0) clears hot, cold, and NOCOMP */
	CHECK(apply_req(&st, 0U, &dirty) == 0 && dirty,
	      "empty file: clear(0) succeeds");
	got = encode_state(&st, false);
	CHECK(!st.is_hot && !st.is_cold && !st.is_nocomp && got == 0U,
	      "empty file: clear(0) produces 0 flags");
}

static void test_bidirectional_nonempty_nocomp_decoupling(void)
{
	struct hmfs_compat_inode_state st;
	bool dirty = false;
	__u32 got;

	memset(&st, 0, sizeof(st));
	st.is_reg = true;
	st.sb_has_compression = true;

	/* 1. Empty file marked HOT_NOCOMP -> acquires F2FS_NOCOMP_FL */
	CHECK(apply_req(&st, HMFS_NODE_FL_HOT_NOCOMP, &dirty) == 0 && st.is_nocomp,
	      "nonempty scenario: initial HOT_NOCOMP sets F2FS_NOCOMP_FL on empty file");

	/* 2. Application writes blocks (F2FS_NOCOMP_FL is now persistent on disk) */
	st.has_blocks = true;

	/* 3. Transition HOT_NOCOMP -> COLD_STREAM on non-empty file! */
	CHECK(apply_req(&st, HMFS_NODE_FL_COLD_STREAM, &dirty) == 0 && dirty,
	      "nonempty file: HOT_NOCOMP -> COLD_STREAM succeeds");
	got = encode_state(&st, false);
	CHECK(!st.is_hot && st.is_cold && st.is_nocomp,
	      "nonempty file: temperature flipped to cold while F2FS_NOCOMP_FL kept per F2FS rules");
	CHECK((got & HMFS_NODE_FL_COLD_STREAM) != 0U &&
	      (got & HMFS_NODE_FL_NOCOMP) != 0U &&
	      (got & HMFS_NODE_FL_HOT_NOCOMP) == 0U,
	      "P2-04: HOT_NOCOMP -> COLD_STREAM with persistent NOCOMP MUST report COLD_STREAM|NOCOMP and NEVER HOT_NOCOMP");

	/* 4. Transition back COLD_STREAM -> HOT_NOCOMP on non-empty file */
	CHECK(apply_req(&st, HMFS_NODE_FL_HOT_NOCOMP, &dirty) == 0 && dirty,
	      "nonempty file: COLD_STREAM -> HOT_NOCOMP succeeds");
	got = encode_state(&st, false);
	CHECK(st.is_hot && !st.is_cold && st.is_nocomp &&
	      got == (HMFS_NODE_FL_HOT_NOCOMP | HMFS_NODE_FL_NOCOMP),
	      "P2-04: COLD_STREAM -> HOT_NOCOMP restores HOT_NOCOMP | NOCOMP cleanly");

	/* 5. Clear temperature (0) on non-empty file clears HOT without misreporting HOT via NOCOMP */
	CHECK(apply_req(&st, 0U, &dirty) == 0 && dirty,
	      "nonempty file: clear(0) clears hot temperature");
	got = encode_state(&st, false);
	CHECK(!st.is_hot && !st.is_cold && st.is_nocomp &&
	      got == HMFS_NODE_FL_NOCOMP &&
	      (got & HMFS_NODE_FL_HOT_NOCOMP) == 0U &&
	      (got & HMFS_NODE_FL_COLD_STREAM) == 0U,
	      "P2-04: NOCOMP alone NEVER synthesizes HOT_NOCOMP");

	/* 6. Independent NOCOMP-only request on fresh empty file does not set HOT */
	memset(&st, 0, sizeof(st));
	st.is_reg = true;
	st.sb_has_compression = true;
	CHECK(apply_req(&st, HMFS_NODE_FL_NOCOMP, &dirty) == 0 && dirty,
	      "standalone NOCOMP request succeeds");
	got = encode_state(&st, true);
	CHECK(!st.is_hot && !st.is_cold && st.is_nocomp &&
	      got == (HMFS_NODE_FL_NOCOMP | HMFS_NODE_FL_PINNED),
	      "standalone NOCOMP sets only NOCOMP (plus existing PINNED), not HOT");
}

static void test_dir_and_ssr_helpers(void)
{
	struct hmfs_compat_inode_state st;
	bool dirty = false;

	memset(&st, 0, sizeof(st));
	st.is_reg = false;
	st.sb_has_compression = true;

	CHECK(apply_req(&st, HMFS_NODE_FL_HOT_NOCOMP, &dirty) == 0 && dirty,
	      "directory supports HOT temperature");
	CHECK(st.is_hot && !st.is_cold && !st.is_nocomp,
	      "directory does not set F2FS_NOCOMP_FL");
	CHECK(apply_req(&st, HMFS_NODE_FL_COLD_STREAM, &dirty) == 0 && !dirty,
	      "directory ignores COLD_STREAM without modifying hot");

	CHECK(hmfs_compat_is_supported_cmd(HMFS_IOC_GET_NODE_FLAGS) &&
	      hmfs_compat_is_supported_cmd(HMFS_IOC_SET_NODE_FLAGS) &&
	      hmfs_compat_is_supported_cmd(HMFS_IOC_SET_NODE_FLAGS_LEGACY) &&
	      !hmfs_compat_is_supported_cmd(0xdeadbeefU),
	      "supported cmd whitelist intact");
	CHECK(hmfs_compat_flexible_ssr_should_engage(4, 5, 0, 100, 90),
	      "SSR engages below base_thresh_secs");
	CHECK(hmfs_compat_flexible_ssr_should_engage(20, 5, 30, 100, 40),
	      "SSR engages smoothly at >=25% dirty and <50% free");
	CHECK(!hmfs_compat_flexible_ssr_should_engage(20, 5, 10, 100, 80),
	      "SSR stays off when clean and ample free space");
}

int main(void)
{
	int fd_before = count_open_fds();
	int fd_after;

	test_validation_matrix();
	test_bidirectional_empty_file_transitions();
	test_bidirectional_nonempty_nocomp_decoupling();
	test_dir_and_ssr_helpers();

	fd_after = count_open_fds();
	CHECK(fd_before >= 0 && fd_before == fd_after, "fd_delta == 0");

	printf("test_hmfs_ioctl_compat: pass=%d fail=%d fd_delta=%d\n",
	       g_pass, g_fail, fd_after - fd_before);
	return g_fail == 0 ? 0 : 1;
}
