// SPDX-License-Identifier: MIT
/*
 * Host regression harness for Linux 6.18.67 fs/coredump.c early-exit patch
 * (patches/30-lts-61867/0014-coredump-skip-coredump-wait-when-rlimit-core-zero-file-61867.patch).
 *
 * Includes verbatim-extracted coredump_skip() from patched (or unpatched
 * mutation) fs/coredump.c and exercises the full vfs_coredump() entry matrix:
 *   - limit == 0 + "core" / "/var/core.%p" / "" -> skip BEFORE prepare_creds & coredump_wait
 *   - limit == 0 + "|/usr/bin/handler"          -> MUST enter coredump_wait & pipe path
 *   - limit == 0 + "@/run/coredump.sock"        -> MUST enter coredump_wait & sock path
 *   - limit == 0 + "@@/run/coredump.sock"       -> MUST enter coredump_wait & sock_req path
 *   - limit > 0  + "core"                       -> MUST enter coredump_wait & file path
 *   - !binfmt / !binfmt->core_dump / dumpable=0 -> always skip before coredump_wait
 *   - cred refcount and core_state lock symmetry across every branch
 */
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CORENAME_MAX_SIZE 128
#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define RLIM_INFINITY (~0UL)
#define SUID_DUMP_DISABLE 0
#define SUID_DUMP_USER    1
#define SUID_DUMP_ROOT    2

struct coredump_params {
	unsigned long limit;
	unsigned long mm_flags;
};

struct linux_binfmt {
	bool (*core_dump)(struct coredump_params *cprm);
	unsigned long min_coredump;
};

static char core_pattern[CORENAME_MAX_SIZE] = "core";

static inline unsigned int __get_dumpable(unsigned long mm_flags)
{
	return (unsigned int)(mm_flags & 0x3UL);
}

/* Verbatim coredump_skip() extracted from fs/coredump.c */
#include "coredump_skip_extracted.inc"

struct harness_stats {
	int audit_calls;
	int prepare_creds_calls;
	int put_cred_calls;
	int coredump_wait_calls;
	int coredump_finish_calls;
	int file_calls;
	int pipe_calls;
	int sock_calls;
	int active_creds;
};

static struct harness_stats g_st;

static bool dummy_core_dump(struct coredump_params *cprm)
{
	(void)cprm;
	return true;
}

static void reset_stats(const char *pattern)
{
	memset(&g_st, 0, sizeof(g_st));
	memset(core_pattern, 0, sizeof(core_pattern));
	strncpy(core_pattern, pattern, sizeof(core_pattern) - 1);
}

/* Mirrors vfs_coredump() control flow around coredump_skip() / coredump_wait(). */
static void run_vfs_coredump_model(unsigned long limit, unsigned long dumpable,
				   const struct linux_binfmt *binfmt,
				   int wait_ret)
{
	struct coredump_params cprm = {
		.limit = limit,
		.mm_flags = dumpable,
	};
	int has_cred = 0;

	g_st.audit_calls++;

	if (coredump_skip(&cprm, binfmt))
		return;

	g_st.prepare_creds_calls++;
	g_st.active_creds++;
	has_cred = 1;

	g_st.coredump_wait_calls++;
	if (wait_ret < 0)
		goto out_put_cred;

	if (core_pattern[0] == '|') {
		g_st.pipe_calls++;
	} else if (core_pattern[0] == '@') {
		g_st.sock_calls++;
	} else {
		g_st.file_calls++;
	}

	g_st.coredump_finish_calls++;

out_put_cred:
	if (has_cred) {
		g_st.put_cred_calls++;
		g_st.active_creds--;
	}
}

int main(void)
{
	const struct linux_binfmt elf_binfmt = {
		.core_dump = dummy_core_dump,
		.min_coredump = 4096UL,
	};
	const struct linux_binfmt no_dump_binfmt = {
		.core_dump = NULL,
		.min_coredump = 4096UL,
	};
	int failures = 0;

#define CHECK(tag, cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "[FAIL] %s\n", (tag)); \
			failures++; \
		} \
	} while (0)

	/* Case 1: limit == 0 + default "core" -> MUST skip coredump_wait */
	reset_stats("core");
	run_vfs_coredump_model(0UL, SUID_DUMP_USER, &elf_binfmt, 1);
	CHECK("LIMIT0_CORE_SKIPS_WAIT",
	      g_st.audit_calls == 1 &&
	      g_st.prepare_creds_calls == 0 &&
	      g_st.coredump_wait_calls == 0 &&
	      g_st.coredump_finish_calls == 0 &&
	      g_st.file_calls == 0 &&
	      g_st.active_creds == 0);

	/* Case 2: limit == 0 + absolute path -> MUST skip coredump_wait */
	reset_stats("/data/coredump/core.%p");
	run_vfs_coredump_model(0UL, SUID_DUMP_ROOT, &elf_binfmt, 1);
	CHECK("LIMIT0_ABSPATH_SKIPS_WAIT",
	      g_st.audit_calls == 1 &&
	      g_st.prepare_creds_calls == 0 &&
	      g_st.coredump_wait_calls == 0 &&
	      g_st.active_creds == 0);

	/* Case 3: limit == 0 + empty pattern "" -> MUST skip coredump_wait */
	reset_stats("");
	run_vfs_coredump_model(0UL, SUID_DUMP_USER, &elf_binfmt, 1);
	CHECK("LIMIT0_EMPTY_SKIPS_WAIT",
	      g_st.audit_calls == 1 &&
	      g_st.coredump_wait_calls == 0 &&
	      g_st.active_creds == 0);

	/* Case 4: limit == 0 + "|/usr/bin/handler" -> MUST NOT skip coredump_wait */
	reset_stats("|/usr/bin/coredump-handler %p %s");
	run_vfs_coredump_model(0UL, SUID_DUMP_USER, &elf_binfmt, 1);
	CHECK("LIMIT0_PIPE_ENTERS_WAIT",
	      g_st.audit_calls == 1 &&
	      g_st.prepare_creds_calls == 1 &&
	      g_st.put_cred_calls == 1 &&
	      g_st.coredump_wait_calls == 1 &&
	      g_st.pipe_calls == 1 &&
	      g_st.file_calls == 0 &&
	      g_st.active_creds == 0);

	/* Case 5: limit == 0 + "@/run/coredump.sock" -> MUST NOT skip coredump_wait */
	reset_stats("@/run/systemd/coredump");
	run_vfs_coredump_model(0UL, SUID_DUMP_USER, &elf_binfmt, 1);
	CHECK("LIMIT0_SOCK_ENTERS_WAIT",
	      g_st.audit_calls == 1 &&
	      g_st.prepare_creds_calls == 1 &&
	      g_st.put_cred_calls == 1 &&
	      g_st.coredump_wait_calls == 1 &&
	      g_st.sock_calls == 1 &&
	      g_st.active_creds == 0);

	/* Case 6: limit == 0 + "@@/run/coredump.sock" -> MUST NOT skip coredump_wait */
	reset_stats("@@/run/systemd/coredump");
	run_vfs_coredump_model(0UL, SUID_DUMP_USER, &elf_binfmt, 1);
	CHECK("LIMIT0_SOCKREQ_ENTERS_WAIT",
	      g_st.coredump_wait_calls == 1 &&
	      g_st.sock_calls == 1 &&
	      g_st.active_creds == 0);

	/* Case 7: limit > 0 + "core" -> MUST NOT skip coredump_wait */
	reset_stats("core");
	run_vfs_coredump_model(4096UL, SUID_DUMP_USER, &elf_binfmt, 1);
	CHECK("LIMIT_4096_CORE_ENTERS_WAIT",
	      g_st.coredump_wait_calls == 1 &&
	      g_st.file_calls == 1 &&
	      g_st.prepare_creds_calls == 1 &&
	      g_st.put_cred_calls == 1 &&
	      g_st.active_creds == 0);

	/* Case 8: limit == RLIM_INFINITY + "core" -> MUST NOT skip coredump_wait */
	reset_stats("core");
	run_vfs_coredump_model(RLIM_INFINITY, SUID_DUMP_USER, &elf_binfmt, 1);
	CHECK("LIMIT_INF_CORE_ENTERS_WAIT",
	      g_st.coredump_wait_calls == 1 &&
	      g_st.file_calls == 1 &&
	      g_st.active_creds == 0);

	/* Case 9: limit == 1 + "core" -> does not bypass upstream coredump_file() check */
	reset_stats("core");
	run_vfs_coredump_model(1UL, SUID_DUMP_USER, &elf_binfmt, 1);
	CHECK("LIMIT_1_CORE_ENTERS_WAIT",
	      g_st.coredump_wait_calls == 1 &&
	      g_st.file_calls == 1 &&
	      g_st.active_creds == 0);

	/* Case 10: coredump_wait failure (< 0) preserves cred symmetry */
	reset_stats("|/usr/bin/handler");
	run_vfs_coredump_model(0UL, SUID_DUMP_USER, &elf_binfmt, -11);
	CHECK("WAIT_ERR_CRED_SYMMETRY",
	      g_st.coredump_wait_calls == 1 &&
	      g_st.coredump_finish_calls == 0 &&
	      g_st.prepare_creds_calls == 1 &&
	      g_st.put_cred_calls == 1 &&
	      g_st.active_creds == 0);

	/* Case 11: !binfmt / !core_dump / dumpable==0 always skip even for |pipe/@sock */
	reset_stats("|/usr/bin/handler");
	run_vfs_coredump_model(RLIM_INFINITY, SUID_DUMP_USER, NULL, 1);
	CHECK("NULL_BINFMT_SKIPS", g_st.coredump_wait_calls == 0 && g_st.active_creds == 0);

	reset_stats("@/run/coredump.sock");
	run_vfs_coredump_model(RLIM_INFINITY, SUID_DUMP_USER, &no_dump_binfmt, 1);
	CHECK("NO_COREDUMP_OP_SKIPS", g_st.coredump_wait_calls == 0 && g_st.active_creds == 0);

	reset_stats("|/usr/bin/handler");
	run_vfs_coredump_model(RLIM_INFINITY, SUID_DUMP_DISABLE, &elf_binfmt, 1);
	CHECK("NONDUMPABLE_SKIPS", g_st.coredump_wait_calls == 0 && g_st.active_creds == 0);

	if (failures != 0) {
		fprintf(stderr, "VFS_COREDUMP_EARLY_EXIT_FAILED failures=%d\n", failures);
		return 42;
	}
	printf("VFS_COREDUMP_EARLY_EXIT_PASS cases=13 failures=0\n");
	return 0;
}
