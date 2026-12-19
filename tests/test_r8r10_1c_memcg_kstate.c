/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host 3-mode (Normal / ASan+UBSan+LSan / TSan) unit & ABI regression suite for
 * R8-r10 Stage 1C kernel deliverables:
 *   1. /proc/sys/vm/memctrl/ strict UID/CAP_SYS_ADMIN write authorization
 *   2. Zero-KMI dijun_memcg pseudofs core (name, score, zswapd_single_memcg_param
 *      exact libmemmgrservice.z.so regex readback, pressure eventfd parser, PID
 *      attach/dedup/remove bounds, total_info_per_app formatting)
 *   3. SUSPEND_MANAGER (SA 1910) Netlink protocol 30 (struct ksmsg) ABI,
 *      auth, strict bounds/underflow/overflow rejection, tag=1/4/5 handling,
 *      and 8-thread concurrent stress test + fd_delta == 0.
 */
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <regex.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dijun_hmos_net_mem_qos.h"
#include "dijun_kstate_nl30.h"

static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
	} \
} while (0)

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	struct dirent *de;
	int n = 0;

	if (!d)
		return -1;
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
}

static void test_memctrl_uid_auth(void)
{
	/* Root & CAP_SYS_ADMIN allowed on all 5 nodes */
	CHECK(dijun_nmq_memctrl_write_allowed(0U, false, DIJUN_MEMCTRL_NODE_MEM_SLICE), "root mem_slice");
	CHECK(dijun_nmq_memctrl_write_allowed(0U, false, DIJUN_MEMCTRL_NODE_SLAB_THRESHOLD), "root slab_threshold");
	CHECK(dijun_nmq_memctrl_write_allowed(2000U, true, DIJUN_MEMCTRL_NODE_MEMMGR_CTRL), "CAP_SYS_ADMIN memmgr_ctrl");

	/* memmgr (uid=1111) allowed on 4 memmgr nodes, DENIED on slab_leakage_threshold */
	CHECK(dijun_nmq_memctrl_write_allowed(1111U, false, DIJUN_MEMCTRL_NODE_MEM_SLICE), "memmgr mem_slice");
	CHECK(dijun_nmq_memctrl_write_allowed(1111U, false, DIJUN_MEMCTRL_NODE_MEMMGR_CTRL), "memmgr memmgr_ctrl");
	CHECK(dijun_nmq_memctrl_write_allowed(1111U, false, DIJUN_MEMCTRL_NODE_SECZONE_ADJ), "memmgr seczone_adj");
	CHECK(dijun_nmq_memctrl_write_allowed(1111U, false, DIJUN_MEMCTRL_NODE_MEM_LEDGER_EVENT), "memmgr ledger_event");
	CHECK(!dijun_nmq_memctrl_write_allowed(1111U, false, DIJUN_MEMCTRL_NODE_SLAB_THRESHOLD), "memmgr DENIED slab_threshold");

	/* hiview (uid=1201) allowed ONLY on slab_leakage_threshold */
	CHECK(dijun_nmq_memctrl_write_allowed(1201U, false, DIJUN_MEMCTRL_NODE_SLAB_THRESHOLD), "hiview slab_threshold");
	CHECK(!dijun_nmq_memctrl_write_allowed(1201U, false, DIJUN_MEMCTRL_NODE_MEM_SLICE), "hiview DENIED mem_slice");
	CHECK(!dijun_nmq_memctrl_write_allowed(1201U, false, DIJUN_MEMCTRL_NODE_MEMMGR_CTRL), "hiview DENIED memmgr_ctrl");
	CHECK(!dijun_nmq_memctrl_write_allowed(1201U, false, DIJUN_MEMCTRL_NODE_SECZONE_ADJ), "hiview DENIED seczone_adj");
	CHECK(!dijun_nmq_memctrl_write_allowed(1201U, false, DIJUN_MEMCTRL_NODE_MEM_LEDGER_EVENT), "hiview DENIED ledger_event");

	/* Unprivileged UIDs (shell=2000, app=20020051, system=1000 without cap) DENIED on all nodes */
	for (int n = DIJUN_MEMCTRL_NODE_MEM_SLICE; n <= DIJUN_MEMCTRL_NODE_MEM_LEDGER_EVENT; n++) {
		CHECK(!dijun_nmq_memctrl_write_allowed(2000U, false, (enum dijun_memctrl_node_id)n), "shell DENIED");
		CHECK(!dijun_nmq_memctrl_write_allowed(20020051U, false, (enum dijun_memctrl_node_id)n), "app DENIED");
		CHECK(!dijun_nmq_memctrl_write_allowed(1000U, false, (enum dijun_memctrl_node_id)n), "system w/o cap DENIED");
	}
	CHECK(!dijun_nmq_memctrl_write_allowed(1111U, false, (enum dijun_memctrl_node_id)99), "invalid node DENIED");
}

static void test_dijun_memcg_core(void)
{
	struct dijun_memcg_group_cfg cfg;
	char buf[256];
	size_t n;
	int efd = -1;
	u32 lvl = 0U;

	/* Write authorization */
	CHECK(dijun_memcg_write_allowed(0U, false), "memcg auth root");
	CHECK(dijun_memcg_write_allowed(1000U, false), "memcg auth system");
	CHECK(dijun_memcg_write_allowed(1111U, false), "memcg auth memmgr");
	CHECK(dijun_memcg_write_allowed(2000U, true), "memcg auth CAP_SYS_ADMIN");
	CHECK(!dijun_memcg_write_allowed(2000U, false), "memcg auth shell DENIED");
	CHECK(!dijun_memcg_write_allowed(1201U, false), "memcg auth hiview DENIED");
	CHECK(!dijun_memcg_write_allowed(20020051U, false), "memcg auth app DENIED");

	/* Init defaults & exact ReclaimStrategyManager::Init write/readback handshake */
	dijun_memcg_cfg_init(&cfg, "Root");
	CHECK(strcmp(cfg.name, "Root") == 0, "default root name");
	CHECK(cfg.app_score == 300, "default app_score 300");
	CHECK(dijun_memcg_parse_score(&cfg, "300\n") == 0 && cfg.app_score == 300, "parse score 300");
	CHECK(dijun_memcg_parse_name(&cfg, "Root\n") == 0 && strcmp(cfg.name, "Root") == 0, "parse name Root");
	CHECK(dijun_memcg_parse_single_param(&cfg, "60 0 50\n") == 0, "parse single_param 60 0 50");

	n = dijun_memcg_format_single_param(&cfg, buf, sizeof(buf));
	CHECK(n > 40U && n < sizeof(buf), "format single_param non-empty");

	/* Exact POSIX ERE equivalent of libmemmgrservice.z.so ReadScoreAndReclaimRatiosFromKernel_ */
	{
		regex_t re;
		regmatch_t pm[5];
		int rrc = regcomp(
			&re,
			"memcg score:[[:space:]]*([0-9]+).*"
			"memcg ub_mem2zram_ratio:[[:space:]]*([0-9]+).*"
			"memcg ub_zram2ufs_ratio:[[:space:]]*([0-9]+).*"
			"memcg refault_threshold:[[:space:]]*([0-9]+)",
			REG_EXTENDED);
		CHECK(rrc == 0, "regcomp memcg readback");
		/* POSIX ERE '.' matches newline in glibc when REG_NEWLINE is unset */
		CHECK(regexec(&re, buf, 5, pm, 0) == 0, "readback matches exact libmemmgrservice regex");
		CHECK(atoi(buf + pm[1].rm_so) == 300, "regex score == 300");
		CHECK(atoi(buf + pm[2].rm_so) == 60, "regex ub_mem2zram == 60");
		CHECK(atoi(buf + pm[3].rm_so) == 0, "regex ub_zram2ufs == 0");
		CHECK(atoi(buf + pm[4].rm_so) == 50, "regex refault_threshold == 50");
		regfree(&re);
	}

	/* Boundary & negative tests for name, score, single_param */
	CHECK(dijun_memcg_parse_name(&cfg, "") == -EINVAL, "reject empty name");
	CHECK(dijun_memcg_parse_name(&cfg, "..") == -EINVAL, "reject .. name");
	CHECK(dijun_memcg_parse_name(&cfg, ".") == -EINVAL, "reject . name");
	CHECK(dijun_memcg_parse_name(&cfg, "a/b") == -EINVAL, "reject slash in name");
	CHECK(dijun_memcg_parse_name(&cfg, "bad\x01name") == -EINVAL, "reject control char in name");
	CHECK(dijun_memcg_parse_name(&cfg, "012345678901234567890123456789012345678901234567890123456789012345") == -ENAMETOOLONG,
	      "reject >=64B name");
	CHECK(dijun_memcg_parse_score(&cfg, "-1000") == 0 && cfg.app_score == -1000, "score -1000 ok");
	CHECK(dijun_memcg_parse_score(&cfg, "1000") == 0 && cfg.app_score == 1000, "score 1000 ok");
	CHECK(dijun_memcg_parse_score(&cfg, "-1001") == -EINVAL, "score -1001 rejected");
	CHECK(dijun_memcg_parse_score(&cfg, "1001") == -EINVAL, "score 1001 rejected");
	CHECK(dijun_memcg_parse_score(&cfg, "300abc") == -EINVAL, "score trailing garbage rejected");
	CHECK(dijun_memcg_parse_single_param(&cfg, "101 0 50") == -EINVAL, "ratio1 > 100 rejected");
	CHECK(dijun_memcg_parse_single_param(&cfg, "60 101 50") == -EINVAL, "ratio2 > 100 rejected");
	CHECK(dijun_memcg_parse_single_param(&cfg, "60 0 10001") == -EINVAL, "refault > 10000 rejected");
	CHECK(dijun_memcg_parse_single_param(&cfg, "60 0") == -EINVAL, "only 2 tokens rejected");
	CHECK(dijun_memcg_parse_single_param(&cfg, "60 0 50 99") == -EINVAL, "4 tokens rejected");
	CHECK(dijun_memcg_parse_single_param(&cfg, "-1 0 50") == -EINVAL, "negative ratio rejected");

	/* Pressure eventfd registration parsers (zswapd: 2-token, ledger: 1 or 2 tokens) */
	CHECK(dijun_memcg_parse_pressure_reg("17 2\n", &efd, &lvl) == 0 && efd == 17 && lvl == 2U, "pressure reg ok");
	CHECK(dijun_memcg_parse_pressure_reg("-1 0", &efd, &lvl) == -EINVAL, "negative efd rejected");
	CHECK(dijun_memcg_parse_pressure_reg("5 99", &efd, &lvl) == -EINVAL, "excessive level rejected");
	CHECK(dijun_memcg_parse_pressure_reg("5", &efd, &lvl) == -EINVAL, "missing level rejected");
	efd = -1;
	lvl = 99U;
	CHECK(dijun_memcg_parse_ledger_pressure_reg("17", &efd, &lvl) == 0 && efd == 17 && lvl == 0U,
	      "ledger_pressure 1-token bare efd (LedgerObserver 0x11ee78)");
	CHECK(dijun_memcg_parse_ledger_pressure_reg("23\n", &efd, &lvl) == 0 && efd == 23 && lvl == 0U,
	      "ledger_pressure 1-token newline");
	CHECK(dijun_memcg_parse_ledger_pressure_reg("29   \t\n", &efd, &lvl) == 0 && efd == 29 && lvl == 0U,
	      "ledger_pressure 1-token trailing ws");
	CHECK(dijun_memcg_parse_ledger_pressure_reg("31 2\n", &efd, &lvl) == 0 && efd == 31 && lvl == 2U,
	      "ledger_pressure 2-token forward compat");
	CHECK(dijun_memcg_parse_ledger_pressure_reg("-1", &efd, &lvl) == -EINVAL,
	      "ledger_pressure reject negative efd");
	CHECK(dijun_memcg_parse_ledger_pressure_reg("17 99", &efd, &lvl) == -EINVAL,
	      "ledger_pressure reject excessive level");
	CHECK(dijun_memcg_parse_ledger_pressure_reg("17\n2", &efd, &lvl) == -EINVAL,
	      "ledger_pressure reject multi-line second token");
	CHECK(dijun_memcg_parse_ledger_pressure_reg("17abc", &efd, &lvl) == -EINVAL,
	      "ledger_pressure reject trailing garbage");
	CHECK(dijun_memcg_parse_ledger_pressure_reg("", &efd, &lvl) == -EINVAL,
	      "ledger_pressure reject empty");

	/* PID add/dedup/remove/capacity enforcement */
	CHECK(dijun_memcg_pid_add(&cfg, 0) == -EINVAL, "pid 0 rejected");
	CHECK(dijun_memcg_pid_add(&cfg, -5) == -EINVAL, "negative pid rejected");
	for (s32 p = 1; p <= (s32)DIJUN_MEMCG_PIDS_PER_GROUP; p++)
		CHECK(dijun_memcg_pid_add(&cfg, p) == 0, "fill pid table");
	CHECK(dijun_memcg_pid_add(&cfg, 1) == 0 && cfg.pid_count == DIJUN_MEMCG_PIDS_PER_GROUP, "dedup existing pid");
	CHECK(dijun_memcg_pid_add(&cfg, 9999) == -ENOSPC, "overflow pid table -> ENOSPC");
	CHECK(dijun_memcg_pid_remove(&cfg, 42) && cfg.pid_count == DIJUN_MEMCG_PIDS_PER_GROUP - 1U, "remove pid 42");
	CHECK(!dijun_memcg_pid_remove(&cfg, 42), "double remove returns false");
	CHECK(dijun_memcg_pid_add(&cfg, 9999) == 0, "add after remove succeeds");

	/* total_info_per_app line format */
	n = dijun_memcg_format_total_info_line("perf_critical", 0, 12345ULL, 678ULL, 0ULL, buf, sizeof(buf));
	CHECK(n > 0U && strstr(buf, "perf_critical") != NULL && strstr(buf, "12345") != NULL,
	      "total_info_per_app line formatted");

	/* Regression: embedded NUL with trailing NUL must be rejected (no truncation bypass) */
	{
		char wb[32];
		size_t eff = 0U;

		memcpy(wb, "abc\0def\0", 8U);
		CHECK(dijun_memcg_validate_write_buf(wb, 8U, sizeof(wb), &eff) == -EINVAL,
		      "reject embedded NUL even with trailing NUL");
		memcpy(wb, "\0", 1U);
		CHECK(dijun_memcg_validate_write_buf(wb, 1U, sizeof(wb), &eff) == -EINVAL,
		      "reject single NUL byte");
		memcpy(wb, "60 0 50\0", 8U);
		CHECK(dijun_memcg_validate_write_buf(wb, 8U, sizeof(wb), &eff) == 0 &&
		      eff == 7U && strcmp(wb, "60 0 50") == 0,
		      "accept valid trailing NUL (strlen+1)");
		memcpy(wb, "60 0 50\n", 8U);
		CHECK(dijun_memcg_validate_write_buf(wb, 8U, sizeof(wb), &eff) == 0 &&
		      eff == 8U && strcmp(wb, "60 0 50\n") == 0,
		      "accept valid newline-terminated write");
		memcpy(wb, "1\0\0", 3U);
		CHECK(dijun_memcg_validate_write_buf(wb, 3U, sizeof(wb), &eff) == -EINVAL,
		      "reject double trailing NUL");
		memcpy(wb, "\0\0", 2U);
		CHECK(dijun_memcg_validate_write_buf(wb, 2U, sizeof(wb), &eff) == -EINVAL,
		      "reject double pure NUL");
		memcpy(wb, "refresh\0", 8U);
		CHECK(dijun_memcg_validate_write_buf(wb, 8U, sizeof(wb), NULL) == 0 &&
		      strcmp(wb, "refresh") == 0,
		      "accept memctrl mem_slice trailing NUL");
		memcpy(wb, "1048576\0", 8U);
		{
			u64 parsed_slab = 0ULL;
			CHECK(dijun_memcg_validate_write_buf(wb, 8U, sizeof(wb), NULL) == 0 &&
			      dijun_nmq_parse_u64_exact(wb, 0ULL, DIJUN_SLAB_THRESH_MAX_KB, &parsed_slab) == 0 &&
			      parsed_slab == 1048576ULL,
			      "accept memctrl slab_threshold trailing NUL");
		}
		memcpy(wb, "-200\n\0", 6U);
		{
			s32 parsed_adj = 0;
			CHECK(dijun_memcg_validate_write_buf(wb, 6U, sizeof(wb), NULL) == 0 &&
			      dijun_nmq_parse_s32_exact(wb, -1000, 1000, &parsed_adj) == 0 &&
			      parsed_adj == -200,
			      "accept memctrl seczone_adj trailing NUL");
		}
		memcpy(wb, "clear_pool\0", 11U);
		CHECK(dijun_memcg_validate_write_buf(wb, 11U, sizeof(wb), NULL) == 0 &&
		      strcmp(wb, "clear_pool") == 0,
		      "accept memctrl memmgr_ctrl trailing NUL");
		memcpy(wb, "-event low_mem\0", 15U);
		CHECK(dijun_memcg_validate_write_buf(wb, 15U, sizeof(wb), NULL) == 0 &&
		      strcmp(wb, "-event low_mem") == 0,
		      "accept memctrl mem_ledger_event trailing NUL");
		CHECK(dijun_memcg_validate_write_buf(wb, 0U, sizeof(wb), &eff) == -EINVAL,
		      "reject empty write");
		CHECK(dijun_memcg_validate_write_buf(wb, sizeof(wb), sizeof(wb), &eff) == -EINVAL,
		      "reject count == cap");
	}

	/* Regression: limit_in_bytes / memsw.limit_in_bytes / soft_limit_in_bytes
	 * default PAGE_COUNTER_MAX<<PAGE_SHIFT (<= INT64_MAX), -1/max support,
	 * and zero signed int64_t strtoll ERANGE overflow on readback. */
	{
		struct dijun_memcg_group_cfg lcfg;
		char rbuf[64];
		char *endp = NULL;
		long long sv = 0LL;
		u64 parsed = 0ULL;

		CHECK(DIJUN_MEMCG_LIMIT_UNLIMITED == 0x7ffffffffffff000ULL,
		      "LIMIT_UNLIMITED == PAGE_COUNTER_MAX << PAGE_SHIFT");
		CHECK(DIJUN_MEMCG_LIMIT_UNLIMITED <= (u64)INT64_MAX,
		      "LIMIT_UNLIMITED <= INT64_MAX");
		dijun_memcg_cfg_init(&lcfg, "limit_test");
		CHECK(lcfg.soft_limit_bytes == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "default soft_limit_bytes is PAGE_COUNTER_MAX<<PAGE_SHIFT");
		CHECK(lcfg.limit_bytes == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "default limit_bytes is PAGE_COUNTER_MAX<<PAGE_SHIFT");
		CHECK(lcfg.memsw_limit_bytes == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "default memsw_limit_bytes is PAGE_COUNTER_MAX<<PAGE_SHIFT");
		CHECK(lcfg.ledger_limit_bytes == ~0ULL,
		      "default ledger_limit_bytes stays ~0ULL (formats max)");

		snprintf(rbuf, sizeof(rbuf), "%llu\n", (unsigned long long)lcfg.limit_bytes);
		errno = 0;
		sv = strtoll(rbuf, &endp, 10);
		CHECK(errno == 0 && endp && *endp == '\n' &&
		      (u64)sv == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "limit_bytes readback parses via strtoll with zero ERANGE");

		snprintf(rbuf, sizeof(rbuf), "%llu\n", (unsigned long long)lcfg.memsw_limit_bytes);
		errno = 0;
		sv = strtoll(rbuf, &endp, 10);
		CHECK(errno == 0 && endp && *endp == '\n' &&
		      (u64)sv == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "memsw_limit_bytes readback parses via strtoll with zero ERANGE");

		snprintf(rbuf, sizeof(rbuf), "%llu\n", (unsigned long long)lcfg.soft_limit_bytes);
		errno = 0;
		sv = strtoll(rbuf, &endp, 10);
		CHECK(errno == 0 && endp && *endp == '\n' &&
		      (u64)sv == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "soft_limit_bytes readback parses via strtoll with zero ERANGE");

		CHECK(dijun_memcg_parse_limit_bytes("-1\n", &parsed) == 0 &&
		      parsed == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "limit_bytes parse -1 -> LIMIT_UNLIMITED");
		CHECK(dijun_memcg_parse_limit_bytes("  max \n", &parsed) == 0 &&
		      parsed == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "limit_bytes parse max -> LIMIT_UNLIMITED");
		CHECK(dijun_memcg_parse_limit_bytes("0", &parsed) == 0 && parsed == 0ULL,
		      "limit_bytes parse 0");
		CHECK(dijun_memcg_parse_limit_bytes("52428800\n", &parsed) == 0 &&
		      parsed == 52428800ULL,
		      "limit_bytes parse 50 MiB (libmemmgrservice softLimitMB<<20)");
		CHECK(dijun_memcg_parse_limit_bytes("9223372036854771712", &parsed) == 0 &&
		      parsed == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "limit_bytes parse exact LIMIT_UNLIMITED");
		CHECK(dijun_memcg_parse_limit_bytes("9223372036854775807", &parsed) == 0 &&
		      parsed == DIJUN_MEMCG_LIMIT_UNLIMITED,
		      "limit_bytes parse INT64_MAX clamps to LIMIT_UNLIMITED");
		CHECK(dijun_memcg_parse_limit_bytes("4K", &parsed) == 0 && parsed == 4096ULL,
		      "limit_bytes parse 4K suffix");
		CHECK(dijun_memcg_parse_limit_bytes("4k", &parsed) == 0 && parsed == 4096ULL,
		      "limit_bytes parse 4k suffix");
		CHECK(dijun_memcg_parse_limit_bytes("50M\n", &parsed) == 0 && parsed == 52428800ULL,
		      "limit_bytes parse 50M suffix");
		CHECK(dijun_memcg_parse_limit_bytes("2G", &parsed) == 0 && parsed == 2147483648ULL,
		      "limit_bytes parse 2G suffix");
		CHECK(dijun_memcg_parse_limit_bytes("1t", &parsed) == 0 && parsed == 1099511627776ULL,
		      "limit_bytes parse 1t suffix");
		CHECK(dijun_memcg_parse_limit_bytes("8388607T", &parsed) == 0 &&
		      parsed == (8388607ULL << 40),
		      "limit_bytes parse max valid T suffix");
		CHECK(dijun_memcg_parse_limit_bytes("8388608T", &parsed) == -EINVAL,
		      "limit_bytes reject overflowing T suffix");
		CHECK(dijun_memcg_parse_limit_bytes("50MB", &parsed) == -EINVAL,
		      "limit_bytes reject multi-char unit MB");
		CHECK(dijun_memcg_parse_limit_bytes("50M extra", &parsed) == -EINVAL,
		      "limit_bytes reject unit with trailing token");
		CHECK(dijun_memcg_parse_limit_bytes("K", &parsed) == -EINVAL,
		      "limit_bytes reject bare unit suffix");

		/* Negative & boundary rejections */
		CHECK(dijun_memcg_parse_limit_bytes(NULL, &parsed) == -EINVAL,
		      "limit_bytes reject NULL");
		CHECK(dijun_memcg_parse_limit_bytes("", &parsed) == -EINVAL,
		      "limit_bytes reject empty");
		CHECK(dijun_memcg_parse_limit_bytes("   \n", &parsed) == -EINVAL,
		      "limit_bytes reject whitespace");
		CHECK(dijun_memcg_parse_limit_bytes("-2", &parsed) == -EINVAL,
		      "limit_bytes reject -2");
		CHECK(dijun_memcg_parse_limit_bytes("-4096", &parsed) == -EINVAL,
		      "limit_bytes reject -4096");
		CHECK(dijun_memcg_parse_limit_bytes("-0", &parsed) == -EINVAL,
		      "limit_bytes reject -0");
		CHECK(dijun_memcg_parse_limit_bytes("9223372036854775808", &parsed) == -EINVAL,
		      "limit_bytes reject INT64_MAX+1");
		CHECK(dijun_memcg_parse_limit_bytes("18446744073709551615", &parsed) == -EINVAL,
		      "limit_bytes reject UINT64_MAX");
		CHECK(dijun_memcg_parse_limit_bytes("max extra", &parsed) == -EINVAL,
		      "limit_bytes reject max trailing garbage");
		CHECK(dijun_memcg_parse_limit_bytes("maximum", &parsed) == -EINVAL,
		      "limit_bytes reject maximum");
		CHECK(dijun_memcg_parse_limit_bytes("-1 extra", &parsed) == -EINVAL,
		      "limit_bytes reject -1 trailing garbage");
		CHECK(dijun_memcg_parse_limit_bytes("1024abc", &parsed) == -EINVAL,
		      "limit_bytes reject numeric trailing garbage");
	}

	/* Regression: parse_text_param must NOT mutate dst on invalid or multi-line input */
	{
		char dst[32];

		memcpy(dst, "orig_val", 9U);
		CHECK(dijun_memcg_parse_text_param(dst, sizeof(dst), "bad\x01val") == -EINVAL,
		      "parse_text_param rejects control char");
		CHECK(strcmp(dst, "orig_val") == 0, "parse_text_param preserves dst on control char error");
		CHECK(dijun_memcg_parse_text_param(dst, sizeof(dst), "line1\nline2") == -EINVAL,
		      "parse_text_param rejects multi-line trailing data");
		CHECK(strcmp(dst, "orig_val") == 0, "parse_text_param preserves dst on multi-line error");
		CHECK(dijun_memcg_parse_text_param(dst, sizeof(dst), "  100 200 300 400 \n") == 0 &&
		      strcmp(dst, "100 200 300 400") == 0,
		      "parse_text_param trims valid single-line value");
		CHECK(dijun_memcg_parse_text_param(dst, sizeof(dst), "100\t200\t\n") == 0 &&
		      strcmp(dst, "100\t200") == 0,
		      "parse_text_param accepts tab-separated values and trims trailing tab");
		CHECK(dijun_memcg_parse_name(&cfg, "Root\t\n") == 0 && strcmp(cfg.name, "Root") == 0,
		      "parse_name trims trailing tab");
		CHECK(dijun_memcg_parse_name(&cfg, "bad\tname") == -EINVAL,
		      "parse_name rejects embedded tab");
		CHECK(strcmp(cfg.gpu_reclaimed, "0") == 0, "default gpu_reclaimed == 0");
		CHECK(dijun_memcg_parse_text_param(cfg.gpu_reclaimed, sizeof(cfg.gpu_reclaimed), "1\n") == 0 &&
		      strcmp(cfg.gpu_reclaimed, "1") == 0,
		      "gpu_reclaimed accepts WriteGpuReclaimToKernel write");
		CHECK(dijun_memcg_parse_text_param(cfg.gpu_reclaimed, sizeof(cfg.gpu_reclaimed), "bad\x02") == -EINVAL &&
		      strcmp(cfg.gpu_reclaimed, "1") == 0,
		      "gpu_reclaimed rejects control char without mutating state");
	}

	/* Regression: memory.stat format must satisfy ALL THREE libmemmgrservice.z.so
	 * core reclaim regexes (TryReclaimMemcg 0x5a443, HandleRootReclaim 0x5a4b8,
	 * GetMemcgCurReclaimRatio 0x5a5c0) plus CollectMemcgStat active/inactive keys. */
	{
		struct dijun_mem_ledger_sample s;
		char sbuf[1024];
		char flat[1024];
		size_t slen, k;
		const char *patterns[3] = {
			".*[aA]non:[[:space:]]*([[:digit:]]+) kB[[:space:]]*"
			".*[zZ]ram:[[:space:]]*([[:digit:]]+) kB[[:space:]]*"
			"[eE]swap:[[:space:]]*([[:digit:]]+) kB[[:space:]]*",
			".*[aA]non:[[:space:]]*([[:digit:]]+) kB[[:space:]]*"
			".*[zZ]ram:[[:space:]]*([[:digit:]]+) kB[[:space:]]*"
			"Eswap:[[:space:]]*([[:digit:]]+) kB[[:space:]]*",
			".*Anon:[[:space:]]*([[:digit:]]+) kB[[:space:]]*"
			".*[zZ]ram:[[:space:]]*([[:digit:]]+) kB[[:space:]]*"
			"Eswap:[[:space:]]*([[:digit:]]+) kB.*"
		};

		memset(&s, 0, sizeof(s));
		s.anon_kb = 65536ULL;
		s.file_kb = 32768ULL;
		s.swap_used_kb = 12288ULL;
		s.active_anon_kb = 40960ULL;
		s.inactive_anon_kb = 24576ULL;
		s.active_file_kb = 16384ULL;
		s.inactive_file_kb = 16384ULL;

		slen = dijun_memcg_format_stat(8192ULL, 4096ULL, 2048ULL, &s, sbuf, sizeof(sbuf));
		CHECK(slen > 100U && slen < sizeof(sbuf), "format_stat non-empty");
		CHECK(strstr(sbuf, "active_anon ") != NULL &&
		      strstr(sbuf, "inactive_anon ") != NULL &&
		      strstr(sbuf, "active_file ") != NULL &&
		      strstr(sbuf, "inactive_file ") != NULL,
		      "format_stat contains CollectMemcgStat LRU keys");

		for (k = 0U; k <= slen; k++)
			flat[k] = (sbuf[k] == '\n') ? ' ' : sbuf[k];

		for (int pi = 0; pi < 3; pi++) {
			regex_t re;
			regmatch_t pm[4];
			int rrc = regcomp(&re, patterns[pi], REG_EXTENDED);

			CHECK(rrc == 0, "regcomp libmemmgrservice memory.stat regex");
			CHECK(regexec(&re, flat, 4, pm, 0) == 0 &&
			      strtoull(flat + pm[1].rm_so, NULL, 10) == 8192ULL &&
			      strtoull(flat + pm[2].rm_so, NULL, 10) == 2048ULL &&
			      strtoull(flat + pm[3].rm_so, NULL, 10) == 0ULL,
			      "memory.stat matches libmemmgrservice regex (newline-collapsed)");
			CHECK(regexec(&re, sbuf, 4, pm, 0) == 0 &&
			      strtoull(sbuf + pm[1].rm_so, NULL, 10) == 8192ULL &&
			      strtoull(sbuf + pm[2].rm_so, NULL, 10) == 2048ULL &&
			      strtoull(sbuf + pm[3].rm_so, NULL, 10) == 0ULL,
			      "memory.stat matches libmemmgrservice regex (raw multiline)");
			regfree(&re);
		}
	}

	/* Regression: ledger_limit, ledger_stat, psi_health_info, and MAX_DEPTH >= 4 for isulad */
	{
		u64 lim = 0ULL;
		char pbuf[512];
		unsigned long a = 99UL, z = 99UL, e = 99UL, d = 99UL, g = 99UL;

		CHECK(DIJUN_MEMCG_MAX_DEPTH >= 4U, "MAX_DEPTH >= 4 for /dev/memcg/isulad/<grp>/<app>");
		CHECK(dijun_memcg_parse_ledger_limit("max\n", &lim) == 0 && lim == ~0ULL, "ledger_limit max");
		CHECK(dijun_memcg_parse_ledger_limit("-1", &lim) == 0 && lim == ~0ULL, "ledger_limit -1");
		CHECK(dijun_memcg_parse_ledger_limit("131072", &lim) == 0 && lim == 131072ULL, "ledger_limit numeric");
		CHECK(dijun_memcg_parse_ledger_limit("-2", &lim) == -EINVAL, "ledger_limit -2 rejected");
		CHECK(dijun_memcg_parse_ledger_limit("max extra", &lim) == -EINVAL, "ledger_limit trailing rejected");

		n = dijun_memcg_format_ledger_stat(4096ULL, 1024ULL, 0ULL, 128ULL, 64ULL, pbuf, sizeof(pbuf));
		CHECK(n > 0U &&
		      sscanf(pbuf, "Anon: %lu kB\nZram: %lu kB\nEswap: %lu kB\nDmabuf: %lu kB\nGpu: %lu kB\n",
			     &a, &z, &e, &d, &g) == 5 &&
		      a == 4096UL && z == 1024UL && e == 0UL && d == 128UL && g == 64UL,
		      "ledger_stat matches MemcgMemoryDoubleCheck parser");

		n = dijun_memcg_format_psi_health_info(7ULL, pbuf, sizeof(pbuf));
		CHECK(n > 0U &&
		      strstr(pbuf, "pageoutrun0:") != NULL &&
		      strstr(pbuf, "allocstall:") != NULL &&
		      strstr(pbuf, "lruanonrun:") != NULL &&
		      strstr(pbuf, "ReclaimASyncReq:") != NULL &&
		      strstr(pbuf, "ReclaimASyncReclaimed:") != NULL &&
		      strstr(pbuf, "ReclaimASyncFileReq:") != NULL &&
		      strstr(pbuf, "ReclaimASyncAnonReq:") != NULL &&
		      strstr(pbuf, "ReclaimASyncFsSlabReq:") != NULL &&
		      strstr(pbuf, "ReclaimASyncDevhost:") != NULL,
		      "psi_health_info emits all PsiHealthInfoUtils keys");
	}
}

static void test_kstate_nl30_abi_and_protocol(void)
{
	struct dijun_kstate_state st;
	struct dijun_ksmsg_hdr hdr;
	u8 payload[80];
	u32 dlen = 0U;
	bool ack = false;

	/* ABI checks */
	CHECK(DIJUN_KSTATE_NETLINK_PROTO == 30, "kstate proto == 30");
	CHECK(sizeof(struct dijun_ksmsg_hdr) == 16U, "sizeof(ksmsg_hdr) == 16");
	CHECK(offsetof(struct dijun_ksmsg_hdr, tag) == 0U, "tag off == 0");
	CHECK(offsetof(struct dijun_ksmsg_hdr, src) == 4U, "src off == 4");
	CHECK(offsetof(struct dijun_ksmsg_hdr, dst) == 8U, "dst off == 8");
	CHECK(offsetof(struct dijun_ksmsg_hdr, length) == 12U, "length off == 12");

	/* Auth matrix: root(0), ressched(1096), CAP_SYS_ADMIN allowed; others denied */
	CHECK(dijun_kstate_sender_allowed(0U, false), "kstate auth root");
	CHECK(dijun_kstate_sender_allowed(1096U, false), "kstate auth ressched(1096)");
	CHECK(dijun_kstate_sender_allowed(2000U, true), "kstate auth CAP_SYS_ADMIN");
	CHECK(!dijun_kstate_sender_allowed(1000U, false), "kstate auth system DENIED");
	CHECK(!dijun_kstate_sender_allowed(1111U, false), "kstate auth memmgr DENIED");
	CHECK(!dijun_kstate_sender_allowed(2000U, false), "kstate auth shell DENIED");
	CHECK(!dijun_kstate_sender_allowed(20020051U, false), "kstate auth app DENIED");

	/* Framing bounds & integer overflow/underflow negative cases */
	memset(&hdr, 0, sizeof(hdr));
	hdr.tag = DIJUN_KSMSG_TAG_VALIDATE;
	CHECK(dijun_kstate_validate_frame(0U, 32U, &hdr, &dlen) == -EMSGSIZE, "skb_len=0 rejected");
	CHECK(dijun_kstate_validate_frame(31U, 31U, &hdr, &dlen) == -EMSGSIZE, "skb_len=31 rejected");
	CHECK(dijun_kstate_validate_frame(32U, 31U, &hdr, &dlen) == -EMSGSIZE, "nlmsg_len=31 rejected");
	CHECK(dijun_kstate_validate_frame(32U, 33U, &hdr, &dlen) == -EMSGSIZE, "nlmsg_len > skb_len rejected");
	CHECK(dijun_kstate_validate_frame(4096U, 2065U, &hdr, &dlen) == -EMSGSIZE, "nl_payload > 2048 rejected");
	hdr.length = -1;
	CHECK(dijun_kstate_validate_frame(64U, 64U, &hdr, &dlen) == -EINVAL, "length=-1 rejected");
	hdr.length = INT32_MIN;
	CHECK(dijun_kstate_validate_frame(64U, 64U, &hdr, &dlen) == -EINVAL, "length=INT32_MIN rejected");
	hdr.length = INT32_MAX;
	CHECK(dijun_kstate_validate_frame(4096U, 2064U, &hdr, &dlen) == -EINVAL, "length=INT32_MAX rejected");
	hdr.length = 2033;
	CHECK(dijun_kstate_validate_frame(4096U, 2064U, &hdr, &dlen) == -EINVAL, "length=2033 > 2032 rejected");
	hdr.length = 17;
	CHECK(dijun_kstate_validate_frame(48U, 48U, &hdr, &dlen) == -EMSGSIZE, "length > avail_data rejected");
	hdr.length = 16;
	CHECK(dijun_kstate_validate_frame(48U, 48U, &hdr, &dlen) == 0 && dlen == 16U, "exact boundary 48B ok");

	/* Protocol dispatch: tag=1 ValidateNetlinkChannel -> ACK */
	dijun_kstate_state_init(&st);
	hdr.tag = DIJUN_KSMSG_TAG_VALIDATE;
	hdr.src = 0;
	hdr.dst = 0;
	hdr.length = 0;
	CHECK(dijun_kstate_validate_frame(32U, 32U, &hdr, &dlen) == 0 && dlen == 0U, "validate frame ok");
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, NULL, dlen, &ack) == 0 &&
	      ack && st.connected && st.client_portid == 1766U && st.validate_rx == 1ULL,
	      "tag=1 sets client_portid & requests ACK");
	/* tag=1 with non-zero length rejected */
	hdr.length = 4;
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, payload, 4U, &ack) == -EINVAL && !ack,
	      "tag=1 len=4 rejected");

	/* tag=4 SetKstateMask (len=4 LE u32) */
	hdr.tag = DIJUN_KSMSG_TAG_MASK;
	hdr.src = 8;
	hdr.dst = 4;
	hdr.length = 4;
	payload[0] = 0x78U;
	payload[1] = 0x56U;
	payload[2] = 0x34U;
	payload[3] = 0x12U;
	CHECK(dijun_kstate_validate_frame(36U, 36U, &hdr, &dlen) == 0 && dlen == 4U, "mask frame ok");
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, payload, dlen, &ack) == 0 &&
	      !ack && st.event_mask == 0x12345678U && st.mask_rx == 1ULL,
	      "tag=4 stores LE u32 mask");
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, payload, 3U, &ack) == -EINVAL, "tag=4 len=3 rejected");
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, payload, 8U, &ack) == -EINVAL, "tag=4 len=8 rejected");

	/* tag=5 KstateCmd (66B: type=6, val=1, ascii="1") */
	memset(payload, 0, sizeof(payload));
	hdr.tag = DIJUN_KSMSG_TAG_CMD;
	hdr.src = 4;
	hdr.dst = 4;
	hdr.length = 66;
	payload[0] = 6U;
	payload[1] = 1U;
	memcpy(payload + 2U, "1", 2U);
	CHECK(dijun_kstate_validate_frame(98U, 98U, &hdr, &dlen) == 0 && dlen == 66U, "cmd 66B frame ok");
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, payload, dlen, &ack) == 0 &&
	      !ack && st.last_cmd_type == 6U && st.last_cmd_val == 1U &&
	      strcmp(st.last_cmd_text, "1") == 0 && st.cmd_rx == 1ULL,
	      "tag=5 parses 66B cmd safely");
	/* tag=5 with control bytes sanitized + length < 2 or > 66 rejected */
	payload[2] = 0x01U;
	payload[3] = 'A';
	payload[4] = '\0';
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, payload, 5U, &ack) == 0 &&
	      strcmp(st.last_cmd_text, "?A") == 0, "tag=5 sanitizes control bytes");
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, payload, 1U, &ack) == -EINVAL, "tag=5 len=1 rejected");
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, payload, 67U, &ack) == -EINVAL, "tag=5 len=67 rejected");

	/* Unknown tag rejected safely */
	hdr.tag = 99;
	hdr.length = 0;
	CHECK(dijun_kstate_handle_msg(&st, 1766U, &hdr, NULL, 0U, &ack) == -EOPNOTSUPP &&
	      st.unknown_tag_rx == 1ULL, "unknown tag -> EOPNOTSUPP");
}

struct stress_ctx {
	pthread_mutex_t mu;
	struct dijun_kstate_state kst;
	struct dijun_memcg_group_cfg mcg;
};

static void *stress_worker(void *arg)
{
	struct stress_ctx *ctx = (struct stress_ctx *)arg;
	struct dijun_ksmsg_hdr hdr;
	u8 pay[66];
	char tmp[256];
	bool ack = false;

	memset(pay, 0, sizeof(pay));
	pay[0] = 6U;
	pay[1] = 2U;
	memcpy(pay + 2U, "42", 3U);

	for (int i = 0; i < 2000; i++) {
		pthread_mutex_lock(&ctx->mu);
		hdr.tag = DIJUN_KSMSG_TAG_VALIDATE;
		hdr.src = 0;
		hdr.dst = 0;
		hdr.length = 0;
		(void)dijun_kstate_handle_msg(&ctx->kst, (u32)(1000 + (i & 31)), &hdr, NULL, 0U, &ack);
		hdr.tag = DIJUN_KSMSG_TAG_CMD;
		hdr.length = 66;
		(void)dijun_kstate_handle_msg(&ctx->kst, 1096U, &hdr, pay, 66U, &ack);
		(void)dijun_memcg_parse_single_param(&ctx->mcg, "60 10 50");
		(void)dijun_memcg_format_single_param(&ctx->mcg, tmp, sizeof(tmp));
		(void)dijun_memcg_pid_add(&ctx->mcg, (s32)((i % 64) + 1));
		if ((i & 7) == 0)
			(void)dijun_memcg_pid_remove(&ctx->mcg, (s32)((i % 64) + 1));
		pthread_mutex_unlock(&ctx->mu);
	}
	return NULL;
}

static void test_concurrent_stress(void)
{
	struct stress_ctx ctx;
	pthread_t th[8];

	pthread_mutex_init(&ctx.mu, NULL);
	dijun_kstate_state_init(&ctx.kst);
	dijun_memcg_cfg_init(&ctx.mcg, "stress");

	for (int i = 0; i < 8; i++)
		CHECK(pthread_create(&th[i], NULL, stress_worker, &ctx) == 0, "spawn stress thread");
	for (int i = 0; i < 8; i++)
		pthread_join(th[i], NULL);

	CHECK(ctx.kst.validate_rx == 16000ULL, "8-thread validate_rx == 16000");
	CHECK(ctx.kst.cmd_rx == 16000ULL, "8-thread cmd_rx == 16000");
	CHECK(ctx.mcg.pid_count <= DIJUN_MEMCG_PIDS_PER_GROUP, "pid_count bounded after stress");
	pthread_mutex_destroy(&ctx.mu);
}

int main(void)
{
	int fd0 = count_open_fds();

	test_memctrl_uid_auth();
	test_dijun_memcg_core();
	test_kstate_nl30_abi_and_protocol();
	test_concurrent_stress();

	CHECK(count_open_fds() == fd0, "FINAL: fd_delta == 0");
	printf("TEST_R8R10_1C_MEMCG_KSTATE pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
