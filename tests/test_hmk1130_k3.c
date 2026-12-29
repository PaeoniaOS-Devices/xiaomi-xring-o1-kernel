/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host unit & ABI regression suite for HMK1130-K3 out-of-tree modules:
 *   1. hmos_binder_ext.h (HMK 1.13.0 binder ioctls, dead-pid ring, ref agg, reclaim gates)
 *   2. dijun_hmos_net_mem_qos.h (reclaim_mm parser/formatter, /dev/dma_reclaim ABI & auth)
 *   3. dijun_hmos_sec_dlp.h (/sys/kernel/hungtask/userlist & hguard shared validator)
 *   4. dijun_hmos_dubai.h (/dev/dubai read-only bridge ABI, access gate, summary format)
 *
 * Dual-mode build: -O2 and -fsanitize=address,undefined.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "dijun_hmos_ipc/hmos_binder_ext.h"
#include "dijun_hmos_net_mem_qos.h"
#include "dijun_hmos_sec_dlp.h"
#include "dijun_hmos_dubai.h"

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

static void test_hmbinder_ext(void)
{
	struct hmos_binder_dead_ring ring;
	struct hmos_binder_info_ref_pair pairs[4];
	u32 out_pids[8];
	u32 cnt = 0U;
	u32 i;

	/* Exact ioctl numbers & header sizes verified from sysmgr.elf + libipc_core.z.so */
	CHECK(HMOS_BINDER_SET_IDLE_PRI_CMD == 0x40046206U, "set_idle_pri ioctl");
	CHECK(HMOS_BINDER_THREAD_RECLAIM_CMD == 0x40046221U, "thread_reclaim ioctl");
	CHECK(HMOS_BINDER_INFO_GET_DEAD_PROCS == 0x80084a00U, "binder_info dead ioctl");
	CHECK(HMOS_BINDER_INFO_GET_REF_PROCS == 0xc00c4a01U, "binder_info ref ioctl");
	CHECK(sizeof(struct hmos_binder_info_dead_hdr) == 8U, "dead_hdr size");
	CHECK(sizeof(struct hmos_binder_info_ref_hdr) == 12U, "ref_hdr size");
	CHECK(sizeof(struct hmos_binder_info_ref_pair) == 8U, "ref_pair size");

	/* Buffer alignment & bounds checks (exact sysmgr.elf boundaries) */
	CHECK(!hmos_binder_dead_buf_valid(0U), "dead buf 0 rejected");
	CHECK(!hmos_binder_dead_buf_valid(3U), "dead buf unaligned 3 rejected");
	CHECK(!hmos_binder_dead_buf_valid(6U), "dead buf unaligned 6 rejected");
	CHECK(hmos_binder_dead_buf_valid(4U), "dead buf min 4 accepted");
	CHECK(hmos_binder_dead_buf_valid(0x258U), "dead buf max 600 accepted");
	CHECK(!hmos_binder_dead_buf_valid(0x25cU), "dead buf 604 rejected");

	CHECK(!hmos_binder_ref_buf_valid(0U), "ref buf 0 rejected");
	CHECK(!hmos_binder_ref_buf_valid(4U), "ref buf 4 rejected");
	CHECK(!hmos_binder_ref_buf_valid(12U), "ref buf unaligned 12 rejected");
	CHECK(hmos_binder_ref_buf_valid(8U), "ref buf min 8 accepted");
	CHECK(hmos_binder_ref_buf_valid(0xfa0U), "ref buf max 4000 accepted");
	CHECK(!hmos_binder_ref_buf_valid(0xfa8U), "ref buf 4008 rejected");

	/* Reclaim eligibility matches EnableIPCThreadReclaim(false -> idle_pri=7) */
	CHECK(hmos_binder_proc_reclaim_eligible(false, false, 0, 0), "normal proc reclaimable");
	CHECK(!hmos_binder_proc_reclaim_eligible(true, false, 0, 0), "dead proc skipped");
	CHECK(!hmos_binder_proc_reclaim_eligible(false, true, 0, 0), "frozen proc skipped");
	CHECK(!hmos_binder_proc_reclaim_eligible(false, false, 7, 0), "idle_pri=7 skipped");
	CHECK(!hmos_binder_proc_reclaim_eligible(false, false, 0, 2), "outstanding txn skipped");
	CHECK(hmos_binder_thread_reclaim_eligible(true, false, true, false), "idle thread ok");
	CHECK(!hmos_binder_thread_reclaim_eligible(false, false, true, false), "non-waiting skip");
	CHECK(!hmos_binder_thread_reclaim_eligible(true, true, true, false), "dead thread skip");
	CHECK(!hmos_binder_thread_reclaim_eligible(true, false, false, false), "todo nonempty skip");
	CHECK(!hmos_binder_thread_reclaim_eligible(true, false, true, true), "active txn skip");

	/* Dead PID ring push/wrap/pop/ignore-zero */
	hmos_binder_dead_ring_init(&ring);
	hmos_binder_dead_ring_push(&ring, 0U);
	CHECK(ring.count == 0U, "zero pid ignored");
	for (i = 1U; i <= HMOS_BINDER_INFO_DEAD_RING_CAP + 5U; i++)
		hmos_binder_dead_ring_push(&ring, i);
	CHECK(ring.count == HMOS_BINDER_INFO_DEAD_RING_CAP, "ring capped");
	CHECK(ring.overwritten == 5U, "ring overwritten == 5");
	CHECK(hmos_binder_dead_ring_pop_batch(&ring, out_pids, 3U) == 3U, "pop 3");
	CHECK(out_pids[0] == 6U && out_pids[1] == 7U && out_pids[2] == 8U, "FIFO oldest kept");
	CHECK(hmos_binder_dead_ring_pop_batch(&ring, out_pids, 0U) == 0U, "pop 0 safe");

	/* Peer ref aggregation, dedup, zero reject, capacity bound */
	memset(pairs, 0, sizeof(pairs));
	CHECK(hmos_binder_ref_pairs_add(pairs, &cnt, 2U, 0U) == -EINVAL, "zero peer rejected");
	CHECK(hmos_binder_ref_pairs_add(pairs, &cnt, 2U, 100U) == 0, "add 100");
	CHECK(hmos_binder_ref_pairs_add(pairs, &cnt, 2U, 100U) == 0, "dedup 100");
	CHECK(hmos_binder_ref_pairs_add(pairs, &cnt, 2U, 200U) == 0, "add 200");
	CHECK(hmos_binder_ref_pairs_add(pairs, &cnt, 2U, 300U) == -ENOSPC, "cap overflow rejected");
	CHECK(cnt == 2U && pairs[0].pid == 100U && pairs[0].count == 2U, "pair agg count == 2");
	CHECK(pairs[1].pid == 200U && pairs[1].count == 1U, "pair[1] count == 1");
}

static void test_reclaim_mm_and_dma_reclaim(void)
{
	struct dijun_reclaim_mm_state rm;
	struct dijun_mem_ledger_sample s;
	struct dijun_dma_reclaim_state ds;
	char buf[1024];
	u32 id = 99U;
	s32 pid = -1;
	u64 pages = 0ULL;
	size_t n;

	/* Exact /dev/dma_reclaim ABI codes */
	CHECK(sizeof(struct dijun_membuf_usage_req) == 24U, "membuf_usage_req 24B");
	CHECK(sizeof(struct dijun_dma_reclaim_req) == 24U, "dma_reclaim_req 24B");
	CHECK(DIJUN_DMA_RECLAIM_IOC_INIT_ESWAP == 0x40046401U, "dma 0x6401");
	CHECK(DIJUN_DMA_RECLAIM_IOC_SWAPOUT == 0xc0046404U, "dma 0x6404");
	CHECK(DIJUN_DMA_RECLAIM_IOC_SWAPIN == 0xc0046405U, "dma 0x6405");
	CHECK(DIJUN_DMA_RECLAIM_IOC_CLEAR == 0xc0046406U, "dma 0x6406");
	CHECK(DIJUN_DMA_RECLAIM_IOC_CODEC_SWAPOUT == 0xc0046407U, "dma 0x6407");
	CHECK(DIJUN_DMA_RECLAIM_IOC_SWAPIN_BY_FD == 0xc0046408U, "dma 0x6408");
	CHECK(DIJUN_DMA_RECLAIM_IOC_DEINIT_ESWAP == 0xc0046409U, "dma 0x6409 deinit");
	CHECK(DIJUN_DMA_RECLAIM_IOC_INIT_SWITCH == 0xc0046409U, "dma 0x6409 alias");
	CHECK(DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH == 0x40046410U, "dma 0x6410");
	CHECK(DIJUN_DMA_RECLAIM_IOC_DIFF_RECLAIM == 0x40046411U, "dma 0x6411");
	CHECK(DIJUN_DMA_RECLAIM_IOC_CONSISTENCY_LVL == 0x40046412U, "dma 0x6412");

	/* reclaim_mm parser: positive, boundary, negative */
	CHECK(dijun_reclaim_mm_parse_cmd("0 128\n", &id, &pid, &pages) == 0 &&
	      id == 0U && pid == 0 && pages == 128ULL, "reclaim_mm id=0 pages=128");
	CHECK(dijun_reclaim_mm_parse_cmd("5 65536", &id, &pid, &pages) == 0 &&
	      id == 5U && pid == 0 && pages == 65536ULL, "reclaim_mm max boundary");
	CHECK(dijun_reclaim_mm_parse_cmd("pid 4321 64\n", &id, &pid, &pages) == 0 &&
	      id == 0U && pid == 4321 && pages == 64ULL, "reclaim_mm pid mode");
	CHECK(dijun_reclaim_mm_parse_cmd("", &id, &pid, &pages) == -EINVAL, "empty rejected");
	CHECK(dijun_reclaim_mm_parse_cmd("6 10", &id, &pid, &pages) == -EINVAL, "id>=6 rejected");
	CHECK(dijun_reclaim_mm_parse_cmd("-1 10", &id, &pid, &pages) == -EINVAL, "neg id rejected");
	CHECK(dijun_reclaim_mm_parse_cmd("0 0", &id, &pid, &pages) == -EINVAL, "pages==0 rejected");
	CHECK(dijun_reclaim_mm_parse_cmd("0 65537", &id, &pid, &pages) == -EINVAL, "pages>max rejected");
	CHECK(dijun_reclaim_mm_parse_cmd("0 10 extra", &id, &pid, &pages) == -EINVAL, "trailing garbage");
	CHECK(dijun_reclaim_mm_parse_cmd("pid 0 10", &id, &pid, &pages) == -EINVAL, "pid 0 rejected");
	CHECK(dijun_reclaim_mm_parse_cmd("pid -5 10", &id, &pid, &pages) == -EINVAL, "neg pid rejected");

	/* reclaim_mm format: idle + reclaimed */
	memset(&s, 0, sizeof(s));
	s.slab_reclaim_kb = 4096ULL;
	s.mem_total_kb = 1000000ULL;
	s.mem_avail_kb = 500000ULL;
	dijun_reclaim_mm_init(&rm);
	n = dijun_reclaim_mm_format(&rm, &s, buf, sizeof(buf));
	CHECK(n > 0U && strstr(buf, "echo $id $pages > /proc/sys/vm/reclaim_mm") != NULL,
	      "idle format header");
	CHECK(strstr(buf, "nid=0, id=0, name=slab_reclaim") != NULL &&
	      strstr(buf, "query=4096") != NULL, "idle module line");

	rm.last_id = 0U;
	rm.target_pages = 100ULL;
	rm.reclaimed_pages = 40ULL;
	rm.total_us = 1010ULL;
	n = dijun_reclaim_mm_format(&rm, &s, buf, sizeof(buf));
	CHECK(n > 0U && strstr(buf, "Reclaimed module: slab_reclaim") != NULL &&
	      strstr(buf, "Per-Page Time(us):25.25") != NULL, "reclaimed format & ratio");

	/* dma_reclaim pressure level & auth */
	dijun_dma_reclaim_init(&ds);
	CHECK(dijun_dma_reclaim_pressure_level(0ULL, 0ULL) == 0U, "zero total safe");
	CHECK(dijun_dma_reclaim_pressure_level(1000ULL, 500ULL) == 0U, "50% avail -> low");
	CHECK(dijun_dma_reclaim_pressure_level(1000ULL, 100ULL) == 1U, "10% avail -> medium");
	CHECK(dijun_dma_reclaim_pressure_level(1000ULL, 50ULL) == 2U, "5% avail -> critical");
	CHECK(dijun_dma_reclaim_global_allowed(0U, false), "root dma allowed");
	CHECK(dijun_dma_reclaim_global_allowed(1111U, false), "memmgr dma allowed");
	CHECK(dijun_dma_reclaim_global_allowed(2000U, true), "CAP_SYS_ADMIN dma allowed");
	CHECK(!dijun_dma_reclaim_global_allowed(2000U, false), "shell dma denied");
	CHECK(!dijun_dma_reclaim_global_allowed(1201U, false), "hiview dma denied");

	/* P1-5: _IOC_SIZE copy bound, cross-PID auth (-EPERM), and strict scalar checks */
	CHECK(dijun_dma_reclaim_copy_len_valid(DIJUN_DMA_RECLAIM_IOC_SWAPOUT, sizeof(s32)),
	      "dma SWAPOUT 4B copy matches _IOC_SIZE");
	CHECK(dijun_dma_reclaim_copy_len_valid(DIJUN_DMA_RECLAIM_IOC_SWAPIN_BY_FD, sizeof(s32)),
	      "dma SWAPIN_BY_FD 4B copy matches _IOC_SIZE");
	CHECK(!dijun_dma_reclaim_copy_len_valid(DIJUN_DMA_RECLAIM_IOC_SWAPOUT,
						sizeof(struct dijun_dma_reclaim_req)),
	      "dma SWAPOUT rejects 24B over-copy (> _IOC_SIZE=4)");
	CHECK(!dijun_dma_reclaim_copy_len_valid(DIJUN_DMA_RECLAIM_IOC_CLEAR, 0U),
	      "dma CLEAR rejects zero copy len");

	CHECK(dijun_dma_reclaim_pid_allowed(20020100U, false, 500, 500, 20020100U),
	      "dma pid allowed for own tgid");
	CHECK(dijun_dma_reclaim_pid_allowed(20020100U, false, 500, 501, 20020100U),
	      "dma pid allowed for same euid");
	CHECK(!dijun_dma_reclaim_pid_allowed(20020100U, false, 500, 600, 20020200U),
	      "dma cross-PID unprivileged denied (-EPERM)");
	CHECK(dijun_dma_reclaim_pid_allowed(1111U, false, 100, 600, 20020200U),
	      "dma cross-PID allowed for memmgr");
	CHECK(dijun_dma_reclaim_pid_allowed(2000U, true, 100, 600, 20020200U),
	      "dma cross-PID allowed for CAP_SYS_ADMIN");

	CHECK(dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_INIT_ESWAP, 4096UL) == 0,
	      "dma INIT_ESWAP scalar valid");
	CHECK(dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_DEINIT_ESWAP, 0UL) == 0,
	      "dma DEINIT_ESWAP valid");
	CHECK(dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH, 0UL) == 0 &&
	      dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH, 1UL) == 0,
	      "dma RESUME_BATCH 0/1 valid");
	CHECK(dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH, 2UL) == -EINVAL &&
	      dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_RESUME_BATCH,
						(unsigned long)(uintptr_t)&ds) == -EINVAL,
	      "dma RESUME_BATCH rejects >1 and user pointer");
	CHECK(dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_DIFF_RECLAIM, 0UL) == 0 &&
	      dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_DIFF_RECLAIM, 1UL) == 0 &&
	      dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_DIFF_RECLAIM,
						(unsigned long)(uintptr_t)&ds) == -EINVAL,
	      "dma DIFF_RECLAIM strict 0/1 scalar");
	CHECK(dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_CONSISTENCY_LVL, 3UL) == 0 &&
	      dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_CONSISTENCY_LVL, 4UL) == -EINVAL &&
	      dijun_dma_reclaim_validate_scalar(DIJUN_DMA_RECLAIM_IOC_CONSISTENCY_LVL,
						(unsigned long)(uintptr_t)&ds) == -EINVAL,
	      "dma CONSISTENCY_LVL rejects >3 and user pointer");
}

static void test_hungtask_and_dubai(void)
{
	char clean[DIJUN_HGUARD_USER_LIST_MAX];
	char embedded_nul[] = { 'o', 'n', '\0', 'x' };
	char bad_ctrl[] = { 'o', 'n', '\x07', 'x' };
	char big[DIJUN_HGUARD_USER_LIST_MAX + 4U];
	struct dijun_dubai_sample s;
	char out[512];
	size_t n;

	/* hungtask/userlist & hguard/user_list shared validator */
	CHECK(dijun_hguard_validate_userlist("on,appspawn\n", 12U, clean, sizeof(clean)) == 0 &&
	      strcmp(clean, "on,appspawn") == 0, "valid userlist strip LF");
	CHECK(dijun_hguard_validate_userlist("", 0U, clean, sizeof(clean)) == 0 &&
	      clean[0] == '\0', "empty clear userlist");
	CHECK(dijun_hguard_validate_userlist(embedded_nul, sizeof(embedded_nul),
					     clean, sizeof(clean)) == -EINVAL, "embedded NUL rejected");
	CHECK(dijun_hguard_validate_userlist(bad_ctrl, sizeof(bad_ctrl),
					     clean, sizeof(clean)) == -EINVAL, "control char rejected");
	memset(big, 'a', sizeof(big));
	CHECK(dijun_hguard_validate_userlist(big, DIJUN_HGUARD_USER_LIST_MAX,
					     clean, sizeof(clean)) == -EINVAL, "oversize rejected");

	/* /dev/dubai ABI, permissions & formatting */
	CHECK(sizeof(struct dijun_dubai_cpu_inst_entry) == 12U, "dubai cpu entry 12B");
	CHECK(sizeof(struct dijun_dubai_battery_req) == 32U, "dubai battery req 32B");
	CHECK(DUBAI_IOC_CPU_TOTAL_INST == 0x80080106U, "dubai 0x106");
	CHECK(_IOC_SIZE(DUBAI_IOC_CPU_TOTAL_INST) == 8U, "dubai 0x106 _IOC_SIZE == 8");
	/* P0-1 regression: 8B caller buffer + 88B canary must get -EOPNOTSUPP with 0B written */
	{
		u8 caller_and_guard[96];
		size_t copy_bytes = 999U;
		size_t i;
		bool untouched = true;

		memset(caller_and_guard, 0xa5, sizeof(caller_and_guard));
		CHECK(dijun_dubai_cpu_cmd_dispatch_policy(DUBAI_IOC_CPU_TOTAL_INST, &copy_bytes) == -EOPNOTSUPP &&
		      copy_bytes == 0U,
		      "dubai CPU_TOTAL_INST returns -EOPNOTSUPP with zero bytes written");
		for (i = 0U; i < sizeof(caller_and_guard); i++) {
			if (caller_and_guard[i] != 0xa5U) {
				untouched = false;
				break;
			}
		}
		CHECK(untouched, "dubai CPU_TOTAL_INST leaves 8B buffer + guard intact");
		CHECK(dijun_dubai_cpu_cmd_dispatch_policy(DUBAI_IOC_CPU_GET_ENABLE, &copy_bytes) == 0 &&
		      copy_bytes == _IOC_SIZE(DUBAI_IOC_CPU_GET_ENABLE),
		      "dubai GET_ENABLE copy matches _IOC_SIZE");
		CHECK(dijun_dubai_cpu_cmd_dispatch_policy(DUBAI_IOC_CPU_TOTAL_LOAD, &copy_bytes) == 0 &&
		      copy_bytes == _IOC_SIZE(DUBAI_IOC_CPU_TOTAL_LOAD),
		      "dubai TOTAL_LOAD copy matches _IOC_SIZE");
		CHECK(dijun_dubai_cpu_cmd_dispatch_policy(DUBAI_IOC_CPU_DECOMPOSED_UPDATE, &copy_bytes) == -EOPNOTSUPP &&
		      copy_bytes == _IOC_SIZE(DUBAI_IOC_CPU_DECOMPOSED_UPDATE),
		      "dubai DECOMPOSED_UPDATE copy matches _IOC_SIZE");
		CHECK(dijun_dubai_cpu_cmd_dispatch_policy(0x800801ffU, &copy_bytes) == -EINVAL &&
		      copy_bytes == 0U,
		      "dubai unknown cpu cmd returns -EINVAL");
	}
	CHECK(DUBAI_IOC_CPU_TOTAL_LOAD == 0x80080107U, "dubai 0x107");
	CHECK(DUBAI_IOC_BATTERY_PROP == 0xc0200401U, "dubai 0x401");
	CHECK(DUBAI_IOC_SR_WS_LASTING_NAME == 0x40080601U, "dubai 0x601");
	CHECK(DUBAI_IOC_MEM_RECLAIM == 0x80080b02U, "dubai 0xb02");
	CHECK(dijun_dubai_ioc_type(DUBAI_IOC_CPU_TOTAL_LOAD) == 0x01U, "dubai ioc type cpu");
	CHECK(dijun_dubai_ioc_type(DUBAI_IOC_MEM_RECLAIM) == 0x0bU, "dubai ioc type mem");
	CHECK(dijun_dubai_decomposed_size_valid(52U), "decomposed 52 valid");
	CHECK(dijun_dubai_decomposed_size_valid(520U), "decomposed 520 valid");
	CHECK(!dijun_dubai_decomposed_size_valid(0U), "decomposed 0 invalid");
	CHECK(!dijun_dubai_decomposed_size_valid(53U), "decomposed unaligned invalid");
	CHECK(!dijun_dubai_decomposed_size_valid(572U), "decomposed >520 invalid");

	CHECK(dijun_dubai_access_allowed(0U, 0U, false, false), "dubai root ok");
	CHECK(dijun_dubai_access_allowed(1201U, 1201U, false, false), "dubai hiview uid ok");
	CHECK(dijun_dubai_access_allowed(9999U, 1201U, false, false), "dubai hiview gid ok");
	CHECK(dijun_dubai_access_allowed(2000U, 2000U, true, false), "dubai CAP_SYS_ADMIN ok");
	CHECK(dijun_dubai_access_allowed(2000U, 2000U, false, true), "dubai CAP_SYSLOG ok");
	CHECK(!dijun_dubai_access_allowed(2000U, 2000U, false, false), "dubai shell denied");
	CHECK(!dijun_dubai_access_allowed(20020051U, 20020051U, false, false), "dubai app denied");

	memset(&s, 0, sizeof(s));
	s.online_cpus = 8U;
	s.possible_cpus = 10U;
	s.total_cpu_busy_ns = 123456ULL;
	s.wakeup_total = 42U;
	s.wakeup_active = 3U;
	s.battery_present = 1U;
	s.battery_capacity = 88;
	n = dijun_dubai_format_summary(&s, out, sizeof(out));
	CHECK(n > 0U && strstr(out, "mode=readonly") != NULL &&
	      strstr(out, "hw_reg_access=disabled") != NULL &&
	      strstr(out, "online_cpus=8") != NULL &&
	      strstr(out, "battery_capacity=88") != NULL, "dubai summary format");
	CHECK(dijun_dubai_format_summary(&s, out, 0U) == 0U, "zero cap safe");
}

int main(void)
{
	test_hmbinder_ext();
	test_reclaim_mm_and_dma_reclaim();
	test_hungtask_and_dubai();
	printf("HMK1130-K3 host tests: pass=%d fail=%d\n", g_pass, g_fail);
	return (g_fail == 0) ? 0 : 1;
}
