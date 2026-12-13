/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host 3-mode (Normal / ASan+UBSan+LSan / TSan) unit test suite for
 * 20-hmos/0005-time-support-hmos-clock-poweroff-alarm-12.patch.
 *
 * Build against patched fs/timerfd_poweroff_alarm_core.h:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I<patched_fs_dir> \
 *      tests/test_dijun_poweroff_alarm.c -o test_dijun_poweroff_alarm
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "timerfd_poweroff_alarm_core.h"

struct mock_rtc_hw {
	pthread_mutex_t hw_lock;
	bool probed;
	s64 now_sec;
	bool aie_enabled;
	s64 alarm_sec;
	bool pmic_poweroff_en;
	int inject_set_err;
	int inject_irq_err;
	int open_balance;
	int set_hw_calls;
	int irq_disable_calls;
};

static void *mock_rtc_open(void *ctx)
{
	struct mock_rtc_hw *hw = ctx;
	void *ret = NULL;

	pthread_mutex_lock(&hw->hw_lock);
	if (hw->probed) {
		hw->open_balance++;
		ret = hw;
	}
	pthread_mutex_unlock(&hw->hw_lock);
	return ret;
}

static void mock_rtc_close(void *ctx, void *rtc)
{
	struct mock_rtc_hw *hw = ctx;

	assert(rtc == hw);
	pthread_mutex_lock(&hw->hw_lock);
	hw->open_balance--;
	assert(hw->open_balance >= 0);
	pthread_mutex_unlock(&hw->hw_lock);
}

static int mock_rtc_read_time(void *ctx, void *rtc, s64 *out_sec)
{
	struct mock_rtc_hw *hw = ctx;

	assert(rtc == hw);
	pthread_mutex_lock(&hw->hw_lock);
	*out_sec = hw->now_sec;
	pthread_mutex_unlock(&hw->hw_lock);
	return 0;
}

static int mock_rtc_set_alarm(void *ctx, void *rtc, bool enable, s64 target_sec)
{
	struct mock_rtc_hw *hw = ctx;
	int err = 0;

	assert(rtc == hw);
	pthread_mutex_lock(&hw->hw_lock);
	hw->set_hw_calls++;
	if (!hw->probed) {
		err = -ENODEV;
	} else if (hw->inject_set_err != 0) {
		err = hw->inject_set_err;
		hw->inject_set_err = 0;
	} else if (enable) {
		/* Mirror Linux drivers/rtc/interface.c: past time -> -ETIME */
		if (target_sec <= hw->now_sec) {
			hw->aie_enabled = false;
			hw->pmic_poweroff_en = false;
			err = 0;
		} else if (target_sec > 4102444799LL) {
			err = -ERANGE;
		} else {
			/* Mirror dw_apb_rtc.ko::dw_rtc_set_alarm */
			hw->aie_enabled = true;
			hw->alarm_sec = target_sec;
			hw->pmic_poweroff_en = true;
		}
	} else {
		/* Mirror rtc_set_alarm(enabled=0) -> removes aie_timer */
		assert(target_sec >= 0);
		if (hw->aie_enabled) {
			hw->aie_enabled = false;
			hw->pmic_poweroff_en = false;
		}
		hw->alarm_sec = target_sec;
	}
	pthread_mutex_unlock(&hw->hw_lock);
	return err;
}

static int mock_rtc_irq_disable(void *ctx, void *rtc)
{
	struct mock_rtc_hw *hw = ctx;
	int err = 0;

	assert(rtc == hw);
	pthread_mutex_lock(&hw->hw_lock);
	hw->irq_disable_calls++;
	if (!hw->probed) {
		err = -ENODEV;
	} else if (hw->inject_irq_err != 0) {
		err = hw->inject_irq_err;
		hw->inject_irq_err = 0;
	} else {
		/* Mirror dw_rtc_alarm_irq_enable(0) -> pmic_rtc_poweroffalarm_enable(0) */
		hw->aie_enabled = false;
		hw->pmic_poweroff_en = false;
	}
	pthread_mutex_unlock(&hw->hw_lock);
	return err;
}

static const struct timerfd_poa_rtc_ops k_mock_ops = {
	.open = mock_rtc_open,
	.close = mock_rtc_close,
	.read_time_sec = mock_rtc_read_time,
	.set_alarm = mock_rtc_set_alarm,
	.alarm_irq_disable = mock_rtc_irq_disable,
};

struct mock_timerfd_sys {
	pthread_mutex_t poa_mutex;
	struct timerfd_poa_state st;
	struct mock_rtc_hw hw;
};

static void sys_init(struct mock_timerfd_sys *sys, bool rtc_probed, s64 now_sec)
{
	memset(sys, 0, sizeof(*sys));
	pthread_mutex_init(&sys->poa_mutex, NULL);
	pthread_mutex_init(&sys->hw.hw_lock, NULL);
	timerfd_poa_state_init(&sys->st);
	sys->hw.probed = rtc_probed;
	sys->hw.now_sec = now_sec;
}

static void sys_destroy(struct mock_timerfd_sys *sys)
{
	assert(sys->hw.open_balance == 0);
	pthread_mutex_destroy(&sys->hw.hw_lock);
	pthread_mutex_destroy(&sys->poa_mutex);
}

/* Simulates ArmPowerOffTimer: timerfd_create(12) + settime + immediate close(fd) */
static int sim_arm_and_close(struct mock_timerfd_sys *sys, s64 tv_sec, s32 tv_nsec)
{
	bool is_clear = (tv_sec == 0 && tv_nsec == 0);
	int rc;

	pthread_mutex_lock(&sys->poa_mutex);
	rc = timerfd_poa_apply_locked(&sys->st, &k_mock_ops, &sys->hw,
				      is_clear, tv_sec, tv_nsec,
				      sys->hw.now_sec);
	pthread_mutex_unlock(&sys->poa_mutex);
	/* timerfd_release() MUST NOT touch rtc0 or poweroff_alarm_state! */
	return rc;
}

static int sim_deferred_replay(struct mock_timerfd_sys *sys)
{
	int rc;

	pthread_mutex_lock(&sys->poa_mutex);
	rc = timerfd_poa_sync_locked(&sys->st, &k_mock_ops, &sys->hw,
				     sys->hw.now_sec, true);
	pthread_mutex_unlock(&sys->poa_mutex);
	return rc;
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
	return cnt;
}

static void test_arm_close_overwrite_and_clear(void)
{
	struct mock_timerfd_sys sys;
	const s64 T0 = 1796515000LL;

	sys_init(&sys, true, T0);

	/* 1. Arm +300s and immediately close fd -> HW RTC must remain armed */
	assert(sim_arm_and_close(&sys, T0 + 300, 0) == 0);
	assert(sys.hw.aie_enabled);
	assert(sys.hw.pmic_poweroff_en);
	assert(sys.hw.alarm_sec == T0 + 300);
	assert(!sys.st.pending);

	/* 2. Overwrite earlier (+120s) + immediate close */
	assert(sim_arm_and_close(&sys, T0 + 120, 0) == 0);
	assert(sys.hw.aie_enabled && sys.hw.pmic_poweroff_en);
	assert(sys.hw.alarm_sec == T0 + 120);

	/* 3. Overwrite later (+900s) + immediate close */
	assert(sim_arm_and_close(&sys, T0 + 900, 0) == 0);
	assert(sys.hw.aie_enabled && sys.hw.pmic_poweroff_en);
	assert(sys.hw.alarm_sec == T0 + 900);

	/* 4. Sub-second boundary: tv_sec == rtc_now && tv_nsec > 0 -> bumps +1s */
	assert(sim_arm_and_close(&sys, T0, 500000000) == 0);
	assert(sys.hw.aie_enabled && sys.hw.pmic_poweroff_en);
	assert(sys.hw.alarm_sec == T0 + 1);

	/* 5. Explicit clear (tv_sec==0 && tv_nsec==0) disables both aie & PMIC bit */
	assert(sim_arm_and_close(&sys, 0, 0) == 0);
	assert(!sys.hw.aie_enabled);
	assert(!sys.hw.pmic_poweroff_en);
	assert(!sys.st.armed);
	assert(!sys.st.pending);

	/* 6. Stale cold-boot PMIC bit (aie_enabled=false, pmic_poweroff_en=true) cleared */
	sys.hw.pmic_poweroff_en = true;
	assert(sim_arm_and_close(&sys, 0, 0) == 0);
	assert(!sys.hw.pmic_poweroff_en);

	sys_destroy(&sys);
}

static void test_rtc0_absent_defer_and_stale_replay_guard(void)
{
	struct mock_timerfd_sys sys;
	const s64 T0 = 1796515000LL;

	sys_init(&sys, false, T0);

	/* rtc0 not probed yet -> safe degrade (-ENODEV), pending=true */
	assert(sim_arm_and_close(&sys, T0 + 600, 0) == -ENODEV);
	assert(sys.st.armed && sys.st.pending);
	assert(sys.st.defer_count == 1ULL);
	assert(!sys.hw.aie_enabled);

	/* Late rtc0 probe triggers deferred replay -> HW RTC programmed */
	sys.hw.probed = true;
	assert(sim_deferred_replay(&sys) == 0);
	assert(!sys.st.pending);
	assert(sys.st.replay_count == 1ULL);
	assert(sys.hw.aie_enabled && sys.hw.pmic_poweroff_en);
	assert(sys.hw.alarm_sec == T0 + 600);

	/* Stale replay guard: defer set(T1), then rtc0 comes up and clear(0) wins */
	sys.hw.probed = false;
	assert(sim_arm_and_close(&sys, T0 + 1200, 0) == -ENODEV);
	assert(sys.st.pending && sys.st.armed);

	sys.hw.probed = true;
	assert(sim_arm_and_close(&sys, 0, 0) == 0);
	assert(!sys.st.pending && !sys.st.armed);
	assert(!sys.hw.aie_enabled && !sys.hw.pmic_poweroff_en);

	/* Stale replay work must be a no-op and MUST NOT resurrect T0+1200 */
	int calls_before = sys.hw.set_hw_calls;
	assert(sim_deferred_replay(&sys) == 0);
	assert(sys.hw.set_hw_calls == calls_before);
	assert(!sys.hw.aie_enabled && !sys.hw.pmic_poweroff_en);

	/* Transient -EINTR & -ENODEV from ops -> close still called, pending=true */
	sys.hw.inject_set_err = -EINTR;
	assert(sim_arm_and_close(&sys, T0 + 400, 0) == -EINTR);
	assert(sys.hw.open_balance == 0);
	assert(sys.st.pending);
	assert(sim_deferred_replay(&sys) == 0);
	assert(!sys.st.pending && sys.hw.alarm_sec == T0 + 400);

	/* Out-of-range year -> -ERANGE, error_count++, rolls back to prior T0+400 */
	assert(sim_arm_and_close(&sys, 9999999999LL, 0) == -ERANGE);
	assert(sys.hw.open_balance == 0);
	assert(!sys.st.pending);
	assert(sys.st.armed && sys.st.target_sec == T0 + 400);
	assert(sys.hw.aie_enabled && sys.hw.alarm_sec == T0 + 400);
	assert(sys.st.error_count == 1ULL);

	/* alarm_irq_disable() HW error (-EIO) on clear MUST NOT be swallowed */
	sys.hw.inject_irq_err = -EIO;
	assert(sim_arm_and_close(&sys, 0, 0) == -EIO);
	assert(sys.hw.open_balance == 0);
	assert(!sys.st.pending && !sys.st.armed);
	assert(sys.st.error_count == 2ULL);

	/* rtc0 remove_dev while armed marks pending=true -> add_dev replays alarm */
	assert(sim_arm_and_close(&sys, T0 + 900, 0) == 0);
	assert(sys.st.armed && !sys.st.pending && sys.hw.alarm_sec == T0 + 900);
	sys.hw.probed = false;
	sys.hw.aie_enabled = false;
	sys.hw.pmic_poweroff_en = false;
	pthread_mutex_lock(&sys.poa_mutex);
	timerfd_poa_on_rtc_removed_locked(&sys.st);
	pthread_mutex_unlock(&sys.poa_mutex);
	assert(sys.st.armed && sys.st.pending);
	sys.hw.probed = true;
	assert(sim_deferred_replay(&sys) == 0);
	assert(!sys.st.pending && sys.hw.aie_enabled && sys.hw.pmic_poweroff_en);
	assert(sys.hw.alarm_sec == T0 + 900);

	/* rtc0 remove_dev while unarmed MUST NOT trigger spurious replay */
	assert(sim_arm_and_close(&sys, 0, 0) == 0);
	assert(!sys.st.armed && !sys.st.pending);
	pthread_mutex_lock(&sys.poa_mutex);
	timerfd_poa_on_rtc_removed_locked(&sys.st);
	pthread_mutex_unlock(&sys.poa_mutex);
	assert(!sys.st.pending);
	int calls_unarmed = sys.hw.set_hw_calls;
	assert(sim_deferred_replay(&sys) == 0);
	assert(sys.hw.set_hw_calls == calls_unarmed);

	/* rtc0 remove_dev while armed -> clear(0,0) while absent -> rebind stays cleared */
	assert(sim_arm_and_close(&sys, T0 + 1500, 0) == 0);
	sys.hw.probed = false;
	pthread_mutex_lock(&sys.poa_mutex);
	timerfd_poa_on_rtc_removed_locked(&sys.st);
	pthread_mutex_unlock(&sys.poa_mutex);
	assert(sim_arm_and_close(&sys, 0, 0) == -ENODEV);
	assert(!sys.st.armed && sys.st.pending);
	sys.hw.probed = true;
	assert(sim_deferred_replay(&sys) == 0);
	assert(!sys.st.pending && !sys.hw.aie_enabled && !sys.hw.pmic_poweroff_en);

	sys_destroy(&sys);
}

struct poa_stress_arg {
	struct mock_timerfd_sys *sys;
	pthread_barrier_t *barrier;
	int tid;
	s64 base_sec;
	atomic_int *in_flight;
	atomic_int *max_overlap;
};

static void *poa_stress_worker(void *p)
{
	struct poa_stress_arg *a = p;
	uint32_t rng = 0x9e3779b9U ^ (uint32_t)(a->tid * 7919U);
	int i;

	pthread_barrier_wait(a->barrier);
	for (i = 0; i < 12000; i++) {
		int cur = atomic_fetch_add(a->in_flight, 1) + 1;
		int prev = atomic_load(a->max_overlap);

		while (cur > prev &&
		       !atomic_compare_exchange_weak(a->max_overlap, &prev, cur))
			;

		rng ^= rng << 13;
		rng ^= rng >> 17;
		rng ^= rng << 5;

		unsigned int op = rng & 7U;
		if (op < 4U) {
			s64 delta = (s64)(60 + (rng % 3600U));
			(void)sim_arm_and_close(a->sys, a->base_sec + delta, 0);
		} else if (op < 6U) {
			(void)sim_arm_and_close(a->sys, 0, 0);
		} else if (op == 6U) {
			(void)sim_deferred_replay(a->sys);
		} else {
			pthread_mutex_lock(&a->sys->hw.hw_lock);
			a->sys->hw.probed = ((rng >> 4) & 1U) != 0U;
			pthread_mutex_unlock(&a->sys->hw.hw_lock);
		}

		atomic_fetch_sub(a->in_flight, 1);
	}
	return NULL;
}

static void test_tsan_concurrent_mutex(void)
{
	enum { NTHREADS = 8 };
	struct mock_timerfd_sys sys;
	pthread_t th[NTHREADS];
	pthread_barrier_t barrier;
	struct poa_stress_arg args[NTHREADS];
	atomic_int in_flight = 0;
	atomic_int max_overlap = 0;
	const s64 T0 = 1796515000LL;
	int i;

	sys_init(&sys, true, T0);
	assert(pthread_barrier_init(&barrier, NULL, NTHREADS) == 0);
	for (i = 0; i < NTHREADS; i++) {
		args[i].sys = &sys;
		args[i].barrier = &barrier;
		args[i].tid = i;
		args[i].base_sec = T0;
		args[i].in_flight = &in_flight;
		args[i].max_overlap = &max_overlap;
		assert(pthread_create(&th[i], NULL, poa_stress_worker, &args[i]) == 0);
	}
	for (i = 0; i < NTHREADS; i++)
		assert(pthread_join(th[i], NULL) == 0);
	pthread_barrier_destroy(&barrier);

	/* Stabilize rtc0 online and verify deterministic final set + clear */
	sys.hw.probed = true;
	assert(sim_deferred_replay(&sys) == 0);
	assert(sim_arm_and_close(&sys, T0 + 777, 0) == 0);
	assert(sys.hw.aie_enabled && sys.hw.alarm_sec == T0 + 777);
	assert(sim_arm_and_close(&sys, 0, 0) == 0);
	assert(!sys.hw.aie_enabled && !sys.hw.pmic_poweroff_en);
	assert(atomic_load(&max_overlap) >= 2);

	sys_destroy(&sys);
}

int main(void)
{
	int fd_before = count_open_fds();

	test_arm_close_overwrite_and_clear();
	test_rtc0_absent_defer_and_stale_replay_guard();
	test_tsan_concurrent_mutex();

	int fd_after = count_open_fds();
	int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;

	assert(fd_delta == 0);
	printf("ALL_DIJUN_POWEROFF_ALARM_TESTS_PASS fail=0 fd_delta=%d\n",
	       fd_delta);
	return 0;
}
