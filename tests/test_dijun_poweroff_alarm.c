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
#include <sched.h>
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
	int inject_enable_err;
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
	} else if (enable && hw->inject_enable_err != 0) {
		err = hw->inject_enable_err;
		hw->inject_enable_err = 0;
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

static void assert_sw_hw_coherent(struct mock_timerfd_sys *sys)
{
	pthread_mutex_lock(&sys->poa_mutex);
	pthread_mutex_lock(&sys->hw.hw_lock);
	if (sys->hw.probed && !sys->st.pending && !sys->st.hw_desync) {
		assert(sys->st.armed == sys->hw.aie_enabled);
		if (sys->st.armed) {
			s64 exp_sec = sys->st.target_sec;

			if (sys->st.target_nsec > 0 && exp_sec == sys->hw.now_sec &&
			    exp_sec < TIMERFD_POA_S64_MAX)
				exp_sec++;
			assert(sys->hw.pmic_poweroff_en);
			assert(sys->hw.alarm_sec == exp_sec);
		} else {
			assert(!sys->hw.aie_enabled);
			assert(!sys->hw.pmic_poweroff_en);
		}
	} else if (sys->st.hw_desync) {
		/* Explicit desync MUST NEVER falsely claim armed while HW is unarmed */
		if (!sys->hw.aie_enabled)
			assert(!sys->st.armed);
	}
	pthread_mutex_unlock(&sys->hw.hw_lock);
	pthread_mutex_unlock(&sys->poa_mutex);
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

	/* alarm_irq_disable() HW error (-EIO) on clear MUST compensate HW back to T0+400 */
	sys.hw.inject_irq_err = -EIO;
	assert(sim_arm_and_close(&sys, 0, 0) == -EIO);
	assert(sys.hw.open_balance == 0);
	assert(!sys.st.pending && !sys.st.hw_desync && sys.st.armed && sys.st.target_sec == T0 + 400);
	assert(sys.hw.aie_enabled && sys.hw.pmic_poweroff_en && sys.hw.alarm_sec == T0 + 400);
	assert(sys.st.comp_ok_count == 1ULL && sys.st.comp_fail_count == 0ULL);
	assert(sys.st.error_count == 2ULL);
	assert_sw_hw_coherent(&sys);
	/* Retry clear after PMIC bus recovers -> succeeds and clears armed state */
	assert(sim_arm_and_close(&sys, 0, 0) == 0);
	assert(!sys.st.pending && !sys.st.armed);
	assert(!sys.hw.aie_enabled && !sys.hw.pmic_poweroff_en);
	assert_sw_hw_coherent(&sys);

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

/*
 * Per-fd context mirroring struct timerfd_ctx::poa_settime_mutex + wqh.lock
 * in patched fs/timerfd.c (P1-07 R2/R3): serializes RTC commit + timerfd_setup()
 * + rollback + double-fault timerfd_disarm_ctx() on the same fd.
 */
struct mock_timerfd_fd {
	pthread_mutex_t poa_settime_mutex;
	pthread_mutex_t wqh_lock;
	bool sw_armed;
	s64 sw_target_sec;
	bool hrtimer_active;
	s64 readable_remaining_sec;
};

static void mock_fd_init(struct mock_timerfd_fd *fd)
{
	memset(fd, 0, sizeof(*fd));
	pthread_mutex_init(&fd->poa_settime_mutex, NULL);
	pthread_mutex_init(&fd->wqh_lock, NULL);
}

static void mock_fd_destroy(struct mock_timerfd_fd *fd)
{
	pthread_mutex_destroy(&fd->wqh_lock);
	pthread_mutex_destroy(&fd->poa_settime_mutex);
}

static void mock_timerfd_disarm_ctx(struct mock_timerfd_fd *fd)
{
	pthread_mutex_lock(&fd->wqh_lock);
	fd->sw_armed = false;
	fd->sw_target_sec = 0;
	fd->hrtimer_active = false;
	fd->readable_remaining_sec = 0;
	pthread_mutex_unlock(&fd->wqh_lock);
}

static void assert_four_way_coherent(struct mock_timerfd_sys *sys,
				     struct mock_timerfd_fd *fd)
{
	assert_sw_hw_coherent(sys);
	pthread_mutex_lock(&fd->poa_settime_mutex);
	pthread_mutex_lock(&fd->wqh_lock);
	pthread_mutex_lock(&sys->poa_mutex);
	pthread_mutex_lock(&sys->hw.hw_lock);
	assert(fd->sw_armed == sys->st.armed);
	assert(fd->sw_target_sec == sys->st.target_sec);
	assert(fd->hrtimer_active == fd->sw_armed);
	if (!fd->sw_armed) {
		assert(fd->sw_target_sec == 0);
		assert(fd->readable_remaining_sec == 0);
	}
	if (sys->hw.probed && !sys->st.pending) {
		assert(fd->sw_armed == sys->hw.aie_enabled);
		assert(fd->sw_armed == sys->hw.pmic_poweroff_en);
		if (fd->sw_armed) {
			assert(sys->hw.alarm_sec == fd->sw_target_sec);
		}
	}
	pthread_mutex_unlock(&sys->hw.hw_lock);
	pthread_mutex_unlock(&sys->poa_mutex);
	pthread_mutex_unlock(&fd->wqh_lock);
	pthread_mutex_unlock(&fd->poa_settime_mutex);
}

static int sim_do_timerfd_settime_fd(struct mock_timerfd_sys *sys,
				     struct mock_timerfd_fd *fd,
				     s64 new_sec, s32 new_nsec,
				     int inject_setup_err,
				     bool yield_mid_commit)
{
	struct timerfd_poa_snapshot prev;
	u64 gen;
	bool is_clear = (new_sec == 0 && new_nsec == 0);
	bool hw_disarmed = false;
	int rc;

	pthread_mutex_lock(&fd->poa_settime_mutex);

	pthread_mutex_lock(&sys->poa_mutex);
	timerfd_poa_save_snapshot(&sys->st, &prev);
	rc = timerfd_poa_apply_ex_locked(&sys->st, &k_mock_ops, &sys->hw,
					 is_clear, new_sec, new_nsec,
					 sys->hw.now_sec, &hw_disarmed);
	gen = sys->st.generation;
	pthread_mutex_unlock(&sys->poa_mutex);

	if (rc < 0 && !timerfd_poa_is_transient_err(rc)) {
		if (hw_disarmed)
			mock_timerfd_disarm_ctx(fd);
		pthread_mutex_unlock(&fd->poa_settime_mutex);
		return rc;
	}

	if (yield_mid_commit)
		sched_yield();

	pthread_mutex_lock(&fd->wqh_lock);
	if (inject_setup_err != 0) {
		bool rb_hw_disarmed = false;

		pthread_mutex_unlock(&fd->wqh_lock);
		pthread_mutex_lock(&sys->poa_mutex);
		(void)timerfd_poa_rollback_ex_locked(&sys->st, &k_mock_ops, &sys->hw,
						     &prev, gen, sys->hw.now_sec,
						     &rb_hw_disarmed);
		pthread_mutex_unlock(&sys->poa_mutex);
		if (rb_hw_disarmed)
			mock_timerfd_disarm_ctx(fd);
		pthread_mutex_unlock(&fd->poa_settime_mutex);
		return inject_setup_err;
	}
	fd->sw_armed = !is_clear;
	fd->sw_target_sec = is_clear ? 0 : new_sec;
	fd->hrtimer_active = !is_clear;
	fd->readable_remaining_sec = (!is_clear && new_sec > sys->hw.now_sec) ?
				     (new_sec - sys->hw.now_sec) : 0;
	pthread_mutex_unlock(&fd->wqh_lock);

	pthread_mutex_unlock(&fd->poa_settime_mutex);
	return 0;
}

static void test_p1_07_transient_vs_permanent_and_settime_coherence(void)
{
	struct mock_timerfd_sys sys;
	struct mock_timerfd_fd fd;
	const s64 T0 = 1796515000LL;
	const int transient_errs[] = { -ENODEV, -EINTR, -EAGAIN, -EPROBE_DEFER, -EBUSY };
	const int perm_errs[] = { -EIO, -EINVAL, -ERANGE, -EOPNOTSUPP };
	size_t i;

	sys_init(&sys, true, T0);
	mock_fd_init(&fd);

	/* 1. All 5 transient errors defer cleanly and replay without inflating error_count */
	for (i = 0; i < sizeof(transient_errs) / sizeof(transient_errs[0]); i++) {
		u64 defer_before = sys.st.defer_count;
		u64 err_before = sys.st.error_count;
		u64 replay_before = sys.st.replay_count;
		s64 tgt = T0 + 200 + (s64)(i * 60);

		sys.hw.inject_set_err = transient_errs[i];
		assert(sim_do_timerfd_settime_fd(&sys, &fd, tgt, 0, 0, false) == 0);
		assert(fd.sw_armed && fd.sw_target_sec == tgt);
		assert(sys.st.armed && sys.st.pending && sys.st.target_sec == tgt);
		assert(sys.st.defer_count == defer_before + 1ULL);
		assert(sys.st.error_count == err_before);
		assert(sim_deferred_replay(&sys) == 0);
		assert(!sys.st.pending && sys.st.replay_count == replay_before + 1ULL);
		assert_sw_hw_coherent(&sys);
	}

	/* Establish known committed baseline T0 + 1000 */
	assert(sim_do_timerfd_settime_fd(&sys, &fd, T0 + 1000, 0, 0, false) == 0);
	assert(fd.sw_armed && fd.sw_target_sec == T0 + 1000);
	assert_sw_hw_coherent(&sys);

	/* 2. Permanent arm failures propagate -errno and keep SW + HW coherent at T0 + 1000 */
	for (i = 0; i < sizeof(perm_errs) / sizeof(perm_errs[0]); i++) {
		u64 err_before = sys.st.error_count;

		sys.hw.inject_set_err = perm_errs[i];
		assert(sim_do_timerfd_settime_fd(&sys, &fd, T0 + 2000, 0, 0, false) == perm_errs[i]);
		assert(fd.sw_armed && fd.sw_target_sec == T0 + 1000);
		assert(sys.st.armed && !sys.st.pending && sys.st.target_sec == T0 + 1000);
		assert(sys.st.error_count == err_before + 1ULL);
		assert_sw_hw_coherent(&sys);
	}

	/* 3. Permanent clear failure (-EIO from set_alarm) skips irq_disable and keeps SW+HW coherent */
	{
		int irq_calls_before = sys.hw.irq_disable_calls;

		sys.hw.inject_set_err = -EIO;
		assert(sim_do_timerfd_settime_fd(&sys, &fd, 0, 0, 0, false) == -EIO);
		assert(sys.hw.irq_disable_calls == irq_calls_before);
		assert(fd.sw_armed && fd.sw_target_sec == T0 + 1000);
		assert(sys.st.armed && !sys.st.pending && sys.st.target_sec == T0 + 1000);
		assert_sw_hw_coherent(&sys);
	}

	/* 4a. Partial clear: set_alarm(false) ok, irq_disable -EIO -> HW compensation restores T0+1000 */
	{
		u64 comp_ok_before = sys.st.comp_ok_count;

		sys.hw.inject_irq_err = -EIO;
		assert(sim_do_timerfd_settime_fd(&sys, &fd, 0, 0, 0, false) == -EIO);
		assert(fd.sw_armed && fd.sw_target_sec == T0 + 1000 &&
		       fd.hrtimer_active && fd.readable_remaining_sec == 1000);
		assert(sys.st.armed && !sys.st.pending && !sys.st.hw_desync &&
		       sys.st.target_sec == T0 + 1000);
		assert(sys.st.comp_ok_count == comp_ok_before + 1ULL);
		assert(sys.hw.aie_enabled && sys.hw.pmic_poweroff_en &&
		       sys.hw.alarm_sec == T0 + 1000);
		assert_four_way_coherent(&sys, &fd);
	}

	/* 4b. Partial clear + compensation write-back ALSO fails (-EIO) -> four-way unarmed sync (fd/POA/AIE/PMIC) */
	{
		u64 comp_fail_before = sys.st.comp_fail_count;

		sys.hw.inject_irq_err = -EIO;
		sys.hw.inject_enable_err = -EIO;
		assert(sim_do_timerfd_settime_fd(&sys, &fd, 0, 0, 0, false) == -EIO);
		/* 1) fd visible state synchronously disarmed (no stale T0+1000 or active hrtimer) */
		assert(!fd.sw_armed && fd.sw_target_sec == 0 &&
		       !fd.hrtimer_active && fd.readable_remaining_sec == 0);
		/* 2) global POA state unarmed + explicit hw_desync */
		assert(!sys.st.armed && !sys.st.pending &&
		       sys.st.target_sec == 0 && sys.st.target_nsec == 0);
		assert(sys.st.hw_desync);
		assert(sys.st.comp_fail_count == comp_fail_before + 1ULL);
		/* 3) hardware AIE=0 and 4) hardware PMIC=0 */
		assert(!sys.hw.aie_enabled);
		assert(!sys.hw.pmic_poweroff_en);
		assert_four_way_coherent(&sys, &fd);

		/* Subsequent successful arm clears hw_desync and restores full four-way coherence */
		assert(sim_do_timerfd_settime_fd(&sys, &fd, T0 + 1400, 0, 0, false) == 0);
		assert(!sys.st.hw_desync && sys.st.armed && sys.st.target_sec == T0 + 1400);
		assert(fd.sw_armed && fd.sw_target_sec == T0 + 1400 &&
		       fd.hrtimer_active && fd.readable_remaining_sec == 1400);
		assert_four_way_coherent(&sys, &fd);

		/* Clean clear after recovery */
		assert(sim_do_timerfd_settime_fd(&sys, &fd, 0, 0, 0, false) == 0);
		assert(!sys.st.armed && !sys.st.pending && !sys.st.hw_desync);
		assert(!fd.sw_armed && fd.sw_target_sec == 0 &&
		       !fd.hrtimer_active && fd.readable_remaining_sec == 0);
		assert_four_way_coherent(&sys, &fd);
	}

	/* 5. Deferred replay hitting permanent failure MUST NOT inflate replay_count */
	sys.hw.probed = false;
	assert(sim_arm_and_close(&sys, 9999999999LL, 0) == -ENODEV);
	assert(sys.st.pending);
	{
		u64 replay_before = sys.st.replay_count;
		u64 err_before = sys.st.error_count;

		sys.hw.probed = true;
		assert(sim_deferred_replay(&sys) == -ERANGE);
		assert(!sys.st.pending);
		assert(sys.st.replay_count == replay_before);
		assert(sys.st.error_count == err_before + 1ULL);
	}

	/* 6. timerfd_setup() failure (-ECANCELED) after RTC arm rolls back both SW and HW RTC */
	assert(sim_do_timerfd_settime_fd(&sys, &fd, T0 + 500, 0, 0, false) == 0);
	assert(fd.sw_target_sec == T0 + 500);
	assert_sw_hw_coherent(&sys);
	assert(sim_do_timerfd_settime_fd(&sys, &fd, T0 + 1800, 0, -ECANCELED, false) == -ECANCELED);
	assert(fd.sw_armed && fd.sw_target_sec == T0 + 500);
	assert(sys.st.armed && !sys.st.pending && sys.st.target_sec == T0 + 500);
	assert_sw_hw_coherent(&sys);

	/* 7. Stale generation rollback MUST NOT clobber newer concurrent alarm */
	{
		struct timerfd_poa_snapshot stale_snap;
		u64 stale_gen;

		pthread_mutex_lock(&sys.poa_mutex);
		timerfd_poa_save_snapshot(&sys.st, &stale_snap);
		stale_gen = sys.st.generation;
		pthread_mutex_unlock(&sys.poa_mutex);

		assert(sim_do_timerfd_settime_fd(&sys, &fd, T0 + 2500, 0, 0, false) == 0);
		pthread_mutex_lock(&sys.poa_mutex);
		assert(timerfd_poa_rollback_locked(&sys.st, &k_mock_ops, &sys.hw,
						   &stale_snap, stale_gen,
						   sys.hw.now_sec) == 0);
		pthread_mutex_unlock(&sys.poa_mutex);
		assert(sys.st.target_sec == T0 + 2500);
		assert_sw_hw_coherent(&sys);
	}

	mock_fd_destroy(&fd);
	sys_destroy(&sys);
}

struct same_fd_race_arg {
	struct mock_timerfd_sys *sys;
	struct mock_timerfd_fd *fd;
	pthread_barrier_t *barrier;
	int tid;
	s64 base_sec;
	int order_inversions;
};

static void *same_fd_settime_worker(void *p)
{
	struct same_fd_race_arg *a = p;
	uint32_t rng = 0x85ebca6bU ^ (uint32_t)(a->tid * 4099U);
	int i;

	pthread_barrier_wait(a->barrier);
	for (i = 0; i < 1500; i++) {
		unsigned int op;

		rng ^= rng << 13;
		rng ^= rng >> 17;
		rng ^= rng << 5;
		op = rng % 6U;

		if (op < 3U) {
			s64 tgt = a->base_sec + (s64)(100U + (rng % 5000U));
			(void)sim_do_timerfd_settime_fd(a->sys, a->fd, tgt, 0, 0, true);
		} else if (op == 3U) {
			(void)sim_do_timerfd_settime_fd(a->sys, a->fd, 0, 0, 0, true);
		} else if (op == 4U) {
			/* -ECANCELED rollback race on same fd */
			s64 tgt = a->base_sec + (s64)(6000U + (rng % 1000U));
			(void)sim_do_timerfd_settime_fd(a->sys, a->fd, tgt, 0, -ECANCELED, true);
		} else {
			/* Observe under poa_settime_mutex: fd SW state MUST strictly match POA & HW */
			pthread_mutex_lock(&a->fd->poa_settime_mutex);
			pthread_mutex_lock(&a->sys->poa_mutex);
			pthread_mutex_lock(&a->sys->hw.hw_lock);
			if (a->fd->sw_armed != a->sys->st.armed ||
			    a->fd->sw_target_sec != a->sys->st.target_sec ||
			    a->sys->st.armed != a->sys->hw.aie_enabled ||
			    (a->sys->st.armed && a->sys->hw.alarm_sec != a->sys->st.target_sec)) {
				a->order_inversions++;
			}
			pthread_mutex_unlock(&a->sys->hw.hw_lock);
			pthread_mutex_unlock(&a->sys->poa_mutex);
			pthread_mutex_unlock(&a->fd->poa_settime_mutex);
		}
	}
	return NULL;
}

static void test_p1_07_same_fd_concurrent_settime_tsan(void)
{
	enum { NTHREADS = 8 };
	struct mock_timerfd_sys sys;
	struct mock_timerfd_fd fd;
	pthread_t th[NTHREADS];
	pthread_barrier_t barrier;
	struct same_fd_race_arg args[NTHREADS];
	const s64 T0 = 1796515000LL;
	int i;

	sys_init(&sys, true, T0);
	mock_fd_init(&fd);
	assert(pthread_barrier_init(&barrier, NULL, NTHREADS) == 0);

	for (i = 0; i < NTHREADS; i++) {
		args[i].sys = &sys;
		args[i].fd = &fd;
		args[i].barrier = &barrier;
		args[i].tid = i;
		args[i].base_sec = T0;
		args[i].order_inversions = 0;
		assert(pthread_create(&th[i], NULL, same_fd_settime_worker, &args[i]) == 0);
	}
	for (i = 0; i < NTHREADS; i++) {
		assert(pthread_join(th[i], NULL) == 0);
		assert(args[i].order_inversions == 0);
	}
	pthread_barrier_destroy(&barrier);

	/* Final steady-state assertion: fd SW state == POA state == HW RTC state */
	assert(fd.sw_armed == sys.st.armed);
	assert(fd.sw_target_sec == sys.st.target_sec);
	assert_sw_hw_coherent(&sys);

	mock_fd_destroy(&fd);
	sys_destroy(&sys);
}

int main(void)
{
	int fd_before = count_open_fds();

	test_arm_close_overwrite_and_clear();
	test_rtc0_absent_defer_and_stale_replay_guard();
	test_p1_07_transient_vs_permanent_and_settime_coherence();
	test_p1_07_same_fd_concurrent_settime_tsan();
	test_tsan_concurrent_mutex();

	int fd_after = count_open_fds();
	int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;

	assert(fd_delta == 0);
	printf("ALL_DIJUN_POWEROFF_ALARM_TESTS_PASS fail=0 fd_delta=%d\n",
	       fd_delta);
	return 0;
}
