/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host 3-mode (Normal / ASan+UBSan+LSan / TSan) unit test suite for
 * 0007-wakelock-blocker-fix-clamp-shrink.patch (0002 + 0007 state machine).
 *
 * Build against patched drivers/android/dijun_opt4_security_core.h:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I<patched_drivers_android> \
 *      tests/test_dijun_wakelock_clamp.c -o test_dijun_wakelock_clamp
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
#include <stdlib.h>
#include <string.h>

#include "dijun_opt4_security_core.h"

struct mock_ws {
	pthread_mutex_t lock;
	const char *name;
	bool active;
	unsigned long timer_expires;
	unsigned long active_count;
	unsigned long relax_count;
	unsigned long event_count;
	unsigned long expire_count;
};

struct mock_engine {
	pthread_mutex_t lock;
	struct dijun_wakelock_blocker wb;
	struct dijun_wl_clamp_table clamp;
	atomic_ulong jiffies_now;
};

static unsigned long ms_to_jiff(unsigned int ms)
{
	/* Match CONFIG_HZ=250: 4 ms per jiffy (round up for nonzero ms). */
	if (ms == 0U)
		return 0UL;
	return ((unsigned long)ms + 3UL) / 4UL;
}

static void engine_init(struct mock_engine *eng, unsigned long start_jiffies)
{
	pthread_mutex_init(&eng->lock, NULL);
	dijun_wl_clamp_init(&eng->clamp);
	dijun_wl_blocker_init(&eng->wb);
	atomic_store(&eng->jiffies_now, start_jiffies);
}

static void engine_destroy(struct mock_engine *eng)
{
	pthread_mutex_destroy(&eng->lock);
}

static void ws_init(struct mock_ws *ws, const char *name)
{
	memset(ws, 0, sizeof(*ws));
	pthread_mutex_init(&ws->lock, NULL);
	ws->name = name;
}

static void ws_destroy_lock(struct mock_ws *ws)
{
	pthread_mutex_destroy(&ws->lock);
}

static int eng_eval(struct mock_engine *eng, const char *name,
		    unsigned int req_ms, unsigned int *eff_ms)
{
	u32 out = req_ms;
	int act;

	pthread_mutex_lock(&eng->lock);
	act = dijun_wl_evaluate(&eng->wb, name, req_ms, &out);
	pthread_mutex_unlock(&eng->lock);
	*eff_ms = out;
	return act;
}

static void eng_record_clamp(struct mock_engine *eng, const struct mock_ws *ws,
			     unsigned long orig, unsigned long synth)
{
	pthread_mutex_lock(&eng->lock);
	(void)dijun_wl_clamp_record(&eng->clamp, ws, orig, synth);
	pthread_mutex_unlock(&eng->lock);
}

static bool eng_shrink_if_clamped(struct mock_engine *eng,
				  const struct mock_ws *ws,
				  unsigned long now, unsigned long req_exp,
				  unsigned long *target)
{
	bool r;

	pthread_mutex_lock(&eng->lock);
	r = dijun_wl_clamp_shrink_if_clamped(&eng->clamp, ws, now, req_exp,
					     target);
	pthread_mutex_unlock(&eng->lock);
	return r;
}

static void eng_clear_clamp(struct mock_engine *eng, const struct mock_ws *ws)
{
	pthread_mutex_lock(&eng->lock);
	dijun_wl_clamp_clear(&eng->clamp, ws);
	pthread_mutex_unlock(&eng->lock);
}

static void mock_report_event(struct mock_ws *ws)
{
	ws->event_count++;
	if (!ws->active) {
		ws->active = true;
		ws->active_count++;
	}
}

static void mock_deactivate_locked(struct mock_engine *eng, struct mock_ws *ws)
{
	ws->relax_count++;
	if (ws->relax_count != ws->active_count) {
		ws->relax_count--;
		return;
	}
	ws->active = false;
	ws->timer_expires = 0UL;
	eng_clear_clamp(eng, ws);
}

static void mock_stay_awake(struct mock_engine *eng, struct mock_ws *ws)
{
	unsigned int eff_ms = 0;
	int act;

	pthread_mutex_lock(&ws->lock);
	act = eng_eval(eng, ws->name, 0U, &eff_ms);
	if (act == DIJUN_WL_ACT_BLOCK_NOW) {
		pthread_mutex_unlock(&ws->lock);
		return;
	}
	mock_report_event(ws);
	if (act == DIJUN_WL_ACT_CLAMP_TIME && eff_ms > 0U) {
		unsigned long orig = ws->timer_expires;
		unsigned long exp = atomic_load(&eng->jiffies_now) +
				    ms_to_jiff(eff_ms);

		if (!exp)
			exp = 1UL;
		if (orig && !dijun_wl_time_after(exp, orig))
			orig = exp;
		eng_record_clamp(eng, ws, orig, exp);
		ws->timer_expires = exp;
		pthread_mutex_unlock(&ws->lock);
		return;
	}
	eng_clear_clamp(eng, ws);
	ws->timer_expires = 0UL;
	pthread_mutex_unlock(&ws->lock);
}

static void mock_wakeup_event(struct mock_engine *eng, struct mock_ws *ws,
			      unsigned int msec)
{
	unsigned long now, expires, target;

	pthread_mutex_lock(&ws->lock);
	if (msec > 0U) {
		unsigned int eff_ms = msec;
		int act = eng_eval(eng, ws->name, msec, &eff_ms);

		if (act == DIJUN_WL_ACT_BLOCK_NOW) {
			pthread_mutex_unlock(&ws->lock);
			return;
		}
		if (act == DIJUN_WL_ACT_CLAMP_TIME)
			msec = eff_ms;
	}
	mock_report_event(ws);
	if (msec == 0U) {
		mock_deactivate_locked(eng, ws);
		pthread_mutex_unlock(&ws->lock);
		return;
	}
	now = atomic_load(&eng->jiffies_now);
	expires = now + ms_to_jiff(msec);
	if (!expires)
		expires = 1UL;
	if (eng_shrink_if_clamped(eng, ws, now, expires, &target)) {
		ws->timer_expires = target;
	} else if (!ws->timer_expires ||
		   dijun_wl_time_after(expires, ws->timer_expires)) {
		ws->timer_expires = expires;
	}
	pthread_mutex_unlock(&ws->lock);
}

static void mock_relax(struct mock_engine *eng, struct mock_ws *ws)
{
	pthread_mutex_lock(&ws->lock);
	if (ws->active)
		mock_deactivate_locked(eng, ws);
	pthread_mutex_unlock(&ws->lock);
}

static void mock_timer_expire(struct mock_engine *eng, struct mock_ws *ws)
{
	unsigned long now = atomic_load(&eng->jiffies_now);

	pthread_mutex_lock(&ws->lock);
	if (ws->active && ws->timer_expires &&
	    !dijun_wl_time_after(ws->timer_expires, now)) {
		mock_deactivate_locked(eng, ws);
		ws->expire_count++;
	}
	pthread_mutex_unlock(&ws->lock);
}

static void mock_ws_destroy(struct mock_engine *eng, struct mock_ws *ws)
{
	mock_relax(eng, ws);
	eng_clear_clamp(eng, ws);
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

static void test_clamp_to_500ms_shrink(void)
{
	struct mock_engine eng;
	struct mock_ws ws;

	engine_init(&eng, 10000UL);
	ws_init(&ws, "cldma1q2_wakeup_source");

	/* ISR calls __pm_stay_awake -> 0002 installs 30s (7500 jiffies) clamp */
	mock_stay_awake(&eng, &ws);
	assert(ws.active);
	assert(ws.timer_expires == 10000UL + 7500UL);
	assert(eng.clamp.active_count == 1U);

	/* Repeated __pm_stay_awake must NOT clobber orig_expires=0 with 30s */
	atomic_store(&eng.jiffies_now, 10010UL);
	mock_stay_awake(&eng, &ws);
	assert(ws.timer_expires == 10010UL + 7500UL);
	assert(eng.clamp.active_count == 1U);

	/* Workqueue calls pm_wakeup_ws_event(ws, 500) -> must shrink to +125 jiffies */
	atomic_store(&eng.jiffies_now, 10011UL);
	mock_wakeup_event(&eng, &ws, 500U);
	assert(ws.active);
	assert(ws.timer_expires == 10011UL + 125UL);
	assert(eng.clamp.active_count == 0U);
	assert(eng.clamp.shrunk_total == 1ULL);

	/* Timer fires at +125 jiffies -> cleanly deactivates */
	atomic_store(&eng.jiffies_now, 10011UL + 125UL);
	mock_timer_expire(&eng, &ws);
	assert(!ws.active);
	assert(ws.expire_count == 1UL);
	assert(eng.clamp.active_count == 0U);

	ws_destroy_lock(&ws);
	engine_destroy(&eng);
}

static void test_orig_expires_protection_and_wrap(void)
{
	struct mock_engine eng;
	struct mock_ws ws;

	engine_init(&eng, 20000UL);
	ws_init(&ws, "dpmaif_rxq0ws");

	/* Legitimate 10s (2500 jiffies) hold first */
	mock_wakeup_event(&eng, &ws, 10000U);
	assert(ws.timer_expires == 22500UL);
	assert(eng.clamp.active_count == 0U);

	/* __pm_stay_awake clamps to 30s (27500) while saving orig=22500 */
	mock_stay_awake(&eng, &ws);
	assert(ws.timer_expires == 27500UL);
	assert(eng.clamp.active_count == 1U);

	/* Shorter 500ms event must preserve orig=22500 (max(orig, req)) */
	atomic_store(&eng.jiffies_now, 20010UL);
	mock_wakeup_event(&eng, &ws, 500U);
	assert(ws.timer_expires == 22500UL);
	assert(eng.clamp.active_count == 0U);
	assert(eng.clamp.shrunk_total == 1ULL);

	/* Now test orig already in the past -> req_expires wins */
	mock_relax(&eng, &ws);
	atomic_store(&eng.jiffies_now, 30000UL);
	mock_wakeup_event(&eng, &ws, 1000U); /* orig = 30250 */
	mock_stay_awake(&eng, &ws);          /* clamp = 37500, saved orig = 30250 */
	atomic_store(&eng.jiffies_now, 31000UL); /* orig 30250 is now in past */
	mock_wakeup_event(&eng, &ws, 500U);
	assert(ws.timer_expires == 31125UL);
	assert(eng.clamp.active_count == 0U);

	/* Jiffies wrap-around across ULONG_MAX boundary */
	mock_relax(&eng, &ws);
	atomic_store(&eng.jiffies_now, ULONG_MAX - 100UL);
	mock_wakeup_event(&eng, &ws, 2000U); /* +500 jiffies -> wrapped */
	unsigned long orig_wrapped = ws.timer_expires;
	assert(dijun_wl_time_after(orig_wrapped, ULONG_MAX - 100UL));
	mock_stay_awake(&eng, &ws);
	assert(eng.clamp.active_count == 1U);
	atomic_store(&eng.jiffies_now, ULONG_MAX - 50UL);
	mock_wakeup_event(&eng, &ws, 200U); /* +50 jiffies < orig_wrapped */
	assert(ws.timer_expires == orig_wrapped);
	assert(eng.clamp.active_count == 0U);

	ws_destroy_lock(&ws);
	engine_destroy(&eng);
}

static void test_deactivate_and_destroy_cleanup(void)
{
	struct mock_engine eng;
	struct mock_ws ws1, ws2, ws3;

	engine_init(&eng, 5000UL);
	ws_init(&ws1, "leak_test_relax");
	ws_init(&ws2, "leak_test_zero_evt");
	ws_init(&ws3, "leak_test_timer_exp");

	mock_stay_awake(&eng, &ws1);
	mock_stay_awake(&eng, &ws2);
	mock_stay_awake(&eng, &ws3);
	assert(eng.clamp.active_count == 3U);

	/* 1. __pm_relax */
	mock_relax(&eng, &ws1);
	assert(!ws1.active);
	assert(eng.clamp.active_count == 2U);

	/* 2. pm_wakeup_ws_event(ws, 0) */
	mock_wakeup_event(&eng, &ws2, 0U);
	assert(!ws2.active);
	assert(eng.clamp.active_count == 1U);

	/* 3. 30s timeout expiration */
	atomic_store(&eng.jiffies_now, 5000UL + 7500UL);
	mock_timer_expire(&eng, &ws3);
	assert(!ws3.active);
	assert(eng.clamp.active_count == 0U);

	/* 4. wakeup_source_destroy even if clamped */
	mock_stay_awake(&eng, &ws1);
	assert(eng.clamp.active_count == 1U);
	mock_ws_destroy(&eng, &ws1);
	assert(eng.clamp.active_count == 0U);

	ws_destroy_lock(&ws1);
	ws_destroy_lock(&ws2);
	ws_destroy_lock(&ws3);
	engine_destroy(&eng);
}

static void test_512_slots_capacity_and_overflow(void)
{
	enum { N = 600 };
	struct mock_engine eng;
	struct mock_ws *arr = calloc(N, sizeof(*arr));
	char names[N][32];
	int i;

	assert(arr != NULL);
	engine_init(&eng, 1000UL);
	assert(DIJUN_WL_CLAMP_SLOTS >= 256U);
	assert(DIJUN_WL_CLAMP_SLOTS == 512U);

	for (i = 0; i < N; i++) {
		snprintf(names[i], sizeof(names[i]), "ws_stress_%03d", i);
		ws_init(&arr[i], names[i]);
		mock_stay_awake(&eng, &arr[i]);
	}

	assert(eng.clamp.active_count == DIJUN_WL_CLAMP_SLOTS);
	assert(eng.clamp.peak_count == DIJUN_WL_CLAMP_SLOTS);
	assert(eng.clamp.overflow_total == (u64)(N - DIJUN_WL_CLAMP_SLOTS));

	/* Shrink first 300, relax remaining 300 */
	for (i = 0; i < 300; i++) {
		mock_wakeup_event(&eng, &arr[i], 500U);
		assert(arr[i].timer_expires == 1000UL + 125UL);
	}
	for (i = 300; i < N; i++)
		mock_relax(&eng, &arr[i]);

	assert(eng.clamp.active_count == 0U);
	assert(eng.clamp.shrunk_total == 300ULL);

	/* Re-fill all 512 slots to prove free-list integrity (zero leak) */
	for (i = 0; i < (int)DIJUN_WL_CLAMP_SLOTS; i++)
		mock_stay_awake(&eng, &arr[i]);
	assert(eng.clamp.active_count == DIJUN_WL_CLAMP_SLOTS);
	for (i = 0; i < (int)DIJUN_WL_CLAMP_SLOTS; i++)
		mock_relax(&eng, &arr[i]);
	assert(eng.clamp.active_count == 0U);

	for (i = 0; i < N; i++)
		ws_destroy_lock(&arr[i]);
	free(arr);
	engine_destroy(&eng);
}

static void test_whitelist_blocklist_and_bypass(void)
{
	struct mock_engine eng;
	struct mock_ws ws;
	unsigned int eff = 0;
	static const char * const wl_names[] = {
		"OHOS.RunningLock.Background.Audio",
		"OHOS.RunningLock.Background.Phone",
		"OHOS.RunningLock.Background.Task",
		"e1ac0000.xr_usb",
		"e1ac0000.xr_usb:otg",
		"e0001000.spmi:pmic@f:pwrkey",
		"e0001000.spmi:pmic@f:volumeup_key",
		"e0008000.dw_apb_rtc",
		"dw_wdt0",
		"alarmtimer.0.auto",
		"PowerManager.Display",
		"SidecarAudio.Tx",
	};
	size_t i;

	engine_init(&eng, 8000UL);
	for (i = 0; i < sizeof(wl_names) / sizeof(wl_names[0]); i++) {
		ws_init(&ws, wl_names[i]);
		mock_stay_awake(&eng, &ws);
		assert(ws.active);
		assert(ws.timer_expires == 0UL);
		assert(eng.clamp.active_count == 0U);
		mock_relax(&eng, &ws);
		ws_destroy_lock(&ws);
	}

	/* Blocklisted source must be blocked */
	assert(eng_eval(&eng, "qcom_rx_wakelock", 0U, &eff) ==
	       DIJUN_WL_ACT_BLOCK_NOW);
	assert(eff == 0U);

	/* Dynamic max_hold_ms=0 bypass + shrinking pre-existing clamp */
	ws_init(&ws, "cldma1q2_wakeup_source");
	mock_stay_awake(&eng, &ws);
	assert(ws.timer_expires == 8000UL + 7500UL);
	assert(eng.clamp.active_count == 1U);

	/* Switch max_hold_ms = 0 */
	pthread_mutex_lock(&eng.lock);
	eng.wb.max_hold_ms = 0U;
	pthread_mutex_unlock(&eng.lock);

	/* Pending synthetic 30s clamp still shrinks cleanly on 500ms event */
	mock_wakeup_event(&eng, &ws, 500U);
	assert(ws.timer_expires == 8000UL + 125UL);
	assert(eng.clamp.active_count == 0U);

	/* New __pm_stay_awake under max_hold_ms=0 is not clamped */
	mock_relax(&eng, &ws);
	mock_stay_awake(&eng, &ws);
	assert(ws.active);
	assert(ws.timer_expires == 0UL);
	assert(eng.clamp.active_count == 0U);

	/* Pre-init safety */
	struct dijun_wl_clamp_table uninit;
	unsigned long tgt = 99UL;

	memset(&uninit, 0, sizeof(uninit));
	assert(!dijun_wl_clamp_record(&uninit, &ws, 0UL, 100UL));
	assert(!dijun_wl_clamp_shrink_if_clamped(&uninit, &ws, 10UL, 20UL, &tgt));
	assert(tgt == 20UL);
	dijun_wl_clamp_clear(&uninit, &ws);

	ws_destroy_lock(&ws);
	engine_destroy(&eng);
}

struct stress_ctx {
	struct mock_engine *eng;
	struct mock_ws *ws_arr;
	pthread_barrier_t *barrier;
	int ws_count;
	int tid;
	atomic_int *in_flight;
	atomic_int *max_overlap;
};

static void *stress_worker(void *arg)
{
	struct stress_ctx *c = arg;
	uint32_t rng = 0x12345678U ^ (uint32_t)(c->tid * 2654435761U);
	int i;

	pthread_barrier_wait(c->barrier);
	for (i = 0; i < 20000; i++) {
		int cur = atomic_fetch_add(c->in_flight, 1) + 1;
		int prev = atomic_load(c->max_overlap);

		while (cur > prev &&
		       !atomic_compare_exchange_weak(c->max_overlap, &prev, cur))
			;

		rng ^= rng << 13;
		rng ^= rng >> 17;
		rng ^= rng << 5;

		int idx = (int)(rng % (uint32_t)c->ws_count);
		unsigned int op = (rng >> 10) & 7U;
		struct mock_ws *w = &c->ws_arr[idx];

		if (op < 3U) {
			mock_stay_awake(c->eng, w);
		} else if (op < 5U) {
			mock_wakeup_event(c->eng, w, 500U);
		} else if (op == 5U) {
			mock_relax(c->eng, w);
		} else if (op == 6U) {
			atomic_fetch_add(&c->eng->jiffies_now, 1UL);
			mock_timer_expire(c->eng, w);
		} else {
			pthread_mutex_lock(&c->eng->lock);
			c->eng->wb.max_hold_ms = (rng & 1U) ? 30000U : 0U;
			pthread_mutex_unlock(&c->eng->lock);
		}

		atomic_fetch_sub(c->in_flight, 1);
	}
	return NULL;
}

static void test_tsan_concurrent_stress(void)
{
	enum { NTHREADS = 8, NWS = 320 };
	struct mock_engine eng;
	struct mock_ws *arr = calloc(NWS, sizeof(*arr));
	char names[NWS][32];
	pthread_t th[NTHREADS];
	pthread_barrier_t barrier;
	struct stress_ctx ctx[NTHREADS];
	atomic_int in_flight = 0;
	atomic_int max_overlap = 0;
	int i;

	assert(arr != NULL);
	engine_init(&eng, 100000UL);
	assert(pthread_barrier_init(&barrier, NULL, NTHREADS) == 0);
	for (i = 0; i < NWS; i++) {
		if (i % 16 == 0)
			snprintf(names[i], sizeof(names[i]),
				 "OHOS.RunningLock.Bg.%d", i);
		else
			snprintf(names[i], sizeof(names[i]),
				 "cldma_stress_ws_%d", i);
		ws_init(&arr[i], names[i]);
	}

	for (i = 0; i < NTHREADS; i++) {
		ctx[i].eng = &eng;
		ctx[i].ws_arr = arr;
		ctx[i].barrier = &barrier;
		ctx[i].ws_count = NWS;
		ctx[i].tid = i;
		ctx[i].in_flight = &in_flight;
		ctx[i].max_overlap = &max_overlap;
		assert(pthread_create(&th[i], NULL, stress_worker, &ctx[i]) == 0);
	}
	for (i = 0; i < NTHREADS; i++)
		assert(pthread_join(th[i], NULL) == 0);
	pthread_barrier_destroy(&barrier);

	/* Drain all wakeup sources -> active_count must return to 0 */
	for (i = 0; i < NWS; i++)
		mock_ws_destroy(&eng, &arr[i]);
	assert(eng.clamp.active_count == 0U);
	assert(eng.clamp.overflow_total == 0ULL);
	assert(atomic_load(&max_overlap) >= 2);

	for (i = 0; i < NWS; i++)
		ws_destroy_lock(&arr[i]);
	free(arr);
	engine_destroy(&eng);
}

static void test_max_hold_reduction_caps_preserved_orig(void)
{
	struct mock_engine eng;
	struct mock_ws ws;

	engine_init(&eng, 40000UL);
	ws_init(&ws, "cldma_cap_reduce_ws");

	/* Legitimate 10s hold (2500 jiffies -> 42500) */
	mock_wakeup_event(&eng, &ws, 10000U);
	assert(ws.timer_expires == 42500UL);

	/* First __pm_stay_awake clamps to 30s (47500), preserving orig=42500 */
	mock_stay_awake(&eng, &ws);
	assert(ws.timer_expires == 47500UL);
	assert(eng.clamp.active_count == 1U);

	/* Lower max_hold_ms to 5000ms (1250 jiffies) and re-clamp at t=40250 */
	pthread_mutex_lock(&eng.lock);
	eng.wb.max_hold_ms = 5000U;
	pthread_mutex_unlock(&eng.lock);
	atomic_store(&eng.jiffies_now, 40250UL);
	mock_stay_awake(&eng, &ws); /* exp = 41500 < old orig 42500 */
	assert(ws.timer_expires == 41500UL);

	/* Subsequent 500ms event MUST NOT extend back to old orig 42500 (> 41500) */
	atomic_store(&eng.jiffies_now, 40500UL);
	mock_wakeup_event(&eng, &ws, 500U);
	assert(ws.timer_expires == 41500UL);
	assert(eng.clamp.active_count == 0U);

	ws_destroy_lock(&ws);
	engine_destroy(&eng);
}

int main(void)
{
	int fd_before = count_open_fds();

	test_clamp_to_500ms_shrink();
	test_orig_expires_protection_and_wrap();
	test_deactivate_and_destroy_cleanup();
	test_512_slots_capacity_and_overflow();
	test_whitelist_blocklist_and_bypass();
	test_max_hold_reduction_caps_preserved_orig();
	test_tsan_concurrent_stress();

	int fd_after = count_open_fds();
	int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;

	assert(fd_delta == 0);
	printf("ALL_DIJUN_WAKELOCK_CLAMP_TESTS_PASS fail=0 fd_delta=%d\n",
	       fd_delta);
	return 0;
}
