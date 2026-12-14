/* SPDX-License-Identifier: GPL-2.0 */
/*
 * dijun_wdt_pm_guard.h - Portable state machine for Xiaomi 15S Pro (XRING O1)
 * DesignWare Watchdog (ec00c000.watchdog) s2idle noirq hardware pause/resume
 * companion module.
 *
 * Shared between kmod/dijun_wdt_pm_guard.c and host 3-mode sanitizer tests.
 */
#ifndef DIJUN_WDT_PM_GUARD_H
#define DIJUN_WDT_PM_GUARD_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/errno.h>
#else
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#endif

#define DIJUN_WDT_TARGET_DEV_NAME "ec00c000.watchdog"
#define DIJUN_WDT_GUARD_DEV_NAME  "dijun_wdt_pm_guard"

#ifdef __KERNEL__
typedef int (*dijun_wdt_pause_fn_t)(u32 pause);
#else
typedef int (*dijun_wdt_pause_fn_t)(uint32_t pause);
#endif

struct dijun_wdt_pm_state {
	unsigned long pause_count;
	unsigned long resume_count;
	int currently_paused;
	bool wdt_bound;
};

static inline void dijun_wdt_sm_init(struct dijun_wdt_pm_state *st, bool bound)
{
	if (!st)
		return;
	st->pause_count = 0UL;
	st->resume_count = 0UL;
	st->currently_paused = 0;
	st->wdt_bound = bound;
}

static inline int dijun_wdt_sm_suspend_noirq(struct dijun_wdt_pm_state *st,
					     dijun_wdt_pause_fn_t pause_fn)
{
	int rc;

	if (!st || !pause_fn)
		return -EINVAL;
	if (!st->wdt_bound)
		return 0;
	if (st->currently_paused != 0)
		return 0;

	rc = pause_fn(1U);
	if (rc != 0)
		return rc;

	st->currently_paused = 1;
	st->pause_count++;
	return 0;
}

static inline int dijun_wdt_sm_resume_noirq(struct dijun_wdt_pm_state *st,
					    dijun_wdt_pause_fn_t pause_fn)
{
	int rc;

	if (!st || !pause_fn)
		return -EINVAL;
	if (st->currently_paused == 0)
		return 0;

	rc = pause_fn(0U);
	if (rc == 0) {
		st->currently_paused = 0;
		st->resume_count++;
	}
	return rc;
}

/*
 * Failsafe recovery invoked on PM_POST_SUSPEND / PM_POST_HIBERNATION abort
 * paths and on module_exit so hardware watchdog protection is never left
 * frozen if an intermediate suspend error or rmmod occurs.
 */
static inline bool dijun_wdt_sm_failsafe_restore(struct dijun_wdt_pm_state *st,
						 dijun_wdt_pause_fn_t pause_fn)
{
	int rc;

	if (!st || !pause_fn || st->currently_paused == 0)
		return false;

	rc = pause_fn(0U);
	st->currently_paused = 0;
	if (rc == 0)
		st->resume_count++;
	return true;
}

#endif /* DIJUN_WDT_PM_GUARD_H */
