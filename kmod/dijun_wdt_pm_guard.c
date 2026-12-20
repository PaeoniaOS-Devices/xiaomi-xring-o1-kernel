// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_wdt_pm_guard.c - s2idle Deep-Sleep Hardware Watchdog Pause/Resume
 * Companion Module for Xiaomi 15S Pro (XRING O1 / Linux 6.18.32-4k).
 *
 * Root cause addressed (zero mutation of stock closed-source dw_wdt.ko):
 *   1. Stock dw_wdt.ko (ec00c000.watchdog, top_time=0x0b, dual-stage 127.3s +
 *      127.3s = 254.6s) only registers syscore_ops, which kernel s2idle
 *      (suspend_enter -> s2idle_loop) skips completely;
 *   2. Its feeding workqueue is frozen during s2idle while IRQ 142 lacks
 *      IRQF_NO_SUSPEND and is masked by suspend_device_irqs(), causing a hard
 *      SoC watchdog reset after >= 254.6s of continuous s2idle residency;
 *   3. Stock dw_wdt.ko exports EXPORT_SYMBOL(dw_wdt_pause) (CRC 0xd46a9fab),
 *      which freezes/unfreezes the hardware counter via PCTRL 0xec003004.
 *
 * Linux 6.18 DPM noirq ordering design (verified in drivers/base/power/main.c
 * and drivers/base/core.c):
 *   - All regular peripheral drivers finish dpm_prepare(), dpm_suspend(), and
 *     dpm_suspend_late() BEFORE dpm_suspend_noirq() begins, keeping hardware
 *     watchdog deadlock protection active throughout normal/late device suspend;
 *   - Linking ec00c000.watchdog as consumer of our synchronous companion
 *     platform_device (supplier) places our device ahead of ec00c000.watchdog
 *     in dpm_list: dpm_noirq_suspend_devices() (reverse walk) pauses the
 *     hardware counter AFTER peripheral suspend and IRQ masking, while
 *     dpm_noirq_resume_devices() (forward walk) unpauses the counter at the
 *     earliest noirq resume stage;
 *   - PM notifier (PM_POST_*) and module_exit failsafe hooks guarantee
 *     dw_wdt_pause(0) restoration on any abnormal rollback or rmmod.
 */

#include <linux/device.h>
#include <linux/device/bus.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/platform_device.h>
#include <linux/pm.h>
#include <linux/spinlock.h>
#include <linux/suspend.h>

#include "dijun_wdt_pm_guard.h"

/* Strong extern resolved against vendor-modules.symvers (0xd46a9fab, KCFI 0xf80d940d, 0-GOT) */
extern int dw_wdt_pause(u32 pause);

static unsigned long pause_count;
module_param(pause_count, ulong, 0444);
MODULE_PARM_DESC(pause_count,
		 "Total noirq hardware watchdog pause(1) invocations");

static unsigned long resume_count;
module_param(resume_count, ulong, 0444);
MODULE_PARM_DESC(resume_count,
		 "Total noirq/failsafe hardware watchdog pause(0) invocations");

static unsigned long resume_fail_count;
module_param(resume_fail_count, ulong, 0444);
MODULE_PARM_DESC(resume_fail_count,
		 "Total failed hardware watchdog pause(0) restore attempts");

static int currently_paused;
module_param(currently_paused, int, 0444);
MODULE_PARM_DESC(currently_paused,
		 "Current hardware watchdog pause state (1=paused, 0=active)");

static int last_resume_err;
module_param(last_resume_err, int, 0444);
MODULE_PARM_DESC(last_resume_err,
		 "Most recent errno from hardware watchdog pause(0) (0=ok)");

static DEFINE_MUTEX(g_wdt_bind_mutex);
static DEFINE_SPINLOCK(g_wdt_guard_lock);
static struct dijun_wdt_pm_state g_wdt_sm;
static struct platform_device *g_guard_pdev;
static struct device *g_wdt_dev;
static bool g_wdt_link_created;
static bool g_pm_nb_registered;
static bool g_pdrv_registered;

static void dijun_wdt_sync_params_locked(void)
{
	WRITE_ONCE(pause_count, g_wdt_sm.pause_count);
	WRITE_ONCE(resume_count, g_wdt_sm.resume_count);
	WRITE_ONCE(resume_fail_count, g_wdt_sm.resume_fail_count);
	WRITE_ONCE(currently_paused, g_wdt_sm.currently_paused);
	WRITE_ONCE(last_resume_err, g_wdt_sm.last_resume_err);
}

/*
 * Must be called in process context (module_init or PM_SUSPEND_PREPARE).
 * Safely locates ec00c000.watchdog, verifies its driver has bound so MMIO
 * 0xec003004 is mapped, and establishes supplier->consumer DPM ordering.
 */
static int dijun_wdt_bind_target(void)
{
	struct device *wdt_dev;
	struct device *old_dev = NULL;
	struct device_link *link;
	unsigned long flags;
	bool need_link = false;

	mutex_lock(&g_wdt_bind_mutex);
	if (READ_ONCE(g_wdt_sm.wdt_bound) && g_wdt_dev && READ_ONCE(g_wdt_dev->driver)) {
		mutex_unlock(&g_wdt_bind_mutex);
		return 0;
	}

	wdt_dev = bus_find_device_by_name(&platform_bus_type, NULL,
					  DIJUN_WDT_TARGET_DEV_NAME);
	if (!wdt_dev) {
		spin_lock_irqsave(&g_wdt_guard_lock, flags);
		WRITE_ONCE(g_wdt_sm.wdt_bound, false);
		spin_unlock_irqrestore(&g_wdt_guard_lock, flags);
		mutex_unlock(&g_wdt_bind_mutex);
		return -ENODEV;
	}

	if (!READ_ONCE(wdt_dev->driver)) {
		spin_lock_irqsave(&g_wdt_guard_lock, flags);
		WRITE_ONCE(g_wdt_sm.wdt_bound, false);
		spin_unlock_irqrestore(&g_wdt_guard_lock, flags);
		put_device(wdt_dev);
		mutex_unlock(&g_wdt_bind_mutex);
		return -EPROBE_DEFER;
	}

	if (g_wdt_dev == wdt_dev) {
		need_link = (!g_wdt_link_created && g_guard_pdev != NULL);
	} else {
		if (g_wdt_link_created && g_wdt_dev && g_guard_pdev) {
			device_link_remove(g_wdt_dev, &g_guard_pdev->dev);
			g_wdt_link_created = false;
		}
		need_link = (g_guard_pdev != NULL);
	}

	if (need_link) {
		/*
		 * Register companion as supplier and ec00c000.watchdog as
		 * consumer so reverse-order dpm_suspend_noirq runs companion
		 * AFTER consumer and forward-order dpm_resume_noirq runs
		 * companion BEFORE consumer.
		 */
		link = device_link_add(wdt_dev, &g_guard_pdev->dev,
				       DL_FLAG_STATELESS);
		if (link)
			g_wdt_link_created = true;
	}

	spin_lock_irqsave(&g_wdt_guard_lock, flags);
	if (g_wdt_dev == wdt_dev) {
		WRITE_ONCE(g_wdt_sm.wdt_bound, true);
	} else {
		old_dev = g_wdt_dev;
		g_wdt_dev = wdt_dev;
		WRITE_ONCE(g_wdt_sm.wdt_bound, true);
		wdt_dev = NULL;
	}
	spin_unlock_irqrestore(&g_wdt_guard_lock, flags);
	mutex_unlock(&g_wdt_bind_mutex);

	if (old_dev)
		put_device(old_dev);
	if (wdt_dev)
		put_device(wdt_dev);
	return 0;
}

static int dijun_wdt_guard_suspend_noirq(struct device *dev)
{
	unsigned long flags;
	int rc;

	(void)dev;
	spin_lock_irqsave(&g_wdt_guard_lock, flags);
	if (g_wdt_dev && !READ_ONCE(g_wdt_dev->driver))
		WRITE_ONCE(g_wdt_sm.wdt_bound, false);
	rc = dijun_wdt_sm_suspend_noirq(&g_wdt_sm, dw_wdt_pause);
	dijun_wdt_sync_params_locked();
	spin_unlock_irqrestore(&g_wdt_guard_lock, flags);

	if (rc != 0)
		pr_err("dijun_wdt_pm_guard: dw_wdt_pause(1) failed: %d\n", rc);
	return rc;
}

static int dijun_wdt_guard_resume_noirq(struct device *dev)
{
	unsigned long flags;
	unsigned long fail_cnt;
	int rc;

	(void)dev;
	spin_lock_irqsave(&g_wdt_guard_lock, flags);
	rc = dijun_wdt_sm_resume_noirq(&g_wdt_sm, dw_wdt_pause);
	fail_cnt = g_wdt_sm.resume_fail_count;
	dijun_wdt_sync_params_locked();
	spin_unlock_irqrestore(&g_wdt_guard_lock, flags);

	if (rc != 0)
		pr_err("dijun_wdt_pm_guard: dw_wdt_pause(0) failed: %d (currently_paused=1 fail_count=%lu)\n",
		       rc, fail_cnt);
	return rc;
}

static const struct dev_pm_ops g_dijun_wdt_guard_pm_ops = {
	.suspend_noirq  = dijun_wdt_guard_suspend_noirq,
	.resume_noirq   = dijun_wdt_guard_resume_noirq,
	.freeze_noirq   = dijun_wdt_guard_suspend_noirq,
	.thaw_noirq     = dijun_wdt_guard_resume_noirq,
	.poweroff_noirq = dijun_wdt_guard_suspend_noirq,
	.restore_noirq  = dijun_wdt_guard_resume_noirq,
};

static int dijun_wdt_guard_probe(struct platform_device *pdev)
{
	device_disable_async_suspend(&pdev->dev);
	return 0;
}

static struct platform_driver g_dijun_wdt_guard_pdrv = {
	.probe = dijun_wdt_guard_probe,
	.driver = {
		.name = DIJUN_WDT_GUARD_DEV_NAME,
		.pm   = &g_dijun_wdt_guard_pm_ops,
	},
};

static int dijun_wdt_pm_notify(struct notifier_block *nb,
			       unsigned long mode, void *unused)
{
	unsigned long flags;
	unsigned long fail_cnt = 0UL;
	enum dijun_wdt_restore_result res = DIJUN_WDT_RESTORE_NOT_NEEDED;
	int rc = 0;

	(void)nb;
	(void)unused;

	switch (mode) {
	case PM_SUSPEND_PREPARE:
	case PM_HIBERNATION_PREPARE:
		/* Re-verify bound device/driver in case ec00c000.watchdog rebound */
		(void)dijun_wdt_bind_target();
		break;
	case PM_POST_SUSPEND:
	case PM_POST_HIBERNATION:
	case PM_POST_RESTORE:
		spin_lock_irqsave(&g_wdt_guard_lock, flags);
		res = dijun_wdt_sm_failsafe_restore_state(&g_wdt_sm, dw_wdt_pause, &rc);
		fail_cnt = g_wdt_sm.resume_fail_count;
		if (res != DIJUN_WDT_RESTORE_NOT_NEEDED)
			dijun_wdt_sync_params_locked();
		spin_unlock_irqrestore(&g_wdt_guard_lock, flags);
		if (res == DIJUN_WDT_RESTORE_OK)
			pr_warn("dijun_wdt_pm_guard: failsafe restored watchdog on PM_POST\n");
		else if (res == DIJUN_WDT_RESTORE_FAILED)
			pr_err("dijun_wdt_pm_guard: failsafe restore failed on PM_POST: rc=%d (currently_paused=1 fail_count=%lu)\n",
			       rc, fail_cnt);
		break;
	default:
		break;
	}
	return NOTIFY_DONE;
}

static struct notifier_block g_dijun_wdt_pm_nb = {
	.notifier_call = dijun_wdt_pm_notify,
};

static void dijun_wdt_pm_guard_cleanup(void)
{
	unsigned long flags;
	unsigned long fail_cnt = 0UL;
	struct device *wdt_to_put = NULL;
	enum dijun_wdt_restore_result res;
	int rc = 0;

	if (g_pm_nb_registered) {
		unregister_pm_notifier(&g_dijun_wdt_pm_nb);
		g_pm_nb_registered = false;
	}

	mutex_lock(&g_wdt_bind_mutex);
	if (g_wdt_link_created && g_wdt_dev && g_guard_pdev) {
		device_link_remove(g_wdt_dev, &g_guard_pdev->dev);
		g_wdt_link_created = false;
	}

	if (g_guard_pdev) {
		platform_device_unregister(g_guard_pdev);
		g_guard_pdev = NULL;
	}

	if (g_pdrv_registered) {
		platform_driver_unregister(&g_dijun_wdt_guard_pdrv);
		g_pdrv_registered = false;
	}

	spin_lock_irqsave(&g_wdt_guard_lock, flags);
	res = dijun_wdt_sm_failsafe_restore_state(&g_wdt_sm, dw_wdt_pause, &rc);
	fail_cnt = g_wdt_sm.resume_fail_count;
	WRITE_ONCE(g_wdt_sm.wdt_bound, false);
	dijun_wdt_sync_params_locked();
	wdt_to_put = g_wdt_dev;
	g_wdt_dev = NULL;
	spin_unlock_irqrestore(&g_wdt_guard_lock, flags);
	mutex_unlock(&g_wdt_bind_mutex);

	if (res == DIJUN_WDT_RESTORE_OK)
		pr_warn("dijun_wdt_pm_guard: failsafe unpaused watchdog on cleanup\n");
	else if (res == DIJUN_WDT_RESTORE_FAILED)
		pr_err("dijun_wdt_pm_guard: failsafe unpause failed on cleanup: rc=%d (currently_paused=1 fail_count=%lu)\n",
		       rc, fail_cnt);
	if (wdt_to_put)
		put_device(wdt_to_put);
}

static int __init dijun_wdt_pm_guard_init(void)
{
	int rc;

	dijun_wdt_sm_init(&g_wdt_sm, false);
	dijun_wdt_sync_params_locked();

	rc = platform_driver_register(&g_dijun_wdt_guard_pdrv);
	if (rc != 0)
		return rc;
	g_pdrv_registered = true;

	g_guard_pdev = platform_device_alloc(DIJUN_WDT_GUARD_DEV_NAME, PLATFORM_DEVID_NONE);
	if (!g_guard_pdev) {
		rc = -ENOMEM;
		goto err_clean;
	}

	rc = platform_device_add(g_guard_pdev);
	if (rc != 0) {
		platform_device_put(g_guard_pdev);
		g_guard_pdev = NULL;
		goto err_clean;
	}
	device_disable_async_suspend(&g_guard_pdev->dev);

	rc = dijun_wdt_bind_target();
	if (rc != 0 && rc != -ENODEV && rc != -EPROBE_DEFER)
		goto err_clean;

	rc = register_pm_notifier(&g_dijun_wdt_pm_nb);
	if (rc != 0)
		goto err_clean;
	g_pm_nb_registered = true;

	pr_info("dijun_wdt_pm_guard: loaded (target=%s bound=%d)\n",
		DIJUN_WDT_TARGET_DEV_NAME,
		READ_ONCE(g_wdt_sm.wdt_bound) ? 1 : 0);
	return 0;

err_clean:
	dijun_wdt_pm_guard_cleanup();
	return rc;
}

static void __exit dijun_wdt_pm_guard_exit(void)
{
	dijun_wdt_pm_guard_cleanup();
	pr_info("dijun_wdt_pm_guard: unloaded (pause=%lu resume=%lu resume_fail=%lu paused=%d last_err=%d)\n",
		READ_ONCE(pause_count), READ_ONCE(resume_count),
		READ_ONCE(resume_fail_count), READ_ONCE(currently_paused),
		READ_ONCE(last_resume_err));
}

module_init(dijun_wdt_pm_guard_init);
module_exit(dijun_wdt_pm_guard_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("PaeoniaOS Project");
MODULE_DESCRIPTION("Xiaomi 15S Pro (XRING O1) s2idle noirq hardware watchdog pause/resume guard");
MODULE_VERSION("1.1-opt4");
