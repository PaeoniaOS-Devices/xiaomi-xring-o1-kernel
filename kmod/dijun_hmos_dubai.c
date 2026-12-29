// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_hmos_dubai.c - Lightweight read-only /dev/dubai statistics bridge
 * for Xiaomi 15S Pro (XRING O1 / Linux 6.18.67-4k KMI-6).
 *
 * Strictly aggregates existing exported Linux 6.18.67 telemetry:
 *   - Per-CPU ticks via kernel_cpustat (never reads PMU/PMIC/SoC regs)
 *   - Wakeup source counts via wakeup_sources_read_lock / walk_*
 *   - Battery properties via power_supply_get_by_name("battery") (read-only)
 *   - Memory & process counts via si_meminfo / si_mem_available / init_task
 *
 * Hardware-specific DDR/GPU/Display register counters honestly return
 * -EOPNOTSUPP or zero counts without poking hardware MMIO.
 */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cpumask.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kernel_stat.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pm_wakeup.h>
#include <linux/power_supply.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "dijun_hmos_dubai.h"

static bool dijun_dubai_current_allowed(void)
{
	return dijun_dubai_access_allowed(
		from_kuid(&init_user_ns, current_euid()),
		from_kgid(&init_user_ns, current_egid()),
		capable(CAP_SYS_ADMIN),
		capable(CAP_SYSLOG));
}

static void dijun_dubai_sample_battery(struct dijun_dubai_sample *out)
{
	struct power_supply *psy;
	union power_supply_propval val;

	psy = power_supply_get_by_name("battery");
	if (!psy)
		return;
	out->battery_present = 1U;
	if (power_supply_get_property(psy, POWER_SUPPLY_PROP_CAPACITY, &val) == 0)
		out->battery_capacity = val.intval;
	if (power_supply_get_property(psy, POWER_SUPPLY_PROP_VOLTAGE_NOW, &val) == 0)
		out->battery_voltage_uv = val.intval;
	if (power_supply_get_property(psy, POWER_SUPPLY_PROP_CURRENT_NOW, &val) == 0)
		out->battery_current_ua = val.intval;
	if (power_supply_get_property(psy, POWER_SUPPLY_PROP_TEMP, &val) == 0)
		out->battery_temp_mc = val.intval * 100;
	power_supply_put(psy);
}

static void dijun_dubai_collect(struct dijun_dubai_sample *out)
{
	struct sysinfo si;
	struct wakeup_source *ws;
	struct task_struct *tsk;
	int cpu;
	int srcu_idx;
	u64 busy = 0ULL;
	u64 idle = 0ULL;

	memset(out, 0, sizeof(*out));
	out->online_cpus = num_online_cpus();
	out->possible_cpus = num_possible_cpus();

	for_each_online_cpu(cpu) {
		const u64 *st = kcpustat_cpu(cpu).cpustat;

		busy += st[CPUTIME_USER] + st[CPUTIME_NICE] +
			st[CPUTIME_SYSTEM] + st[CPUTIME_IRQ] +
			st[CPUTIME_SOFTIRQ] + st[CPUTIME_STEAL];
		idle += st[CPUTIME_IDLE] + st[CPUTIME_IOWAIT];
	}
	out->total_cpu_busy_ns = busy;
	out->total_cpu_idle_ns = idle;

	srcu_idx = wakeup_sources_read_lock();
	ws = wakeup_sources_walk_start();
	while (ws) {
		unsigned long flags;
		bool is_active;

		spin_lock_irqsave(&ws->lock, flags);
		is_active = ws->active;
		spin_unlock_irqrestore(&ws->lock, flags);
		out->wakeup_total++;
		if (is_active)
			out->wakeup_active++;
		ws = wakeup_sources_walk_next(ws);
	}
	wakeup_sources_read_unlock(srcu_idx);

	si_meminfo(&si);
	out->mem_total_kb = (u64)si.totalram * (u64)(si.mem_unit >> 10);
	out->mem_avail_kb = (u64)si_mem_available() * (u64)(si.mem_unit >> 10);

	rcu_read_lock();
	for_each_process(tsk)
		out->proc_count++;
	rcu_read_unlock();

	dijun_dubai_sample_battery(out);
}

static int dijun_dubai_show(struct seq_file *m, void *v)
{
	struct dijun_dubai_sample sample;
	char buf[512];
	size_t n;

	(void)v;
	dijun_dubai_collect(&sample);
	n = dijun_dubai_format_summary(&sample, buf, sizeof(buf));
	if (n > 0U)
		seq_write(m, buf, n);
	return 0;
}

static int dijun_dubai_open(struct inode *inode, struct file *file)
{
	if (!dijun_dubai_current_allowed())
		return -EACCES;
	return single_open(file, dijun_dubai_show, inode);
}

static long dijun_dubai_handle_cpu(unsigned int cmd, void __user *uarg)
{
	switch (cmd) {
	case DUBAI_IOC_CPU_GET_ENABLE: {
		u8 enabled = 1U;

		return copy_to_user(uarg, &enabled, sizeof(enabled)) ? -EFAULT : 0;
	}
	case DUBAI_IOC_CPU_TOTAL_LOAD: {
		struct dijun_dubai_sample s;
		u64 load;

		dijun_dubai_collect(&s);
		load = s.total_cpu_busy_ns;
		return copy_to_user(uarg, &load, sizeof(load)) ? -EFAULT : 0;
	}
	case DUBAI_IOC_CPU_DECOMPOSED_UPDATE: {
		u32 sz = 0U;

		if (copy_from_user(&sz, uarg, sizeof(sz)))
			return -EFAULT;
		if (!dijun_dubai_decomposed_size_valid(sz))
			return -EINVAL;
		return -EOPNOTSUPP;
	}
	case DUBAI_IOC_CPU_ENABLE:
	case DUBAI_IOC_CPU_PROC_STAT:
	case DUBAI_IOC_CPU_SET_CFG:
	case DUBAI_IOC_CPU_RESERVED_05:
	case DUBAI_IOC_CPU_TOTAL_INST:
		/*
		 * Never fabricate PMU instruction counters or write beyond
		 * _IOC_SIZE(DUBAI_IOC_CPU_TOTAL_INST) == 8 bytes.
		 */
		return dijun_dubai_cpu_cmd_dispatch_policy(cmd, NULL);
	default:
		return -EINVAL;
	}
}

static long dijun_dubai_handle_battery(unsigned int cmd, void __user *uarg)
{
	struct dijun_dubai_battery_req req;
	struct dijun_dubai_sample s;

	if (cmd != DUBAI_IOC_BATTERY_PROP)
		return -EINVAL;
	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;

	memset(&s, 0, sizeof(s));
	dijun_dubai_sample_battery(&s);
	if (!s.battery_present)
		return -ENODEV;

	/* Read-only mapping of common power_supply metrics; zero register writes. */
	switch (req.cmd) {
	case 0:
		req.value = s.battery_capacity;
		break;
	case 1:
		req.value = s.battery_voltage_uv;
		break;
	case 2:
		req.value = s.battery_current_ua;
		break;
	case 3:
		req.value = s.battery_temp_mc;
		break;
	default:
		return -EOPNOTSUPP;
	}
	return copy_to_user(uarg, &req, sizeof(req)) ? -EFAULT : 0;
}

static long dijun_dubai_handle_sr(unsigned int cmd, void __user *uarg)
{
	u64 req_id = 0ULL;

	if (cmd != DUBAI_IOC_SR_WS_LASTING_NAME)
		return -EINVAL;
	if (copy_from_user(&req_id, uarg, sizeof(req_id)))
		return -EFAULT;
	(void)req_id;
	return -EOPNOTSUPP;
}

static long dijun_dubai_handle_ddr(unsigned int cmd, void __user *uarg)
{
	u32 zero = 0U;

	switch (cmd) {
	case DUBAI_IOC_DDR_FREQ_CNT:
	case DUBAI_IOC_DDR_IP_CNT:
		return copy_to_user(uarg, &zero, sizeof(zero)) ? -EFAULT : 0;
	case DUBAI_IOC_DDR_TIME_IN_STATE:
	case DUBAI_IOC_DDR_IP_STATS:
		return -EOPNOTSUPP;
	default:
		return -EINVAL;
	}
}

static long dijun_dubai_ioctl(struct file *file, unsigned int cmd,
			      unsigned long arg)
{
	void __user *uarg = (void __user *)(uintptr_t)arg;

	(void)file;
	if (!dijun_dubai_current_allowed())
		return -EACCES;

	switch (dijun_dubai_ioc_type(cmd)) {
	case 0x01U:
		return dijun_dubai_handle_cpu(cmd, uarg);
	case 0x04U:
		return dijun_dubai_handle_battery(cmd, uarg);
	case 0x06U:
		return dijun_dubai_handle_sr(cmd, uarg);
	case 0x08U:
		return dijun_dubai_handle_ddr(cmd, uarg);
	case 0x0aU:
		/* Verified no-op branch in libdh-linux dubai_ioctl @ 0x14b8a08. */
		return 0;
	case 0x00U:
	case 0x02U:
	case 0x03U:
	case 0x05U:
	case 0x07U:
	case 0x0bU:
	case 0x0cU:
		return -EOPNOTSUPP;
	default:
		return -EINVAL;
	}
}

static const struct file_operations g_dubai_fops = {
	.owner          = THIS_MODULE,
	.open           = dijun_dubai_open,
	.read           = seq_read,
	.llseek         = seq_lseek,
	.release        = single_release,
	.unlocked_ioctl = dijun_dubai_ioctl,
	.compat_ioctl   = compat_ptr_ioctl,
};

static struct miscdevice g_dubai_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "dubai",
	.fops  = &g_dubai_fops,
	.mode  = 0440,
};

static bool g_dubai_registered;

static int __init dijun_hmos_dubai_init(void)
{
	int rc;

	g_dubai_misc.minor = MISC_DYNAMIC_MINOR;
	rc = misc_register(&g_dubai_misc);
	if (rc != 0)
		return rc;
	g_dubai_registered = true;
	pr_info("dijun_hmos_dubai: loaded (/dev/dubai minor=%d, readonly=1)\n",
		g_dubai_misc.minor);
	return 0;
}

static void __exit dijun_hmos_dubai_exit(void)
{
	if (g_dubai_registered) {
		misc_deregister(&g_dubai_misc);
		g_dubai_registered = false;
	}
	pr_info("dijun_hmos_dubai: unloaded cleanly\n");
}

module_init(dijun_hmos_dubai_init);
module_exit(dijun_hmos_dubai_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dijun-hmos-port");
MODULE_DESCRIPTION("Read-only /dev/dubai observability bridge for Linux 6.18.67 KMI-6");
MODULE_VERSION("1.0-kmi6");
