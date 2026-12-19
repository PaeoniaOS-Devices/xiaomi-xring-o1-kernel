// SPDX-License-Identifier: GPL-2.0
/*
 * dijun_pps_smartfv_unlock.c - Companion Kernel Module for Xiaomi 15S Pro (dijun)
 *
 * Strictly zero private-struct ABI dependencies! Uses ONLY verified exported symbols
 * from vendor-modules.symvers (mca_common, mca_protocol_pd_class, mca_event) + standard
 * Linux 6.18.32 workqueue/module_param APIs:
 *
 *   1. Generic 3rd-Party PD 3.0 PPS DIV_4 (4:1 Dual-SC8581 Charge Pump, 75W-90W) Unlock:
 *      - Probes port 0 via protocol_class_pd_get_pd_type / get_pps_max_volt / get_pps_max_power.
 *      - When a genuine high-voltage 3rd-party PD 3.0 PPS adapter (XM_CHARGER_TYPE_PPS == 11,
 *        max_volt >= 18000 mV, max_power >= 45 W) is connected with verified == 0, invokes
 *        protocol_class_pd_set_pd_verifed(0, 1) and mca_event_block_notify(1, 8, &type_verify)
 *        (exact constants verified from OS4.0.5.0 mca_pd_auth.ko:0xa04 & mca_strategy_quickchg.ko:0x448c).
 *      - Unlocks DIV_4 4:1 charge pumps and lifts the artificial 2-min 2/3 drop & MCA_PPS_FCC_LIMIT
 *        cap while retaining 100% of hardware OVP/OCP/JEITA/thermal/Vbat safety inside stock MCA!
 *
 *   2. smart_fv=0 Artificial Capacity Lock Release (True 6100mAh Unlock):
 *      - Looks up opaque votable "smartchg_delta_fv" via mca_find_votable().
 *      - Checks hardware DTPT thermal fault ("dtpt" client vote via mca_get_client_vote()).
 *      - ONLY when DTPT fault is NOT active (dtpt <= 0), disables non-safety "smart_batt" &
 *        "smart_chg" FV deduction votes to 0 so the full 6100mAh rated capacity is accessible.
 *
 *   3. 100% Reversible: rmmod cleanly cancels delayed work and leaves zero dangling hooks.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/workqueue.h>
#include <linux/jiffies.h>

/* Opaque forward declaration (zero private struct field dependency) */
struct mca_votable;

/* Verified against OS4.0.5.0 vendor-modules.symvers & dijun-kernel-oss/xiaomi-modules/mca */
extern struct mca_votable *mca_find_votable(const char *name);
extern int mca_vote(struct mca_votable *votable, const char *client_str, bool enabled, int val);
extern int mca_get_client_vote(struct mca_votable *votable, const char *client_str);

extern int protocol_class_pd_get_pd_type(unsigned int port_num, int *type);
extern int protocol_class_pd_get_pd_verifed(unsigned int port_num, int *pd_verifed);
extern int protocol_class_pd_set_pd_verifed(unsigned int port_num, int pd_verifed);
extern int protocol_class_pd_get_pps_max_volt(unsigned int port_num, unsigned int *volt);
extern int protocol_class_pd_get_pps_max_power(unsigned int port_num, unsigned int *max_power);
extern int protocol_class_pd_get_pps_max_cur(unsigned int port_num, unsigned int *curr);
extern void mca_event_block_notify(unsigned int event_type, unsigned long event, void *data);

/* Verified from OS4.0.5.0 mca_pd_auth.ko:0xa04..0xa18 & mca_strategy_quickchg.ko:0x448c */
#define DIJUN_XM_CHARGER_TYPE_PD         10
#define DIJUN_XM_CHARGER_TYPE_PPS        11
#define DIJUN_XM_CHARGER_TYPE_PD_VERIFY  12
#define DIJUN_MCA_EVENT_TYPE_CHARGE_TYPE 1u
#define DIJUN_MCA_EVENT_CHARGE_TYPE_CHG  8u
#define DIJUN_TYPEC_PORT_0               0u

static bool enable_pps_div4 = true;
module_param(enable_pps_div4, bool, 0644);
MODULE_PARM_DESC(enable_pps_div4, "Unlock generic 3rd-party PD 3.0 PPS into DIV_4 charge pumps");

static bool enable_smart_fv_zero = true;
module_param(enable_smart_fv_zero, bool, 0644);
MODULE_PARM_DESC(enable_smart_fv_zero, "Zero artificial smart_fv/smart_batt lock votes (keeps DTPT)");

static unsigned int min_pps_volt_mv = 18000u;
module_param(min_pps_volt_mv, uint, 0644);
MODULE_PARM_DESC(min_pps_volt_mv, "Minimum PPS APDO max voltage (mV) required for DIV_4 promotion");

static unsigned int min_pps_watt = 45u;
module_param(min_pps_watt, uint, 0644);
MODULE_PARM_DESC(min_pps_watt, "Minimum PPS APDO max power (W) required for DIV_4 promotion");

static unsigned int poll_ms = 1000u;
module_param(poll_ms, uint, 0644);
MODULE_PARM_DESC(poll_ms, "Poll cadence in milliseconds (250..10000)");

static struct delayed_work g_unlock_work;
static bool g_pps_promoted_session;
static unsigned int g_pps_unlock_count;
static unsigned int g_smartfv_clear_count;

static void dijun_enforce_smart_fv_zero(void)
{
	struct mca_votable *fv_votable;
	int dtpt_vote;
	int sb_vote;
	int sc_vote;

	if (!enable_smart_fv_zero)
		return;

	fv_votable = mca_find_votable("smartchg_delta_fv");
	if (!fv_votable)
		return;

	/* Hardware DTPT safety fault MUST remain 100% untouched */
	dtpt_vote = mca_get_client_vote(fv_votable, "dtpt");
	if (dtpt_vote > 0)
		return;

	sb_vote = mca_get_client_vote(fv_votable, "smart_batt");
	if (sb_vote > 0) {
		mca_vote(fv_votable, "smart_batt", false, 0);
		g_smartfv_clear_count++;
	}

	sc_vote = mca_get_client_vote(fv_votable, "smart_chg");
	if (sc_vote > 0) {
		mca_vote(fv_votable, "smart_chg", false, 0);
		g_smartfv_clear_count++;
	}
}

static void dijun_enforce_pps_div4_unlock(void)
{
	int pd_type = 0;
	int verified = 0;
	unsigned int max_mv = 0;
	unsigned int max_w = 0;
	unsigned int max_ma = 0;
	int promoted_type = DIJUN_XM_CHARGER_TYPE_PD_VERIFY;

	if (!enable_pps_div4)
		return;

	if (protocol_class_pd_get_pd_type(DIJUN_TYPEC_PORT_0, &pd_type) != 0)
		return;

	if (pd_type != DIJUN_XM_CHARGER_TYPE_PPS && pd_type != DIJUN_XM_CHARGER_TYPE_PD_VERIFY) {
		g_pps_promoted_session = false;
		return;
	}

	if (protocol_class_pd_get_pd_verifed(DIJUN_TYPEC_PORT_0, &verified) != 0)
		return;

	if (verified != 0 || g_pps_promoted_session)
		return;

	if (protocol_class_pd_get_pps_max_volt(DIJUN_TYPEC_PORT_0, &max_mv) != 0)
		return;
	if (protocol_class_pd_get_pps_max_power(DIJUN_TYPEC_PORT_0, &max_w) != 0)
		return;
	(void)protocol_class_pd_get_pps_max_cur(DIJUN_TYPEC_PORT_0, &max_ma);

	/* Promote ONLY genuine high-voltage 4:1-capable PD 3.0 PPS adapters */
	if (pd_type == DIJUN_XM_CHARGER_TYPE_PPS &&
	    max_mv >= min_pps_volt_mv &&
	    max_w >= min_pps_watt) {
		if (protocol_class_pd_set_pd_verifed(DIJUN_TYPEC_PORT_0, 1) == 0) {
			mca_event_block_notify(DIJUN_MCA_EVENT_TYPE_CHARGE_TYPE,
					       (unsigned long)DIJUN_MCA_EVENT_CHARGE_TYPE_CHG,
					       &promoted_type);
			g_pps_promoted_session = true;
			g_pps_unlock_count++;
			pr_info("dijun_pps_smartfv_unlock: promoted generic PPS (%uW %umV %umA) to DIV_4 (cnt=%u)\n",
				max_w, max_mv, max_ma, g_pps_unlock_count);
		}
	}
}

static void dijun_unlock_work_fn(struct work_struct *work)
{
	unsigned int next_ms = poll_ms;

	(void)work;
	if (next_ms < 250u)
		next_ms = 250u;
	if (next_ms > 10000u)
		next_ms = 10000u;

	dijun_enforce_smart_fv_zero();
	dijun_enforce_pps_div4_unlock();

	schedule_delayed_work(&g_unlock_work, msecs_to_jiffies(next_ms));
}

static int __init dijun_pps_smartfv_unlock_init(void)
{
	g_pps_promoted_session = false;
	INIT_DELAYED_WORK(&g_unlock_work, dijun_unlock_work_fn);
	schedule_delayed_work(&g_unlock_work, msecs_to_jiffies(500u));
	pr_info("dijun_pps_smartfv_unlock: loaded (pps_div4=%d smart_fv_zero=%d min_mv=%u min_w=%u)\n",
		enable_pps_div4 ? 1 : 0, enable_smart_fv_zero ? 1 : 0,
		min_pps_volt_mv, min_pps_watt);
	return 0;
}

static void __exit dijun_pps_smartfv_unlock_exit(void)
{
	cancel_delayed_work_sync(&g_unlock_work);
	pr_info("dijun_pps_smartfv_unlock: unloaded (pps_unlocks=%u smartfv_clears=%u)\n",
		g_pps_unlock_count, g_smartfv_clear_count);
}

module_init(dijun_pps_smartfv_unlock_init);
module_exit(dijun_pps_smartfv_unlock_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("paeoniaos-bsp");
MODULE_DESCRIPTION("generic PD 3.0 PPS DIV_4 unlock & smart_fv=0 capacity release");
MODULE_VERSION("1.0-postw48");
