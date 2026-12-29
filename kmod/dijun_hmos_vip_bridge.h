/* SPDX-License-Identifier: GPL-2.0 */
/*
 * dijun_hmos_vip_bridge.h - Frame-aware HarmonyOS RTG, QoS & Auth Control
 * UAPI and portable state machine for Xiaomi 15S Pro (XRING O1 / Linux 6.18.32-4k).
 *
 * Verified against 5 authoritative sources:
 *   1. Donor 207.0.0.115 libqos.z.so & libframe_ui_intf.z.so AArch64 disassembly
 *   2. OpenHarmony kernel_linux_6.6 kernel/sched/rtg/{rtg_ctrl.h,rtg_ctrl.c,frame_rtg.c}
 *   3. OpenHarmony kernel_linux_common_modules qos_auth/{auth_ctrl,qos_ctrl}
 *   4. Donor .115 SELinux system_common.cil & qos_manager_ext.cfg / init.sched.cfg
 *   5. XRING O1 OS4.0.5.0 exported symbols: set_vip_prio, restore_vip_prio,
 *      on_hwc_fence_signal, sched_setattr_nocheck, set_user_nice.
 *
 * Zero task_struct layout mutation. Dual-compilable for kernel & host 3-mode tests.
 */
#ifndef DIJUN_HMOS_VIP_BRIDGE_H
#define DIJUN_HMOS_VIP_BRIDGE_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#include <linux/string.h>
#include <linux/errno.h>
#else
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#include <sys/ioctl.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
#endif

#define DIJUN_QOS_CTRL_MAGIC        0xccU
#define DIJUN_QOS71_CTRL_MAGIC      0x71U /* 'q' (.130 dev_qos_sched) */
#define DIJUN_RTG_CTRL_MAGIC        0xabU
#define DIJUN_AUTH_CTRL_MAGIC       0xcdU
#define DIJUN_SCHED_FUS_MAGIC       0xa5U
#define DIJUN_HISI_PERF_MAGIC       0x78U /* 'x' */
#define DIJUN_HISI_PERF_NR_RELATED_TID  0x05U
#define DIJUN_HISI_PERF_NR_SET_TASK_DDL 0x0bU
#define DIJUN_HISI_PERF_NR_GET_DEV_CAP  0x18U
#define DIJUN_HISI_PERF_NR_RT_EXT_PRIO  0x19U
#define DIJUN_HISI_PERF_NR_MIN_UTIL     0x1cU
#define DIJUN_HISI_PERF_NR_MAX_UTIL     0x23U
#define DIJUN_HISI_PERF_NR_NO_SMT       0x29U
#define DIJUN_HISI_PERF_NR_GET_TASK_PID 0x30U
#define DIJUN_HISI_PERF_NR_SET_FLO_CFG  0x33U
#define DIJUN_HISI_PERF_NR_SET_DDR_SCN  0x34U
#define DIJUN_HISI_PERF_NR_SET_MARCH    0x35U
#define DIJUN_HISI_PERF_NR_CLUSTER_FREQ 0x39U
#define DIJUN_HISI_PERF_NR_GET_TID_AMU  0x3aU
#define DIJUN_HISI_PERF_NR_HIDE_RT      0x3eU
#define DIJUN_HISI_PERF_NR_PROC_MAX_UTIL 0x3fU
#define DIJUN_HISI_PERF_UTIL_MAX        1024U
#define DIJUN_HISI_PERF_RELATED_MAX     512U
#define DIJUN_HISI_PERF_PROC_MAX_THREADS 512U
#define DIJUN_HISI_PERF_CLUSTER_SLOTS   8U
#define DIJUN_HISI_PERF_DEV_CAP_VAL     0x7ULL

#define DIJUN_QOS_LEVEL_MIN         0U
#define DIJUN_QOS_LEVEL_MAX         6U
#define DIJUN_QOS_NR_LEVELS         7U
#define DIJUN_QOS_POLICY_SLOTS      7U
#define DIJUN_QOS_POLICY_TYPES_MAX  8U
#define DIJUN_QOS_USER_SET_MAX      5U

#define DIJUN_VIP_TRACK_CAP         128U
#define DIJUN_AUTH_TRACK_CAP        64U
#define DIJUN_RTG_GROUP_CAP         63U
#define DIJUN_RTG_LIST_MAX          16U
#define DIJUN_RTG_BASE_GRP_ID       2
#define DIJUN_RTG_MAX_TID_NUM       5U
#define DIJUN_RTG_GRP_THREAD_CAP    16U
#define DIJUN_RTG_STR_MAX           256U

#define DIJUN_UID_ROOT              0U
#define DIJUN_UID_SYSTEM            1000U
#define DIJUN_UID_GRAPHICS          1003U
#define DIJUN_UID_RESSCHED          1096U

/* QoS policy flags (oh-common-mods/qos_auth/include/qos_ctrl.h) */
#define DIJUN_QOS_FLAG_NICE         0x01U
#define DIJUN_QOS_FLAG_LATENCY_NICE 0x02U
#define DIJUN_QOS_FLAG_UCLAMP       0x04U
#define DIJUN_QOS_FLAG_RT           0x08U
#define DIJUN_QOS_FLAG_ALL          0x0fU

/* Exact HarmonyOS libqos.z.so qos_ctrl operations */
enum dijun_qos_op_type {
	DIJUN_QOS_OP_APPLY = 1,
	DIJUN_QOS_OP_LEAVE = 2,
	DIJUN_QOS_OP_GET   = 3,
	DIJUN_QOS_OP_MAX
};

/* Exact HarmonyOS auth_ctrl operations (magic 0xcd) */
enum dijun_auth_op_type {
	DIJUN_AUTH_OP_ENABLE = 1,
	DIJUN_AUTH_OP_DELETE = 2,
	DIJUN_AUTH_OP_GET    = 3,
	DIJUN_AUTH_OP_SWITCH = 4,
	DIJUN_AUTH_OP_MAX
};

enum dijun_auth_status_type {
	DIJUN_AUTH_STATUS_DISABLED      = 1,
	DIJUN_AUTH_STATUS_SYSTEM_SERVER = 2,
	DIJUN_AUTH_STATUS_FOREGROUND    = 3,
	DIJUN_AUTH_STATUS_BACKGROUND    = 4,
	DIJUN_AUTH_STATUS_DEAD          = 5,
	DIJUN_AUTH_STATUS_MAX
};

/* Exact RTG command numbers (oh-kernel-6.6/include/linux/sched/rtg_ctrl.h & .115) */
enum dijun_rtg_cmdid {
	DIJUN_RTG_NR_SET_ENABLE       = 1,
	DIJUN_RTG_NR_SET_RTG          = 2,
	DIJUN_RTG_NR_SET_CONFIG       = 3,
	DIJUN_RTG_NR_SET_RTG_ATTR     = 4,
	DIJUN_RTG_NR_BEGIN_FRAME_FREQ = 5,
	DIJUN_RTG_NR_END_FRAME_FREQ   = 6,
	DIJUN_RTG_NR_END_SCENE        = 7,
	DIJUN_RTG_NR_SET_MIN_UTIL     = 8,
	DIJUN_RTG_NR_SET_MARGIN       = 9,
	DIJUN_RTG_NR_LIST_RTG         = 10,
	DIJUN_RTG_NR_LIST_RTG_THREAD  = 11,
	DIJUN_RTG_NR_SEARCH_RTG       = 12,
	DIJUN_RTG_NR_GET_ENABLE       = 13,
	DIJUN_RTG_NR_HWC_FENCE_SIGNAL = 15,
};

/* Exact grp_ctrl_cmd in rtg_ctrl.h & libframe_ui_intf.z.so */
enum dijun_rtg_grp_ctrl_cmd {
	DIJUN_CMD_CREATE_RTG_GRP    = 0,
	DIJUN_CMD_ADD_RTG_THREAD    = 1,
	DIJUN_CMD_REMOVE_RTG_THREAD = 2,
	DIJUN_CMD_CLEAR_RTG_GRP     = 3,
	DIJUN_CMD_DESTROY_RTG_GRP   = 4,
};

/* Exact 16-byte layout used by QosApplyForOther / QosLeaveForOther / QosGetForOther */
struct dijun_qos_ctrl_data {
	int pid;
	unsigned int type;
	unsigned int level;
	int qos;
};

/* Exact 28-byte (0x1c) layout used by HarmonyOS 7.0 .115 libqos.z.so (ioctl 0xc01ccc01) */
struct dijun_qos_ctrl_data_28 {
	int pid;
	unsigned int type;
	unsigned int level;
	int qos;
	int static_qos;
	int dynamic_qos;
	unsigned int reserved;
};

/* Exact 24-byte per-level policy item (7 * 24 + 8 = 176 = 0xb0 bytes) */
struct dijun_qos_policy_item {
	int nice;
	int latency_nice;
	int uclamp_min;
	int uclamp_max;
	unsigned int rt_sched_priority;
	unsigned int policy_flag;
};

/* Exact 176-byte (0xb0) layout used by QosPolicySet (ioctl 0xc0b0cc02) */
struct dijun_qos_policy_datas {
	int policy_type;
	unsigned int policy_flag;
	struct dijun_qos_policy_item policys[DIJUN_QOS_POLICY_SLOTS];
};

/* Exact 20-byte (0x14) layout used by /dev/auth_ctrl (ioctl 0xc014cd01) */
struct dijun_auth_ctrl_data {
	unsigned int pid;
	unsigned int type;
	unsigned int rtg_ua_flag;
	unsigned int qos_ua_flag;
	unsigned int status;
};

/* Exact 16-byte 64-bit & 12-byte 32-bit compat layouts for EnableRtg / GetRtgEnable */
struct dijun_rtg_enable_data {
	int enable;
	int len;
	u64 data_ptr;
};

struct dijun_rtg_enable_data32 {
	s32 enable;
	s32 len;
	u32 data_ptr;
};

/* Exact 16-byte 64-bit & 12-byte 32-bit compat layouts for RTG string commands */
struct dijun_rtg_str_data {
	int type;
	int len;
	u64 data_ptr;
};

static inline bool dijun_vip_looks_like_rtg_grp_64(const struct dijun_rtg_str_data *sd)
{
	int grp_type;
	int rt_cnt;

	if (!sd)
		return false;
	if (sd->type < DIJUN_CMD_CREATE_RTG_GRP || sd->type > DIJUN_CMD_DESTROY_RTG_GRP)
		return false;
	grp_type = (int)(u32)(sd->data_ptr & 0xffffffffULL);
	rt_cnt = (int)(u32)(sd->data_ptr >> 32);
	return grp_type >= 0 && grp_type <= 8 && rt_cnt >= 0 && rt_cnt <= 16;
}

struct dijun_rtg_str_data32 {
	s32 type;
	s32 len;
	u32 data_ptr;
};

/* Exact 8-byte struct proc_state_data used by .115 BeginFrameFreq..SearchRtgForTid */
struct dijun_rtg_proc_state_data {
	int grp_id;
	int state_param;
};

/* Exact 40-byte (0x28) struct rtg_grp_data used by .115 CreateNewRtgGrp / AddThreadToRtg */
struct dijun_rtg_grp_data {
	int rtg_cmd;
	int grp_id;
	int grp_type;
	int rt_cnt;
	int tid_num;
	int tids[DIJUN_RTG_MAX_TID_NUM];
};

/* Query active RTG group IDs (LIST_RTG = 0xab0a, UAPI size fixed at 68B) */
struct dijun_rtg_info_data {
	int rtg_num;
	int rtg_ids[DIJUN_RTG_LIST_MAX];
};

/* Extended frame / HWC fence notification payload (legacy & explicit fence cmd 15) */
struct dijun_rtg_frame_data {
	int group_id;
	int state;
	int margin;
	int fence_type;
	u64 timestamp_ns;
};

/* Exact 8-byte payload used by .130 librtg_interface.z.so SetTaskMinUtil (0x4008781c) */
struct dijun_hisi_perf_task_min_util {
	s32 pid;
	u32 util;
};

/*
 * Byte-verified 1.13.0 /dev/hisi_perf_ctrl payloads (sysmgr.elf @ 0x2f2dac, 0x86f4a8..0x871814).
 * Note: opaque external subcalls (0x01/0x04/0x11/0x12/0x14/0x15/0x22/0x24/0x25/0x36/0x37/0x38)
 * and HW-owned knobs (0x0c/0x0e/0x1b/0x28) are intentionally NOT fabricated and return -EOPNOTSUPP.
 */
struct dijun_hisi_perf_related_tid {
	s32 pid;
	u32 num;
	s32 tids[DIJUN_HISI_PERF_RELATED_MAX];
};

struct dijun_hisi_perf_task_ddl {
	s32 pid;
	u32 ddl_level;
	u32 reserved;
};

struct dijun_hisi_perf_task_val {
	s32 pid;
	u32 val;
};

struct dijun_hisi_perf_task_pid {
	s32 tid;
	s32 tgid;
};

struct dijun_hisi_perf_cluster_freq {
	u32 cluster;
	u32 freq;
};

/* Byte-verified 1.13.0 /dev/qos_sched_ctrl magic 0x71 ('q') payloads (sysmgr.elf @ 0x7a5864) */
struct dijun_qos71_thread_stat {
	s32 tid;
	s32 qos;
};

struct dijun_qos71_uclamp_req {
	s32 tid;
	u32 util;
};

struct dijun_qos71_rt_policy {
	s32 tid;
	u32 policy;
	u32 prio;
};

struct dijun_qos71_load_trans {
	s32 tid;
	u32 param;
};

/* Byte-verified 1.13.0 sched_fus_grp (magic 0xa5) contract structs (sysmgr.elf @ 0x7a65e0) */
struct dijun_sched_fus_join {
	s32 grp_id;
	s32 tid_or_arg;
	u32 op;
};

struct dijun_sched_fus_cfg {
	u32 grp_id;
	u32 cmd;
	u32 data[4];
};

/* Canonical ioctl command macros */
#define DIJUN_QOS_CTRL_BASIC_OP         _IOWR(DIJUN_QOS_CTRL_MAGIC, 1, struct dijun_qos_ctrl_data)
#define DIJUN_QOS_CTRL_BASIC_OP_28      _IOWR(DIJUN_QOS_CTRL_MAGIC, 1, struct dijun_qos_ctrl_data_28)
#define DIJUN_QOS_CTRL_POLICY_OP        _IOWR(DIJUN_QOS_CTRL_MAGIC, 2, struct dijun_qos_policy_datas)
#define DIJUN_AUTH_CTRL_BASIC_OP        _IOWR(DIJUN_AUTH_CTRL_MAGIC, 1, struct dijun_auth_ctrl_data)

#define DIJUN_QOS71_CMD_SET_THREAD_QOS  _IOWR(DIJUN_QOS71_CTRL_MAGIC, 0x02, struct dijun_qos71_thread_stat)
#define DIJUN_QOS71_CMD_SET_PROC_QOS    _IOWR(DIJUN_QOS71_CTRL_MAGIC, 0x04, struct dijun_qos71_thread_stat)
#define DIJUN_QOS71_CMD_LOAD_TRANS      _IOW(DIJUN_QOS71_CTRL_MAGIC, 0x2d, struct dijun_qos71_load_trans)
#define DIJUN_QOS71_CMD_MIN_UCLAMP      _IOW(DIJUN_QOS71_CTRL_MAGIC, 0x65, struct dijun_qos71_uclamp_req)
#define DIJUN_QOS71_CMD_MAX_UCLAMP      _IOW(DIJUN_QOS71_CTRL_MAGIC, 0x66, struct dijun_qos71_uclamp_req)
#define DIJUN_QOS71_CMD_SET_RT_POLICY   _IOW(DIJUN_QOS71_CTRL_MAGIC, 0x67, struct dijun_qos71_rt_policy)
#define DIJUN_QOS71_CMD_SET_RT_POL_SMGR 0x40087167U

#define DIJUN_SCHED_FUS_CMD_CREATE      0x0000a500U
#define DIJUN_SCHED_FUS_CMD_DELETE      _IOWR(DIJUN_SCHED_FUS_MAGIC, 0x01, u32)
#define DIJUN_SCHED_FUS_CMD_JOIN        _IOWR(DIJUN_SCHED_FUS_MAGIC, 0x02, struct dijun_sched_fus_join)
#define DIJUN_SCHED_FUS_CMD_SET_CONFIG  _IOWR(DIJUN_SCHED_FUS_MAGIC, 0x03, struct dijun_sched_fus_cfg)

#define DIJUN_HISI_PERF_CMD_RELATED_TID  _IOWR(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_RELATED_TID, struct dijun_hisi_perf_related_tid)
#define DIJUN_HISI_PERF_CMD_SET_TASK_DDL _IOW(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_SET_TASK_DDL, struct dijun_hisi_perf_task_ddl)
#define DIJUN_HISI_PERF_CMD_GET_DEV_CAP  _IOR(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_GET_DEV_CAP, u64)
#define DIJUN_HISI_PERF_CMD_RT_EXT_PRIO  _IOW(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_RT_EXT_PRIO, struct dijun_hisi_perf_task_val)
#define DIJUN_HISI_PERF_CMD_MIN_UTIL     _IOW(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_MIN_UTIL, struct dijun_hisi_perf_task_min_util)
#define DIJUN_HISI_PERF_CMD_MAX_UTIL     _IOW(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_MAX_UTIL, struct dijun_hisi_perf_task_min_util)
#define DIJUN_HISI_PERF_CMD_NO_SMT       _IOW(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_NO_SMT, struct dijun_hisi_perf_task_val)
#define DIJUN_HISI_PERF_CMD_GET_TASK_PID _IOWR(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_GET_TASK_PID, struct dijun_hisi_perf_task_pid)
#define DIJUN_HISI_PERF_CMD_CLUSTER_FREQ _IOW(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_CLUSTER_FREQ, struct dijun_hisi_perf_cluster_freq)
#define DIJUN_HISI_PERF_CMD_HIDE_RT      _IOW(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_HIDE_RT, struct dijun_hisi_perf_task_val)
#define DIJUN_HISI_PERF_CMD_PROC_MAX_UTIL _IOW(DIJUN_HISI_PERF_MAGIC, DIJUN_HISI_PERF_NR_PROC_MAX_UTIL, struct dijun_hisi_perf_task_min_util)

/* Donor .115 & OpenHarmony 64-bit RTG ioctl encodings */
#define DIJUN_RTG_CMD_SET_ENABLE        _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_ENABLE, struct dijun_rtg_enable_data)
#define DIJUN_RTG_CMD_SET_RTG           _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_RTG, struct dijun_rtg_str_data)
#define DIJUN_RTG_CMD_SET_RTG_GRP       _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_RTG, struct dijun_rtg_grp_data)
#define DIJUN_RTG_CMD_SET_CONFIG        _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_CONFIG, struct dijun_rtg_str_data)
#define DIJUN_RTG_CMD_SET_RTG_ATTR      _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_RTG_ATTR, struct dijun_rtg_str_data)
#define DIJUN_RTG_CMD_BEGIN_FRAME_FREQ  _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_BEGIN_FRAME_FREQ, struct dijun_rtg_proc_state_data)
#define DIJUN_RTG_CMD_END_FRAME_FREQ    _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_END_FRAME_FREQ, struct dijun_rtg_proc_state_data)
#define DIJUN_RTG_CMD_END_SCENE         _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_END_SCENE, struct dijun_rtg_proc_state_data)
#define DIJUN_RTG_CMD_SET_MIN_UTIL      _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_MIN_UTIL, struct dijun_rtg_proc_state_data)
#define DIJUN_RTG_CMD_SET_MARGIN        _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_MARGIN, struct dijun_rtg_proc_state_data)
#define DIJUN_RTG_CMD_LIST_RTG          _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_LIST_RTG, struct dijun_rtg_info_data)
#define DIJUN_RTG_CMD_LIST_RTG_THREAD   _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_LIST_RTG_THREAD, struct dijun_rtg_grp_data)
#define DIJUN_RTG_CMD_SEARCH_RTG        _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SEARCH_RTG, struct dijun_rtg_proc_state_data)
#define DIJUN_RTG_CMD_GET_ENABLE        _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_GET_ENABLE, struct dijun_rtg_enable_data)
#define DIJUN_RTG_CMD_HWC_FENCE_SIGNAL  _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_HWC_FENCE_SIGNAL, struct dijun_rtg_frame_data)

/* 32-bit compat RTG ioctl encodings */
#define DIJUN_RTG_CMD_SET_ENABLE_32     _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_ENABLE, struct dijun_rtg_enable_data32)
#define DIJUN_RTG_CMD_SET_RTG_32        _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_RTG, struct dijun_rtg_str_data32)
#define DIJUN_RTG_CMD_SET_CONFIG_32     _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_CONFIG, struct dijun_rtg_str_data32)
#define DIJUN_RTG_CMD_SET_RTG_ATTR_32   _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_SET_RTG_ATTR, struct dijun_rtg_str_data32)
#define DIJUN_RTG_CMD_GET_ENABLE_32     _IOWR(DIJUN_RTG_CTRL_MAGIC, DIJUN_RTG_NR_GET_ENABLE, struct dijun_rtg_enable_data32)

/* Compile-time ABI size assertions matching .115 binary encodings */
typedef char dijun_assert_qos_ctrl_16b[(sizeof(struct dijun_qos_ctrl_data) == 16) ? 1 : -1];
typedef char dijun_assert_qos_ctrl_28b[(sizeof(struct dijun_qos_ctrl_data_28) == 28) ? 1 : -1];
typedef char dijun_assert_qos_pol_176b[(sizeof(struct dijun_qos_policy_datas) == 0xb0) ? 1 : -1];
typedef char dijun_assert_auth_ctrl_20b[(sizeof(struct dijun_auth_ctrl_data) == 20) ? 1 : -1];
typedef char dijun_assert_rtg_en_16b[(sizeof(struct dijun_rtg_enable_data) == 16) ? 1 : -1];
typedef char dijun_assert_rtg_en32_12b[(sizeof(struct dijun_rtg_enable_data32) == 12) ? 1 : -1];
typedef char dijun_assert_rtg_str_16b[(sizeof(struct dijun_rtg_str_data) == 16) ? 1 : -1];
typedef char dijun_assert_rtg_str32_12b[(sizeof(struct dijun_rtg_str_data32) == 12) ? 1 : -1];
typedef char dijun_assert_rtg_state_8b[(sizeof(struct dijun_rtg_proc_state_data) == 8) ? 1 : -1];
typedef char dijun_assert_rtg_grp_40b[(sizeof(struct dijun_rtg_grp_data) == 40) ? 1 : -1];
typedef char dijun_assert_rtg_info_68b[(sizeof(struct dijun_rtg_info_data) == 68) ? 1 : -1];
typedef char dijun_assert_hisi_perf_min_util_8b[(sizeof(struct dijun_hisi_perf_task_min_util) == 8) ? 1 : -1];
_Static_assert(sizeof(struct dijun_hisi_perf_related_tid) == 0x808U, "related_tid must be 2056B");
_Static_assert(sizeof(struct dijun_hisi_perf_task_ddl) == 0x0cU, "task_ddl must be 12B");
_Static_assert(sizeof(struct dijun_hisi_perf_task_val) == 0x08U, "task_val must be 8B");
_Static_assert(sizeof(struct dijun_hisi_perf_task_pid) == 0x08U, "task_pid must be 8B");
_Static_assert(sizeof(struct dijun_hisi_perf_cluster_freq) == 0x08U, "cluster_freq must be 8B");
_Static_assert(sizeof(struct dijun_qos71_thread_stat) == 0x08U, "qos71 thread_stat must be 8B");
_Static_assert(sizeof(struct dijun_qos71_uclamp_req) == 0x08U, "qos71 uclamp_req must be 8B");
_Static_assert(sizeof(struct dijun_qos71_rt_policy) == 0x0cU, "qos71 rt_policy must be 12B");
_Static_assert(sizeof(struct dijun_qos71_load_trans) == 0x08U, "qos71 load_trans must be 8B");
_Static_assert(sizeof(struct dijun_sched_fus_join) == 0x0cU, "sched_fus join must be 12B");
_Static_assert(sizeof(struct dijun_sched_fus_cfg) == 0x18U, "sched_fus cfg must be 24B");
_Static_assert(DIJUN_HISI_PERF_CMD_RELATED_TID == 0xc8087805U, "0xc8087805");
_Static_assert(DIJUN_HISI_PERF_CMD_SET_TASK_DDL == 0x400c780bU, "0x400c780b");
_Static_assert(DIJUN_HISI_PERF_CMD_GET_DEV_CAP == 0x80087818U, "0x80087818");
_Static_assert(DIJUN_HISI_PERF_CMD_RT_EXT_PRIO == 0x40087819U, "0x40087819");
_Static_assert(DIJUN_HISI_PERF_CMD_MIN_UTIL == 0x4008781cU, "0x4008781c");
_Static_assert(DIJUN_HISI_PERF_CMD_MAX_UTIL == 0x40087823U, "0x40087823");
_Static_assert(DIJUN_HISI_PERF_CMD_NO_SMT == 0x40087829U, "0x40087829");
_Static_assert(DIJUN_HISI_PERF_CMD_GET_TASK_PID == 0xc0087830U, "0xc0087830");
_Static_assert(DIJUN_HISI_PERF_CMD_CLUSTER_FREQ == 0x40087839U, "0x40087839");
_Static_assert(DIJUN_HISI_PERF_CMD_HIDE_RT == 0x4008783eU, "0x4008783e");
_Static_assert(DIJUN_HISI_PERF_CMD_PROC_MAX_UTIL == 0x4008783fU, "0x4008783f");
_Static_assert(DIJUN_QOS71_CMD_SET_THREAD_QOS == 0xc0087102U, "0xc0087102");
_Static_assert(DIJUN_QOS71_CMD_SET_PROC_QOS == 0xc0087104U, "0xc0087104");
_Static_assert(DIJUN_QOS71_CMD_LOAD_TRANS == 0x4008712dU, "0x4008712d");
_Static_assert(DIJUN_QOS71_CMD_MIN_UCLAMP == 0x40087165U, "0x40087165");
_Static_assert(DIJUN_QOS71_CMD_MAX_UCLAMP == 0x40087166U, "0x40087166");
_Static_assert(DIJUN_QOS71_CMD_SET_RT_POLICY == 0x400c7167U, "0x400c7167");
_Static_assert(DIJUN_SCHED_FUS_CMD_DELETE == 0xc004a501U, "0xc004a501");
_Static_assert(DIJUN_SCHED_FUS_CMD_JOIN == 0xc00ca502U, "0xc00ca502");
_Static_assert(DIJUN_SCHED_FUS_CMD_SET_CONFIG == 0xc018a503U, "0xc018a503");

/* WALT RTG dynamic group bounds (walt.c: DEFAULT_CGROUP_COLOC_ID=1 reserved, MAX=20 -> 2..19) */
#define DIJUN_WALT_RTG_ID_MIN       2
#define DIJUN_WALT_RTG_ID_MAX       19
#define DIJUN_WALT_RTG_SLOTS        18U

static inline unsigned int dijun_map_rtg_to_walt_gid(int rtg_grp_id)
{
	if (rtg_grp_id <= 0)
		return 0U;
	if (rtg_grp_id < DIJUN_WALT_RTG_ID_MIN)
		return (unsigned int)DIJUN_WALT_RTG_ID_MIN;
	return (unsigned int)(DIJUN_WALT_RTG_ID_MIN +
			      ((rtg_grp_id - DIJUN_WALT_RTG_ID_MIN) % (int)DIJUN_WALT_RTG_SLOTS));
}

static inline bool dijun_hisi_perf_allowed_when_disabled(unsigned int util)
{
	/* Always permit util==0 reset so tasks never remain clamped after disabling bridge. */
	return util == 0U;
}

struct dijun_vip_sched_req {
	int vip_prio;
	int nice;
	int uclamp_min;
	int uclamp_max;
	int rt_prio;
	unsigned int walt_group_id;
	bool reset_default;
};

struct dijun_vip_slot {
	int tid;
	int tgid;
	u64 start_time;
	u64 owner_tag;
	unsigned int qos_level;
	bool in_qos;
	int vip_prio;
	int nice;
	int uclamp_min;
	int uclamp_max;
	int rt_prio;
	int rtg_group;
	unsigned int walt_group_id;
	bool active;
};

struct dijun_rtg_group_entry {
	bool active;
	int grp_id;
	int grp_type;
	int rt_cnt;
	unsigned int frame_rate;
	int min_util;
	int margin;
	int frame_state;
	bool in_frame;
	u64 owner_tag;
	int owner_tgid;
	u64 frame_begin_ns;
	u64 last_frame_dur_ns;
	u64 frame_count;
	bool had_members;
	unsigned int tid_count;
	int tids[DIJUN_RTG_GRP_THREAD_CAP];
};

struct dijun_auth_entry {
	bool active;
	unsigned int tgid;
	unsigned int rtg_ua_flag;
	unsigned int qos_ua_flag;
	unsigned int status;
};

struct dijun_vip_caller_ctx {
	int tid;
	int tgid;
	u32 uid;
	bool cap_sys_nice;
	u64 owner_tag;
};

struct dijun_vip_bridge_ops {
	int (*apply_sched)(int tid, const struct dijun_vip_sched_req *req, void *ctx);
	int (*set_task_min_util)(int tid, unsigned int util, void *ctx);
	int (*set_walt_group)(int tid, unsigned int group_id, void *ctx);
	int (*signal_hwc_fence)(u64 ts_ns, int fence_type, void *ctx);
	bool (*query_task)(int tid, int *out_tgid, u32 *out_uid, u64 *out_start_time, void *ctx);
	void (*release_slot_ref)(unsigned int slot_idx, void *ctx);
	void (*bind_slot_ref)(unsigned int slot_idx, int tid, u64 start_time, void *ctx);
	u64 (*now_ns)(void *ctx);
	void *ctx;
	int (*set_task_max_util)(int tid, unsigned int util, void *ctx);
	int (*set_process_max_util)(int pid, unsigned int util, void *ctx);
	int (*set_task_rt_policy)(int tid, u32 policy, u32 prio, void *ctx);
};

struct dijun_vip_bridge_state {
	struct dijun_vip_slot slots[DIJUN_VIP_TRACK_CAP];
	struct dijun_rtg_group_entry rtg_groups[DIJUN_RTG_GROUP_CAP];
	struct dijun_auth_entry auth_entries[DIJUN_AUTH_TRACK_CAP];
	struct dijun_qos_policy_item policy_tables[DIJUN_QOS_POLICY_TYPES_MAX + 1U][DIJUN_QOS_POLICY_SLOTS];
	unsigned int policy_flags[DIJUN_QOS_POLICY_TYPES_MAX + 1U];
	bool policy_configured[DIJUN_QOS_POLICY_TYPES_MAX + 1U];
	bool rtg_enabled;
	bool load_freq_switch;
	int sched_cycle;
	int frame_max_util;
	int invalid_interval;
	unsigned int active_count;
	unsigned int active_rtg_groups;
	unsigned int active_auth_entries;
	u64 qos_apply_ok;
	u64 qos_leave_ok;
	u64 qos_get_ok;
	u64 qos_policy_ok;
	u64 qos_perm_denied;
	u64 qos_invalid;
	u64 auth_cmd_ok;
	u64 vip_direct_calls;
	u64 vip_fallback_calls;
	u64 sched_attr_calls;
	u64 sched_nice_fallback_calls;
	u64 sched_apply_failures;
	u64 rtg_cmd_ok;
	u64 rtg_grp_created;
	u64 rtg_grp_destroyed;
	u64 rtg_frame_begin_ok;
	u64 rtg_frame_end_ok;
	u64 rtg_margin_updates;
	u64 rtg_min_util_updates;
	u64 rtg_hwc_fence_calls;
	u64 rtg_hwc_fallback_calls;
	u64 reaped_exited_tasks;
	u64 owner_close_reclaims;
	u64 rtg_grp_reaped_orphans;
	u64 walt_rtg_bind_calls;
	u64 walt_rtg_detach_calls;
	u64 walt_rtg_fallback_calls;
	u64 hisi_perf_min_util_ok;
	u64 hisi_perf_unsupported;
	u64 hisi_perf_max_util_ok;
	u64 hisi_perf_proc_max_util_ok;
	u64 hisi_perf_ddl_ok;
	u64 hisi_perf_rt_ext_ok;
	u64 hisi_perf_cluster_freq_recorded;
	u32 last_cluster_freq_req[DIJUN_HISI_PERF_CLUSTER_SLOTS];
	u64 hisi_perf_stub_ok;
	u64 hisi_perf_query_ok;
	u64 qos71_cmd_ok;
	u64 qos71_rt_policy_ok;
};

static inline bool dijun_vip_is_privileged(const struct dijun_vip_caller_ctx *caller)
{
	if (!caller)
		return false;
	return caller->cap_sys_nice ||
	       caller->uid == DIJUN_UID_ROOT ||
	       caller->uid == DIJUN_UID_SYSTEM ||
	       caller->uid == DIJUN_UID_GRAPHICS ||
	       caller->uid == DIJUN_UID_RESSCHED;
}

/*
 * Map HarmonyOS QoS level (0..6) to XRING OS4 VIP priority (0..5).
 * Levels 0..2 use normal CFS (vip=0); Level 3 gets VIP 1; Levels 4..6 map to VIP 2/4/5.
 */
static inline int dijun_qos_level_to_vip_prio(unsigned int qos_level)
{
	switch (qos_level) {
	case 3U:
		return 1;
	case 4U:
		return 2;
	case 5U:
		return 4;
	case 6U:
		return 5;
	default:
		return 0;
	}
}

static inline void dijun_vip_init_default_policies(struct dijun_vip_bridge_state *st)
{
	static const int def_nice[DIJUN_QOS_POLICY_SLOTS] = { 10, 5, 0, -4, -8, -10, -15 };
	static const int def_umin[DIJUN_QOS_POLICY_SLOTS] = { 0, 0, 0, 128, 256, 384, 512 };
	static const int def_umax[DIJUN_QOS_POLICY_SLOTS] = { 512, 768, 1024, 1024, 1024, 1024, 1024 };
	static const int bg_nice[DIJUN_QOS_POLICY_SLOTS]  = { 15, 10, 5, 0, 0, -2, -4 };
	static const int bg_umax[DIJUN_QOS_POLICY_SLOTS]  = { 384, 512, 640, 768, 896, 1024, 1024 };
	unsigned int t, i;

	for (t = 0U; t <= DIJUN_QOS_POLICY_TYPES_MAX; t++) {
		st->policy_flags[t] = DIJUN_QOS_FLAG_NICE | DIJUN_QOS_FLAG_UCLAMP;
		/* Slots 1..4 correspond to OHOS QOS_POLICY_DEFAULT / SYSTEM_SERVER / FRONT / BACK */
		st->policy_configured[t] = (t >= 1U && t <= 4U);
		for (i = 0U; i < DIJUN_QOS_POLICY_SLOTS; i++) {
			if (t == DIJUN_AUTH_STATUS_BACKGROUND) {
				st->policy_tables[t][i].nice = bg_nice[i];
				st->policy_tables[t][i].latency_nice = bg_nice[i];
				st->policy_tables[t][i].uclamp_min = 0;
				st->policy_tables[t][i].uclamp_max = bg_umax[i];
				st->policy_tables[t][i].rt_sched_priority = 0U;
				st->policy_tables[t][i].policy_flag = st->policy_flags[t];
			} else {
				st->policy_tables[t][i].nice = def_nice[i];
				st->policy_tables[t][i].latency_nice = def_nice[i];
				st->policy_tables[t][i].uclamp_min = def_umin[i];
				st->policy_tables[t][i].uclamp_max = def_umax[i];
				st->policy_tables[t][i].rt_sched_priority = 0U;
				st->policy_tables[t][i].policy_flag = st->policy_flags[t];
			}
		}
	}
}

static inline void dijun_vip_bridge_state_init(struct dijun_vip_bridge_state *st)
{
	if (!st)
		return;
	memset(st, 0, sizeof(*st));
	st->rtg_enabled = true;
	st->load_freq_switch = true;
	st->sched_cycle = 4;
	st->frame_max_util = 1024;
	st->invalid_interval = 50;
	dijun_vip_init_default_policies(st);
}

static inline struct dijun_auth_entry *dijun_vip_find_auth(
	struct dijun_vip_bridge_state *st, unsigned int tgid, bool alloc_if_missing)
{
	unsigned int i;
	struct dijun_auth_entry *free_ent = NULL;

	for (i = 0U; i < DIJUN_AUTH_TRACK_CAP; i++) {
		if (st->auth_entries[i].active && st->auth_entries[i].tgid == tgid)
			return &st->auth_entries[i];
		if (!st->auth_entries[i].active && !free_ent)
			free_ent = &st->auth_entries[i];
	}
	if (!alloc_if_missing || !free_ent)
		return NULL;
	memset(free_ent, 0, sizeof(*free_ent));
	free_ent->active = true;
	free_ent->tgid = tgid;
	st->active_auth_entries++;
	return free_ent;
}

static inline struct dijun_rtg_group_entry *dijun_vip_find_rtg_group(
	struct dijun_vip_bridge_state *st, int grp_id)
{
	unsigned int i;

	if (!st || grp_id <= 0)
		return NULL;
	for (i = 0U; i < DIJUN_RTG_GROUP_CAP; i++) {
		if (st->rtg_groups[i].active && st->rtg_groups[i].grp_id == grp_id)
			return &st->rtg_groups[i];
	}
	return NULL;
}

static inline struct dijun_rtg_group_entry *dijun_vip_ensure_default_rtg(
	struct dijun_vip_bridge_state *st, int grp_id, u64 owner_tag, int owner_tgid)
{
	unsigned int i;
	struct dijun_rtg_group_entry *grp = dijun_vip_find_rtg_group(st, grp_id);

	if (grp)
		return grp;
	if (grp_id <= 0 || grp_id > 64)
		return NULL;
	for (i = 0U; i < DIJUN_RTG_GROUP_CAP; i++) {
		if (!st->rtg_groups[i].active) {
			grp = &st->rtg_groups[i];
			memset(grp, 0, sizeof(*grp));
			grp->active = true;
			grp->grp_id = grp_id;
			grp->grp_type = 1;
			grp->rt_cnt = 2;
			grp->frame_rate = 120U;
			grp->min_util = 256;
			grp->owner_tag = owner_tag;
			grp->owner_tgid = owner_tgid;
			st->active_rtg_groups++;
			st->rtg_grp_created++;
			return grp;
		}
	}
	return NULL;
}

static inline void dijun_vip_rollback_new_rtg(
	struct dijun_vip_bridge_state *st, struct dijun_rtg_group_entry *grp)
{
	if (!st || !grp || !grp->active || grp->tid_count != 0U)
		return;
	memset(grp, 0, sizeof(*grp));
	if (st->active_rtg_groups > 0U)
		st->active_rtg_groups--;
	if (st->rtg_grp_created > 0ULL)
		st->rtg_grp_created--;
}

static inline void dijun_vip_remove_tid_from_group_list(
	struct dijun_rtg_group_entry *grp, int tid)
{
	unsigned int i, j;

	if (!grp)
		return;
	for (i = 0U; i < grp->tid_count; i++) {
		if (grp->tids[i] == tid) {
			for (j = i; j + 1U < grp->tid_count; j++)
				grp->tids[j] = grp->tids[j + 1U];
			grp->tids[grp->tid_count - 1U] = 0;
			grp->tid_count--;
			return;
		}
	}
}

static inline int dijun_vip_add_tid_to_group_list(
	struct dijun_rtg_group_entry *grp, int tid)
{
	unsigned int i;
	int evicted = 0;

	if (!grp || tid <= 0)
		return 0;
	grp->had_members = true;
	for (i = 0U; i < grp->tid_count; i++) {
		if (grp->tids[i] == tid)
			return 0;
	}
	if (grp->tid_count < DIJUN_RTG_GRP_THREAD_CAP) {
		grp->tids[grp->tid_count++] = tid;
	} else {
		evicted = grp->tids[0];
		grp->tids[0] = tid;
	}
	return evicted;
}

static inline int dijun_vip_find_slot_idx(
	struct dijun_vip_bridge_state *st, int tid, bool alloc_if_missing,
	const struct dijun_vip_bridge_ops *ops)
{
	unsigned int i;
	int free_idx = -1;

	for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
		if (st->slots[i].active && st->slots[i].tid == tid)
			return (int)i;
		if (!st->slots[i].active && free_idx < 0)
			free_idx = (int)i;
	}
	if (!alloc_if_missing)
		return -1;
	if (free_idx < 0) {
		free_idx = 0;
		if (ops && ops->apply_sched && st->slots[0].tid > 0) {
			struct dijun_vip_sched_req rst;

			memset(&rst, 0, sizeof(rst));
			rst.uclamp_max = 1024;
			rst.walt_group_id = 0U;
			rst.reset_default = true;
			(void)ops->apply_sched(st->slots[0].tid, &rst, ops->ctx);
		}
		if (ops && ops->set_walt_group && st->slots[0].tid > 0 &&
		    st->slots[0].walt_group_id != 0U) {
			if (ops->set_walt_group(st->slots[0].tid, 0U, ops->ctx) == 0)
				st->walt_rtg_detach_calls++;
		}
		if (st->slots[0].rtg_group > 0) {
			struct dijun_rtg_group_entry *og =
				dijun_vip_find_rtg_group(st, st->slots[0].rtg_group);
			dijun_vip_remove_tid_from_group_list(og, st->slots[0].tid);
		}
		if (ops && ops->release_slot_ref)
			ops->release_slot_ref(0U, ops->ctx);
		if (st->active_count > 0U)
			st->active_count--;
	}
	memset(&st->slots[free_idx], 0, sizeof(st->slots[free_idx]));
	st->slots[free_idx].tid = tid;
	st->slots[free_idx].uclamp_max = 1024;
	st->slots[free_idx].active = true;
	st->active_count++;
	return free_idx;
}

static inline void dijun_vip_compute_effective_req(
	const struct dijun_vip_bridge_state *st,
	const struct dijun_vip_slot *slot,
	struct dijun_vip_sched_req *req)
{
	unsigned int pol_idx = DIJUN_AUTH_STATUS_SYSTEM_SERVER;
	const struct dijun_auth_entry *ae = NULL;
	unsigned int i;

	memset(req, 0, sizeof(*req));
	req->uclamp_max = 1024;

	if (!slot || (!slot->in_qos && (!st->rtg_enabled || slot->rtg_group <= 0))) {
		req->reset_default = true;
		return;
	}

	if (slot->tgid > 0) {
		for (i = 0U; i < DIJUN_AUTH_TRACK_CAP; i++) {
			if (st->auth_entries[i].active &&
			    (int)st->auth_entries[i].tgid == slot->tgid) {
				ae = &st->auth_entries[i];
				break;
			}
		}
	}
	if (ae && ae->status <= DIJUN_QOS_POLICY_TYPES_MAX && st->policy_configured[ae->status])
		pol_idx = ae->status;
	else if (st->policy_configured[1])
		pol_idx = 1U;

	if (slot->in_qos) {
		unsigned int lvl = (slot->qos_level <= DIJUN_QOS_LEVEL_MAX) ?
				   slot->qos_level : DIJUN_QOS_LEVEL_MAX;
		const struct dijun_qos_policy_item *pi = &st->policy_tables[pol_idx][lvl];
		unsigned int pflags = st->policy_flags[pol_idx];

		if (ae && ae->status == DIJUN_AUTH_STATUS_DISABLED) {
			req->vip_prio = 0;
		} else {
			req->vip_prio = dijun_qos_level_to_vip_prio(lvl);
			if (pflags & DIJUN_QOS_FLAG_NICE)
				req->nice = pi->nice;
			if (pflags & DIJUN_QOS_FLAG_UCLAMP) {
				req->uclamp_min = pi->uclamp_min;
				req->uclamp_max = (pi->uclamp_max > 0) ? pi->uclamp_max : 1024;
			}
			if ((pflags & DIJUN_QOS_FLAG_RT) && lvl >= 5U && pi->rt_sched_priority > 0U)
				req->rt_prio = (int)pi->rt_sched_priority;
		}
	}

	if (st->rtg_enabled && slot->rtg_group > 0) {
		const struct dijun_rtg_group_entry *grp = NULL;

		req->walt_group_id = dijun_map_rtg_to_walt_gid(slot->rtg_group);

		for (i = 0U; i < DIJUN_RTG_GROUP_CAP; i++) {
			if (st->rtg_groups[i].active &&
			    st->rtg_groups[i].grp_id == slot->rtg_group) {
				grp = &st->rtg_groups[i];
				break;
			}
		}
		if (grp) {
			int rtg_vip = grp->in_frame ? 4 : 3;
			int rtg_umin = grp->min_util;

			if (grp->in_frame) {
				int floor_u = (grp->frame_rate >= 120U) ? 512 : 384;
				int base = (rtg_umin > floor_u) ? rtg_umin : floor_u;
				int delta = (grp->margin < 0) ? (-grp->margin * 24) : (grp->margin * 16);

				if (grp->margin < 0)
					rtg_vip = 5;
				if (base + delta > 1024)
					rtg_umin = 1024;
				else if (base + delta < 0)
					rtg_umin = 0;
				else
					rtg_umin = base + delta;
			}
			if (grp->grp_type >= 3 && rtg_vip < 5)
				rtg_vip = 5;
			if (rtg_vip > req->vip_prio)
				req->vip_prio = rtg_vip;
			if (rtg_umin > req->uclamp_min)
				req->uclamp_min = rtg_umin;
			if (req->uclamp_min > req->uclamp_max)
				req->uclamp_max = 1024;
			if (grp->in_frame && req->nice > -10)
				req->nice = -10;
			else if (req->nice > -6)
				req->nice = -6;
		} else {
			if (req->vip_prio < 3)
				req->vip_prio = 3;
			if (req->uclamp_min < 256)
				req->uclamp_min = 256;
		}
	}
}

/*
 * apply_sched() return contract:
 *   0   : full direct success (VIP prio + sched_setattr_nocheck both succeeded)
 *   > 0 : degraded success bitmask (operation succeeded via fallback; ioctl returns 0)
 *   < 0 : failure (-errno; -ENOSYS/-ENOENT means bridge disabled / fallback)
 */
#define DIJUN_VIP_APPLY_DEGRADED_SCHED_NICE  (1 << 0)
#define DIJUN_VIP_APPLY_DEGRADED_VIP_UNAVAIL (1 << 1)

static inline int dijun_vip_combine_apply_rc(int vip_rc, int sched_rc,
					     bool nice_fallback_applied)
{
	bool vip_ok = (vip_rc == 0);
	bool sched_ok = (sched_rc == 0);

	if (vip_ok && sched_ok)
		return 0;
	if (vip_ok && nice_fallback_applied)
		return DIJUN_VIP_APPLY_DEGRADED_SCHED_NICE;
	if (!vip_ok && sched_ok) {
		if (vip_rc == -ENOSYS || vip_rc == -ENOENT)
			return DIJUN_VIP_APPLY_DEGRADED_VIP_UNAVAIL;
		return vip_rc;
	}
	if (!vip_ok && nice_fallback_applied &&
	    (vip_rc == -ENOSYS || vip_rc == -ENOENT))
		return DIJUN_VIP_APPLY_DEGRADED_VIP_UNAVAIL |
		       DIJUN_VIP_APPLY_DEGRADED_SCHED_NICE;
	return !vip_ok ? vip_rc : sched_rc;
}

static inline int dijun_vip_account_apply_rc(
	struct dijun_vip_bridge_state *st,
	struct dijun_vip_slot *slot,
	const struct dijun_vip_sched_req *req,
	int rc)
{
	if (rc == 0) {
		st->vip_direct_calls++;
		st->sched_attr_calls++;
		if (slot && req) {
			slot->vip_prio = req->reset_default ? 0 : req->vip_prio;
			slot->nice = req->reset_default ? 0 : req->nice;
			slot->uclamp_min = req->reset_default ? 0 : req->uclamp_min;
			slot->uclamp_max = req->reset_default ? 1024 : req->uclamp_max;
			slot->rt_prio = req->reset_default ? 0 : req->rt_prio;
		}
		return 0;
	}
	if (rc > 0) {
		bool vip_degraded = (rc & DIJUN_VIP_APPLY_DEGRADED_VIP_UNAVAIL) != 0;
		bool nice_degraded = (rc & DIJUN_VIP_APPLY_DEGRADED_SCHED_NICE) != 0;

		if (vip_degraded)
			st->vip_fallback_calls++;
		else
			st->vip_direct_calls++;

		if (nice_degraded)
			st->sched_nice_fallback_calls++;
		else
			st->sched_attr_calls++;

		if (slot && req) {
			slot->vip_prio = (vip_degraded || req->reset_default) ? 0 : req->vip_prio;
			slot->nice = req->reset_default ? 0 : req->nice;
			if (nice_degraded) {
				slot->uclamp_min = 0;
				slot->uclamp_max = 1024;
				slot->rt_prio = 0;
			} else {
				slot->uclamp_min = req->reset_default ? 0 : req->uclamp_min;
				slot->uclamp_max = req->reset_default ? 1024 : req->uclamp_max;
				slot->rt_prio = req->reset_default ? 0 : req->rt_prio;
			}
		}
		return 0;
	}
	if (rc == -ENOSYS || rc == -ENOENT) {
		st->vip_fallback_calls++;
		if (slot) {
			slot->vip_prio = 0;
			slot->nice = 0;
			slot->uclamp_min = 0;
			slot->uclamp_max = 1024;
			slot->rt_prio = 0;
		}
		return 0;
	}
	st->sched_apply_failures++;
	return rc;
}

static inline int dijun_vip_push_slot_sched(
	struct dijun_vip_bridge_state *st,
	struct dijun_vip_slot *slot,
	const struct dijun_vip_bridge_ops *ops)
{
	struct dijun_vip_sched_req req;
	unsigned int prev_walt_gid = slot->walt_group_id;
	unsigned int target_gid;
	bool walt_changed = false;
	bool walt_fallback = false;
	int rc;

	dijun_vip_compute_effective_req(st, slot, &req);
	target_gid = req.reset_default ? 0U : req.walt_group_id;

	if (ops && ops->set_walt_group && target_gid != prev_walt_gid) {
		int wrc = ops->set_walt_group(slot->tid, target_gid, ops->ctx);

		if (wrc == 0) {
			walt_changed = true;
		} else if (wrc == -ENOSYS || wrc == -ENOENT) {
			walt_fallback = true;
		} else {
			/* Propagate real WALT failure without mutating slot or applying partial state */
			return wrc;
		}
	}

	if (!ops || !ops->apply_sched) {
		if (walt_changed) {
			slot->walt_group_id = target_gid;
			if (target_gid > 0U)
				st->walt_rtg_bind_calls++;
			else
				st->walt_rtg_detach_calls++;
		} else if (walt_fallback) {
			if (target_gid == 0U)
				slot->walt_group_id = 0U;
			st->walt_rtg_fallback_calls++;
		} else if (!ops || !ops->set_walt_group) {
			slot->walt_group_id = target_gid;
		}
		slot->vip_prio = req.reset_default ? 0 : req.vip_prio;
		slot->nice = req.reset_default ? 0 : req.nice;
		slot->uclamp_min = req.reset_default ? 0 : req.uclamp_min;
		slot->uclamp_max = req.reset_default ? 1024 : req.uclamp_max;
		slot->rt_prio = req.reset_default ? 0 : req.rt_prio;
		st->vip_fallback_calls++;
		return 0;
	}

	rc = ops->apply_sched(slot->tid, &req, ops->ctx);
	if (rc < 0 && rc != -ENOSYS && rc != -ENOENT) {
		if (walt_changed && ops && ops->set_walt_group) {
			/* Roll back WALT colocation so kernel state matches unchanged slot */
			if (ops->set_walt_group(slot->tid, prev_walt_gid, ops->ctx) != 0)
				slot->walt_group_id = target_gid;
		}
		return dijun_vip_account_apply_rc(st, slot, &req, rc);
	}

	if (walt_changed) {
		slot->walt_group_id = target_gid;
		if (target_gid > 0U)
			st->walt_rtg_bind_calls++;
		else
			st->walt_rtg_detach_calls++;
	} else if (walt_fallback) {
		if (target_gid == 0U)
			slot->walt_group_id = 0U;
		st->walt_rtg_fallback_calls++;
	} else if (!ops->set_walt_group) {
		slot->walt_group_id = target_gid;
	}
	return dijun_vip_account_apply_rc(st, slot, &req, rc);
}

static inline void dijun_vip_free_slot_idx(
	struct dijun_vip_bridge_state *st,
	unsigned int idx,
	const struct dijun_vip_bridge_ops *ops)
{
	if (idx >= DIJUN_VIP_TRACK_CAP || !st->slots[idx].active)
		return;
	if (st->slots[idx].rtg_group > 0) {
		struct dijun_rtg_group_entry *grp =
			dijun_vip_find_rtg_group(st, st->slots[idx].rtg_group);
		dijun_vip_remove_tid_from_group_list(grp, st->slots[idx].tid);
	}
	if (ops && ops->release_slot_ref)
		ops->release_slot_ref(idx, ops->ctx);
	memset(&st->slots[idx], 0, sizeof(st->slots[idx]));
	if (st->active_count > 0U)
		st->active_count--;
}

/* Reap exited tasks across slots & orphan RTG groups without leaking references */
static inline unsigned int dijun_vip_bridge_reap_stale(
	struct dijun_vip_bridge_state *st,
	const struct dijun_vip_bridge_ops *ops)
{
	unsigned int i, g;
	unsigned int reaped = 0U;
	bool group_lost_member[DIJUN_RTG_GROUP_CAP];

	if (!st || !ops || !ops->query_task)
		return 0U;

	memset(group_lost_member, 0, sizeof(group_lost_member));

	for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
		int cur_tgid = 0;
		u32 cur_uid = 0U;
		u64 cur_start = 0ULL;

		if (!st->slots[i].active)
			continue;
		if (!ops->query_task(st->slots[i].tid, &cur_tgid, &cur_uid, &cur_start, ops->ctx) ||
		    (st->slots[i].start_time != 0ULL && cur_start != st->slots[i].start_time)) {
			int dead_grp = st->slots[i].rtg_group;

			dijun_vip_free_slot_idx(st, i, ops);
			if (dead_grp > 0) {
				for (g = 0U; g < DIJUN_RTG_GROUP_CAP; g++) {
					if (st->rtg_groups[g].active &&
					    st->rtg_groups[g].grp_id == dead_grp) {
						group_lost_member[g] = true;
						break;
					}
				}
			}
			st->reaped_exited_tasks++;
			reaped++;
		}
	}

	for (g = 0U; g < DIJUN_RTG_GROUP_CAP; g++) {
		if (!group_lost_member[g])
			continue;
		if (!st->rtg_groups[g].active || !st->rtg_groups[g].had_members ||
		    st->rtg_groups[g].tid_count != 0U)
			continue;
		memset(&st->rtg_groups[g], 0, sizeof(st->rtg_groups[g]));
		if (st->active_rtg_groups > 0U)
			st->active_rtg_groups--;
		st->rtg_grp_destroyed++;
		st->rtg_grp_reaped_orphans++;
	}
	return reaped;
}

/* Reclaim RTG groups and transient boosts owned by a closed file handle */
static inline void dijun_vip_bridge_on_owner_close(
	struct dijun_vip_bridge_state *st,
	u64 owner_tag,
	bool is_rtg_fd,
	const struct dijun_vip_bridge_ops *ops)
{
	unsigned int i, g;

	if (!st || owner_tag == 0ULL)
		return;

	dijun_vip_bridge_reap_stale(st, ops);

	if (is_rtg_fd) {
		for (g = 0U; g < DIJUN_RTG_GROUP_CAP; g++) {
			int gid;

			if (!st->rtg_groups[g].active || st->rtg_groups[g].owner_tag != owner_tag)
				continue;
			gid = st->rtg_groups[g].grp_id;
			memset(&st->rtg_groups[g], 0, sizeof(st->rtg_groups[g]));
			if (st->active_rtg_groups > 0U)
				st->active_rtg_groups--;
			st->rtg_grp_destroyed++;
			st->owner_close_reclaims++;

			for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
				if (!st->slots[i].active || st->slots[i].rtg_group != gid)
					continue;
				st->slots[i].rtg_group = 0;
				(void)dijun_vip_push_slot_sched(st, &st->slots[i], ops);
				if (!st->slots[i].in_qos)
					dijun_vip_free_slot_idx(st, i, ops);
			}
		}
	}
}

/* Full module_exit reset: restore all live tasks to default CFS/VIP=0 and release refs */
static inline void dijun_vip_bridge_reset_all(
	struct dijun_vip_bridge_state *st,
	const struct dijun_vip_bridge_ops *ops)
{
	unsigned int i;

	if (!st)
		return;
	for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
		if (!st->slots[i].active)
			continue;
		st->slots[i].in_qos = false;
		st->slots[i].rtg_group = 0;
		(void)dijun_vip_push_slot_sched(st, &st->slots[i], ops);
		dijun_vip_free_slot_idx(st, i, ops);
	}
	st->active_count = 0U;
	for (i = 0U; i < DIJUN_RTG_GROUP_CAP; i++)
		memset(&st->rtg_groups[i], 0, sizeof(st->rtg_groups[i]));
	st->active_rtg_groups = 0U;
	for (i = 0U; i < DIJUN_AUTH_TRACK_CAP; i++)
		memset(&st->auth_entries[i], 0, sizeof(st->auth_entries[i]));
	st->active_auth_entries = 0U;
}

static inline int dijun_vip_bridge_handle_qos_basic(
	struct dijun_vip_bridge_state *st,
	struct dijun_qos_ctrl_data *data,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	int target_tid;
	int target_tgid = 0;
	u32 target_uid = 0U;
	u64 target_start = 0ULL;
	bool priv;
	int idx;
	struct dijun_vip_slot *slot;
	unsigned int eff_level;
	int rc;

	if (!st || !data || !caller)
		return -EINVAL;

	dijun_vip_bridge_reap_stale(st, ops);

	target_tid = (data->pid > 0) ? data->pid : caller->tid;
	if (target_tid <= 0) {
		st->qos_invalid++;
		return -EINVAL;
	}

	priv = dijun_vip_is_privileged(caller);
	if (ops && ops->query_task) {
		if (!ops->query_task(target_tid, &target_tgid, &target_uid, &target_start, ops->ctx)) {
			if (data->type == DIJUN_QOS_OP_LEAVE) {
				idx = dijun_vip_find_slot_idx(st, target_tid, false, ops);
				if (idx >= 0)
					dijun_vip_free_slot_idx(st, (unsigned int)idx, ops);
			}
			return -ESRCH;
		}
	} else {
		target_tgid = (target_tid == caller->tid) ? caller->tgid : target_tid;
		target_uid = caller->uid;
	}

	if (!priv && target_uid != caller->uid) {
		st->qos_perm_denied++;
		return -EPERM;
	}

	switch (data->type) {
	case DIJUN_QOS_OP_APPLY:
		if (data->level > DIJUN_QOS_NR_LEVELS) {
			st->qos_invalid++;
			return -EINVAL;
		}
		eff_level = (data->level == DIJUN_QOS_NR_LEVELS) ?
			    DIJUN_QOS_LEVEL_MAX : data->level;
		if (!priv && eff_level > DIJUN_QOS_USER_SET_MAX) {
			const struct dijun_auth_entry *ae =
				dijun_vip_find_auth(st, (unsigned int)target_tgid, false);
			if (!ae || (ae->qos_ua_flag & 0x2U) == 0U) {
				st->qos_perm_denied++;
				return -EPERM;
			}
		}

		{
			struct dijun_vip_slot cand;
			int existing_idx = dijun_vip_find_slot_idx(st, target_tid, false, ops);

			if (existing_idx >= 0) {
				cand = st->slots[existing_idx];
			} else {
				memset(&cand, 0, sizeof(cand));
				cand.tid = target_tid;
				cand.uclamp_max = 1024;
				cand.active = true;
			}
			cand.tgid = target_tgid;
			cand.start_time = target_start;
			cand.owner_tag = caller->owner_tag;
			cand.qos_level = eff_level;
			cand.in_qos = true;

			rc = dijun_vip_push_slot_sched(st, &cand, ops);
			if (rc != 0)
				return rc;

			idx = (existing_idx >= 0) ? existing_idx :
			      dijun_vip_find_slot_idx(st, target_tid, true, ops);
			slot = &st->slots[idx];
			*slot = cand;
			if (ops && ops->bind_slot_ref)
				ops->bind_slot_ref((unsigned int)idx, target_tid, target_start, ops->ctx);
		}
		data->qos = (int)eff_level;
		st->qos_apply_ok++;
		return 0;

	case DIJUN_QOS_OP_LEAVE:
		idx = dijun_vip_find_slot_idx(st, target_tid, false, ops);
		if (idx >= 0) {
			struct dijun_vip_slot cand = st->slots[idx];

			cand.in_qos = false;
			cand.qos_level = 0U;
			rc = dijun_vip_push_slot_sched(st, &cand, ops);
			if (rc != 0)
				return rc;
			slot = &st->slots[idx];
			*slot = cand;
			if (slot->rtg_group <= 0)
				dijun_vip_free_slot_idx(st, (unsigned int)idx, ops);
		} else if (ops && ops->apply_sched) {
			struct dijun_vip_sched_req reset_req;

			memset(&reset_req, 0, sizeof(reset_req));
			reset_req.uclamp_max = 1024;
			reset_req.reset_default = true;
			rc = ops->apply_sched(target_tid, &reset_req, ops->ctx);
			rc = dijun_vip_account_apply_rc(st, NULL, &reset_req, rc);
			if (rc != 0)
				return rc;
		} else {
			st->vip_fallback_calls++;
		}
		data->qos = -1;
		st->qos_leave_ok++;
		return 0;

	case DIJUN_QOS_OP_GET:
		idx = dijun_vip_find_slot_idx(st, target_tid, false, ops);
		data->qos = (idx >= 0 && st->slots[idx].in_qos) ?
			    (int)st->slots[idx].qos_level : -1;
		st->qos_get_ok++;
		return 0;

	default:
		st->qos_invalid++;
		return -EINVAL;
	}
}

static inline int dijun_vip_bridge_handle_qos_policy(
	struct dijun_vip_bridge_state *st,
	const struct dijun_qos_policy_datas *pol,
	const struct dijun_vip_caller_ctx *caller)
{
	unsigned int i;
	unsigned int ptype;

	if (!st || !pol || !caller)
		return -EINVAL;
	if (!dijun_vip_is_privileged(caller)) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (pol->policy_type < 0 || pol->policy_type > (int)DIJUN_QOS_POLICY_TYPES_MAX) {
		st->qos_invalid++;
		return -EINVAL;
	}
	if ((pol->policy_flag & ~DIJUN_QOS_FLAG_ALL) != 0U) {
		st->qos_invalid++;
		return -EINVAL;
	}
	for (i = 0U; i < DIJUN_QOS_POLICY_SLOTS; i++) {
		if (pol->policys[i].nice < -20 || pol->policys[i].nice > 19 ||
		    pol->policys[i].latency_nice < -20 || pol->policys[i].latency_nice > 19) {
			st->qos_invalid++;
			return -EINVAL;
		}
		if (pol->policys[i].uclamp_min < 0 || pol->policys[i].uclamp_min > 1024 ||
		    pol->policys[i].uclamp_max < 0 || pol->policys[i].uclamp_max > 1024 ||
		    pol->policys[i].uclamp_min > pol->policys[i].uclamp_max) {
			st->qos_invalid++;
			return -EINVAL;
		}
		if (pol->policys[i].rt_sched_priority > 98U) {
			st->qos_invalid++;
			return -EINVAL;
		}
	}
	ptype = (unsigned int)pol->policy_type;
	memcpy(st->policy_tables[ptype], pol->policys, sizeof(st->policy_tables[ptype]));
	st->policy_flags[ptype] = (pol->policy_flag != 0U) ?
				  pol->policy_flag : (DIJUN_QOS_FLAG_NICE | DIJUN_QOS_FLAG_UCLAMP);
	st->policy_configured[ptype] = true;
	if (ptype != 1U) {
		/* Mirror active custom policy into slot 1 fallback for un-tagged processes */
		memcpy(st->policy_tables[1], pol->policys, sizeof(st->policy_tables[1]));
		st->policy_flags[1] = st->policy_flags[ptype];
		st->policy_configured[1] = true;
	}
	st->qos_policy_ok++;
	return 0;
}

static inline int dijun_vip_bridge_handle_auth_ctrl(
	struct dijun_vip_bridge_state *st,
	struct dijun_auth_ctrl_data *ad,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	struct dijun_auth_entry *ent;
	unsigned int i;

	if (!st || !ad || !caller)
		return -EINVAL;
	if (!dijun_vip_is_privileged(caller)) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (ad->pid == 0U || ad->pid > 0x7fffffffU) {
		st->qos_invalid++;
		return -EINVAL;
	}

	switch (ad->type) {
	case DIJUN_AUTH_OP_ENABLE:
	case DIJUN_AUTH_OP_SWITCH:
		if (ad->status == 0U || ad->status >= DIJUN_AUTH_STATUS_MAX) {
			st->qos_invalid++;
			return -EINVAL;
		}
		ent = dijun_vip_find_auth(st, ad->pid, ad->type == DIJUN_AUTH_OP_ENABLE);
		if (!ent)
			return (ad->type == DIJUN_AUTH_OP_SWITCH) ? -ESRCH : -ENOSPC;
		ent->rtg_ua_flag = ad->rtg_ua_flag & 0x3fffU;
		ent->qos_ua_flag = ad->qos_ua_flag & 0x000fU;
		ent->status = ad->status;
		for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
			if (st->slots[i].active && st->slots[i].tgid == (int)ad->pid)
				(void)dijun_vip_push_slot_sched(st, &st->slots[i], ops);
		}
		st->auth_cmd_ok++;
		return 0;

	case DIJUN_AUTH_OP_DELETE:
		ent = dijun_vip_find_auth(st, ad->pid, false);
		if (!ent)
			return -ESRCH;
		ent->status = DIJUN_AUTH_STATUS_DISABLED;
		for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
			if (st->slots[i].active && st->slots[i].tgid == (int)ad->pid)
				(void)dijun_vip_push_slot_sched(st, &st->slots[i], ops);
		}
		memset(ent, 0, sizeof(*ent));
		if (st->active_auth_entries > 0U)
			st->active_auth_entries--;
		st->auth_cmd_ok++;
		return 0;

	case DIJUN_AUTH_OP_GET:
		ent = dijun_vip_find_auth(st, ad->pid, false);
		if (!ent)
			return -ESRCH;
		ad->rtg_ua_flag = ent->rtg_ua_flag;
		ad->qos_ua_flag = ent->qos_ua_flag;
		ad->status = ent->status;
		st->auth_cmd_ok++;
		return 0;

	default:
		st->qos_invalid++;
		return -EINVAL;
	}
}

static inline int dijun_vip_parse_int_after(const char *p, const char **endp, int *out_val)
{
	bool neg = false;
	long acc = 0;
	bool any = false;

	if (!p || !out_val)
		return -EINVAL;
	if (*p == '-') {
		neg = true;
		p++;
	} else if (*p == '+') {
		p++;
	}
	while (*p >= '0' && *p <= '9') {
		if (acc > 200000000L)
			return -ERANGE;
		acc = acc * 10L + (*p - '0');
		any = true;
		p++;
	}
	if (!any)
		return -EINVAL;
	*out_val = neg ? (int)(-acc) : (int)acc;
	if (endp)
		*endp = p;
	return 0;
}

static inline bool dijun_vip_is_kv_delim(char c)
{
	return c == '\0' || c == ';' || c == ' ' || c == '\t' ||
	       c == '\n' || c == '\r';
}

static inline int dijun_vip_bridge_parse_kv_config(
	struct dijun_vip_bridge_state *st, const char *cfg_str)
{
	const char *p = cfg_str;
	bool lfs;
	int sc;
	int fmu;
	int ii;

	if (!st || !cfg_str)
		return 0;

	lfs = st->load_freq_switch;
	sc = st->sched_cycle;
	fmu = st->frame_max_util;
	ii = st->invalid_interval;

	while (*p) {
		while (*p == ';' || *p == ' ' || *p == '\t' || *p == '\n')
			p++;
		if (!*p)
			break;
		if (strncmp(p, "load_freq_switch:", 17) == 0) {
			int v = 0;
			if (dijun_vip_parse_int_after(p + 17, &p, &v) != 0 ||
			    !dijun_vip_is_kv_delim(*p))
				return -EINVAL;
			lfs = (v != 0);
		} else if (strncmp(p, "sched_cycle:", 12) == 0) {
			int v = 0;
			if (dijun_vip_parse_int_after(p + 12, &p, &v) != 0 ||
			    !dijun_vip_is_kv_delim(*p) || v < 1 || v > 64)
				return -EINVAL;
			sc = v;
		} else if (strncmp(p, "frame_max_util:", 15) == 0) {
			int v = 0;
			if (dijun_vip_parse_int_after(p + 15, &p, &v) != 0 ||
			    !dijun_vip_is_kv_delim(*p) || v <= 0 || v > 1024)
				return -EINVAL;
			fmu = v;
		} else if (strncmp(p, "invalid_interval:", 17) == 0) {
			int v = 0;
			if (dijun_vip_parse_int_after(p + 17, &p, &v) != 0 ||
			    !dijun_vip_is_kv_delim(*p) || v < 0 || v > 10000)
				return -EINVAL;
			ii = v;
		} else {
			while (*p && *p != ';')
				p++;
		}
	}

	st->load_freq_switch = lfs;
	st->sched_cycle = sc;
	st->frame_max_util = fmu;
	st->invalid_interval = ii;
	return 0;
}

static inline int dijun_vip_bridge_handle_rtg_enable(
	struct dijun_vip_bridge_state *st,
	int *inout_enable,
	const char *cfg_str,
	bool is_get,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	unsigned int i;
	int rc;

	if (!st || !inout_enable)
		return -EINVAL;

	if (is_get) {
		*inout_enable = st->rtg_enabled ? 1 : 0;
		st->rtg_cmd_ok++;
		return *inout_enable;
	}

	if (caller && !dijun_vip_is_privileged(caller)) {
		st->qos_perm_denied++;
		return -EPERM;
	}

	if (*inout_enable != 0 && cfg_str && cfg_str[0] != '\0') {
		rc = dijun_vip_bridge_parse_kv_config(st, cfg_str);
		if (rc != 0) {
			st->qos_invalid++;
			return rc;
		}
	}

	st->rtg_enabled = (*inout_enable != 0);
	for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
		if (st->slots[i].active && st->slots[i].rtg_group > 0)
			(void)dijun_vip_push_slot_sched(st, &st->slots[i], ops);
	}
	st->rtg_cmd_ok++;
	return 0;
}

static inline bool dijun_vip_group_contains_tid(
	const struct dijun_rtg_group_entry *grp, int tid)
{
	unsigned int i;

	if (!grp || tid <= 0)
		return false;
	for (i = 0U; i < grp->tid_count; i++) {
		if (grp->tids[i] == tid)
			return true;
	}
	return false;
}

static inline void dijun_vip_restore_group_order(
	struct dijun_rtg_group_entry *grp,
	const int *orig_tids,
	unsigned int orig_tid_count)
{
	int ordered[DIJUN_RTG_GRP_THREAD_CAP];
	unsigned int out_n = 0U;
	unsigned int i, j;

	if (!grp || !orig_tids)
		return;
	if (orig_tid_count > DIJUN_RTG_GRP_THREAD_CAP)
		orig_tid_count = DIJUN_RTG_GRP_THREAD_CAP;

	memset(ordered, 0, sizeof(ordered));
	for (i = 0U; i < orig_tid_count; i++) {
		int t = orig_tids[i];

		if (t <= 0 || !dijun_vip_group_contains_tid(grp, t))
			continue;
		if (out_n < DIJUN_RTG_GRP_THREAD_CAP)
			ordered[out_n++] = t;
	}
	for (i = 0U; i < grp->tid_count; i++) {
		int t = grp->tids[i];
		bool seen = false;

		if (t <= 0)
			continue;
		for (j = 0U; j < out_n; j++) {
			if (ordered[j] == t) {
				seen = true;
				break;
			}
		}
		if (!seen && out_n < DIJUN_RTG_GRP_THREAD_CAP)
			ordered[out_n++] = t;
	}
	memcpy(grp->tids, ordered, sizeof(ordered));
	grp->tid_count = out_n;
}

static inline int dijun_vip_bridge_bind_single_rtg_tid_ex(
	struct dijun_vip_bridge_state *st,
	struct dijun_rtg_group_entry *grp,
	int tid,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops,
	int *out_evicted_tid,
	bool defer_victim_sched_restore)
{
	int target_tgid = 0;
	u32 target_uid = 0U;
	u64 target_start = 0ULL;
	int existing_idx;
	int idx;
	int old_grp_id = 0;
	int rc;
	bool already_in_grp;
	bool need_evict = false;
	bool evict_pushed = false;
	int evicted_tid = 0;
	int evicted_idx = -1;
	int evict_rc = 0;
	struct dijun_vip_slot evicted_cand;
	struct dijun_vip_slot cand;
	struct dijun_vip_slot *slot;

	if (out_evicted_tid)
		*out_evicted_tid = 0;

	if (tid <= 0)
		return -EINVAL;
	if (ops && ops->query_task) {
		if (!ops->query_task(tid, &target_tgid, &target_uid, &target_start, ops->ctx))
			return -ESRCH;
		if (caller && !dijun_vip_is_privileged(caller) && target_uid != caller->uid) {
			st->qos_perm_denied++;
			return -EPERM;
		}
	} else if (caller) {
		target_tgid = caller->tgid;
		target_uid = caller->uid;
	}

	existing_idx = dijun_vip_find_slot_idx(st, tid, false, ops);
	if (existing_idx >= 0) {
		cand = st->slots[existing_idx];
		old_grp_id = cand.rtg_group;
	} else {
		memset(&cand, 0, sizeof(cand));
		cand.tid = tid;
		cand.uclamp_max = 1024;
		cand.active = true;
	}
	cand.tgid = target_tgid;
	cand.start_time = target_start;
	if (caller && cand.owner_tag == 0ULL)
		cand.owner_tag = caller->owner_tag;
	cand.rtg_group = grp->grp_id;

	/*
	 * P2-03: If the target group is full and tid is not yet a member,
	 * validate and apply the evicted victim's scheduler reset BEFORE
	 * mutating any group/slot state. If victim reset fails, fail closed
	 * with zero state drift.
	 */
	already_in_grp = dijun_vip_group_contains_tid(grp, tid);
	need_evict = (!already_in_grp && grp->tid_count >= DIJUN_RTG_GRP_THREAD_CAP);
	if (need_evict) {
		evicted_tid = grp->tids[0];
		if (evicted_tid > 0 && evicted_tid != tid) {
			evicted_idx = dijun_vip_find_slot_idx(st, evicted_tid, false, ops);
			if (evicted_idx >= 0 && st->slots[evicted_idx].rtg_group == grp->grp_id) {
				evicted_cand = st->slots[evicted_idx];
				evicted_cand.rtg_group = 0;
				evict_rc = dijun_vip_push_slot_sched(st, &evicted_cand, ops);
				if (evict_rc != 0 && evict_rc != -ESRCH)
					return evict_rc;
				evict_pushed = true;
			}
		}
	}

	/*
	 * P2-03: apply scheduler state against candidate slot BEFORE allocating
	 * a slot or committing old_grp/grp membership. If this fails after a
	 * victim was reset:
	 *   - When defer_victim_sched_restore is true (batch ADD transaction),
	 *     NEVER push victim restore here while grp->grp_type is still
	 *     temporary or member slot order is not yet restored; commit the
	 *     victim's reset state so SW == kernel and return evicted_tid so
	 *     the batch rollback restores prev_grp_type and original slot order
	 *     ahead of the very first dijun_vip_push_slot_sched().
	 *   - Otherwise (single non-batch path), compensate immediately as
	 *     before (or commit victim removal on double-fault so SW == HW).
	 */
	rc = dijun_vip_push_slot_sched(st, &cand, ops);
	if (rc != 0) {
		if (evict_pushed) {
			if (defer_victim_sched_restore && out_evicted_tid) {
				dijun_vip_remove_tid_from_group_list(grp, evicted_tid);
				if (grp->tid_count == 0U)
					grp->had_members = false;
				st->slots[evicted_idx] = evicted_cand;
				if (!st->slots[evicted_idx].in_qos)
					dijun_vip_free_slot_idx(
						st, (unsigned int)evicted_idx, ops);
				if (evict_rc == 0)
					*out_evicted_tid = evicted_tid;
			} else {
				int comp_rc = -ESRCH;

				if (evict_rc == 0)
					comp_rc = dijun_vip_push_slot_sched(
						st, &st->slots[evicted_idx], ops);
				if (comp_rc != 0) {
					dijun_vip_remove_tid_from_group_list(
						grp, evicted_tid);
					if (grp->tid_count == 0U)
						grp->had_members = false;
					st->slots[evicted_idx] = evicted_cand;
					if (!st->slots[evicted_idx].in_qos)
						dijun_vip_free_slot_idx(
							st, (unsigned int)evicted_idx, ops);
				}
			}
		}
		return rc;
	}

	if (evict_pushed) {
		dijun_vip_remove_tid_from_group_list(grp, evicted_tid);
		st->slots[evicted_idx] = evicted_cand;
		if (!st->slots[evicted_idx].in_qos)
			dijun_vip_free_slot_idx(st, (unsigned int)evicted_idx, ops);
		if (out_evicted_tid && evict_rc == 0)
			*out_evicted_tid = evicted_tid;
	}

	idx = (existing_idx >= 0) ? existing_idx :
	      dijun_vip_find_slot_idx(st, tid, true, ops);
	slot = &st->slots[idx];
	if (old_grp_id > 0 && old_grp_id != grp->grp_id) {
		struct dijun_rtg_group_entry *old_grp =
			dijun_vip_find_rtg_group(st, old_grp_id);
		dijun_vip_remove_tid_from_group_list(old_grp, tid);
		if (old_grp && old_grp->tid_count == 0U)
			old_grp->had_members = false;
	}
	*slot = cand;
	if (ops && ops->bind_slot_ref)
		ops->bind_slot_ref((unsigned int)idx, tid, target_start, ops->ctx);

	(void)dijun_vip_add_tid_to_group_list(grp, tid);
	return 0;
}

static inline int dijun_vip_bridge_bind_single_rtg_tid(
	struct dijun_vip_bridge_state *st,
	struct dijun_rtg_group_entry *grp,
	int tid,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	return dijun_vip_bridge_bind_single_rtg_tid_ex(
		st, grp, tid, caller, ops, NULL, false);
}

static inline int dijun_vip_bridge_unbind_single_rtg_tid(
	struct dijun_vip_bridge_state *st,
	int tid,
	int match_grp_id,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	int idx;
	struct dijun_vip_slot *slot;
	struct dijun_vip_slot cand;
	struct dijun_rtg_group_entry *grp;
	int rc;

	if (tid <= 0)
		return -EINVAL;
	idx = dijun_vip_find_slot_idx(st, tid, false, ops);
	if (idx < 0 || st->slots[idx].rtg_group <= 0)
		return 0;
	slot = &st->slots[idx];
	if (match_grp_id > 0 && slot->rtg_group != match_grp_id)
		return 0;

	if (caller && !dijun_vip_is_privileged(caller) && ops && ops->query_task) {
		int tgid = 0;
		u32 uid = 0U;
		u64 stime = 0ULL;
		if (ops->query_task(tid, &tgid, &uid, &stime, ops->ctx) && uid != caller->uid) {
			st->qos_perm_denied++;
			return -EPERM;
		}
	}

	cand = *slot;
	cand.rtg_group = 0;
	rc = dijun_vip_push_slot_sched(st, &cand, ops);
	if (rc != 0 && rc != -ESRCH)
		return rc;

	grp = dijun_vip_find_rtg_group(st, slot->rtg_group);
	dijun_vip_remove_tid_from_group_list(grp, tid);
	if (grp && grp->tid_count == 0U)
		grp->had_members = false;
	*slot = cand;
	if (!slot->in_qos)
		dijun_vip_free_slot_idx(st, (unsigned int)idx, ops);
	return (rc == -ESRCH) ? 0 : rc;
}

/* Handle .115 / OHOS 40-byte struct rtg_grp_data commands (create/add/remove/clear/destroy) */
static inline int dijun_vip_bridge_handle_rtg_grp(
	struct dijun_vip_bridge_state *st,
	const struct dijun_rtg_grp_data *gd,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	unsigned int i;
	struct dijun_rtg_group_entry *grp;
	int rc;

	if (!st || !gd)
		return -EINVAL;
	if (!st->rtg_enabled)
		return -EPERM;

	dijun_vip_bridge_reap_stale(st, ops);

	switch (gd->rtg_cmd) {
	case DIJUN_CMD_CREATE_RTG_GRP: {
		int alloc_id = -1;
		int slot_idx = -1;

		if (gd->tid_num < 0 || gd->tid_num > (int)DIJUN_RTG_MAX_TID_NUM) {
			st->qos_invalid++;
			return -EINVAL;
		}
		for (i = 0U; i < DIJUN_RTG_GROUP_CAP; i++) {
			if (!st->rtg_groups[i].active) {
				slot_idx = (int)i;
				break;
			}
		}
		if (slot_idx >= 0) {
			for (i = 0U; i < DIJUN_RTG_GROUP_CAP; i++) {
				int cand = DIJUN_RTG_BASE_GRP_ID + (int)i;

				if (!dijun_vip_find_rtg_group(st, cand)) {
					alloc_id = cand;
					break;
				}
			}
		}
		if (slot_idx < 0 || alloc_id < 0) {
			st->qos_invalid++;
			return -ENOSPC;
		}
		grp = &st->rtg_groups[slot_idx];
		memset(grp, 0, sizeof(*grp));
		grp->active = true;
		grp->grp_id = alloc_id;
		grp->grp_type = (gd->grp_type >= 0 && gd->grp_type <= 8) ? gd->grp_type : 1;
		grp->rt_cnt = (gd->rt_cnt >= 0 && gd->rt_cnt <= 16) ? gd->rt_cnt : 2;
		grp->frame_rate = 120U;
		grp->min_util = 256;
		grp->owner_tag = caller ? caller->owner_tag : 0ULL;
		grp->owner_tgid = caller ? caller->tgid : 0;
		st->active_rtg_groups++;
		st->rtg_grp_created++;

		if (gd->tid_num > 0 && gd->tid_num <= (int)DIJUN_RTG_MAX_TID_NUM) {
			struct {
				int tid;
				int prev_grp_id;
			} bound[DIJUN_RTG_MAX_TID_NUM];
			int n_bound = 0;
			int k;

			for (k = 0; k < gd->tid_num; k++) {
				int tid = gd->tids[k];
				int prev_idx;
				int prev_grp_id;

				if (tid <= 0)
					continue;
				prev_idx = dijun_vip_find_slot_idx(st, tid, false, ops);
				prev_grp_id = (prev_idx >= 0) ? st->slots[prev_idx].rtg_group : 0;
				rc = dijun_vip_bridge_bind_single_rtg_tid_ex(
					st, grp, tid, caller, ops, NULL, false);
				if (rc != 0) {
					int j;

					for (j = n_bound - 1; j >= 0; j--) {
						if (bound[j].prev_grp_id > 0 &&
						    bound[j].prev_grp_id != grp->grp_id) {
							struct dijun_rtg_group_entry *pg =
								dijun_vip_find_rtg_group(
									st, bound[j].prev_grp_id);
							if (pg)
								(void)dijun_vip_bridge_bind_single_rtg_tid_ex(
									st, pg, bound[j].tid, NULL, ops, NULL, false);
							else
								(void)dijun_vip_bridge_unbind_single_rtg_tid(
									st, bound[j].tid, grp->grp_id, NULL, ops);
						} else if (bound[j].prev_grp_id == 0) {
							(void)dijun_vip_bridge_unbind_single_rtg_tid(
								st, bound[j].tid, grp->grp_id, NULL, ops);
						}
					}
					dijun_vip_rollback_new_rtg(st, grp);
					return rc;
				}
				bound[n_bound].tid = tid;
				bound[n_bound].prev_grp_id = prev_grp_id;
				n_bound++;
			}
		}
		st->rtg_cmd_ok++;
		return alloc_id;
	}

	case DIJUN_CMD_ADD_RTG_THREAD: {
		struct {
			int tid;
			int prev_grp_id;
			int evicted_tid;
			bool rb_ok;
		} bound[DIJUN_RTG_MAX_TID_NUM];
		int orig_tids[DIJUN_RTG_GRP_THREAD_CAP];
		unsigned int orig_tid_count;
		bool prev_had_members;
		int n_bound = 0;
		int k;
		int prev_grp_type;
		bool grp_type_changed;
		bool created;

		if (gd->grp_id <= 0 || gd->tid_num <= 0 || gd->tid_num > (int)DIJUN_RTG_MAX_TID_NUM) {
			st->qos_invalid++;
			return -EINVAL;
		}
		created = (dijun_vip_find_rtg_group(st, gd->grp_id) == NULL);
		grp = dijun_vip_ensure_default_rtg(
			st, gd->grp_id,
			caller ? caller->owner_tag : 0ULL,
			caller ? caller->tgid : 0);
		if (!grp) {
			st->qos_invalid++;
			return -EINVAL;
		}
		if (caller && !dijun_vip_is_privileged(caller) &&
		    grp->owner_tgid > 0 && grp->owner_tgid != caller->tgid) {
			st->qos_perm_denied++;
			return -EPERM;
		}
		prev_grp_type = grp->grp_type;
		prev_had_members = grp->had_members;
		orig_tid_count = grp->tid_count;
		memcpy(orig_tids, grp->tids, sizeof(orig_tids));
		if (gd->grp_type > 0 && gd->grp_type <= 8)
			grp->grp_type = gd->grp_type;
		grp_type_changed = (grp->grp_type != prev_grp_type);
		for (k = 0; k < gd->tid_num; k++) {
			int tid = gd->tids[k];
			int prev_idx = dijun_vip_find_slot_idx(st, tid, false, ops);
			int prev_grp_id = (prev_idx >= 0) ? st->slots[prev_idx].rtg_group : 0;
			int evicted_tid = 0;

			rc = dijun_vip_bridge_bind_single_rtg_tid_ex(
				st, grp, tid, caller, ops, &evicted_tid, true);
			if (rc != 0) {
				struct {
					int tid;
					int tgid;
					u64 start_time;
				} restore_ev[DIJUN_RTG_MAX_TID_NUM];
				int n_restore = 0;
				int j, r;
				unsigned int m;

				/*
				 * P2-03 R5: restore original group type first, unbind newly
				 * bound members, then place ALL restorable evicted victims
				 * (including any deferred victim from the failing step) back
				 * into grp->tids and run dijun_vip_restore_group_order()
				 * BEFORE the very first rollback restore
				 * dijun_vip_push_slot_sched() so prev_grp_type and exact
				 * member slot order are 100% restored ahead of scheduler
				 * re-application.
				 */
				grp->grp_type = prev_grp_type;
				for (j = n_bound - 1; j >= 0; j--) {
					int rb_rc = 0;

					if (bound[j].prev_grp_id > 0 &&
					    bound[j].prev_grp_id != grp->grp_id) {
						struct dijun_rtg_group_entry *pg =
							dijun_vip_find_rtg_group(
								st, bound[j].prev_grp_id);
						if (pg)
							rb_rc = dijun_vip_bridge_bind_single_rtg_tid_ex(
								st, pg, bound[j].tid, NULL, ops, NULL, false);
						else
							rb_rc = dijun_vip_bridge_unbind_single_rtg_tid(
								st, bound[j].tid, grp->grp_id, NULL, ops);
					} else if (bound[j].prev_grp_id == 0) {
						rb_rc = dijun_vip_bridge_unbind_single_rtg_tid(
							st, bound[j].tid, grp->grp_id, NULL, ops);
					}
					bound[j].rb_ok = (rb_rc == 0);
				}
				for (j = 0; j < n_bound; j++) {
					int ev_tid = bound[j].evicted_tid;
					int ev_tgid = 0;
					u32 ev_uid = 0U;
					u64 ev_start = 0ULL;

					if (ev_tid <= 0 || !bound[j].rb_ok ||
					    n_restore >= (int)DIJUN_RTG_MAX_TID_NUM ||
					    grp->tid_count >= DIJUN_RTG_GRP_THREAD_CAP ||
					    dijun_vip_group_contains_tid(grp, ev_tid))
						continue;
					if (ops && ops->query_task &&
					    !ops->query_task(ev_tid, &ev_tgid, &ev_uid,
							     &ev_start, ops->ctx))
						continue;
					(void)ev_uid;
					restore_ev[n_restore].tid = ev_tid;
					restore_ev[n_restore].tgid = ev_tgid;
					restore_ev[n_restore].start_time = ev_start;
					n_restore++;
					grp->tids[grp->tid_count++] = ev_tid;
					grp->had_members = true;
				}
				if (evicted_tid > 0 &&
				    n_restore < (int)DIJUN_RTG_MAX_TID_NUM &&
				    grp->tid_count < DIJUN_RTG_GRP_THREAD_CAP &&
				    !dijun_vip_group_contains_tid(grp, evicted_tid)) {
					int ev_tgid = 0;
					u32 ev_uid = 0U;
					u64 ev_start = 0ULL;

					if (!ops || !ops->query_task ||
					    ops->query_task(evicted_tid, &ev_tgid, &ev_uid,
							    &ev_start, ops->ctx)) {
						(void)ev_uid;
						restore_ev[n_restore].tid = evicted_tid;
						restore_ev[n_restore].tgid = ev_tgid;
						restore_ev[n_restore].start_time = ev_start;
						n_restore++;
						grp->tids[grp->tid_count++] = evicted_tid;
						grp->had_members = true;
					}
				}
				dijun_vip_restore_group_order(grp, orig_tids, orig_tid_count);
				for (r = 0; r < n_restore; r++) {
					int ev_tid = restore_ev[r].tid;
					int existing_idx = dijun_vip_find_slot_idx(
						st, ev_tid, false, ops);
					int old_grp_id = 0;
					struct dijun_vip_slot cand;
					int ev_rc;

					if (existing_idx >= 0) {
						cand = st->slots[existing_idx];
						old_grp_id = cand.rtg_group;
					} else {
						memset(&cand, 0, sizeof(cand));
						cand.tid = ev_tid;
						cand.uclamp_max = 1024;
						cand.active = true;
					}
					cand.tgid = restore_ev[r].tgid;
					cand.start_time = restore_ev[r].start_time;
					cand.rtg_group = grp->grp_id;

					ev_rc = dijun_vip_push_slot_sched(st, &cand, ops);
					if (ev_rc != 0) {
						dijun_vip_remove_tid_from_group_list(grp, ev_tid);
						if (grp->tid_count == 0U)
							grp->had_members = false;
						continue;
					}
					if (old_grp_id > 0 && old_grp_id != grp->grp_id) {
						struct dijun_rtg_group_entry *old_grp =
							dijun_vip_find_rtg_group(st, old_grp_id);
						dijun_vip_remove_tid_from_group_list(
							old_grp, ev_tid);
						if (old_grp && old_grp->tid_count == 0U)
							old_grp->had_members = false;
					}
					{
						int idx = (existing_idx >= 0) ? existing_idx :
							  dijun_vip_find_slot_idx(
								st, ev_tid, true, ops);
						struct dijun_vip_slot *slot = &st->slots[idx];

						*slot = cand;
						if (ops && ops->bind_slot_ref)
							ops->bind_slot_ref(
								(unsigned int)idx, ev_tid,
								restore_ev[r].start_time, ops->ctx);
					}
				}
				if (grp_type_changed) {
					for (m = 0U; m < grp->tid_count; m++) {
						int m_idx = dijun_vip_find_slot_idx(
							st, grp->tids[m], false, ops);

						if (m_idx >= 0 &&
						    st->slots[m_idx].rtg_group == grp->grp_id) {
							struct dijun_vip_sched_req want;

							dijun_vip_compute_effective_req(
								st, &st->slots[m_idx], &want);
							if (st->slots[m_idx].vip_prio != want.vip_prio ||
							    st->slots[m_idx].nice != want.nice ||
							    st->slots[m_idx].uclamp_min != want.uclamp_min ||
							    st->slots[m_idx].uclamp_max != want.uclamp_max ||
							    st->slots[m_idx].rt_prio != want.rt_prio)
								(void)dijun_vip_push_slot_sched(
									st, &st->slots[m_idx], ops);
						}
					}
				}
				grp->had_members = (grp->tid_count > 0U) ? true : prev_had_members;
				if (created)
					dijun_vip_rollback_new_rtg(st, grp);
				return rc;
			}
			bound[n_bound].tid = tid;
			bound[n_bound].prev_grp_id = prev_grp_id;
			bound[n_bound].evicted_tid = evicted_tid;
			bound[n_bound].rb_ok = false;
			n_bound++;
		}
		st->rtg_cmd_ok++;
		return 0;
	}

	case DIJUN_CMD_REMOVE_RTG_THREAD: {
		struct {
			int tid;
			int prev_grp_id;
		} unbound[DIJUN_RTG_MAX_TID_NUM];
		int n_unbound = 0;
		int k;

		if (gd->tid_num <= 0 || gd->tid_num > (int)DIJUN_RTG_MAX_TID_NUM) {
			st->qos_invalid++;
			return -EINVAL;
		}
		for (k = 0; k < gd->tid_num; k++) {
			int tid = gd->tids[k];
			int prev_idx = dijun_vip_find_slot_idx(st, tid, false, ops);
			int prev_grp_id = (prev_idx >= 0) ? st->slots[prev_idx].rtg_group : 0;
			bool will_unbind = (prev_grp_id > 0 &&
					    (gd->grp_id <= 0 || prev_grp_id == gd->grp_id));

			rc = dijun_vip_bridge_unbind_single_rtg_tid(
				st, tid, gd->grp_id, caller, ops);
			if (rc != 0) {
				int j;

				for (j = n_unbound - 1; j >= 0; j--) {
					struct dijun_rtg_group_entry *pg =
						dijun_vip_find_rtg_group(st, unbound[j].prev_grp_id);
					if (pg)
						(void)dijun_vip_bridge_bind_single_rtg_tid_ex(
							st, pg, unbound[j].tid, NULL, ops, NULL, false);
				}
				return rc;
			}
			if (will_unbind) {
				unbound[n_unbound].tid = tid;
				unbound[n_unbound].prev_grp_id = prev_grp_id;
				n_unbound++;
			}
		}
		st->rtg_cmd_ok++;
		return 0;
	}

	case DIJUN_CMD_CLEAR_RTG_GRP:
	case DIJUN_CMD_DESTROY_RTG_GRP: {
		bool destroy = (gd->rtg_cmd == DIJUN_CMD_DESTROY_RTG_GRP);
		int first_err = 0;

		grp = dijun_vip_find_rtg_group(st, gd->grp_id);
		if (!grp) {
			st->qos_invalid++;
			return -EINVAL;
		}
		if (caller && !dijun_vip_is_privileged(caller) &&
		    grp->owner_tgid > 0 && grp->owner_tgid != caller->tgid) {
			st->qos_perm_denied++;
			return -EPERM;
		}
		for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
			struct dijun_vip_slot cand;

			if (!st->slots[i].active || st->slots[i].rtg_group != gd->grp_id)
				continue;
			cand = st->slots[i];
			cand.rtg_group = 0;
			rc = dijun_vip_push_slot_sched(st, &cand, ops);
			if (rc != 0 && rc != -ESRCH) {
				if (first_err == 0)
					first_err = rc;
				continue;
			}
			dijun_vip_remove_tid_from_group_list(grp, st->slots[i].tid);
			st->slots[i] = cand;
			if (!st->slots[i].in_qos)
				dijun_vip_free_slot_idx(st, i, ops);
		}
		if (first_err != 0)
			return first_err;
		grp->tid_count = 0U;
		grp->had_members = false;
		memset(grp->tids, 0, sizeof(grp->tids));
		grp->in_frame = false;
		grp->margin = 0;
		if (destroy) {
			memset(grp, 0, sizeof(*grp));
			if (st->active_rtg_groups > 0U)
				st->active_rtg_groups--;
			st->rtg_grp_destroyed++;
		}
		st->rtg_cmd_ok++;
		return 0;
	}

	default:
		st->qos_invalid++;
		return -EINVAL;
	}
}

/* Parse .115 SetFrameRateAndPrioType ("rtgId:%d;rate:%d;type:%d") */
static inline int dijun_vip_bridge_handle_rtg_attr(
	struct dijun_vip_bridge_state *st,
	const char *attr_str,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	const char *p = attr_str;
	int rtg_id = -1;
	int rate = -1;
	int prio_type = -1;
	struct dijun_rtg_group_entry *grp;
	unsigned int i;

	if (!st || !attr_str)
		return -EINVAL;

	while (*p) {
		while (*p == ';' || *p == ' ' || *p == '\t')
			p++;
		if (!*p)
			break;
		if (strncmp(p, "rtgId:", 6) == 0 || strncmp(p, "rtgId=", 6) == 0) {
			if (dijun_vip_parse_int_after(p + 6, &p, &rtg_id) != 0 ||
			    !dijun_vip_is_kv_delim(*p)) {
				st->qos_invalid++;
				return -EINVAL;
			}
		} else if (strncmp(p, "rate:", 5) == 0 || strncmp(p, "rate=", 5) == 0) {
			if (dijun_vip_parse_int_after(p + 5, &p, &rate) != 0 ||
			    !dijun_vip_is_kv_delim(*p)) {
				st->qos_invalid++;
				return -EINVAL;
			}
		} else if (strncmp(p, "type:", 5) == 0 || strncmp(p, "type=", 5) == 0) {
			if (dijun_vip_parse_int_after(p + 5, &p, &prio_type) != 0 ||
			    !dijun_vip_is_kv_delim(*p)) {
				st->qos_invalid++;
				return -EINVAL;
			}
		} else {
			while (*p && *p != ';')
				p++;
		}
	}

	if (rtg_id <= 0) {
		st->qos_invalid++;
		return -EINVAL;
	}
	if (rate != -1 && (rate <= 0 || rate > 360)) {
		st->qos_invalid++;
		return -EINVAL;
	}
	if (prio_type != -1 && (prio_type < 0 || prio_type > 8)) {
		st->qos_invalid++;
		return -EINVAL;
	}

	grp = dijun_vip_ensure_default_rtg(
		st, rtg_id,
		caller ? caller->owner_tag : 0ULL,
		caller ? caller->tgid : 0);
	if (!grp && rtg_id <= 64) {
		dijun_vip_bridge_reap_stale(st, ops);
		grp = dijun_vip_ensure_default_rtg(
			st, rtg_id,
			caller ? caller->owner_tag : 0ULL,
			caller ? caller->tgid : 0);
	}
	if (!grp) {
		st->qos_invalid++;
		return -EINVAL;
	}
	if (caller && !dijun_vip_is_privileged(caller) &&
	    grp->owner_tgid > 0 && grp->owner_tgid != caller->tgid) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (rate > 0)
		grp->frame_rate = (unsigned int)rate;
	if (prio_type >= 0)
		grp->grp_type = prio_type;

	for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
		if (st->slots[i].active && st->slots[i].rtg_group == rtg_id)
			(void)dijun_vip_push_slot_sched(st, &st->slots[i], ops);
	}
	st->rtg_cmd_ok++;
	return 0;
}

/* Legacy string binding ("tid:123;grp:2") compatibility */
static inline int dijun_vip_bridge_parse_tid_kv(const char *str, int *out_tid, int *out_grp)
{
	const char *p = str;
	int tid = 0;
	int grp = DIJUN_RTG_BASE_GRP_ID;
	bool found_tid = false;

	if (!str)
		return -EINVAL;

	while (*p) {
		if (strncmp(p, "tid:", 4) == 0 || strncmp(p, "pid:", 4) == 0 ||
		    strncmp(p, "tid=", 4) == 0 || strncmp(p, "pid=", 4) == 0) {
			int v = 0;
			if (dijun_vip_parse_int_after(p + 4, &p, &v) != 0 ||
			    (!dijun_vip_is_kv_delim(*p) && *p != ',') ||
			    v <= 0)
				return -ERANGE;
			tid = v;
			found_tid = true;
			continue;
		}
		if (strncmp(p, "grp:", 4) == 0 || strncmp(p, "rtg:", 4) == 0 ||
		    strncmp(p, "grp=", 4) == 0 || strncmp(p, "rtg=", 4) == 0) {
			int v = 0;
			if (dijun_vip_parse_int_after(p + 4, &p, &v) != 0 ||
			    (!dijun_vip_is_kv_delim(*p) && *p != ',') ||
			    v <= 0 || v > 64)
				return -ERANGE;
			grp = v;
			continue;
		}
		p++;
	}
	if (out_tid)
		*out_tid = found_tid ? tid : 0;
	if (out_grp)
		*out_grp = grp;
	return found_tid ? 0 : -ENOENT;
}

static inline int dijun_vip_bridge_handle_rtg_bind_str(
	struct dijun_vip_bridge_state *st,
	const char *kv_str,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	int tid = 0;
	int grp_id = DIJUN_RTG_BASE_GRP_ID;
	struct dijun_rtg_group_entry *grp;
	int rc;

	if (!st || !kv_str)
		return -EINVAL;
	if (strncmp(kv_str, "rtgId:", 6) == 0 || strncmp(kv_str, "rtgId=", 6) == 0)
		return dijun_vip_bridge_handle_rtg_attr(st, kv_str, caller, ops);

	rc = dijun_vip_bridge_parse_tid_kv(kv_str, &tid, &grp_id);
	if (rc == -ERANGE) {
		st->qos_invalid++;
		return -ERANGE;
	}
	if (rc != 0)
		tid = caller ? caller->tid : 0;
	if (tid <= 0) {
		st->qos_invalid++;
		return -EINVAL;
	}

	dijun_vip_bridge_reap_stale(st, ops);

	{
		bool created = (dijun_vip_find_rtg_group(st, grp_id) == NULL);

		grp = dijun_vip_ensure_default_rtg(
			st, grp_id,
			caller ? caller->owner_tag : 0ULL,
			caller ? caller->tgid : 0);
		if (!grp)
			return -ENOSPC;
		if (caller && !dijun_vip_is_privileged(caller) &&
		    grp->owner_tgid > 0 && grp->owner_tgid != caller->tgid) {
			st->qos_perm_denied++;
			return -EPERM;
		}

		rc = dijun_vip_bridge_bind_single_rtg_tid(st, grp, tid, caller, ops);
		if (rc != 0) {
			if (created)
				dijun_vip_rollback_new_rtg(st, grp);
			return rc;
		}
	}
	st->rtg_cmd_ok++;
	return 0;
}

static inline int dijun_vip_resolve_caller_rtg_id(
	struct dijun_vip_bridge_state *st,
	int explicit_grp_id,
	const struct dijun_vip_caller_ctx *caller)
{
	int idx;
	unsigned int i;

	if (explicit_grp_id > 0)
		return explicit_grp_id;
	if (caller && caller->tid > 0) {
		idx = dijun_vip_find_slot_idx(st, caller->tid, false, NULL);
		if (idx >= 0 && st->slots[idx].rtg_group > 0)
			return st->slots[idx].rtg_group;
		for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
			if (st->slots[i].active &&
			    st->slots[i].tgid == caller->tgid &&
			    st->slots[i].rtg_group > 0)
				return st->slots[i].rtg_group;
		}
	}
	return DIJUN_RTG_BASE_GRP_ID;
}

/* Unified handler for BEGIN_FRAME_FREQ / END_FRAME_FREQ / END_SCENE / SET_MIN_UTIL / SET_MARGIN */
static inline int dijun_vip_bridge_handle_rtg_state_cmd(
	struct dijun_vip_bridge_state *st,
	unsigned int nr,
	int grp_id_in,
	int param,
	int fence_type,
	u64 ts_ns,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	int gid;
	struct dijun_rtg_group_entry *grp;
	unsigned int i;
	u64 now = ts_ns;
	int rc;

	if (!st)
		return -EINVAL;
	if (!st->rtg_enabled)
		return -EPERM;

	if (nr == DIJUN_RTG_NR_SEARCH_RTG) {
		int idx;

		if (param <= 0) {
			st->qos_invalid++;
			return -EINVAL;
		}
		idx = dijun_vip_find_slot_idx(st, param, false, ops);
		st->rtg_cmd_ok++;
		return (idx >= 0 && st->slots[idx].rtg_group > 0) ?
		       st->slots[idx].rtg_group : 0;
	}

	/* Validate opcode and parameter bounds before auto-allocating an RTG slot */
	switch (nr) {
	case DIJUN_RTG_NR_BEGIN_FRAME_FREQ:
	case DIJUN_RTG_NR_END_FRAME_FREQ:
	case DIJUN_RTG_NR_HWC_FENCE_SIGNAL:
	case DIJUN_RTG_NR_END_SCENE:
		break;
	case DIJUN_RTG_NR_SET_MIN_UTIL:
		if (param < 0 || param > 1024) {
			st->qos_invalid++;
			return -EINVAL;
		}
		break;
	case DIJUN_RTG_NR_SET_MARGIN:
		if (param < -1000 || param > 1000) {
			st->qos_invalid++;
			return -EINVAL;
		}
		break;
	default:
		st->qos_invalid++;
		return -ENOTTY;
	}

	gid = dijun_vip_resolve_caller_rtg_id(st, grp_id_in, caller);
	grp = dijun_vip_ensure_default_rtg(
		st, gid,
		caller ? caller->owner_tag : 0ULL,
		caller ? caller->tgid : 0);
	if (!grp && gid > 0 && gid <= 64) {
		dijun_vip_bridge_reap_stale(st, ops);
		grp = dijun_vip_ensure_default_rtg(
			st, gid,
			caller ? caller->owner_tag : 0ULL,
			caller ? caller->tgid : 0);
	}
	if (!grp) {
		st->qos_invalid++;
		return -EINVAL;
	}
	if (caller && !dijun_vip_is_privileged(caller) &&
	    grp->owner_tgid > 0 && grp->owner_tgid != caller->tgid) {
		st->qos_perm_denied++;
		return -EPERM;
	}

	if (now == 0ULL && ops && ops->now_ns)
		now = ops->now_ns(ops->ctx);

	switch (nr) {
	case DIJUN_RTG_NR_BEGIN_FRAME_FREQ:
		grp->in_frame = true;
		grp->frame_state = param;
		grp->frame_begin_ns = now;
		st->rtg_frame_begin_ok++;
		break;

	case DIJUN_RTG_NR_END_FRAME_FREQ:
	case DIJUN_RTG_NR_HWC_FENCE_SIGNAL:
		if (grp->in_frame && now >= grp->frame_begin_ns)
			grp->last_frame_dur_ns = now - grp->frame_begin_ns;
		grp->in_frame = false;
		grp->frame_state = param;
		grp->frame_count++;
		if (nr == DIJUN_RTG_NR_END_FRAME_FREQ)
			st->rtg_frame_end_ok++;
		if (ops && ops->signal_hwc_fence) {
			int ft = (fence_type >= 0 && fence_type <= 16) ? fence_type : 0;
			rc = ops->signal_hwc_fence(now, ft, ops->ctx);
			if (rc == 0)
				st->rtg_hwc_fence_calls++;
			else if (rc == -ENOSYS || rc == -ENOENT)
				st->rtg_hwc_fallback_calls++;
			else
				return rc;
		} else {
			st->rtg_hwc_fallback_calls++;
		}
		break;

	case DIJUN_RTG_NR_END_SCENE:
		grp->in_frame = false;
		grp->margin = 0;
		grp->frame_state = 0;
		break;

	case DIJUN_RTG_NR_SET_MIN_UTIL:
		if (param < 0 || param > 1024) {
			st->qos_invalid++;
			return -EINVAL;
		}
		grp->min_util = param;
		st->rtg_min_util_updates++;
		break;

	case DIJUN_RTG_NR_SET_MARGIN:
		if (param < -1000 || param > 1000) {
			st->qos_invalid++;
			return -EINVAL;
		}
		grp->margin = param;
		st->rtg_margin_updates++;
		break;

	default:
		st->qos_invalid++;
		return -ENOTTY;
	}

	for (i = 0U; i < DIJUN_VIP_TRACK_CAP; i++) {
		if (st->slots[i].active && st->slots[i].rtg_group == gid)
			(void)dijun_vip_push_slot_sched(st, &st->slots[i], ops);
	}
	st->rtg_cmd_ok++;
	return 0;
}

static inline int dijun_vip_bridge_list_rtg(
	struct dijun_vip_bridge_state *st,
	struct dijun_rtg_info_data *out_info)
{
	unsigned int i;
	int n = 0;

	if (!st || !out_info)
		return -EINVAL;
	memset(out_info, 0, sizeof(*out_info));
	for (i = 0U; i < DIJUN_RTG_GROUP_CAP; i++) {
		if (st->rtg_groups[i].active && n < (int)DIJUN_RTG_LIST_MAX)
			out_info->rtg_ids[n++] = st->rtg_groups[i].grp_id;
	}
	out_info->rtg_num = n;
	st->rtg_cmd_ok++;
	return 0;
}

static inline int dijun_vip_bridge_list_rtg_threads(
	struct dijun_vip_bridge_state *st,
	struct dijun_rtg_grp_data *inout_gd)
{
	const struct dijun_rtg_group_entry *grp;
	unsigned int i, n = 0U;

	if (!st || !inout_gd)
		return -EINVAL;
	grp = dijun_vip_find_rtg_group(st, inout_gd->grp_id);
	if (!grp)
		return -EINVAL;
	inout_gd->grp_type = grp->grp_type;
	inout_gd->rt_cnt = grp->rt_cnt;
	memset(inout_gd->tids, 0, sizeof(inout_gd->tids));
	for (i = 0U; i < grp->tid_count && n < DIJUN_RTG_MAX_TID_NUM; i++)
		inout_gd->tids[n++] = grp->tids[i];
	inout_gd->tid_num = (int)n;
	st->rtg_cmd_ok++;
	return 0;
}

static inline int dijun_vip_bridge_handle_hisi_perf_min_util_ex(
	struct dijun_vip_bridge_state *st,
	const struct dijun_hisi_perf_task_min_util *mu,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops,
	bool has_write)
{
	int target_tgid = 0;
	u32 target_uid = 0U;
	u64 target_start = 0ULL;
	int rc;

	if (!st || !mu || !caller)
		return -EINVAL;
	if (!has_write) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (mu->pid <= 0 || mu->util > DIJUN_HISI_PERF_UTIL_MAX) {
		st->qos_invalid++;
		return -EINVAL;
	}
	if (ops && ops->query_task) {
		if (!ops->query_task(mu->pid, &target_tgid, &target_uid, &target_start, ops->ctx))
			return -ESRCH;
	} else if (mu->pid == caller->tid || mu->pid == caller->tgid) {
		target_tgid = caller->tgid;
		target_uid = caller->uid;
	} else if (!dijun_vip_is_privileged(caller)) {
		/* Fail closed when task ownership cannot be verified for a cross-PID request */
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (!dijun_vip_is_privileged(caller) &&
	    target_uid != caller->uid &&
	    target_tgid != caller->tgid) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (!ops || !ops->set_task_min_util) {
		st->hisi_perf_unsupported++;
		return -ENOSYS;
	}
	rc = ops->set_task_min_util(mu->pid, mu->util, ops->ctx);
	if (rc == 0)
		st->hisi_perf_min_util_ok++;
	return rc;
}

static inline int dijun_vip_bridge_handle_hisi_perf_min_util(
	struct dijun_vip_bridge_state *st,
	const struct dijun_hisi_perf_task_min_util *mu,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	return dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, mu, caller, ops, true);
}

/* Exact sysmgr.elf @ 0x248c68 bitmask 0xe03f for (qos + 6) < 16 -> -6..-1, 7..9 */
static inline bool dijun_qos71_valid_thread_qos(s32 qos)
{
	u32 shifted = (u32)(qos + 6);

	if (shifted >= 16U)
		return false;
	return ((0xe03fU >> shifted) & 1U) != 0U;
}

static inline unsigned int dijun_qos71_map_to_level(s32 qos)
{
	if (qos <= 0)
		return 0U;
	if (qos == 7)
		return 4U;
	if (qos == 8)
		return 5U;
	return 6U;
}

/* Exact sysmgr.elf @ 0x86f824..0x86f838: ddl_level == 0 resets; 3..6 maps priority */
static inline int dijun_hisi_perf_map_ddl_level(u32 ddl_level, int *out_vip, int *out_umin)
{
	if (ddl_level == 0U) {
		if (out_vip)
			*out_vip = 0;
		if (out_umin)
			*out_umin = 0;
		return 0;
	}
	if (ddl_level < 3U || ddl_level > 6U)
		return -EINVAL;
	if (out_vip)
		*out_vip = dijun_qos_level_to_vip_prio(ddl_level);
	if (out_umin)
		*out_umin = (int)((ddl_level - 2U) * 128U);
	return 0;
}

static inline int dijun_vip_bridge_handle_hisi_perf_max_util_ex(
	struct dijun_vip_bridge_state *st,
	const struct dijun_hisi_perf_task_min_util *mu,
	bool is_process,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops,
	bool has_write)
{
	int target_tgid = 0;
	u32 target_uid = 0U;
	u64 target_start = 0ULL;
	int rc;

	if (!st || !mu || !caller)
		return -EINVAL;
	if (!has_write) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (mu->pid <= 0 || mu->util > DIJUN_HISI_PERF_UTIL_MAX) {
		st->qos_invalid++;
		return -EINVAL;
	}
	if (ops && ops->query_task) {
		if (!ops->query_task(mu->pid, &target_tgid, &target_uid, &target_start, ops->ctx))
			return -ESRCH;
	} else if (mu->pid == caller->tid || mu->pid == caller->tgid) {
		target_tgid = caller->tgid;
		target_uid = caller->uid;
	} else if (!dijun_vip_is_privileged(caller)) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (!dijun_vip_is_privileged(caller) &&
	    target_uid != caller->uid &&
	    target_tgid != caller->tgid) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (is_process) {
		if (!ops || !ops->set_process_max_util) {
			st->hisi_perf_unsupported++;
			return -ENOSYS;
		}
		rc = ops->set_process_max_util(mu->pid, mu->util, ops->ctx);
		if (rc == 0)
			st->hisi_perf_proc_max_util_ok++;
		return rc;
	}
	if (!ops || !ops->set_task_max_util) {
		st->hisi_perf_unsupported++;
		return -ENOSYS;
	}
	rc = ops->set_task_max_util(mu->pid, mu->util, ops->ctx);
	if (rc == 0)
		st->hisi_perf_max_util_ok++;
	return rc;
}

static inline int dijun_vip_bridge_handle_hisi_perf_cluster_freq(
	struct dijun_vip_bridge_state *st,
	const struct dijun_hisi_perf_cluster_freq *cf,
	const struct dijun_vip_caller_ctx *caller,
	bool has_write)
{
	if (!st || !cf || !caller)
		return -EINVAL;
	if (!has_write || !dijun_vip_is_privileged(caller)) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (cf->cluster >= DIJUN_HISI_PERF_CLUSTER_SLOTS) {
		st->qos_invalid++;
		return -EINVAL;
	}
	/* PLAN-ANCHORS.md: never write CPU/DDR freq HW owned by perf_daemon/thermd. */
	st->last_cluster_freq_req[cf->cluster] = cf->freq;
	st->hisi_perf_cluster_freq_recorded++;
	return 0;
}

/*
 * Validate qos71 cmd 0x67 payload size against _IOC_SIZE(cmd):
 *   - 0x400c7167 (.130 libtag_sched_plugin.z.so): _IOC_SIZE == 12 == sizeof(dijun_qos71_rt_policy)
 *   - 0x40087167 (sysmgr.elf @ 0x7a5864 table): _IOC_SIZE == 8 (encoded with pointer size,
 *     while handler reads 12B); no 8B struct layout exists, so honestly return -EOPNOTSUPP
 *     and never copy more than _IOC_SIZE(cmd) bytes from userspace.
 */
static inline int dijun_qos71_rt_policy_cmd_validate(unsigned int cmd,
						     size_t *out_copy_len)
{
	if (out_copy_len)
		*out_copy_len = 0U;
	if (cmd == DIJUN_QOS71_CMD_SET_RT_POLICY) {
		if (_IOC_SIZE(cmd) != sizeof(struct dijun_qos71_rt_policy))
			return -EINVAL;
		if (out_copy_len)
			*out_copy_len = sizeof(struct dijun_qos71_rt_policy);
		return 0;
	}
	if (cmd == DIJUN_QOS71_CMD_SET_RT_POL_SMGR)
		return -EOPNOTSUPP;
	return -ENOTTY;
}

/*
 * Hardware-owned /dev/hisi_perf_ctrl commands (FLO/DDR/MARCH/PMU-AMU) must
 * honestly return -EOPNOTSUPP instead of returning 0 with uninitialized output
 * or unprivileged no-ops.
 */
static inline bool dijun_hisi_perf_nr_is_unsupported(unsigned int nr)
{
	switch (nr) {
	case DIJUN_HISI_PERF_NR_SET_FLO_CFG:
	case DIJUN_HISI_PERF_NR_SET_DDR_SCN:
	case DIJUN_HISI_PERF_NR_SET_MARCH:
	case DIJUN_HISI_PERF_NR_GET_TID_AMU:
		return true;
	default:
		return false;
	}
}

static inline int dijun_vip_bridge_handle_qos71_rt_policy(
	struct dijun_vip_bridge_state *st,
	const struct dijun_qos71_rt_policy *rp,
	const struct dijun_vip_caller_ctx *caller,
	const struct dijun_vip_bridge_ops *ops)
{
	int target_tgid = 0;
	u32 target_uid = 0U;
	u64 target_start = 0ULL;
	int rc;

	if (!st || !rp || !caller)
		return -EINVAL;
	/* Exact sysmgr.elf @ 0x7a5a04..0x7a5a2c bounds: tid >= 1, policy <= 6, 1 <= prio <= 98 */
	if (rp->tid < 1 || rp->policy > 6U || rp->prio < 1U || rp->prio > 98U) {
		st->qos_invalid++;
		return -EINVAL;
	}
	if (!dijun_vip_is_privileged(caller)) {
		st->qos_perm_denied++;
		return -EPERM;
	}
	if (ops && ops->query_task) {
		if (!ops->query_task(rp->tid, &target_tgid, &target_uid, &target_start, ops->ctx))
			return -ESRCH;
	}
	if (rp->policy > 2U)
		return -EOPNOTSUPP;
	if (!ops || !ops->set_task_rt_policy)
		return -ENOSYS;
	rc = ops->set_task_rt_policy(rp->tid, rp->policy, 99U - rp->prio, ops->ctx);
	if (rc == 0) {
		st->qos71_cmd_ok++;
		st->qos71_rt_policy_ok++;
	}
	return rc;
}

#endif /* DIJUN_HMOS_VIP_BRIDGE_H */
