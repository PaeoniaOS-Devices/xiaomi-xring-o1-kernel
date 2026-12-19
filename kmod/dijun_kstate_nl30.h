/* SPDX-License-Identifier: GPL-2.0 */
/*
 * dijun_kstate_nl30.h - HarmonyOS SUSPEND_MANAGER (SA 1910) Netlink Protocol 30
 * (struct ksmsg) ABI, Strict Validation, Auth, and State Machine.
 *
 * Verified against donor 7.0.0.130 SP10 libsuspend_manager_service.z.so:
 *   - socket(AF_NETLINK=16, SOCK_RAW=3, protocol=30) + bind(pid=getpid(), groups=0)
 *   - struct ksmsg payload immediately following struct nlmsghdr (16 B):
 *       int32_t tag;     (+0x00)
 *       int32_t src;     (+0x04)
 *       int32_t dst;     (+0x08)
 *       int32_t length;  (+0x0c)
 *       uint8_t buffer[];(+0x10)
 *   - Client requests:
 *       tag=1 (ValidateNetlinkChannel): src=0, dst=0, len=0 -> expects tag=1 ACK
 *       tag=4 (SetKstateMask):          src=8, dst=4, len=4 (uint32_t mask)
 *       tag=5 (KstateCmd):              src=4, dst=4, len=2..66 (type, val, ascii)
 *   - KstateRecvThread validates (nlmsg_len - 16 <= 0x800).
 *   - Caller process resource_schedule_service runs as uid=ressched(1096),
 *     caps=[SYS_NICE] (NO CAP_SYS_ADMIN), with SELinux netlink_socket allow.
 *
 * Dual-compilable for Linux 6.18.67-4k kernel module and host 3-mode C11 tests.
 */
#ifndef DIJUN_KSTATE_NL30_H
#define DIJUN_KSTATE_NL30_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/netlink.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
#ifndef NLMSG_HDRLEN
#define NLMSG_HDRLEN 16U
#endif
#endif

#define DIJUN_KSTATE_NETLINK_PROTO      30
#define DIJUN_KSTATE_UID_ROOT           0U
#define DIJUN_KSTATE_UID_RESSCHED       1096U
#define DIJUN_KSTATE_MAX_NL_PAYLOAD     2048U /* 0x800 checked by KstateRecvThread */
#define DIJUN_KSTATE_MAX_DATA_LEN       (DIJUN_KSTATE_MAX_NL_PAYLOAD - 16U)
#define DIJUN_KSTATE_CMD_MIN_LEN        2U
#define DIJUN_KSTATE_CMD_MAX_LEN        66U
#define DIJUN_KSTATE_CMD_TEXT_CAP       65U

enum dijun_ksmsg_tag {
	DIJUN_KSMSG_TAG_VALIDATE = 1,
	DIJUN_KSMSG_TAG_MASK     = 4,
	DIJUN_KSMSG_TAG_CMD      = 5,
};

struct dijun_ksmsg_hdr {
	s32 tag;
	s32 src;
	s32 dst;
	s32 length;
};

typedef char dijun_assert_ksmsg_hdr_16b[(sizeof(struct dijun_ksmsg_hdr) == 16) ? 1 : -1];
typedef char dijun_assert_ksmsg_tag_off[(offsetof(struct dijun_ksmsg_hdr, tag) == 0) ? 1 : -1];
typedef char dijun_assert_ksmsg_src_off[(offsetof(struct dijun_ksmsg_hdr, src) == 4) ? 1 : -1];
typedef char dijun_assert_ksmsg_dst_off[(offsetof(struct dijun_ksmsg_hdr, dst) == 8) ? 1 : -1];
typedef char dijun_assert_ksmsg_len_off[(offsetof(struct dijun_ksmsg_hdr, length) == 12) ? 1 : -1];

struct dijun_kstate_state {
	u32 client_portid;
	u32 event_mask;
	bool connected;
	u8 last_cmd_type;
	u8 last_cmd_val;
	char last_cmd_text[DIJUN_KSTATE_CMD_TEXT_CAP];
	u64 validate_rx;
	u64 validate_ack_tx;
	u64 validate_ack_err;
	u64 mask_rx;
	u64 cmd_rx;
	u64 unknown_tag_rx;
	u64 auth_rejected;
	u64 malformed_rx;
};

static inline void dijun_kstate_state_init(struct dijun_kstate_state *st)
{
	if (!st)
		return;
	memset(st, 0, sizeof(*st));
}

static inline bool dijun_kstate_sender_allowed(u32 uid, bool has_cap_sys_admin)
{
	return (uid == DIJUN_KSTATE_UID_ROOT ||
		uid == DIJUN_KSTATE_UID_RESSCHED ||
		has_cap_sys_admin);
}

/*
 * Strict Netlink + ksmsg framing validation (zero integer underflow/overflow, zero OOB).
 */
static inline int dijun_kstate_validate_frame(
	size_t skb_len,
	u32 nlmsg_len,
	const struct dijun_ksmsg_hdr *hdr,
	u32 *out_data_len)
{
	size_t min_len = (size_t)NLMSG_HDRLEN + sizeof(struct dijun_ksmsg_hdr);
	size_t nl_payload_len;
	size_t avail_data_len;

	if (!hdr || !out_data_len)
		return -EINVAL;
	if (skb_len < min_len)
		return -EMSGSIZE;
	if ((size_t)nlmsg_len < min_len || (size_t)nlmsg_len > skb_len)
		return -EMSGSIZE;
	nl_payload_len = (size_t)nlmsg_len - (size_t)NLMSG_HDRLEN;
	if (nl_payload_len > DIJUN_KSTATE_MAX_NL_PAYLOAD)
		return -EMSGSIZE;
	if (hdr->length < 0 || (u32)hdr->length > DIJUN_KSTATE_MAX_DATA_LEN)
		return -EINVAL;
	avail_data_len = nl_payload_len - sizeof(struct dijun_ksmsg_hdr);
	if ((size_t)(u32)hdr->length > avail_data_len)
		return -EMSGSIZE;
	*out_data_len = (u32)hdr->length;
	return 0;
}

/*
 * Dispatch a validated ksmsg under caller's spinlock.
 * Sets *out_send_ack = true when kernel must unicast a tag=1 reply to portid.
 */
static inline int dijun_kstate_handle_msg(
	struct dijun_kstate_state *st,
	u32 portid,
	const struct dijun_ksmsg_hdr *hdr,
	const u8 *payload,
	u32 data_len,
	bool *out_send_ack)
{
	if (out_send_ack)
		*out_send_ack = false;
	if (!st || !hdr)
		return -EINVAL;

	switch (hdr->tag) {
	case DIJUN_KSMSG_TAG_VALIDATE:
		if (data_len != 0U) {
			st->malformed_rx++;
			return -EINVAL;
		}
		if (portid != 0U) {
			st->client_portid = portid;
			st->connected = true;
			if (out_send_ack)
				*out_send_ack = true;
		}
		st->validate_rx++;
		return 0;

	case DIJUN_KSMSG_TAG_MASK: {
		u32 mask_val;

		if (data_len != sizeof(u32) || !payload) {
			st->malformed_rx++;
			return -EINVAL;
		}
		mask_val = ((u32)payload[0]) |
			   ((u32)payload[1] << 8U) |
			   ((u32)payload[2] << 16U) |
			   ((u32)payload[3] << 24U);
		st->event_mask = mask_val;
		if (portid != 0U) {
			st->client_portid = portid;
			st->connected = true;
		}
		st->mask_rx++;
		return 0;
	}

	case DIJUN_KSMSG_TAG_CMD: {
		size_t txt_len;
		size_t i;

		if (data_len < DIJUN_KSTATE_CMD_MIN_LEN ||
		    data_len > DIJUN_KSTATE_CMD_MAX_LEN ||
		    !payload) {
			st->malformed_rx++;
			return -EINVAL;
		}
		st->last_cmd_type = payload[0];
		st->last_cmd_val = payload[1];
		memset(st->last_cmd_text, 0, sizeof(st->last_cmd_text));
		txt_len = (size_t)data_len - 2U;
		if (txt_len >= sizeof(st->last_cmd_text))
			txt_len = sizeof(st->last_cmd_text) - 1U;
		for (i = 0U; i < txt_len; i++) {
			u8 ch = payload[2U + i];

			if (ch == 0U)
				break;
			st->last_cmd_text[i] = (ch >= 0x20U && ch <= 0x7eU) ? (char)ch : '?';
		}
		if (portid != 0U && st->client_portid == 0U)
			st->client_portid = portid;
		st->cmd_rx++;
		return 0;
	}

	default:
		st->unknown_tag_rx++;
		return -EOPNOTSUPP;
	}
}

#endif /* DIJUN_KSTATE_NL30_H */
