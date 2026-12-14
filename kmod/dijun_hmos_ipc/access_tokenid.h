/* SPDX-License-Identifier: GPL-2.0 */
/*
 * access_tokenid.h
 *
 * Copyright (C) 2022-2023 Huawei Technologies Co., Ltd. All rights reserved.
 *
 */

#ifndef _ACCESS_TOKEN_ID_H
#define _ACCESS_TOKEN_ID_H

#include <linux/ioctl.h>
#include <linux/rbtree.h>
#include <linux/types.h>

#define	ACCESS_TOKEN_ID_IOCTL_BASE	'A'
#define MAX_PERM_GROUP_NUM 64

enum {
	GET_TOKEN_ID = 1,
	SET_TOKEN_ID,
	GET_FTOKEN_ID,
	SET_FTOKEN_ID,
	ADD_PERMISSIONS,
	REMOVE_PERMISSIONS,
	GET_PERMISSION,
	SET_PERMISSION,
	GET_PARENT_HAP_TOKEN_ID = 9,
	GET_PERMISSIONS = 11,
	SPM_GET_VERSION = 25,
	ACCESS_TOKENID_MAX_NR
};

typedef struct {
	unsigned int token_uniqueid : 20;
	unsigned int res : 5;
	unsigned int render_flag : 1;
	unsigned int dlp_flag : 1;
	unsigned int type : 2;
	unsigned int version : 3;
} access_tokenid_inner;

typedef struct {
	uint32_t token;
	uint32_t op_code;
	bool is_granted;
} ioctl_set_get_perm_data;

typedef struct {
	uint32_t token;
	uint32_t perm[MAX_PERM_GROUP_NUM];
} ioctl_add_perm_data;

typedef struct {
	uint32_t bin_token;
	uint32_t reserved;
	uint64_t parent_token;
} ioctl_parent_hap_data;

struct token_perm_node {
	ioctl_add_perm_data perm_data;
	struct rb_node rb_node;
};

#define	ACCESS_TOKENID_GET_TOKENID \
	_IOR(ACCESS_TOKEN_ID_IOCTL_BASE, GET_TOKEN_ID, unsigned long long)
#define	ACCESS_TOKENID_SET_TOKENID \
	_IOW(ACCESS_TOKEN_ID_IOCTL_BASE, SET_TOKEN_ID, unsigned long long)
#define	ACCESS_TOKENID_GET_FTOKENID \
	_IOR(ACCESS_TOKEN_ID_IOCTL_BASE, GET_FTOKEN_ID, unsigned long long)
#define	ACCESS_TOKENID_SET_FTOKENID \
	_IOW(ACCESS_TOKEN_ID_IOCTL_BASE, SET_FTOKEN_ID, unsigned long long)
#define	ACCESS_TOKENID_ADD_PERMISSIONS \
	_IOW(ACCESS_TOKEN_ID_IOCTL_BASE, ADD_PERMISSIONS, ioctl_add_perm_data)
#define	ACCESS_TOKENID_REMOVE_PERMISSIONS \
	_IOW(ACCESS_TOKEN_ID_IOCTL_BASE, REMOVE_PERMISSIONS, uint32_t)
#define	ACCESS_TOKENID_GET_PERMISSION \
	_IOW(ACCESS_TOKEN_ID_IOCTL_BASE, GET_PERMISSION, ioctl_set_get_perm_data)
#define	ACCESS_TOKENID_SET_PERMISSION \
	_IOW(ACCESS_TOKEN_ID_IOCTL_BASE, SET_PERMISSION, ioctl_set_get_perm_data)
/* OHOS 7.0 API 26 additions verified against libpermsetproc_shared.z.so & libaccesstoken_manager_service.z.so:
 *   0x4104410b: GetPermissionsFromKernel (note upstream _IOW direction bit with 260B out copy_to_user)
 *   0x80104109: GetParentHapTokenID (unsupported probe -> silent -EOPNOTSUPP)
 *   0x80044119: Isstage1_alt_loaderpportSpm (checks errno == EOPNOTSUPP [95]) */
#define	ACCESS_TOKENID_GET_PERMISSIONS \
	_IOW(ACCESS_TOKEN_ID_IOCTL_BASE, GET_PERMISSIONS, ioctl_add_perm_data)
#define	ACCESS_TOKENID_GET_PARENT_HAP \
	_IOR(ACCESS_TOKEN_ID_IOCTL_BASE, GET_PARENT_HAP_TOKEN_ID, ioctl_parent_hap_data)
#define	ACCESS_TOKENID_SPM_GET_VERSION \
	_IOR(ACCESS_TOKEN_ID_IOCTL_BASE, SPM_GET_VERSION, uint32_t)

#endif /* _ACCESS_TOKEN_ID_H */
