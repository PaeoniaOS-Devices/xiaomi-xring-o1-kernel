/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HMOS_CODE_DECRYPT_CORE_H
#define HMOS_CODE_DECRYPT_CORE_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#include "hmos_code_decrypt_uapi.h"

struct hmos_cd_range {
	__u8 iv[HMOS_CD_IV_SIZE];
	__u64 offset;
	__u64 size;
};

struct hmos_cd_parsed_meta {
	char app_id[HMOS_CD_APP_ID_MAX + 1];
	__u32 app_id_len;
	__u32 version_code;
	__u32 range_count;
};

typedef int (*hmos_cd_read_fn)(void *ctx, __u64 file_off, __u8 *buf, size_t len);
typedef int (*hmos_cd_xts_decrypt_fn)(void *ctx, const __u8 tweak[HMOS_CD_IV_SIZE],
				      const __u8 *src, __u8 *dst, size_t len);

static inline __u32 hmos_cd_get_le32(const __u8 *p)
{
	return ((__u32)p[0]) |
	       ((__u32)p[1] << 8) |
	       ((__u32)p[2] << 16) |
	       ((__u32)p[3] << 24);
}

static inline __u64 hmos_cd_get_le64(const __u8 *p)
{
	return ((__u64)hmos_cd_get_le32(p)) |
	       ((__u64)hmos_cd_get_le32(p + 4) << 32);
}

static inline void hmos_cd_put_le32(__u8 *p, __u32 v)
{
	p[0] = (__u8)(v & 0xffU);
	p[1] = (__u8)((v >> 8) & 0xffU);
	p[2] = (__u8)((v >> 16) & 0xffU);
	p[3] = (__u8)((v >> 24) & 0xffU);
}

static inline void hmos_cd_put_le64(__u8 *p, __u64 v)
{
	hmos_cd_put_le32(p, (__u32)(v & 0xffffffffULL));
	hmos_cd_put_le32(p + 4, (__u32)(v >> 32));
}

static inline void hmos_cd_le128_add_u64(const __u8 iv[HMOS_CD_IV_SIZE], __u64 delta,
					 __u8 out[HMOS_CD_IV_SIZE])
{
	__u64 carry = delta;
	size_t i;

	for (i = 0; i < HMOS_CD_IV_SIZE; i++) {
		__u64 sum = (__u64)iv[i] + (carry & 0xffULL);

		out[i] = (__u8)(sum & 0xffULL);
		carry = (carry >> 8) + (sum >> 8);
	}
}

static inline int hmos_cd_validate_range(const struct hmos_cd_range *r)
{
	__u64 r_end;
	__u64 first_page;
	__u64 last_page;
	__u64 first_end;
	__u64 last_start;

	if (!r)
		return -EINVAL;
	if (r->size < HMOS_CD_XTS_MIN_UNIT)
		return -EINVAL;
	if (r->offset + r->size < r->offset)
		return -EINVAL;
	r_end = r->offset + r->size;
	first_page = r->offset >> HMOS_CD_DATA_UNIT_SHIFT;
	last_page = (r_end - 1ULL) >> HMOS_CD_DATA_UNIT_SHIFT;
	first_end = (first_page == last_page) ? r_end :
		    ((first_page + 1ULL) << HMOS_CD_DATA_UNIT_SHIFT);
	if (first_end - r->offset < HMOS_CD_XTS_MIN_UNIT)
		return -EINVAL;
	if (last_page > first_page) {
		last_start = last_page << HMOS_CD_DATA_UNIT_SHIFT;
		if (r_end - last_start < HMOS_CD_XTS_MIN_UNIT)
			return -EINVAL;
	}
	return 0;
}

static inline int hmos_cd_parse_xattr_v2_header(const __u8 *blob, size_t blob_len,
						struct hmos_cd_parsed_meta *out_meta,
						__u32 *out_ranges_off)
{
	__u32 version;
	__u32 total_size;
	__u32 app_id_off;
	__u32 app_id_len;
	__u32 version_code_off;
	__u32 version_code_len;
	__u32 ranges_off;
	__u32 ranges_len;
	__u32 expected_total;

	if (!blob || !out_meta || !out_ranges_off)
		return -EINVAL;
	if (blob_len < HMOS_CD_XATTR_HEADER_SIZE || blob_len > HMOS_CD_XATTR_MAX_SIZE)
		return -EINVAL;

	version = hmos_cd_get_le32(blob + 0);
	total_size = hmos_cd_get_le32(blob + 4);
	app_id_off = hmos_cd_get_le32(blob + 8);
	app_id_len = hmos_cd_get_le32(blob + 12);
	version_code_off = hmos_cd_get_le32(blob + 16);
	version_code_len = hmos_cd_get_le32(blob + 20);
	ranges_off = hmos_cd_get_le32(blob + 24);
	ranges_len = hmos_cd_get_le32(blob + 28);

	if (version != HMOS_CD_XATTR_VERSION)
		return -EINVAL;
	if (app_id_off != HMOS_CD_XATTR_HEADER_SIZE)
		return -EINVAL;
	if (app_id_len == 0 || app_id_len > HMOS_CD_APP_ID_MAX)
		return -EINVAL;
	if (version_code_off != HMOS_CD_XATTR_HEADER_SIZE + app_id_len)
		return -EINVAL;
	if (version_code_len != 4U)
		return -EINVAL;
	if (ranges_off != HMOS_CD_XATTR_HEADER_SIZE + app_id_len + 4U)
		return -EINVAL;
	if (ranges_len == 0 || (ranges_len % sizeof(struct hmos_cd_xattr_range)) != 0)
		return -EINVAL;
	if (ranges_len > HMOS_CD_XATTR_MAX_SIZE - ranges_off)
		return -EINVAL;

	expected_total = ranges_off + ranges_len;
	if (total_size != expected_total || (size_t)total_size != blob_len)
		return -EINVAL;

	memset(out_meta, 0, sizeof(*out_meta));
	memcpy(out_meta->app_id, blob + app_id_off, app_id_len);
	out_meta->app_id[app_id_len] = '\0';
	out_meta->app_id_len = app_id_len;
	out_meta->version_code = hmos_cd_get_le32(blob + version_code_off);
	out_meta->range_count = ranges_len / (__u32)sizeof(struct hmos_cd_xattr_range);
	*out_ranges_off = ranges_off;
	return 0;
}

static inline int hmos_cd_parse_xattr_v2_ranges(const __u8 *blob, size_t blob_len,
						__u32 ranges_off, __u32 range_count,
						struct hmos_cd_range *out_ranges)
{
	__u32 i;
	size_t need;

	if (!blob || !out_ranges || range_count == 0)
		return -EINVAL;
	if ((size_t)range_count > (HMOS_CD_XATTR_MAX_SIZE / sizeof(struct hmos_cd_xattr_range)))
		return -EINVAL;
	need = (size_t)ranges_off + (size_t)range_count * sizeof(struct hmos_cd_xattr_range);
	if (need > blob_len)
		return -EINVAL;

	for (i = 0; i < range_count; i++) {
		const __u8 *p = blob + ranges_off + (size_t)i * sizeof(struct hmos_cd_xattr_range);
		int rc;

		memcpy(out_ranges[i].iv, p, HMOS_CD_IV_SIZE);
		out_ranges[i].offset = hmos_cd_get_le64(p + 16);
		out_ranges[i].size = hmos_cd_get_le64(p + 24);
		rc = hmos_cd_validate_range(&out_ranges[i]);
		if (rc != 0)
			return rc;
	}
	return 0;
}

static inline int hmos_cd_build_xattr_v2(const char *app_id, __u32 app_id_len,
					 __u32 version_code,
					 const struct hmos_cd_range *ranges,
					 __u32 range_count,
					 __u8 *out_blob, size_t out_cap,
					 size_t *out_len)
{
	__u32 version_code_off;
	__u32 ranges_off;
	__u32 ranges_len;
	__u32 total_size;
	__u32 i;

	if (!app_id || !ranges || !out_blob || !out_len)
		return -EINVAL;
	if (app_id_len == 0 || app_id_len > HMOS_CD_APP_ID_MAX || range_count == 0)
		return -EINVAL;
	if (range_count > (HMOS_CD_XATTR_MAX_SIZE / (__u32)sizeof(struct hmos_cd_xattr_range)))
		return -EINVAL;

	version_code_off = HMOS_CD_XATTR_HEADER_SIZE + app_id_len;
	ranges_off = version_code_off + 4U;
	ranges_len = range_count * (__u32)sizeof(struct hmos_cd_xattr_range);
	if (ranges_len > HMOS_CD_XATTR_MAX_SIZE - ranges_off)
		return -E2BIG;
	total_size = ranges_off + ranges_len;
	if ((size_t)total_size > out_cap)
		return -ENOSPC;

	for (i = 0; i < range_count; i++) {
		int rc = hmos_cd_validate_range(&ranges[i]);

		if (rc != 0)
			return rc;
	}

	hmos_cd_put_le32(out_blob + 0, HMOS_CD_XATTR_VERSION);
	hmos_cd_put_le32(out_blob + 4, total_size);
	hmos_cd_put_le32(out_blob + 8, HMOS_CD_XATTR_HEADER_SIZE);
	hmos_cd_put_le32(out_blob + 12, app_id_len);
	hmos_cd_put_le32(out_blob + 16, version_code_off);
	hmos_cd_put_le32(out_blob + 20, 4U);
	hmos_cd_put_le32(out_blob + 24, ranges_off);
	hmos_cd_put_le32(out_blob + 28, ranges_len);
	memcpy(out_blob + HMOS_CD_XATTR_HEADER_SIZE, app_id, app_id_len);
	hmos_cd_put_le32(out_blob + version_code_off, version_code);

	for (i = 0; i < range_count; i++) {
		__u8 *dst = out_blob + ranges_off + (size_t)i * sizeof(struct hmos_cd_xattr_range);

		memcpy(dst, ranges[i].iv, HMOS_CD_IV_SIZE);
		hmos_cd_put_le64(dst + 16, ranges[i].offset);
		hmos_cd_put_le64(dst + 24, ranges[i].size);
	}

	*out_len = (size_t)total_size;
	return 0;
}

static inline int hmos_cd_calc_fault_window(__u64 pgoff, __s64 isize,
					    size_t page_size, unsigned int page_shift,
					    __u64 *out_page_off, size_t *out_page_len)
{
	__u64 page_off;
	__u64 rem;

	if (!out_page_off || !out_page_len || page_size == 0 || page_shift >= 63U)
		return -EINVAL;
	if (pgoff > ((__u64)LLONG_MAX >> page_shift))
		return -ERANGE;
	if (isize <= 0)
		return -ERANGE;

	page_off = pgoff << page_shift;
	if (page_off >= (__u64)isize)
		return -ERANGE;

	rem = (__u64)isize - page_off;
	*out_page_off = page_off;
	*out_page_len = (rem < (__u64)page_size) ? (size_t)rem : page_size;
	return 0;
}

static inline int hmos_cd_page_overlaps_any(__u64 page_off, size_t page_len,
					    const struct hmos_cd_range *ranges,
					    size_t range_count)
{
	__u64 p_end;
	size_t i;

	if (!ranges || range_count == 0 || page_len == 0)
		return 0;
	if (page_off + (__u64)page_len < page_off)
		return -EINVAL;
	p_end = page_off + (__u64)page_len;

	for (i = 0; i < range_count; i++) {
		__u64 r_start = ranges[i].offset;
		__u64 r_size = ranges[i].size;
		__u64 r_end;

		if (r_size == 0)
			continue;
		if (r_start + r_size < r_start)
			return -EINVAL;
		r_end = r_start + r_size;
		if (page_off < r_end && r_start < p_end)
			return 1;
	}
	return 0;
}

static inline int hmos_cd_decrypt_page_slice(__u64 page_off, size_t page_len,
					     __u8 *page_buf,
					     __u8 unit_ct[HMOS_CD_DATA_UNIT_SIZE],
					     __u8 unit_pt[HMOS_CD_DATA_UNIT_SIZE],
					     const struct hmos_cd_range *ranges,
					     size_t range_count,
					     hmos_cd_read_fn read_cb,
					     hmos_cd_xts_decrypt_fn decrypt_cb,
					     void *cb_ctx)
{
	__u64 p_end;
	int overlap;
	int rc;
	size_t i;

	if (!page_buf || !unit_ct || !unit_pt || !read_cb || !decrypt_cb || page_len == 0)
		return -EINVAL;
	if (page_off + (__u64)page_len < page_off)
		return -EINVAL;

	overlap = hmos_cd_page_overlaps_any(page_off, page_len, ranges, range_count);
	if (overlap <= 0)
		return overlap;

	rc = read_cb(cb_ctx, page_off, page_buf, page_len);
	if (rc != 0)
		return rc;

	p_end = page_off + (__u64)page_len;
	for (i = 0; i < range_count; i++) {
		__u64 r_start = ranges[i].offset;
		__u64 r_size = ranges[i].size;
		__u64 r_end;
		__u64 ov_start;
		__u64 ov_end;
		__u64 first_page;
		__u64 last_page;
		__u64 p_first;
		__u64 p_last;
		__u64 p;

		if (r_size == 0)
			continue;
		rc = hmos_cd_validate_range(&ranges[i]);
		if (rc != 0)
			return rc;
		r_end = r_start + r_size;

		ov_start = (page_off > r_start) ? page_off : r_start;
		ov_end = (p_end < r_end) ? p_end : r_end;
		if (ov_start >= ov_end)
			continue;

		first_page = r_start >> HMOS_CD_DATA_UNIT_SHIFT;
		last_page = (r_end - 1ULL) >> HMOS_CD_DATA_UNIT_SHIFT;
		p_first = ov_start >> HMOS_CD_DATA_UNIT_SHIFT;
		p_last = (ov_end - 1ULL) >> HMOS_CD_DATA_UNIT_SHIFT;

		for (p = p_first; p <= p_last; p++) {
			__u64 u = p - first_page;
			__u64 unit_start = (p == first_page) ? r_start :
					   (p << HMOS_CD_DATA_UNIT_SHIFT);
			__u64 unit_end = (p == last_page) ? r_end :
					 ((p + 1ULL) << HMOS_CD_DATA_UNIT_SHIFT);
			size_t unit_len = (size_t)(unit_end - unit_start);
			__u64 s_start;
			__u64 s_end;
			size_t copy_len;
			__u8 tweak[HMOS_CD_IV_SIZE];

			if (unit_len < HMOS_CD_XTS_MIN_UNIT ||
			    unit_len > HMOS_CD_DATA_UNIT_SIZE)
				return -EINVAL;

			rc = read_cb(cb_ctx, unit_start, unit_ct, unit_len);
			if (rc != 0)
				return rc;

			hmos_cd_le128_add_u64(ranges[i].iv, u, tweak);
			rc = decrypt_cb(cb_ctx, tweak, unit_ct, unit_pt, unit_len);
			if (rc != 0)
				return rc;

			s_start = (unit_start > page_off) ? unit_start : page_off;
			s_end = (unit_end < p_end) ? unit_end : p_end;
			if (s_end > s_start) {
				copy_len = (size_t)(s_end - s_start);
				memcpy(page_buf + (size_t)(s_start - page_off),
				       unit_pt + (size_t)(s_start - unit_start),
				       copy_len);
			}
		}
	}

	return 1;
}

#endif
