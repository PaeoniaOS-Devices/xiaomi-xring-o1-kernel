/* SPDX-License-Identifier: GPL-2.0 */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "hmos_code_decrypt_core.h"

#define MAX_LOGGED_OPS 64U

struct mem_read_op {
	uint64_t off;
	size_t len;
};

struct mem_decrypt_op {
	uint8_t tweak[HMOS_CD_IV_SIZE];
	size_t len;
};

struct test_ctx {
	const uint8_t *backing;
	uint64_t base_off;
	size_t backing_len;
	uint8_t key[HMOS_CD_KEY_SIZE];
	struct mem_read_op reads[MAX_LOGGED_OPS];
	size_t read_count;
	struct mem_decrypt_op decrypts[MAX_LOGGED_OPS];
	size_t decrypt_count;
	int fail_read_at;
	int fail_read_rc;
	int fail_decrypt_at;
	int fail_decrypt_rc;
};

static int hex_val(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int parse_hex(const char *s, uint8_t *out, size_t out_len)
{
	size_t i;

	if (!s || strlen(s) != out_len * 2U)
		return -EINVAL;
	for (i = 0; i < out_len; i++) {
		int hi = hex_val((unsigned char)s[i * 2U]);
		int lo = hex_val((unsigned char)s[i * 2U + 1U]);

		if (hi < 0 || lo < 0)
			return -EINVAL;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

static int parse_u64_arg(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long v;

	if (!s || !*s)
		return -EINVAL;
	errno = 0;
	v = strtoull(s, &end, 0);
	if (errno != 0 || !end || *end != '\0')
		return -EINVAL;
	*out = (uint64_t)v;
	return 0;
}

static int xts_crypt_unit(const uint8_t key[HMOS_CD_KEY_SIZE],
			  const uint8_t tweak[HMOS_CD_IV_SIZE],
			  const uint8_t *src, uint8_t *dst, size_t len, int enc)
{
	EVP_CIPHER_CTX *ctx;
	int outl1 = 0;
	int outl2 = 0;
	int rc = -EIO;

	if (len < HMOS_CD_XTS_MIN_UNIT || len > INT_MAX)
		return -EINVAL;

	ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return -ENOMEM;

	if (EVP_CipherInit_ex(ctx, EVP_aes_256_xts(), NULL, key, tweak, enc) != 1)
		goto out;
	if (EVP_CipherUpdate(ctx, dst, &outl1, src, (int)len) != 1)
		goto out;
	if (EVP_CipherFinal_ex(ctx, dst + outl1, &outl2) != 1)
		goto out;
	if ((size_t)(outl1 + outl2) != len)
		goto out;
	rc = 0;

out:
	EVP_CIPHER_CTX_free(ctx);
	return rc;
}

static int mem_read_cb(void *ctx_ptr, __u64 file_off, __u8 *buf, size_t len)
{
	struct test_ctx *ctx = (struct test_ctx *)ctx_ptr;
	uint64_t rel;

	if (ctx->fail_read_at > 0 && (int)(ctx->read_count + 1U) == ctx->fail_read_at)
		return ctx->fail_read_rc ? ctx->fail_read_rc : -EIO;
	if (file_off < ctx->base_off)
		return -EIO;
	rel = file_off - ctx->base_off;
	if (rel > ctx->backing_len || len > ctx->backing_len - (size_t)rel)
		return -EIO;
	if (ctx->read_count < MAX_LOGGED_OPS) {
		ctx->reads[ctx->read_count].off = file_off;
		ctx->reads[ctx->read_count].len = len;
		ctx->read_count++;
	}
	memcpy(buf, ctx->backing + (size_t)rel, len);
	return 0;
}

static int mem_decrypt_cb(void *ctx_ptr, const __u8 tweak[HMOS_CD_IV_SIZE],
			  const __u8 *src, __u8 *dst, size_t len)
{
	struct test_ctx *ctx = (struct test_ctx *)ctx_ptr;

	if (ctx->fail_decrypt_at > 0 && (int)(ctx->decrypt_count + 1U) == ctx->fail_decrypt_at)
		return ctx->fail_decrypt_rc ? ctx->fail_decrypt_rc : -EBADMSG;
	if (ctx->decrypt_count < MAX_LOGGED_OPS) {
		memcpy(ctx->decrypts[ctx->decrypt_count].tweak, tweak, HMOS_CD_IV_SIZE);
		ctx->decrypts[ctx->decrypt_count].len = len;
		ctx->decrypt_count++;
	}
	return xts_crypt_unit(ctx->key, tweak, src, dst, len, 0);
}

static int encrypt_range_page_aligned(uint8_t *buf, size_t buf_len,
				      const uint8_t key[HMOS_CD_KEY_SIZE],
				      const struct hmos_cd_range *r)
{
	uint64_t r_start = r->offset;
	uint64_t r_end = r_start + r->size;
	uint64_t r_base = r_start & ~((uint64_t)HMOS_CD_DATA_UNIT_SIZE - 1ULL);
	uint64_t pos = r_start;

	if (hmos_cd_validate_range(r) != 0)
		return -EINVAL;
	if (r_end > buf_len)
		return -EINVAL;

	while (pos < r_end) {
		uint64_t u = (pos - r_base) >> HMOS_CD_DATA_UNIT_SHIFT;
		uint64_t page_end = r_base + ((u + 1ULL) << HMOS_CD_DATA_UNIT_SHIFT);
		uint64_t unit_end = (r_end < page_end) ? r_end : page_end;
		size_t unit_len = (size_t)(unit_end - pos);
		uint8_t tweak[HMOS_CD_IV_SIZE];
		uint8_t tmp[HMOS_CD_DATA_UNIT_SIZE];
		int rc;

		hmos_cd_le128_add_u64(r->iv, u, tweak);
		rc = xts_crypt_unit(key, tweak, buf + (size_t)pos, tmp, unit_len, 1);
		if (rc != 0)
			return rc;
		memcpy(buf + (size_t)pos, tmp, unit_len);
		pos = unit_end;
	}
	return 0;
}

static void fill_pattern(uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		buf[i] = (uint8_t)(((i * 37U) ^ (i >> 8) ^ 0x5aU) & 0xffU);
}

static void fill_key(uint8_t key[HMOS_CD_KEY_SIZE])
{
	size_t i;

	for (i = 0; i < HMOS_CD_KEY_SIZE; i++)
		key[i] = (uint8_t)((i * 11U + 0x23U) & 0xffU);
}

static int assert_read_slice_within_window(const struct test_ctx *ctx,
					   uint64_t page_off, size_t page_len,
					   const char *label)
{
	size_t i;
	uint64_t p_end = page_off + (uint64_t)page_len;

	for (i = 0; i < ctx->read_count; i++) {
		uint64_t r_off = ctx->reads[i].off;
		uint64_t r_end = r_off + (uint64_t)ctx->reads[i].len;

		if (r_off < page_off || r_end > p_end) {
			fprintf(stderr,
				"FAIL %s: cross-page read [0x%llx,0x%llx) outside [0x%llx,0x%llx)\n",
				label,
				(unsigned long long)r_off, (unsigned long long)r_end,
				(unsigned long long)page_off, (unsigned long long)p_end);
			return -1;
		}
	}
	return 0;
}

static int test_uapi_contract_and_ioctls(void)
{
	if (HMOS_CD_O_CODE_DECRYPT != 0x40000000U) {
		fputs("FAIL HMOS_CD_O_CODE_DECRYPT != 0x40000000U\n", stderr);
		return -1;
	}
	if (strcmp(HMOS_CD_XATTR_NAME, "security.code_decrypt_metadata.m") != 0) {
		fputs("FAIL HMOS_CD_XATTR_NAME mismatch\n", stderr);
		return -1;
	}
	if (HMOS_CD_IOC_SET_KEY != 0x40186301U ||
	    HMOS_CD_IOC_REMOVE_KEY != 0x40186302U ||
	    HMOS_CD_IOC_BIND_INSTALL_UID != 0x40186303U ||
	    HMOS_CD_IOC_SET_PROTECT_RANGE != 0x40186308U ||
	    HMOS_CD_IOC_INJECT_WORKING_KEY != 0x40186310U ||
	    HMOS_CD_IOC_CLEAR_KEYS != 0x40186311U) {
		fputs("FAIL ioctl numeric contract mismatch\n", stderr);
		return -1;
	}
	puts("PASS test_uapi_contract_and_ioctls");
	return 0;
}

static int test_validate_range_cases(void)
{
	struct case_entry {
		const char *name;
		uint64_t offset;
		uint64_t size;
		int expect;
	};
	static const struct case_entry cases[] = {
		{ "single_aligned_4k", 0x1000ULL, 0x1000ULL, 0 },
		{ "single_unaligned_abc_hdr", 0x103cULL, 0xfc4ULL, 0 },
		{ "single_exact_16", 0x1000ULL, 16ULL, 0 },
		{ "single_tail_exact_16", 0x1ff0ULL, 16ULL, 0 },
		{ "cross_2p_case_a", 0x103cULL, 0x1fc4ULL, 0 },
		{ "cross_2p_head_16", 0x1ff0ULL, 0x100ULL, 0 },
		{ "cross_2p_tail_16", 0x103cULL, 0xfd4ULL, 0 },
		{ "cross_3p_case_b", 0x103cULL, 0x2300ULL, 0 },
		{ "cross_3p_head16_tail16", 0x1ff0ULL, 0x1020ULL, 0 },
		{ "short_head_8", 0x1ff8ULL, 0x100ULL, -EINVAL },
		{ "short_head_15", 0x1ff1ULL, 0x100ULL, -EINVAL },
		{ "short_head_1", 0x1fffULL, 0x1001ULL, -EINVAL },
		{ "short_split_8_plus_8", 0x1ff8ULL, 16ULL, -EINVAL },
		{ "short_tail_8", 0x103cULL, 0xfccULL, -EINVAL },
		{ "short_tail_15", 0x103cULL, 0xfd3ULL, -EINVAL },
		{ "short_tail_aligned_15", 0x1000ULL, 0x100fULL, -EINVAL },
		{ "short_tail_1", 0x1000ULL, 0x2001ULL, -EINVAL },
		{ "size_0", 0x1000ULL, 0ULL, -EINVAL },
		{ "size_15", 0x1000ULL, 15ULL, -EINVAL },
		{ "u64_overflow_1", UINT64_MAX - 0x0fULL, 0x10ULL, -EINVAL },
		{ "u64_overflow_2", 0xfffffffffffff000ULL, 0x1000ULL, -EINVAL },
		{ "u64_overflow_wrap_zero", 0xffffffffffffeff0ULL, 0x1010ULL, -EINVAL },
		{ "u64_top_single_valid", 0xfffffffffffffe00ULL, 0x1ffULL, 0 },
		{ "u64_top_cross2_valid", 0xffffffffffffeff0ULL, 0x100fULL, 0 },
		{ "u64_top_short_head", 0xffffffffffffeff8ULL, 0x1007ULL, -EINVAL },
		{ "u64_top_short_tail", 0xffffffffffffe000ULL, 0x100fULL, -EINVAL },
	};
	size_t i;

	if (hmos_cd_validate_range(NULL) != -EINVAL) {
		fputs("FAIL validate_range(NULL)\n", stderr);
		return -1;
	}

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct hmos_cd_range r;
		int rc;

		memset(&r, 0, sizeof(r));
		r.offset = cases[i].offset;
		r.size = cases[i].size;
		rc = hmos_cd_validate_range(&r);
		if (rc != cases[i].expect) {
			fprintf(stderr, "FAIL validate_range(%s): off=0x%llx size=0x%llx got=%d expect=%d\n",
				cases[i].name,
				(unsigned long long)cases[i].offset,
				(unsigned long long)cases[i].size,
				rc, cases[i].expect);
			return -1;
		}
	}
	puts("PASS test_validate_range_cases");
	return 0;
}

static int test_xattr_v2_rejects_short_slices(void)
{
	const char *app_id = "com.example.demo";
	struct hmos_cd_range bad_head;
	struct hmos_cd_range bad_tail;
	struct hmos_cd_range good[2];
	struct hmos_cd_range parsed_ranges[2];
	struct hmos_cd_parsed_meta meta;
	uint8_t blob[512];
	size_t blob_len = 0;
	uint32_t ranges_off = 0;
	int rc;

	memset(&bad_head, 0, sizeof(bad_head));
	bad_head.offset = 0x1ff8ULL;
	bad_head.size = 0x100ULL;
	if (hmos_cd_build_xattr_v2(app_id, (uint32_t)strlen(app_id), 1U,
				   &bad_head, 1U, blob, sizeof(blob), &blob_len) != -EINVAL) {
		fputs("FAIL build_xattr_v2 accepted short head\n", stderr);
		return -1;
	}

	memset(&bad_tail, 0, sizeof(bad_tail));
	bad_tail.offset = 0x103cULL;
	bad_tail.size = 0xfccULL;
	if (hmos_cd_build_xattr_v2(app_id, (uint32_t)strlen(app_id), 1U,
				   &bad_tail, 1U, blob, sizeof(blob), &blob_len) != -EINVAL) {
		fputs("FAIL build_xattr_v2 accepted short tail\n", stderr);
		return -1;
	}

	memset(good, 0, sizeof(good));
	good[0].offset = 0x103cULL;
	good[0].size = 0x1fc4ULL;
	good[1].offset = 0x103cULL;
	good[1].size = 0x2300ULL;
	rc = hmos_cd_build_xattr_v2(app_id, (uint32_t)strlen(app_id), 7U,
				    good, 2U, blob, sizeof(blob), &blob_len);
	if (rc != 0) {
		fprintf(stderr, "FAIL build_xattr_v2 valid ranges rc=%d\n", rc);
		return -1;
	}
	rc = hmos_cd_parse_xattr_v2_header(blob, blob_len, &meta, &ranges_off);
	if (rc != 0 || meta.range_count != 2U || meta.version_code != 7U ||
	    strcmp(meta.app_id, app_id) != 0) {
		fprintf(stderr, "FAIL parse_xattr_v2_header rc=%d\n", rc);
		return -1;
	}
	rc = hmos_cd_parse_xattr_v2_ranges(blob, blob_len, ranges_off, 2U, parsed_ranges);
	if (rc != 0) {
		fprintf(stderr, "FAIL parse_xattr_v2_ranges valid rc=%d\n", rc);
		return -1;
	}

	hmos_cd_put_le64(blob + ranges_off + 16U, 0x1ff8ULL);
	hmos_cd_put_le64(blob + ranges_off + 24U, 0x100ULL);
	if (hmos_cd_parse_xattr_v2_ranges(blob, blob_len, ranges_off, 2U, parsed_ranges) != -EINVAL) {
		fputs("FAIL parse_xattr_v2_ranges accepted short head\n", stderr);
		return -1;
	}

	hmos_cd_put_le64(blob + ranges_off + 16U, 0x103cULL);
	hmos_cd_put_le64(blob + ranges_off + 24U, 0xfccULL);
	if (hmos_cd_parse_xattr_v2_ranges(blob, blob_len, ranges_off, 2U, parsed_ranges) != -EINVAL) {
		fputs("FAIL parse_xattr_v2_ranges accepted short tail\n", stderr);
		return -1;
	}

	puts("PASS test_xattr_v2_rejects_short_slices");
	return 0;
}

static int test_xattr_v2_malformed_headers_and_build_bounds(void)
{
	const char *app_id = "com.dijun.app";
	uint32_t app_len = (uint32_t)strlen(app_id);
	struct hmos_cd_range r;
	struct hmos_cd_parsed_meta meta;
	uint8_t valid_blob[256];
	uint8_t mut[256];
	size_t valid_len = 0;
	uint32_t roff = 0;

	memset(&r, 0, sizeof(r));
	r.offset = 0x1000ULL;
	r.size = 0x1000ULL;

	/* build_xattr_v2 negative cases */
	if (hmos_cd_build_xattr_v2(NULL, app_len, 1U, &r, 1U, valid_blob, sizeof(valid_blob), &valid_len) != -EINVAL)
		return -1;
	if (hmos_cd_build_xattr_v2(app_id, 0U, 1U, &r, 1U, valid_blob, sizeof(valid_blob), &valid_len) != -EINVAL)
		return -1;
	if (hmos_cd_build_xattr_v2(app_id, HMOS_CD_APP_ID_MAX + 1U, 1U, &r, 1U, valid_blob, sizeof(valid_blob), &valid_len) != -EINVAL)
		return -1;
	if (hmos_cd_build_xattr_v2(app_id, app_len, 1U, &r, 0U, valid_blob, sizeof(valid_blob), &valid_len) != -EINVAL)
		return -1;
	if (hmos_cd_build_xattr_v2(app_id, app_len, 1U, &r, 1U, valid_blob, 16U, &valid_len) != -ENOSPC)
		return -1;
	if (hmos_cd_build_xattr_v2(app_id, HMOS_CD_APP_ID_MAX, 1U, &r,
				   HMOS_CD_XATTR_MAX_SIZE / 32U, valid_blob, sizeof(valid_blob), &valid_len) != -E2BIG)
		return -1;

	if (hmos_cd_build_xattr_v2(app_id, app_len, 42U, &r, 1U, valid_blob, sizeof(valid_blob), &valid_len) != 0)
		return -1;

	/* Header parse negative matrix */
	if (hmos_cd_parse_xattr_v2_header(NULL, valid_len, &meta, &roff) != -EINVAL)
		return -1;
	if (hmos_cd_parse_xattr_v2_header(valid_blob, HMOS_CD_XATTR_HEADER_SIZE - 1U, &meta, &roff) != -EINVAL)
		return -1;
	if (hmos_cd_parse_xattr_v2_header(valid_blob, HMOS_CD_XATTR_MAX_SIZE + 1U, &meta, &roff) != -EINVAL)
		return -1;
	if (hmos_cd_parse_xattr_v2_header(valid_blob, valid_len - 1U, &meta, &roff) != -EINVAL)
		return -1;

	/* Bad version */
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 0, 1U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;

	/* Bad total_size */
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 4, (uint32_t)valid_len + 4U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;

	/* Bad app_id_off */
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 8, HMOS_CD_XATTR_HEADER_SIZE + 1U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;

	/* Bad app_id_len = 0 and > 32 */
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 12, 0U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 12, HMOS_CD_APP_ID_MAX + 1U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;

	/* Bad version_code_len != 4 */
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 20, 8U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;

	/* Bad ranges_off */
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 24, HMOS_CD_XATTR_HEADER_SIZE + app_len + 8U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;

	/* Bad ranges_len == 0 and non-multiple of 32 */
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 28, 0U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;
	memcpy(mut, valid_blob, valid_len);
	hmos_cd_put_le32(mut + 28, 33U);
	if (hmos_cd_parse_xattr_v2_header(mut, valid_len, &meta, &roff) != -EINVAL)
		return -1;

	/* parse_xattr_v2_ranges truncated blob */
	if (hmos_cd_parse_xattr_v2_header(valid_blob, valid_len, &meta, &roff) != 0)
		return -1;
	if (hmos_cd_parse_xattr_v2_ranges(valid_blob, valid_len - 1U, roff, 1U, &r) != -EINVAL)
		return -1;
	if (hmos_cd_parse_xattr_v2_ranges(valid_blob, valid_len, roff, 0U, &r) != -EINVAL)
		return -1;

	puts("PASS test_xattr_v2_malformed_headers_and_build_bounds");
	return 0;
}

static int check_read_window(const uint8_t *plain, const uint8_t *ct,
			     uint64_t base_off, size_t file_len,
			     const uint8_t key[HMOS_CD_KEY_SIZE],
			     const struct hmos_cd_range *ranges, size_t range_count,
			     uint64_t page_off, size_t page_len,
			     int expect_rc, int check_no_cross_page,
			     const size_t *expect_unit_lens, size_t expect_unit_count,
			     const char *label)
{
	struct test_ctx ctx;
	uint8_t *page_buf;
	uint8_t unit_ct[HMOS_CD_DATA_UNIT_SIZE];
	uint8_t unit_pt[HMOS_CD_DATA_UNIT_SIZE];
	int rc;
	size_t i;

	page_buf = (uint8_t *)malloc(page_len);
	if (!page_buf)
		return -1;
	memset(page_buf, 0xaa, page_len);
	memset(&ctx, 0, sizeof(ctx));
	ctx.backing = ct;
	ctx.base_off = base_off;
	ctx.backing_len = file_len;
	memcpy(ctx.key, key, HMOS_CD_KEY_SIZE);

	rc = hmos_cd_decrypt_page_slice(page_off, page_len, page_buf, unit_ct, unit_pt,
					ranges, range_count, mem_read_cb, mem_decrypt_cb, &ctx);
	if (rc != expect_rc) {
		fprintf(stderr, "FAIL %s: rc=%d expect=%d\n", label, rc, expect_rc);
		free(page_buf);
		return -1;
	}
	if (expect_rc >= 0 && memcmp(page_buf, plain + (size_t)(page_off - base_off), page_len) != 0) {
		if (expect_rc == 1) {
			fprintf(stderr, "FAIL %s: plaintext mismatch\n", label);
			free(page_buf);
			return -1;
		}
	}
	if (expect_rc == 1 && check_no_cross_page) {
		if (assert_read_slice_within_window(&ctx, page_off, page_len, label) != 0) {
			free(page_buf);
			return -1;
		}
	}
	if (expect_unit_lens) {
		if (ctx.decrypt_count != expect_unit_count) {
			fprintf(stderr, "FAIL %s: decrypt_count=%zu expect=%zu\n",
				label, ctx.decrypt_count, expect_unit_count);
			free(page_buf);
			return -1;
		}
		for (i = 0; i < expect_unit_count; i++) {
			if (ctx.decrypts[i].len != expect_unit_lens[i]) {
				fprintf(stderr, "FAIL %s: unit[%zu].len=%zu expect=%zu\n",
					label, i, ctx.decrypts[i].len, expect_unit_lens[i]);
				free(page_buf);
				return -1;
			}
		}
	}
	free(page_buf);
	return 0;
}

static int test_cross_2page_case_a(void)
{
	const size_t file_len = 0x4000U;
	uint8_t plain[0x4000];
	uint8_t ct[0x4000];
	uint8_t key[HMOS_CD_KEY_SIZE];
	struct hmos_cd_range r;
	const size_t u0_lens[] = { 0xfc4U };
	const size_t u1_lens[] = { 0x1000U };
	const size_t u01_lens[] = { 0xfc4U, 0x1000U };
	struct test_ctx ctx;
	uint8_t page_buf[0x2000];
	uint8_t unit_ct[HMOS_CD_DATA_UNIT_SIZE];
	uint8_t unit_pt[HMOS_CD_DATA_UNIT_SIZE];
	uint8_t exp_tweak0[HMOS_CD_IV_SIZE];
	uint8_t exp_tweak1[HMOS_CD_IV_SIZE];
	size_t i;

	fill_pattern(plain, file_len);
	memcpy(plain + 0x1000U, "PANDA\0\0\0", 8U);
	memcpy(ct, plain, file_len);
	fill_key(key);

	memset(&r, 0, sizeof(r));
	for (i = 0; i < HMOS_CD_IV_SIZE; i++)
		r.iv[i] = (uint8_t)(0x30U + i);
	r.offset = 0x103cULL;
	r.size = 0x1fc4ULL;

	if (encrypt_range_page_aligned(ct, file_len, key, &r) != 0)
		return -1;

	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x0000ULL, 0x1000U, 0, 1, NULL, 0, "a_p0") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x1000ULL, 0x1000U, 1, 1, u0_lens, 1, "a_p1") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x2000ULL, 0x1000U, 1, 1, u1_lens, 1, "a_p2") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x3000ULL, 0x1000U, 0, 1, NULL, 0, "a_p3") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x1800ULL, 0x1000U, 1, 0, u01_lens, 2, "a_cross_mid") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x1ff0ULL, 0x20U, 1, 0, u01_lens, 2, "a_cross_edge") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x1030ULL, 0xfd4U, 1, 0, u01_lens, 2, "a_cross_prefix") != 0)
		return -1;

	memset(&ctx, 0, sizeof(ctx));
	ctx.backing = ct;
	ctx.backing_len = file_len;
	memcpy(ctx.key, key, HMOS_CD_KEY_SIZE);
	if (hmos_cd_decrypt_page_slice(0x1000ULL, 0x2000U, page_buf, unit_ct, unit_pt,
				       &r, 1, mem_read_cb, mem_decrypt_cb, &ctx) != 1)
		return -1;
	if (memcmp(page_buf, plain + 0x1000U, 0x2000U) != 0)
		return -1;
	hmos_cd_le128_add_u64(r.iv, 0, exp_tweak0);
	hmos_cd_le128_add_u64(r.iv, 1, exp_tweak1);
	if (ctx.decrypt_count != 2 ||
	    memcmp(ctx.decrypts[0].tweak, exp_tweak0, HMOS_CD_IV_SIZE) != 0 ||
	    memcmp(ctx.decrypts[1].tweak, exp_tweak1, HMOS_CD_IV_SIZE) != 0) {
		fputs("FAIL a_tweaks mismatch\n", stderr);
		return -1;
	}

	puts("PASS test_cross_2page_case_a");
	return 0;
}

static int test_cross_3page_case_b(void)
{
	const size_t file_len = 0x5000U;
	uint8_t plain[0x5000];
	uint8_t ct[0x5000];
	uint8_t key[HMOS_CD_KEY_SIZE];
	struct hmos_cd_range r;
	const size_t u0_lens[] = { 0xfc4U };
	const size_t u1_lens[] = { 0x1000U };
	const size_t u2_lens[] = { 0x33cU };
	const size_t u012_lens[] = { 0xfc4U, 0x1000U, 0x33cU };
	const size_t u12_lens[] = { 0x1000U, 0x33cU };
	size_t i;

	fill_pattern(plain, file_len);
	memcpy(ct, plain, file_len);
	fill_key(key);

	memset(&r, 0, sizeof(r));
	for (i = 0; i < HMOS_CD_IV_SIZE; i++)
		r.iv[i] = (uint8_t)(0x80U + i);
	r.offset = 0x103cULL;
	r.size = 0x2300ULL;

	if (encrypt_range_page_aligned(ct, file_len, key, &r) != 0)
		return -1;

	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x1000ULL, 0x1000U, 1, 1, u0_lens, 1, "b_p1") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x2000ULL, 0x1000U, 1, 1, u1_lens, 1, "b_p2") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x3000ULL, 0x1000U, 1, 1, u2_lens, 1, "b_p3") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x4000ULL, 0x1000U, 0, 1, NULL, 0, "b_p4") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x1500ULL, 0x1d00U, 1, 0, u012_lens, 3, "b_cross_3p") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x1ff8ULL, 0x1018U, 1, 0, u012_lens, 3, "b_cross_edge") != 0)
		return -1;
	if (check_read_window(plain, ct, 0, file_len, key, &r, 1, 0x2800ULL, 0xc00U, 1, 0, u12_lens, 2, "b_cross_tail") != 0)
		return -1;

	puts("PASS test_cross_3page_case_b");
	return 0;
}

static int test_invalid_ranges_in_decrypt_page(void)
{
	uint8_t backing[0x4000];
	uint8_t key[HMOS_CD_KEY_SIZE];
	struct hmos_cd_range bad;
	const size_t zero_units[] = { 0 };

	fill_pattern(backing, sizeof(backing));
	fill_key(key);

	memset(&bad, 0, sizeof(bad));
	bad.offset = 0x1ff8ULL;
	bad.size = 0x100ULL;
	if (check_read_window(backing, backing, 0, sizeof(backing), key, &bad, 1,
			      0x1000ULL, 0x1000U, -EINVAL, 0, zero_units, 0, "bad_head_p1") != 0)
		return -1;
	if (check_read_window(backing, backing, 0, sizeof(backing), key, &bad, 1,
			      0x2000ULL, 0x1000U, -EINVAL, 0, zero_units, 0, "bad_head_p2") != 0)
		return -1;

	bad.offset = 0x103cULL;
	bad.size = 0xfccULL;
	if (check_read_window(backing, backing, 0, sizeof(backing), key, &bad, 1,
			      0x1000ULL, 0x1000U, -EINVAL, 0, zero_units, 0, "bad_tail_p1") != 0)
		return -1;
	if (check_read_window(backing, backing, 0, sizeof(backing), key, &bad, 1,
			      0x2000ULL, 0x1000U, -EINVAL, 0, zero_units, 0, "bad_tail_p2") != 0)
		return -1;

	bad.offset = 0x1ff8ULL;
	bad.size = 16ULL;
	if (check_read_window(backing, backing, 0, sizeof(backing), key, &bad, 1,
			      0x1000ULL, 0x1000U, -EINVAL, 0, zero_units, 0, "bad_split_8_8") != 0)
		return -1;

	puts("PASS test_invalid_ranges_in_decrypt_page");
	return 0;
}

static int test_partial_eof_multirange_and_error_propagation(void)
{
	const size_t file_len = 0x333cU; /* partial EOF page of 0x33c bytes */
	uint8_t plain[0x333c];
	uint8_t ct[0x333c];
	uint8_t key[HMOS_CD_KEY_SIZE];
	struct hmos_cd_range ranges[2];
	struct test_ctx ctx;
	uint8_t page_buf[HMOS_CD_DATA_UNIT_SIZE];
	uint8_t unit_ct[HMOS_CD_DATA_UNIT_SIZE];
	uint8_t unit_pt[HMOS_CD_DATA_UNIT_SIZE];
	size_t i;

	fill_pattern(plain, file_len);
	memcpy(ct, plain, file_len);
	fill_key(key);

	memset(ranges, 0, sizeof(ranges));
	for (i = 0; i < HMOS_CD_IV_SIZE; i++) {
		ranges[0].iv[i] = (uint8_t)(0x10U + i);
		ranges[1].iv[i] = (uint8_t)(0x90U + i);
	}
	ranges[0].offset = 0x0040ULL;
	ranges[0].size = 0x0fc0ULL; /* ends strictly at 0x1000 */
	ranges[1].offset = 0x2020ULL;
	ranges[1].size = 0x131cULL; /* spans page 2 and partial EOF page 3 [0x3000,0x333c) */

	if (encrypt_range_page_aligned(ct, file_len, key, &ranges[0]) != 0 ||
	    encrypt_range_page_aligned(ct, file_len, key, &ranges[1]) != 0)
		return -1;

	/* Gap page [0x1000,0x2000) touches neither range -> rc == 0 */
	if (hmos_cd_page_overlaps_any(0x1000ULL, 0x1000U, ranges, 2U) != 0)
		return -1;
	/* Partial EOF page [0x3000, 0x333c) decrypts cleanly without cross-page reads */
	{
		const size_t eof_lens[] = { 0x33cU };

		if (check_read_window(plain, ct, 0, file_len, key, ranges, 2U,
				      0x3000ULL, 0x33cU, 1, 1, eof_lens, 1, "partial_eof") != 0)
			return -1;
	}

	/* Overlap overflow & NULL/zero guards */
	if (hmos_cd_page_overlaps_any(UINT64_MAX - 0x10ULL, 0x100U, ranges, 2U) != -EINVAL)
		return -1;
	if (hmos_cd_page_overlaps_any(0x0ULL, 0U, ranges, 2U) != 0)
		return -1;
	if (hmos_cd_decrypt_page_slice(0x0ULL, 0U, page_buf, unit_ct, unit_pt,
				       ranges, 2U, mem_read_cb, mem_decrypt_cb, &ctx) != -EINVAL)
		return -1;
	if (hmos_cd_decrypt_page_slice(0x0ULL, 0x1000U, NULL, unit_ct, unit_pt,
				       ranges, 2U, mem_read_cb, mem_decrypt_cb, &ctx) != -EINVAL)
		return -1;

	/* Callback error propagation: initial page read fails */
	memset(&ctx, 0, sizeof(ctx));
	ctx.backing = ct;
	ctx.backing_len = file_len;
	memcpy(ctx.key, key, HMOS_CD_KEY_SIZE);
	ctx.fail_read_at = 1;
	ctx.fail_read_rc = -EIO;
	if (hmos_cd_decrypt_page_slice(0x0ULL, 0x1000U, page_buf, unit_ct, unit_pt,
				       ranges, 2U, mem_read_cb, mem_decrypt_cb, &ctx) != -EIO)
		return -1;

	/* Callback error propagation: decrypt_cb fails */
	memset(&ctx, 0, sizeof(ctx));
	ctx.backing = ct;
	ctx.backing_len = file_len;
	memcpy(ctx.key, key, HMOS_CD_KEY_SIZE);
	ctx.fail_decrypt_at = 1;
	ctx.fail_decrypt_rc = -EBADMSG;
	if (hmos_cd_decrypt_page_slice(0x0ULL, 0x1000U, page_buf, unit_ct, unit_pt,
				       ranges, 2U, mem_read_cb, mem_decrypt_cb, &ctx) != -EBADMSG)
		return -1;

	puts("PASS test_partial_eof_multirange_and_error_propagation");
	return 0;
}

static int test_top_of_u64_and_le128_carry(void)
{
	const uint64_t base = 0xffffffffffffe000ULL;
	const size_t span = 0x1fffU;
	uint8_t plain[0x1fff];
	uint8_t ct[0x1fff];
	uint8_t key[HMOS_CD_KEY_SIZE];
	struct hmos_cd_range r_enc;
	struct hmos_cd_range r_high;
	const size_t u0_lens[] = { 0x10U };
	const size_t u1_lens[] = { 0xfffU };
	const size_t u01_lens[] = { 0x10U, 0xfffU };
	struct test_ctx ctx;
	uint8_t page_buf[0x1fff];
	uint8_t unit_ct[HMOS_CD_DATA_UNIT_SIZE];
	uint8_t unit_pt[HMOS_CD_DATA_UNIT_SIZE];
	uint8_t exp_tweak0[HMOS_CD_IV_SIZE];
	uint8_t exp_tweak1[HMOS_CD_IV_SIZE];

	fill_pattern(plain, span);
	memcpy(ct, plain, span);
	fill_key(key);

	memset(&r_enc, 0, sizeof(r_enc));
	memset(r_enc.iv, 0xff, 8);
	r_enc.iv[8] = 0x41U;
	r_enc.offset = 0x0ff0ULL;
	r_enc.size = 0x100fULL;
	if (encrypt_range_page_aligned(ct, span, key, &r_enc) != 0)
		return -1;

	r_high = r_enc;
	r_high.offset = base + 0x0ff0ULL;

	if (check_read_window(plain, ct, base, span, key, &r_high, 1,
			      base, 0x1000U, 1, 1, u0_lens, 1, "u64_top_p0") != 0)
		return -1;
	if (check_read_window(plain, ct, base, span, key, &r_high, 1,
			      base + 0x1000ULL, 0xfffU, 1, 1, u1_lens, 1, "u64_top_p1") != 0)
		return -1;
	if (check_read_window(plain, ct, base, span, key, &r_high, 1,
			      base + 0x0ff0ULL, 0x100fU, 1, 1, u01_lens, 2, "u64_top_both") != 0)
		return -1;

	memset(&ctx, 0, sizeof(ctx));
	ctx.backing = ct;
	ctx.base_off = base;
	ctx.backing_len = span;
	memcpy(ctx.key, key, HMOS_CD_KEY_SIZE);
	if (hmos_cd_decrypt_page_slice(base + 0x0ff0ULL, 0x100fU, page_buf, unit_ct, unit_pt,
				       &r_high, 1, mem_read_cb, mem_decrypt_cb, &ctx) != 1)
		return -1;
	hmos_cd_le128_add_u64(r_high.iv, 0, exp_tweak0);
	hmos_cd_le128_add_u64(r_high.iv, 1, exp_tweak1);
	if (exp_tweak1[0] != 0x00U || exp_tweak1[7] != 0x00U || exp_tweak1[8] != 0x42U ||
	    memcmp(ctx.decrypts[0].tweak, exp_tweak0, HMOS_CD_IV_SIZE) != 0 ||
	    memcmp(ctx.decrypts[1].tweak, exp_tweak1, HMOS_CD_IV_SIZE) != 0) {
		fputs("FAIL le128 carry tweak check\n", stderr);
		return -1;
	}

	puts("PASS test_top_of_u64_and_le128_carry");
	return 0;
}

static int test_fault_window_pgoff_bounds(void)
{
	__u64 page_off = 0xdeadbeefULL;
	size_t page_len = 0xdeadU;
	const __u64 max_pgoff = ((__u64)LLONG_MAX >> HMOS_CD_DATA_UNIT_SHIFT);

	/* P0-2 regression: bit 51 set (1ULL << 51) must be rejected before shift/cast */
	if (hmos_cd_calc_fault_window(1ULL << 51, 0x10000LL,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != -ERANGE) {
		fputs("FAIL fault_window accepted pgoff=(1ULL<<51)\n", stderr);
		return -1;
	}
	if (hmos_cd_calc_fault_window(max_pgoff + 1ULL, LLONG_MAX,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != -ERANGE) {
		fputs("FAIL fault_window accepted pgoff=(LLONG_MAX>>12)+1\n", stderr);
		return -1;
	}
	if (hmos_cd_calc_fault_window(UINT64_MAX >> HMOS_CD_DATA_UNIT_SHIFT, LLONG_MAX,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != -ERANGE) {
		fputs("FAIL fault_window accepted pgoff=U64_MAX>>12\n", stderr);
		return -1;
	}
	/* Highest valid signed-offset page near LLONG_MAX (tail = 4095 bytes, unsigned sub) */
	if (hmos_cd_calc_fault_window(max_pgoff, LLONG_MAX,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != 0 ||
	    page_off != 0x7ffffffffffff000ULL || page_len != 4095U) {
		fprintf(stderr, "FAIL fault_window max valid page: off=0x%llx len=%zu\n",
			(unsigned long long)page_off, page_len);
		return -1;
	}
	/* Non-positive isize and EOF boundary */
	if (hmos_cd_calc_fault_window(0ULL, 0LL,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != -ERANGE ||
	    hmos_cd_calc_fault_window(0ULL, -4096LL,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != -ERANGE ||
	    hmos_cd_calc_fault_window(1ULL, 4096LL,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != -ERANGE) {
		fputs("FAIL fault_window isize/EOF boundary\n", stderr);
		return -1;
	}
	/* Normal partial tail and full page */
	if (hmos_cd_calc_fault_window(0ULL, 123LL,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != 0 ||
	    page_off != 0ULL || page_len != 123U) {
		fputs("FAIL fault_window partial tail\n", stderr);
		return -1;
	}
	if (hmos_cd_calc_fault_window(1ULL, 8192LL,
				      HMOS_CD_DATA_UNIT_SIZE, HMOS_CD_DATA_UNIT_SHIFT,
				      &page_off, &page_len) != 0 ||
	    page_off != 4096ULL || page_len != 4096U) {
		fputs("FAIL fault_window full page\n", stderr);
		return -1;
	}
	puts("PASS test_fault_window_pgoff_bounds");
	return 0;
}

static int read_all_file(const char *path, uint8_t **out_buf, size_t *out_len)
{
	FILE *fp;
	long sz;
	uint8_t *buf;

	fp = fopen(path, "rb");
	if (!fp)
		return -errno;
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return -EIO;
	}
	sz = ftell(fp);
	if (sz < 0) {
		fclose(fp);
		return -EIO;
	}
	if (fseek(fp, 0, SEEK_SET) != 0) {
		fclose(fp);
		return -EIO;
	}
	buf = (uint8_t *)malloc(sz ? (size_t)sz : 1U);
	if (!buf) {
		fclose(fp);
		return -ENOMEM;
	}
	if (sz > 0 && fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
		free(buf);
		fclose(fp);
		return -EIO;
	}
	fclose(fp);
	*out_buf = buf;
	*out_len = (size_t)sz;
	return 0;
}

static int read_key_stdin(uint8_t key[HMOS_CD_KEY_SIZE])
{
	uint8_t raw[256];
	size_t n = fread(raw, 1, sizeof(raw), stdin);
	size_t trimmed = n;
	size_t i;

	if (n == HMOS_CD_KEY_SIZE) {
		memcpy(key, raw, HMOS_CD_KEY_SIZE);
		return 0;
	}
	while (trimmed > 0 && isspace(raw[trimmed - 1U]))
		trimmed--;
	if (trimmed == HMOS_CD_KEY_SIZE * 2U) {
		for (i = 0; i < HMOS_CD_KEY_SIZE; i++) {
			int hi = hex_val(raw[i * 2U]);
			int lo = hex_val(raw[i * 2U + 1U]);

			if (hi < 0 || lo < 0)
				return -EINVAL;
			key[i] = (uint8_t)((hi << 4) | lo);
		}
		return 0;
	}
	return -EINVAL;
}

static int cmd_decrypt_window(int argc, char **argv)
{
	const char *in_path;
	const char *out_path;
	uint8_t iv[HMOS_CD_IV_SIZE];
	uint64_t page_off = 0;
	uint64_t page_len64 = 0;
	uint8_t *ct = NULL;
	size_t ct_len = 0;
	struct hmos_cd_range *ranges = NULL;
	size_t range_count;
	struct test_ctx ctx;
	uint8_t *page_buf = NULL;
	uint8_t unit_ct[HMOS_CD_DATA_UNIT_SIZE];
	uint8_t unit_pt[HMOS_CD_DATA_UNIT_SIZE];
	FILE *out_fp;
	size_t i;
	int rc;

	if (argc < 6) {
		fputs("usage: test_page_slice --decrypt-window <in_ct> <out_pt> <iv_hex> <page_off> <page_len> <off:size>...\n", stderr);
		return 2;
	}
	in_path = argv[0];
	out_path = argv[1];
	if (parse_hex(argv[2], iv, sizeof(iv)) != 0 ||
	    parse_u64_arg(argv[3], &page_off) != 0 ||
	    parse_u64_arg(argv[4], &page_len64) != 0 ||
	    page_len64 == 0 || page_len64 > SIZE_MAX) {
		fputs("invalid numeric/hex argument\n", stderr);
		return 2;
	}

	range_count = (size_t)(argc - 5);
	ranges = (struct hmos_cd_range *)calloc(range_count, sizeof(*ranges));
	if (!ranges)
		return 1;
	for (i = 0; i < range_count; i++) {
		char *colon = strchr(argv[5 + (int)i], ':');
		char off_buf[64];
		size_t off_str_len;

		if (!colon) {
			free(ranges);
			fputs("invalid range format; expected off:size\n", stderr);
			return 2;
		}
		off_str_len = (size_t)(colon - argv[5 + (int)i]);
		if (off_str_len == 0 || off_str_len >= sizeof(off_buf)) {
			free(ranges);
			return 2;
		}
		memcpy(off_buf, argv[5 + (int)i], off_str_len);
		off_buf[off_str_len] = '\0';
		memcpy(ranges[i].iv, iv, HMOS_CD_IV_SIZE);
		{
			uint64_t off_val = 0;
			uint64_t size_val = 0;

			if (parse_u64_arg(off_buf, &off_val) != 0 ||
			    parse_u64_arg(colon + 1, &size_val) != 0) {
				free(ranges);
				return 2;
			}
			ranges[i].offset = off_val;
			ranges[i].size = size_val;
		}
	}

	memset(&ctx, 0, sizeof(ctx));
	if (read_key_stdin(ctx.key) != 0) {
		free(ranges);
		fputs("failed to read 64-byte key from stdin\n", stderr);
		return 2;
	}
	if (read_all_file(in_path, &ct, &ct_len) != 0) {
		free(ranges);
		fputs("failed to read input ciphertext\n", stderr);
		return 1;
	}
	page_buf = (uint8_t *)calloc(1, (size_t)page_len64);
	if (!page_buf) {
		free(ct);
		free(ranges);
		return 1;
	}

	ctx.backing = ct;
	ctx.base_off = 0;
	ctx.backing_len = ct_len;
	rc = hmos_cd_decrypt_page_slice(page_off, (size_t)page_len64, page_buf,
					unit_ct, unit_pt, ranges, range_count,
					mem_read_cb, mem_decrypt_cb, &ctx);
	if (rc < 0) {
		fprintf(stderr, "decrypt_page_slice error=%d\n", rc);
		free(page_buf);
		free(ct);
		free(ranges);
		return 1;
	}
	if (rc == 0)
		memcpy(page_buf, ct + (size_t)page_off, (size_t)page_len64);

	if (page_len64 <= HMOS_CD_DATA_UNIT_SIZE && (page_off & (HMOS_CD_DATA_UNIT_SIZE - 1ULL)) == 0) {
		if (assert_read_slice_within_window(&ctx, page_off, (size_t)page_len64, "cli_aligned") != 0) {
			free(page_buf);
			free(ct);
			free(ranges);
			return 1;
		}
	}

	out_fp = fopen(out_path, "wb");
	if (!out_fp) {
		free(page_buf);
		free(ct);
		free(ranges);
		return 1;
	}
	if (fwrite(page_buf, 1, (size_t)page_len64, out_fp) != (size_t)page_len64) {
		fclose(out_fp);
		free(page_buf);
		free(ct);
		free(ranges);
		return 1;
	}
	fclose(out_fp);
	free(page_buf);
	free(ct);
	free(ranges);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "--decrypt-window") == 0)
		return cmd_decrypt_window(argc - 2, argv + 2);
	if (argc != 1) {
		fputs("usage: test_page_slice [--decrypt-window ...]\n", stderr);
		return 2;
	}
	if (test_uapi_contract_and_ioctls() != 0)
		return 1;
	if (test_validate_range_cases() != 0)
		return 1;
	if (test_xattr_v2_rejects_short_slices() != 0)
		return 1;
	if (test_xattr_v2_malformed_headers_and_build_bounds() != 0)
		return 1;
	if (test_cross_2page_case_a() != 0)
		return 1;
	if (test_cross_3page_case_b() != 0)
		return 1;
	if (test_invalid_ranges_in_decrypt_page() != 0)
		return 1;
	if (test_partial_eof_multirange_and_error_propagation() != 0)
		return 1;
	if (test_top_of_u64_and_le128_carry() != 0)
		return 1;
	if (test_fault_window_pgoff_bounds() != 0)
		return 1;
	return 0;
}
