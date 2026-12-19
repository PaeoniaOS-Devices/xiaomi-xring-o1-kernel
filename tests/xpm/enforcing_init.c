// SPDX-License-Identifier: GPL-2.0
/*
 * Real .130 SP10 SELinux Enforcing=1 ARM64 QEMU live-kernel verification
 * harness for XPM173 Step 2 (CONFIG_DIJUN_XPM=y, CONFIG_CRYPTO_ECDSA=y,
 * CONFIG_DIJUN_XPM_TEST=n) on ThinLTO+AutoFDO+KCFI+SELinux Image-thin +
 * dijun_hmos_xpm_codesign.ko with compiled .130 Retail (and Dev) policy.31.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/fsverity.h>
#include <linux/loop.h>
#include <linux/stat.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef MAP_XPM
#define MAP_XPM 0x40
#endif

#ifndef FS_VERITY_FL
#define FS_VERITY_FL 0x00100000
#endif

#ifndef STATX_ATTR_VERITY
#define STATX_ATTR_VERITY 0x00100000
#endif

struct xpm_req {
	uint64_t base, length;
	uint32_t id_type;
	char owner[64];
	uint32_t api;
};

struct cs_enable_arg {
	uint32_t version;
	uint32_t hash_algorithm;
	uint32_t block_size;
	uint32_t salt_size;
	uint64_t salt_ptr;
	uint32_t sig_size;
	uint32_t __reserved1;
	uint64_t sig_ptr;
	uint64_t __reserved2[5];
	uint32_t __reserved3;
	uint32_t pgtypeinfo_size;
	uint64_t pgtypeinfo_off;
	uint64_t tree_offset;
	uint64_t root_hash_ptr;
	uint64_t data_size;
	uint32_t flags;
	uint32_t cs_version;
};

struct cert_toggle_info {
	uint64_t cert_ptr;
	uint32_t cert_length;
	uint8_t status;
	uint8_t type;
};

struct cert_chain_info {
	uint32_t signing_length;
	uint32_t issuer_length;
	uint64_t signing_ptr;
	uint64_t issuer_ptr;
	uint32_t path_len;
	uint32_t cert_type;
	uint64_t appid_ptr;
	uint32_t appid_len;
	uint32_t cert_size;
	uint64_t cert_ptr;
	uint8_t __reserved[8];
};

struct cap_hdr_v3 {
	uint32_t version;
	int pid;
};

struct cap_data_v3 {
	uint32_t effective;
	uint32_t permitted;
	uint32_t inheritable;
};

struct vfs_cap_v2 {
	uint32_t magic_etc;
	struct {
		uint32_t permitted;
		uint32_t inheritable;
	} data[2];
};

#define XPM_SET             _IOW('x', 1, struct xpm_req)
#define XPM_SET_OWNERID     _IOW('x', 2, struct xpm_req)
#define XPM_JIT_ENABLE      _IOW('x', 3, unsigned long)
#define XPM_JIT_DISABLE     _IOW('x', 4, unsigned long)
#define XPM_SET_APPDIST     _IOW('x', 8, char[64])
#define CS_ADD_CHAIN        _IOW('k', 1, struct cert_chain_info)
#define CS_ADD_ENP_CERT     _IOW('k', 4, struct cert_chain_info)
#define CS_ACTIVATE_CERT    _IOW('k', 0x10, struct cert_toggle_info)
#define CS_SET_ENP_FLAG     _IOW('k', 0x20, uint8_t)
#define IOC_ENABLE_CODESIGN _IOW('f', 200, struct cs_enable_arg)

static void raw_write_str(const char *s)
{
	size_t n = strlen(s);
	while (n > 0) {
		ssize_t w = write(1, s, n);
		if (w <= 0)
			break;
		s += w;
		n -= (size_t)w;
	}
}

static void raw_log_fail(int line, const char *expr, int err)
{
	char buf[256];
	int n = snprintf(buf, sizeof(buf), "FAIL %d %s errno=%d\n", line, expr, err);
	if (n > 0)
		(void)write(1, buf, (size_t)n);
}

#define CHECK(x) do { \
	if (!(x)) { \
		int _e = errno; \
		raw_log_fail(__LINE__, #x, _e); \
		if (getpid() == 1) \
			reboot(RB_POWER_OFF); \
		_exit(1); \
	} \
} while (0)

static void drop_all_caps(void)
{
	struct cap_hdr_v3 hdr = { .version = 0x20080522U, .pid = 0 };
	struct cap_data_v3 data[2];

	memset(data, 0, sizeof(data));
	CHECK(!syscall(SYS_capset, &hdr, data));
}

static void set_caps_lo(uint32_t mask_lo)
{
	struct cap_hdr_v3 hdr = { .version = 0x20080522U, .pid = 0 };
	struct cap_data_v3 data[2];

	memset(data, 0, sizeof(data));
	data[0].effective = mask_lo;
	data[0].permitted = mask_lo;
	CHECK(!syscall(SYS_capset, &hdr, data));
}

static void set_file_ctx(const char *path, const char *ctx)
{
	CHECK(lsetxattr(path, "security.selinux", ctx, strlen(ctx) + 1, 0) == 0);
}

static void set_file_cap(const char *path, uint32_t perm_lo)
{
	struct vfs_cap_v2 cap = {};

	cap.magic_etc = 0x02000001U; /* VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE */
	cap.data[0].permitted = perm_lo;
	CHECK(lsetxattr(path, "security.capability", &cap, sizeof(cap), 0) == 0);
}

static void write_attr(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY);
	ssize_t n;

	CHECK(fd >= 0);
	n = write(fd, val, strlen(val) + 1);
	CHECK(n == (ssize_t)(strlen(val) + 1));
	close(fd);
}

static void check_current_ctx(const char *prefix)
{
	char buf[128];
	int fd = open("/proc/self/attr/current", O_RDONLY);
	ssize_t n;

	CHECK(fd >= 0);
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	CHECK(n > 0);
	buf[n] = '\0';
	CHECK(strncmp(buf, prefix, strlen(prefix)) == 0);
}

static size_t slurp_raw(const char *path, void *buf, size_t cap)
{
	int fd = open(path, O_RDONLY);
	size_t total = 0;

	CHECK(fd >= 0);
	while (total < cap) {
		ssize_t n = read(fd, (char *)buf + total, cap - total);
		if (n == 0)
			break;
		CHECK(n > 0);
		total += (size_t)n;
	}
	close(fd);
	CHECK(total > 0 && total < cap);
	return total;
}

static void copy_file_mode(const char *src, const char *dst, mode_t mode, uid_t uid, gid_t gid)
{
	static unsigned char buf[262144];
	int sfd = open(src, O_RDONLY);
	int dfd;

	CHECK(sfd >= 0);
	dfd = open(dst, O_CREAT | O_TRUNC | O_WRONLY, mode);
	CHECK(dfd >= 0);
	for (;;) {
		ssize_t n = read(sfd, buf, sizeof(buf));
		CHECK(n >= 0);
		if (n == 0)
			break;
		ssize_t off = 0;
		while (off < n) {
			ssize_t w = write(dfd, buf + off, (size_t)(n - off));
			CHECK(w > 0);
			off += w;
		}
	}
	CHECK(!fchmod(dfd, mode));
	if (uid || gid)
		CHECK(!fchown(dfd, uid, gid));
	close(dfd);
	close(sfd);
}

static void write_buf_file(const char *dst, const void *buf, size_t len, mode_t mode, uid_t uid, gid_t gid)
{
	int dfd = open(dst, O_CREAT | O_TRUNC | O_WRONLY, mode);
	size_t off = 0;

	CHECK(dfd >= 0);
	while (off < len) {
		ssize_t w = write(dfd, (const char *)buf + off, len - off);
		CHECK(w > 0);
		off += (size_t)w;
	}
	CHECK(!fchmod(dfd, mode));
	if (uid || gid)
		CHECK(!fchown(dfd, uid, gid));
	close(dfd);
}

static unsigned long read_region_raw(unsigned long *hi_out)
{
	char buf[64];
	int fd = open("/proc/self/xpm_region", O_RDONLY);
	ssize_t n;
	unsigned long a = 0, b = 0;

	CHECK(fd >= 0);
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	CHECK(n > 0);
	buf[n] = '\0';
	CHECK(sscanf(buf, "%lx-%lx", &a, &b) == 2);
	if (hi_out)
		*hi_out = b;
	return a;
}

static int minor_for(const char *name)
{
	char entry[128];
	int minor, found = -1;
	FILE *f = fopen("/proc/misc", "r");

	CHECK(f);
	while (fscanf(f, "%d %127s", &minor, entry) == 2) {
		if (!strcmp(name, entry)) {
			CHECK(found == -1);
			found = minor;
		}
	}
	fclose(f);
	return found;
}

static unsigned int find_fsverity_ring_raw(void)
{
	char buf[8192];
	int fd = open("/proc/keys", O_RDONLY);
	ssize_t n;
	char *p, *line;
	unsigned int ring = 0;

	CHECK(fd >= 0);
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	CHECK(n > 0);
	buf[n] = '\0';
	p = buf;
	while ((line = strsep(&p, "\n")) != NULL) {
		if (strstr(line, ".fs-verity:")) {
			CHECK(sscanf(line, "%x", &ring) == 1);
			break;
		}
	}
	CHECK(ring != 0);
	return ring;
}

static int attach_loop(const char *loopdev, int minor, const char *imgpath, int rdonly)
{
	int lfd, bfd;

	if (access(loopdev, F_OK) != 0)
		CHECK(!mknod(loopdev, S_IFBLK | 0600, makedev(7, minor)));
	bfd = open(imgpath, (rdonly ? O_RDONLY : O_RDWR) | O_CLOEXEC);
	CHECK(bfd >= 0);
	lfd = open(loopdev, (rdonly ? O_RDONLY : O_RDWR) | O_CLOEXEC);
	CHECK(lfd >= 0);
	CHECK(!ioctl(lfd, LOOP_SET_FD, bfd));
	close(bfd);
	return lfd;
}

static void load_selinux_policy(const char *path)
{
	struct stat st;
	int pfd, lfd;
	void *map;
	ssize_t w;

	pfd = open(path, O_RDONLY);
	CHECK(pfd >= 0);
	CHECK(!fstat(pfd, &st) && st.st_size > 0);
	map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, pfd, 0);
	CHECK(map != MAP_FAILED);
	lfd = open("/sys/fs/selinux/load", O_RDWR);
	CHECK(lfd >= 0);
	w = write(lfd, map, (size_t)st.st_size);
	CHECK(w == st.st_size);
	close(lfd);
	munmap(map, (size_t)st.st_size);
	close(pfd);
}

static void set_selinux_enforcing(void)
{
	char b = 0;
	int fd = open("/sys/fs/selinux/enforce", O_RDWR);

	CHECK(fd >= 0);
	CHECK(write(fd, "1", 1) == 1);
	close(fd);
	fd = open("/sys/fs/selinux/enforce", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(read(fd, &b, 1) == 1 && b == '1');
	close(fd);
}

/* ---------- Confined domain worker entrypoints ---------- */

static int worker_key_enable(void)
{
	static unsigned char der[16384];
	unsigned int ring;
	int cs_fd;
	struct cert_toggle_info tog = {};
	size_t n;
	const char *roots[4] = {
		"/certs/ec384_root.der",
		"/certs/rsa2048_root.der",
		"/certs/huawei_g2.der",
		"/certs/ohos_root.der",
	};

	check_current_ctx("u:r:key_enable:s0");
	/* Real .130 key_enable runs uid=0 with ZERO CAP_SYS_ADMIN! */
	drop_all_caps();

	ring = find_fsverity_ring_raw();
	for (int i = 0; i < 4; i++) {
		if (access(roots[i], F_OK) == 0) {
			n = slurp_raw(roots[i], der, sizeof(der));
			CHECK(syscall(SYS_add_key, "asymmetric", NULL, der, n, ring) >= 0);
		}
	}
	/* Real .130 key_enable locks .fs-verity with KEYCTL_RESTRICT_KEYRING (29) */
	CHECK(syscall(SYS_keyctl, 29, ring, NULL, NULL) == 0);
	n = slurp_raw("/certs/ec384_root.der", der, sizeof(der));
	CHECK(syscall(SYS_add_key, "asymmetric", NULL, der, n, ring) < 0 &&
	      errno == EPERM);

	cs_fd = open("/dev/code_sign", O_RDWR | O_CLOEXEC);
	CHECK(cs_fd >= 0);

	/* Negative: tampered X.509 rejected */
	n = slurp_raw("/certs/local_p256.der", der, sizeof(der));
	der[n - 5] ^= 0x01;
	tog.cert_ptr = (uint64_t)(uintptr_t)der;
	tog.cert_length = (uint32_t)n;
	tog.status = 1;
	tog.type = 1;
	CHECK(ioctl(cs_fd, CS_ACTIVATE_CERT, &tog) < 0 &&
	      (errno == EKEYREJECTED || errno == EBADMSG));

	/* Positive: bridge local P-256 CA into .hmos_code_sign */
	n = slurp_raw("/certs/local_p256.der", der, sizeof(der));
	tog.cert_ptr = (uint64_t)(uintptr_t)der;
	tog.cert_length = (uint32_t)n;
	CHECK(!ioctl(cs_fd, CS_ACTIVATE_CERT, &tog));
	close(cs_fd);

	raw_write_str("PASS [u:r:key_enable:s0] .fs-verity roots + KEYCTL_RESTRICT_KEYRING + /dev/code_sign bridge (zero CAP_SYS_ADMIN)\n");
	return 0;
}

static int worker_installs_reqsig(void)
{
	struct fsverity_enable_arg varg = {
		.version = 1,
		.hash_algorithm = FS_VERITY_HASH_ALG_SHA256,
		.block_size = 4096,
	};
	int fd;

	check_current_ctx("u:r:installs:s0");
	CHECK(getuid() == 3060);
	/* With /proc/sys/fs/verity/require_signatures=1 (real .130 key_enable.cfg),
	 * unsigned FS_IOC_ENABLE_VERITY MUST fail -EPERM. */
	fd = open("/mnt/app/unsigned_v2.bin", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(ioctl(fd, FS_IOC_ENABLE_VERITY, &varg) < 0 && errno == EPERM);
	close(fd);
	raw_write_str("PASS [u:r:installs:s0] require_signatures=1 rejects unsigned FS_IOC_ENABLE_VERITY -EPERM\n");
	return 0;
}

static int worker_installs(void)
{
	static unsigned char sbuf[16384], rbuf[64];
	int cs_fd, fd;
	size_t slen, rlen;
	struct cs_enable_arg carg = {};
	struct cert_chain_info cinfo = {};
	const char *dn = "CN=QEMU-HMOS-ENP-RESIGN-P256";
	unsigned int iflags = 0;

	check_current_ctx("u:r:installs:s0");
	CHECK(getuid() == 3060);

	/* 1. Bridge enterprise resign CA via /dev/code_sign opened O_WRONLY (exact .130 CIL!) */
	slen = slurp_raw("/mnt/app/enp_p256.der", sbuf, sizeof(sbuf));
	cs_fd = open("/dev/code_sign", O_WRONLY | O_CLOEXEC);
	CHECK(cs_fd >= 0);
	cinfo.signing_length = (uint32_t)strlen(dn);
	cinfo.issuer_length = (uint32_t)strlen(dn);
	cinfo.signing_ptr = (uint64_t)(uintptr_t)dn;
	cinfo.issuer_ptr = (uint64_t)(uintptr_t)dn;
	cinfo.path_len = 1;
	cinfo.cert_type = 2; /* RELEASE_AUTHED_CODE */
	cinfo.cert_size = (uint32_t)slen;
	cinfo.cert_ptr = (uint64_t)(uintptr_t)sbuf;
	CHECK(!ioctl(cs_fd, CS_ADD_ENP_CERT, &cinfo));

	/* 1b. Duplicate CS_ADD_CHAIN metadata-first then DER-second upgrade bridges .hmos_code_sign */
	{
		const char *dup_dn = "CN=QEMU-HMOS-DUP-CHAIN-P256";
		struct cert_chain_info dinfo = {};

		dinfo.signing_length = (uint32_t)strlen(dup_dn);
		dinfo.issuer_length = (uint32_t)strlen(dup_dn);
		dinfo.signing_ptr = (uint64_t)(uintptr_t)dup_dn;
		dinfo.issuer_ptr = (uint64_t)(uintptr_t)dup_dn;
		dinfo.path_len = 1;
		dinfo.cert_type = 2; /* RELEASE_AUTHED_CODE */
		CHECK(!ioctl(cs_fd, CS_ADD_CHAIN, &dinfo));
		slen = slurp_raw("/mnt/app/dup_chain_p256.der", sbuf, sizeof(sbuf));
		dinfo.cert_size = (uint32_t)slen;
		dinfo.cert_ptr = (uint64_t)(uintptr_t)sbuf;
		CHECK(!ioctl(cs_fd, CS_ADD_CHAIN, &dinfo));
	}
	close(cs_fd);

	/* 2. FS_IOC_ENABLE_CODE_SIGN (0x408066c8) cs_v1 + tamper negative */
	slen = slurp_raw("/mnt/app/cs_v1.p7", sbuf, sizeof(sbuf));
	rlen = slurp_raw("/mnt/app/cs_v1.root", rbuf, sizeof(rbuf));
	CHECK(rlen == 32);
	memset(&carg, 0, sizeof(carg));
	carg.version = 1;
	carg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
	carg.block_size = 4096;
	carg.sig_size = (uint32_t)slen;
	carg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
	carg.tree_offset = 8192;
	carg.root_hash_ptr = (uint64_t)(uintptr_t)rbuf;
	carg.data_size = 8192;
	carg.flags = 1;
	carg.cs_version = 1;
	fd = open("/mnt/app/cs_v1.hap", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(!ioctl(fd, IOC_ENABLE_CODESIGN, &carg));
	CHECK(!ioctl(fd, FS_IOC_GETFLAGS, &iflags) && (iflags & FS_VERITY_FL));
	close(fd);

	fd = open("/mnt/app/cs_v1_bad.hap", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(ioctl(fd, IOC_ENABLE_CODESIGN, &carg) < 0 && errno == EKEYREJECTED);
	close(fd);

	/* 3. FS_IOC_ENABLE_CODE_SIGN cs_v2 (.hmos_code_sign bridge) + tamper negative */
	slen = slurp_raw("/mnt/app/cs_v2.p7", sbuf, sizeof(sbuf));
	rlen = slurp_raw("/mnt/app/cs_v2.root", rbuf, sizeof(rbuf));
	CHECK(rlen == 32);
	memset(&carg, 0, sizeof(carg));
	carg.version = 1;
	carg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
	carg.block_size = 4096;
	carg.sig_size = (uint32_t)slen;
	carg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
	carg.pgtypeinfo_size = 4096;
	carg.pgtypeinfo_off = 8192;
	carg.tree_offset = 12288;
	carg.root_hash_ptr = (uint64_t)(uintptr_t)rbuf;
	carg.data_size = 8192;
	carg.flags = 0x29;
	carg.cs_version = 2;
	fd = open("/mnt/app/cs_v2.hap", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(!ioctl(fd, IOC_ENABLE_CODESIGN, &carg));
	close(fd);

	fd = open("/mnt/app/cs_v2_bad.hap", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(ioctl(fd, IOC_ENABLE_CODESIGN, &carg) < 0 && errno == EKEYREJECTED);
	close(fd);

	/* 4. Real .130 commercial binary against real Huawei CBG Root CA G2 */
	if (access("/mnt/app/stock_app.so", F_OK) == 0 &&
	    access("/mnt/app/stock_app.so.p7", F_OK) == 0) {
		struct stat st;
		slen = slurp_raw("/mnt/app/stock_app.so.p7", sbuf, sizeof(sbuf));
		fd = open("/mnt/app/stock_app.so", O_RDONLY);
		CHECK(fd >= 0 && !fstat(fd, &st));
		memset(&carg, 0, sizeof(carg));
		carg.version = 1;
		carg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
		carg.block_size = 4096;
		carg.sig_size = (uint32_t)slen;
		carg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
		carg.data_size = (uint64_t)st.st_size;
		carg.cs_version = 1;
		CHECK(!ioctl(fd, IOC_ENABLE_CODESIGN, &carg));
		close(fd);

		fd = open("/mnt/app/stock_app_bad.so", O_RDONLY);
		CHECK(fd >= 0);
		CHECK(ioctl(fd, IOC_ENABLE_CODESIGN, &carg) < 0 && errno == EKEYREJECTED);
		close(fd);
	}

	/* 5. FS_IOC_ENABLE_VERITY (0x40806685 -> verifies CIL delta rule 6!) */
	{
		const char *items[6][2] = {
			{ "/mnt/app/other_app.hap", "/mnt/app/other_app.p7" },
			{ "/mnt/app/debug_pkg.hap", "/mnt/app/debug_pkg.p7" },
			{ "/mnt/app/prod_elf.bin",  "/mnt/app/prod_elf.p7"  },
			{ "/mnt/app/rsa_sample.bin","/mnt/app/rsa_sample.p7"},
			{ "/mnt/app/enp_app.hap",   "/mnt/app/enp_app.p7"   },
			{ "/mnt/app/dup_chain.hap", "/mnt/app/dup_chain.p7" },
		};
		for (int i = 0; i < 6; i++) {
			struct fsverity_enable_arg varg = {};
			slen = slurp_raw(items[i][1], sbuf, sizeof(sbuf));
			varg.version = 1;
			varg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
			varg.block_size = 4096;
			varg.sig_size = (uint32_t)slen;
			varg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
			fd = open(items[i][0], O_RDONLY);
			CHECK(fd >= 0);
			CHECK(!ioctl(fd, FS_IOC_ENABLE_VERITY, &varg));
			close(fd);
		}
		/* Negative: multi-SignerInfo PKCS#7 OwnerId forgery MUST fail -EBADMSG */
		{
			struct fsverity_enable_arg varg = {};
			slen = slurp_raw("/mnt/app/multi_atk.p7", sbuf, sizeof(sbuf));
			varg.version = 1;
			varg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
			varg.block_size = 4096;
			varg.sig_size = (uint32_t)slen;
			varg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
			fd = open("/mnt/app/multi_atk.hap", O_RDONLY);
			CHECK(fd >= 0);
			CHECK(ioctl(fd, FS_IOC_ENABLE_VERITY, &varg) < 0 && errno == EBADMSG);
			close(fd);
		}
		{
			struct fsverity_enable_arg varg = {
				.version = 1,
				.hash_algorithm = FS_VERITY_HASH_ALG_SHA256,
				.block_size = 4096,
			};
			fd = open("/mnt/app/unsigned_v.bin", O_RDONLY);
			CHECK(fd >= 0);
			CHECK(!ioctl(fd, FS_IOC_ENABLE_VERITY, &varg));
			close(fd);
		}
	}

	raw_write_str("PASS [u:r:installs:s0] /dev/code_sign enp+dup CA + 0x66c8/0x6685 + multi-SignerInfo -EBADMSG + stock AppGallery + 1B tamper rejected\n");
	return 0;
}

static int worker_appspawn(const char *submode)
{
	struct xpm_req reg_req = { .length = 256 * 4096 };
	struct xpm_req own_req = {};
	char dist[64] = {};
	int xpm_fd;
	unsigned long lo = 0, hi = 0;

	check_current_ctx("u:r:appspawn:s0");

	xpm_fd = open("/dev/xpm", O_RDWR | O_CLOEXEC);
	CHECK(xpm_fd >= 0);
	/* Critical Enforcing=1 regression gate: MUST NOT require dev_xpm chr_file:map! */
	CHECK(!ioctl(xpm_fd, XPM_SET, &reg_req));
	lo = read_region_raw(&hi);
	CHECK(lo != 0 && hi - lo == reg_req.length);

	if (strcmp(submode, "system_basic_hap") == 0) {
		int fde;
		char *me;

		own_req.id_type = 1;
		own_req.api = 14;
		CHECK(!ioctl(xpm_fd, XPM_SET_OWNERID, &own_req));
		dist[0] = 0;
		CHECK(!ioctl(xpm_fd, XPM_SET_APPDIST, dist));
		close(xpm_fd);

		CHECK(!setgid(20010001));
		CHECK(!setuid(20010001));
		drop_all_caps();
		write_attr("/proc/self/attr/current", "u:r:system_basic_hap:s0");
		check_current_ctx("u:r:system_basic_hap:s0");

		fde = open("/mnt_erofs/sys_settings.hap", O_RDONLY);
		CHECK(fde >= 0);
		me = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fde, 0);
		CHECK(me != MAP_FAILED && (unsigned long)me >= lo && (unsigned long)me < hi);
		CHECK(!memcmp(me, "SYSEROFS", 8));
		CHECK(munmap(me, 8192) < 0);
		close(fde);
		raw_write_str("PASS [u:r:appspawn:s0 -> u:r:system_basic_hap:s0] EROFS MAP_XPM in Enforcing=1\n");
		return 0;
	}

	/* Default: commercial normal_hap full chain */
	own_req.id_type = 2;
	strcpy(own_req.owner, "5765880207854347801");
	own_req.api = 14;
	dist[0] = 1;
	CHECK(!ioctl(xpm_fd, XPM_SET_OWNERID, &own_req));
	CHECK(!ioctl(xpm_fd, XPM_SET_APPDIST, dist));
	CHECK(!ioctl(xpm_fd, XPM_JIT_ENABLE, 1));
	close(xpm_fd);

	CHECK(!setgid(20010042));
	CHECK(!setuid(20010042));
	drop_all_caps();
	write_attr("/proc/self/attr/current", "u:r:normal_hap:s0");
	check_current_ctx("u:r:normal_hap:s0");

	{
		int fd_v1 = open("/mnt/app/cs_v1.hap", O_RDONLY);
		int fd_v2 = open("/mnt/app/cs_v2.hap", O_RDONLY);
		int fd_other = open("/mnt/app/other_app.hap", O_RDONLY);
		int fd_dbg = open("/mnt/app/debug_pkg.hap", O_RDONLY);
		int fd_elf = open("/mnt/app/prod_elf.bin", O_RDONLY);
		int fd_rsa = open("/mnt/app/rsa_sample.bin", O_RDONLY);
		int fd_unv = open("/mnt/app/unsigned_v.bin", O_RDONLY);
		int fd_plain = open("/mnt/app/plain.bin", O_RDONLY);
		char *m1, *m2, *mrsa, *mrx, *mjit;

		CHECK(fd_v1 >= 0 && fd_v2 >= 0 && fd_other >= 0 && fd_dbg >= 0 &&
		      fd_elf >= 0 && fd_rsa >= 0 && fd_unv >= 0 && fd_plain >= 0);

		/* Negatives */
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_unv, 0) == MAP_FAILED &&
		      errno == EKEYREJECTED);
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_plain, 0) == MAP_FAILED &&
		      errno == EKEYREJECTED);
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_other, 0) == MAP_FAILED &&
		      errno == EACCES);
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_dbg, 0) == MAP_FAILED &&
		      errno == EACCES);
		CHECK(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 12288) == MAP_FAILED &&
		      errno == EACCES);

		/* Positives */
		m1 = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 0);
		CHECK(m1 != MAP_FAILED && (unsigned long)m1 == lo && !memcmp(m1, "PANDA\0\0\0", 8));
		CHECK(mprotect(m1, 8192, PROT_READ | PROT_WRITE) < 0);
		CHECK(munmap(m1, 8192) < 0);

		m2 = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v2, 0);
		CHECK(m2 != MAP_FAILED && (unsigned long)m2 == lo + 8192 && !memcmp(m2, "PANDA2\0\0", 8));

		mrsa = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_rsa, 0);
		CHECK(mrsa != MAP_FAILED && (unsigned long)mrsa == lo + 16384 && !memcmp(mrsa, "RSADATA\0", 8));

		/* Cold-verified .hmos_code_sign duplicate-chain bridged CA file */
		{
			int fd_dup = open("/mnt/app/dup_chain.hap", O_RDONLY);
			char *mdup;
			CHECK(fd_dup >= 0);
			mdup = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_dup, 0);
			CHECK(mdup != MAP_FAILED && (unsigned long)mdup >= lo && (unsigned long)mdup < hi);
			CHECK(!memcmp(mdup, "DUPCHAIN", 8));
			close(fd_dup);
		}

		if (access("/mnt/app/stock_app.so", F_OK) == 0) {
			int fd_st = open("/mnt/app/stock_app.so", O_RDONLY);
			char *ms;
			CHECK(fd_st >= 0);
			ms = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_st, 0);
			CHECK(ms != MAP_FAILED && (unsigned long)ms >= lo && (unsigned long)ms < hi);
			CHECK(!memcmp(ms, "\x7f""ELF", 4));
			close(fd_st);
		}

		mrx = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_XPM, fd_elf, 4096);
		CHECK(mrx != MAP_FAILED && (unsigned long)mrx >= lo && (unsigned long)mrx < hi);
		CHECK(((int (*)(void))mrx)() == 173);
		CHECK(mprotect(mrx, 4096, PROT_READ | PROT_WRITE) < 0);

		mjit = mrx + 4096;
		CHECK(mmap(mjit, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
		CHECK(mmap(mjit, 4096, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == mjit);
		{
			uint32_t *code = (uint32_t *)mjit;
			code[0] = 0x52801b20U; /* mov w0, #217 */
			code[1] = 0xd65f03c0U; /* ret */
			__builtin___clear_cache(mjit, mjit + 8);
		}
		CHECK(!mprotect(mjit, 4096, PROT_READ | PROT_EXEC));
		CHECK(((int (*)(void))mjit)() == 217);
		CHECK(mprotect(mjit, 4096, PROT_READ | PROT_WRITE) < 0);
	}

	raw_write_str("PASS [u:r:appspawn:s0 -> u:r:normal_hap:s0] cold remount + XPM_SET(no map AVC) + MAP_XPM + RX=173 + W^X JIT=217\n");
	return 0;
}

static int worker_appspawn_lowbase(void)
{
	struct xpm_req low_req = { .base = 0x1000, .length = 256 * 4096 };
	int xpm_fd;

	check_current_ctx("u:r:appspawn:s0");
	xpm_fd = open("/dev/xpm", O_RDWR | O_CLOEXEC);
	CHECK(xpm_fd >= 0);
	/* req.base < mmap_min_addr MUST still trigger security_mmap_addr() -> -EACCES */
	CHECK(ioctl(xpm_fd, XPM_SET, &low_req) < 0 &&
	      (errno == EACCES || errno == EPERM));
	close(xpm_fd);
	raw_write_str("PASS [u:r:appspawn:s0] XPM_SET req.base=0x1000 < mmap_min_addr rejected\n");
	return 0;
}

static int worker_nwebspawn(void)
{
	struct xpm_req nw_reg = { .length = 0x100000000ULL };
	struct xpm_req nw_own = { .id_type = 9, .api = 14 };
	char dist[64] = {};
	unsigned long lo = 0, hi = 0;
	int nfd, fd_v2, fd_v1;
	char *m2;

	check_current_ctx("u:r:nwebspawn:s0");
	CHECK(getuid() == 3061);

	/* nwebspawn has ONLY CAP_SYS_ADMIN (NO CAP_DAC_OVERRIDE!) */
	nfd = open("/dev/xpm", O_RDWR | O_CLOEXEC);
	CHECK(nfd >= 0);
	CHECK(!ioctl(nfd, XPM_SET, &nw_reg));
	lo = read_region_raw(&hi);
	CHECK(lo != 0 && hi - lo == 0x100000000ULL);
	CHECK(!ioctl(nfd, XPM_SET_OWNERID, &nw_own));
	dist[0] = 0;
	CHECK(!ioctl(nfd, XPM_SET_APPDIST, dist));
	CHECK(!ioctl(nfd, XPM_JIT_ENABLE, 1));
	CHECK(!ioctl(nfd, XPM_JIT_DISABLE, 0));
	close(nfd);

	drop_all_caps();
	write_attr("/proc/self/attr/current", "u:r:isolated_render:s0");
	check_current_ctx("u:r:isolated_render:s0");

	fd_v2 = open("/mnt/app/cs_v2.hap", O_RDONLY);
	fd_v1 = open("/mnt/app/cs_v1.hap", O_RDONLY);
	CHECK(fd_v2 >= 0 && fd_v1 >= 0);
	m2 = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v2, 0);
	CHECK(m2 != MAP_FAILED && (unsigned long)m2 >= lo && (unsigned long)m2 < hi);
	CHECK(!memcmp(m2, "PANDA2\0\0", 8));
	CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 0) == MAP_FAILED &&
	      errno == EACCES);
	close(fd_v2);
	close(fd_v1);

	raw_write_str("PASS [u:r:nwebspawn:s0 -> u:r:isolated_render:s0] 4GiB window + 0x7801..0x7808 + id_type=9\n");
	return 0;
}

static int worker_spawn_ioctls(const char *expected_ctx, uint32_t id_type)
{
	struct xpm_req reg_req = { .length = 256 * 4096 };
	struct xpm_req own_req = { .id_type = id_type, .api = 14 };
	char dist[64] = {};
	int xfd;

	check_current_ctx(expected_ctx);
	xfd = open("/dev/xpm", O_RDWR | O_CLOEXEC);
	CHECK(xfd >= 0);
	CHECK(!ioctl(xfd, XPM_SET, &reg_req));
	CHECK(!ioctl(xfd, XPM_SET_OWNERID, &own_req));
	CHECK(!ioctl(xfd, XPM_SET_APPDIST, dist));
	CHECK(!ioctl(xfd, XPM_JIT_ENABLE, 1));
	CHECK(!ioctl(xfd, XPM_JIT_DISABLE, 0));
	close(xfd);

	raw_write_str("PASS [");
	raw_write_str(expected_ctx);
	raw_write_str("] 0x7801/0x7802/0x7803/0x7804/0x7808 Enforcing=1\n");
	return 0;
}

static int worker_sh_negative(int is_dev_policy)
{
	struct xpm_req reg_req = { .length = 256 * 4096 };
	struct xpm_req own_req = { .id_type = 2, .api = 14 };
	char dist[64] = {};
	int fd;

	check_current_ctx("u:r:sh:s0");
	CHECK(getuid() == 2000);
	strcpy(own_req.owner, "5765880207854347801");

	if (!is_dev_policy) {
		/* Retail Enforcing=1: sh has NO dev_xpm or dev_code_sign permission */
		CHECK(open("/dev/xpm", O_RDWR | O_CLOEXEC) < 0 && errno == EACCES);
		CHECK(open("/dev/code_sign", O_RDWR | O_CLOEXEC) < 0 && errno == EACCES);
		raw_write_str("PASS [u:r:sh:s0 Retail Enforcing=1] /dev/xpm & /dev/code_sign open denied -EACCES\n");
	} else {
		/* Dev Enforcing=1: vendor_developer.cil allows sh open/ioctl on dev_xpm;
		 * kernel authorized() MUST STILL fail-closed -EACCES on all ioctls! */
		fd = open("/dev/xpm", O_RDWR | O_CLOEXEC);
		CHECK(fd >= 0);
		CHECK(ioctl(fd, XPM_SET, &reg_req) < 0 && errno == EACCES);
		CHECK(ioctl(fd, XPM_SET_OWNERID, &own_req) < 0 && errno == EACCES);
		CHECK(ioctl(fd, XPM_SET_APPDIST, dist) < 0 && errno == EACCES);
		CHECK(ioctl(fd, XPM_JIT_ENABLE, 1) < 0 && errno == EACCES);
		CHECK(ioctl(fd, XPM_JIT_DISABLE, 0) < 0 && errno == EACCES);
		CHECK(mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE, fd, 0) == MAP_FAILED &&
		      (errno == EACCES || errno == EPERM));
		close(fd);
		raw_write_str("PASS [u:r:sh:s0 Dev Enforcing=1] kernel authorized() denied all /dev/xpm ioctls -EACCES\n");
	}
	return 0;
}

static int worker_hdcd_to_sh(void)
{
	int pfd[2], s = 0;
	pid_t p;

	check_current_ctx("u:r:hdcd:s0");
	CHECK(getuid() == 2000 && getgid() == 2000);
	drop_all_caps();
	CHECK(!pipe(pfd));
	p = fork();
	CHECK(p >= 0);
	if (p == 0) {
		char *argv[] = { "/bin_rt/sh", "sh_dev", NULL };
		char *envp[] = { NULL };

		close(pfd[0]);
		CHECK(dup2(pfd[1], 1) == 1 && dup2(pfd[1], 2) == 2);
		close(pfd[1]);
		close(0);
		(void)open("/dev/null", O_RDONLY);
		execve("/bin_rt/sh", argv, envp);
		_exit(127);
	}
	close(pfd[1]);
	{
		char buf[1024];
		for (;;) {
			ssize_t r = read(pfd[0], buf, sizeof(buf));
			if (r <= 0)
				break;
			(void)write(1, buf, (size_t)r);
		}
	}
	close(pfd[0]);
	CHECK(waitpid(p, &s, 0) == p && WIFEXITED(s) && WEXITSTATUS(s) == 0);
	return 0;
}

/* ---------- Init orchestrator helper ---------- */

static void run_confined_worker(const char *exec_path, const char *target_ctx,
				const char *arg1, uid_t uid, gid_t gid)
{
	static char lbuf[4096];
	int lfd, nfd, s = 0;
	pid_t pid;

	lfd = open("/run_logs/worker.log", O_CREAT | O_TRUNC | O_RDWR, 0666);
	CHECK(lfd >= 0);
	nfd = open("/dev/null", O_RDONLY);
	CHECK(nfd >= 0);

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		char *argv[3] = { (char *)exec_path, (char *)arg1, NULL };
		char *envp[1] = { NULL };

		CHECK(dup2(nfd, 0) == 0);
		CHECK(dup2(lfd, 1) == 1);
		CHECK(dup2(lfd, 2) == 2);
		close(nfd);
		close(lfd);
		if (gid)
			CHECK(!setgid(gid));
		if (uid)
			CHECK(!setuid(uid));
		write_attr("/proc/self/attr/exec", target_ctx);
		execve(exec_path, argv, envp);
		_exit(127);
	}
	close(nfd);
	CHECK(waitpid(pid, &s, 0) == pid);
	lseek(lfd, 0, SEEK_SET);
	for (;;) {
		ssize_t r = read(lfd, lbuf, sizeof(lbuf));
		if (r <= 0)
			break;
		(void)write(1, lbuf, (size_t)r);
	}
	close(lfd);
	CHECK(WIFEXITED(s) && WEXITSTATUS(s) == 0);
}

int main(int argc, char **argv)
{
	if (argc >= 2) {
		if (!strcmp(argv[1], "key_enable"))
			return worker_key_enable();
		if (!strcmp(argv[1], "installs"))
			return worker_installs();
		if (!strcmp(argv[1], "installs_reqsig"))
			return worker_installs_reqsig();
		if (!strcmp(argv[1], "appspawn_normal"))
			return worker_appspawn("normal_hap");
		if (!strcmp(argv[1], "appspawn_lowbase"))
			return worker_appspawn_lowbase();
		if (!strcmp(argv[1], "appspawn_sys"))
			return worker_appspawn("system_basic_hap");
		if (!strcmp(argv[1], "nwebspawn"))
			return worker_nwebspawn();
		if (!strcmp(argv[1], "nativespawn"))
			return worker_spawn_ioctls("u:r:nativespawn:s0", 1);
		if (!strcmp(argv[1], "cjappspawn"))
			return worker_spawn_ioctls("u:r:cjappspawn:s0", 1);
		if (!strcmp(argv[1], "hdcd"))
			return worker_hdcd_to_sh();
		if (!strcmp(argv[1], "sh_dev"))
			return worker_sh_negative(1);
		return 2;
	}

	/* PID 1 early setup (starts in u:r:kernel:s0, enforce=0) */
	static unsigned char fbuf[131072];
	int xpm_minor, cs_minor, is_dev_policy = 0;
	volatile uint32_t *sh_shm = NULL;
	pid_t sh_pid = -1;

	setbuf(stdout, NULL);
	chmod("/", 0755);
	mkdir("/proc", 0755);
	mkdir("/sys", 0755);
	mkdir("/dev", 0755);
	mkdir("/mnt", 0755);
	mkdir("/mnt_erofs", 0755);
	mkdir("/bin_rt", 0755);
	mkdir("/certs", 0755);
	mkdir("/run_logs", 0755);

	CHECK(!mount("proc", "/proc", "proc", 0, NULL));
	/* Disable printk ratelimit so ZERO SELinux AVC audit lines are ever dropped! */
	{
		int rfd = open("/proc/sys/kernel/printk_ratelimit", O_WRONLY);
		if (rfd >= 0) {
			(void)write(rfd, "0\n", 2);
			close(rfd);
		}
		rfd = open("/proc/sys/kernel/printk_ratelimit_burst", O_WRONLY);
		if (rfd >= 0) {
			(void)write(rfd, "0\n", 2);
			close(rfd);
		}
	}
	CHECK(!mount("sysfs", "/sys", "sysfs", 0, NULL));
	CHECK(!mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", 0, NULL));
	CHECK(!mount("tmpfs", "/dev", "tmpfs", 0, "mode=0755"));
	CHECK(!mount("tmpfs", "/bin_rt", "tmpfs", 0, "mode=0755"));
	CHECK(!mount("tmpfs", "/certs", "tmpfs", 0, "mode=0755"));
	CHECK(!mount("tmpfs", "/run_logs", "tmpfs", 0, "mode=0755"));

	CHECK(!mknod("/dev/null", S_IFCHR | 0666, makedev(1, 3)));
	CHECK(!chmod("/dev/null", 0666));
	CHECK(!mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1)));
	CHECK(!chmod("/dev/console", 0600));

	/* Mount ext4 -O verity backing store */
	(void)attach_loop("/dev/loop0", 0, "/ext4.img", 0);
	CHECK(!mount("/dev/loop0", "/mnt", "ext4", 0, NULL));
	chmod("/mnt", 0755);
	mkdir("/mnt/app", 0755);
	chmod("/mnt/app", 0755);
	CHECK(!chown("/mnt/app", 3060, 3060));

	/* Load companion module & create /dev/xpm (0666) + /dev/code_sign (0660) */
	xpm_minor = minor_for("xpm");
	CHECK(xpm_minor > 0 && minor_for("code_sign") == -1);
	CHECK(!mknod("/dev/xpm", S_IFCHR | 0666, makedev(10, xpm_minor)));
	CHECK(!chmod("/dev/xpm", 0666));
	{
		int kfd = open("/companion.ko", O_RDONLY);
		CHECK(kfd >= 0);
		CHECK(!syscall(SYS_finit_module, kfd, "", 0));
		close(kfd);
	}
	cs_minor = minor_for("code_sign");
	CHECK(minor_for("xpm") == xpm_minor && cs_minor > 0);
	CHECK(!mknod("/dev/code_sign", S_IFCHR | 0660, makedev(10, cs_minor)));
	CHECK(!chmod("/dev/code_sign", 0660));

	/* Stage exec binaries into /bin_rt */
	{
		const char *bins[] = {
			"/bin_rt/key_enable", "/bin_rt/installs", "/bin_rt/appspawn",
			"/bin_rt/nwebspawn", "/bin_rt/nativespawn", "/bin_rt/cjappspawn",
			"/bin_rt/hdcd", "/bin_rt/sh"
		};
		for (size_t i = 0; i < sizeof(bins) / sizeof(bins[0]); i++)
			copy_file_mode("/init", bins[i], 0755, 0, 0);
	}
	/* Grant exact .130 file capabilities to installs & nwebspawn (NO DAC_OVERRIDE for nwebspawn!) */
	set_file_cap("/bin_rt/installs", (1U << 1) | (1U << 21)); /* CAP_DAC_OVERRIDE | CAP_SYS_ADMIN */
	set_file_cap("/bin_rt/nwebspawn", (1U << 21));            /* ONLY CAP_SYS_ADMIN */

	/* Stage CA certs into /certs */
	{
		const char *certs[] = {
			"ec384_root.der", "rsa2048_root.der", "local_p256.der",
			"huawei_g2.der", "ohos_root.der"
		};
		for (size_t i = 0; i < sizeof(certs) / sizeof(certs[0]); i++) {
			char src[128], dst[128];
			snprintf(src, sizeof(src), "/%s", certs[i]);
			snprintf(dst, sizeof(dst), "/certs/%s", certs[i]);
			if (access(src, F_OK) == 0)
				copy_file_mode(src, dst, 0644, 0, 0);
		}
	}

	/* Stage ext4 test files + sigs into /mnt/app owned by installs (3060:3060) */
	{
		const char *files[] = {
			"cs_v1.hap", "cs_v1.p7", "cs_v1.root",
			"cs_v2.hap", "cs_v2.p7", "cs_v2.root",
			"other_app.hap", "other_app.p7",
			"debug_pkg.hap", "debug_pkg.p7",
			"prod_elf.p7", "rsa_sample.bin", "rsa_sample.p7",
			"enp_app.hap", "enp_app.p7", "enp_p256.der",
			"multi_atk.hap", "multi_atk.p7",
			"dup_chain.hap", "dup_chain.p7", "dup_chain_p256.der",
			"stock_app.so", "stock_app.so.p7"
		};
		for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
			char src[128], dst[128];
			snprintf(src, sizeof(src), "/%s", files[i]);
			snprintf(dst, sizeof(dst), "/mnt/app/%s", files[i]);
			if (access(src, F_OK) == 0)
				copy_file_mode(src, dst, 0644, 3060, 3060);
		}
		copy_file_mode("/owned.elf", "/mnt/app/prod_elf.bin", 0644, 3060, 3060);

		/* Create tampered 1B copies + unsigned + plain */
		size_t n = slurp_raw("/cs_v1.hap", fbuf, sizeof(fbuf));
		fbuf[4096] ^= 0x01;
		write_buf_file("/mnt/app/cs_v1_bad.hap", fbuf, n, 0644, 3060, 3060);

		n = slurp_raw("/cs_v2.hap", fbuf, sizeof(fbuf));
		fbuf[100] ^= 0x80;
		write_buf_file("/mnt/app/cs_v2_bad.hap", fbuf, n, 0644, 3060, 3060);

		if (access("/stock_app.so", F_OK) == 0) {
			n = slurp_raw("/stock_app.so", fbuf, sizeof(fbuf));
			fbuf[4096] ^= 0x01;
			write_buf_file("/mnt/app/stock_app_bad.so", fbuf, n, 0644, 3060, 3060);
		}
		memset(fbuf, 'U', 8192);
		write_buf_file("/mnt/app/unsigned_v.bin", fbuf, 8192, 0644, 3060, 3060);
		write_buf_file("/mnt/app/unsigned_v2.bin", fbuf, 8192, 0644, 3060, 3060);
		write_buf_file("/mnt/app/plain.bin", fbuf, 8192, 0644, 3060, 3060);
	}

	is_dev_policy = (access("/dev_policy", F_OK) == 0);

	/* Load real compiled .130 policy.31 into SELinux */
	load_selinux_policy("/policy.31");

	/* Mount EROFS with real .130 system_bin_file context (readable/mappable by hap_domain) */
	if (access("/erofs.img", F_OK) == 0) {
		(void)attach_loop("/dev/loop1", 1, "/erofs.img", 1);
		CHECK(!mount("/dev/loop1", "/mnt_erofs", "erofs", MS_RDONLY,
			     "context=u:object_r:system_bin_file:s0"));
	}

	/* Apply real .130 SELinux xattrs to /dev, /bin_rt, /certs, /mnt/app */
	set_file_ctx("/dev/null", "u:object_r:dev_null_file:s0");
	set_file_ctx("/dev/console", "u:object_r:dev_console_file:s0");
	/* Rebind PID 1 stdio to the properly labeled dev_console_file node */
	{
		int cfd = open("/dev/console", O_RDWR);
		CHECK(cfd >= 0);
		CHECK(dup2(cfd, 0) == 0 && dup2(cfd, 1) == 1 && dup2(cfd, 2) == 2);
		if (cfd > 2)
			close(cfd);
	}
	set_file_ctx("/dev/xpm", "u:object_r:dev_xpm:s0");
	set_file_ctx("/dev/code_sign", "u:object_r:dev_code_sign:s0");

	set_file_ctx("/bin_rt", "u:object_r:system_bin_file:s0");
	set_file_ctx("/bin_rt/key_enable", "u:object_r:key_enable_exec:s0");
	set_file_ctx("/bin_rt/installs", "u:object_r:installs_exec:s0");
	set_file_ctx("/bin_rt/appspawn", "u:object_r:appspawn_exec:s0");
	set_file_ctx("/bin_rt/nwebspawn", "u:object_r:nwebspawn_exec:s0");
	set_file_ctx("/bin_rt/nativespawn", "u:object_r:nativespawn_exec:s0");
	set_file_ctx("/bin_rt/cjappspawn", "u:object_r:cjappspawn_exec:s0");
	set_file_ctx("/bin_rt/hdcd", "u:object_r:hdcd_exec:s0");
	set_file_ctx("/bin_rt/sh", "u:object_r:sh_exec:s0");

	set_file_ctx("/certs", "u:object_r:trusted_profile_data_file:s0");
	{
		const char *certs[] = {
			"/certs/ec384_root.der", "/certs/rsa2048_root.der",
			"/certs/local_p256.der", "/certs/huawei_g2.der", "/certs/ohos_root.der"
		};
		for (size_t i = 0; i < sizeof(certs) / sizeof(certs[0]); i++)
			if (access(certs[i], F_OK) == 0)
				set_file_ctx(certs[i], "u:object_r:trusted_profile_data_file:s0");
	}

	set_file_ctx("/mnt", "u:object_r:system_file:s0");
	set_file_ctx("/mnt/app", "u:object_r:data_app_el1_file:s0");
	{
		const char *appfiles[] = {
			"cs_v1.hap", "cs_v1.p7", "cs_v1.root", "cs_v1_bad.hap",
			"cs_v2.hap", "cs_v2.p7", "cs_v2.root", "cs_v2_bad.hap",
			"other_app.hap", "other_app.p7",
			"debug_pkg.hap", "debug_pkg.p7",
			"prod_elf.bin", "prod_elf.p7",
			"rsa_sample.bin", "rsa_sample.p7",
			"enp_app.hap", "enp_app.p7", "enp_p256.der",
			"multi_atk.hap", "multi_atk.p7",
			"dup_chain.hap", "dup_chain.p7", "dup_chain_p256.der",
			"stock_app.so", "stock_app.so.p7", "stock_app_bad.so",
			"unsigned_v.bin", "unsigned_v2.bin", "plain.bin"
		};
		for (size_t i = 0; i < sizeof(appfiles) / sizeof(appfiles[0]); i++) {
			char dst[128];
			snprintf(dst, sizeof(dst), "/mnt/app/%s", appfiles[i]);
			if (access(dst, F_OK) == 0)
				set_file_ctx(dst, "u:object_r:data_app_el1_file:s0");
		}
	}

	/* In Retail policy, hdcd has no entrypoint; pre-stage a waiting u:r:sh:s0 helper
	 * BEFORE flipping enforce=1 so it executes its checks AFTER enforce=1 is active.
	 * Use an anonymous shared page for synchronization so zero extra file/pipe AVC
	 * noise is emitted while waiting. */
	if (!is_dev_policy) {
		sh_shm = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		CHECK(sh_shm != MAP_FAILED);
		sh_shm[0] = 0;
		sh_shm[1] = 0;
		sh_pid = fork();
		CHECK(sh_pid >= 0);
		if (sh_pid == 0) {
			int nfd = open("/dev/null", O_RDWR);

			CHECK(nfd >= 0);
			CHECK(dup2(nfd, 0) == 0 && dup2(nfd, 1) == 1 && dup2(nfd, 2) == 2);
			if (nfd > 2)
				close(nfd);
			CHECK(!setgid(2000));
			CHECK(!setuid(2000));
			drop_all_caps();
			write_attr("/proc/self/attr/current", "u:r:sh:s0");
			__atomic_store_n(&sh_shm[1], 1U, __ATOMIC_RELEASE);
			while (__atomic_load_n(&sh_shm[0], __ATOMIC_ACQUIRE) == 0U)
				usleep(10000);
			_exit(worker_sh_negative(0));
		}
		while (__atomic_load_n(&sh_shm[1], __ATOMIC_ACQUIRE) == 0U)
			usleep(10000);
	}

	/* Switch to REAL SELinux Enforcing=1 and transition PID 1: kernel -> init */
	set_selinux_enforcing();
	write_attr("/proc/self/attr/current", "u:r:init:s0");
	check_current_ctx("u:r:init:s0");
	/* Drain asynchronous kauditd setup messages before opening the Enforcing=1 fence */
	usleep(100000);

	printf("=== ENFORCING_ACTIVE policy=%s context=u:r:init:s0 enforce=1 ===\n",
	       is_dev_policy ? "dev" : "retail");

	/* Step E1: init enables enterprise resign flag via /dev/code_sign (O_RDONLY, 0x6b20)
	 * and verifies empty trust root fails closed -EACCES on /dev/xpm (0x7808). */
	{
		uint8_t enp_flag = 1;
		char dist[64] = {};
		int cfd = open("/dev/code_sign", O_RDONLY | O_CLOEXEC);
		int xfd = open("/dev/xpm", O_RDWR | O_CLOEXEC);

		CHECK(cfd >= 0 && xfd >= 0);
		CHECK(!ioctl(cfd, CS_SET_ENP_FLAG, &enp_flag));
		CHECK(ioctl(xfd, XPM_SET_APPDIST, dist) < 0 && errno == EACCES);
		close(cfd);
		close(xfd);
		puts("PASS [u:r:init:s0] CS_SET_ENP_FLAG + empty trust root fail-closed -EACCES");
	}

	/* Step E2: key_enable loads .fs-verity roots + bridges local CA via /dev/code_sign */
	run_confined_worker("/bin_rt/key_enable", "u:r:key_enable:s0", "key_enable", 0, 0);

	/* Step E3: init verifies CIL delta rule 1 (0x7808 on /dev/xpm) in a child */
	{
		pid_t p = fork();
		int s = 0;

		CHECK(p >= 0);
		if (p == 0) {
			char dist[64] = {};
			int xfd = open("/dev/xpm", O_RDWR | O_CLOEXEC);

			CHECK(xfd >= 0);
			CHECK(!ioctl(xfd, XPM_SET_APPDIST, dist));
			close(xfd);
			_exit(0);
		}
		CHECK(waitpid(p, &s, 0) == p && WIFEXITED(s) && WEXITSTATUS(s) == 0);
		puts("PASS [u:r:init:s0] /dev/xpm 0x7808 Enforcing=1");
	}

	/* Step E4: installs (uid=3060, CAP_DAC_OVERRIDE|CAP_SYS_ADMIN) bridges enp+dup CA & enables verity */
	run_confined_worker("/bin_rt/installs", "u:r:installs:s0", "installs", 3060, 3060);

	/* Step E4b: COLD umount + remount /mnt to evict all cached fsverity_info!
	 * Forces confined u:r:normal_hap:s0 (uid=20010042, zero caps) to execute
	 * cold fsverity_verify_signature() against both .fs-verity (key_enable-labeled)
	 * and .hmos_code_sign (kernel-labeled) under real SELinux Enforcing=1! */
	CHECK(!umount("/mnt"));
	CHECK(!mount("/dev/loop0", "/mnt", "ext4", 0, NULL));
	puts("PASS [u:r:init:s0] cold ext4 umount/remount evicted cached fsverity_info");

	/* Step E5: appspawn -> normal_hap full positive+negative chain (cold verify + XPM_SET 0x7801!) */
	run_confined_worker("/bin_rt/appspawn", "u:r:appspawn:s0", "appspawn_normal", 0, 0);

	/* Step E5b: Enable /proc/sys/fs/verity/require_signatures=1 (matching real .130 key_enable.cfg)
	 * and confirm unsigned FS_IOC_ENABLE_VERITY is rejected -EPERM under Enforcing=1! */
	{
		int rfd = open("/proc/sys/fs/verity/require_signatures", O_WRONLY);
		CHECK(rfd >= 0);
		CHECK(write(rfd, "1\n", 2) == 2);
		close(rfd);
	}
	run_confined_worker("/bin_rt/installs", "u:r:installs:s0", "installs_reqsig", 3060, 3060);

	/* Step E6: appspawn -> system_basic_hap read-only EROFS MAP_XPM */
	if (access("/mnt_erofs/sys_settings.hap", F_OK) == 0)
		run_confined_worker("/bin_rt/appspawn", "u:r:appspawn:s0", "appspawn_sys", 0, 0);

	/* Step E7: nwebspawn (uid=3061, ONLY CAP_SYS_ADMIN) -> isolated_render */
	run_confined_worker("/bin_rt/nwebspawn", "u:r:nwebspawn:s0", "nwebspawn", 3061, 3061);

	/* Step E8: nativespawn & cjappspawn ioctls 0x7801..0x7808 (verifies CIL delta rules 2 & 3!) */
	run_confined_worker("/bin_rt/nativespawn", "u:r:nativespawn:s0", "nativespawn", 0, 0);
	run_confined_worker("/bin_rt/cjappspawn", "u:r:cjappspawn:s0", "cjappspawn", 0, 0);

	puts("=== BEGIN_EXPECTED_NEGATIVE_SH ===");
	run_confined_worker("/bin_rt/appspawn", "u:r:appspawn:s0", "appspawn_lowbase", 0, 0);
	if (!is_dev_policy) {
		int s = 0;

		__atomic_store_n(&sh_shm[0], 1U, __ATOMIC_RELEASE);
		CHECK(waitpid(sh_pid, &s, 0) == sh_pid);
		CHECK(WIFEXITED(s) && WEXITSTATUS(s) == 0);
		puts("PASS [u:r:sh:s0 Retail Enforcing=1] /dev/xpm & /dev/code_sign open denied -EACCES");
	} else {
		run_confined_worker("/bin_rt/hdcd", "u:r:hdcd:s0", "hdcd", 2000, 2000);
	}
	usleep(50000);
	puts("=== END_EXPECTED_NEGATIVE_SH ===");

	puts("XPM ENFORCING PASS");
	reboot(RB_POWER_OFF);
	return 1;
}
