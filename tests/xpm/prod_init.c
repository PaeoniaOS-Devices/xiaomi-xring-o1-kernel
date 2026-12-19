// SPDX-License-Identifier: GPL-2.0
/*
 * Real production-profile ARM64 QEMU acceptance harness for XPM Step 2
 * (CONFIG_DIJUN_XPM=y, CONFIG_CRYPTO_ECDSA=y, CONFIG_DIJUN_XPM_TEST=n)
 * running on the ThinLTO+AutoFDO+KCFI+SELinux target kernel + companion .ko.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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

#define CHECK(x) do { \
	if (!(x)) { \
		printf("FAIL %d %s errno=%d\n", __LINE__, #x, errno); \
		if (getpid() == 1) \
			reboot(RB_POWER_OFF); \
		_exit(1); \
	} \
} while (0)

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

_Static_assert(sizeof(struct cs_enable_arg) == 128, "128B");
_Static_assert(sizeof(struct cert_chain_info) == 64, "64B");
_Static_assert(IOC_ENABLE_CODESIGN == 0x408066c8, "0x408066c8");
_Static_assert(XPM_SET == 0x40587801, "0x40587801");
_Static_assert(XPM_SET_OWNERID == 0x40587802, "0x40587802");
_Static_assert(XPM_SET_APPDIST == 0x40407808, "0x40407808");
_Static_assert(CS_ADD_CHAIN == 0x40406b01, "0x40406b01");
_Static_assert(CS_ADD_ENP_CERT == 0x40406b04, "0x40406b04");
_Static_assert(CS_ACTIVATE_CERT == 0x40106b10, "0x40106b10");
_Static_assert(CS_SET_ENP_FLAG == 0x40016b20, "0x40016b20");

static void drop_to_uid_with_caps(uid_t uid, uint32_t cap_mask_lo)
{
	struct cap_hdr_v3 hdr = { .version = 0x20080522U, .pid = 0 };
	struct cap_data_v3 data[2];

	memset(data, 0, sizeof(data));
	CHECK(!prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0));
	CHECK(!setuid(uid));
	data[0].effective = cap_mask_lo;
	data[0].permitted = cap_mask_lo;
	CHECK(!syscall(SYS_capset, &hdr, data));
}

static void drop_all_caps(void)
{
	struct cap_hdr_v3 hdr = { .version = 0x20080522U, .pid = 0 };
	struct cap_data_v3 data[2];

	memset(data, 0, sizeof(data));
	CHECK(!syscall(SYS_capset, &hdr, data));
}

static void verify_uevent_mode(const char *devname, const char *expected)
{
	char path[128], buf[512];
	int fd;
	ssize_t n;

	snprintf(path, sizeof(path), "/sys/class/misc/%s/uevent", devname);
	fd = open(path, O_RDONLY);
	CHECK(fd >= 0);
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	CHECK(n > 0);
	buf[n] = '\0';
	CHECK(strstr(buf, expected) != NULL);
}

static unsigned long read_region(unsigned long *hi_out)
{
	unsigned long a = 0, b = 0;
	FILE *f = fopen("/proc/self/xpm_region", "r");

	CHECK(f && fscanf(f, "%lx-%lx", &a, &b) == 2);
	fclose(f);
	if (hi_out)
		*hi_out = b;
	return a;
}

static size_t slurp(const char *path, void *buf, size_t cap)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;

	CHECK(fd >= 0);
	n = read(fd, buf, cap);
	close(fd);
	CHECK(n > 0 && (size_t)n < cap);
	return (size_t)n;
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

static unsigned int find_fsverity_ring(void)
{
	char line[512];
	unsigned int ring = 0;
	FILE *f = fopen("/proc/keys", "r");

	CHECK(f);
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, ".fs-verity:"))
			CHECK(sscanf(line, "%x", &ring) == 1);
	}
	fclose(f);
	CHECK(ring != 0);
	return ring;
}

static void add_cert_to_fsverity(unsigned int ring, const char *path)
{
	static unsigned char der[16384];
	size_t n = slurp(path, der, sizeof(der));

	CHECK(syscall(SYS_add_key, "asymmetric", NULL, der, n, ring) >= 0);
}

static void write_ext4_file(const char *dst, const void *buf, size_t len)
{
	int fd = open(dst, O_CREAT | O_TRUNC | O_WRONLY, 0644);

	CHECK(fd >= 0);
	CHECK(write(fd, buf, len) == (ssize_t)len);
	CHECK(!fchmod(fd, 0644));
	CHECK(!close(fd));
}

static void reap(pid_t p)
{
	int s = 0;

	CHECK(p > 0 && waitpid(p, &s, 0) == p && WIFEXITED(s) && !WEXITSTATUS(s));
}

static void expect_fault_write(void *ptr)
{
	pid_t p = fork();
	int s = 0;

	if (!p) {
		struct rlimit zero = {};

		CHECK(!setrlimit(RLIMIT_CORE, &zero));
		*(volatile char *)ptr = 'Z';
		_exit(3);
	}
	CHECK(p > 0 && waitpid(p, &s, 0) == p && WIFSIGNALED(s) && WTERMSIG(s) == SIGSEGV);
}

static void check_proc_mem_ro(void *ptr)
{
	int memfd = open("/proc/self/mem", O_RDWR);

	CHECK(memfd >= 0);
	errno = 0;
	CHECK(pwrite(memfd, "Z", 1, (off_t)(uintptr_t)ptr) < 0 &&
	      (errno == EIO || errno == EFAULT));
	close(memfd);
}

static int attach_loop(const char *loopdev, int minor, const char *imgpath, int rdonly)
{
	int lfd, bfd;

	if (access(loopdev, F_OK) != 0)
		CHECK(!mknod(loopdev, S_IFBLK | 0600, makedev(7, minor)));
	bfd = open(imgpath, rdonly ? O_RDONLY : O_RDWR);
	CHECK(bfd >= 0);
	lfd = open(loopdev, rdonly ? O_RDONLY : O_RDWR);
	CHECK(lfd >= 0);
	CHECK(!ioctl(lfd, LOOP_SET_FD, bfd));
	close(bfd);
	return lfd;
}

int main(void)
{
	static unsigned char fbuf[131072], sbuf[16384], rbuf[64];
	int xpm_minor, cs_minor, xpm_fd, cs_fd, fd;
	int loop_ext4 = -1, loop_erofs = -1;
	int has_erofs = 0;
	unsigned int ring;
	struct xpm_req reg_req = { .length = 256 * 4096 };
	struct xpm_req own_req;
	char dist[64];
	pid_t pid;

	setbuf(stdout, NULL);
	chmod("/", 0755);
	chmod("/proc", 0755);
	chmod("/mnt", 0755);
	CHECK(!mount("proc", "/proc", "proc", 0, NULL));
	mkdir("/sys", 0755);
	CHECK(!mount("sysfs", "/sys", "sysfs", 0, NULL));
	if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0) {
		/* Target GKI Image-thin disables CONFIG_DEVTMPFS; create nodes manually. */
		mkdir("/dev", 0755);
	}
	chmod("/dev", 0755);

	/* Mount ext4 -O verity backing store (virtio-blk on tiny kernel, loop0 on Image-thin) */
	if (access("/dev/vda", F_OK) == 0) {
		CHECK(!mount("/dev/vda", "/mnt", "ext4", 0, NULL));
	} else {
		loop_ext4 = attach_loop("/dev/loop0", 0, "/ext4.img", 0);
		CHECK(!mount("/dev/loop0", "/mnt", "ext4", 0, NULL));
	}
	chmod("/mnt", 0755);
	if (access("/erofs.img", F_OK) == 0) {
		mkdir("/mnt_erofs", 0755);
		chmod("/mnt_erofs", 0755);
		loop_erofs = attach_loop("/dev/loop1", 1, "/erofs.img", 1);
		if (mount("/dev/loop1", "/mnt_erofs", "erofs", MS_RDONLY, NULL) == 0)
			has_erofs = 1;
	}

	/* 1. Load companion module & verify unique /dev/xpm owner and DEVMODE=0666 */
	xpm_minor = minor_for("xpm");
	CHECK(xpm_minor > 0 && minor_for("code_sign") == -1);
	verify_uevent_mode("xpm", "DEVMODE=0666");
	if (access("/dev/xpm", F_OK) != 0) {
		CHECK(!mknod("/dev/xpm", S_IFCHR | 0666, makedev(10, xpm_minor)));
		CHECK(!chmod("/dev/xpm", 0666));
	}
	if (!access("/companion.ko", F_OK)) {
		int kfd = open("/companion.ko", O_RDONLY);

		CHECK(kfd >= 0);
		CHECK(!syscall(SYS_finit_module, kfd, "", 0));
		close(kfd);
		cs_minor = minor_for("code_sign");
		CHECK(minor_for("xpm") == xpm_minor && cs_minor > 0);
		verify_uevent_mode("code_sign", "DEVMODE=0660");
		if (access("/dev/code_sign", F_OK) != 0) {
			CHECK(!mknod("/dev/code_sign", S_IFCHR | 0660, makedev(10, cs_minor)));
			CHECK(!chmod("/dev/code_sign", 0660));
		}
		CHECK(access("/proc/sys/kernel/xpm/xpm_mode", F_OK) == -1);
		CHECK(access("/proc/sys/kernel/jitfort/jitfort_mode", F_OK) == -1);
		puts("PASS prod companion load, unique XPM owner, DEVMODE=0666");
	}

	xpm_fd = open("/dev/xpm", O_RDWR | O_CLOEXEC);
	CHECK(xpm_fd >= 0);
	cs_fd = open("/dev/code_sign", O_RDWR | O_CLOEXEC);
	CHECK(cs_fd >= 0);

	/* 2. NEGATIVE: Empty trust root MUST fail closed -EACCES */
	memset(&own_req, 0, sizeof(own_req));
	own_req.id_type = 2;
	strcpy(own_req.owner, "5765880207854347801");
	own_req.api = 14;
	memset(dist, 0, sizeof(dist));
	dist[0] = 1;
	CHECK(ioctl(xpm_fd, XPM_SET, &reg_req) < 0 && errno == EACCES);
	CHECK(ioctl(xpm_fd, XPM_SET_OWNERID, &own_req) < 0 && errno == EACCES);
	CHECK(ioctl(xpm_fd, XPM_SET_APPDIST, dist) < 0 && errno == EACCES);
	CHECK(ioctl(xpm_fd, XPM_JIT_ENABLE, 1) < 0 && errno == EACCES);
	CHECK(read_region(NULL) == 0);
	puts("PASS empty trust root fails closed -EACCES");

	/* 3. NEGATIVE: Unprivileged /dev/code_sign denied -EACCES */
	pid = fork();
	if (!pid) {
		struct cert_toggle_info tog = {};
		size_t n = slurp("/local_p256.der", sbuf, sizeof(sbuf));

		tog.cert_ptr = (uint64_t)(uintptr_t)sbuf;
		tog.cert_length = (uint32_t)n;
		tog.status = 1;
		tog.type = 1;
		CHECK(!setuid(2000));
		CHECK(ioctl(cs_fd, CS_ACTIVATE_CERT, &tog) < 0 && errno == EACCES);
		_exit(0);
	}
	reap(pid);

	/* 4. NEGATIVE: 1-byte tampered X.509 DER rejected by /dev/code_sign (-EKEYREJECTED) */
	{
		struct cert_toggle_info tog = {};
		size_t n = slurp("/local_p256.der", sbuf, sizeof(sbuf));

		sbuf[n - 5] ^= 0x01;
		tog.cert_ptr = (uint64_t)(uintptr_t)sbuf;
		tog.cert_length = (uint32_t)n;
		tog.status = 1;
		tog.type = 1;
		CHECK(ioctl(cs_fd, CS_ACTIVATE_CERT, &tog) < 0 &&
		      (errno == EKEYREJECTED || errno == EBADMSG));
		puts("PASS tampered X.509 cert rejected by /dev/code_sign");
	}

	/* 5. Load real ECDSA P-384 + RSA-2048 (+ real .130 stock root CAs if present) into .fs-verity
	 *    and bridge local ECDSA P-256 ONLY via /dev/code_sign -> .hmos_code_sign */
	ring = find_fsverity_ring();
	add_cert_to_fsverity(ring, "/ec384_root.der");
	add_cert_to_fsverity(ring, "/rsa2048_root.der");
	if (!access("/huawei_g2.der", F_OK))
		add_cert_to_fsverity(ring, "/huawei_g2.der");
	if (!access("/ohos_root.der", F_OK))
		add_cert_to_fsverity(ring, "/ohos_root.der");

	{
		struct cert_toggle_info tog = {};
		size_t n = slurp("/local_p256.der", sbuf, sizeof(sbuf));

		tog.cert_ptr = (uint64_t)(uintptr_t)sbuf;
		tog.cert_length = (uint32_t)n;
		tog.status = 1;
		tog.type = 1;
		CHECK(!ioctl(cs_fd, CS_ACTIVATE_CERT, &tog));
	}
	puts("PASS ECDSA P-384/P-256 + RSA trust roots and .hmos_code_sign bridge loaded");

	/* 6. Enable verity via FS_IOC_ENABLE_CODE_SIGN (cs_v1 + cs_v2) + tamper negative tests */
	{
		size_t flen = slurp("/cs_v1.hap", fbuf, sizeof(fbuf));
		size_t slen = slurp("/cs_v1.p7", sbuf, sizeof(sbuf));
		size_t rlen = slurp("/cs_v1.root", rbuf, sizeof(rbuf));
		struct cs_enable_arg carg = {};
		unsigned int iflags = 0;
		struct statx stx;
		char tail_chk[16];

		CHECK(rlen == 32);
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

		/* Positive cs_v1 */
		write_ext4_file("/mnt/cs_v1.hap", fbuf, flen);
		fd = open("/mnt/cs_v1.hap", O_RDONLY);
		CHECK(fd >= 0);
		CHECK(!ioctl(fd, IOC_ENABLE_CODESIGN, &carg));
		CHECK(!ioctl(fd, FS_IOC_GETFLAGS, &iflags) && (iflags & FS_VERITY_FL));
		CHECK(syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &stx) == 0 &&
		      (stx.stx_attributes & STATX_ATTR_VERITY));
		/* Reading unsigned ZIP trailer past data_size=8192 must still succeed */
		CHECK(pread(fd, tail_chk, 8, 12288) == 8 && !memcmp(tail_chk, "ZIPTRAIL", 8));
		close(fd);

		/* Negative: 1-byte tamper at offset 4096 -> -EKEYREJECTED */
		fbuf[4096] ^= 0x01;
		write_ext4_file("/mnt/cs_v1_bad.hap", fbuf, flen);
		fd = open("/mnt/cs_v1_bad.hap", O_RDONLY);
		CHECK(fd >= 0);
		CHECK(ioctl(fd, IOC_ENABLE_CODESIGN, &carg) < 0 && errno == EKEYREJECTED);
		close(fd);
		puts("PASS FS_IOC_ENABLE_CODE_SIGN cs_v1 (ECDSA P-256->P-384) + 1B tamper rejected");
	}

	{
		/* cs_v2 signed ONLY by local_p256 in .hmos_code_sign + runtime flag 0x20 */
		size_t flen = slurp("/cs_v2.hap", fbuf, sizeof(fbuf));
		size_t slen = slurp("/cs_v2.p7", sbuf, sizeof(sbuf));
		size_t rlen = slurp("/cs_v2.root", rbuf, sizeof(rbuf));
		struct cs_enable_arg carg = {};
		char tail_chk[16];

		CHECK(rlen == 32);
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
		carg.flags = 0x29; /* 0x09 desc flags + 0x20 runtime flag */
		carg.cs_version = 2;

		write_ext4_file("/mnt/cs_v2.hap", fbuf, flen);
		fd = open("/mnt/cs_v2.hap", O_RDONLY);
		CHECK(fd >= 0);
		CHECK(!ioctl(fd, IOC_ENABLE_CODESIGN, &carg));
		CHECK(pread(fd, tail_chk, 6, 16384) == 6 && !memcmp(tail_chk, "TRAIL2", 6));
		close(fd);

		/* Tamper 1 byte -> -EKEYREJECTED */
		fbuf[100] ^= 0x80;
		write_ext4_file("/mnt/cs_v2_bad.hap", fbuf, flen);
		fd = open("/mnt/cs_v2_bad.hap", O_RDONLY);
		CHECK(fd >= 0);
		CHECK(ioctl(fd, IOC_ENABLE_CODESIGN, &carg) < 0 && errno == EKEYREJECTED);
		close(fd);
		puts("PASS FS_IOC_ENABLE_CODE_SIGN cs_v2 (.hmos_code_sign bridge + 0x29 flags) + 1B tamper rejected");
	}

	/* Optional REAL unmodified commercial .130 binary verified against REAL Huawei CBG Root CA G2! */
	if (!access("/stock_app.so", F_OK) && !access("/stock_app.so.p7", F_OK)) {
		size_t flen = slurp("/stock_app.so", fbuf, sizeof(fbuf));
		size_t slen = slurp("/stock_app.so.p7", sbuf, sizeof(sbuf));
		struct cs_enable_arg carg = {};

		carg.version = 1;
		carg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
		carg.block_size = 4096;
		carg.sig_size = (uint32_t)slen;
		carg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
		carg.data_size = flen;
		carg.flags = 0;
		carg.cs_version = 1;

		write_ext4_file("/mnt/stock_app.so", fbuf, flen);
		fd = open("/mnt/stock_app.so", O_RDONLY);
		CHECK(fd >= 0);
		CHECK(!ioctl(fd, IOC_ENABLE_CODESIGN, &carg));
		close(fd);

		fbuf[4096] ^= 0x01;
		write_ext4_file("/mnt/stock_app_bad.so", fbuf, flen);
		fd = open("/mnt/stock_app_bad.so", O_RDONLY);
		CHECK(fd >= 0);
		CHECK(ioctl(fd, IOC_ENABLE_CODESIGN, &carg) < 0 && errno == EKEYREJECTED);
		close(fd);
		puts("PASS REAL .130 AppGallery binary verified in kernel against stock Huawei CBG Root CA G2");
	}

	/* Enable verity on other_app.hap, debug_pkg.hap, prod_elf.bin, rsa_sample.bin, unsigned.bin */
	{
		const char *items[4][3] = {
			{ "/other_app.hap", "/other_app.p7", "/mnt/other_app.hap" },
			{ "/debug_pkg.hap", "/debug_pkg.p7", "/mnt/debug_pkg.hap" },
			{ "/owned.elf", "/prod_elf.p7", "/mnt/prod_elf.bin" },
			{ "/rsa_sample.bin", "/rsa_sample.p7", "/mnt/rsa_sample.bin" },
		};
		for (int i = 0; i < 4; i++) {
			size_t flen = slurp(items[i][0], fbuf, sizeof(fbuf));
			size_t slen = slurp(items[i][1], sbuf, sizeof(sbuf));
			struct fsverity_enable_arg varg = {
				.version = 1,
				.hash_algorithm = FS_VERITY_HASH_ALG_SHA256,
				.block_size = 4096,
				.sig_size = (uint32_t)slen,
				.sig_ptr = (uint64_t)(uintptr_t)sbuf,
			};

			write_ext4_file(items[i][2], fbuf, flen);
			fd = open(items[i][2], O_RDONLY);
			CHECK(fd >= 0);
			CHECK(!ioctl(fd, FS_IOC_ENABLE_VERITY, &varg));
			close(fd);
		}
		/* Unsigned verity file + plain non-verity file */
		memset(fbuf, 'U', 8192);
		write_ext4_file("/mnt/unsigned_v.bin", fbuf, 8192);
		{
			struct fsverity_enable_arg varg = {
				.version = 1,
				.hash_algorithm = FS_VERITY_HASH_ALG_SHA256,
				.block_size = 4096,
			};
			fd = open("/mnt/unsigned_v.bin", O_RDONLY);
			CHECK(fd >= 0);
			CHECK(!ioctl(fd, FS_IOC_ENABLE_VERITY, &varg));
			close(fd);
		}
		write_ext4_file("/mnt/plain.bin", fbuf, 8192);

		/* NEGATIVE: partial-page data_size=5120 (block_size=1024) and
		 * full-file data_size==file_size==4096 with tree_offset=4096 MUST fail -EINVAL */
		{
			size_t slen = slurp("/cs_v1.p7", sbuf, sizeof(sbuf));
			struct cs_enable_arg bad_arg = {};

			memset(fbuf, 'B', 16384);
			write_ext4_file("/mnt/bad_subpg.hap", fbuf, 16384);
			fd = open("/mnt/bad_subpg.hap", O_RDONLY);
			CHECK(fd >= 0);
			bad_arg.version = 1;
			bad_arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
			bad_arg.block_size = 1024;
			bad_arg.sig_size = (uint32_t)slen;
			bad_arg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
			bad_arg.data_size = 5120;
			bad_arg.tree_offset = 6144;
			bad_arg.flags = 1;
			bad_arg.cs_version = 1;
			CHECK(ioctl(fd, IOC_ENABLE_CODESIGN, &bad_arg) < 0 && errno == EINVAL);
			close(fd);

			write_ext4_file("/mnt/bad_fulltree.hap", fbuf, 4096);
			fd = open("/mnt/bad_fulltree.hap", O_RDONLY);
			CHECK(fd >= 0);
			bad_arg.block_size = 4096;
			bad_arg.data_size = 4096;
			bad_arg.tree_offset = 4096;
			bad_arg.flags = 1;
			CHECK(ioctl(fd, IOC_ENABLE_CODESIGN, &bad_arg) < 0 && errno == EINVAL);
			close(fd);
		}
	}

	/* 6b. NEGATIVE: RELEASE_BLOCK_CODE cert MUST NOT be bridged into .hmos_code_sign */
	{
		size_t clen = slurp("/blk_p256.der", sbuf, sizeof(sbuf));
		const char *dn = "CN=QEMU-HMOS-BLOCKED-P256";
		struct cert_chain_info cinfo = {};
		size_t flen = slurp("/blk_app.hap", fbuf, sizeof(fbuf));
		size_t slen;
		struct fsverity_enable_arg varg = {};

		cinfo.signing_length = (uint32_t)strlen(dn);
		cinfo.issuer_length = (uint32_t)strlen(dn);
		cinfo.signing_ptr = (uint64_t)(uintptr_t)dn;
		cinfo.issuer_ptr = (uint64_t)(uintptr_t)dn;
		cinfo.path_len = 1;
		cinfo.cert_type = 4; /* RELEASE_BLOCK_CODE */
		cinfo.cert_size = (uint32_t)clen;
		cinfo.cert_ptr = (uint64_t)(uintptr_t)sbuf;
		CHECK(!ioctl(cs_fd, CS_ADD_CHAIN, &cinfo));

		slen = slurp("/blk_app.p7", sbuf, sizeof(sbuf));
		write_ext4_file("/mnt/blk_app.hap", fbuf, flen);
		fd = open("/mnt/blk_app.hap", O_RDONLY);
		CHECK(fd >= 0);
		varg.version = 1;
		varg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
		varg.block_size = 4096;
		varg.sig_size = (uint32_t)slen;
		varg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
		CHECK(ioctl(fd, FS_IOC_ENABLE_VERITY, &varg) < 0 && errno == ENOKEY);
		close(fd);
		puts("PASS RELEASE_BLOCK_CODE cert not bridged to .hmos_code_sign (-ENOKEY)");
	}

	/* 6b2. NEGATIVE: Multi-SignerInfo PKCS#7 OwnerId forgery MUST fail -EBADMSG */
	{
		size_t flen = slurp("/multi_atk.hap", fbuf, sizeof(fbuf));
		size_t slen = slurp("/multi_atk.p7", sbuf, sizeof(sbuf));
		struct fsverity_enable_arg varg = {
			.version = 1,
			.hash_algorithm = FS_VERITY_HASH_ALG_SHA256,
			.block_size = 4096,
			.sig_size = (uint32_t)slen,
			.sig_ptr = (uint64_t)(uintptr_t)sbuf,
		};

		write_ext4_file("/mnt/multi_atk.hap", fbuf, flen);
		fd = open("/mnt/multi_atk.hap", O_RDONLY);
		CHECK(fd >= 0);
		CHECK(ioctl(fd, FS_IOC_ENABLE_VERITY, &varg) < 0 && errno == EBADMSG);
		close(fd);
		puts("PASS multi-SignerInfo PKCS#7 OwnerId injection rejected (-EBADMSG)");
	}

	/* 6b3. POSITIVE: Duplicate CS_ADD_CHAIN metadata-first then DER-second upgrades
	 *      entry and bridges CA into .hmos_code_sign */
	{
		size_t clen = slurp("/dup_chain_p256.der", sbuf, sizeof(sbuf));
		const char *dn = "CN=QEMU-HMOS-DUP-CHAIN-P256";
		struct cert_chain_info cinfo = {};
		size_t flen = slurp("/dup_chain.hap", fbuf, sizeof(fbuf));
		size_t slen;
		struct fsverity_enable_arg varg = {};

		cinfo.signing_length = (uint32_t)strlen(dn);
		cinfo.issuer_length = (uint32_t)strlen(dn);
		cinfo.signing_ptr = (uint64_t)(uintptr_t)dn;
		cinfo.issuer_ptr = (uint64_t)(uintptr_t)dn;
		cinfo.path_len = 1;
		cinfo.cert_type = 2; /* RELEASE_AUTHED_CODE */
		/* First call: metadata-only (cert_size == 0) */
		CHECK(!ioctl(cs_fd, CS_ADD_CHAIN, &cinfo));
		/* Second call: same DN with valid X.509 DER -> MUST bridge into .hmos_code_sign */
		cinfo.cert_size = (uint32_t)clen;
		cinfo.cert_ptr = (uint64_t)(uintptr_t)sbuf;
		CHECK(!ioctl(cs_fd, CS_ADD_CHAIN, &cinfo));

		slen = slurp("/dup_chain.p7", sbuf, sizeof(sbuf));
		write_ext4_file("/mnt/dup_chain.hap", fbuf, flen);
		fd = open("/mnt/dup_chain.hap", O_RDONLY);
		CHECK(fd >= 0);
		varg.version = 1;
		varg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
		varg.block_size = 4096;
		varg.sig_size = (uint32_t)slen;
		varg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
		CHECK(!ioctl(fd, FS_IOC_ENABLE_VERITY, &varg));
		close(fd);
		puts("PASS duplicate CS_ADD_CHAIN metadata->DER upgrade bridges .hmos_code_sign");
	}

	/* 6b4. POSITIVE: KEYCTL_RESTRICT_KEYRING locks .fs-verity against further adds */
	{
		static unsigned char der_chk[16384];
		size_t dlen = slurp("/ec384_root.der", der_chk, sizeof(der_chk));

		CHECK(syscall(SYS_keyctl, 29, ring, NULL, NULL) == 0);
		CHECK(syscall(SYS_add_key, "asymmetric", NULL, der_chk, dlen, ring) < 0 &&
		      errno == EPERM);
		puts("PASS KEYCTL_RESTRICT_KEYRING locked .fs-verity (post-restrict add_key -EPERM)");
	}

	/* 6c. POSITIVE: Non-root installs (uid=3060, CAP_DAC_OVERRIDE|CAP_SYS_ADMIN) bridges
	 *     enterprise resign CA via /dev/code_sign -> .hmos_code_sign & verifies enp_app.hap */
	{
		uint8_t enp_flag = 1;

		CHECK(!ioctl(cs_fd, CS_SET_ENP_FLAG, &enp_flag));
		write_ext4_file("/mnt/enp_app.hap", fbuf, slurp("/enp_app.hap", fbuf, sizeof(fbuf)));
		pid = fork();
		if (!pid) {
			size_t clen = slurp("/enp_p256.der", sbuf, sizeof(sbuf));
			const char *dn = "CN=QEMU-HMOS-ENP-RESIGN-P256";
			struct cert_chain_info cinfo = {};
			struct fsverity_enable_arg varg = {};
			int cfd, efd;

			/* CAP_DAC_OVERRIDE(1) | CAP_SYS_ADMIN(21) */
			drop_to_uid_with_caps(3060, (1U << 1) | (1U << 21));
			cfd = open("/dev/code_sign", O_RDWR | O_CLOEXEC);
			CHECK(cfd >= 0);
			cinfo.signing_length = (uint32_t)strlen(dn);
			cinfo.issuer_length = (uint32_t)strlen(dn);
			cinfo.signing_ptr = (uint64_t)(uintptr_t)dn;
			cinfo.issuer_ptr = (uint64_t)(uintptr_t)dn;
			cinfo.path_len = 1;
			cinfo.cert_type = 2; /* RELEASE_AUTHED_CODE */
			cinfo.cert_size = (uint32_t)clen;
			cinfo.cert_ptr = (uint64_t)(uintptr_t)sbuf;
			CHECK(!ioctl(cfd, CS_ADD_ENP_CERT, &cinfo));
			close(cfd);

			varg.version = 1;
			varg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
			varg.block_size = 4096;
			varg.sig_size = (uint32_t)slurp("/enp_app.p7", sbuf, sizeof(sbuf));
			varg.sig_ptr = (uint64_t)(uintptr_t)sbuf;
			efd = open("/mnt/enp_app.hap", O_RDONLY);
			CHECK(efd >= 0);
			CHECK(!ioctl(efd, FS_IOC_ENABLE_VERITY, &varg));
			close(efd);
			_exit(0);
		}
		reap(pid);
		puts("PASS non-root installs uid=3060 bridged enterprise CA to .hmos_code_sign");
	}

	/* 6d. Cold umount + remount /mnt so validate_fsverity_descriptor() + ensure_verity_info()
	 *     + fsverity_verify_signature() execute from on-disk descriptors on every file! */
	CHECK(!umount("/mnt"));
	if (loop_ext4 >= 0) {
		CHECK(!mount("/dev/loop0", "/mnt", "ext4", 0, NULL));
	} else {
		CHECK(!mount("/dev/vda", "/mnt", "ext4", 0, NULL));
	}
	puts("PASS cold ext4 umount+remount forcing on-disk verity descriptor validation");

	/* 7. NEGATIVE: Unprivileged shell (uid=2000) opens /dev/xpm fresh; ALL ioctls -EACCES, mmap -EPERM */
	pid = fork();
	if (!pid) {
		int ufd;

		CHECK(!setuid(2000));
		ufd = open("/dev/xpm", O_RDWR | O_CLOEXEC);
		CHECK(ufd >= 0);
		CHECK(ioctl(ufd, XPM_SET, &reg_req) < 0 && errno == EACCES);
		CHECK(ioctl(ufd, XPM_SET_OWNERID, &own_req) < 0 && errno == EACCES);
		CHECK(ioctl(ufd, XPM_SET_APPDIST, dist) < 0 && errno == EACCES);
		CHECK(ioctl(ufd, XPM_JIT_ENABLE, 1) < 0 && errno == EACCES);
		CHECK(ioctl(ufd, XPM_JIT_DISABLE, 0) < 0 && errno == EACCES);
		CHECK(mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE, ufd, 0) == MAP_FAILED &&
		      errno == EPERM);
		CHECK(read_region(NULL) == 0);
		close(ufd);
		_exit(0);
	}
	reap(pid);
	puts("PASS unprivileged shell uid=2000 denied -EACCES on ioctls and -EPERM on mmap");

	/* 8. POSITIVE + NEGATIVE: Simulated appspawn -> privilege drop (uid=20010042) commercial app */
	pid = fork();
	if (!pid) {
		unsigned long lo = 0, hi = 0;
		int fd_v1, fd_v2, fd_other, fd_dbg, fd_elf, fd_rsa, fd_unv, fd_plain, fd_stock = -1;
		char *m1, *m2, *mrsa, *mrx, *mjit;

		/* Phase A: privileged appspawn configures XPM BEFORE privilege drop */
		CHECK(!ioctl(xpm_fd, XPM_SET, &reg_req));
		lo = read_region(&hi);
		CHECK(lo != 0 && hi - lo == reg_req.length);
		CHECK(!ioctl(xpm_fd, XPM_SET_OWNERID, &own_req));
		CHECK(!ioctl(xpm_fd, XPM_SET_OWNERID, &own_req)); /* idempotent */
		{
			struct xpm_req bad_own = own_req;
			strcpy(bad_own.owner, "1111111111111111111");
			CHECK(ioctl(xpm_fd, XPM_SET_OWNERID, &bad_own) < 0 && errno == EEXIST);
		}
		CHECK(!ioctl(xpm_fd, XPM_SET_APPDIST, dist));
		CHECK(!ioctl(xpm_fd, XPM_JIT_ENABLE, 1));

		/* Phase B: drop to unprivileged normal_hap uid=20010042 (ZERO caps!) */
		CHECK(!setuid(20010042));
		CHECK(!prctl(PR_SET_DUMPABLE, 1));

		/* Post-drop app CANNOT invoke any /dev/xpm control ioctl */
		CHECK(ioctl(xpm_fd, XPM_SET, &reg_req) < 0 && errno == EACCES);
		CHECK(ioctl(xpm_fd, XPM_SET_OWNERID, &own_req) < 0 && errno == EACCES);
		CHECK(ioctl(xpm_fd, XPM_JIT_DISABLE, 0) < 0 && errno == EACCES);

		fd_v1 = open("/mnt/cs_v1.hap", O_RDONLY);
		fd_v2 = open("/mnt/cs_v2.hap", O_RDONLY);
		fd_other = open("/mnt/other_app.hap", O_RDONLY);
		fd_dbg = open("/mnt/debug_pkg.hap", O_RDONLY);
		fd_elf = open("/mnt/prod_elf.bin", O_RDONLY);
		fd_rsa = open("/mnt/rsa_sample.bin", O_RDONLY);
		fd_unv = open("/mnt/unsigned_v.bin", O_RDONLY);
		fd_plain = open("/mnt/plain.bin", O_RDONLY);
		CHECK(fd_v1 >= 0 && fd_v2 >= 0 && fd_other >= 0 && fd_dbg >= 0 &&
		      fd_elf >= 0 && fd_rsa >= 0 && fd_unv >= 0 && fd_plain >= 0);

		/* NEGATIVE: unsigned verity & plain files rejected -EKEYREJECTED */
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_unv, 0) == MAP_FAILED &&
		      errno == EKEYREJECTED);
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_plain, 0) == MAP_FAILED &&
		      errno == EKEYREJECTED);

		/* NEGATIVE: cross-app owner mismatch & DEBUG_LIB_ID rejected -EACCES */
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_other, 0) == MAP_FAILED &&
		      errno == EACCES);
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_dbg, 0) == MAP_FAILED &&
		      errno == EACCES);

		/* NEGATIVE: mapping past verified cs_data_size (into ZIP trailer) or huge offset rejected */
		CHECK(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 12288) == MAP_FAILED &&
		      errno == EACCES);
		CHECK(mmap(NULL, 12288, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 0) == MAP_FAILED &&
		      errno == EACCES);
		{
			long r = syscall(SYS_mmap, NULL, 4096UL, PROT_READ,
					 MAP_PRIVATE | MAP_XPM, fd_v1,
					 0xfffffffffffff000ULL);
			CHECK(r == -1L && (errno == EACCES || errno == EOVERFLOW || errno == EINVAL));
		}

		/* POSITIVE: matching owner cs_v1 auto-placed inside [lo, hi) via MAP_XPM! */
		m1 = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 0);
		CHECK(m1 != MAP_FAILED && (unsigned long)m1 == lo);
		CHECK(!memcmp(m1, "PANDA\0\0\0", 8));
		expect_fault_write(m1);
		check_proc_mem_ro(m1);
		CHECK(mprotect(m1, 8192, PROT_READ | PROT_WRITE) < 0);
		CHECK(munmap(m1, 8192) < 0);

		/* POSITIVE: .hmos_code_sign-bridged cs_v2 (SHARED_LIB_ID) auto-placed inside [lo, hi)! */
		m2 = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v2, 0);
		CHECK(m2 != MAP_FAILED && (unsigned long)m2 == lo + 8192);
		CHECK(!memcmp(m2, "PANDA2\0\0", 8));

		/* POSITIVE: RSA-2048 signed payload auto-placed inside [lo, hi)! */
		mrsa = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_rsa, 0);
		CHECK(mrsa != MAP_FAILED && (unsigned long)mrsa == lo + 16384);
		CHECK(!memcmp(mrsa, "RSADATA\0", 8));

		/* POSITIVE: REAL .130 stock AppGallery binary matching owner 5765880207854347801! */
		if (!access("/mnt/stock_app.so", F_OK)) {
			char *ms;
			fd_stock = open("/mnt/stock_app.so", O_RDONLY);
			CHECK(fd_stock >= 0);
			ms = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_stock, 0);
			CHECK(ms != MAP_FAILED && (unsigned long)ms >= lo && (unsigned long)ms < hi);
			CHECK(!memcmp(ms, "\x7f""ELF", 4));
			close(fd_stock);
		}

		/* POSITIVE: Signed ELF RX execution inside [lo, hi) returns 173! */
		mrx = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_XPM, fd_elf, 4096);
		CHECK(mrx != MAP_FAILED && (unsigned long)mrx >= lo && (unsigned long)mrx < hi);
		CHECK(((int (*)(void))mrx)() == 173);
		CHECK(mprotect(mrx, 4096, PROT_READ | PROT_WRITE) < 0);

		/* POSITIVE: W^X JIT staging -> seal RX by post-drop app returns 217! */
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
		expect_fault_write(mjit);

		_exit(0);
	}
	reap(pid);
	puts("PASS post-drop commercial app: MAP_XPM, owner isolation, RX=173, W^X JIT=217");

	/* 9. NEGATIVE: Post-drop app WITHOUT JIT armed cannot stage JIT or enable JIT */
	pid = fork();
	if (!pid) {
		unsigned long lo = 0;

		CHECK(!ioctl(xpm_fd, XPM_SET, &reg_req));
		lo = read_region(NULL);
		CHECK(lo != 0);
		CHECK(!setuid(20010043));
		CHECK(ioctl(xpm_fd, XPM_JIT_ENABLE, 1) < 0 && errno == EACCES);
		CHECK(mmap((void *)lo, 4096, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == EACCES);
		_exit(0);
	}
	reap(pid);

	/* 10. POSITIVE+NEGATIVE: DEBUG owner admits DEBUG_LIB_ID, rejects commercial app & stock_app.so */
	pid = fork();
	if (!pid) {
		struct xpm_req dreq = { .id_type = 3, .api = 14 };
		int fd_dbg, fd_v1;
		char *md;

		strcpy(dreq.owner, "DEBUG_LIB_ID");
		CHECK(!ioctl(xpm_fd, XPM_SET, &reg_req));
		CHECK(!ioctl(xpm_fd, XPM_SET_OWNERID, &dreq));
		CHECK(!setuid(20010044));

		fd_dbg = open("/mnt/debug_pkg.hap", O_RDONLY);
		fd_v1 = open("/mnt/cs_v1.hap", O_RDONLY);
		CHECK(fd_dbg >= 0 && fd_v1 >= 0);
		md = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_dbg, 0);
		CHECK(md != MAP_FAILED && !memcmp(md, "DEBUGPKG", 8));
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 0) == MAP_FAILED &&
		      errno == EACCES);
		if (!access("/mnt/stock_app.so", F_OK)) {
			int fds = open("/mnt/stock_app.so", O_RDONLY);
			CHECK(fds >= 0);
			CHECK(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_XPM, fds, 0) == MAP_FAILED &&
			      errno == EACCES);
			close(fds);
		}
		_exit(0);
	}
	reap(pid);
	puts("PASS DEBUG_LIB_ID isolation and no-JIT app enforcement");

	/* 11. POSITIVE: Read-only EROFS preinstalled system app (XPM_SYSTEM_RO) */
	if (has_erofs) {
		pid = fork();
		if (!pid) {
			struct xpm_req sreq = { .id_type = 1, .api = 14 };
			int fde;
			char *me;
			unsigned long lo = 0, hi = 0;

			CHECK(!ioctl(xpm_fd, XPM_SET, &reg_req));
			lo = read_region(&hi);
			CHECK(!ioctl(xpm_fd, XPM_SET_OWNERID, &sreq));
			CHECK(!setuid(20010001));
			fde = open("/mnt_erofs/sys_settings.hap", O_RDONLY);
			CHECK(fde >= 0);
			me = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fde, 0);
			CHECK(me != MAP_FAILED && (unsigned long)me >= lo && (unsigned long)me < hi);
			CHECK(!memcmp(me, "SYSEROFS", 8));
			expect_fault_write(me);
			CHECK(munmap(me, 8192) < 0);
			close(fde);
			_exit(0);
		}
		reap(pid);
		puts("PASS read-only EROFS preinstalled system app admitted via MAP_XPM");
	}

	/* 12. POSITIVE+NEGATIVE: Non-root nwebspawn (uid=3061, ONLY CAP_SYS_ADMIN, NO DAC_OVERRIDE)
	 *     opens /dev/xpm fresh, enrolls real .130 4 GiB window + id_type=9 (NWEB_130) */
	pid = fork();
	if (!pid) {
		struct xpm_req nw_reg = { .length = 0x100000000ULL }; /* 4 GiB */
		struct xpm_req nw_own = { .id_type = 9, .api = 14 };
		unsigned long lo = 0, hi = 0;
		int nfd, fd_v2, fd_v1;
		char *m2;

		/* ONLY CAP_SYS_ADMIN(21), explicitly NO CAP_DAC_OVERRIDE and NO CAP_SYS_RAWIO! */
		drop_to_uid_with_caps(3061, 1U << 21);
		nfd = open("/dev/xpm", O_RDWR | O_CLOEXEC);
		CHECK(nfd >= 0);
		/* Boundary: req.base < mmap_min_addr MUST fail security_mmap_addr() (-EPERM) */
		{
			struct xpm_req low_req = { .base = 0x1000, .length = 256 * 4096 };
			CHECK(ioctl(nfd, XPM_SET, &low_req) < 0 &&
			      (errno == EPERM || errno == EACCES));
		}
		CHECK(!ioctl(nfd, XPM_SET, &nw_reg));
		lo = read_region(&hi);
		CHECK(lo != 0 && hi - lo == 0x100000000ULL);
		CHECK(!ioctl(nfd, XPM_SET_OWNERID, &nw_own));
		close(nfd);

		drop_all_caps();
		fd_v2 = open("/mnt/cs_v2.hap", O_RDONLY);
		fd_v1 = open("/mnt/cs_v1.hap", O_RDONLY);
		CHECK(fd_v2 >= 0 && fd_v1 >= 0);
		m2 = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v2, 0);
		CHECK(m2 != MAP_FAILED && (unsigned long)m2 >= lo && (unsigned long)m2 < hi);
		CHECK(!memcmp(m2, "PANDA2\0\0", 8));
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 0) == MAP_FAILED &&
		      errno == EACCES);
		_exit(0);
	}
	reap(pid);
	puts("PASS non-root nwebspawn (no DAC_OVERRIDE): 4GiB window + .130 id_type=9");

	/* 13. POSITIVE+NEGATIVE: .130 id_type=10 (APP_TEMP_ALLOW) & id_type=11 (ENTERPRISE_RESIGN) */
	pid = fork();
	if (!pid) {
		struct xpm_req bad_empty = { .id_type = 11, .api = 14 };
		struct xpm_req bad_oob = { .id_type = 12, .api = 14 };
		struct xpm_req enp_own = { .id_type = 11, .api = 14 };
		int fd_enp, fd_v1, fd_dbg;
		char *me;

		CHECK(!ioctl(xpm_fd, XPM_SET, &reg_req));
		CHECK(ioctl(xpm_fd, XPM_SET_OWNERID, &bad_empty) < 0 && errno == EINVAL);
		bad_empty.id_type = 10;
		CHECK(ioctl(xpm_fd, XPM_SET_OWNERID, &bad_empty) < 0 && errno == EINVAL);
		strcpy(bad_oob.owner, "8888888888888888888");
		CHECK(ioctl(xpm_fd, XPM_SET_OWNERID, &bad_oob) < 0 && errno == EINVAL);

		strcpy(enp_own.owner, "8888888888888888888");
		CHECK(!ioctl(xpm_fd, XPM_SET_OWNERID, &enp_own));
		CHECK(!setuid(20010045));
		fd_enp = open("/mnt/enp_app.hap", O_RDONLY);
		fd_v1 = open("/mnt/cs_v1.hap", O_RDONLY);
		fd_dbg = open("/mnt/debug_pkg.hap", O_RDONLY);
		CHECK(fd_enp >= 0 && fd_v1 >= 0 && fd_dbg >= 0);
		me = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_enp, 0);
		CHECK(me != MAP_FAILED && !memcmp(me, "ENPAPP25", 8));
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 0) == MAP_FAILED &&
		      errno == EACCES);
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_dbg, 0) == MAP_FAILED &&
		      errno == EACCES);
		_exit(0);
	}
	reap(pid);

	pid = fork();
	if (!pid) {
		struct xpm_req ta_own = { .id_type = 10, .api = 14 };
		int fd_v1, fd_other, fd_dbg;
		char *m1;

		strcpy(ta_own.owner, "5765880207854347801");
		CHECK(!ioctl(xpm_fd, XPM_SET, &reg_req));
		CHECK(!ioctl(xpm_fd, XPM_SET_OWNERID, &ta_own));
		CHECK(!setuid(20010046));
		fd_v1 = open("/mnt/cs_v1.hap", O_RDONLY);
		fd_other = open("/mnt/other_app.hap", O_RDONLY);
		fd_dbg = open("/mnt/debug_pkg.hap", O_RDONLY);
		CHECK(fd_v1 >= 0 && fd_other >= 0 && fd_dbg >= 0);
		m1 = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_v1, 0);
		CHECK(m1 != MAP_FAILED && !memcmp(m1, "PANDA\0\0\0", 8));
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_other, 0) == MAP_FAILED &&
		      errno == EACCES);
		CHECK(mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_XPM, fd_dbg, 0) == MAP_FAILED &&
		      errno == EACCES);
		_exit(0);
	}
	reap(pid);
	puts("PASS .130 id_type=10 (APP_TEMP_ALLOW) & id_type=11 (ENTERPRISE_RESIGN)");

	close(cs_fd);
	close(xpm_fd);
	if (loop_erofs >= 0) {
		umount("/mnt_erofs");
		close(loop_erofs);
	}
	if (loop_ext4 >= 0) {
		umount("/mnt");
		close(loop_ext4);
	}
	umount("/sys");
	if (!access("/companion.ko", F_OK)) {
		CHECK(!syscall(SYS_delete_module, "dijun_hmos_xpm_codesign", O_NONBLOCK));
		CHECK(minor_for("xpm") == xpm_minor && minor_for("code_sign") == -1);
	}
	puts("XPM PROD PASS");
	reboot(RB_POWER_OFF);
	return 1;
}
