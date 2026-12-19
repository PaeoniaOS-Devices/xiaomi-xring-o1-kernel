// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MADV_GUARD_INSTALL
#define MADV_GUARD_INSTALL 102
#endif
#ifndef MADV_GUARD_REMOVE
#define MADV_GUARD_REMOVE 103
#endif
#ifndef __NR_mseal
#define __NR_mseal 462
#endif

#define CHECK(x) do { \
	if (!(x)) { \
		printf("FAIL %d %s errno=%d\n", __LINE__, #x, errno); \
		if (getpid() == 1) \
			reboot(RB_POWER_OFF); \
		_exit(1); \
	} \
} while (0)

static int dev;

static struct request {
	unsigned long base, length;
	unsigned int type;
	char owner[64];
	unsigned int api;
} req = { .length = 65536 };

#define SET         _IOW('x', 1, struct request)
#define SET_OWNERID _IOW('x', 2, struct request)
#define JIT_ENABLE  _IOW('x', 3, unsigned long)
#define JIT_DISABLE _IOW('x', 4, unsigned long)
#define SET_APPDIST _IOW('x', 8, char[64])

_Static_assert(SET == 0x40587801, "LP64");
_Static_assert(SET_OWNERID == 0x40587802, "LP64");
_Static_assert(JIT_ENABLE == 0x40087803, "LP64");
_Static_assert(JIT_DISABLE == 0x40087804, "LP64");
_Static_assert(SET_APPDIST == 0x40407808, "LP64");

static unsigned long region(const char *path)
{
	unsigned long a, b;
	FILE *f = fopen(path, "r");

	CHECK(f && fscanf(f, "%lx-%lx", &a, &b) == 2);
	fclose(f);
	CHECK(a ? b - a == req.length : !b);
	return a;
}

static int read_file(const char *name, void *buf)
{
	int fd = open(name, O_RDONLY);
	int n;

	CHECK(fd >= 0);
	n = read(fd, buf, 16384);
	close(fd);
	CHECK(n > 0 && n < 16384);
	return n;
}

static void enroll(void)
{
	char line[512], cert[16384];
	unsigned int ring = 0;
	FILE *f = fopen("/proc/keys", "r");
	int n;

	CHECK(f);
	while (fgets(line, sizeof(line), f))
		if (strstr(line, ".fs-verity:"))
			CHECK(sscanf(line, "%x", &ring) == 1);
	fclose(f);
	CHECK(ring);
	n = read_file("/cert.der", cert);
	CHECK(syscall(SYS_add_key, "asymmetric", NULL, cert, n, ring) >= 0);
}

static int sample(const char *path, int mode)
{
	char data[16384], sig[16384];
	int n = read_file(mode == 3 ? "/owned.elf" : "/owned.hap", data);
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	struct fsverity_enable_arg arg = {
		.version = 1,
		.hash_algorithm = FS_VERITY_HASH_ALG_SHA256,
		.block_size = 4096,
	};
	int rc;

	CHECK(fd >= 0);
	if (mode == 2)
		data[50] ^= 1;
	CHECK(write(fd, data, n) == n);
	CHECK(!close(fd));
	fd = open(path, O_RDONLY);
	CHECK(fd >= 0);
	if (mode) {
		arg.sig_size = read_file(mode == 3 ? "/elf.der" : "/hap.der", sig);
		arg.sig_ptr = (unsigned long)sig;
	}
	rc = ioctl(fd, FS_IOC_ENABLE_VERITY, &arg);
	if (mode == 2)
		CHECK(rc < 0 && errno == EKEYREJECTED);
	else
		CHECK(!rc);
	return fd;
}

static void *initialize(void *unused)
{
	CHECK(!ioctl(dev, SET, &req));
	return (void *)region("/proc/thread-self/xpm_region");
}

static void reap(pid_t p)
{
	int s;

	CHECK(p > 0 && waitpid(p, &s, 0) == p && WIFEXITED(s) && !WEXITSTATUS(s));
}

static void expect_fault_read(const void *ptr)
{
	pid_t p = fork();
	int s = 0;

	if (!p) {
		struct rlimit zero = {};

		CHECK(!setrlimit(RLIMIT_CORE, &zero));
		(void)*(const volatile char *)ptr;
		_exit(3);
	}
	CHECK(p > 0 && waitpid(p, &s, 0) == p && WIFSIGNALED(s) &&
	      (WTERMSIG(s) == SIGSEGV || WTERMSIG(s) == SIGBUS));
}

static void expect_fault_write(void *ptr)
{
	pid_t p = fork();
	int s = 0;

	if (!p) {
		struct rlimit zero = {};

		CHECK(!setrlimit(RLIMIT_CORE, &zero));
		*(volatile char *)ptr = 'x';
		_exit(3);
	}
	CHECK(p > 0 && waitpid(p, &s, 0) == p && WIFSIGNALED(s) &&
	      WTERMSIG(s) == SIGSEGV);
}

static void expect_fault_exec(void *ptr)
{
	pid_t p = fork();
	int s = 0;

	if (!p) {
		struct rlimit zero = {};

		CHECK(!setrlimit(RLIMIT_CORE, &zero));
		((void (*)(void))ptr)();
		_exit(3);
	}
	CHECK(p > 0 && waitpid(p, &s, 0) == p && WIFSIGNALED(s) &&
	      WTERMSIG(s) == SIGSEGV);
}

static void check_proc_mem_ro(void *ptr)
{
	int memfd = open("/proc/self/mem", O_RDWR);
	ssize_t wr;

	CHECK(memfd >= 0);
	errno = 0;
	wr = pwrite(memfd, "Z", 1, (off_t)(uintptr_t)ptr);
	CHECK(wr < 0 && (errno == EIO || errno == EFAULT));
	close(memfd);
}

static void check_maps_unmerged(unsigned long adj_start, unsigned long xpm_start,
				unsigned long xpm_end)
{
	char line[512];
	FILE *f = fopen("/proc/self/maps", "r");
	int saw_adj = 0, saw_xpm = 0;

	CHECK(f);
	while (fgets(line, sizeof(line), f)) {
		unsigned long a, b;

		if (sscanf(line, "%lx-%lx", &a, &b) == 2) {
			if (a <= adj_start && b == xpm_start)
				saw_adj = 1;
			if (a == xpm_start && b == xpm_end)
				saw_xpm = 1;
			CHECK(!(a < xpm_start && b > xpm_start));
			CHECK(!(a < xpm_end && b > xpm_end));
		}
	}
	fclose(f);
	CHECK(saw_adj && saw_xpm);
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

static void target_module(void)
{
	int original = minor_for("xpm");
	int fd;

	CHECK(original > 0 && minor_for("code_sign") == -1);
	CHECK(!mknod("/dev/xpm", S_IFCHR | 0600, makedev(10, original)));
	fd = open("/companion.ko", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(!syscall(SYS_finit_module, fd, "", 0));
	close(fd);
	CHECK(minor_for("xpm") == original && minor_for("code_sign") > 0);
	CHECK(access("/proc/sys/kernel/xpm/xpm_mode", F_OK) == -1);
	CHECK(access("/proc/sys/kernel/jitfort/jitfort_mode", F_OK) == -1);
	CHECK(!syscall(SYS_delete_module, "dijun_hmos_xpm_codesign", O_NONBLOCK));
	CHECK(minor_for("xpm") == original && minor_for("code_sign") == -1);
	puts("PASS companion load and unload, unique XPM owner");
}

int main(int argc, char **argv)
{
	const char *self = "/proc/self/xpm_region";
	unsigned char expected[16384] = {};
	char *a, *outside, *rx, *jit;
	struct rlimit saved, low;
	pthread_t threads[4];
	int bad, bare, good, elf, rc;
	pid_t pid, children[4];

	setbuf(stdout, NULL);
	if (argc > 1) {
		CHECK(!region(self));
		return 0;
	}

	CHECK(!mount("proc", "/proc", "proc", 0, NULL));
	if (!access("/companion.ko", F_OK))
		target_module();
	else
		CHECK(!mount("devtmpfs", "/dev", "devtmpfs", 0, NULL));
	CHECK(!region(self));

	dev = open("/dev/xpm", O_RDWR | O_CLOEXEC);
	if (!access("/off", F_OK)) {
		void *plain;

		CHECK(dev < 0 && errno == ENOENT);
		plain = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		CHECK(plain != MAP_FAILED);
		*(volatile char *)plain = 'A';
		CHECK(!munmap(plain, 4096));
		puts("XPM OFF PASS");
		reboot(RB_POWER_OFF);
	}
	CHECK(dev >= 0);
	if (!access("/deny", F_OK)) {
		char dist[64] = { 1 };
		struct request oreq = { .type = 2, .owner = "5765880207854347801", .api = 14 };

		/* Empty .fs-verity/.hmos_code_sign trust root must fail closed -EACCES */
		CHECK(ioctl(dev, SET, &req) < 0 && errno == EACCES && !region(self));
		CHECK(ioctl(dev, SET_OWNERID, &oreq) < 0 && errno == EACCES && !region(self));
		CHECK(ioctl(dev, SET_APPDIST, dist) < 0 && errno == EACCES && !region(self));
		CHECK(ioctl(dev, JIT_ENABLE, 1) < 0 && errno == EACCES && !region(self));
		CHECK(ioctl(dev, JIT_DISABLE, 0) < 0 && errno == EACCES && !region(self));
		CHECK(ioctl(dev, 0, &req) < 0 && errno == ENOTTY);
		CHECK(ioctl(dev, 0x40487805, &req) < 0 && errno == ENOTTY);
		CHECK(ioctl(dev, 0x4b487806, &req) < 0 && errno == ENOTTY);
		CHECK(ioctl(dev, 0x40187807, &req) < 0 && errno == ENOTTY);
		puts("XPM DENY PASS");
		reboot(RB_POWER_OFF);
	}

	/* Uninitialized JIT toggle must be denied even in test profile */
	CHECK(ioctl(dev, JIT_ENABLE, 1) < 0 && errno == ENOENT);
	CHECK(ioctl(dev, JIT_DISABLE, 0) < 0 && errno == ENOENT);

	CHECK(!mount("/dev/vda", "/mnt", "ext4", 0, NULL));
	enroll();
	bad = sample("/mnt/bad", 2);
	bare = sample("/mnt/unsigned", 0);
	good = sample("/mnt/signed", 1);
	elf = sample("/mnt/elf", 3);
	puts("PASS fsverity signed, unsigned and changed payload");

	/* Unknown UAPI commands fail closed with ENOTTY; ownerid/dist validate and seal */
	CHECK(ioctl(dev, 0, &req) < 0 && errno == ENOTTY);
	CHECK(ioctl(dev, 0x40487805, &req) < 0 && errno == ENOTTY);
	CHECK(ioctl(dev, 0x4b487806, &req) < 0 && errno == ENOTTY);
	CHECK(ioctl(dev, 0x40187807, &req) < 0 && errno == ENOTTY);
	{
		struct request oreq = { .type = 1, .api = 14 };
		char dist[64] = { 1 };

		/* Reject non-zero length on SET_OWNERID and out-of-range dist */
		oreq.length = 4096;
		CHECK(ioctl(dev, SET_OWNERID, &oreq) < 0 && errno == EINVAL);
		oreq.length = 0;
		CHECK(!ioctl(dev, SET_OWNERID, &oreq));
		CHECK(!ioctl(dev, SET_OWNERID, &oreq));
		oreq.type = 2;
		strcpy(oreq.owner, "5765880207854347801");
		CHECK(ioctl(dev, SET_OWNERID, &oreq) < 0 && errno == EEXIST);

		dist[0] = 9;
		CHECK(ioctl(dev, SET_APPDIST, dist) < 0 && errno == EINVAL);
		dist[0] = 1;
		CHECK(!ioctl(dev, SET_APPDIST, dist));
		CHECK(!ioctl(dev, SET_APPDIST, dist));
		dist[0] = 2;
		CHECK(ioctl(dev, SET_APPDIST, dist) < 0 && errno == EEXIST);
	}
	req.type = 1;
	CHECK(ioctl(dev, SET, &req) < 0 && errno == EOPNOTSUPP);
	req.type = 0;

	/* Unprivileged caller and cross-PID /proc access denied */
	pid = fork();
	if (!pid) {
		CHECK(!setuid(1000));
		CHECK(ioctl(dev, SET, &req) < 0 && errno == EACCES && !region(self));
		_exit(0);
	}
	reap(pid);

	/* RLIMIT_AS rollback leaves no region */
	CHECK(!getrlimit(RLIMIT_AS, &saved));
	low = saved;
	low.rlim_cur = 4096;
	CHECK(!setrlimit(RLIMIT_AS, &low));
	rc = ioctl(dev, SET, &req);
	CHECK(!setrlimit(RLIMIT_AS, &saved));
	CHECK(rc < 0 && !region(self));

	/* Bad alignment / tiny / oversized / occupied region rejections */
	req.base = 1;
	CHECK(ioctl(dev, SET, &req) < 0 && errno == EINVAL && !region(self));
	req.base = 0;
	req.length = 8192;
	CHECK(ioctl(dev, SET, &req) < 0 && errno == EINVAL && !region(self));
	req.length = 65536;
	outside = mmap(NULL, req.length, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(outside != MAP_FAILED);
	req.base = (unsigned long)outside;
	CHECK(ioctl(dev, SET, &req) < 0 && errno == EEXIST && !region(self));
	CHECK(!munmap(outside, req.length));

	/* Fixed-base enrollment + unmerged adjacent VMA + cross-PID /proc denial */
	{
		int c2p[2], p2c[2];
		char syncb = 0;

		CHECK(!pipe(c2p) && !pipe(p2c));
		pid = fork();
		if (!pid) {
			char *blk = mmap(NULL, req.length + 8192, PROT_READ | PROT_WRITE,
					 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			unsigned long fixed_base;

			close(c2p[0]);
			close(p2c[1]);
			CHECK(blk != MAP_FAILED);
			fixed_base = (unsigned long)blk + 4096;
			CHECK(!munmap((void *)fixed_base, req.length));
			req.base = fixed_base;
			CHECK(!ioctl(dev, SET, &req) && region(self) == fixed_base);
			check_maps_unmerged((unsigned long)blk, fixed_base,
					    fixed_base + req.length);
			CHECK(write(c2p[1], "R", 1) == 1);
			CHECK(read(p2c[0], &syncb, 1) == 1);
			_exit(0);
		}
		close(c2p[1]);
		close(p2c[0]);
		CHECK(read(c2p[0], &syncb, 1) == 1 && syncb == 'R');
		{
			char ppath[64], buf[64];
			int pfd;

			snprintf(ppath, sizeof(ppath), "/proc/%d/xpm_region", (int)pid);
			pfd = open(ppath, O_RDONLY);
			CHECK(pfd >= 0);
			errno = 0;
			CHECK(read(pfd, buf, sizeof(buf)) < 0 && errno == EACCES);
			close(pfd);
		}
		CHECK(write(p2c[1], "G", 1) == 1);
		close(c2p[0]);
		close(p2c[1]);
		reap(pid);
	}

	/* 4-thread concurrent automatic enrollment */
	req.base = 0;
	for (int i = 0; i < 4; i++)
		CHECK(!pthread_create(&threads[i], NULL, initialize, NULL));
	for (int i = 0; i < 4; i++) {
		void *res = NULL;

		CHECK(!pthread_join(threads[i], &res));
		CHECK(res && (unsigned long)res == region(self));
		a = (char *)res;
	}
	printf("PASS fixed, unmerged adjacent and 4-thread auto, base=%p\n", a);

	/* Idempotent re-enroll vs conflicting length */
	CHECK(!ioctl(dev, SET, &req));
	req.length *= 2;
	CHECK(ioctl(dev, SET, &req) < 0 && errno == EEXIST);
	req.length /= 2;

	/* Guard immutability & boundary/overlap rejections */
	expect_fault_read(a);
	CHECK(madvise(a, req.length, MADV_DONTFORK) < 0);
	CHECK(madvise(a, req.length, MADV_SEQUENTIAL) < 0);
	CHECK(madvise(a, req.length, MADV_RANDOM) < 0);
	CHECK(madvise(a, req.length, MADV_NORMAL) < 0);
	CHECK(madvise(a, req.length, MADV_DODUMP) < 0);
	CHECK(madvise(a, req.length, MADV_GUARD_INSTALL) < 0);
	CHECK(mprotect(a, 4096, PROT_READ) < 0);
	CHECK(mmap(a, 4096, PROT_READ, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
	CHECK(mmap(a + 4096, 4096, PROT_READ, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
	CHECK(mmap(a - 4096, 8192, PROT_READ, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
	CHECK(mmap(a, 4096, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
	outside = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(outside != MAP_FAILED && (outside < a || outside >= a + req.length));
	CHECK(mremap(outside, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, a) == MAP_FAILED);
	CHECK(!munmap(outside, 4096));

	/* Signed HAP (XPM_DATA) admission, RO protection, FOLL_FORCE denial, COW & refault */
	CHECK(mmap(a, 8192, PROT_READ, MAP_PRIVATE, bad, 0) == MAP_FAILED);
	CHECK(mmap(a, 8192, PROT_READ, MAP_PRIVATE, bare, 0) == MAP_FAILED && errno == EKEYREJECTED);
	CHECK(mmap(a, 4096, PROT_READ, MAP_PRIVATE, good, 0) == MAP_FAILED);
	CHECK(mmap(a, 8192, PROT_READ, MAP_PRIVATE, good, 4096) == MAP_FAILED);
	CHECK(mmap(a, 8192, PROT_READ, MAP_SHARED, good, 0) == MAP_FAILED);
	CHECK(mmap(a, 8192, PROT_WRITE, MAP_PRIVATE, good, 0) == MAP_FAILED);
	CHECK(mmap(a, 8192, PROT_EXEC, MAP_PRIVATE, good, 0) == MAP_FAILED);
	CHECK(mmap(a, 8192, PROT_READ, MAP_PRIVATE, good, 0) == a);
	CHECK((unsigned long)a == region(self));
	CHECK(read_file("/owned.hap", expected) == 4232);
	CHECK(!memcmp(a, expected, 8192) && !memcmp(a + 45, "PANDA", 5));
	expect_fault_write(a);
	check_proc_mem_ro(a);
	CHECK(!memcmp(a, expected, 8192));
	puts("PASS direct write SIGSEGV and /proc/self/mem FOLL_FORCE blocked");

	CHECK(mprotect(a, 4096, PROT_WRITE) < 0);
	CHECK(mprotect(a, 8192, PROT_EXEC) < 0);
	CHECK(mprotect(a, 8192, PROT_READ | PROT_EXEC) < 0);
	CHECK(madvise(a, 8192, MADV_DONTFORK) < 0);
	CHECK(madvise(a, 8192, MADV_SEQUENTIAL) < 0);
	CHECK(madvise(a, 8192, MADV_DODUMP) < 0);
	CHECK(madvise(a, 8192, MADV_GUARD_INSTALL) < 0);
	CHECK(munmap(a, 4096) < 0 && munmap(a, req.length) < 0);
	CHECK(mremap(a, 8192, 12288, MREMAP_MAYMOVE) == MAP_FAILED);
	CHECK(mmap(a, 8192, PROT_READ, MAP_PRIVATE | MAP_FIXED, good, 0) == MAP_FAILED);
	CHECK(mmap(NULL, 8192, PROT_WRITE, MAP_SHARED, good, 0) == MAP_FAILED);

	{
		char *cow = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, good, 0);
		unsigned char resident[2];

		CHECK(cow != MAP_FAILED);
		cow[45] = 0;
		CHECK(!munmap(cow, 8192));
		CHECK(!madvise(a, 8192, MADV_DONTNEED));
		sync();
		CHECK(!posix_fadvise(good, 0, 0, POSIX_FADV_DONTNEED));
		CHECK(!mincore(a, 8192, resident));
		printf("page cache before refault %u %u\n", resident[0], resident[1]);
		CHECK(!(resident[0] & 1) && !(resident[1] & 1));
		CHECK(!memcmp(a, expected, 8192));
	}
	puts("PASS RO original, exact range, EOF padding, alias COW and refault");

	/* Signed ELF (XPM_TEXT) RX execution */
	rx = a + 8192;
	CHECK(mmap(a, 8192, PROT_READ, MAP_PRIVATE, good, 0) == MAP_FAILED);
	CHECK(mmap(rx, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, elf, 0) == MAP_FAILED);
	CHECK(mmap(rx, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE, elf, 4096) == MAP_FAILED);
	CHECK(mmap(rx, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
	CHECK(mmap(rx, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, elf, 4096) == rx);
	CHECK(mprotect(rx, 4096, PROT_READ | PROT_WRITE) < 0);
	check_proc_mem_ro(rx);
	CHECK(((int (*)(void))rx)() == 173);
	puts("PASS signed ELF RX PT_LOAD returned 173, wrong offset and W+X denied");

	/* JIT independent authorization, guard split error rollback & strict W^X */
	jit = a + 12288;
	CHECK(mmap(jit, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == EACCES);
	CHECK(mmap(jit, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == EACCES);
	CHECK(ioctl(dev, JIT_ENABLE, 2) < 0 && errno == EINVAL);
	{
		unsigned long badval = 2;

		CHECK(ioctl(dev, JIT_ENABLE, (unsigned long)&badval) < 0 && errno == EINVAL);
		CHECK(ioctl(dev, JIT_ENABLE, 0xdead0000UL) < 0 && errno == EFAULT);
	}
	CHECK(!ioctl(dev, JIT_ENABLE, 1));
	{
		unsigned long en = 1;

		CHECK(!ioctl(dev, JIT_ENABLE, (unsigned long)&en));
	}

	/* Trigger guard split + may_expand_vm -ENOMEM rollback via RLIMIT_DATA (non-zero!) */
	{
		struct rlimit dsaved, dlow;
		void *tmp_data = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
				      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		CHECK(tmp_data != MAP_FAILED);
		*(volatile char *)tmp_data = 1;
		CHECK(!getrlimit(RLIMIT_DATA, &dsaved));
		dlow = dsaved;
		dlow.rlim_cur = 4096;
		CHECK(!setrlimit(RLIMIT_DATA, &dlow));
		CHECK(mmap(jit, 4096, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED &&
		      errno == ENOMEM);
		CHECK(!setrlimit(RLIMIT_DATA, &dsaved));
		CHECK(!munmap(tmp_data, 8192));
		CHECK(region(self) == (unsigned long)a);
		expect_fault_read(jit);
	}

	/* Reject W+X, direct RX, shared, exhausting last guard page; admit RW stage across split boundary */
	CHECK(mmap(jit, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
	CHECK(mmap(jit, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
	CHECK(mmap(jit, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0) == MAP_FAILED);
	CHECK(mmap(jit, req.length - 12288, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == ENOSPC);
	CHECK(mmap(jit, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == jit);
	expect_fault_exec(jit);
	CHECK(munmap(jit, 4096) < 0 && munmap(jit, 8192) < 0);
	CHECK(mremap(jit, 8192, 12288, MREMAP_MAYMOVE) == MAP_FAILED);
	CHECK(madvise(jit, 8192, MADV_DONTNEED) < 0);
	CHECK(madvise(jit, 8192, MADV_FREE) < 0);
	CHECK(madvise(jit, 8192, MADV_WIPEONFORK) < 0);
	CHECK(madvise(jit, 8192, MADV_DONTFORK) < 0);
	CHECK(madvise(jit, 8192, MADV_SEQUENTIAL) < 0);
	CHECK(mprotect(jit, 8192, PROT_READ | PROT_WRITE | PROT_EXEC) < 0);
	CHECK(mprotect(jit, 4096, PROT_READ | PROT_EXEC) < 0);

	/* Emit ARM64 `mov w0, #217; ret`, flush icache, seal RW -> RX */
	{
		uint32_t *code = (uint32_t *)jit;

		code[0] = 0x52801b20U;
		code[1] = 0xd65f03c0U;
		__builtin___clear_cache(jit, jit + 8);
	}
	CHECK(!mprotect(jit, 8192, PROT_READ | PROT_EXEC));
	CHECK(((int (*)(void))jit)() == 217);
	expect_fault_write(jit);
	check_proc_mem_ro(jit);
	CHECK(mprotect(jit, 8192, PROT_READ | PROT_WRITE) < 0);
	CHECK(mprotect(jit, 8192, PROT_READ | PROT_WRITE | PROT_EXEC) < 0);
	CHECK(mprotect(jit, 8192, PROT_READ) < 0);
	CHECK(madvise(jit, 8192, MADV_DONTNEED) < 0);
	CHECK(munmap(jit, 8192) < 0);
	CHECK(mremap(jit, 8192, 12288, MREMAP_MAYMOVE) == MAP_FAILED);

	/* mseal() outside XPM must not permit RW -> RX */
	{
		char *ext = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		CHECK(ext != MAP_FAILED && (ext < a || ext >= a + req.length));
		CHECK(!syscall(__NR_mseal, ext, 4096UL, 0UL));
		CHECK(mprotect(ext, 4096, PROT_READ | PROT_EXEC) < 0 && errno == EPERM);
	}

	/* Disable JIT prevents new JIT allocations while sealed JIT code remains RX */
	CHECK(!ioctl(dev, JIT_DISABLE, 0));
	CHECK(mmap(jit + 8192, 4096, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED && errno == EACCES);
	CHECK(((int (*)(void))jit)() == 217);
	puts("PASS JIT independent auth, guard rollback, strict W^X returned 217 and disable");

	/* Closing /dev/xpm preserves all sealed protections */
	CHECK(!close(dev));
	dev = -1;
	CHECK(region(self) == (unsigned long)a);
	CHECK(((int (*)(void))rx)() == 173 && ((int (*)(void))jit)() == 217);
	expect_fault_write(a);
	expect_fault_write(jit);

	/* Concurrent fork + exec lifecycle stress */
	for (int i = 0; i < 4; i++) {
		children[i] = fork();
		if (!children[i]) {
			CHECK(region(self) == (unsigned long)a);
			CHECK(!memcmp(a, expected, 8192));
			CHECK(((int (*)(void))rx)() == 173);
			CHECK(((int (*)(void))jit)() == 217);
			CHECK(munmap(a, req.length) < 0);
			CHECK(mprotect(jit, 8192, PROT_READ | PROT_WRITE) < 0);
			execl("/init", "init", "exec", NULL);
			_exit(2);
		}
	}
	for (int i = 0; i < 4; i++)
		reap(children[i]);

	for (int i = 0; i < 8; i++) {
		pid = fork();
		if (!pid) {
			CHECK(region(self) == (unsigned long)a && !memcmp(a, expected, 8192));
			CHECK(((int (*)(void))rx)() == 173 && ((int (*)(void))jit)() == 217);
			CHECK(munmap(a, req.length) < 0);
			execl("/init", "init", "exec", NULL);
			_exit(2);
		}
		reap(pid);
	}
	puts("PASS concurrent fork/exec lifecycle and fd close retention");
	puts("XPM ON PASS");
	reboot(RB_POWER_OFF);
	return 1;
}
