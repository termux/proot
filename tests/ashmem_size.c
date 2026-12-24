/* Change the size of an anonymous file with all the variants of
 * ftruncate(2), and get it with all the variants of fstat(2) and with
 * statx(2).  Check as well that nothing else changes: neither the memory
 * nor the registers of this program.  It returns 125 if this can't be
 * checked here.
 *
 * With --ashmem-memfd, PRoot replaces memfd_create(2) with the opening
 * of "/dev/ashmem", ftruncate(2) with ioctl(ASHMEM_SET_SIZE), and asks
 * this driver for the size fstat(2) has to report.  */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SKIPPED 125

/* From <linux/ashmem.h>, which exists on Android only.  */
#define MY_ASHMEM_SET_SIZE_32 _IOW(0x77, 3, uint32_t)
#define MY_ASHMEM_SET_SIZE_64 _IOW(0x77, 3, uint64_t)

/* Where the kernel writes st_size.  The first structure is for fstat(2),
 * the other one for fstat64(2) and fstatat64(2) in 32-bit programs.  */
#if defined(__LP64__)
#define OFFSETOF_SIZE    offsetof(struct stat, st_size)
#define SIZEOF_STAT      sizeof(struct stat)
#else
#define OFFSETOF_SIZE    20
#define SIZEOF_STAT      64
#if defined(__arm__)
#define OFFSETOF_SIZE_64 48
#define SIZEOF_STAT_64   104
#else
#define OFFSETOF_SIZE_64 44
#define SIZEOF_STAT_64   96
#endif
#endif

/* struct statx, STATX_BASIC_STATS and SYS_statx: the C library may be too
 * old for them.  */
#define OFFSETOF_STATX_SIZE 40
#define SIZEOF_STATX        256
#define MY_STATX_BASIC_STATS 0x7ff

#if defined(__x86_64__)
#define MY_SYS_statx 332
#elif defined(__i386__)
#define MY_SYS_statx 383
#elif defined(__aarch64__)
#define MY_SYS_statx 291
#elif defined(__arm__)
#define MY_SYS_statx 397
#endif

static uint8_t *pages[2];
static size_t page_size;
static int nb_pages = 0;
static int failed = 0;
static int fd;

#define FAIL(...) do { printf(__VA_ARGS__); printf("\n"); failed = 1; } while (0)

/* PRoot confused the number of the ioctl(2) with the address of a struct
 * stat, and wrote the size in there.  It uses its own number, even if
 * this program is a 32-bit one.  */
static void map_pages(void)
{
	const uintptr_t addresses[2] = { MY_ASHMEM_SET_SIZE_32, MY_ASHMEM_SET_SIZE_64 };
	int i;

	page_size = sysconf(_SC_PAGESIZE);

	for (i = 0; i < 2; i++) {
		uint8_t *expected = (uint8_t *) (addresses[i] & ~(page_size - 1));
		uint8_t *page = mmap(expected, page_size, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (page == expected)
			pages[nb_pages++] = page;
		else
			fprintf(stderr, "can't map a page at %p\n", (void *) expected);
	}
}

static void check_pages(const char *what)
{
	size_t j;
	int i;

	for (i = 0; i < nb_pages; i++) {
		for (j = 0; j < page_size; j++) {
			if (pages[i][j] != 0) {
				FAIL("%s: memory changed at %p", what, (void *) &pages[i][j]);
				pages[i][j] = 0;
			}
		}
	}
}

/* Make a syscall, by hand where the C library could hide that registers
 * were changed.  This function returns -errno if an error occurred.  */
static long raw_syscall(const char *what, long number, long arg1, long arg2,
		long arg3, long arg4, long arg5)
{
	int preserved = 1;
	long result;
#if defined(__x86_64__) && !defined(__ILP32__)
	register long r10 __asm__("r10") = arg4;
	register long r8 __asm__("r8") = arg5;
	long rdi = arg1, rsi = arg2, rdx = arg3;

	__asm__ volatile("syscall"
		: "=a" (result), "+D" (rdi), "+S" (rsi), "+d" (rdx), "+r" (r10), "+r" (r8)
		: "0" (number)
		: "rcx", "r11", "memory", "cc");
	preserved = (rdi == arg1 && rsi == arg2 && rdx == arg3 && r10 == arg4 && r8 == arg5);
#elif defined(__aarch64__)
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = arg1;
	register long x1 __asm__("x1") = arg2;
	register long x2 __asm__("x2") = arg3;
	register long x3 __asm__("x3") = arg4;
	register long x4 __asm__("x4") = arg5;

	__asm__ volatile("svc 0"
		: "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3), "+r" (x4), "+r" (x8)
		:
		: "memory", "cc");
	result = x0;
	preserved = (x1 == arg2 && x2 == arg3 && x3 == arg4 && x4 == arg5 && x8 == number);
#else
	result = syscall(number, arg1, arg2, arg3, arg4, arg5);
	if (result == -1)
		result = -errno;
#endif
	if (!preserved)
		FAIL("%s: registers changed", what);
	return result;
}

static long raw_ftruncate(long length)
{
	return raw_syscall("ftruncate", SYS_ftruncate, fd, length, 0x3333, 0x4444, 0x5555);
}

static long raw_statx(int dirfd, const char *path, void *stats)
{
	return raw_syscall("statx", MY_SYS_statx, dirfd, (long) path, AT_EMPTY_PATH,
			MY_STATX_BASIC_STATS, (long) stats);
}

/* Check the size a variant of fstat(2), or statx(2), wrote in @stats, at @offset, and
 * that nothing was written after the structure.  */
static void check_stat(const char *what, long result, uint8_t *stats, size_t offset,
		size_t size, long long expected)
{
	long long value = 0;
	size_t i;

	/* Android doesn't allow its programs to use the old ones.  */
	if (result < 0 && errno == ENOSYS)
		return;

	if (result != 0) {
		FAIL("%s: %s", what, strerror(errno));
		return;
	}

	/* Only the old struct stat has a 32-bit field.  */
	memcpy(&value, stats + offset, offset == 20 ? 4 : 8);
	if (value != expected)
		FAIL("%s: size %lld instead of %lld", what, value, expected);

	for (i = 0; i < 64; i++) {
		if (stats[size + i] != 0xA5) {
			FAIL("%s: memory changed after the structure", what);
			break;
		}
	}
	memset(stats, 0xA5, size + 64);
}

static void check_size(long long expected)
{
	uint8_t stats[SIZEOF_STATX + 64] __attribute__((aligned(8)));
	struct stat libc_stats;
	long result;

	memset(stats, 0xA5, sizeof(stats));

#ifdef SYS_fstat
	check_stat("fstat", syscall(SYS_fstat, fd, stats), stats,
		OFFSETOF_SIZE, SIZEOF_STAT, expected);
#endif
#ifdef SYS_fstat64
	check_stat("fstat64", syscall(SYS_fstat64, fd, stats), stats,
		OFFSETOF_SIZE_64, SIZEOF_STAT_64, expected);
#endif
#if defined(SYS_newfstatat) && defined(__LP64__)
	check_stat("newfstatat", syscall(SYS_newfstatat, fd, "", stats, AT_EMPTY_PATH), stats,
		OFFSETOF_SIZE, SIZEOF_STAT, expected);
#endif
#if defined(SYS_fstatat64) && !defined(__LP64__)
	check_stat("fstatat64", syscall(SYS_fstatat64, fd, "", stats, AT_EMPTY_PATH), stats,
		OFFSETOF_SIZE_64, SIZEOF_STAT_64, expected);
#endif

	/* PRoot emulates it where it isn't supported or allowed.  */
	result = raw_statx(fd, "", stats);
	if (result < 0)
		FAIL("statx: %s", strerror(-result));
	else
		check_stat("statx", result, stats, OFFSETOF_STATX_SIZE, SIZEOF_STATX, expected);

	/* With some C libraries, this is statx(2) as well.  */
	if (fstat(fd, &libc_stats) < 0)
		FAIL("fstat of the C library: %s", strerror(errno));
	else if (libc_stats.st_size != expected)
		FAIL("fstat of the C library: size %lld instead of %lld",
			(long long) libc_stats.st_size, expected);
}

static void check_ftruncate(const char *what, long result, long long length)
{
	check_pages(what);
	if (result != 0)
		FAIL("%s: %s", what, strerror(-result));
	else
		check_size(length);
}

/* Check what statx(2) does when it isn't about the size of @fd.  */
static void check_other_statx(void)
{
	uint8_t stats[SIZEOF_STATX + 64] __attribute__((aligned(8)));
	long long size;
	long result;
	int file;

	result = raw_statx(fd, "", NULL);
	if (result != -EFAULT)
		FAIL("statx, bad address: %ld", result);

	memset(stats, 0xA5, sizeof(stats));
	result = raw_statx(AT_FDCWD, "/dev/ashmem", stats);
	if (result == -ENOENT)
		memset(stats, 0xA5, sizeof(stats));
	else
		check_stat("statx, path", result, stats, OFFSETOF_STATX_SIZE, SIZEOF_STATX, 0);

	file = open("/proc/self/exe", O_RDONLY);
	size = lseek(file, 0, SEEK_END);
	if (file < 0 || size <= 0) {
		FAIL("/proc/self/exe: %s", strerror(errno));
		return;
	}
	result = raw_statx(file, "", stats);
	check_stat("statx, other file", result, stats, OFFSETOF_STATX_SIZE, SIZEOF_STATX, size);
	close(file);
}

int main(void)
{
	long result;

	map_pages();

	fd = syscall(SYS_memfd_create, "ashmem_size", 0);
	if (fd < 0) {
		perror("memfd_create");
		return SKIPPED;
	}

	check_size(0);
	check_ftruncate("ftruncate", raw_ftruncate(12345), 12345);

	result = ftruncate64(fd, 54321);
	check_ftruncate("ftruncate64", result < 0 ? -errno : 0, 54321);
	check_other_statx();

	/* The size remains the same if it is invalid.  */
	result = raw_ftruncate(-1);
	if (result != -EINVAL)
		FAIL("ftruncate, negative length: %ld", result);
	if (ftruncate64(fd, -1) != -1 || errno != EINVAL)
		FAIL("ftruncate64, negative length: errno %d", errno);
	check_size(54321);

	/* On ARM, the register of the descriptor is the one of the result:
	 * this looks like a success once SIGSYS canceled the syscall.  */
	if (dup2(fd, 0) != 0) {
		FAIL("dup2: %s", strerror(errno));
	}
	else {
		close(fd);
		fd = 0;
		check_size(54321);
	}

	/* The driver can't have more than 4 GiB in 32-bit programs.  This
	 * must not become a smaller size, silently.  */
	if (ftruncate64(fd, 0x100000003LL) == 0) {
		struct stat stats;

		if (fstat(fd, &stats) < 0 || (sizeof(long) == 4 && stats.st_size != 0x100000003LL))
			FAIL("ftruncate64, more than 4 GiB: size %lld", (long long) stats.st_size);
	}
	else if (errno != EINVAL)
		FAIL("ftruncate64, more than 4 GiB: %s", strerror(errno));

	return failed;
}
