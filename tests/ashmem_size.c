/* Change the size of an anonymous file with all the variants of
 * ftruncate(2), and get it with all the variants of fstat(2).  Check as
 * well that nothing else changes: neither the memory nor the registers of
 * this program.  It returns 125 if this can't be checked here.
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

/* ftruncate(2), by hand where the C library could hide that registers
 * were changed.  */
static long raw_ftruncate(long length)
{
	int preserved = 1;
	long result;
#if defined(__x86_64__) && !defined(__ILP32__)
	register long rdx __asm__("rdx") = 0x5555;
	long rdi = fd, rsi = length;

	__asm__ volatile("syscall"
		: "=a" (result), "+D" (rdi), "+S" (rsi), "+d" (rdx)
		: "0" (SYS_ftruncate)
		: "rcx", "r11", "memory", "cc");
	preserved = (rdi == fd && rsi == length && rdx == 0x5555);
#elif defined(__aarch64__)
	register long x8 __asm__("x8") = SYS_ftruncate;
	register long x0 __asm__("x0") = fd;
	register long x1 __asm__("x1") = length;
	register long x2 __asm__("x2") = 0x5555;

	__asm__ volatile("svc 0"
		: "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x8)
		:
		: "memory", "cc");
	result = x0;
	preserved = (x1 == length && x2 == 0x5555 && x8 == SYS_ftruncate);
#else
	result = syscall(SYS_ftruncate, fd, length);
	if (result == -1)
		result = -errno;
#endif
	if (!preserved)
		FAIL("ftruncate: registers changed");
	return result;
}

/* Check the size a variant of fstat(2) wrote in @stats, at @offset, and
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
	uint8_t stats[256] __attribute__((aligned(8)));
	struct stat libc_stats;

	memset(stats, 0xA5, sizeof(stats));

#ifdef SYS_fstat
	check_stat("fstat", syscall(SYS_fstat, fd, stats), stats,
		OFFSETOF_SIZE, SIZEOF_STAT, expected);
#endif
#ifdef SYS_fstat64
	check_stat("fstat64", syscall(SYS_fstat64, fd, stats), stats,
		OFFSETOF_SIZE_64, SIZEOF_STAT_64, expected);
#endif
#if defined(SYS_fstatat64) && !defined(__LP64__)
	check_stat("fstatat64", syscall(SYS_fstatat64, fd, "", stats, AT_EMPTY_PATH), stats,
		OFFSETOF_SIZE_64, SIZEOF_STAT_64, expected);
#endif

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

	/* The size remains the same if it is invalid.  */
	result = raw_ftruncate(-1);
	if (result != -EINVAL)
		FAIL("ftruncate, negative length: %ld", result);
	if (ftruncate64(fd, -1) != -1 || errno != EINVAL)
		FAIL("ftruncate64, negative length: errno %d", errno);
	check_size(54321);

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
