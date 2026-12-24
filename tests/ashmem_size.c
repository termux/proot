/* Set the size of an anonymous file through ftruncate(2), and check that
 * nothing else changes: neither the memory nor the registers of this
 * program.  It returns 125 if this can't be checked here.
 *
 * With --ashmem-memfd, PRoot replaces memfd_create(2) with the opening
 * of "/dev/ashmem", and ftruncate(2) with ioctl(ASHMEM_SET_SIZE).  */

#define _GNU_SOURCE
#include <errno.h>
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
#define SIZE 12345

/* From <linux/ashmem.h>, which exists on Android only.  */
#define MY_ASHMEM_SET_SIZE_32 _IOW(0x77, 3, uint32_t)
#define MY_ASHMEM_SET_SIZE_64 _IOW(0x77, 3, uint64_t)
#define MY_ASHMEM_GET_SIZE _IO(0x77, 4)

/* ftruncate(2), by hand where the C library could hide that registers
 * were changed.  */
static long set_size(int fd, long size, int *preserved)
{
	*preserved = 1;
#if defined(__x86_64__) && !defined(__ILP32__)
	long rdi = fd, rsi = size, result;
	register long rdx __asm__("rdx") = 0x5555;

	__asm__ volatile("syscall"
		: "=a" (result), "+D" (rdi), "+S" (rsi), "+d" (rdx)
		: "0" (SYS_ftruncate)
		: "rcx", "r11", "memory", "cc");
	*preserved = (rdi == fd && rsi == size && rdx == 0x5555);
	return result;
#elif defined(__aarch64__)
	register long x8 __asm__("x8") = SYS_ftruncate;
	register long x0 __asm__("x0") = fd;
	register long x1 __asm__("x1") = size;
	register long x2 __asm__("x2") = 0x5555;

	__asm__ volatile("svc 0"
		: "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x8)
		:
		: "memory", "cc");
	*preserved = (x1 == size && x2 == 0x5555 && x8 == SYS_ftruncate);
	return x0;
#else
	return syscall(SYS_ftruncate, fd, size) < 0 ? -errno : 0;
#endif
}

/* The size of @fd.  Ask the driver first: PRoot doesn't change what all
 * the variants of fstat(2) say about "/dev/ashmem".  */
static long get_size(int fd)
{
	struct stat stats;
	long size;

	size = ioctl(fd, MY_ASHMEM_GET_SIZE);
	if (size >= 0)
		return size;

	return fstat(fd, &stats) < 0 ? -errno : (long) stats.st_size;
}

int main(void)
{
	/* PRoot confused the number of the ioctl(2) with the address of
	 * a struct stat, and wrote the size in there.  It uses its own
	 * number, even if this program is a 32-bit one.  */
	const uintptr_t addresses[2] = { MY_ASHMEM_SET_SIZE_32, MY_ASHMEM_SET_SIZE_64 };
	const size_t page_size = sysconf(_SC_PAGESIZE);
	uint8_t *pages[2];
	int nb_pages = 0;
	int preserved;
	int failed = 0;
	long result;
	size_t i;
	int fd;
	int j;

	for (j = 0; j < 2; j++) {
		uint8_t *expected = (uint8_t *) (addresses[j] & ~(page_size - 1));
		uint8_t *page = mmap(expected, page_size, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (page == expected)
			pages[nb_pages++] = page;
		else
			fprintf(stderr, "can't map a page at %p\n", (void *) expected);
	}
	if (nb_pages == 0)
		return SKIPPED;

	fd = syscall(SYS_memfd_create, "ashmem_size", 0);
	if (fd < 0) {
		perror("memfd_create");
		return SKIPPED;
	}

	result = set_size(fd, SIZE, &preserved);
	if (result != 0) {
		printf("ftruncate: %s\n", strerror(-result));
		failed = 1;
	}
	if (!preserved) {
		printf("ftruncate: registers changed\n");
		failed = 1;
	}

	for (j = 0; j < nb_pages; j++) {
		for (i = 0; i < page_size; i++) {
			if (pages[j][i] != 0) {
				printf("ftruncate: memory changed at %p\n", (void *) &pages[j][i]);
				failed = 1;
				break;
			}
		}
	}

	/* PRoot doesn't support all the variants of ftruncate(2) that
	 * 32-bit programs end up with.  */
	result = get_size(fd);
	if (result != SIZE && sizeof(long) == 8) {
		printf("size: %ld\n", result);
		failed = 1;
	}

	return failed;
}
