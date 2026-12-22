/* Make syscalls PRoot answers by itself or makes in place of its tracee,
 * so that they stop only once, and print what they return.  This has to
 * be the same however PRoot handles them, and without PRoot too, except
 * for what its options change.  Exit with 1 if a register isn't
 * preserved.
 *
 * The current directory has to be empty and writable.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

static int failed;

/* Make a syscall and check that it doesn't change the registers it was
 * given: compilers assume so.  That includes the one of the syscall
 * number, except on x86 where it is also the one of the result.  */
static long call(const char *what, long number, long a, long b, long c, long d)
{
	const long e = 0x5555, f = 0x6666;
	long result;
	int preserved = 1;

#if defined(__x86_64__) && !defined(__ILP32__)
	register long r10 __asm__("r10") = d;
	register long r8  __asm__("r8")  = e;
	register long r9  __asm__("r9")  = f;
	long rdi = a, rsi = b, rdx = c;

	__asm__ volatile("syscall"
		: "=a" (result), "+D" (rdi), "+S" (rsi), "+d" (rdx), "+r" (r10), "+r" (r8), "+r" (r9)
		: "0" (number)
		: "rcx", "r11", "memory", "cc");
	preserved = (rdi == a && rsi == b && rdx == c && r10 == d && r8 == e && r9 == f);
#elif defined(__aarch64__)
	register long x8 __asm__("x8") = number;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	register long x5 __asm__("x5") = f;

	__asm__ volatile("svc 0"
		: "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3), "+r" (x4), "+r" (x5), "+r" (x8)
		:
		: "memory", "cc");
	result = x0;
	preserved = (x1 == b && x2 == c && x3 == d && x4 == e && x5 == f && x8 == number);
#else
	result = syscall(number, a, b, c, d, e, f);
	if (result == -1)
		result = -errno;
#endif
	if (!preserved) {
		printf("%s: REGISTERS CHANGED\n", what);
		failed = 1;
	}
	return result;
}

static void show(const char *what, long result)
{
	if (result < 0 && result > -4096)
		printf("%s: %s\n", what, strerror(-result));
	else
		printf("%s: %ld\n", what, result);
}

#define CALL(what, number, a, b, c, d) \
	show(what, call(what, number, (long) (a), (long) (b), (long) (c), (long) (d)))

/* Not mapped, in all address spaces.  */
#define BAD_POINTER ((char *) 16)

static void working_directory(void)
{
	char path[PATH_MAX];
	char *read_only;
	int fd;

	memset(path, 'x', sizeof(path));
	CALL("getcwd", SYS_getcwd, path, sizeof(path), 0, 0);
	printf("  %s, then %c\n", path, path[strlen(path) + 1]);
	CALL("getcwd, small buffer", SYS_getcwd, path, 2, 0, 0);
	CALL("getcwd, bad pointer", SYS_getcwd, BAD_POINTER, PATH_MAX, 0, 0);

	mkdir("dir", 0755);
	close(open("file", O_CREAT | O_WRONLY, 0644));
	CALL("chdir", SYS_chdir, "dir", 0, 0, 0);
	CALL("  getcwd", SYS_getcwd, path, sizeof(path), 0, 0);
	printf("  %s\n", path);
	CALL("chdir, no directory", SYS_chdir, "../file", 0, 0, 0);
	CALL("chdir, no file", SYS_chdir, "../missing", 0, 0, 0);
	CALL("chdir, empty path", SYS_chdir, "", 0, 0, 0);
	CALL("chdir, bad pointer", SYS_chdir, BAD_POINTER, 0, 0, 0);
	CALL("  getcwd", SYS_getcwd, path, sizeof(path), 0, 0);
	printf("  %s\n", path);

	fd = open("..", O_RDONLY | O_DIRECTORY);
	show("removed directory", unlinkat(fd, "dir", AT_REMOVEDIR));
	CALL("  getcwd", SYS_getcwd, path, sizeof(path), 0, 0);
	CALL("fchdir, bad descriptor", SYS_fchdir, 999, 0, 0, 0);
	CALL("fchdir", SYS_fchdir, fd, 0, 0, 0);
	CALL("  getcwd", SYS_getcwd, path, sizeof(path), 0, 0);
	printf("  %s\n", path);
	close(fd);

	read_only = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CALL("chdir, read-only path", SYS_chdir, read_only, 0, 0, 0);
}

static void heap(void)
{
	long start, end;
	int i;

	/* These addresses are never the same.  */
	start = call("brk", SYS_brk, 0, 0, 0, 0);
	for (i = 0; i < 3; i++)
		printf("brk: %s\n", call("brk", SYS_brk, 0, 0, 0, 0) == start ? "same" : "different");

	end = call("brk, more", SYS_brk, start + 100000, 0, 0, 0);
	printf("brk, more: %ld\n", end - start);
	if (end == start + 100000) {
		memset((char *) start, 1, 100000);
		printf("brk: %ld\n", call("brk", SYS_brk, 0, 0, 0, 0) - start);
		printf("brk, too low: %ld\n", call("brk, too low", SYS_brk, 4096, 0, 0, 0) - start);
		printf("brk, less: %ld\n", call("brk, less", SYS_brk, start, 0, 0, 0) - start);
	}
}

static void system_name(void)
{
	struct utsname utsname;

	memset(&utsname, 'x', sizeof(utsname));
	CALL("uname", SYS_uname, &utsname, 0, 0, 0);
	printf("  %s, %s, %s\n", utsname.sysname, utsname.release, utsname.machine);
	CALL("uname, bad pointer", SYS_uname, BAD_POINTER, 0, 0, 0);
}

int main(void)
{
	working_directory();
	heap();
	system_name();

	return failed;
}
