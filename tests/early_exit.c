/* Make syscalls PRoot answers by itself or makes in place of its tracee,
 * so that they stop only once, and print what they return.  This has to
 * be the same however PRoot handles them, and without PRoot too, except
 * for what its options change.  Exit with 1 if a register isn't
 * preserved.
 *
 * With the argument "metadata", make the syscalls that PRoot handles
 * like this only if some options are used, --root-id for instance.
 *
 * The current directory has to be empty and writable.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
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

/* From <linux/ashmem.h>, which exists on Android only.  */
#define MY_ASHMEM_SET_SIZE _IOW(0x77, 3, size_t)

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

/* The arguments of readlinkat(2), 32-bit systems may not have
 * readlink(2) either.  */
static void check_readlink(const char *what, int fd, const char *path, int size)
{
	static char content[PATH_MAX + 1];
	long result;

	memset(content, 'x', sizeof(content));
	result = call(what, SYS_readlinkat, fd, (long) path, (long) content, size);
	show(what, result);
	if (result >= 0 && result < PATH_MAX - 1) {
		/* The character that follows has to be there still, but
		 * PRoot ends the absolute paths it translates.  */
		content[result + (content[0] == '/' ? 0 : 1)] = '\0';
		printf("  %s\n", content);
	}
#ifdef SYS_readlink
	if (fd == AT_FDCWD) {
		static char content2[PATH_MAX + 1];

		memset(content2, 'x', sizeof(content2));
		if (call(what, SYS_readlink, (long) path, (long) content2, size, 0) != result
		    || (result > 0 && memcmp(content, content2, result) != 0))
			printf("%s: NOT THE SAME WITH READLINK\n", what);
	}
#endif
}

static void links(void)
{
	char path[PATH_MAX];
	char *read_only;
	int fd, dir, itself;

	mkdir("directory", 0755);
	close(open("target", O_CREAT | O_WRONLY, 0644));
	show("symlink", symlink("target", "link"));
	show("symlink", symlink("/dev/null", "absolute"));
	show("symlink", symlink("loop", "loop"));
	show("symlink", symlink("directory", "directory-link"));
	show("symlink", symlink("12345", "digits"));

	check_readlink("readlink", AT_FDCWD, "link", PATH_MAX);
	check_readlink("readlink, absolute link", AT_FDCWD, "absolute", PATH_MAX);
	check_readlink("readlink, loop", AT_FDCWD, "loop", PATH_MAX);
	check_readlink("readlink, digits", AT_FDCWD, "digits", PATH_MAX);
	check_readlink("readlink, through a link", AT_FDCWD, "directory-link/../link", PATH_MAX);
	check_readlink("readlink, larger buffer", AT_FDCWD, "link", 7);
	check_readlink("readlink, exact buffer", AT_FDCWD, "link", 6);
	check_readlink("readlink, small buffer", AT_FDCWD, "link", 3);
	check_readlink("readlink, no buffer", AT_FDCWD, "link", 0);
	check_readlink("readlink, negative size", AT_FDCWD, "link", -1);
	check_readlink("readlink, file", AT_FDCWD, "target", PATH_MAX);
	check_readlink("readlink, directory", AT_FDCWD, "directory", PATH_MAX);
	check_readlink("readlink, link/", AT_FDCWD, "directory-link/", PATH_MAX);
	check_readlink("readlink, no file", AT_FDCWD, "missing", PATH_MAX);
	check_readlink("readlink, file/file", AT_FDCWD, "target/file", PATH_MAX);
	check_readlink("readlink, empty path", AT_FDCWD, "", PATH_MAX);
	check_readlink("readlink, bad path", AT_FDCWD, BAD_POINTER, PATH_MAX);

	read_only = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CALL("readlink, bad buffer", SYS_readlinkat, AT_FDCWD, "link", BAD_POINTER, 100);
	CALL("readlink, bad buffer, file", SYS_readlinkat, AT_FDCWD, "target", BAD_POINTER, 100);
	CALL("readlink, read-only memory", SYS_readlinkat, AT_FDCWD, "link", read_only, 100);

	fd = open("target", O_RDONLY);
	dir = open("directory", O_RDONLY | O_DIRECTORY);
	itself = open("link", O_PATH | O_NOFOLLOW);
	check_readlink("readlinkat", dir, "../link", PATH_MAX);
	check_readlink("readlinkat, no directory", fd, "link", PATH_MAX);
	check_readlink("readlinkat, bad descriptor", 999, "link", PATH_MAX);
	check_readlink("readlinkat, link itself", itself, "", PATH_MAX);

	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	check_readlink("readlink, /proc/self/fd", AT_FDCWD, path, PATH_MAX);
	check_readlink("readlink, /proc/self/exe", AT_FDCWD, "/proc/self/exe", PATH_MAX);

	memset(path, 0, sizeof(path));
	call("readlink, /proc/self", SYS_readlinkat, AT_FDCWD, (long) "/proc/self", (long) path, 100);
	printf("readlink, /proc/self: %s process\n", atoi(path) == getpid() ? "same" : "OTHER");

	close(fd);
	close(dir);
	close(itself);
}

/* The kernel fills in this structure.  */
typedef struct stat64 Stat;

#if defined(SYS_fstat64)
#    define NR_stat    SYS_stat64
#    define NR_lstat   SYS_lstat64
#    define NR_fstat   SYS_fstat64
#    define NR_fstatat SYS_fstatat64
#else
#    ifdef SYS_stat
#        define NR_stat  SYS_stat
#        define NR_lstat SYS_lstat
#    endif
#    define NR_fstat   SYS_fstat
#    define NR_fstatat SYS_newfstatat
#endif

/* Print what doesn't change from one run to another.  */
static void show_stat(const char *what, long result, const Stat *stats)
{
	show(what, result);
	if (result != 0)
		return;

	printf("  %o, links %ld, owner %ld:%ld, device %lx",
		(unsigned int) stats->st_mode, (long) stats->st_nlink,
		(long) stats->st_uid, (long) stats->st_gid, (long) stats->st_rdev);
	if (!S_ISDIR(stats->st_mode))
		printf(", size %ld", (long) stats->st_size);
	if (S_ISREG(stats->st_mode) && stats->st_size > 0 && stats->st_size < 10)
		printf(", accessed %ld.%09ld, modified %ld.%09ld",
			(long) stats->st_atim.tv_sec, (long) stats->st_atim.tv_nsec,
			(long) stats->st_mtim.tv_sec, (long) stats->st_mtim.tv_nsec);
	printf("\n");
}

static Stat stats;

static void check_stat(const char *what, const char *path)
{
	memset(&stats, 0, sizeof(stats));
#ifdef NR_stat
	show_stat(what, call(what, NR_stat, (long) path, (long) &stats, 0, 0), &stats);
#else
	show_stat(what, call(what, NR_fstatat, AT_FDCWD, (long) path, (long) &stats, 0), &stats);
#endif
}

static void check_lstat(const char *what, const char *path)
{
	memset(&stats, 0, sizeof(stats));
#ifdef NR_lstat
	show_stat(what, call(what, NR_lstat, (long) path, (long) &stats, 0, 0), &stats);
#else
	show_stat(what, call(what, NR_fstatat, AT_FDCWD, (long) path, (long) &stats,
				AT_SYMLINK_NOFOLLOW), &stats);
#endif
}

static void check_fstat(const char *what, int fd)
{
	memset(&stats, 0, sizeof(stats));
	show_stat(what, call(what, NR_fstat, fd, (long) &stats, 0, 0), &stats);
}

static void check_fstatat(const char *what, int fd, const char *path, int flags)
{
	memset(&stats, 0, sizeof(stats));
	show_stat(what, call(what, NR_fstatat, fd, (long) path, (long) &stats, flags), &stats);
}

static void make_file(const char *path, const char *content, mode_t mode)
{
	const struct timespec times[2] = { { 1111111111, 111111111 }, { 1222222222, 222222222 } };
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);

	if (write(fd, content, strlen(content)) < 0)
		perror(path);
	fchmod(fd, mode);
	futimens(fd, times);
	close(fd);
}

static int thread_fd;
static volatile int thread_done;

/* This thread doesn't share the descriptors of its process: the same
 * number refers to another file.  */
static int thread_with_descriptors(void *arg)
{
	(void) arg;

	close(thread_fd);
	if (open("tree", O_RDONLY | O_DIRECTORY) == thread_fd)
		check_fstat("fstat, thread", thread_fd);
	thread_done = 1;
	syscall(SYS_exit, 0);
	return 0;
}

static void metadata(void)
{
	static char stack[65536] __attribute__((aligned(16)));
	char path[PATH_MAX + 10];
	char *read_only;
	int fd, dir, fds[2], i;

	make_file("regular", "12345", 0640);
	mkdir("tree", 0755);
	make_file("tree/inner", "123", 0604);
	mkdir("closed", 0755);
	make_file("closed/inner", "1234567", 0600);
	chmod("closed", 0);
	show("symlink", symlink("regular", "link"));
	show("symlink", symlink("missing", "dangling"));
	show("symlink", symlink("loop", "loop"));
	show("symlink", symlink("tree", "treelink"));

	/* Applications can't do that on Android, unless PRoot emulates
	 * it with --link2symlink.  */
	show("link", link("regular", "hard") < 0 ? -1 : 0);

	check_stat("stat, file", "regular");
	check_stat("stat, hard link", "hard");
	check_stat("stat, link", "link");
	check_stat("stat, directory", "tree");
	check_stat("stat, directory/", "tree/");
	check_stat("stat, link/", "treelink/");
	check_stat("stat, link/..", "treelink/../regular");
	check_stat("stat, in a directory", "tree/inner");
	check_stat("stat, in a closed directory", "closed/inner");
	check_stat("stat, closed directory", "closed");
	check_stat("stat, dangling", "dangling");
	check_stat("stat, loop", "loop");
	check_stat("stat, no file", "missing");
	check_stat("stat, no file/", "missing/inner");
	check_stat("stat, file/", "regular/");
	check_stat("stat, file/file", "regular/inner");
	check_stat("stat, empty path", "");
	check_stat("stat, bad path", BAD_POINTER);
	check_stat("stat, device", "/dev/null");
	check_stat("stat, /proc", "/proc/self/comm");

	memset(path, 'x', sizeof(path));
	path[300] = '\0';
	check_stat("stat, long name", path);
	for (i = 0; i < PATH_MAX; i += 2)
		memcpy(path + i, "./", 2);
	path[sizeof(path) - 1] = '\0';
	check_stat("stat, long path", path);

	check_lstat("lstat, file", "regular");
	check_lstat("lstat, hard link", "hard");
	check_lstat("lstat, link", "link");
	check_lstat("lstat, dangling", "dangling");
	check_lstat("lstat, loop", "loop");
	check_lstat("lstat, no file", "missing");
	check_lstat("lstat, /proc", "/proc/self");

	read_only = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CALL("fstatat, bad pointer", NR_fstatat, AT_FDCWD, "regular", BAD_POINTER, 0);
	CALL("fstatat, no file, bad pointer", NR_fstatat, AT_FDCWD, "missing", BAD_POINTER, 0);
	CALL("fstatat, read-only memory", NR_fstatat, AT_FDCWD, "regular", read_only, 0);

	fd = open("regular", O_RDONLY);
	check_fstat("fstat, file", fd);
	CALL("fstat, bad pointer", NR_fstat, fd, BAD_POINTER, 0, 0);
	CALL("fstat, read-only memory", NR_fstat, fd, read_only, 0, 0);
	snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
	check_stat("stat, /proc/self/fd", path);

	dir = open("tree", O_RDONLY | O_DIRECTORY);
	check_fstat("fstat, directory", dir);
	i = open("link", O_PATH | O_NOFOLLOW);
	check_fstat("fstat, link itself", i);
	check_fstatat("fstatat, link itself", i, "", AT_EMPTY_PATH);
	close(i);
	check_fstat("fstat, bad descriptor", 999);
	check_fstat("fstat, negative descriptor", -1);
	if (pipe(fds) == 0) {
		check_fstat("fstat, pipe", fds[0]);
		check_fstatat("fstatat, pipe", fds[1], "", AT_EMPTY_PATH);
		close(fds[0]);
		close(fds[1]);
	}
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0) {
		check_fstat("fstat, socket", fds[0]);
		close(fds[0]);
		close(fds[1]);
	}

	/* With --ashmem-memfd, PRoot asks the driver for the size.  */
	i = open("/dev/ashmem", O_RDWR);
	if (i >= 0) {
		show("ashmem", ioctl(i, MY_ASHMEM_SET_SIZE, 12345));
		check_fstat("fstat, ashmem", i);
		check_fstatat("fstatat, ashmem", i, "", AT_EMPTY_PATH);
		check_fstat("fstat, file again", fd);
		close(i);
	}

	check_fstatat("fstatat, cwd", AT_FDCWD, "regular", 0);
	check_fstatat("fstatat, link", AT_FDCWD, "link", AT_SYMLINK_NOFOLLOW);
	check_fstatat("fstatat, no automount", AT_FDCWD, "link", AT_NO_AUTOMOUNT);
	check_fstatat("fstatat, directory", dir, "inner", 0);
	check_fstatat("fstatat, directory/..", dir, "../link", AT_SYMLINK_NOFOLLOW);
	check_fstatat("fstatat, descriptor", fd, "", AT_EMPTY_PATH);
	check_fstatat("fstatat, descriptor of a directory", dir, "", AT_EMPTY_PATH);
	check_fstatat("fstatat, empty path at cwd", AT_FDCWD, "", AT_EMPTY_PATH);
	check_fstatat("fstatat, unexpected empty path", fd, "", 0);
	check_fstatat("fstatat, no directory", fd, "inner", 0);
	check_fstatat("fstatat, bad descriptor", 999, "inner", 0);
	check_fstatat("fstatat, unused bad descriptor", 999, "/dev/null", 0);
	check_fstatat("fstatat, bad descriptor, empty path", 999, "", AT_EMPTY_PATH);
	check_fstatat("fstatat, bad flags", AT_FDCWD, "regular", 0x40000000);

	thread_fd = fd;
	if (clone(thread_with_descriptors, stack + sizeof(stack), CLONE_VM | CLONE_FS
			| CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM, NULL) >= 0) {
		while (!thread_done)
			usleep(1000);
		check_fstat("fstat, same descriptor", fd);
	}

	unlink("hard");
	unlink("regular");
	check_fstat("fstat, removed file", fd);
	check_fstatat("fstatat, removed file", fd, "", AT_EMPTY_PATH);
	check_stat("stat, removed file", "regular");
	close(fd);
	close(dir);

	chmod("closed", 0755);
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

int main(int argc, char *argv[])
{
	if (argc > 1 && strcmp(argv[1], "metadata") == 0) {
		metadata();
	}
	else {
		working_directory();
		links();
		heap();
		system_name();
	}

	return failed;
}
