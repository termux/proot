/* Check what each syscall of the stat(2) family tells about a file:
 *
 *     link_count FILE COUNT
 *     link_count
 *
 * FILE -- "-" is the standard input -- has to be a regular file of the
 * current user that has COUNT links and contains 8 bytes.  What isn't as
 * expected is printed, and the exit status is 1 then.  Whether the kernel
 * takes NULL for an empty path is printed too, since it depends on its
 * version.
 *
 * Without arguments, check a file that was removed, whose name was given
 * to another one.  The current directory has to be empty and writable.
 */
#define _GNU_SOURCE
/* Some 32-bit compilers define it by default, "struct stat64" isn't the
 * one of the kernel then.  */
#undef _TIME_BITS
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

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

/* The one of the first syscalls of the 32-bit ABIs, the C libraries
 * don't use them anymore.  */
#if defined(SYS_fstat64) && defined(SYS_stat)
struct old_stat {
	unsigned long dev;
	unsigned long ino;
	unsigned short mode;
	unsigned short nlink;
	unsigned short uid;
	unsigned short gid;
	unsigned long rdev;
	unsigned long size;
	unsigned long others[10];
	unsigned long guard;
};
#endif

static unsigned long count;
static int failed;

static void check(const char *what, long result, const Stat *stats)
{
	if (result < 0) {
		printf("%s: %s\n", what, strerror(errno));
		failed = 1;
	}
	else if (   stats->st_nlink != count
		 || !S_ISREG(stats->st_mode)
		 || stats->st_size != 8
		 || stats->st_uid != getuid()) {
		printf("%s: %lu links, mode %o, size %ld, owner %ld\n", what,
			(unsigned long) stats->st_nlink, (unsigned int) stats->st_mode,
			(long) stats->st_size, (long) stats->st_uid);
		failed = 1;
	}
}

#define CHECK(what, number, ...) do {						\
	Stat stats;								\
	memset(&stats, 0, sizeof(stats));					\
	check(what, syscall(number, __VA_ARGS__), &stats);			\
} while (0)

static void check_descriptor(const char *what, int fd)
{
	Stat unused;

	printf("%s\n", what);

	/* Before Linux 3.6, it refuses the descriptors open with O_PATH.  */
	if (   (fcntl(fd, F_GETFL) & O_PATH) == 0
	    || syscall(NR_fstat, fd, &unused) == 0
	    || errno != EBADF)
		CHECK("fstat", NR_fstat, fd, &stats);
	CHECK("fstatat, empty path", NR_fstatat, fd, "", &stats, AT_EMPTY_PATH);
	CHECK("fstatat, empty path, nofollow", NR_fstatat, fd, "", &stats,
		AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW);
}

/* Make a file with 2 links, "a" and "b", return a descriptor.  */
static int make_file(void)
{
	int fd = open("a", O_CREAT | O_EXCL | O_RDWR, 0644);

	if (fd < 0 || write(fd, "content\n", 8) != 8 || link("a", "b") < 0) {
		perror("link_count");
		exit(EXIT_FAILURE);
	}
	return fd;
}

static int check_removed_file(void)
{
	int fd = make_file();

	count = 2;
	check_descriptor("new file", fd);

	unlink("b");
	count = 1;
	check_descriptor("one link less", fd);

	unlink("a");
	count = 0;
	check_descriptor("removed file", fd);

	/* The files of link2symlink are named after the first link and
	 * the number of links: this one goes through the same names.  */
	close(make_file());
	check_descriptor("removed file, same names", fd);
	unlink("b");
	check_descriptor("removed file, same names, one link less", fd);

	unlink("a");
	close(fd);
	return failed;
}

int main(int argc, char *argv[])
{
	const char *path = argv[1];
	Stat stats;
	int fd, fd2;

	if (argc == 1)
		return check_removed_file();
	if (argc != 3)
		return 2;
	count = strtoul(argv[2], NULL, 10);

	if (strcmp(path, "-") == 0) {
		check_descriptor("standard input", 0);
		return failed;
	}

	CHECK("fstatat", NR_fstatat, AT_FDCWD, path, &stats, 0);
	CHECK("fstatat, nofollow", NR_fstatat, AT_FDCWD, path, &stats, AT_SYMLINK_NOFOLLOW);
	CHECK("fstatat, useless AT_EMPTY_PATH", NR_fstatat, AT_FDCWD, path, &stats, AT_EMPTY_PATH);
#ifdef NR_stat
	CHECK("stat", NR_stat, path, &stats);
	CHECK("lstat", NR_lstat, path, &stats);
#endif

	fd = open(path, O_RDONLY);
	check_descriptor("O_RDONLY", fd);

	fd2 = dup(fd);
	check_descriptor("dup", fd2);
	close(fd2);

	fd2 = open(path, O_PATH);
	check_descriptor("O_PATH", fd2);
	close(fd2);

	fd2 = open(path, O_PATH | O_NOFOLLOW);
	check_descriptor("O_PATH | O_NOFOLLOW", fd2);
	close(fd2);

	/* Not without this flag.  */
	if (syscall(NR_fstatat, fd, "", &stats, 0) == 0 || errno != ENOENT) {
		printf("fstatat, unexpected empty path: not ENOENT\n");
		failed = 1;
	}

	/* Since Linux 6.11.  */
	if (syscall(NR_fstatat, fd, NULL, &stats, AT_EMPTY_PATH) == 0) {
		check("fstatat, NULL", 0, &stats);
		printf("NULL is an empty path\n");
	}

#if defined(SYS_fstat64) && defined(SYS_stat)
	{
		const char *names[3] = { "old stat", "old lstat", "old fstat" };
		int i;

		for (i = 0; i < 3; i++) {
			struct old_stat old;
			long result;

			memset(&old, 0, sizeof(old));
			old.guard = 0x12345678;
			result = (i == 0 ? syscall(SYS_stat, path, &old)
				: i == 1 ? syscall(SYS_lstat, path, &old)
				: syscall(SYS_fstat, fd, &old));

			/* They don't exist everywhere, and fail when the
			 * inode or the device don't fit.  */
			if (result < 0)
				continue;

			if (   old.nlink != count || !S_ISREG(old.mode)
			    || old.size != 8 || old.guard != 0x12345678) {
				printf("%s: %u links, mode %o, size %ld, guard %lx\n", names[i],
					old.nlink, old.mode, (long) old.size, old.guard);
				failed = 1;
			}
		}
	}
#endif

	close(fd);
	return failed;
}
