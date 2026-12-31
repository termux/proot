/* PRoot resolves the symlinks of a path itself, one component after the
 * other, while the other processes go on.  When one of them replaced a
 * regular file with a symlink just after PRoot had looked at it, PRoot
 * failed an assertion and killed all its tracees.  When a symlink was
 * replaced with a regular file at that time, the syscall failed with
 * EINVAL, and when it was removed, with ENOENT, even with O_CREAT.
 *
 * "name" always exists, it's either a symlink or a regular file, and
 * rename(2) switches from one to the other atomically: a path that leads
 * through it can always be opened.  This includes openat2(2) with
 * RESOLVE_IN_ROOT, whose path PRoot resolves in the given directory.
 * "volatile" is either a symlink or doesn't exist: open(2) with O_CREAT
 * always finds or makes a file there.  */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_openat2
#define SYS_openat2 437
#endif

#ifndef RESOLVE_IN_ROOT
#define RESOLVE_IN_ROOT 0x10
#endif

#define DURATION 3

static void replace_forever(void)
{
	while (1) {
		int fd;

		if (symlink("file", "new") < 0 || rename("new", "name") < 0)
			_exit(EXIT_FAILURE);

		fd = open("new", O_CREAT | O_EXCL | O_WRONLY, 0600);
		if (fd < 0 || close(fd) < 0 || rename("new", "name") < 0)
			_exit(EXIT_FAILURE);
	}
}

static void remove_forever(void)
{
	while (1) {
		/* The process that opens it may have made this file.  */
		if (   (symlink("file", "volatile") < 0 && errno != EEXIST)
		    || unlink("volatile") < 0)
			_exit(EXIT_FAILURE);
	}
}

/* Open @path as if the directory @dir_fd were the root directory.  */
static int open_in_root(int dir_fd, const char *path)
{
	struct { uint64_t flags, mode, resolve; } how = {
		.flags = O_RDONLY,
		.resolve = RESOLVE_IN_ROOT,
	};

	return syscall(SYS_openat2, dir_fd, path, &how, sizeof(how));
}

int main(void)
{
	const char *tmp = getenv("TMPDIR");
	char directory[PATH_MAX];
	int status = EXIT_SUCCESS;
	time_t end;
	int dir_fd;
	pid_t pids[2];
	int fd;
	int i;

	/* TMPDIR is a host path, it may not exist in the guest rootfs.  */
	if (tmp == NULL || access(tmp, W_OK) < 0)
		tmp = "/tmp";
	snprintf(directory, sizeof(directory), "%s/test-5fa0b2c8-XXXXXX", tmp);
	if (mkdtemp(directory) == NULL || chdir(directory) < 0)
		return 125;

	fd = open("file", O_CREAT | O_WRONLY, 0600);
	if (   fd < 0 || close(fd) < 0
	    || symlink("file", "name") < 0
	    || symlink("name", "link") < 0)
		return 125;

	dir_fd = open(".", O_RDONLY | O_DIRECTORY);
	if (dir_fd < 0)
		return 125;

	pids[0] = fork();
	if (pids[0] == 0)
		replace_forever();

	pids[1] = fork();
	if (pids[1] == 0)
		remove_forever();

	end = time(NULL) + DURATION;
	while (status == EXIT_SUCCESS && time(NULL) < end) {
		fd = open("link", O_RDONLY);
		if (fd < 0) {
			fprintf(stderr, "open: %s\n", strerror(errno));
			status = EXIT_FAILURE;
		}
		else
			close(fd);

		/* It requires Linux >= 5.6.  */
		fd = open_in_root(dir_fd, "/link");
		if (fd < 0 && errno != ENOSYS) {
			fprintf(stderr, "openat2: %s\n", strerror(errno));
			status = EXIT_FAILURE;
		}
		else if (fd >= 0)
			close(fd);

		fd = open("volatile", O_CREAT | O_WRONLY, 0600);
		if (fd < 0) {
			fprintf(stderr, "open(O_CREAT): %s\n", strerror(errno));
			status = EXIT_FAILURE;
		}
		else
			close(fd);
	}

	for (i = 0; i < 2; i++) {
		if (pids[i] < 0 || waitpid(pids[i], NULL, WNOHANG) != 0) {
			status = EXIT_FAILURE;
			continue;
		}
		kill(pids[i], SIGKILL);
		waitpid(pids[i], NULL, 0);
	}

	unlink("new");
	unlink("name");
	unlink("volatile");
	unlink("link");
	unlink("file");
	if (chdir("/") < 0 || rmdir(directory) < 0)
		status = EXIT_FAILURE;

	return status;
}
