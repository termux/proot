/* With -0, PRoot relaxes the permissions of read-only files for the
 * syscalls that need it.  Check that this has no lasting effect, and that
 * several processes can rely on it at once.  Prints "ok" on success.  */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void fail(const char *what)
{
	printf("%s: %s\n", what, strerror(errno));
	exit(1);
}

static void make_file(const char *path, mode_t mode)
{
	int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);

	if (fd < 0 || fchmod(fd, mode) < 0)
		fail(path);
	close(fd);
}

static void check_mode(const char *when, const char *path, mode_t expected)
{
	struct stat statl;

	if (stat(path, &statl) < 0)
		fail(path);

	if ((statl.st_mode & 07777) != expected) {
		printf("%s: mode of %s is %o instead of %o\n", when, path,
			statl.st_mode & 07777, expected);
		exit(1);
	}
}

/* Open @path for writing in a child, that stays idle until its standard
 * input @fd is closed: PRoot isn't told about read(2).  */
static pid_t start_idle_writer(const char *path, int flags, int *fd)
{
	int done[2], ready[2];
	pid_t pid;
	char c;

	if (pipe(done) < 0 || pipe(ready) < 0)
		fail("pipe");

	pid = fork();
	if (pid < 0)
		fail("fork");

	if (pid == 0) {
		close(done[1]);
		c = (open(path, flags | O_WRONLY, 0644) < 0);
		if (write(ready[1], &c, 1) != 1 || read(done[0], &c, 1) != 0)
			_exit(1);
		(void) access("/", F_OK);
		_exit(0);
	}

	close(done[0]);
	close(ready[1]);
	if (read(ready[0], &c, 1) != 1 || c != 0) {
		errno = EACCES;
		fail(path);
	}
	close(ready[0]);

	*fd = done[1];
	return pid;
}

static void stop_idle_writer(pid_t pid, int fd)
{
	close(fd);
	waitpid(pid, NULL, 0);
}

/* The mode given to a file isn't lost, even if another process has used
 * this file before and does something else after.  */
static void test_chmod(void)
{
	static const mode_t modes[] = { 0755, 0711, 0500 };
	char old_name[32], new_name[32], file[64];
	size_t i;
	int step;

	for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
		for (step = 0; step < 4; step++) {
			pid_t pid;
			int fd, dir;

			sprintf(old_name, "old%zu.%d", i, step);
			sprintf(new_name, "new%zu.%d", i, step);
			sprintf(file, "%s/file", old_name);

			if (mkdir(old_name, 0700) < 0 || chmod(old_name, 0555) < 0)
				fail(old_name);

			pid = start_idle_writer(file, O_CREAT, &fd);

			if (step == 0 && chmod(old_name, modes[i]) < 0)
				fail("chmod");
			if (step == 1) {
				dir = open(old_name, O_RDONLY);
				if (dir < 0 || fchmod(dir, modes[i]) < 0)
					fail("fchmod");
				close(dir);
			}
			if (step == 2 && fchmodat(AT_FDCWD, old_name, modes[i], 0) < 0)
				fail("fchmodat");
			if (rename(old_name, new_name) < 0)
				fail("rename");
			if (step == 3 && chmod(new_name, modes[i]) < 0)
				fail("chmod after rename");

			stop_idle_writer(pid, fd);
			check_mode("chmod", new_name, modes[i]);
		}
	}
}

/* Others don't see a file with a wrong mode for as long as the process
 * that uses it is idle.  */
static void test_idle(void)
{
	pid_t pid;
	int fd;

	make_file("idle", 0444);
	pid = start_idle_writer("idle", 0, &fd);
	check_mode("idle", "idle", 0444);
	stop_idle_writer(pid, fd);
	check_mode("idle", "idle", 0444);
}

/* Several processes can write to the same read-only directory.  */
static void test_parallel(void)
{
	int failed = 0;
	int i, j;

	if (mkdir("parallel", 0700) < 0 || chmod("parallel", 0555) < 0)
		fail("parallel");

	for (i = 0; i < 4; i++) {
		pid_t pid = fork();
		if (pid < 0)
			fail("fork");
		if (pid != 0)
			continue;

		for (j = 0; j < 300; j++) {
			char path[64];
			int fd;

			sprintf(path, "parallel/%d.%d", i, j);
			fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
			if (fd < 0)
				_exit(1);
			close(fd);
		}
		_exit(0);
	}

	for (i = 0; i < 4; i++) {
		int status;

		if (wait(&status) < 0)
			fail("wait");
		failed += (status != 0);
	}

	if (failed != 0) {
		printf("%d processes out of 4 couldn't write to a read-only directory\n", failed);
		exit(1);
	}
	check_mode("parallel", "parallel", 0555);
}

/* A file that is only read isn't modified in any way.  */
static void test_read(void)
{
	const struct timespec delay = { .tv_nsec = 20 * 1000 * 1000 };
	struct stat before, after;
	int fd;

	if (mkdir("read", 0700) < 0)
		fail("read");
	make_file("read/file", 0444);
	if (chmod("read", 0555) < 0 || stat("read/file", &before) < 0)
		fail("read");

	/* The kernel's timestamps aren't precise.  */
	nanosleep(&delay, NULL);

	fd = open("read/file", O_RDONLY);
	if (fd < 0 || access("read/file", R_OK) < 0)
		fail("read/file");
	close(fd);

	if (stat("read/file", &after) < 0)
		fail("read/file");
	if (   before.st_ctim.tv_sec != after.st_ctim.tv_sec
	    || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
		puts("the inode of a file was modified while it was only read");
		exit(1);
	}
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);

	test_chmod();
	test_idle();
	test_parallel();
	test_read();

	puts("ok");
	return 0;
}
