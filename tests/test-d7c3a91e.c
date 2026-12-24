/* PRoot holds a read end of each new pipe for a while, its "shadow", and
 * checks it from time to time: see pipe_shadow.c.  This takes the lock
 * of the pipe, that the kernel holds while splice(2) and sendfile(2)
 * wait for the file at the other end.  PRoot, thus all the tracees, was
 * then stuck until this wait was over: until something was typed when
 * cat(1) reads a terminal with splice(2), as the ones of GNU coreutils
 * since 9.11 and of uutils do, or with sendfile(2), as the one of BusyBox
 * does when it writes to a pipe.
 *
 * On the other hand, PRoot must not give up the shadow of a pipe because
 * of a splice(2) that can't be stuck: head(1) of uutils reads a pipe
 * this way when its output is /dev/null.  */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "line %d: %s failed: %s\n", __LINE__,		\
			#condition, strerror(errno));				\
		exit(EXIT_FAILURE);						\
	}									\
} while (0)

/* How long a child is blocked, in seconds.  */
#define BLOCKED 5

typedef enum { SPLICE_FROM, SPLICE_TO, SENDFILE_FROM } Operation;
static const char *const operations[] = { "splice from", "splice to", "sendfile from" };

static double elapsed(const struct timespec *since)
{
	struct timespec now;

	CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
	return (now.tv_sec - since->tv_sec) + (now.tv_nsec - since->tv_nsec) / 1e9;
}

static void sleep_ms(long ms)
{
	struct timespec delay = { ms / 1000, (ms % 1000) * 1000000 };

	while (nanosleep(&delay, &delay) < 0)
		CHECK(errno == EINTR);
}

/* Write to @fd until this would block.  */
static void fill(int fd)
{
	static const char data[4096];
	int flags = fcntl(fd, F_GETFL);

	CHECK(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
	while (write(fd, data, sizeof(data)) > 0)
		;
	CHECK(errno == EAGAIN);
	while (write(fd, data, 1) > 0)
		;
	CHECK(errno == EAGAIN && fcntl(fd, F_SETFL, flags) == 0);
}

/* A child blocks in @operation between a new pipe and @fd, the current
 * process has to go on meanwhile.  */
static void check_not_stuck(Operation operation, int fd, const char *name)
{
	struct timespec start;
	struct stat stats;
	double duration;
	int fds[2];
	pid_t pid;

	if (operation == SPLICE_TO)
		fill(fd);

	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	CHECK(pipe(fds) == 0);
	CHECK(write(fds[1], "x", 1) == 1);

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		/* This ends the wait, even if PRoot is stuck.  */
		alarm(BLOCKED);

		switch (operation) {
		case SPLICE_FROM:
			splice(fd, NULL, fds[1], NULL, 4096, 0);
			break;
		case SPLICE_TO:
			splice(fds[0], NULL, fd, NULL, 1, 0);
			break;
		case SENDFILE_FROM:
			/* Not supported before Linux 5.12.  */
			sendfile(fds[1], fd, NULL, 4096);
			break;
		}
		_exit(0);
	}

	/* PRoot checks the pipe several times during this delay, then
	 * it has to handle a syscall.  */
	sleep_ms(300);
	CHECK(stat("/", &stats) == 0);
	duration = elapsed(&start);

	kill(pid, SIGKILL);
	CHECK(waitpid(pid, NULL, 0) == pid);
	close(fds[0]);
	close(fds[1]);

	if (duration >= BLOCKED - 1) {
		fprintf(stderr, "stuck for %.1f s: %s %s\n", duration, operations[operation], name);
		exit(EXIT_FAILURE);
	}
}

typedef enum { READER_SPLICES_TO_NULL, READER_SPLICES_TO_PIPE,
	       READER_TRIES_SENDFILE, WRITER_SENDS_FILE } Usage;
static const char *const usages[] = {
	"the reader spliced to /dev/null", "the reader spliced to a pipe",
	"the reader tried sendfile", "the writer sends a file" };

/* The last reader of a new pipe is gone, writing to it still works as
 * long as PRoot holds the shadow.  */
static void check_shadow_kept(Usage usage)
{
	struct timespec start;
	int other_fds[2];
	int socket_fds[2];
	ssize_t written;
	int saved_errno;
	double duration;
	int file_fd;
	int null_fd;
	int fds[2];
	pid_t pid;

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, socket_fds) == 0);
	CHECK((null_fd = open("/dev/null", O_WRONLY)) >= 0);
	CHECK((file_fd = open("/proc/self/exe", O_RDONLY)) >= 0);
	CHECK(pipe(other_fds) == 0);
	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	CHECK(pipe(fds) == 0);
	CHECK(write(fds[1], "x\n", 2) == 2);

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		char data[2];
		ssize_t size;

		switch (usage) {
		case READER_SPLICES_TO_NULL:
			size = splice(fds[0], NULL, null_fd, NULL, 2, 0);
			break;
		case READER_SPLICES_TO_PIPE:
			size = splice(fds[0], NULL, other_fds[1], NULL, 2, 0);
			break;
		case READER_TRIES_SENDFILE:
			if (sendfile(socket_fds[0], fds[0], NULL, 2) != -1)
				_exit(EXIT_FAILURE);
			/* fall through */
		default:
			size = read(fds[0], data, 2);
			break;
		}
		_exit(size == 2 ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	int status;
	CHECK(close(fds[0]) == 0);
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
	sleep_ms(100);

	if (usage == WRITER_SENDS_FILE)
		written = sendfile(fds[1], file_fd, NULL, 2);
	else
		written = write(fds[1], "y\n", 2);
	saved_errno = errno;
	duration = elapsed(&start);

	close(fds[1]);
	close(other_fds[0]);
	close(other_fds[1]);
	close(socket_fds[0]);
	close(socket_fds[1]);
	close(null_fd);
	close(file_fd);

	/* A shadow lasts 1 second, this computer may be slower.  */
	if (written != 2 && duration < 0.9) {
		fprintf(stderr, "write after the reader exited: %s: %s\n",
			usages[usage], strerror(saved_errno));
		exit(EXIT_FAILURE);
	}
}

/* Some old kernels refuse it, the 3.1 one of an Android tablet for
 * instance.  */
static bool is_sendfile_to_pipe_supported(void)
{
	bool is_supported;
	int file_fd;
	int fds[2];

	CHECK((file_fd = open("/proc/self/exe", O_RDONLY)) >= 0);
	CHECK(pipe(fds) == 0);
	is_supported = (sendfile(fds[1], file_fd, NULL, 2) == 2 || errno != EINVAL);
	close(fds[0]);
	close(fds[1]);
	close(file_fd);
	return is_supported;
}

int main(void)
{
	struct termios termios;
	const char *name;
	int fds[2];
	int master;
	int slave;

	CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	check_not_stuck(SPLICE_FROM, fds[0], "a socket");
	check_not_stuck(SENDFILE_FROM, fds[0], "a socket");
	check_not_stuck(SPLICE_TO, fds[0], "a socket");

	master = posix_openpt(O_RDWR | O_NOCTTY);
	if (   master >= 0
	    && grantpt(master) == 0
	    && unlockpt(master) == 0
	    && (name = ptsname(master)) != NULL
	    && (slave = open(name, O_RDWR | O_NOCTTY)) >= 0) {
		/* A raw terminal, so that nothing but the lack of data
		 * or of room makes the kernel wait.  */
		CHECK(tcgetattr(slave, &termios) == 0);
		cfmakeraw(&termios);
		CHECK(tcsetattr(slave, TCSANOW, &termios) == 0);

		check_not_stuck(SPLICE_FROM, slave, "a terminal");
		check_not_stuck(SENDFILE_FROM, slave, "a terminal");
		check_not_stuck(SPLICE_TO, slave, "a terminal");
	}

	check_shadow_kept(READER_SPLICES_TO_NULL);
	check_shadow_kept(READER_SPLICES_TO_PIPE);
	check_shadow_kept(READER_TRIES_SENDFILE);
	if (is_sendfile_to_pipe_supported())
		check_shadow_kept(WRITER_SENDS_FILE);

	exit(EXIT_SUCCESS);
}
