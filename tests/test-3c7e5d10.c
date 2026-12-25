/* The tracer of a process it had attached was told only about the
 * syscalls that PRoot is interested in, and waited forever if this
 * process made other ones.
 *
 * And PTRACE_DETACH delivered the last signal of the process instead of
 * the one the tracer had chosen.
 *
 * Nothing here is specific to PRoot, Linux alone behaves this way.  */

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition);	\
		exit(EXIT_FAILURE);						\
	}									\
} while (0)

/* Long enough for another process to do what it has to.  */
#define DELAY 100000

static void attach(pid_t pid)
{
	int status;

	CHECK(ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0);
	CHECK(waitpid(pid, &status, __WALL) == pid);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
}

/* PRoot has no use for these syscalls, but the tracer has.  */
static void all_syscalls(void)
{
	const int nb_syscalls = 100;
	int nb_stops = 0;
	int status;
	int fds[2];
	pid_t pid;

	CHECK(pipe(fds) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		char byte;
		int i;

		if (read(fds[0], &byte, 1) != 1)
			_exit(1);
		for (i = 0; i < nb_syscalls; i++)
			syscall(SYS_getppid);
		_exit(3);
	}

	/* It is blocked in read(2).  */
	usleep(DELAY);
	attach(pid);
	CHECK(write(fds[1], "", 1) == 1);

	while (1) {
		CHECK(ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == 0);
		CHECK(waitpid(pid, &status, 0) == pid);
		if (!WIFSTOPPED(status))
			break;
		CHECK(WSTOPSIG(status) == SIGTRAP);
		nb_stops++;
	}
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 3);
	CHECK(nb_stops >= 2 * nb_syscalls);
}

/* The process may be anywhere when it is attached, eg. in a syscall that
 * PRoot has only half handled.  Each syscall still has to give the right
 * result, before and after it is detached.  */
static void anywhere(void)
{
	int i;

	for (i = 0; i < 50; i++) {
		volatile int *is_over;
		int status;
		pid_t pid;
		int j;

		is_over = mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
			MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		CHECK(is_over != MAP_FAILED);

		pid = fork();
		CHECK(pid >= 0);
		if (pid == 0) {
			char expected[4096];
			char path[4096];
			ssize_t size;

			size = readlink("/proc/self/exe", expected, sizeof(expected));
			if (size <= 0)
				_exit(1);

			while (!*is_over) {
				if (   readlink("/proc/self/exe", path, sizeof(path)) != size
				    || memcmp(path, expected, size) != 0)
					_exit(2);
				if (syscall(SYS_getppid) <= 0)
					_exit(3);
				if (chdir("/") < 0)
					_exit(4);
				if (getcwd(path, sizeof(path)) == NULL || strcmp(path, "/") != 0)
					_exit(5);
			}
			_exit(0);
		}

		usleep(1000 + i * 37);
		attach(pid);
		for (j = 0; j < 30; j++) {
			CHECK(ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == 0);
			CHECK(waitpid(pid, &status, 0) == pid);
			CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP);
		}
		CHECK(ptrace(PTRACE_DETACH, pid, NULL, NULL) == 0);

		usleep(1000);
		CHECK(waitpid(pid, &status, WNOHANG) == 0);
		*is_over = 1;
		CHECK(waitpid(pid, &status, 0) == pid && status == 0);
		CHECK(munmap((void *) is_over, sizeof(int)) == 0);
	}
}

static void detached(void)
{
	int status;
	pid_t pid;

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		while (1)
			pause();
	}
	usleep(DELAY);

	/* It doesn't get the SIGSTOP...  */
	attach(pid);
	CHECK(ptrace(PTRACE_DETACH, pid, NULL, NULL) == 0);
	usleep(DELAY);
	CHECK(waitpid(pid, &status, WNOHANG | WUNTRACED) == 0);

	/* ... nor a signal that the tracer doesn't pass on...  */
	attach(pid);
	CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
	CHECK(kill(pid, SIGUSR1) == 0);
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGUSR1);
	CHECK(ptrace(PTRACE_DETACH, pid, NULL, NULL) == 0);
	usleep(DELAY);
	CHECK(waitpid(pid, &status, WNOHANG | WUNTRACED) == 0);

	/* ... but the one that it sends.  */
	attach(pid);
	CHECK(ptrace(PTRACE_DETACH, pid, NULL, (void *) SIGUSR2) == 0);
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGUSR2);
}

/* Return the status of the case run by the process @pid, which is killed
 * if it is blocked.  All the cases together have 30 seconds.  */
static int wait_case(pid_t pid)
{
	static int i = 0;
	int status;

	for (; i < 300; i++) {
		pid_t result = waitpid(pid, &status, WNOHANG);

		CHECK(result >= 0);
		if (result == pid)
			return status;
		usleep(100000);
	}

	fprintf(stderr, "blocked\n");
	kill(-pid, SIGKILL);
	CHECK(waitpid(pid, &status, 0) == pid);
	return status;
}

int main(void)
{
	void (*const cases[])(void) = {
		all_syscalls, anywhere, detached,
	};
	const size_t nb_cases = sizeof(cases) / sizeof(cases[0]);
	int failed = 0;
	size_t i;

	/* One after the other, some keep PRoot busy.  */
	for (i = 0; i < nb_cases; i++) {
		int status;
		pid_t pid;

		pid = fork();
		CHECK(pid >= 0);
		if (pid == 0) {
			setpgid(0, 0);
			cases[i]();
			exit(EXIT_SUCCESS);
		}

		status = wait_case(pid);

		/* It may leave processes that never end.  */
		kill(-pid, SIGKILL);

		if (status != 0) {
			fprintf(stderr, "case %zu: status %#x\n", i, status);
			failed = 1;
		}
	}

	return failed;
}
