/* PTRACE_ATTACH had several flaws under PRoot:
 *
 * - The tracer was told only about the syscalls that PRoot is interested
 *   in, and waited forever if the process it attached made other ones.
 *
 * - The SIGSTOP was sent to the whole process instead of the thread, so
 *   threads that were attached at once didn't all get one.
 *
 * - PRoot aborted if a process was attached while it was being created.
 *
 * And PTRACE_DETACH delivered the last signal of the process instead of
 * the one the tracer had chosen.
 *
 * Nothing here is specific to PRoot, Linux alone behaves this way.  */

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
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

	for (i = 0; i < 100; i++) {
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

		/* Or it hasn't even started.  */
		if (i % 2 == 0)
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

#define NB_THREADS 8
static int tid_pipe[2];

static void *report_tid(void *unused)
{
	pid_t tid = syscall(SYS_gettid);

	(void) unused;
	CHECK(write(tid_pipe[1], &tid, sizeof(tid)) == sizeof(tid));
	while (1)
		pause();
	return NULL;
}

/* Each thread stops, once.  */
static void all_threads(void)
{
	int i;

	for (i = 0; i < 20; i++) {
		pid_t tids[NB_THREADS];
		int status;
		pid_t pid;
		int j;

		CHECK(pipe(tid_pipe) == 0);
		pid = fork();
		CHECK(pid >= 0);
		if (pid == 0) {
			pthread_t thread;

			for (j = 1; j < NB_THREADS; j++)
				CHECK(pthread_create(&thread, NULL, report_tid, NULL) == 0);
			report_tid(NULL);
		}

		for (j = 0; j < NB_THREADS; j++)
			CHECK(read(tid_pipe[0], &tids[j], sizeof(pid_t)) == sizeof(pid_t));
		for (j = 0; j < NB_THREADS; j++)
			CHECK(ptrace(PTRACE_ATTACH, tids[j], NULL, NULL) == 0);
		for (j = 0; j < NB_THREADS; j++) {
			CHECK(waitpid(tids[j], &status, __WALL) == tids[j]);
			CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
			CHECK(ptrace(PTRACE_CONT, tids[j], NULL, NULL) == 0);
		}
		usleep(1000);
		CHECK(waitpid(-1, &status, __WALL | WNOHANG) == 0);

		CHECK(kill(pid, SIGKILL) == 0);
		while (waitpid(-1, &status, __WALL) > 0)
			;
		CHECK(close(tid_pipe[0]) == 0 && close(tid_pipe[1]) == 0);
	}
}

static void *do_nothing(void *unused)
{
	return unused;
}

/* Attach the threads of a process while it creates them, some before they
 * did anything.  */
static void new_threads(void)
{
	const time_t end = time(NULL) + 2;
	char path[64];
	int status;
	pid_t pid;

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		while (1) {
			pthread_t threads[4];
			int i;

			for (i = 0; i < 4; i++)
				CHECK(pthread_create(&threads[i], NULL, do_nothing, NULL) == 0);
			for (i = 0; i < 4; i++)
				CHECK(pthread_join(threads[i], NULL) == 0);
		}
	}
	snprintf(path, sizeof(path), "/proc/%d/task", pid);

	while (time(NULL) < end) {
		struct dirent *entry;
		DIR *directory;

		directory = opendir(path);
		CHECK(directory != NULL);
		while ((entry = readdir(directory)) != NULL) {
			pid_t tid = atoi(entry->d_name);
			int i;

			/* The next ones have likely the next PIDs.  */
			for (i = 0; tid > pid && i < 6; i++, tid++) {
				if (   syscall(SYS_tgkill, pid, tid, 0) < 0
				    || ptrace(PTRACE_ATTACH, tid, NULL, NULL) < 0)
					continue;

				/* It may not be stopped yet, then this fails.  */
				if (i % 2 == 0)
					(void) ptrace(PTRACE_CONT, tid, NULL, NULL);

				if (waitpid(tid, &status, __WALL) == tid && WIFSTOPPED(status))
					(void) ptrace(PTRACE_DETACH, tid, NULL, NULL);
			}
		}
		CHECK(closedir(directory) == 0);
	}

	CHECK(waitpid(pid, &status, WNOHANG) == 0);
	CHECK(kill(pid, SIGKILL) == 0);
	CHECK(waitpid(pid, &status, 0) == pid);
}

/* The process is itself a tracer that waits most of the time.  Since it
 * blocks SIGCHLD, PRoot sends it a SIGSTOP of its own to end each wait:
 * there must be neither less nor more stops because of these.  */
static void waiting_tracer(void)
{
	const time_t end = time(NULL) + 2;
	int status;
	pid_t pid;

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		sigset_t set;

		sigemptyset(&set);
		sigaddset(&set, SIGCHLD);
		CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);

		pid = fork();
		CHECK(pid >= 0);
		if (pid == 0) {
			if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
				_exit(1);
			while (1) {
				raise(SIGUSR1);
				usleep(100);
			}
		}

		while (1) {
			CHECK(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status));
			CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
		}
	}

	while (time(NULL) < end) {
		attach(pid);
		CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
		usleep(300);
		CHECK(waitpid(pid, &status, WNOHANG) == 0);

		CHECK(kill(pid, SIGUSR1) == 0);
		CHECK(waitpid(pid, &status, 0) == pid);
		CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGUSR1);
		CHECK(ptrace(PTRACE_DETACH, pid, NULL, NULL) == 0);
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
		all_syscalls, anywhere, all_threads, new_threads, waiting_tracer,
		detached,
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
