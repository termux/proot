/* Check the syscalls PRoot has to run again on the kernels that interrupt
 * them for no reason: clone(2), wait4(2), splice(2) and sendfile(2), see
 * "src/syscall/rerun.c".
 * The first argument is a file that exists only if PRoot translates its
 * path.  */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_clone3
#define SYS_clone3 435
#endif

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "%s, line %d: %s failed (%s)\n",		\
			__func__, __LINE__, #condition, strerror(errno));	\
		_exit(EXIT_FAILURE);						\
	}									\
} while (0)

static const char *translated_path;
static volatile sig_atomic_t nb_signals;

static void count_signal(int signum)
{
	(void) signum;
	nb_signals++;
}

/* The syscalls of a handler come between the two attempts of the one that
 * was interrupted.  */
static void check_translation(int signum)
{
	int saved_errno = errno;

	CHECK(access(translated_path, F_OK) == 0);
	count_signal(signum);
	errno = saved_errno;
}

static void handle_alarm(void (*handler)(int), int flags, long first, long interval)
{
	struct itimerval timer = { .it_value.tv_usec = first, .it_interval.tv_usec = interval };
	struct sigaction action = { .sa_handler = handler, .sa_flags = flags };

	nb_signals = 0;
	CHECK(sigaction(SIGALRM, &action, NULL) == 0);
	CHECK(setitimer(ITIMER_REAL, &timer, NULL) == 0);
}

static void check_exit(pid_t pid, int expected)
{
	int status;

	CHECK(pid > 0);
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == expected);
}

static void check_fork(int nb)
{
	int i;

	for (i = 0; i < nb; i++) {
		pid_t pid = fork();
		if (pid == 0)
			_exit(i & 63);
		check_exit(pid, i & 63);

		pid = vfork();
		if (pid == 0)
			_exit(i & 63);
		check_exit(pid, i & 63);
	}
}

static void *increment(void *value)
{
	(*(int *) value)++;
	return value;
}

static void check_threads(void)
{
	pthread_t threads[4];
	int values[4] = { 0 };
	int i, j;

	for (i = 0; i < 10; i++) {
		for (j = 0; j < 4; j++)
			CHECK(pthread_create(&threads[j], NULL, increment, &values[j]) == 0);
		for (j = 0; j < 4; j++) {
			CHECK(pthread_join(threads[j], NULL) == 0);
			CHECK(values[j] == i + 1);
		}
	}
}

/* The kernel preserves all the registers but the one of the result.  */
#if defined(__aarch64__)
static long clone_and_check(void)
{
	register long x0 asm("x0") = SIGCHLD;
	register long x1 asm("x1") = 0;
	register long x2 asm("x2") = 0x2222222222222222;
	register long x3 asm("x3") = 0x3333333333333333;
	register long x4 asm("x4") = 0x4444444444444444;
	register long x5 asm("x5") = 0x5555555555555555;
	register long x8 asm("x8") = SYS_clone;

	asm volatile ("svc #0"
		: "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3), "+r" (x4), "+r" (x5), "+r" (x8)
		: /* no other input */
		: "memory", "cc");

	if (   x1 != 0
	    || x2 != 0x2222222222222222 || x3 != 0x3333333333333333
	    || x4 != 0x4444444444444444 || x5 != 0x5555555555555555
	    || x8 != SYS_clone)
		_exit(EXIT_FAILURE);

	return x0;
}
#else
static long clone_and_check(void)
{
	pid_t pid = fork();
	return (pid < 0 ? -errno : pid);
}
#endif

static void check_registers(void)
{
	int i;

	for (i = 0; i < 10; i++) {
		pid_t pid = clone_and_check();
		if (pid == 0)
			_exit(0);
		check_exit(pid, 0);
	}
}

/* Nothing tells PRoot that a syscall it doesn't see has failed, and it
 * must not miss the next one.  */
static void check_failure(void)
{
	const struct rlimit limit = { 1, 1 };
	pid_t pid;
	int i;

	/* This limit doesn't apply to root.  */
	if (geteuid() == 0)
		return;

	pid = fork();
	if (pid == 0) {
		CHECK(setrlimit(RLIMIT_NPROC, &limit) == 0);
		for (i = 0; i < 5; i++) {
			CHECK(clone_and_check() == -EAGAIN);
			CHECK(access(translated_path, F_OK) == 0);
		}
		CHECK(clone_and_check() == -EAGAIN);
		_exit(0);
	}
	check_exit(pid, 0);
	check_fork(1);
}

static void check_clone3(void)
{
	unsigned long long args[8] = { 0 };
	long pid;

	args[4] = SIGCHLD;
	pid = syscall(SYS_clone3, args, sizeof(args));
	if (pid == 0)
		_exit(3);
	if (pid > 0)
		check_exit(pid, 3);
	else
		CHECK(errno == ENOSYS || errno == EPERM);
}

/* A signal interrupts wait4(2) for good only if its handler was installed
 * without SA_RESTART.  */
static void check_signals(void)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		usleep(600000);
		_exit(5);
	}
	CHECK(pid > 0);

	handle_alarm(count_signal, 0, 100000, 0);
	CHECK(waitpid(pid, &status, 0) == -1 && errno == EINTR);
	CHECK(nb_signals == 1);

	handle_alarm(check_translation, SA_RESTART, 100000, 0);
	check_exit(pid, 5);
	CHECK(nb_signals == 1);

	/* Signals that come at any time, in clone(2) too.  */
	handle_alarm(count_signal, SA_RESTART, 3000, 3000);
	check_fork(20);
	handle_alarm(check_translation, SA_RESTART, 5000, 5000);
	check_fork(20);
	CHECK(access(translated_path, F_OK) == 0);
	handle_alarm(count_signal, SA_RESTART, 0, 0);
}

/* The data come from another process, sometimes after these syscalls have
 * started to wait for them, and signals come at any time.  */
static void check_pipes(void)
{
	struct utsname utsname;
	char buffer[16];
	ssize_t size;
	int input[2];
	int output[2];
	pid_t pid;
	int file;
	int i;

	file = open(translated_path, O_RDWR | O_TRUNC);
	CHECK(file >= 0);
	CHECK(write(file, "sendfile", 8) == 8);

	handle_alarm(check_translation, SA_RESTART, 5000, 5000);
	for (i = 0; i < 10; i++) {
		CHECK(pipe(input) == 0 && pipe(output) == 0);

		pid = fork();
		if (pid == 0) {
			usleep((i % 2) * 20000);
			_exit(write(input[1], "splice", 6) == 6 ? 0 : 1);
		}
		CHECK(pid > 0);
		CHECK(close(input[1]) == 0);

		CHECK(splice(input[0], NULL, output[1], NULL, 100, 0) == 6);
		CHECK(read(output[0], buffer, sizeof(buffer)) == 6);
		CHECK(memcmp(buffer, "splice", 6) == 0);
		CHECK(splice(input[0], NULL, output[1], NULL, 100, 0) == 0);

		CHECK(lseek(file, 0, SEEK_SET) == 0);
		size = sendfile(output[1], file, NULL, 100);
		if (size >= 0) {
			CHECK(size == 8);
			CHECK(read(output[0], buffer, sizeof(buffer)) == 8);
			CHECK(memcmp(buffer, "sendfile", 8) == 0);
			CHECK(sendfile(output[1], file, NULL, 100) == 0);
		}
		else {
			/* Some old kernels refuse this, Linux 3.1 of the
			 * Nexus 7 for instance, even without PRoot.  */
			int error = errno;
			CHECK(uname(&utsname) == 0);
			errno = error;
			CHECK(errno == EINVAL && atoi(utsname.release) < 4);
		}

		check_exit(pid, 0);
		close(input[0]);
		close(output[0]);
		close(output[1]);
	}
	handle_alarm(count_signal, SA_RESTART, 0, 0);
	close(file);
}

/* Create children until @fd is closed at its other end, with a signal every
 * @interval microseconds whose handler makes syscalls.  */
static void create_children(int fd, long interval)
{
	struct pollfd pollfd = { .fd = fd };

	handle_alarm(check_translation, SA_RESTART, interval, interval);
	while (poll(&pollfd, 1, 0) <= 0) {
		pid_t pid = fork();
		if (pid == 0)
			_exit(4);
		check_exit(pid, 4);
	}
	_exit(0);
}

/* Kill processes while they create children: nothing must be left of them,
 * even the children nobody knows about yet, and this must not disturb the
 * other processes.  */
static void check_kills(void)
{
	pid_t victims[4];
	pid_t bystander;
	int alive[2];
	int stop[2];
	char byte;
	int i, j;

	CHECK(pipe(stop) == 0);
	bystander = fork();
	if (bystander == 0) {
		close(stop[1]);
		create_children(stop[0], 5000);
	}
	CHECK(bystander > 0);

	for (i = 0; i < 25; i++) {
		CHECK(pipe(alive) == 0);
		for (j = 0; j < 4; j++) {
			victims[j] = fork();
			if (victims[j] == 0) {
				close(alive[0]);
				create_children(stop[0], 500 + i * 100);
			}
			CHECK(victims[j] > 0);
		}
		CHECK(close(alive[1]) == 0);

		usleep(2000 + (i * 997) % 9000);
		for (j = 0; j < 4; j++) {
			CHECK(kill(victims[j], SIGKILL) == 0);
			CHECK(waitpid(victims[j], NULL, 0) == victims[j]);
		}

		/* This is the end of this pipe once all the processes that
		 * inherited it are dead.  */
		CHECK(read(alive[0], &byte, 1) == 0);
		close(alive[0]);
	}

	close(stop[1]);
	check_exit(bystander, 0);
	close(stop[0]);
}

/* The parent waits already when its child asks to be traced: PRoot has to
 * answer this wait from now on.  */
static void check_late_ptracee(pid_t waited)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		usleep(200000);
		CHECK(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
		raise(SIGSTOP);
		_exit(6);
	}
	CHECK(pid > 0);

	CHECK(waitpid(waited == 0 ? pid : waited, &status, 0) == pid);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
	CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
	check_exit(pid, 6);
}

int main(int argc, char *argv[])
{
	CHECK(argc == 2);
	translated_path = argv[1];
	CHECK(access(translated_path, F_OK) == 0);

	check_fork(20);
	check_threads();
	check_registers();
	check_failure();
	check_clone3();
	check_signals();
	check_pipes();
	check_kills();
	check_late_ptracee(0);
	check_late_ptracee(-1);
	check_fork(1);

	puts("ok");
	return EXIT_SUCCESS;
}
