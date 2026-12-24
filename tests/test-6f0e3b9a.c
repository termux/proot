/* A tracer that waited for any of its children was told only about the
 * ones it traces, as long as there was one of them.  PRoot emulated the
 * whole wait4(-1) and knew nothing about the other children: their death
 * was never reported, and the tracer waited forever if its tracees had
 * nothing to report either.
 *
 * Nothing here is specific to PRoot, Linux alone behaves this way.  */

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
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
#define DELAY 200000

/* The tracee most cases need: it is stopped and its tracer knows it, so
 * it has nothing to report.  */
static pid_t tracee;

static pid_t new_tracee(void)
{
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
			_exit(1);
		raise(SIGSTOP);
		_exit(3);
	}
	return pid;
}

static void new_stopped_tracee(void)
{
	int status;

	tracee = new_tracee();
	CHECK(waitpid(tracee, &status, 0) == tracee);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
}

/* Create a child that isn't traced, it exits after @delay.  */
static pid_t new_child(useconds_t delay)
{
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (pid == 0) {
		usleep(delay);
		_exit(7);
	}
	return pid;
}

static int has_exited(int status, int expected)
{
	return WIFEXITED(status) && WEXITSTATUS(status) == expected;
}

/* The tracee is still there, and still traced.  */
static void check_tracee(void)
{
	int status;

	CHECK(waitpid(-1, &status, WNOHANG) == 0);
	CHECK(ptrace(PTRACE_CONT, tracee, NULL, NULL) == 0);
	CHECK(waitpid(-1, &status, 0) == tracee && has_exited(status, 3));
	CHECK(waitpid(-1, &status, 0) < 0 && errno == ECHILD);
}

static void dies_before(void)
{
	int status;
	pid_t pid;

	new_stopped_tracee();
	pid = new_child(0);
	usleep(DELAY);
	CHECK(waitpid(-1, &status, 0) == pid && has_exited(status, 7));
	check_tracee();
}

static void dies_meanwhile(void)
{
	int status;
	pid_t pid;

	new_stopped_tracee();
	pid = new_child(DELAY);
	CHECK(waitpid(-1, &status, __WALL) == pid && has_exited(status, 7));

	/* The status is optional.  */
	pid = new_child(DELAY);
	CHECK(waitpid(-1, NULL, 0) == pid);
	check_tracee();
}

/* Nothing but the death of the child ends the wait.  */
static void with_blocked_signal(void)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGCHLD);
	CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
	dies_meanwhile();
}

static void without_blocking(void)
{
	struct rusage usage;
	int status;
	pid_t pid;

	new_stopped_tracee();
	pid = new_child(DELAY);
	CHECK(waitpid(-1, &status, WNOHANG) == 0);
	usleep(2 * DELAY);
	memset(&usage, 0, sizeof(usage));
	CHECK(wait4(-1, &status, WNOHANG, &usage) == pid && has_exited(status, 7));
	CHECK(usage.ru_minflt != 0);
	check_tracee();
}

/* Both have something to report, none must be lost.  */
static void with_events(void)
{
	int nb_children = 0;
	int nb_stops = 0;
	int i;

	new_stopped_tracee();
	for (i = 0; i < 20; i++)
		new_child(i * 1000);

	/* The tracee reports its syscalls, then its exit.  */
	CHECK(ptrace(PTRACE_SYSCALL, tracee, NULL, NULL) == 0);
	while (1) {
		int status;
		pid_t pid = waitpid(-1, &status, 0);

		if (pid < 0)
			break;
		if (pid != tracee) {
			CHECK(has_exited(status, 7));
			nb_children++;
		}
		else if (WIFSTOPPED(status)) {
			CHECK(WSTOPSIG(status) == SIGTRAP);
			CHECK(ptrace(PTRACE_SYSCALL, tracee, NULL, NULL) == 0);
			nb_stops++;
		}
		else
			CHECK(has_exited(status, 3));
	}
	CHECK(errno == ECHILD);
	CHECK(nb_children == 20 && nb_stops != 0);
}

/* A tracee that really stops is reported once only: by PRoot, although
 * the kernel would do it too with this option.  */
static void tracee_stops(void)
{
	int status;

	new_stopped_tracee();
	CHECK(ptrace(PTRACE_CONT, tracee, NULL, (void *) SIGSTOP) == 0);
	CHECK(waitpid(-1, &status, WUNTRACED) == tracee);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
	usleep(DELAY);
	CHECK(waitpid(-1, &status, WUNTRACED | WNOHANG) == 0);

	CHECK(kill(tracee, SIGKILL) == 0);
	CHECK(waitpid(-1, &status, WUNTRACED) == tracee);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	CHECK(waitpid(-1, &status, 0) < 0 && errno == ECHILD);
}

static void handler(int signal)
{
	(void) signal;
}

/* The tracee isn't a child of its tracer, which may have no child at all:
 * the kernel alone would have nothing to wait for.  */
static void not_a_child(void)
{
	struct sigaction action;
	int status;
	int fds[2];
	pid_t pid;

	CHECK(pipe(fds) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		pid = fork();
		if (pid == 0) {
			/* Some systems allow this only for descendants.  */
			prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
			CHECK(write(fds[1], "", 1) == 1);
			while (1)
				pause();
		}
		CHECK(read(fds[0], &status, 1) == 1);
		CHECK(write(fds[1], &pid, sizeof(pid)) == sizeof(pid));
		_exit(0);
	}
	CHECK(waitpid(pid, &status, 0) == pid && has_exited(status, 0));
	CHECK(read(fds[0], &tracee, sizeof(tracee)) == sizeof(tracee));

	CHECK(ptrace(PTRACE_ATTACH, tracee, NULL, NULL) == 0);
	CHECK(waitpid(-1, &status, __WALL) == tracee && WIFSTOPPED(status));
	CHECK(waitpid(-1, &status, WNOHANG) == 0);
	CHECK(ptrace(PTRACE_CONT, tracee, NULL, NULL) == 0);

	/* The wait lasts, and signals interrupt it.  */
	memset(&action, 0, sizeof(action));
	action.sa_handler = handler;
	CHECK(sigaction(SIGALRM, &action, NULL) == 0);
	alarm(1);
	CHECK(waitpid(-1, &status, 0) < 0 && errno == EINTR);

	pid = new_child(DELAY);
	CHECK(waitpid(-1, &status, 0) == pid && has_exited(status, 7));

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		usleep(DELAY);
		kill(tracee, SIGUSR1);
		_exit(7);
	}
	CHECK(waitpid(pid, &status, 0) == pid && has_exited(status, 7));
	CHECK(waitpid(-1, &status, 0) == tracee);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGUSR1);

	CHECK(kill(tracee, SIGKILL) == 0);
	CHECK(waitpid(-1, &status, 0) == tracee);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	CHECK(waitpid(-1, &status, 0) < 0 && errno == ECHILD);
}

/* A signal interrupts the wait, whoever the tracer waits for.  */
static void interrupted(void)
{
	struct sigaction action;
	int status;
	pid_t pid;

	new_stopped_tracee();
	pid = new_child(1500000);

	memset(&action, 0, sizeof(action));
	action.sa_handler = handler;
	CHECK(sigaction(SIGALRM, &action, NULL) == 0);
	alarm(1);
	CHECK(waitpid(-1, &status, 0) < 0 && errno == EINTR);
	CHECK(waitpid(-1, &status, 0) == pid && has_exited(status, 7));
	check_tracee();
}

/* The kernel doesn't report the children of a process that ignores
 * SIGCHLD, but it does report its tracees.  */
static void with_ignored_signal(void)
{
	int status;
	pid_t pid;

	CHECK(signal(SIGCHLD, SIG_IGN) != SIG_ERR);
	new_stopped_tracee();
	new_child(DELAY);
	pid = new_tracee();
	CHECK(waitpid(-1, &status, 0) == pid && WIFSTOPPED(status));
	CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
	CHECK(waitpid(-1, &status, 0) == pid && has_exited(status, 3));
	usleep(2 * DELAY);
	check_tracee();
}

/* The kernel does report the children that send another signal when they
 * die, even if this one is ignored too.  It must be the only one.  */
static void with_other_signal(void)
{
	int status;
	int i;

	CHECK(signal(SIGCHLD, SIG_IGN) != SIG_ERR);
	CHECK(signal(SIGUSR1, SIG_IGN) != SIG_ERR);
	new_stopped_tracee();
	for (i = 0; i < 50; i++) {
		pid_t pid = syscall(SYS_clone, (long) SIGUSR1, 0L, 0L, 0L, 0L);

		CHECK(pid >= 0);
		if (pid == 0) {
			if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
				_exit(1);
			kill(syscall(SYS_getpid), SIGSTOP);
			_exit(5);
		}
		CHECK(waitpid(pid, &status, __WALL) == pid && WIFSTOPPED(status));
		CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
		CHECK(waitpid(-1, &status, __WALL) == pid && has_exited(status, 5));
		CHECK(waitpid(-1, &status, __WALL | WNOHANG) == 0);
	}
	check_tracee();
}

/* Return the status of the case run by the process @pid, which is killed
 * if it is blocked.  All the cases together have 10 seconds.  */
static int wait_case(pid_t pid)
{
	static int i = 0;
	int status;

	for (; i < 100; i++) {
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
		dies_before, dies_meanwhile, with_blocked_signal, without_blocking,
		with_events, tracee_stops, not_a_child, interrupted, with_ignored_signal,
		with_other_signal,
	};
	const size_t nb_cases = sizeof(cases) / sizeof(cases[0]);
	pid_t pids[sizeof(cases) / sizeof(cases[0])];
	int failed = 0;
	size_t i;

	/* All at once, most of the time is spent sleeping.  */
	for (i = 0; i < nb_cases; i++) {
		pids[i] = fork();
		CHECK(pids[i] >= 0);
		if (pids[i] == 0) {
			setpgid(0, 0);
			cases[i]();
			exit(EXIT_SUCCESS);
		}
	}

	for (i = 0; i < nb_cases; i++) {
		int status = wait_case(pids[i]);

		if (status != 0) {
			fprintf(stderr, "case %zu: status %#x\n", i, status);
			failed = 1;
		}
	}

	return failed;
}
