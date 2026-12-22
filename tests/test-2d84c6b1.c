/* PRoot remembers the death of a tracee until its tracer waits for it.
 * When the tracer is also its parent, the kernel can report this death
 * without PRoot: what PRoot remembered was then handed over to the next
 * wait for any process, which PRoot let the kernel make.  The kernel had
 * nothing left to report, and only PRoot knew about the other tracees:
 * the tracer was blocked forever.  strace(1) could hang like this right
 * at its start, after the checks it makes with a tracee of its own.
 *
 * Conversely, the death of a tracee that isn't a child of its tracer is
 * only known by PRoot, which didn't look for it when the tracer waited
 * for its PID.  The same goes for a tracee whose tracer ignores SIGCHLD:
 * the kernel forgets it once PRoot knows that it is dead, but PRoot let
 * the kernel report this death.  */

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

/* Wait until @pid is dead for its parent, PRoot knows it since then.
 * Under PRoot, it is gone if its parent ignores SIGCHLD.  */
static void wait_death(pid_t pid)
{
	siginfo_t info;

	CHECK(waitid(P_PID, pid, &info, WEXITED | WNOWAIT) == 0 || errno == ECHILD);
}

/* Create a tracee that sends @signal to its parent when it dies.  Its PID
 * is read from the kernel, the C library may remember the one of its
 * parent.  */
static pid_t new_tracee_with(int signal)
{
	pid_t pid = syscall(SYS_clone, (long) signal, 0L, 0L, 0L, 0L);

	CHECK(pid >= 0);
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
			_exit(1);
		kill(syscall(SYS_getpid), SIGSTOP);
		_exit(0);
	}
	return pid;
}

static pid_t new_tracee(void)
{
	return new_tracee_with(SIGCHLD);
}

static void wait_stop(pid_t pid)
{
	int status;

	CHECK(waitpid(pid, &status, __WALL) == pid && WIFSTOPPED(status));
}

static void kill_tracee(pid_t pid)
{
	CHECK(kill(pid, SIGKILL) == 0);
	wait_death(pid);
}

static pid_t new_dead_tracee(void)
{
	pid_t pid = new_tracee();

	wait_stop(pid);
	kill_tracee(pid);
	return pid;
}

static int is_killed(int status)
{
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
}

static void check_no_child(void)
{
	int status;

	CHECK(waitpid(-1, &status, __WALL) < 0 && errno == ECHILD);
}

/* The wait that never ended.  The next tracee has to be stopped already:
 * the SIGCHLD sent for this stop interrupted the wait otherwise, and
 * PRoot handled it properly once it was restarted.  */
static void check_next_tracee(void)
{
	pid_t pid = new_tracee();
	int status;

	usleep(200000);
	CHECK(waitpid(-1, &status, __WALL) == pid);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
	CHECK(kill(pid, SIGKILL) == 0);
}

static void with_pid(void)
{
	pid_t pid = new_dead_tracee();
	int status;

	CHECK(waitpid(pid, &status, 0) == pid && is_killed(status));
	check_next_tracee();
}

static void with_group(void)
{
	pid_t pid = new_dead_tracee();
	int status;

	CHECK(waitpid(0, &status, 0) == pid && is_killed(status));
	check_next_tracee();
}

static void with_waitid(void)
{
	pid_t pid = new_dead_tracee();
	siginfo_t info;

	CHECK(waitid(P_PID, pid, &info, WEXITED) == 0 && info.si_pid == pid);
	check_next_tracee();
}

/* The kernel chose which one was reported first, and PRoot forgot the
 * other one.  */
static void two_deaths(void)
{
	pid_t pid1 = new_dead_tracee();
	pid_t pid2 = new_dead_tracee();
	pid_t pid;
	int status;

	pid = waitpid(-1, &status, __WALL);
	CHECK((pid == pid1 || pid == pid2) && is_killed(status));
	pid = (pid == pid1 ? pid2 : pid1);
	CHECK(waitpid(pid, &status, 0) == pid && is_killed(status));
	check_next_tracee();
}

static void not_a_child(void)
{
	pid_t parent, pid;
	int status;
	int fds[2];

	CHECK(pipe(fds) == 0);
	parent = fork();
	CHECK(parent >= 0);
	if (parent == 0) {
		pid = fork();
		if (pid == 0) {
			while (1)
				pause();
		}
		CHECK(write(fds[1], &pid, sizeof(pid)) == sizeof(pid));
		CHECK(waitpid(pid, &status, 0) == pid && is_killed(status));
		_exit(0);
	}
	CHECK(read(fds[0], &pid, sizeof(pid)) == sizeof(pid));

	CHECK(ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0);
	CHECK(waitpid(pid, &status, __WALL) == pid && WIFSTOPPED(status));
	CHECK(kill(pid, SIGKILL) == 0);
	usleep(200000);
	CHECK(waitpid(pid, &status, __WALL) == pid && is_killed(status));

	CHECK(waitpid(parent, &status, 0) == parent);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	check_next_tracee();
}

static void ignored_with_pid(void)
{
	pid_t pid;
	int status;

	CHECK(signal(SIGCHLD, SIG_IGN) != SIG_ERR);
	pid = new_dead_tracee();
	CHECK(waitpid(pid, &status, 0) == pid && is_killed(status));
	check_no_child();
	check_next_tracee();
}

/* This one was blocked forever, because of the tracee that is alive.  */
static void ignored_with_any(void)
{
	pid_t pid1, pid2;
	int status;

	CHECK(signal(SIGCHLD, SIG_IGN) != SIG_ERR);
	pid1 = new_tracee();
	wait_stop(pid1);
	pid2 = new_dead_tracee();
	CHECK(waitpid(-1, &status, __WALL) == pid2 && is_killed(status));
	kill_tracee(pid1);
	CHECK(waitpid(-1, &status, __WALL) == pid1 && is_killed(status));
	check_no_child();
}

/* The tracer is already waiting when its tracee dies.  */
static void ignored_while_waiting(void)
{
	pid_t pid, killer;
	int status;

	CHECK(signal(SIGCHLD, SIG_IGN) != SIG_ERR);
	pid = new_tracee();
	wait_stop(pid);
	killer = fork();
	CHECK(killer >= 0);
	if (killer == 0) {
		usleep(200000);
		kill(pid, SIGKILL);
		_exit(0);
	}
	CHECK(waitpid(-1, &status, __WALL) == pid && is_killed(status));
	check_no_child();
}

/* The kernel doesn't forget the ones that don't send SIGCHLD, so it still
 * has to report their death, and PRoot must not do it too.  */
static void ignored_other_signal(void)
{
	pid_t pid;
	int status;

	CHECK(signal(SIGCHLD, SIG_IGN) != SIG_ERR);
	CHECK(signal(SIGUSR1, SIG_IGN) != SIG_ERR);
	pid = new_tracee_with(SIGUSR1);
	wait_stop(pid);
	CHECK(kill(pid, SIGKILL) == 0);
	usleep(200000);
	CHECK(waitpid(-1, &status, __WALL) == pid && is_killed(status));
	check_no_child();
}

/* Return the status of the case run by the process @pid, which is killed
 * if it is blocked.  Any other signal, SIGALRM for instance, is left
 * pending as long as PRoot holds a tracer in its wait.  */
static int wait_case(pid_t pid)
{
	int status;
	int i;

	for (i = 0; i < 100; i++) {
		pid_t result = waitpid(pid, &status, WNOHANG);

		CHECK(result >= 0);
		if (result == pid)
			return status;
		usleep(100000);
	}

	/* PRoot may hold this tracer until its tracees are dead too, but it
	 * doesn't always survive when they are all killed at once.  */
	fprintf(stderr, "blocked\n");
	kill(pid, SIGKILL);
	usleep(200000);
	kill(-pid, SIGKILL);
	CHECK(waitpid(pid, &status, 0) == pid);
	return status;
}

int main(void)
{
	void (*const cases[])(void) = {
		with_pid, with_group, with_waitid, two_deaths, not_a_child,
		ignored_with_pid, ignored_with_any, ignored_while_waiting, ignored_other_signal,
	};
	int failed = 0;
	size_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int status;
		pid_t pid = fork();

		CHECK(pid >= 0);
		if (pid == 0) {
			setpgid(0, 0);
			cases[i]();
			exit(EXIT_SUCCESS);
		}

		status = wait_case(pid);
		if (status != 0) {
			fprintf(stderr, "case %zu: status %#x\n", i, status);
			failed = 1;
		}
	}

	return failed;
}
