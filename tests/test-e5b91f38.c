/* PRoot kept a tracer stopped while it was waiting for its tracees.  The
 * kernel delivers no signal to a stopped process, so the tracer got its
 * signals only once one of its tracees had something to report:
 *
 *   - no handler was called, and the wait didn't fail with EINTR.  PRoot
 *     itself needs that for SIGALRM when it runs inside another PRoot;
 *
 *   - SIGTERM didn't end the tracer.  SIGKILL didn't either: the tracer
 *     stopped to report its exit, and PRoot didn't restart it.
 *
 * Moreover, some tracees remained stopped forever once their tracer was
 * dead, and PTRACE_O_EXITKILL had no effect.
 *
 * Nothing here is specific to PRoot, Linux alone behaves this way.  */

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PTRACE_EVENT_EXIT
#define PTRACE_EVENT_EXIT 6
#endif
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL 0x00100000
#endif

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition);	\
		exit(EXIT_FAILURE);						\
	}									\
} while (0)

/* A tracee waits for the end of the first pipe, ie. until no process can
 * write to it anymore.  Then it writes to the second one and exits.  */
static int gate[2];
static int answer[2];

static void open_gate(void)
{
	close(gate[1]);
}

/* Open it when the caller is most likely waiting.  */
static void open_gate_later(void)
{
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (pid == 0) {
		usleep(200000);
		_exit(0);
	}
	open_gate();
}

static pid_t new_tracee(void)
{
	pid_t pid = fork();
	int status;
	char c;

	CHECK(pid >= 0);
	if (pid == 0) {
		signal(SIGALRM, SIG_DFL);
		open_gate();
		CHECK(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
		raise(SIGSTOP);
		/* This syscall is for kill_tracer(), it doesn't block.  */
		(void) getppid();
		while (read(gate[0], &c, 1) > 0)
			;
		CHECK(write(answer[1], "", 1) == 1);
		_exit(7);
	}

	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
	return pid;
}

static void resume(pid_t pid, int signum)
{
	CHECK(ptrace(PTRACE_CONT, pid, NULL, (long) signum) == 0);
}

static void wait_exit(pid_t waited, pid_t pid, int exit_status)
{
	int status;

	CHECK(waitpid(waited, &status, __WALL) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == exit_status);
}

static volatile sig_atomic_t nb_calls;

static void set_handler(int signum, void (*handler)(int), int flags)
{
	struct sigaction action;

	memset(&action, 0, sizeof(action));
	action.sa_handler = handler;
	action.sa_flags = flags;
	CHECK(sigaction(signum, &action, NULL) == 0);
}

/* This timer never stops: its first signal comes too early if the device
 * is slow.  */
static void start_timer(void)
{
	const struct itimerval timer = { { 0, 200000 }, { 0, 200000 } };

	CHECK(setitimer(ITIMER_REAL, &timer, NULL) == 0);
}

static void count(int signum)
{
	(void) signum;
	nb_calls++;
}

static void interrupted(void)
{
	pid_t pid = new_tracee();
	int status;

	set_handler(SIGALRM, count, 0);
	resume(pid, 0);
	start_timer();
	CHECK(waitpid(pid, &status, 0) < 0 && errno == EINTR);
	CHECK(waitpid(-1, &status, __WALL) < 0 && errno == EINTR);
	CHECK(nb_calls >= 2);
}

/* The tracee can't exit before this handler was called.  */
static void open_gate_once(int signum)
{
	(void) signum;
	if (nb_calls++ == 0)
		open_gate();
}

static void restarted(void)
{
	pid_t pid = new_tracee();

	set_handler(SIGALRM, open_gate_once, SA_RESTART);
	resume(pid, 0);
	start_timer();
	wait_exit(pid, pid, 7);
	CHECK(nb_calls >= 1);
}

static void restarted_any(void)
{
	pid_t pid = new_tracee();

	set_handler(SIGALRM, open_gate_once, SA_RESTART);
	resume(pid, 0);
	start_timer();
	wait_exit(-1, pid, 7);
	CHECK(nb_calls >= 1);
}

static pid_t other_tracee;

static void wait_other_tracee(int signum)
{
	int status;

	(void) signum;
	if (nb_calls == 0
	    && waitpid(other_tracee, &status, 0) == other_tracee
	    && WIFSTOPPED(status) && WSTOPSIG(status) == SIGUSR1) {
		nb_calls++;
		open_gate();
	}
}

static void handler_waits(void)
{
	pid_t pid = new_tracee();

	other_tracee = new_tracee();
	set_handler(SIGALRM, wait_other_tracee, SA_RESTART);
	resume(pid, 0);
	resume(other_tracee, 0);
	CHECK(kill(other_tracee, SIGUSR1) == 0);
	start_timer();
	wait_exit(pid, pid, 7);
	CHECK(nb_calls == 1);
}

/* These signals have no effect, not even on the wait.  */
static void ignored(void)
{
	pid_t tracer = getpid();
	pid_t pid = new_tracee();
	pid_t sender;

	CHECK(signal(SIGUSR1, SIG_IGN) != SIG_ERR);
	sender = fork();
	CHECK(sender >= 0);
	if (sender == 0) {
		usleep(200000);
		CHECK(kill(tracer, SIGWINCH) == 0);
		CHECK(kill(tracer, SIGUSR1) == 0);
		usleep(100000);
		_exit(0);
	}

	open_gate();
	resume(pid, 0);
	wait_exit(pid, pid, 7);
}

/* The wait ends even if SIGCHLD can't interrupt it.  */
static void blocked_sigchld(void)
{
	pid_t pid = new_tracee();
	sigset_t set;

	set_handler(SIGCHLD, count, 0);
	CHECK(sigemptyset(&set) == 0 && sigaddset(&set, SIGCHLD) == 0);
	CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);

	open_gate_later();
	resume(pid, 0);
	wait_exit(pid, pid, 7);

	CHECK(nb_calls == 0);
	CHECK(sigprocmask(SIG_UNBLOCK, &set, NULL) == 0);
	CHECK(nb_calls == 1);
}

/* PRoot wakes a tracer up with a signal of its own, which must be hidden
 * from the tracer of this tracer.  */
static void traced_tracer(void)
{
	pid_t tracer = fork();
	int status;

	CHECK(tracer >= 0);
	if (tracer == 0) {
		sigset_t set;
		pid_t pid;

		CHECK(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
		raise(SIGSTOP);

		pid = new_tracee();
		CHECK(sigemptyset(&set) == 0 && sigaddset(&set, SIGCHLD) == 0);
		CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
		open_gate_later();
		resume(pid, 0);
		wait_exit(pid, pid, 7);
		_exit(0);
	}
	open_gate();

	CHECK(waitpid(tracer, &status, 0) == tracer);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
	resume(tracer, 0);
	while (waitpid(tracer, &status, 0) == tracer && WIFSTOPPED(status)) {
		CHECK(WSTOPSIG(status) == SIGCHLD);
		resume(tracer, SIGCHLD);
	}
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* A child asks to be traced while its parent waits for another one, which
 * dies more or less at the same time.  */
static void new_tracee_while_waiting(void)
{
	int i;

	for (i = 0; i < 200; i++) {
		pid_t child, tracee;

		child = fork();
		CHECK(child >= 0);
		if (child == 0) {
			volatile int j;

			for (j = 0; j < i * 100; j++)
				;
			_exit(1);
		}

		tracee = fork();
		CHECK(tracee >= 0);
		if (tracee == 0) {
			CHECK(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
			_exit(2);
		}

		wait_exit(child, child, 1);
		wait_exit(tracee, tracee, 2);
	}
}

/* Kill a tracer with @signum while it is waiting for its tracee, unless
 * this latter has to be stopped: @nb_stops is 1 to stop it when it enters
 * a syscall, or 2 when it leaves this syscall.  If @options contains
 * PTRACE_O_TRACEEXIT, it is stopped while it is exiting.  */
static void kill_tracer(int signum, int nb_stops, long options)
{
	bool is_exiting = (options & PTRACE_O_TRACEEXIT) != 0;
	bool is_waited = (nb_stops == 0 && !is_exiting);
	pid_t tracer = fork();
	int status;
	char c;

	CHECK(tracer >= 0);
	if (tracer == 0) {
		pid_t pid = new_tracee();
		int i;

		CHECK(ptrace(PTRACE_SETOPTIONS, pid, NULL, options) == 0);
		for (i = 0; i < nb_stops; i++) {
			CHECK(ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == 0);
			CHECK(waitpid(pid, &status, 0) == pid && WIFSTOPPED(status));
		}
		if (is_exiting) {
			resume(pid, SIGTERM);
			CHECK(waitpid(pid, &status, 0) == pid);
			CHECK(status >> 8 == (SIGTRAP | PTRACE_EVENT_EXIT << 8));
		}
		if (is_waited)
			resume(pid, 0);
		CHECK(write(answer[1], "", 1) == 1);
		if (is_waited)
			waitpid(pid, &status, 0);
		else
			pause();
		_exit(0);
	}
	close(answer[1]);

	CHECK(read(answer[0], &c, 1) == 1);
	usleep(200000);
	CHECK(kill(tracer, signum) == 0);
	CHECK(waitpid(tracer, &status, 0) == tracer);
	CHECK(WIFSIGNALED(status) && WTERMSIG(status) == signum);

	/* The tracee goes on, or it is dead too.  */
	if ((options & PTRACE_O_EXITKILL) == 0 && !is_exiting) {
		open_gate();
		CHECK(read(answer[0], &c, 1) == 1);
	}
	CHECK(read(answer[0], &c, 1) == 0);
}

static void terminated(void)
{
	kill_tracer(SIGTERM, 0, 0);
}

static void killed(void)
{
	kill_tracer(SIGKILL, 0, 0);
}

static void killed_at_sysenter(void)
{
	kill_tracer(SIGKILL, 1, 0);
}

static void killed_at_sysexit(void)
{
	kill_tracer(SIGKILL, 2, 0);
}

static void killed_with_tracee(void)
{
	kill_tracer(SIGKILL, 0, PTRACE_O_EXITKILL);
}

static void killed_with_stopped_tracee(void)
{
	kill_tracer(SIGKILL, 2, PTRACE_O_EXITKILL);
}

static void killed_at_exit(void)
{
	kill_tracer(SIGKILL, 0, PTRACE_O_TRACEEXIT);
}

static void killed_with_exiting_tracee(void)
{
	kill_tracer(SIGKILL, 0, PTRACE_O_TRACEEXIT | PTRACE_O_EXITKILL);
}

/* Return the status of the case run by the process @pid, which is killed
 * if it is blocked.  */
static int wait_case(pid_t pid)
{
	int status;
	int i;

	for (i = 0; i < 100; i++) {
		pid_t result = waitpid(pid, &status, WNOHANG);

		CHECK(result >= 0);
		if (result == pid)
			break;
		usleep(100000);
	}

	/* Some processes may be left in any case.  */
	kill(-pid, SIGKILL);
	if (i == 100) {
		fprintf(stderr, "blocked\n");
		CHECK(waitpid(pid, &status, 0) == pid);
	}
	return status;
}

int main(void)
{
	void (*const cases[])(void) = {
		interrupted, restarted, restarted_any, handler_waits, ignored,
		blocked_sigchld, traced_tracer, new_tracee_while_waiting,
		terminated, killed, killed_at_sysenter, killed_at_sysexit,
		killed_at_exit, killed_with_tracee,
		killed_with_stopped_tracee, killed_with_exiting_tracee,
	};
	int failed = 0;
	size_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int status;
		pid_t pid = fork();

		CHECK(pid >= 0);
		if (pid == 0) {
			setpgid(0, 0);
			CHECK(pipe(gate) == 0 && pipe(answer) == 0);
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
