/* PRoot stops each new thread and process until it knows which tracee
 * has created it.  It relied on the SIGSTOP that any new tracee gets, but
 * SIGCONT cancels it, when it is sent to the process or to the group at
 * that time.  The new tracee was then restarted too early, or it wasn't
 * even stopped if it blocked SIGCONT: PRoot mixed up its syscalls, which
 * often crashed it, or never handled them.
 *
 * PRoot runs programs through its loader, hence "/proc/self/exe" is right
 * only if PRoot handles the syscall that reads this link.  */

#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition);	\
		_exit(EXIT_FAILURE);						\
	}									\
} while (0)

/* Duration of each case, and the time after which something is wrong.  */
#define CASE_DURATION 0.4
#define TIMEOUT 20

#define NB_THREADS 4

static char exe[4096];
static ssize_t exe_size;

/* Whether PRoot is told about the very first syscall of a new tracee.  */
static bool is_first_syscall_reported;

static double now(void)
{
	struct timespec time;

	CHECK(clock_gettime(CLOCK_MONOTONIC, &time) == 0);
	return time.tv_sec + time.tv_nsec / 1e9;
}

static bool is_exe_right(void)
{
	char path[sizeof(exe)];
	ssize_t size;

	size = syscall(SYS_readlinkat, -1, "/proc/self/exe", path, sizeof(path));
	return (size == exe_size && memcmp(path, exe, size) == 0);
}

/* Tell whether the syscalls of the caller, which has just been created,
 * are handled by PRoot.  */
static bool is_handled(void)
{
	double end;

	if (is_exe_right())
		return true;

	if (is_first_syscall_reported)
		return false;

	/* Nothing can stop it before it runs, but it has to be stopped
	 * soon after.  */
	end = now() + 2;
	while (now() < end) {
		if (is_exe_right())
			return true;
	}

	return false;
}

static void *thread(void *is_right)
{
	*(bool *) is_right = is_handled();
	return NULL;
}

static void create_threads(void)
{
	pthread_t threads[NB_THREADS];
	bool are_right[NB_THREADS];
	int i;

	for (i = 0; i < NB_THREADS; i++)
		CHECK(pthread_create(&threads[i], NULL, thread, &are_right[i]) == 0);

	for (i = 0; i < NB_THREADS; i++) {
		CHECK(pthread_join(threads[i], NULL) == 0);
		CHECK(are_right[i]);
	}
}

static void wait_child(pid_t pid)
{
	int status;

	/* The SIGSTOPs used by PRoot must not be visible.  */
	CHECK(waitpid(pid, &status, WUNTRACED) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void create_process(void)
{
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (pid == 0)
		_exit(!is_handled());
	wait_child(pid);
}

static void create_vfork(void)
{
	pid_t pid = vfork();

	CHECK(pid >= 0);
	if (pid == 0)
		_exit(!is_handled());
	wait_child(pid);
}

static void run(void (*create)(void), bool is_blocked)
{
	double end = now() + CASE_DURATION;
	sigset_t signals;

	alarm(TIMEOUT);

	if (is_blocked) {
		sigemptyset(&signals);
		sigaddset(&signals, SIGCONT);
		CHECK(sigprocmask(SIG_BLOCK, &signals, NULL) == 0);
	}

	while (now() < end)
		create();

	_exit(EXIT_SUCCESS);
}

/* Send SIGCONT to the group @pgid all the time, with pauses of 20 us to
 * @max_pause us.  */
static pid_t start_sender(pid_t pgid, int max_pause)
{
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (pid == 0) {
		int pause = 20;

		while (kill(-pgid, SIGCONT) == 0) {
			usleep(pause);
			pause = (pause * 2 <= max_pause ? pause * 2 : 20);
		}
		_exit(EXIT_SUCCESS);
	}

	return pid;
}

static void stop_sender(pid_t pid)
{
	if (pid == 0)
		return;

	CHECK(kill(pid, SIGKILL) == 0);
	CHECK(waitpid(pid, NULL, 0) == pid);
}

/* Trace @pid and everything it creates, as "strace -f" does.  */
static void trace(pid_t pid)
{
	int status;

	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
	CHECK(ptrace(PTRACE_SETOPTIONS, pid, NULL,
			PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK) == 0);
	CHECK(ptrace(PTRACE_SYSCALL, pid, NULL, NULL) == 0);
}

static void restart(pid_t pid, int status)
{
	int signal = WSTOPSIG(status);

	if (signal == SIGTRAP || signal == SIGSTOP)
		signal = 0;
	(void) ptrace(PTRACE_SYSCALL, pid, NULL, signal);
}

struct variant {
	const char *name;
	bool is_sent;
	bool is_blocked;
	bool is_traced;
};

static int run_case(void (*create)(void), const struct variant *variant)
{
	/* A traced process has no time left to run if it gets signals
	 * faster than its tracer handles them.  */
	const int max_pause = (variant->is_traced ? 20000 : 20);
	pid_t sender = 0;
	int status;
	pid_t pid;

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		setpgid(0, 0);
		if (variant->is_traced) {
			CHECK(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
			raise(SIGSTOP);
		}
		run(create, variant->is_blocked);
	}
	setpgid(pid, pid);

	if (variant->is_traced)
		trace(pid);

	if (variant->is_sent)
		sender = start_sender(pid, max_pause);

	if (variant->is_traced) {
		pid_t stopped;

		while ((stopped = waitpid(-1, &status, __WALL)) != pid || WIFSTOPPED(status)) {
			CHECK(stopped > 0);
			if (WIFSTOPPED(status))
				restart(stopped, status);
		}
		stop_sender(sender);
	}
	else {
		siginfo_t info;

		/* Its PID must not be reused as long as it gets signals.  */
		CHECK(waitid(P_PID, pid, &info, WEXITED | WNOWAIT) == 0);
		stop_sender(sender);
		kill(-pid, SIGKILL);
		CHECK(waitpid(pid, &status, 0) == pid);
	}

	return status;
}

int main(void)
{
	const struct {
		const char *name;
		void (*create)(void);
	} cases[] = {
		{ "threads", create_threads },
		{ "fork",    create_process },
		{ "vfork",   create_vfork },
	};
	const struct variant variants[] = {
		{ "SIGCONT handled",         true,  false, false },
		{ "SIGCONT blocked",         true,  true,  false },
		{ "SIGCONT handled, traced", true,  false, true  },
		{ "SIGCONT blocked, traced", true,  true,  true  },
		{ "no signal",               false, false, false },
	};
	const char *no_seccomp = getenv("PROOT_NO_SECCOMP");
	int major = 0, minor = 0;
	struct utsname system;
	int failed = 0;
	size_t i, j;

	exe_size = readlink("/proc/self/exe", exe, sizeof(exe));
	CHECK(exe_size > 0);

	/* It takes PTRACE_EVENT_SECCOMP, which PRoot uses by default if
	 * the kernel has it.  */
	CHECK(uname(&system) == 0);
	sscanf(system.release, "%d.%d", &major, &minor);
	is_first_syscall_reported = ((no_seccomp == NULL || no_seccomp[0] == '\0')
				&& (major > 3 || (major == 3 && minor >= 5)));

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		for (j = 0; j < sizeof(variants) / sizeof(variants[0]); j++) {
			int status = run_case(cases[i].create, &variants[j]);

			if (status != 0) {
				fprintf(stderr, "%s, %s: status %#x\n",
					cases[i].name, variants[j].name, status);
				failed = 1;
			}
		}
	}

	return failed;
}
