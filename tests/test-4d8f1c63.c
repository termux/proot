/* A process stopped by SIGSTOP, SIGTSTP, SIGTTIN or SIGTTOU went on by
 * itself under PRoot: a job suspended with ^Z kept running, a job that
 * read the terminal from the background tried again and again.  Its
 * parent was told that it was stopped though.
 *
 * Nothing here is specific to PRoot, Linux alone behaves this way.  */

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition);	\
		exit(EXIT_FAILURE);						\
	}									\
} while (0)

#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif

#define NB_THREADS 3
#define ALL ((1 << NB_THREADS) - 1)

/* Long enough for a running process to be seen, in microseconds.  */
#define DELAY 50000

/* What the threads of the child do, a counter for each.  */
static volatile unsigned long *counters;
static volatile sig_atomic_t nb_sigcont;
static int makes_syscalls = 1;

static void *count(void *index)
{
	while (1) {
		counters[(long) index]++;
		if (!makes_syscalls)
			continue;
		/* Both kinds of syscalls: PRoot is interested in the
		 * second one only.  */
		syscall(SYS_getppid);
		(void) access("/", F_OK);
	}
	return NULL;
}

static void count_sigcont(int signum)
{
	(void) signum;
	counters[NB_THREADS] = ++nb_sigcont;
}

/* Which threads are running?  */
static int get_running(void)
{
	unsigned long before[NB_THREADS];
	int result = 0;
	int i;

	for (i = 0; i < NB_THREADS; i++)
		before[i] = counters[i];
	usleep(DELAY);
	for (i = 0; i < NB_THREADS; i++)
		result |= (counters[i] != before[i]) << i;
	return result;
}

static int is_stopped(void)
{
	/* What it was doing might not be over yet.  */
	usleep(DELAY / 2);
	return get_running() == 0;
}

static int is_running(int threads)
{
	int i;

	for (i = 0; i < 50; i++) {
		if (get_running() == threads)
			return 1;
	}
	return 0;
}

static pid_t new_child(int nb_threads)
{
	pthread_t thread;
	pid_t pid;
	long i;

	memset((void *) counters, 0, (NB_THREADS + 1) * sizeof(counters[0]));

	pid = fork();
	CHECK(pid >= 0);
	if (pid != 0)
		return pid;

	/* Leave nothing behind if a check fails.  */
	(void) prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

	/* Yama may allow only its parent to trace it.  */
	(void) prctl(PR_SET_PTRACER, -1L, 0, 0, 0);

	/* Only this process has to be stopped by the terminal.  */
	setpgid(0, 0);
	signal(SIGCONT, count_sigcont);
	for (i = 1; i < nb_threads; i++)
		CHECK(pthread_create(&thread, NULL, count, (void *) i) == 0);
	count((void *) 0);
	_exit(1);
}

static void check_wait(pid_t pid, int options, int expected)
{
	int status = -1;

	CHECK(waitpid(pid, &status, options) == pid);
	if (status != expected)
		fprintf(stderr, "status 0x%x instead of 0x%x\n", status, expected);
	CHECK(status == expected);
}

#define STOPPED(signum) ((signum) << 8 | 0x7f)
#define CONTINUED 0xffff

static void end(pid_t pid)
{
	/* This has to work on a stopped process too.  */
	CHECK(kill(pid, SIGKILL) == 0);
	check_wait(pid, 0, SIGKILL);
}

static void stops(int signum, int nb_threads)
{
	const int threads = (1 << nb_threads) - 1;
	pid_t pid = new_child(nb_threads);
	int i;

	CHECK(is_running(threads));
	for (i = 0; i < 2; i++) {
		CHECK(kill(pid, signum) == 0);
		check_wait(pid, WUNTRACED, STOPPED(signum));
		CHECK(is_stopped());

		/* Other signals don't resume it, nor another stop.  */
		CHECK(kill(pid, SIGCHLD) == 0 && kill(pid, SIGSTOP) == 0);
		CHECK(is_stopped());
		CHECK(waitpid(pid, NULL, WUNTRACED | WCONTINUED | WNOHANG) == 0);

		CHECK(kill(pid, SIGCONT) == 0);
		check_wait(pid, WCONTINUED, CONTINUED);
		CHECK(is_running(threads));
		CHECK(counters[NB_THREADS] == (unsigned long) i + 1);
	}

	CHECK(kill(pid, signum) == 0);
	check_wait(pid, WUNTRACED, STOPPED(signum));
	end(pid);
}

static void by_signal(void)
{
	stops(SIGSTOP, 1);
	stops(SIGTSTP, 1);
	stops(SIGTTIN, 1);
	stops(SIGTTOU, 1);
}

static void with_threads(void)
{
	stops(SIGSTOP, NB_THREADS);
	stops(SIGTSTP, NB_THREADS);
}

/* SIGCONT comes at any time, for instance before every thread is
 * stopped.  A process that is resumed doesn't miss it.  */
static void at_once(void)
{
	pid_t pid = new_child(NB_THREADS);
	int i;

	CHECK(is_running(ALL));
	for (i = 0; i < 300; i++) {
		CHECK(kill(pid, i % 2 ? SIGSTOP : SIGTSTP) == 0);
		if (i % 3 == 0)
			usleep(i);
		CHECK(kill(pid, SIGCONT) == 0);
		if (i % 5 == 0)
			usleep(i);
	}
	CHECK(is_running(ALL));
	end(pid);
}

/* It stops while it creates threads and processes: none of them runs, the
 * new ones included, and all of them go on afterwards.  */
static void while_forking(void)
{
	pid_t pid;
	int i;

	counters[0] = 0;
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		(void) prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
		setpgid(0, 0);
		while (1) {
			pid_t child = fork();

			if (child == 0) {
				counters[0]++;
				_exit(0);
			}
			CHECK(child > 0 && waitpid(child, NULL, 0) == child);
		}
	}

	for (i = 0; i < 20; i++) {
		usleep(1000 * i);
		CHECK(kill(pid, SIGSTOP) == 0);
		check_wait(pid, WUNTRACED, STOPPED(SIGSTOP));
		usleep(20000);
		/* The latest child might not have run yet.  */
		CHECK(get_running() == 0);
		CHECK(kill(pid, SIGCONT) == 0);
		check_wait(pid, WCONTINUED, CONTINUED);
		CHECK(is_running(1));
	}
	end(pid);
}

/* A blocking syscall that was interrupted goes on.  */
static void while_sleeping(void)
{
	int fds[2];
	pid_t pid;

	CHECK(pipe(fds) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		char byte = 0;

		_exit(read(fds[0], &byte, 1) == 1 && byte == 'x' ? 3 : 4);
	}

	usleep(DELAY);
	CHECK(kill(pid, SIGSTOP) == 0);
	check_wait(pid, WUNTRACED, STOPPED(SIGSTOP));
	CHECK(write(fds[1], "x", 1) == 1);
	usleep(DELAY);
	CHECK(waitpid(pid, NULL, WNOHANG) == 0);
	CHECK(kill(pid, SIGCONT) == 0);
	check_wait(pid, 0, 3 << 8);
	close(fds[0]);
	close(fds[1]);
}

static int is_group_stop(pid_t pid)
{
	siginfo_t info;

	return ptrace(PTRACE_GETSIGINFO, pid, NULL, &info) < 0 && errno == EINVAL;
}

/* A tracer sees the signal first, then the stop.  It restarts its tracee
 * in both cases, that's how the requests other than PTRACE_SEIZE work.  */
static void traced(void)
{
	pid_t pid = new_child(1);

	CHECK(is_running(1));
	CHECK(ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0);
	check_wait(pid, 0, STOPPED(SIGSTOP));
	CHECK(!is_group_stop(pid));
	CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
	CHECK(is_running(1));

	CHECK(kill(pid, SIGTSTP) == 0);
	check_wait(pid, 0, STOPPED(SIGTSTP));
	CHECK(!is_group_stop(pid));
	CHECK(ptrace(PTRACE_CONT, pid, NULL, SIGTSTP) == 0);
	check_wait(pid, 0, STOPPED(SIGTSTP));
	CHECK(is_group_stop(pid));
	CHECK(is_stopped());
	CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
	CHECK(is_running(1));

	/* It gets SIGCONT once, and nothing else.  */
	CHECK(kill(pid, SIGCONT) == 0);
	check_wait(pid, 0, STOPPED(SIGCONT));
	CHECK(ptrace(PTRACE_CONT, pid, NULL, SIGCONT) == 0);
	CHECK(is_running(1));
	CHECK(counters[NB_THREADS] == 1);
	CHECK(waitpid(pid, NULL, WNOHANG) == 0);
	end(pid);
}

/* A process that was stopped before it was attached is still stopped once
 * it is detached.  */
static void attached(void)
{
	pid_t pid = new_child(1);
	int i;

	CHECK(is_running(1));
	CHECK(kill(pid, SIGSTOP) == 0);
	check_wait(pid, WUNTRACED, STOPPED(SIGSTOP));
	CHECK(is_stopped());

	for (i = 0; i < 2; i++) {
		CHECK(ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0);
		check_wait(pid, 0, STOPPED(SIGSTOP));
		CHECK(is_group_stop(pid));

		/* The second time, it runs meanwhile.  */
		if (i == 1) {
			CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
			check_wait(pid, 0, STOPPED(SIGSTOP));
			CHECK(!is_group_stop(pid));
			CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
			CHECK(is_running(1));
			CHECK(kill(pid, SIGCHLD) == 0);
			check_wait(pid, 0, STOPPED(SIGCHLD));
		}
		CHECK(ptrace(PTRACE_DETACH, pid, NULL, NULL) == 0);
		CHECK(is_stopped());
	}

	CHECK(kill(pid, SIGCONT) == 0);
	CHECK(is_running(1));
	end(pid);
}

/* The same when its tracer ends, whether it had restarted it or not.  This
 * tracer isn't its parent: Linux resumes a stopped process whose parent
 * ends, since it could remain stopped forever.  */
static void orphaned(void)
{
	int i;

	/* Nothing but its tracer can tell that it runs.  */
	makes_syscalls = 0;

	for (i = 0; i < 2; i++) {
		pid_t pid = new_child(1);
		pid_t tracer;

		CHECK(is_running(1));
		CHECK(kill(pid, SIGSTOP) == 0);
		check_wait(pid, WUNTRACED, STOPPED(SIGSTOP));

		tracer = fork();
		CHECK(tracer >= 0);
		if (tracer == 0) {
			CHECK(ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0);
			check_wait(pid, __WALL, STOPPED(SIGSTOP));
			if (i == 1) {
				CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
				check_wait(pid, __WALL, STOPPED(SIGSTOP));
				CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
				CHECK(is_running(1));
			}
			_exit(0);
		}
		check_wait(tracer, 0, 0);
		CHECK(is_stopped());
		CHECK(kill(pid, SIGCONT) == 0);
		CHECK(is_running(1));
		end(pid);
	}
}

/* A signal its tracer was told about is lost when this tracer ends, so it
 * doesn't stop the process.  */
static void abandoned(void)
{
	pid_t pid = new_child(NB_THREADS);
	pid_t tracer;

	CHECK(is_running(ALL));
	tracer = fork();
	CHECK(tracer >= 0);
	if (tracer == 0) {
		CHECK(ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0);
		check_wait(pid, __WALL, STOPPED(SIGSTOP));
		CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
		CHECK(syscall(SYS_tkill, pid, SIGTSTP) == 0);
		check_wait(pid, __WALL, STOPPED(SIGTSTP));
		_exit(0);
	}
	check_wait(tracer, 0, 0);
	CHECK(is_running(ALL));
	CHECK(waitpid(pid, NULL, WUNTRACED | WNOHANG) == 0);
	end(pid);
}

static void *count_with_sigcont(void *index)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGCONT);
	CHECK(pthread_sigmask(SIG_UNBLOCK, &set, NULL) == 0);
	return count(index);
}

/* A thread that is stepped knows nothing about the SIGCONT that another
 * one gets.  */
static void stepped(void)
{
	pid_t pid;
	int i;

	counters[1] = 0;
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		pthread_t thread;
		sigset_t set;

		(void) prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
		signal(SIGCONT, count_sigcont);
		sigemptyset(&set);
		sigaddset(&set, SIGCONT);
		CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
		CHECK(pthread_create(&thread, NULL, count_with_sigcont, (void *) 1) == 0);
		while (1)
			counters[0]++;
	}

	CHECK(is_running(3));
	CHECK(ptrace(PTRACE_ATTACH, pid, NULL, NULL) == 0);
	check_wait(pid, 0, STOPPED(SIGSTOP));
	for (i = 0; i < 100; i++) {
		CHECK(kill(pid, SIGCONT) == 0);
		CHECK(ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == 0);
		check_wait(pid, 0, STOPPED(SIGTRAP));
	}
	CHECK(is_running(2));
	end(pid);
}

/* A new tracee starts with a SIGSTOP, its tracer can replace it with
 * another signal.  */
static void new_tracee(void)
{
	int signum;

	for (signum = 0; signum <= SIGTERM; signum += SIGTERM) {
		const int expected = (signum == 0 ? 5 << 8 : signum);
		unsigned long child = 0;
		siginfo_t info;
		int status;
		pid_t pid;

		pid = fork();
		CHECK(pid >= 0);
		if (pid == 0) {
			CHECK(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0);
			raise(SIGSTOP);
			pid = fork();
			if (pid == 0)
				_exit(5);
			CHECK(waitpid(pid, &status, 0) == pid);
			_exit(status == expected ? 6 : 7);
		}

		check_wait(pid, 0, STOPPED(SIGSTOP));
		CHECK(ptrace(PTRACE_SETOPTIONS, pid, NULL, PTRACE_O_TRACEFORK) == 0);
		CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
		check_wait(pid, 0, STOPPED(SIGTRAP | PTRACE_EVENT_FORK << 8));
		CHECK(ptrace(PTRACE_GETEVENTMSG, pid, NULL, &child) == 0);
		check_wait((pid_t) child, __WALL, STOPPED(SIGSTOP));
		CHECK(ptrace(PTRACE_GETSIGINFO, (pid_t) child, NULL, &info) == 0);
		CHECK(info.si_signo == SIGSTOP && info.si_code == SI_USER);
		CHECK(ptrace(PTRACE_CONT, pid, NULL, NULL) == 0);
		CHECK(ptrace(PTRACE_CONT, (pid_t) child, NULL, (long) signum) == 0);
		check_wait((pid_t) child, __WALL, expected);
		check_wait(pid, 0, STOPPED(SIGCHLD));
		CHECK(ptrace(PTRACE_CONT, pid, NULL, SIGCHLD) == 0);
		check_wait(pid, 0, 6 << 8);
	}
}

static const struct {
	const char *name;
	void (*run)(void);
} cases[] = {
	{ "by_signal",      by_signal },
	{ "with_threads",   with_threads },
	{ "at_once",        at_once },
	{ "while_forking",  while_forking },
	{ "while_sleeping", while_sleeping },
	{ "traced",         traced },
	{ "attached",       attached },
	{ "orphaned",       orphaned },
	{ "abandoned",      abandoned },
	{ "stepped",        stepped },
	{ "new_tracee",     new_tracee },
};

int main(int argc, char *argv[])
{
	struct utsname utsname;
	int major = 0, minor = 0;
	int nb_failures = 0;
	size_t i;

	/* A tracer can't keep a process stopped before Linux 3.4.  */
	CHECK(uname(&utsname) == 0);
	sscanf(utsname.release, "%d.%d", &major, &minor);
	if (major < 3 || (major == 3 && minor < 4))
		return 125;

	counters = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(counters != MAP_FAILED);

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int status = -1;
		pid_t pid;

		if (argc > 1 && strcmp(argv[1], cases[i].name) != 0)
			continue;

		pid = fork();
		CHECK(pid >= 0);
		if (pid == 0) {
			/* Nothing here is meant to last.  */
			alarm(30);
			cases[i].run();
			_exit(0);
		}
		CHECK(waitpid(pid, &status, 0) == pid);
		if (status != 0) {
			fprintf(stderr, "%s: wait status 0x%x\n", cases[i].name, status);
			nb_failures++;
		}
	}
	return (nb_failures != 0);
}
