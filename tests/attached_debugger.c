/* Attach to a running program as a debugger does, then check what
 * "/proc/<PID>/auxv" and "/proc/<PID>/mem" tell about it.  The debugger
 * is a sibling of this program, not one of its ancestors.
 *
 * attached_debugger started PROGRAM
 *	PROGRAM was just executed.
 *
 * attached_debugger forked PROGRAM
 *	PROGRAM made a new process, which executed nothing.
 *
 * attached_debugger replaced PROGRAM OTHER_PROGRAM
 *	PROGRAM was traced from the start on, then its tracer detached
 *	from it and it executed OTHER_PROGRAM.
 *
 * Both programs have to be this one, OTHER_PROGRAM compiled with -DOTHER
 * for its ELF auxiliary vectors to be different.  They are executed with
 * "program" as first argument.  */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

static const unsigned long types[] = {
	AT_PHDR, AT_PHENT, AT_PHNUM, AT_ENTRY, AT_BASE, AT_EXECFN, AT_PAGESZ,
};

#define NB_TYPES (sizeof(types) / sizeof(types[0]))

/* What a program says about itself.  */
struct report {
	pid_t pid;
	unsigned long values[NB_TYPES];
	const volatile int *marker;
};

static volatile int marker;

/* Known value for GDB.  */
__attribute__((used)) static volatile int answer = 1234;

#ifdef OTHER
/* The relocations of these pointers lie before the code, which moves the
 * entry point.  */
__attribute__((used)) static const volatile void *padding[65536] = {
	[0 ... 65535] = &marker
};
#endif

static void fail(const char *reason)
{
	perror(reason);
	exit(EXIT_FAILURE);
}

/* Write a report to standard output, then wait to be killed.  */
static void run_program(char *argv[])
{
	struct report report;
	size_t i;

	/* The debugger isn't there anymore if something went wrong.  */
	alarm(30);

	if (strcmp(argv[2], "replaced") == 0) {
		char *new_argv[] = { argv[3], "program", "started", NULL };

		/* Wait for the tracer to be detached.  */
		raise(SIGSTOP);
		execv(argv[3], new_argv);
		fail("execv(OTHER_PROGRAM)");
	}

	if (strcmp(argv[2], "forked") == 0) {
		pid_t pid = fork();
		if (pid < 0)
			fail("fork()");
		if (pid != 0) {
			waitpid(pid, NULL, 0);
			exit(EXIT_SUCCESS);
		}
		alarm(30);
		if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0)
			fail("prctl(PDEATHSIG)");
	}

	marker = getpid();

	report.pid = getpid();
	report.marker = &marker;
	for (i = 0; i < NB_TYPES; i++)
		report.values[i] = getauxval(types[i]);

	if (write(STDOUT_FILENO, &report, sizeof(report)) != sizeof(report))
		fail("write()");

	while (1)
		pause();
}

static void check_auxv(const struct report *report)
{
	unsigned long vectors[256] = { 0 };
	char path[64];
	ssize_t size;
	size_t i, j;
	int fd;

	sprintf(path, "/proc/%d/auxv", report->pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		fail("open(auxv)");

	size = read(fd, vectors, sizeof(vectors));
	if (size <= 0)
		fail("read(auxv)");
	close(fd);

	for (i = 0; i < NB_TYPES; i++) {
		for (j = 0; vectors[j] != types[i]; j += 2) {
			if (vectors[j] == AT_NULL) {
				fprintf(stderr, "vector %lu: missing\n", types[i]);
				exit(EXIT_FAILURE);
			}
		}

		if (vectors[j + 1] != report->values[i]) {
			fprintf(stderr, "vector %lu: 0x%lx instead of 0x%lx\n",
				types[i], vectors[j + 1], report->values[i]);
			exit(EXIT_FAILURE);
		}
	}
}

/* Whether a process has to be allowed to access the memory of another one
 * that isn't one of its descendants.  */
static int is_mem_restricted(void)
{
	char scope = '0';
	int fd;

	fd = open("/proc/sys/kernel/yama/ptrace_scope", O_RDONLY);
	if (fd >= 0) {
		if (read(fd, &scope, 1) != 1)
			scope = '0';
		close(fd);
	}

	return scope != '0';
}

static void check_mem(const struct report *report)
{
	char path[64];
	int value;
	int fd;

	sprintf(path, "/proc/%d/mem", report->pid);
	fd = open(path, O_RDWR);
	if (fd < 0)
		fail("open(mem)");

	if (pread64(fd, &value, sizeof(value),
		    (off64_t) (unsigned long) report->marker) != sizeof(value)) {
		/* Old kernels, Linux 3.1 for one, check the permission here
		 * instead of open(2), and let only the tracer they know
		 * pass: PRoot.  GDB uses ptrace(2) then.  */
		if (errno == EPERM)
			return;
		fail("pread(mem)");
	}
	close(fd);

	if (value != report->pid) {
		fprintf(stderr, "memory: %d instead of %d\n", value, report->pid);
		exit(EXIT_FAILURE);
	}
}

static void run_debugger(const char *mode, int input)
{
	struct report report;
	int status;

	if (read(input, &report, sizeof(report)) != sizeof(report))
		fail("no report");

	if (ptrace(PTRACE_ATTACH, report.pid, NULL, NULL) < 0)
		fail("ptrace(ATTACH)");
	if (waitpid(report.pid, &status, __WALL) != report.pid || !WIFSTOPPED(status))
		fail("waitpid()");

	check_auxv(&report);

	/* A process declares its ptracer to Yama when it executes a
	 * program, the ones it makes don't inherit it.  */
	if (strcmp(mode, "forked") != 0 || !is_mem_restricted())
		check_mem(&report);

	if (ptrace(PTRACE_DETACH, report.pid, NULL, NULL) < 0)
		fail("ptrace(DETACH)");

	exit(EXIT_SUCCESS);
}

/* Start @pid traced, then detach from it once it is about to execute
 * the other program.  */
static void trace_start(pid_t pid)
{
	int status;

	while (1) {
		if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status))
			fail("waitpid(PROGRAM)");
		if (WSTOPSIG(status) == SIGSTOP)
			break;
		if (ptrace(PTRACE_CONT, pid, NULL, NULL) < 0)
			fail("ptrace(CONT)");
	}

	if (ptrace(PTRACE_DETACH, pid, NULL, NULL) < 0)
		fail("ptrace(DETACH)");
}

int main(int argc, char *argv[])
{
	int replaced;
	int pipe_fds[2];
	pid_t program;
	pid_t debugger;
	int status;

	if (argc >= 3 && strcmp(argv[1], "program") == 0)
		run_program(argv);

	if (argc < 3)
		return EXIT_FAILURE;
	replaced = (strcmp(argv[1], "replaced") == 0);

	if (pipe(pipe_fds) < 0)
		fail("pipe()");

	program = fork();
	if (program < 0)
		fail("fork()");
	if (program == 0) {
		char *new_argv[] = { argv[2], "program", argv[1], argv[3], NULL };

		if (dup2(pipe_fds[1], STDOUT_FILENO) < 0)
			fail("dup2()");
		close(pipe_fds[0]);
		close(pipe_fds[1]);

		if (replaced && ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
			fail("ptrace(TRACEME)");
		execv(argv[2], new_argv);
		fail("execv(PROGRAM)");
	}
	close(pipe_fds[1]);

	if (replaced)
		trace_start(program);

	debugger = fork();
	if (debugger < 0)
		fail("fork()");
	if (debugger == 0)
		run_debugger(argv[1], pipe_fds[0]);

	if (waitpid(debugger, &status, 0) != debugger)
		fail("waitpid(debugger)");

	/* The process made by the "forked" one ends along with it.  */
	kill(program, SIGKILL);
	waitpid(program, NULL, 0);

	return WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE;
}
