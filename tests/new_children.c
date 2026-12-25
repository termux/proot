/* Create many children, one after another, and check how each of them
 * ends.
 *
 * "new_children": processes, vfork(2)ed ones included, and threads that
 * end by themselves.
 *
 * "new_children killed": processes that are killed as soon as the kernel
 * has given their PID, that is, maybe before their parent stops to report
 * them to its tracer.  They are created by a child of this program: a
 * tracer hears of its own children first, this program for instance.
 *
 * "new_children probe": tell whether process_vm_readv(2) can be used to
 * know that a process is dead.  */

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define NB_CHILDREN 120

#ifndef CLONE_PARENT_SETTID
#define CLONE_PARENT_SETTID 0x00100000
#endif

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "child %d, line %d: %s failed\n",		\
			i, __LINE__, #condition);				\
		_exit(EXIT_FAILURE);						\
	}									\
} while (0)

static void *thread(void *argument)
{
	return argument;
}

static pid_t create_process(pid_t (*create)(void), int exit_status)
{
	pid_t pid = create();

	if (pid == 0)
		_exit(exit_status);
	return pid;
}

static int create_children(void)
{
	int i;

	for (i = 0; i < NB_CHILDREN; i++) {
		int status;
		pid_t pid;

		if (i % 3 == 2) {
			pthread_t id;
			void *result;

			CHECK(pthread_create(&id, NULL, thread, &status) == 0);
			CHECK(pthread_join(id, &result) == 0 && result == &status);
			continue;
		}

		pid = create_process(i % 3 == 0 ? fork : vfork, i);
		CHECK(pid > 0);
		CHECK(waitpid(pid, &status, 0) == pid);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == i);
	}
	return EXIT_SUCCESS;
}

/* Kill each process whose PID is written in @shared_pid, and set it to 0
 * then, until it's -1.  */
static void kill_children(volatile pid_t *shared_pid)
{
	while (*shared_pid != -1) {
		if (*shared_pid > 0) {
			kill(*shared_pid, SIGKILL);
			*shared_pid = 0;
		}
	}
	_exit(EXIT_SUCCESS);
}

static int create_killed_children(void)
{
	volatile pid_t *shared_pid;
	pid_t killer;
	int status;
	int i = -1;

	shared_pid = mmap(NULL, sizeof(pid_t), PROT_READ | PROT_WRITE,
		MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(shared_pid != MAP_FAILED);

	killer = fork();
	CHECK(killer >= 0);
	if (killer == 0)
		kill_children(shared_pid);

	for (i = 0; i < NB_CHILDREN; i++) {
		pid_t pid;

		pid = syscall(SYS_clone, (long) (SIGCHLD | CLONE_PARENT_SETTID),
			0L, (long) shared_pid, 0L, 0L);
		if (pid == 0) {
			while (1)
				pause();
		}
		CHECK(pid > 0);

		/* The next PID would be lost otherwise.  */
		while (*shared_pid != 0)
			;

		CHECK(waitpid(pid, &status, 0) == pid);
		CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	}

	*shared_pid = -1;
	CHECK(waitpid(killer, &status, 0) == killer && status == 0);
	return EXIT_SUCCESS;
}

static int probe_dead_child(void)
{
	char byte;
	struct iovec local  = { .iov_base = &byte, .iov_len = 1 };
	struct iovec remote = { .iov_base = NULL,  .iov_len = 1 };
	siginfo_t info;
	int i = -1;
	pid_t pid;

	pid = create_process(fork, 0);
	CHECK(pid > 0);
	CHECK(waitid(P_PID, pid, &info, WEXITED | WNOWAIT) == 0);

#ifdef SYS_process_vm_readv
	/* The C library may lack this function.  */
	if (syscall(SYS_process_vm_readv, (long) pid, &local, 1L, &remote, 1L, 0L) < 0
	    && errno == ESRCH)
		return EXIT_SUCCESS;
#endif
	return EXIT_FAILURE;
}

int main(int argc, char *argv[])
{
	int status;
	int i = -1;
	pid_t pid;

	if (argc >= 2 && strcmp(argv[1], "probe") == 0)
		return probe_dead_child();

	if (argc < 2 || strcmp(argv[1], "killed") != 0)
		return create_children();

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0)
		_exit(create_killed_children());

	CHECK(waitpid(pid, &status, 0) == pid);
	return (status == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
}
