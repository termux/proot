/* Create processes that end while they are creating children of their
 * own, then check that nothing is left of them.  They end in three ways:
 *
 *   - they are killed;
 *   - one of their threads exits while another one creates a child;
 *   - one of their threads calls execve(2) while another one creates a
 *     child.
 *
 * Meanwhile, other processes create children too, and check that all of
 * them end as expected.  */

#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PR_SET_CHILD_SUBREAPER
#define PR_SET_CHILD_SUBREAPER 36
#endif

#define NB_ROUNDS 25
#define NB_BYSTANDERS 2
#define MAX_SIBLINGS 100

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "%s, %s, line %d: %s failed\n",			\
			creation_names[creation], end_names[end],		\
			__LINE__, #condition);					\
		_exit(EXIT_FAILURE);						\
	}									\
} while (0)

static enum { FORK, VFORK, SIBLING, NB_CREATIONS } creation;
static const char *const creation_names[] = { "fork", "vfork", "sibling" };

static enum { KILL, EXIT, EXEC, NB_ENDS } end;
static const char *const end_names[] = { "kill", "exit", "exec" };

static const char *self;
static pid_t bystanders[NB_BYSTANDERS];

/* Create a child that ends right away.  A "sibling" is the child of the
 * parent of its creator, which can't wait for it.  */
static void create_child(void)
{
	pid_t pid;

	if (creation == VFORK)
		pid = vfork();
	else if (creation == SIBLING)
		pid = syscall(SYS_clone, CLONE_PARENT | SIGCHLD, 0, 0, 0, 0);
	else
		pid = fork();

	if (pid == 0)
		_exit(0);
	if (pid > 0 && creation != SIBLING)
		waitpid(pid, NULL, 0);
}

static void *create_children(void *argument)
{
	int i;

	/* Nobody waits for the siblings before the end of the round.  */
	for (i = 0; creation != SIBLING || i < MAX_SIBLINGS; i++)
		create_child();
	pause();
	return argument;
}

/* What the processes that end too early do.  */
static void run_victim(unsigned int delay)
{
	pthread_t thread;

	if (end == KILL)
		create_children(NULL);

	CHECK(pthread_create(&thread, NULL, create_children, NULL) == 0);
	usleep(delay);

	if (end == EXEC)
		execl(self, self, "nothing", NULL);
	_exit(end == EXIT ? 0 : EXIT_FAILURE);
}

/* Create children that nobody disturbs, until @stop is set or @parent is
 * dead.  */
static void run_bystander(volatile bool *stop, pid_t parent)
{
	int i;

	for (i = 0; !*stop && getppid() == parent; i = (i + 1) % 100) {
		pid_t pid = (i % 2 == 0 ? fork() : vfork());
		int status;

		if (pid == 0)
			_exit(i);
		CHECK(pid > 0);
		CHECK(waitpid(pid, &status, 0) == pid);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == i);
	}
	_exit(EXIT_SUCCESS);
}

static void check_victim(unsigned int delay)
{
	int status = -1;
	int fds[2];
	pid_t pid;
	char byte;

	CHECK(pipe(fds) == 0);

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		close(fds[0]);
		run_victim(delay);
	}
	close(fds[1]);

	if (end == KILL) {
		usleep(delay);
		CHECK(kill(pid, SIGKILL) == 0);
	}

	/* This is the end of the pipe once all the processes that
	 * inherited it are dead: the victim and all its children.  */
	CHECK(read(fds[0], &byte, 1) == 0);
	close(fds[0]);

	CHECK(waitpid(pid, &status, 0) == pid);
	if (end == KILL)
		CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	else
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	/* Its orphans and its siblings.  */
	while ((pid = waitpid(-1, &status, WNOHANG)) > 0)
		CHECK(pid != bystanders[0] && pid != bystanders[1]);
}

int main(int argc, char *argv[])
{
	const pid_t pid = getpid();
	volatile bool *stop;
	int status;
	int i;

	/* The program the victims execute.  */
	if (argc > 1)
		return EXIT_SUCCESS;
	self = argv[0];

	/* Orphans become the children of this process, that creates
	 * children itself, rather than those of init.  It isn't possible
	 * before Linux 3.4.  */
	(void) prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);

	stop = mmap(NULL, sizeof(*stop), PROT_READ | PROT_WRITE,
		MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(stop != MAP_FAILED);

	for (i = 0; i < NB_BYSTANDERS; i++) {
		bystanders[i] = fork();
		CHECK(bystanders[i] >= 0);
		if (bystanders[i] == 0)
			run_bystander(stop, pid);
	}

	for (i = 0; i < NB_ROUNDS; i++)
		for (creation = 0; creation < NB_CREATIONS; creation++)
			for (end = 0; end < NB_ENDS; end++)
				check_victim(500 + (i * 997) % 3000);

	*stop = true;
	creation = 0;
	end = 0;
	for (i = 0; i < NB_BYSTANDERS; i++) {
		CHECK(waitpid(bystanders[i], &status, 0) == bystanders[i]);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}

	/* The exit status of PRoot is the one of the last process that
	 * exits.  After a failure, this may be a bystander.  */
	puts("ok");
	return EXIT_SUCCESS;
}
