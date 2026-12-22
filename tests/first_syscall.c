/* Usage: first_syscall thread|fork|vfork execve|getcwd DIRECTORY
 *
 * Create a thread or a process that calls execve(2) or getcwd(2) right
 * away.  These are raw syscalls, for the C library not to make another
 * one first.  Exit with 0 if execve(2) ran this program again, or if
 * getcwd(2) returned DIRECTORY.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static const char *directory;
static char *exec_argv[3];
static int failure;

static void first_execve(void)
{
	syscall(SYS_execve, exec_argv[0], exec_argv, environ);
	failure = errno;
}

static void first_getcwd(void)
{
	static char path[PATH_MAX];

	if (syscall(SYS_getcwd, path, sizeof(path)) < 0)
		failure = errno;
	else if (strcmp(path, directory) != 0)
		failure = EINVAL;
}

static void (*first)(void);

static void *run(void *unused)
{
	first();
	return unused;
}

int main(int argc, char *argv[])
{
	pthread_t thread;
	int status;
	pid_t pid;

	if (argc == 2 && strcmp(argv[1], "executed") == 0)
		return 0;

	if (argc != 4)
		return 2;

	exec_argv[0] = argv[0];
	exec_argv[1] = "executed";
	directory = argv[3];
	first = (strcmp(argv[2], "execve") == 0 ? first_execve : first_getcwd);

	if (strcmp(argv[1], "thread") == 0) {
		if (pthread_create(&thread, NULL, run, NULL) != 0)
			return 3;
		pthread_join(thread, NULL);
		if (failure != 0)
			fprintf(stderr, "%s in a new thread: %s\n", argv[2], strerror(failure));
		return (failure != 0);
	}

	pid = (strcmp(argv[1], "fork") == 0 ? fork() : vfork());
	if (pid == 0) {
		first();
		_exit(failure);
	}

	if (pid < 0 || waitpid(pid, &status, 0) != pid)
		return 3;

	if (status != 0)
		fprintf(stderr, "%s in a new process: wait status 0x%x\n", argv[2], status);
	return (status != 0);
}
