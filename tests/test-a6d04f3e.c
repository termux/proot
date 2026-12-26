/* The kernel reports the events of the newest tracees first.  PRoot used
 * to handle them in this order only, so a few threads that make syscalls
 * all the time kept it from restarting the older ones: a program with
 * more of these threads than CPUs didn't even manage to start them, and
 * its parent could be stuck too.
 *
 * This compares numbers of syscalls, not durations, for the result not to
 * depend on the speed of the machine.  Without PRoot such a comparison
 * makes no sense: nothing limits how many syscalls a thread can make
 * before the scheduler switches to another one.  */

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do {							\
	if (!(condition)) {							\
		fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition);	\
		exit(EXIT_FAILURE);						\
	}									\
} while (0)

#define MIN_THREADS 8
#define MAX_THREADS 32

/* Each thread, and the parent of their process, has to make that many
 * syscalls...  */
#define NB_CALLS 20

/* ... before all of them have made that many ones, on average.  */
#define MAX_CALLS_PER_THREAD 2000

/* How many syscalls each thread has made.  */
static volatile unsigned long *counters;

/* How many ones all of them may make.  */
static unsigned long max_calls;

static void *make_syscalls(void *index)
{
	/* This limit is reached only if the test has failed: the other
	 * threads and the parent can then go on, so that it ends.  */
	while (counters[(long) index] < max_calls) {
		(void) access("/", F_OK);
		counters[(long) index]++;
	}
	while (1)
		pause();
	return NULL;
}

static int check(void)
{
	long nb_threads = 2 * sysconf(_SC_NPROCESSORS_ONLN);
	unsigned long nb_parent_calls = 0;
	unsigned long total;
	long nb_late;
	pid_t pid;
	long i;

	if (nb_threads < MIN_THREADS)
		nb_threads = MIN_THREADS;
	if (nb_threads > MAX_THREADS)
		nb_threads = MAX_THREADS;
	max_calls = nb_threads * MAX_CALLS_PER_THREAD;

	counters = mmap(NULL, MAX_THREADS * sizeof(counters[0]), PROT_READ | PROT_WRITE,
			MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(counters != MAP_FAILED);

	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		pthread_t thread;

		/* Leave nothing behind if the check below fails.  */
		(void) prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);

		for (i = 1; i < nb_threads; i++)
			CHECK(pthread_create(&thread, NULL, make_syscalls, (void *) i) == 0);
		make_syscalls((void *) 0);
	}

	do {
		/* PRoot has to restart this process as well.  */
		(void) access("/", F_OK);
		nb_parent_calls++;

		total = 0;
		nb_late = 0;
		for (i = 0; i < nb_threads; i++) {
			total += counters[i];
			nb_late += (counters[i] < NB_CALLS);
		}
	} while (   (nb_late != 0 || nb_parent_calls < NB_CALLS)
		 && total < max_calls);

	if (total >= max_calls)
		fprintf(stderr, "%ld of %ld threads are late after %lu syscalls, %lu of the parent\n",
			nb_late, nb_threads, total, nb_parent_calls);

	CHECK(kill(pid, SIGKILL) == 0);
	CHECK(waitpid(pid, NULL, 0) == pid);

	return (total >= max_calls);
}

int main(void)
{
	int status;
	pid_t pid;

	/* The kernel reports the events of the first tracee before all the
	 * others, so this process can't be the parent to check.  */
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0)
		exit(check());

	CHECK(waitpid(pid, &status, 0) == pid);
	return (status != 0);
}
