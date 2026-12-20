/* Run argv[1..] with SIGQUIT, SIGUSR1, SIGPIPE and SIGALRM blocked: the
 * first three are what an Android app passes on to the programs it
 * starts with ProcessBuilder, its Java threads block them.  */

#include <signal.h>	/* sig*(3), */
#include <stdio.h>	/* perror(3), */
#include <unistd.h>	/* execvp(3), */

int main(int argc, char *argv[])
{
	sigset_t set;

	if (argc < 2)
		return 125;

	sigemptyset(&set);
	sigaddset(&set, SIGQUIT);
	sigaddset(&set, SIGUSR1);
	sigaddset(&set, SIGPIPE);
	sigaddset(&set, SIGALRM);
	if (sigprocmask(SIG_BLOCK, &set, NULL) < 0) {
		perror("sigprocmask");
		return 125;
	}

	execvp(argv[1], &argv[1]);
	perror("execvp");
	return 125;
}
