/* Replaces a read-only file again and again while other processes open it.
 * Every new file has to keep its own mode, whatever the mode of the one
 * it replaces.  Prints "ok" on success.  */

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define NB_BATCHES 10
#define NB_FILES 200
#define NB_READERS 2

static const mode_t modes[] = { 0444, 0755 };

static pid_t start_reader(void)
{
	pid_t pid = fork();

	if (pid != 0)
		return pid;

	while (1) {
		int fd = open("file", O_RDONLY);
		if (fd >= 0)
			close(fd);
	}
}

int main(void)
{
	pid_t readers[NB_READERS];
	int fds[NB_FILES];
	struct stat statl;
	int failed = 0;
	int batch, i;

	for (batch = 0; batch < NB_BATCHES; batch++) {
		for (i = 0; i < NB_READERS; i++) {
			readers[i] = start_reader();
			if (readers[i] < 0) {
				perror("fork");
				return 1;
			}
		}

		for (i = 0; i < NB_FILES && !failed; i++) {
			fds[i] = open("new", O_RDWR | O_CREAT | O_EXCL, 0600);
			if (fds[i] < 0 || fchmod(fds[i], modes[i % 2]) < 0 || rename("new", "file") < 0) {
				perror("new file");
				failed = 1;
			}
		}

		/* The mode of a file may be relaxed as long as they use it.  */
		for (i = 0; i < NB_READERS; i++) {
			kill(readers[i], SIGKILL);
			waitpid(readers[i], NULL, 0);
		}
		if (failed)
			return 1;

		for (i = 0; i < NB_FILES; i++) {
			if (fstat(fds[i], &statl) < 0) {
				perror("fstat");
				return 1;
			}
			if ((statl.st_mode & 07777) != modes[i % 2]) {
				printf("file %d of batch %d: mode %o instead of %o\n", i, batch,
					statl.st_mode & 07777, modes[i % 2]);
				return 1;
			}
			close(fds[i]);
		}
	}

	puts("ok");
	return 0;
}
