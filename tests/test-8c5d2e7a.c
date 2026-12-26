/* A connect(2) to a named Unix domain socket that blocks, since the
 * backlog of the listener is full, must succeed once restarted after a
 * signal, whether a handler runs or the signal is ignored.  The latter
 * interrupts the syscall of a traced process only.  */

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NB_SIGNALS 5
#define DELAY      20000 /* us */

static int failures = 0;

#define CHECK(condition) do {						\
	if (!(condition)) {						\
		fprintf(stderr, "%s: line %d: %s failed (%s)\n",	\
			scenario, __LINE__, #condition, strerror(errno)); \
		failures++;						\
	}								\
} while (0)

static int server = -1;
static int nb_pending = 0;
static volatile sig_atomic_t ticks = 0;

/* Make room in the backlog: the blocked connect(2) can proceed.  */
static void accept_pending(void)
{
	int i;

	for (i = 0; i < nb_pending; i++) {
		int fd = accept(server, NULL, NULL);
		if (fd >= 0)
			close(fd);
	}
}

/* Overwrite the stack below the one of the interrupted syscall.  */
static void handler(int signo)
{
	volatile char frame[4096];
	int saved_errno = errno;
	size_t i;

	(void) signo;
	for (i = 0; i < sizeof(frame); i++)
		frame[i] = 'A';

	if (++ticks == NB_SIGNALS)
		accept_pending();
	errno = saved_errno;
}

/* Listen at @path and fill the backlog.  */
static int start_server(const char *path, struct sockaddr_un *address)
{
	int i;

	memset(address, 0, sizeof(*address));
	address->sun_family = AF_UNIX;
	strcpy(address->sun_path, path);

	server = socket(AF_UNIX, SOCK_STREAM, 0);
	if (   server < 0
	    || bind(server, (struct sockaddr *) address, sizeof(*address)) < 0
	    || listen(server, 0) < 0
	    || fcntl(server, F_SETFL, O_NONBLOCK) < 0)
		return -1;

	for (i = 0; i < 64; i++) {
		int fd = socket(AF_UNIX, SOCK_STREAM, 0);

		if (fd < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0)
			return -1;

		if (connect(fd, (struct sockaddr *) address, sizeof(*address)) < 0) {
			int is_full = (errno == EAGAIN && i > 0);

			close(fd);
			nb_pending = i;
			return (is_full ? 0 : -1);
		}
	}

	return -1;
}

static void check_connect(const char *scenario, const char *path, int is_ignored)
{
	struct itimerval timer = { { 0, DELAY }, { 0, DELAY } };
	struct sockaddr_un address;
	struct sockaddr_un copy;
	struct sigaction action;
	char buffer = 0;
	pid_t pid = -1;
	int client;
	int peer;
	int status;
	int i;

	if (start_server(path, &address) < 0) {
		fprintf(stderr, "%s: can't fill the backlog: %s\n", scenario, strerror(errno));
		failures++;
		return;
	}
	copy = address;

	client = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(client >= 0);

	memset(&action, 0, sizeof(action));
	action.sa_flags = SA_RESTART;
	ticks = 0;

	if (is_ignored) {
		/* SIGALRM kills a test that is stuck.  */
		action.sa_handler = SIG_DFL;
		sigaction(SIGALRM, &action, NULL);
		sigaction(SIGURG, &action, NULL);
		alarm(30);

		pid = fork();
		if (pid == 0) {
			for (i = 0; i < NB_SIGNALS; i++) {
				usleep(DELAY);
				kill(getppid(), SIGURG);
			}
			usleep(DELAY);
			accept_pending();
			_exit(EXIT_SUCCESS);
		}
		CHECK(pid > 0);
	}
	else {
		action.sa_handler = handler;
		sigaction(SIGALRM, &action, NULL);
		setitimer(ITIMER_REAL, &timer, NULL);
	}

	status = connect(client, (struct sockaddr *) &address, sizeof(address));
	CHECK(status == 0);
	CHECK(memcmp(&address, &copy, sizeof(address)) == 0);

	/* It also stops alarm(2).  */
	memset(&timer, 0, sizeof(timer));
	setitimer(ITIMER_REAL, &timer, NULL);

	if (pid > 0)
		CHECK(waitpid(pid, NULL, 0) == pid);

	/* The server got this very connection.  */
	if (status == 0) {
		peer = accept(server, NULL, NULL);
		CHECK(peer >= 0);
		CHECK(write(client, "x", 1) == 1);
		CHECK(read(peer, &buffer, 1) == 1 && buffer == 'x');
		close(peer);
	}

	close(client);
	close(server);
	CHECK(unlink(path) == 0);
}

int main(void)
{
	const char *tmpdir = getenv("TMPDIR");
	char base[sizeof(((struct sockaddr_un *) 0)->sun_path) - 2];
	char path[sizeof(((struct sockaddr_un *) 0)->sun_path)];
	int length;

	/* TMPDIR is a host path, it may not exist in the guest rootfs.
	 * Neither does /dev/urandom, which mkdtemp(3) needs on old
	 * versions of Android.  */
	length = snprintf(base, sizeof(base), "%s/proot-8c5d2e7a-%d",
			  tmpdir != NULL && access(tmpdir, W_OK) == 0 ? tmpdir : "/tmp",
			  (int) getpid());
	if (length < 0 || (size_t) length >= sizeof(base))
		exit(125);

	if (mkdir(base, 0700) < 0 || chdir(base) < 0) {
		perror(base);
		exit(125);
	}
	snprintf(path, sizeof(path), "%s/s", base);

	check_connect("handler, absolute path", path, 0);
	check_connect("handler, relative path", "s", 0);
	check_connect("ignored, absolute path", path, 1);
	check_connect("ignored, relative path", "s", 1);

	if (chdir("/") < 0 || rmdir(base) < 0) {
		perror(base);
		failures++;
	}

	exit(failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
}
