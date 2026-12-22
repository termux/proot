/* Make the calls of ioctl(2), prctl(2), prlimit64(2) and setrlimit(2)
 * that PRoot handles, plus a few it doesn't, print their results and
 * exit with 1 if one of them isn't what "proot -0" has to give.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/sockios.h>

#ifndef PR_GET_AUXV
#define PR_GET_AUXV 0x41555856
#endif

/* The size of struct termios2, which glibc doesn't define, is encoded
 * in the request.  */
#define TERMIOS2_SIZE 44
#define MY_TCGETS2 _IOC(_IOC_READ, 'T', 0x2A, TERMIOS2_SIZE)

static int failed;

static void check(const char *what, long result, int is_expected)
{
	printf("%s: %ld%s\n", what, result, is_expected ? "" : " UNEXPECTED");
	if (!is_expected)
		failed = 1;
}

static long call(long result)
{
	return (result < 0 ? -errno : result);
}

/* The soft limit of the stack of PRoot, in KiB, the parent of its first
 * tracee.  */
static long proot_stack_limit(void)
{
	char path[64], line[256], soft[64] = "";
	FILE *file;

	snprintf(path, sizeof(path), "/proc/%d/limits", getppid());
	file = fopen(path, "r");
	if (file == NULL)
		return -1;
	while (fgets(line, sizeof(line), file) != NULL)
		sscanf(line, "Max stack size %63s", soft);
	fclose(file);

	return (strcmp(soft, "unlimited") == 0 ? 1L << 30 : atol(soft) / 1024);
}

static void check_stack_limit(const char *what, long size, int with_setrlimit)
{
	struct rlimit limit;

	if (getrlimit(RLIMIT_STACK, &limit) < 0)
		return;
	if (limit.rlim_max != RLIM_INFINITY && limit.rlim_max < (rlim_t) size * 1024)
		return;
	limit.rlim_cur = size * 1024;

#ifdef SYS_setrlimit
	if (with_setrlimit) {
		unsigned long raw[2] = { limit.rlim_cur, limit.rlim_max };
		check(what, call(syscall(SYS_setrlimit, RLIMIT_STACK, raw)), 1);
	}
	else
#endif
		check(what, call(setrlimit(RLIMIT_STACK, &limit)), 1);

	/* PRoot raises its own limit to the one of its tracees.  */
	check("  PRoot's limit follows", proot_stack_limit() >= size, proot_stack_limit() >= size);
}

/* Tell whether root can become root again once it is another user: that
 * is what keeping its capabilities allows with "proot -0".  */
static int keeps_capabilities(int keep)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid == 0) {
		if (keep && prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) < 0)
			_exit(2);
		if (setresuid(1234, 1234, 1234) < 0)
			_exit(3);
		_exit(setresuid(0, 0, 0) == 0);
	}
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

/* Return the AT_EXECFN string prctl(PR_GET_AUXV) gives.  */
static const char *execfn(void)
{
	static unsigned long vectors[512];
	size_t i;

	if (prctl(PR_GET_AUXV, vectors, sizeof(vectors), 0, 0) < 0)
		return NULL;
	for (i = 0; i + 1 < 512 && vectors[i] != 0; i += 2) {
		if (vectors[i] == 31 /* AT_EXECFN */)
			return (const char *) vectors[i + 1];
	}
	return "";
}

int main(int argc, char *argv[])
{
	unsigned char termios2[TERMIOS2_SIZE * 2];
	struct rlimit limit;
	char name[16] = "";
	struct ifreq ifreq;
	const char *path;
	long before;
	int fd;

	if (argc != 1)
		return 0;

	before = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
	check("set dumpable", call(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)), 1);
	check("  still dumpable", prctl(PR_GET_DUMPABLE, 0, 0, 0, 0),
		prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == before);

	check("keep capabilities", keeps_capabilities(1), keeps_capabilities(1) == 1);
	check("drop capabilities", keeps_capabilities(0), keeps_capabilities(0) == 0);

	/* The kernel says 1 from the start, because of PRoot's filter.  */
	before = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
	check("no new privileges", before, before == 0);
	check("  set", call(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)), 1);
	before = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
	check("  get", before, before == 1);

	/* Without PRoot's help, this is the path of its loader.  Linux
	 * < 6.4 doesn't support this operation.  */
	path = execfn();
	if (path != NULL)
		check("program path in the ELF auxiliary vectors", 0, strcmp(path, argv[0]) == 0);

	before = proot_stack_limit();
	if (before > 0 && before < (1L << 29)) {
		check_stack_limit("prlimit64", before + 512, 0);
		check_stack_limit("setrlimit", before + 1024, 1);
	}

	/* These don't matter to PRoot.  */
	check("get stack limit", call(getrlimit(RLIMIT_STACK, &limit)), 1);
	check("get limit of open files", call(getrlimit(RLIMIT_NOFILE, &limit)), 1);
	check("set limit of open files", call(setrlimit(RLIMIT_NOFILE, &limit)), 1);
	check("set name", call(prctl(PR_SET_NAME, "filter", 0, 0, 0)), 1);
	before = call(prctl(PR_GET_NAME, name, 0, 0, 0));
	check("get name", before, strcmp(name, "filter") == 0);
	check("isatty", isatty(0), 1);

	/* Some Android devices deny this request to applications, but not
	 * TCGETS.  */
	fd = open("/dev/ptmx", O_RDWR | O_NOCTTY);
	if (fd >= 0) {
		before = call(ioctl(fd, MY_TCGETS2, termios2));
		check("TCGETS2", before, before == 0);
		close(fd);
	}

	/* Android may deny this one too.  */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd >= 0) {
		memset(&ifreq, 0, sizeof(ifreq));
		strcpy(ifreq.ifr_name, "lo");
		check("SIOCGIFINDEX", call(ioctl(fd, SIOCGIFINDEX, &ifreq)), 1);
		check("  index", ifreq.ifr_ifindex, 1);
		close(fd);
	}

	return failed;
}
