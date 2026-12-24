#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Usage: blocked_ftruncate FILE
 *        blocked_ftruncate --trap COMMAND [ARGS...]
 *
 * The first form checks ftruncate(2) on FILE, which it creates.  The
 * second form runs COMMAND under a seccomp filter that raises SIGSYS on
 * ftruncate(2) of the ABI of this program, as Android's app policy does
 * for the 32-bit ones, which are expected to use ftruncate64(2).  Exit
 * with 125 if there's no such filter, so the test is skipped.  */

#if defined(__i386__)
#define FTRUNCATE_ARCH AUDIT_ARCH_I386
#elif defined(__arm__)
#define FTRUNCATE_ARCH AUDIT_ARCH_ARM
#endif

static int trap_ftruncate(char *argv[])
{
#ifdef FTRUNCATE_ARCH
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FTRUNCATE_ARCH, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ftruncate, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
	    || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) < 0) {
		perror("seccomp");
		return 125;
	}

	execvp(argv[0], argv);
	perror("execvp");
	return 1;
#else
	(void) argv;
	return 125;
#endif
}

static int check(int fd, long length, int expected_errno, long expected_size)
{
	struct stat stats;
	int result;

	errno = 0;
	result = syscall(SYS_ftruncate, fd, length);
	if (result != (expected_errno == 0 ? 0 : -1) || errno != expected_errno) {
		printf("ftruncate(%ld): %d, %s\n", length, result, strerror(errno));
		return 1;
	}

	if (fstat(fd, &stats) < 0 || stats.st_size != expected_size) {
		printf("ftruncate(%ld): size %lld instead of %ld\n", length,
			(long long) stats.st_size, expected_size);
		return 1;
	}

	return 0;
}

int main(int argc, char *argv[])
{
	int failed = 0;
	int fd;

	if (argc > 2 && strcmp(argv[1], "--trap") == 0)
		return trap_ftruncate(argv + 2);

	if (argc != 2)
		return 2;

	fd = open(argv[1], O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		perror(argv[1]);
		return 1;
	}

	failed |= check(fd, 12345, 0, 12345);
	failed |= check(fd, 3, 0, 3);
	failed |= check(fd, -1, EINVAL, 3);

	unlink(argv[1]);
	return failed;
}
