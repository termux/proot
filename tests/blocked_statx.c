/* Usage: blocked_statx DIRECTORY
 *        blocked_statx --trap COMMAND [ARGS...]
 *        blocked_statx --deny COMMAND [ARGS...]
 *
 * The first form checks statx(2) on a file it creates in DIRECTORY, and
 * the syscalls made right after it.  The other forms run COMMAND where
 * statx(2) raises SIGSYS, as Android's app policy did, or fails with
 * ENOSYS, as before Linux 4.11.  Only the statx(2) of the ABI of this
 * program is concerned.  Exit with 125 if there's no such filter, so the
 * test is skipped.  */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

/* The C library may be too old for them.  */
#if defined(__x86_64__)
#define MY_SYS_statx 332
#define MY_ARCH AUDIT_ARCH_X86_64
#elif defined(__i386__)
#define MY_SYS_statx 383
#define MY_ARCH AUDIT_ARCH_I386
#elif defined(__aarch64__)
#define MY_SYS_statx 291
#define MY_ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__)
#define MY_SYS_statx 397
#define MY_ARCH AUDIT_ARCH_ARM
#endif

#define SIZE 12345

static int failed = 0;

static int block_statx(unsigned int action, char *argv[])
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MY_ARCH, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MY_SYS_statx, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, action),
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
}

/* The device @fd is on.  The C library may use statx(2) for this, but the
 * syscall below doesn't: "st_dev" is always the first field, in 64 bits.  */
static unsigned long long get_device(int fd)
{
	unsigned long long stats[32] = { 0 };

#if defined(__LP64__)
	syscall(SYS_fstat, fd, stats);
#else
	syscall(SYS_fstat64, fd, stats);
#endif
	return stats[0];
}

static void check_statx(const char *what, int fd, const char *path)
{
	/* This is a struct statx, "stx_size" is at offset 40 and
	 * "stx_dev_major" at offset 136.  */
	unsigned long long stats[32] = { 0 };
	const unsigned long long device = get_device(fd);
	unsigned int numbers[2];

	errno = 0;
	if (syscall(MY_SYS_statx, fd, path, AT_EMPTY_PATH, 0x7ff, stats) != 0 || stats[5] != SIZE) {
		printf("statx, %s: %s, size %llu\n", what, strerror(errno), stats[5]);
		failed = 1;
		return;
	}

	memcpy(numbers, &stats[17], sizeof(numbers));
	if (numbers[0] != major(device) || numbers[1] != minor(device)) {
		printf("statx, %s: device %u:%u instead of %u:%u\n", what, numbers[0], numbers[1],
			(unsigned int) major(device), (unsigned int) minor(device));
		failed = 1;
	}
}

int main(int argc, char *argv[])
{
	int directory;
	int file;
	int i;

	if (argc > 2 && strcmp(argv[1], "--trap") == 0)
		return block_statx(SECCOMP_RET_TRAP, argv + 2);
	if (argc > 2 && strcmp(argv[1], "--deny") == 0)
		return block_statx(SECCOMP_RET_ERRNO | ENOSYS, argv + 2);

	if (argc != 2)
		return 2;

	directory = open(argv[1], O_RDONLY | O_DIRECTORY);
	file = openat(directory, "file", O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (directory < 0 || file < 0 || ftruncate(file, SIZE) < 0) {
		perror(argv[1]);
		return 1;
	}

	for (i = 1; i <= 10 && !failed; i++) {
		check_statx("descriptor", file, "");

		/* This has to be done once.  */
		if (lseek(file, 1, SEEK_CUR) != i) {
			printf("lseek after statx: %s\n", strerror(errno));
			failed = 1;
		}

		check_statx("path", directory, "file");
	}

	unlinkat(directory, "file", 0);
	return failed;
}
