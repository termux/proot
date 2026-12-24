#if defined(__ANDROID__) || defined(__BIONIC__)

#include <stdint.h>       /* UINT32_MAX,  */
#include <stdlib.h>
#include <string.h>       /* memset(3), strcmp(3),  */
#include <signal.h>
#include <unistd.h>
#include <sys/syscall.h>  /* __NR_memfd_create,  */
#include <linux/ashmem.h> /* ASHMEM_GET_SIZE,  */
#include <linux/memfd.h>  /* MFD_CLOEXEC  */

#include <talloc.h>

#include "extension/extension.h"
#include "path/path.h"
#include "tracee/mem.h"
#include "tracee/seccomp.h"
#include "tracee/statx.h"
#include "syscall/chain.h"
#include "syscall/syscall.h" /* set_sysarg_data,  */
#include "tracee/abi.h"

enum AshmemMemfdChainState {
	CS_IDLE,
	CS_STAT_ENTERED,
	CS_STAT_CHAINED_IOCTL
};

typedef struct {
	bool memfd_supported;
	enum AshmemMemfdChainState chain_state;
	int fd;
	word_t addr;
} AshmemMemfdState;

static FilteredSysnum filtered_sysnums[] = {
	{ PR_memfd_create,		0 },
	{ PR_ftruncate,		0 },
	{ PR_ftruncate64,	0 },
	{ PR_fstat,		0 },
	{ PR_fstat64,		0 },
	FILTERED_SYSNUM_END,
};

static int detect_memfd_support() {
	const char *assume_unsupported = getenv("PROOT_ASSUME_MEMFD_UNSUPPORTED");
	if (assume_unsupported != NULL) {
		if (0 == strcmp(assume_unsupported, "1")) {
			return 0;
		}
		if (0 == strcmp(assume_unsupported, "0")) {
			return 1;
		}
	}

	int reply_pipe[2];
	int status = pipe(reply_pipe);
	if (status < 0) {
		return -1;
	}

	status = fork();
	if (status < 0) {
		close(reply_pipe[0]);
		close(reply_pipe[1]);
		return -1;
	}

	if (status == 0) {
		/** Child process. Close readable end of pipe.  */
		close(reply_pipe[0]);

		/** Attempt creating memfd.  */
		signal(SIGSYS, SIG_DFL);
		int memfd = syscall(__NR_memfd_create, "support_probe", 0);

		/** Send message to parent on success.  */
		if (memfd >= 0) {
			write(reply_pipe[1], "\x01", 1);
			close(memfd);
		}
		close(reply_pipe[1]);
		_exit(0);
	}

	/** Parent process.  */
	close(reply_pipe[1]);
	char reply_value = 0;
	read(reply_pipe[0], &reply_value, 1);
	close(reply_pipe[0]);
	return reply_value == 1;
}

static bool is_ashmem_fd(Tracee *tracee, int fd) {
	char path[PATH_MAX] = {};
	if (readlink_proc_pid_fd(tracee->pid, fd, path) < 0) {
		return false;
	}
	return 0 == strcmp(path, "/dev/ashmem");
}

/**
 * Return true if @tracee is a 32-bit process, whatever PRoot is.
 */
static bool is_32bit(const Tracee *tracee) {
	return sizeof_word(tracee) == sizeof(uint32_t);
}

/**
 * Return the length @tracee gives to the ftruncate(2) or ftruncate64(2)
 * it is entering.
 */
static int64_t get_ftruncate_length(const Tracee *tracee) {
	word_t length = peek_reg(tracee, CURRENT, SYSARG_2);

	if (get_sysnum(tracee, CURRENT) == PR_ftruncate64) {
		/* Only 32-bit processes have this syscall, their 64-bit
		 * arguments are made of two registers.  On ARM, the
		 * first one has to be even: the 2nd argument is unused.  */
#if defined(ARCH_ARM_EABI) || defined(ARCH_ARM64)
		const Reg low = SYSARG_3, high = SYSARG_4;
#else
		const Reg low = SYSARG_2, high = SYSARG_3;
#endif
		return (int64_t) (((uint64_t) peek_reg(tracee, CURRENT, high) << 32)
				| (uint32_t) peek_reg(tracee, CURRENT, low));
	}

	return is_32bit(tracee) ? (int32_t) length : (int64_t) length;
}

/**
 * Return the offset of the "st_size" field in the structure filled by the
 * fstat(2), fstat64(2) or fstatat(2) @tracee is entering.
 */
static size_t offsetof_stat_size(const Tracee *tracee) {
	if (!is_32bit(tracee))
		return offsetof(struct stat, st_size);

	/* The old struct stat, that only fstat(2) still uses.  */
	if (get_sysnum(tracee, CURRENT) == PR_fstat)
		return 20;

	/* struct stat64: ARM aligns the 64-bit fields on 8 bytes.  */
#if defined(ARCH_ARM_EABI) || defined(ARCH_ARM64)
	return 48;
#else
	return 44;
#endif
}

static void ashmem_memfd_handle_stat(Extension *extension, Tracee *tracee, int fd, Reg stat_reg) {
	if (is_ashmem_fd(tracee, fd)) {
		AshmemMemfdState *state = talloc_get_type_abort(extension->config, AshmemMemfdState);
		state->chain_state = CS_STAT_ENTERED;
		state->fd = fd;
		state->addr = peek_reg(tracee, CURRENT, stat_reg) + offsetof_stat_size(tracee);
		tracee->sysexit_pending = true;
		tracee->restart_how = PTRACE_SYSCALL;
	}
}

static int ashmem_memfd_handle_memfd_create(Extension *extension, Tracee *tracee, bool from_sigsys) {
	AshmemMemfdState *state = talloc_get_type_abort(extension->config, AshmemMemfdState);
	if (!state->memfd_supported) {
		word_t flags = peek_reg(tracee, CURRENT, SYSARG_2);
		set_sysnum(tracee, PR_openat);
		set_sysarg_data(tracee, "/dev/ashmem", 12, SYSARG_2);
		poke_reg(tracee, SYSARG_1, AT_FDCWD);
		poke_reg(tracee, SYSARG_3, O_RDWR | ((flags & MFD_CLOEXEC) ? O_CLOEXEC : 0));
		poke_reg(tracee, SYSARG_4, 0);
		if (from_sigsys) {
			restart_syscall_after_seccomp(tracee);
			/* Skip further processing (such as forcing syscall result) from SIGSYS handler.  */
			return 2;
		}
	}
	return 0;
}

static void ashmem_memfd_handle_syscall(Extension *extension) {
	Tracee *tracee = TRACEE(extension);
	switch (get_sysnum(tracee, CURRENT)) {
	case PR_memfd_create:
	{
		ashmem_memfd_handle_memfd_create(extension, tracee, false);
		break;
	}
	case PR_ftruncate:
	case PR_ftruncate64:
	{
		int fd = peek_reg(tracee, CURRENT, SYSARG_1);
		if (is_ashmem_fd(tracee, fd)) {
			const int64_t length = get_ftruncate_length(tracee);

			/* The driver takes a "size_t".  Leave this
			 * syscall as is if the length isn't a valid one:
			 * the kernel fails with EINVAL then, as it does
			 * whatever the length for what isn't a file.  */
			if (length < 0 || (is_32bit(tracee) && length > UINT32_MAX))
				break;

			set_sysnum(tracee, PR_ioctl);
			poke_reg(tracee, SYSARG_3, length);
			poke_reg(tracee, SYSARG_2, ASHMEM_SET_SIZE);

			/* The tracee expects to find its registers as
			 * they were, only the exit stage restores the
			 * two that were just replaced.  */
			tracee->sysexit_pending = true;
			tracee->restart_how = PTRACE_SYSCALL;
		}
		break;
	}
	case PR_fstat:
	case PR_fstat64:
		ashmem_memfd_handle_stat(extension, tracee, peek_reg(tracee, CURRENT, SYSARG_1), SYSARG_2);
		break;
	case PR_fstatat64:
	case PR_newfstatat:
	{
		int fd = peek_reg(tracee, CURRENT, SYSARG_1);
		if (
				fd >= 0 &&
				/** Is path argument an empty string?  */
				!(peek_word(tracee, peek_reg(tracee, CURRENT, SYSARG_2)) & 0xFF)
		   ) {
			ashmem_memfd_handle_stat(extension, tracee, fd, SYSARG_3);
		}
		break;
	}
	default:
		break;
	}
}

static void ashmem_memfd_handle_stat_exit(Tracee *tracee, AshmemMemfdState *state) {
	if (peek_reg(tracee, CURRENT, SYSARG_RESULT) || peek_word(tracee, state->addr)) {
		state->chain_state = CS_IDLE;
		return;
	}

	register_chained_syscall(tracee, PR_ioctl, state->fd, ASHMEM_GET_SIZE, 0, 0, 0, 0);
	state->chain_state = CS_STAT_CHAINED_IOCTL;
}

/**
 * Ask the driver for the size of the "memfd" that the statx(2) made by
 * @tracee is about, if any: the kernel, or PRoot when it emulates this
 * syscall, only knows that "/dev/ashmem" is a device.  This function
 * returns -errno if an error occurred, otherwise 0.
 */
static int ashmem_memfd_handle_statx(Extension *extension, Tracee *tracee,
				const struct statx_syscall_state *stats)
{
	AshmemMemfdState *state = talloc_get_type_abort(extension->config, AshmemMemfdState);
	const word_t address = peek_reg(tracee, ORIGINAL, SYSARG_5);
	int status;

	if (   stats->fd < 0
	    || strcmp(stats->host_path, "/dev/ashmem") != 0
	    || (stats->statx_buf.stx_mask & STATX_SIZE) == 0
	    || stats->statx_buf.stx_size != 0)
		return 0;

	/* When this syscall is emulated, nothing checked this address
	 * yet.  The result of the chained syscall would hide the error. */
	status = write_data(tracee, address, &stats->statx_buf, sizeof(stats->statx_buf));
	if (status < 0)
		return status;

	status = register_chained_syscall(tracee, PR_ioctl, stats->fd, ASHMEM_GET_SIZE, 0, 0, 0, 0);
	if (status < 0)
		return status;

	state->addr = address + offsetof(struct statx, stx_size);
	state->chain_state = CS_STAT_CHAINED_IOCTL;
	return 0;
}

int ashmem_memfd_callback(Extension *extension, ExtensionEvent event, intptr_t data1, intptr_t data2)
{
	switch (event) {
	case INITIALIZATION: {
		extension->config = talloc_zero(extension, AshmemMemfdState);
		AshmemMemfdState *state = talloc_get_type_abort(extension->config, AshmemMemfdState);

		memset(state, 0, sizeof(*state));
		state->memfd_supported = detect_memfd_support();

		extension->filtered_sysnums = filtered_sysnums;

		return 0;
	}
	case INHERIT_PARENT: /* Inheritable for sub reconfiguration ...  */
		return 1;

	case INHERIT_CHILD: {
		/* Create configuration in child.  */
		Extension *parent = (Extension *) data1;
		extension->config = talloc_zero(extension, AshmemMemfdState);
		if (extension->config == NULL)
			return -1;

		AshmemMemfdState *old_state = talloc_get_type_abort(parent->config, AshmemMemfdState);
		AshmemMemfdState *state = talloc_get_type_abort(extension->config, AshmemMemfdState);
		state->memfd_supported = old_state->memfd_supported;
	}

	case SYSCALL_ENTER_END:
		ashmem_memfd_handle_syscall(extension);
		return 0;

	case SYSCALL_EXIT_START:
	{
		AshmemMemfdState *state = talloc_get_type_abort(extension->config, AshmemMemfdState);
		switch (state->chain_state) {
			case CS_IDLE:
			case CS_STAT_CHAINED_IOCTL:
				break;
			case CS_STAT_ENTERED:
				ashmem_memfd_handle_stat_exit(TRACEE(extension), state);
				break;
		}
		return 0;
	}
	case SIGSYS_OCC:
	{
		Tracee *tracee = TRACEE(extension);
		if (get_sysnum(tracee, CURRENT) == PR_memfd_create) {
			return ashmem_memfd_handle_memfd_create(extension, tracee, true);
		}
		return 0;
	}
	case SYSCALL_CHAINED_EXIT:
	{
		AshmemMemfdState *state = talloc_get_type_abort(extension->config, AshmemMemfdState);
		if (state->chain_state == CS_STAT_CHAINED_IOCTL) {
			state->chain_state = CS_IDLE;
			Tracee *tracee = TRACEE(extension);
			poke_uint32(tracee, state->addr, peek_reg(tracee, CURRENT, SYSARG_RESULT));
			poke_reg(tracee, SYSARG_RESULT, 0);
		}
		return 0;
	}
	case STATX_SYSCALL:
		return ashmem_memfd_handle_statx(extension, TRACEE(extension),
						(const struct statx_syscall_state *) data1);

	default:
		return 0;
	}
}

#endif /* defined(__ANDROID__) || defined(__BIONIC__) */
