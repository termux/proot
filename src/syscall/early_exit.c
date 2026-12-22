/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * This file is part of PRoot.
 *
 * Copyright (C) 2015 STMicroelectronics
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301 USA.
 */

#include <fcntl.h>            /* AT_*, */
#include <linux/capability.h> /* struct __user_cap_*, */
#include <sys/syscall.h>      /* SYS_*, */
#include <sys/uio.h>          /* process_vm_writev(2), */
#include <sys/utsname.h>      /* uname(2), */
#include <ctype.h>            /* isdigit(3), */
#include <errno.h>            /* errno, E*, */
#include <limits.h>           /* PATH_MAX, */
#include <stdbool.h>          /* bool, */
#include <stdint.h>           /* uint64_t, */
#include <stdio.h>            /* snprintf(3), */
#include <string.h>           /* strncmp(3), */
#include <unistd.h>           /* syscall(2), getres*id(2), readlink(2), */
#include <talloc.h>           /* talloc_*, */

#include "build.h"            /* HAVE_PROCESS_VM, */
#include "syscall/early_exit.h"
#include "syscall/syscall.h"
#include "syscall/sysnum.h"
#include "tracee/tracee.h"
#include "tracee/reg.h"
#include "tracee/abi.h"
#include "tracee/mem.h"
#include "arch.h"

#include "attribute.h"

/* A syscall whose exit stage PRoot handles stops its tracee twice: when
 * it enters the kernel, and once the kernel is done.  Each stop costs
 * several context switches, ie. most of the time PRoot adds to a
 * syscall, and the second one is useless if the result is known at the
 * first one: PRoot answers the syscall itself, or it can make it in
 * place of the tracee.  Both stages are then handled in a row and the
 * kernel skips the syscall.
 *
 * This is only done for a few frequent syscalls, whose exit stage is
 * known to need nothing from the kernel but their result, and for 64-bit
 * tracees on 64-bit kernels.  Everything else keeps stopping twice.  */

#if defined(ARCH_X86_64) || defined(ARCH_ARM64)

/**
 * Copy @size bytes of @data to @address in the memory of @tracee, the
 * way the kernel does for the result of a syscall.  Unlike write_data(),
 * this function doesn't fall back to ptrace(2), which writes to
 * read-only memory too: it returns false if a byte couldn't be written.
 */
static bool write_result(const Tracee *tracee UNUSED, word_t address UNUSED,
			const void *data UNUSED, size_t size UNUSED)
{
#if defined(HAVE_PROCESS_VM)
	const struct iovec local  = { .iov_base = (void *) data, .iov_len = size };
	const struct iovec remote = { .iov_base = (void *) address, .iov_len = size };

	return process_vm_writev(tracee->pid, &local, 1, &remote, 1, 0) == (ssize_t) size;
#else
	return false;
#endif
}

/**
 * Check whether the kernel answers PRoot as it would answer its tracees
 * about the files of the host.  They always are in the namespaces and in
 * the root directory of PRoot, and they have the same identity unless
 * PRoot has privileges, that a tracee may have dropped.
 */
static bool is_unprivileged(void)
{
	static int unprivileged = -1;

	if (unprivileged < 0) {
		struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
		struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3];
		uid_t ruid, euid, suid;
		gid_t rgid, egid, sgid;

		unprivileged = getresuid(&ruid, &euid, &suid) == 0
			&& getresgid(&rgid, &egid, &sgid) == 0
			&& euid != 0 && ruid == euid && suid == euid
			&& rgid == egid && sgid == egid
			&& syscall(SYS_capget, &header, caps) == 0
			&& caps[0].permitted == 0 && caps[1].permitted == 0;
	}

	return unprivileged;
}

/**
 * Get the path the argument @reg of the syscall @tracee is entering
 * points to.  This function returns false if @tracee has to make this
 * syscall: "/proc" isn't the same for all processes, and an empty path
 * isn't translated.
 */
static bool get_translated_path(const Tracee *tracee, char path[PATH_MAX], Reg reg)
{
	return read_path(tracee, path, peek_reg(tracee, CURRENT, reg)) > 0
		&& path[0] == '/'
		&& (strncmp(path, "/proc", 5) != 0 || (path[5] != '/' && path[5] != '\0'));
}

/* Size of the structure the kernel fills in, the libc may have its own
 * one.  All the syscalls handled here use the same.  */
#if defined(ARCH_X86_64)
#    define SIZEOF_KERNEL_STAT 144
#else
#    define SIZEOF_KERNEL_STAT 128
#endif

/**
 * Make fstatat(2) on the host @path in place of @tracee, @address is
 * where it expects the metadata.  See make_syscall_for() about @result
 * and the returned value.
 */
static bool make_stat_for(const Tracee *tracee, const char *path, int flags,
			word_t address, word_t *result)
{
	uint64_t stats[SIZEOF_KERNEL_STAT / sizeof(uint64_t)];

	if (syscall(SYS_newfstatat, AT_FDCWD, path, stats, flags) < 0) {
		/* Let the tracee find out about the other errors, they
		 * might be specific to PRoot.  */
		if (errno != ENOENT && errno != ENOTDIR)
			return false;

		*result = (word_t) -errno;
		return true;
	}

	/* The kernel has to report bad addresses.  */
	if (!write_result(tracee, address, stats, sizeof(stats)))
		return false;

	*result = 0;
	return true;
}

/**
 * Make fstat(2) on the descriptor @fd of @tracee in its place, see the
 * function above.
 */
static bool make_fstat_for(const Tracee *tracee, int fd, word_t address, word_t *result)
{
	char path[64]; /* 64 > sizeof("/proc//fd/") + 2 * sizeof(#ULONG_MAX) */

	if (fd < 0)
		return false;

	/* This isn't about the path of the file, but about the file
	 * itself, even if it was removed or if it never had a name.  */
	snprintf(path, sizeof(path), "/proc/%d/fd/%d", tracee->pid, fd);

	/* The error isn't the same for a bad descriptor.  */
	return make_stat_for(tracee, path, 0, address, result) && *result == 0;
}

/**
 * Make readlink(2) on the host @path in place of @tracee, @address is
 * where it expects the content of the link, @size bytes at most.  See
 * make_syscall_for() about @result and the returned value.
 */
static bool make_readlink_for(const Tracee *tracee, const char *path,
			word_t address, int size, word_t *result)
{
	char referee[PATH_MAX];
	ssize_t length;

	/* The kernel has to report bad sizes.  */
	if (size <= 0)
		return false;

	length = readlink(path, referee, sizeof(referee));
	if (length < 0) {
		/* See make_stat_for().  */
		if (errno != EINVAL && errno != ENOENT && errno != ENOTDIR)
			return false;

		*result = (word_t) -errno;
		return true;
	}

	/* This may be "self" or "thread-self" in a procfs which isn't
	 * mounted on "/proc": they lead to the process that asks.  */
	if (length == 0 || isdigit((unsigned char) referee[0]))
		return false;

	if (length > size)
		length = size;

	/* The kernel has to report bad addresses.  */
	if (!write_result(tracee, address, referee, length))
		return false;

	*result = length;
	return true;
}

/**
 * Make the syscall @tracee is entering in its place, and put its result
 * in @result.  Its arguments are translated already.  This function
 * returns false if the tracee has to make it, because the result might
 * not be the same or for lack of support.
 */
static bool make_syscall_for(const Tracee *tracee, word_t *result)
{
	const Sysnum sysnum = get_sysnum(tracee, CURRENT);
	char path[PATH_MAX];

	/* Was it replaced with another syscall?  */
	if (sysnum != get_sysnum(tracee, ORIGINAL))
		return false;

	switch (sysnum) {
	case PR_stat:
	case PR_lstat:
		return is_unprivileged()
			&& get_translated_path(tracee, path, SYSARG_1)
			&& make_stat_for(tracee, path, sysnum == PR_lstat ? AT_SYMLINK_NOFOLLOW : 0,
					 peek_reg(tracee, CURRENT, SYSARG_2), result);

	case PR_fstat:
		return is_unprivileged()
			&& make_fstat_for(tracee, peek_reg(tracee, CURRENT, SYSARG_1),
					  peek_reg(tracee, CURRENT, SYSARG_2), result);

	case PR_fstatat64:
	case PR_newfstatat: {
		const int flags = peek_reg(tracee, CURRENT, SYSARG_4);

		if (   !is_unprivileged()
		    || (flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT)) != 0)
			return false;

		/* This is how some C libraries implement fstat(3).  */
		if (   (flags & AT_EMPTY_PATH) != 0
		    && read_path(tracee, path, peek_reg(tracee, CURRENT, SYSARG_2)) == 1)
			return make_fstat_for(tracee, peek_reg(tracee, CURRENT, SYSARG_1),
					      peek_reg(tracee, CURRENT, SYSARG_3), result);

		return get_translated_path(tracee, path, SYSARG_2)
			&& make_stat_for(tracee, path, flags,
					 peek_reg(tracee, CURRENT, SYSARG_3), result);
	}

	case PR_readlink:
		return is_unprivileged()
			&& get_translated_path(tracee, path, SYSARG_1)
			&& make_readlink_for(tracee, path, peek_reg(tracee, CURRENT, SYSARG_2),
					     peek_reg(tracee, CURRENT, SYSARG_3), result);

	case PR_readlinkat:
		return is_unprivileged()
			&& get_translated_path(tracee, path, SYSARG_2)
			&& make_readlink_for(tracee, path, peek_reg(tracee, CURRENT, SYSARG_3),
					     peek_reg(tracee, CURRENT, SYSARG_4), result);

	case PR_uname: {
		struct utsname utsname;

		/* The result depends on the personality of the tracee,
		 * but the exit stage of this syscall is handled only
		 * when kompat overwrites it entirely.  */
		if (   uname(&utsname) < 0
		    || !write_result(tracee, peek_reg(tracee, CURRENT, SYSARG_1),
				     &utsname, sizeof(utsname)))
			return false;

		*result = 0;
		return true;
	}

	default:
		return false;
	}
}

/**
 * Handle the exit stage of the syscall @tracee is entering right now, if
 * its result can be known before the kernel executes it.  The enter
 * stage was just handled by translate_syscall_enter(), which returned
 * @status, and the MODIFIED registers are saved.  The syscall is over
 * for PRoot and for the kernel if this function returns true: there's
 * no exit stage to wait for.  Otherwise the tracee has to go on with
 * this syscall as usual, its registers are untouched.
 *
 * This must be called from a stop reported by seccomp, on kernels where
 * this is the only stop left before the syscall is executed.
 */
bool finish_syscall_at_enter(Tracee *tracee, int status)
{
	word_t result;

	if (get_abi(tracee) != ABI_DEFAULT || is_32on64_mode(tracee))
		return false;

	/* Its tracer may want to stop at the exit stage, and to change
	 * the registers before.  */
	if (tracee->as_ptracee.ptracer != NULL)
		return false;

	/* Was the exit stage explicitly requested, or are there other
	 * syscalls to insert?  */
	if (tracee->sysexit_pending || tracee->chain.syscalls != NULL)
		return false;

#ifdef HAS_POKEDATA_WORKAROUND
	/* This syscall is canceled already, and about to be restarted.  */
	if (tracee->pokedata_workaround_cancelled_syscall)
		return false;
#endif

	switch (get_sysnum(tracee, ORIGINAL)) {
	case PR_brk:
	case PR_chdir:
	case PR_fchdir:
	case PR_fstat:
	case PR_fstatat64:
	case PR_getcwd:
	case PR_lstat:
	case PR_newfstatat:
	case PR_readlink:
	case PR_readlinkat:
	case PR_stat:
	case PR_uname:
		break;

	default:
		return false;
	}

	/* Is it rejected, answered, or can it be made by PRoot?  */
	if (status < 0)
		result = (word_t) status;
	else if (is_voided_syscall(tracee, CURRENT))
		result = peek_reg(tracee, CURRENT, SYSARG_RESULT);
	else if (!make_syscall_for(tracee, &result))
		return false;

	/* The syscall number can't be changed on some kernels.  */
	if (skip_syscall(tracee) < 0)
		return false;

	/* From now on, the registers are those of the exit stage.  */
	if (status < 0)
		set_sysnum(tracee, PR_void);
	poke_reg(tracee, SYSARG_RESULT, result);

	/* Do what the event loop does between the two stages: changes
	 * that last as long as the enter stage are reverted here, see
	 * override_permissions() for instance.  */
	TALLOC_FREE(tracee->ctx);
	tracee->ctx = talloc_new(tracee);

	print_current_regs(tracee, 5, "early sysexit start");

	tracee->status = (status < 0 ? status : 1);
	translate_syscall_exit(tracee);
	tracee->status = 0;

#ifdef HAS_POKEDATA_WORKAROUND
	tracee->pokedata_workaround_cancelled_syscall = false;
#endif

	(void) push_regs_of_skipped_syscall(tracee);

	return true;
}

#else

bool finish_syscall_at_enter(Tracee *tracee UNUSED, int status UNUSED)
{
	return false;
}

#endif
