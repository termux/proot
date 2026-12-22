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

#include <sys/uio.h>     /* process_vm_writev(2), */
#include <sys/utsname.h> /* uname(2), */
#include <stdbool.h>     /* bool, */
#include <talloc.h>      /* talloc_*, */

#include "build.h"       /* HAVE_PROCESS_VM, */
#include "syscall/early_exit.h"
#include "syscall/syscall.h"
#include "syscall/sysnum.h"
#include "tracee/tracee.h"
#include "tracee/reg.h"
#include "tracee/abi.h"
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
 * known to depend on nothing but the registers and the memory of the
 * tracee, and for 64-bit tracees on 64-bit kernels.  Everything else
 * keeps stopping twice.  */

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
 * Make the syscall @tracee is entering in its place, and put its result
 * in @result.  Its arguments are translated already.  This function
 * returns false if the tracee has to make it, because the result might
 * not be the same or for lack of support.
 */
static bool make_syscall_for(const Tracee *tracee, word_t *result)
{
	const Sysnum sysnum = get_sysnum(tracee, CURRENT);

	/* Was it replaced with another syscall?  */
	if (sysnum != get_sysnum(tracee, ORIGINAL))
		return false;

	switch (sysnum) {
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
	case PR_getcwd:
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

	print_current_regs(tracee, 4, "early sysexit end");

	return true;
}

#else

bool finish_syscall_at_enter(Tracee *tracee UNUSED, int status UNUSED)
{
	return false;
}

#endif
