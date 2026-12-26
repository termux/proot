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

#include <errno.h>            /* E*, */
#include <inttypes.h>         /* SCNx64, PRIu64, */
#include <stdbool.h>          /* bool, */
#include <stdint.h>           /* uint*_t, */
#include <stdio.h>            /* fopen(3), fgets(3), sscanf(3), snprintf(3), */
#include <signal.h>           /* SIGTRAP, */
#include <sys/ptrace.h>       /* PTRACE_EVENT_*, */

#include "syscall/rerun.h"
#include "syscall/sysnum.h"
#include "tracee/tracee.h"
#include "tracee/event.h"
#include "tracee/reg.h"
#include "tracee/abi.h"
#include "cli/note.h"
#include "arch.h"

#include "attribute.h"
#include "compat.h"

/* Some kernels consider that a tracee has a signal to handle, although
 * there's none, from any of its ptrace stops until it is back to
 * user-space.  Linux 5.2 was released with the freezer of the cgroups v2
 * and with the fix of this very bug, "signal: unconditionally leave the
 * frozen state in ptrace_stop()", but many builds of Linux 4.14 for
 * Android have got only the former.
 *
 * PRoot stops its tracees when they enter a syscall, so the ones that
 * can be interrupted always are.  clone(2) never succeeds: the kernel
 * restarts it, PRoot stops the tracee again, and so on.  This is also
 * the case of splice(2) and sendfile(2), which look for signals before
 * they move anything.  wait4(2) does the same until there's something to
 * report.
 *
 * The only way out is not to stop the tracee when it enters this syscall
 * again.  Since this is up to the seccomp filter, which can't be changed
 * once it is installed, PRoot puts a mark in the arguments and the filter
 * allows any syscall that has it.  This mark is the upper half of the
 * first argument: the kernel ignores it as this argument is an "int", or
 * the flags of clone(2), and nobody else can see it since the result of
 * the syscall is written to the same register.  That's why this is done
 * for 64-bit tracees on AArch64 only.
 *
 * Ptracees are left out: PRoot doesn't use seccomp for them, it stops
 * them at any syscall since their ptracer may want to know about it.  */

#if defined(UNSTOPPED_SYSCALL_MARK)

/* Results of a syscall that was interrupted, only tracers see them.  */
#ifndef ERESTARTSYS
#define ERESTARTSYS	512
#endif
#ifndef ERESTARTNOINTR
#define ERESTARTNOINTR	513
#endif

/* What the first fork-like syscall has told about the kernel.  */
static enum {
	KERNEL_IS_UNKNOWN = 0,
	KERNEL_IS_SOUND,
	KERNEL_IS_DEFECTIVE
} kernel_state = KERNEL_IS_UNKNOWN;

/* True once a syscall was marked, for any tracee.  */
static bool is_mark_used = false;

/**
 * Tell whether the kernel may be one of those described above.
 */
bool may_kernel_interrupt_syscalls(void)
{
	return is_kernel_older_than(5, 2);
}

/**
 * Tell whether the thread @pid has a signal to handle.  This function
 * returns -1 if that's unknown.
 */
static int has_signal_to_handle(pid_t pid)
{
	uint64_t private = 0;
	uint64_t shared = 0;
	uint64_t blocked;
	int result = -1;
	char path[64];
	char line[128];
	FILE *file;

	snprintf(path, sizeof(path), "/proc/%d/status", pid);
	file = fopen(path, "r");
	if (file == NULL)
		return -1;

	/* The mask comes after the pending signals.  */
	while (result < 0 && fgets(line, sizeof(line), file) != NULL) {
		if (   sscanf(line, "SigPnd: %" SCNx64, &private) != 1
		    && sscanf(line, "ShdPnd: %" SCNx64, &shared) != 1
		    && sscanf(line, "SigBlk: %" SCNx64, &blocked) == 1)
			result = (((private | shared) & ~blocked) != 0);
	}
	fclose(file);

	return result;
}

/**
 * Tell whether the kernel has interrupted the fork-like syscall @tracee
 * is leaving, which had this @result, for no reason.
 */
static bool is_fork_interrupted(const Tracee *tracee, int result)
{
	/* The kernels that do this do it every time.  */
	if (result > 0 && kernel_state == KERNEL_IS_UNKNOWN)
		kernel_state = KERNEL_IS_SOUND;

	if (result != -ERESTARTNOINTR)
		return false;

	/* Once this is known, whether there's a signal too doesn't matter:
	 * this syscall starts again in any case, but it might never succeed
	 * if signals keep coming.  For the same reason, it doesn't matter
	 * much if a sound kernel is taken for a defective one, because
	 * another thread has got the signal.  */
	if (kernel_state == KERNEL_IS_UNKNOWN) {
		if (has_signal_to_handle(tracee->pid) == 1)
			return false;
		kernel_state = KERNEL_IS_DEFECTIVE;
	}

	return true;
}

/**
 * Tell whether PRoot might have to make @tracee run again a syscall that
 * was interrupted for no reason.  This can be done only if it reaches the
 * exit stage of this syscall.
 */
bool may_have_to_rerun(const Tracee *tracee)
{
	return (   tracee->seccomp == ENABLED
		&& !is_32on64_mode(tracee)
		&& tracee->as_ptracee.ptracer == NULL
		&& kernel_state != KERNEL_IS_SOUND
		&& may_kernel_interrupt_syscalls());
}

/**
 * Make @tracee run the syscall it is leaving once more, without being
 * stopped by PRoot when it enters it, if the kernel has interrupted this
 * syscall for no reason: see the explanation above.  This has to be
 * called at the end of the exit stage.
 */
void rerun_interrupted_syscall(Tracee *tracee)
{
	word_t argument;
	int result;

	if (   !may_have_to_rerun(tracee)
	    || tracee->chain.syscalls != NULL
	    || tracee->restore_original_regs_after_seccomp_event
	    || tracee->sysexit_from_sigsys)
		return;

	result = (int) peek_reg(tracee, CURRENT, SYSARG_RESULT);

	switch (get_sysnum(tracee, ORIGINAL)) {
	case PR_clone:
		if (!is_fork_interrupted(tracee, result))
			return;

		/* PRoot has removed some of its flags.  */
		argument = peek_reg(tracee, MODIFIED, SYSARG_1);
		start_forking(tracee);
		break;

	case PR_clone3:
		if (!is_fork_interrupted(tracee, result))
			return;

		/* Its first argument is an address, there's no room for
		 * the mark.  Programs know how to do without this syscall
		 * since kernels this old aren't supposed to have it.  */
		poke_reg(tracee, SYSARG_RESULT, (word_t) -ENOSYS);
		return;

	case PR_wait4:
		/* A signal may have to interrupt it for good.  */
		if (result != -ERESTARTSYS || has_signal_to_handle(tracee->pid) != 0)
			return;

		/* PRoot has to answer it, see translate_wait_enter().  */
		if (tracee->as_ptracer.nb_ptracees != 0)
			return;

		/* One of its children may become its ptracee meanwhile,
		 * see PTRACE_TRACEME in translate_ptrace_exit().  */
		tracee->as_ptracer.waits_in = WAITS_IN_KERNEL;

		argument = peek_reg(tracee, ORIGINAL, SYSARG_1);
		break;

	case PR_splice:
	case PR_sendfile:
	case PR_sendfile64:
		if (result != -ERESTARTSYS || has_signal_to_handle(tracee->pid) != 0)
			return;

		argument = peek_reg(tracee, ORIGINAL, SYSARG_1);
		break;

	default:
		return;
	}

	VERBOSE(tracee, 4, "vpid %" PRIu64 ": interrupted for no reason, running it again",
		tracee->vpid);

	/* The kernel doesn't restart this syscall by itself since its
	 * result was replaced.  */
	poke_reg(tracee, SYSARG_RESULT, (uint32_t) argument
				| (word_t) UNSTOPPED_SYSCALL_MARK << 32);
	poke_reg(tracee, INSTR_POINTER, peek_reg(tracee, ORIGINAL, INSTR_POINTER)
				- get_systrap_size(tracee));

	tracee->is_rerunning_syscall = true;
	is_mark_used = true;
}

/**
 * Tell whether the first argument in the current registers of @tracee
 * has the mark.
 */
static bool has_mark(const Tracee *tracee)
{
	return (peek_reg(tracee, CURRENT, SYSARG_1) >> 32 == UNSTOPPED_SYSCALL_MARK);
}

/**
 * Make the state of @tracee, which has just created a child with a
 * syscall PRoot has marked, be the same as if it had been stopped by
 * PRoot when it has entered this syscall.
 */
static void enter_marked_fork(Tracee *tracee)
{
	/* The kernel has restarted clone(2) after a signal handler, and
	 * PRoot has handled the syscalls of this latter since then.  */
	if (!tracee->is_rerunning_syscall) {
		if (fetch_regs(tracee) < 0 || !has_mark(tracee))
			return;

		poke_reg(tracee, SYSARG_1, (uint32_t) peek_reg(tracee, CURRENT, SYSARG_1));
		save_current_regs(tracee, ORIGINAL);
		save_current_regs(tracee, MODIFIED);

		/* Not start_forking(): its child may be waiting already,
		 * so this syscall must not look newer than this child.  */
		tracee->is_forking = true;
	}

	tracee->is_rerunning_syscall = false;
	tracee->has_marked_fork = false;
	tracee->sysexit_pending = true;
	tracee->status = 1;
}

/**
 * Take into account that @tracee, which might be running a syscall again
 * (see the function above), is stopped by the given @event.  This has to
 * be called before anything looks at its registers.
 */
void check_rerun_syscall(Tracee *tracee, int event)
{
	if (!is_mark_used)
		return;

	switch (event) {
	case SIGTRAP | PTRACE_EVENT_FORK  << 8:
	case SIGTRAP | PTRACE_EVENT_VFORK << 8:
	case SIGTRAP | PTRACE_EVENT_CLONE << 8:
		enter_marked_fork(tracee);
		return;

	case SIGTRAP | PTRACE_EVENT_EXIT << 8:
		/* If it was killed in the middle of this syscall, it may
		 * have created a child that the kernel didn't report: it
		 * still counts as forking, see kill_lost_children().  */
		return;

	default:
		break;
	}

	if (!tracee->is_rerunning_syscall || fetch_regs(tracee) < 0)
		return;

	if (has_mark(tracee)) {
		/* A signal came before this syscall was over, or even
		 * before it started.  clone(2) starts again once this
		 * signal is handled.  It keeps the mark, otherwise it
		 * might never succeed if signals keep coming.  PRoot
		 * recognizes it by this mark if it succeeds after the
		 * syscalls of a handler, see enter_marked_fork().  */
		if (   get_sysnum(tracee, ORIGINAL) == PR_clone
		    && tracee->as_ptracee.ptracer == NULL) {
			tracee->has_marked_fork = true;
			return;
		}

		/* The other syscalls start again too, unless the handler
		 * prevents it.  PRoot has to know about wait4(2) if it
		 * has sent this signal: see interrupt_wait().  */
		poke_reg(tracee, SYSARG_1, peek_reg(tracee, ORIGINAL, SYSARG_1));
		tracee->restore_original_regs = false;
		(void) push_specific_regs(tracee, false);
	}

	/* Otherwise, it's over: the event is about something else.  */
	tracee->is_rerunning_syscall = false;
	tracee->is_forking = false;
	tracee->as_ptracer.waits_in = DOESNT_WAIT;
}

#endif /* defined(UNSTOPPED_SYSCALL_MARK) */
