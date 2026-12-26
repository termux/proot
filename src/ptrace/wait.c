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

#include <sys/ptrace.h> /* PTRACE_*,  */
#include <errno.h>      /* E*, */
#include <assert.h>     /* assert(3), */
#include <stdbool.h>    /* bool, true, false, */
#include <stdint.h>     /* uint64_t, */
#include <inttypes.h>   /* SCNx64, */
#include <signal.h>     /* SIG*, */
#include <sys/syscall.h> /* SYS_tkill, */
#include <unistd.h>     /* syscall(2), getpid(2), */
#include <talloc.h>     /* talloc*, */

#include "ptrace/wait.h"
#include "ptrace/ptrace.h"
#include "syscall/syscall.h"
#include "syscall/sysnum.h"
#include "syscall/chain.h"
#include "tracee/tracee.h"
#include "tracee/event.h"
#include "tracee/reg.h"
#include "tracee/mem.h"

#include "attribute.h"

/* Results of a syscall that a signal has interrupted.  Only tracers see
 * them: the kernel then restarts this syscall or makes it fail with
 * EINTR.  */
#ifndef ERESTARTSYS
#define ERESTARTSYS	512
#endif
#ifndef ERESTARTNOHAND
#define ERESTARTNOHAND	514
#endif

static const char *stringify_event(int event) UNUSED;
static const char *stringify_event(int event)
{
	if (WIFEXITED(event))
		return "exited";
	else if (WIFSIGNALED(event))
		return "signaled";
	else if (WIFCONTINUED(event))
		return "continued";
	else if (WIFSTOPPED(event)) {
		switch ((event & 0xffff00) >> 8) {
		case SIGTRAP:
			return "stopped: SIGTRAP";
		case SIGTRAP | 0x80:
			return "stopped: SIGTRAP: 0x80";
		case SIGTRAP | PTRACE_EVENT_VFORK << 8:
			return "stopped: SIGTRAP: PTRACE_EVENT_VFORK";
		case SIGTRAP | PTRACE_EVENT_FORK  << 8:
			return "stopped: SIGTRAP: PTRACE_EVENT_FORK";
		case SIGTRAP | PTRACE_EVENT_VFORK_DONE  << 8:
			return "stopped: SIGTRAP: PTRACE_EVENT_VFORK_DONE";
		case SIGTRAP | PTRACE_EVENT_CLONE << 8:
			return "stopped: SIGTRAP: PTRACE_EVENT_CLONE";
		case SIGTRAP | PTRACE_EVENT_EXEC  << 8:
			return "stopped: SIGTRAP: PTRACE_EVENT_EXEC";
		case SIGTRAP | PTRACE_EVENT_EXIT  << 8:
			return "stopped: SIGTRAP: PTRACE_EVENT_EXIT";
		case SIGTRAP | PTRACE_EVENT_SECCOMP2 << 8:
			return "stopped: SIGTRAP: PTRACE_EVENT_SECCOMP2";
		case SIGTRAP | PTRACE_EVENT_SECCOMP << 8:
			return "stopped: SIGTRAP: PTRACE_EVENT_SECCOMP";
		case SIGSTOP:
			return "stopped: SIGSTOP";
		default:
			return "stopped: unknown";
		}
	}
	return "unknown";
}

/**
 * Tell whether @event is a PTRACE_EVENT_STOP, see are_tracees_seized().
 */
static bool is_event_stop(int event)
{
	return (WIFSTOPPED(event) && event >> 16 == PTRACE_EVENT_STOP);
}

/**
 * Tell whether @event is a PTRACE_EVENT_STOP that isn't due to a signal
 * that has stopped the process: either it has just started or it got
 * SIGCONT.
 */
bool is_start_or_resume(int event)
{
	return (is_event_stop(event) && WSTOPSIG(event) == SIGTRAP);
}

/**
 * Forget the dead ptracees of @ptracer that the kernel has forgotten.
 *
 * The death of a ptracee is remembered in PTRACER.zombies until its
 * ptracer waits for it.  When the ptracer is its parent too, the kernel
 * also remembers it, as a zombie process, and it is the kernel that
 * reports this death, see update_wait_status().  The ptracer may ask
 * the kernel for it without PRoot being involved though: wait4(2) for
 * the PID of this process or for its group, waitid(2), wait4(2) from
 * another thread, ...  What PRoot remembers is outdated then, and must
 * not be used to answer a later wait4(2).
 */
static void forget_reaped_ptracees(Tracee *ptracer)
{
	Tracee *ptracee;
	Tracee *next;

	/* Items can't be deleted when using LIST_FOREACH.  */
	for (ptracee = LIST_FIRST(&PTRACER.zombies); ptracee != NULL; ptracee = next) {
		next = LIST_NEXT(ptracee, link);

		/* PRoot is the only one to report the death of the
		 * processes that aren't children of their ptracer, or
		 * not anymore, see is_released_unreported().  */
		if (ptracee->parent != ptracer)
			continue;

		/* A zombie process still exists, whereas a living one
		 * is another process that was given the same PID.  */
		if (   kill(ptracee->pid, 0) == 0
		    && get_tracee(ptracer, ptracee->pid, false) == NULL)
			continue;

		detach_from_ptracer(ptracee);
		TALLOC_FREE(ptracee);
	}
}

/**
 * Tell whether PRoot has to report the events of the process @pid to
 * @ptracer, which waits for it with the given @wait_options.
 */
static bool is_emulated_ptracee(const Tracee *ptracer, pid_t pid, word_t wait_options)
{
	const Tracee *ptracee;

	ptracee = get_tracee(ptracer, pid, false);
	if (ptracee != NULL)
		return (PTRACEE.ptracer == ptracer);

	/* It may be dead already, the kernel reports only the death of
	 * the children of @ptracer.  */
	LIST_FOREACH(ptracee, &PTRACER.zombies, link) {
		if (   ptracee->pid == pid
		    && ptracee->parent != ptracer
		    && EXPECTED_WAIT_CLONE(wait_options, ptracee))
			return true;
	}

	return false;
}

/**
 * Tell whether SIGCHLD interrupts the syscall @tracee is entering, ie.
 * whether it doesn't block this signal.
 */
static bool is_interrupted_by_sigchld(const Tracee *tracee)
{
	static bool is_supported = true;
	static bool is_checked = false;
	uint64_t blocked;
	pid_t tracer;

	/* PRoot doesn't emulate the request below, and warns about it: a
	 * nested PRoot must not even try.  */
	if (!is_checked) {
		is_checked = true;
		if (read_proc_status_field(getpid(), "TracerPid: %d", &tracer) && tracer != 0)
			is_supported = false;
	}

	if (!is_supported)
		return false;

	/* It requires Linux >= 3.11.  */
	if (ptrace(PTRACE_GETSIGMASK, tracee->pid, sizeof(blocked), &blocked) < 0) {
		is_supported = (errno == ESRCH);
		return false;
	}

	return ((blocked >> (SIGCHLD - 1)) & 1) == 0;
}

/**
 * Translate the wait syscall made by @ptracer if the expected pid is
 * one of its ptracees, in order to emulate the ptrace mechanism within
 * PRoot: @ptracer sleeps until one of them has something to report,
 * unless this is already the case.  This function returns -errno if an
 * error occured (unsupported request), otherwise 0.
 */
int translate_wait_enter(Tracee *ptracer)
{
	bool is_childless;
	bool has_to_wait;
	word_t options;
	pid_t pid;

	is_childless = PTRACER.is_childless;
	PTRACER.is_childless = false;

	PTRACER.waits_in = WAITS_IN_KERNEL;

	forget_reaped_ptracees(ptracer);

	/* Don't emulate the ptrace mechanism if it's not a ptracer.  */
	if (PTRACER.nb_ptracees == 0)
		return 0;

	/* Don't emulate the ptrace mechanism if the requested pid is
	 * not a ptracee.  */
	pid = (pid_t) peek_reg(ptracer, ORIGINAL, SYSARG_1);
	options = peek_reg(ptracer, ORIGINAL, SYSARG_3);
	if (pid != -1 && !is_emulated_ptracee(ptracer, pid, options))
		return 0;

	PTRACER.waits_in = WAITS_IN_PROOT;

	has_to_wait = (   (options & WNOHANG) == 0
		       && get_stopped_ptracee(ptracer, pid, true, options) == NULL);

	/* Only the kernel can report the children of @ptracer that aren't
	 * its ptracees.  So let it answer first, as it does natively: this
	 * syscall is made as is, except that it must not last if there's
	 * something to report already.  */
	PTRACER.is_kernel_asked = (pid == -1 && !is_childless);

	/* Otherwise, this syscall is canceled at the enter stage in order
	 * to be handled at the exit stage.  */
	if (!has_to_wait) {
		if (PTRACER.is_kernel_asked)
			poke_reg(ptracer, SYSARG_3, options | WNOHANG);
		else
			set_sysnum(ptracer, PR_void);
		return 0;
	}

	/* This ptracer has to wait, but PRoot must not keep it stopped
	 * meanwhile: the kernel delivers no signal to a stopped process,
	 * and doesn't tell PRoot about them.  Even SIGKILL needs PRoot to
	 * restart this process.  So it has to sleep in the kernel until a
	 * signal interrupts it.  If this isn't in the wait(2) it asked for,
	 * make it poll without a timeout or a file descriptor.  The first
	 * argument isn't used then, but the original one is needed to
	 * restart this syscall, see go_on_waiting().  */
	if (!PTRACER.is_kernel_asked) {
		set_sysnum(ptracer, PR_ppoll);
		poke_reg(ptracer, SYSARG_2, 0);
		poke_reg(ptracer, SYSARG_3, 0);
		poke_reg(ptracer, SYSARG_4, 0);
	}

	PTRACER.wait_pid = pid;
	PTRACER.wait_options = options;
	PTRACER.is_woken_by_sigchld = is_interrupted_by_sigchld(ptracer);

	check_wakeup(ptracer);

	return 0;
}

/**
 * Interrupt the wait of @ptracer, whether the kernel or PRoot makes it,
 * for @ptracer to make it again.  This is invisible to it: the event
 * loop discards this signal, which can't be blocked.
 */
void interrupt_wait(Tracee *ptracer)
{
	PTRACER.wait_pid = 0;

	if (syscall(SYS_tkill, ptracer->pid, SIGSTOP) == 0)
		ptracer->sigstop = SIGSTOP_IGNORED;
}

/**
 * Tell whether the SIGSTOP that has stopped @tracee was sent by PRoot:
 * to interrupt a syscall, see interrupt_wait() for instance, or to trace
 * a new tracee, see await_first_stop().
 */
bool is_stopped_by_proot(const Tracee *tracee)
{
	siginfo_t siginfo;

	if (ptrace(PTRACE_GETSIGINFO, tracee->pid, NULL, &siginfo) < 0)
		return false;

	/* The sender is unknown from another PID namespace.  */
	return (siginfo.si_code == SI_TKILL
		&& (siginfo.si_pid == getpid() || siginfo.si_pid == 0));
}

/**
 * Ensure that @ptracer, which is about to sleep until a signal
 * interrupts it, doesn't miss a signal that it got just before.  This
 * happens when PRoot replaces a syscall with another one without going
 * back to @ptracer: signals are then kept until the end of the latter.
 */
void check_wakeup(Tracee *ptracer)
{
	if (PTRACER.wait_pid == 0 || ptracer->chain.suppressed_signal != 0)
		interrupt_wait(ptracer);
}

/**
 * Update pid & wait status of @ptracer's wait(2) for the given
 * @ptracee.  This function returns -errno if an error occurred, 0 if
 * the wait syscall will be restarted (ie. the event is discarded),
 * otherwise @ptracee's pid.
 */
static int update_wait_status(Tracee *ptracer, Tracee *ptracee)
{
	word_t address;
	int result;

	/* Special case: the Linux kernel reports the terminating
	 * event issued by a process to both its parent and its
	 * tracer, except when they are the same.  In this case the
	 * Linux kernel reports the terminating event only once to the
	 * tracing parent ...  */
	if (PTRACEE.ptracer == ptracee->parent
	    && (WIFEXITED(PTRACEE.event4.ptracer.value)
	     || WIFSIGNALED(PTRACEE.event4.ptracer.value))) {
		/* ... So hide this terminating event (toward its
		 * tracer, ie. PRoot) and make the second one appear
		 * (towards its parent, ie. the ptracer).  This will
		 * ensure its exit status is collected from a kernel
		 * point-of-view (ie. it doesn't stay a zombie
		 * forever).
		 *
		 * The wait is restarted for this very process, that PRoot
		 * is about to forget: the kernel could report the death
		 * of another child instead.  __WALL is needed for a
		 * process created by clone(2) without SIGCHLD.  */
		(void) register_chained_syscall(ptracer,
				get_sysnum(ptracer, ORIGINAL),
				ptracee->pid,
				peek_reg(ptracer, ORIGINAL, SYSARG_2),
				peek_reg(ptracer, ORIGINAL, SYSARG_3) | __WALL,
				peek_reg(ptracer, ORIGINAL, SYSARG_4),
				peek_reg(ptracer, ORIGINAL, SYSARG_5),
				peek_reg(ptracer, ORIGINAL, SYSARG_6));

		/* Detach this ptracee from its ptracer, PRoot doesn't
		 * have anything else to emulate.  */
		detach_from_ptracer(ptracee);

		/* Zombies can rest in peace once the ptracer is
		 * notified.  */
		if (PTRACEE.is_zombie)
			TALLOC_FREE(ptracee);

		return 0;
	}

	address = peek_reg(ptracer, ORIGINAL, SYSARG_2);
	if (address != 0) {
		poke_int32(ptracer, address, PTRACEE.event4.ptracer.value);
		if (errno != 0)
			return -errno;
	}

	PTRACEE.event4.ptracer.pending = false;

	/* Be careful; ptracee might get freed before its pid is
	 * returned.  */
	result = ptracee->pid;

	/* Zombies can rest in peace once the ptracer is notified.  */
	if (PTRACEE.is_zombie) {
		detach_from_ptracer(ptracee);
		TALLOC_FREE(ptracee);
	}

	return result;
}

/**
 * Make @ptracer do the same wait again, from its enter stage.  This
 * function returns the value its result register needs for that.
 */
static int wait_again(Tracee *ptracer)
{
	RegVersion version = (ptracer->restore_original_regs_after_seccomp_event
			? ORIGINAL_SECCOMP_REWRITE : ORIGINAL);

	/* Move the instruction pointer back to the original trap, and
	 * restore the only register that isn't restored with others at
	 * the end of the exit stage.  */
	poke_reg(ptracer, INSTR_POINTER, peek_reg(ptracer, CURRENT, INSTR_POINTER)
					- get_systrap_size(ptracer));

	return peek_reg(ptracer, version,
			SYSTRAP_NUM == SYSARG_RESULT ? SYSARG_NUM : SYSARG_1);
}

/**
 * Tell whether the kernel has just reported to @ptracer that its ptracee
 * @pid is stopped.  This is what the parent of a process that isn't
 * traced is told with WUNTRACED, whereas PRoot reports the stops of the
 * ptracees.
 */
static bool is_stop_of_ptracee(Tracee *ptracer, pid_t pid)
{
	const Tracee *ptracee;
	word_t address;
	int status;

	/* The dead ones aren't in the list of tracees anymore.  */
	ptracee = get_tracee(ptracer, pid, false);
	if (ptracee == NULL || PTRACEE.ptracer != ptracer)
		return false;

	address = peek_reg(ptracer, ORIGINAL, SYSARG_2);
	if (address == 0)
		return (peek_reg(ptracer, ORIGINAL, SYSARG_3) & WUNTRACED) != 0;

	status = peek_int32(ptracer, address);
	return (errno == 0 && WIFSTOPPED(status));
}

/**
 * Forget the death of the ptracee @pid, the kernel has just reported it
 * to @ptracer.
 */
static void forget_reported_ptracee(Tracee *ptracer, pid_t pid)
{
	Tracee *ptracee;

	LIST_FOREACH(ptracee, &PTRACER.zombies, link) {
		if (ptracee->pid == pid) {
			detach_from_ptracer(ptracee);
			TALLOC_FREE(ptracee);
			return;
		}
	}
}

/**
 * Make @ptracer wait again since there's nothing to report to it yet.
 * This function returns the value its result register needs for that.
 */
static int go_on_waiting(Tracee *ptracer)
{
	int status;

	/* It isn't back from its sleep: there was something to report at
	 * the enter stage, but the ptracee was killed in the meantime.  */
	if (is_voided_syscall(ptracer, MODIFIED))
		return wait_again(ptracer);

	if (PTRACER.is_kernel_asked) {
		status = (int) peek_reg(ptracer, CURRENT, SYSARG_RESULT);

		/* A signal has interrupted it, the kernel does the rest:
		 * see below.  */
		if (status == -ERESTARTSYS)
			return status;

		/* The kernel doesn't wait for the ptracees that aren't
		 * children of @ptracer, PRoot has to do it.  */
		PTRACER.is_childless = (status == -ECHILD);
		return wait_again(ptracer);
	}

	/* A signal has interrupted its sleep.  Recent kernels report
	 * EFAULT in this case if the first argument isn't an address,
	 * even though there's nothing to read or write there.  Any other
	 * result means that it can't sleep, it must know that.  */
	status = (int) peek_reg(ptracer, CURRENT, SYSARG_RESULT);
	if (status != -ERESTARTNOHAND && status != -EINTR && status != -EFAULT)
		return status;

#if defined(ARCH_ARM_EABI)
	/* See the definition of has_stale_sysnum.  */
	ptracer->has_stale_sysnum = true;
	ptracer->sysexit_pending = true;
	ptracer->restart_how = PTRACE_SYSCALL;
#endif

	/* Now, @ptracer looks like it was interrupted while it was
	 * waiting for real.  The kernel does the rest: it calls the
	 * handler of this signal, if any, then it makes the wait fail
	 * with EINTR or restarts it, it stops or kills @ptracer, ...  */
	return -ERESTARTSYS;
}

/**
 * Emulate the wait* syscall made by @ptracer if it was in the context
 * of the ptrace mechanism. This function returns -errno if an error
 * occured, otherwise the pid of the expected tracee.
 */
int translate_wait_exit(Tracee *ptracer)
{
	Tracee *ptracee;
	word_t options;
	int status;
	pid_t pid;

	assert(PTRACER.waits_in == WAITS_IN_PROOT);
	PTRACER.waits_in = DOESNT_WAIT;
	PTRACER.wait_pid = 0;

	pid = (pid_t) peek_reg(ptracer, ORIGINAL, SYSARG_1);
	options = peek_reg(ptracer, ORIGINAL, SYSARG_3);

	if (PTRACER.is_kernel_asked) {
		status = (int) peek_reg(ptracer, CURRENT, SYSARG_RESULT);

		if (status > 0) {
			if (is_stop_of_ptracee(ptracer, status))
				return wait_again(ptracer);

			forget_reported_ptracee(ptracer, status);
			return status;
		}

		/* This wait(2) is invalid.  */
		if (status != 0 && status != -ECHILD && status != -ERESTARTSYS)
			return status;
	}

	/* Is there such a stopped ptracee with an event not yet
	 * passed to its ptracer?  */
	ptracee = get_stopped_ptracee(ptracer, pid, true, options);
	if (ptracee == NULL) {
		/* Non blocking wait(2) ?  */
		if ((options & WNOHANG) != 0) {
			/* if WNOHANG was specified and one or more
			 * child(ren) specified by pid exist, but have
			 * not yet changed state, then 0 is returned.
			 * On error, -1 is returned.
			 *
			 * -- man 2 waitpid  */
			return (has_ptracees(ptracer, pid, options) ? 0 : -ECHILD);
		}

		return go_on_waiting(ptracer);
	}

	status = update_wait_status(ptracer, ptracee);
	if (status < 0)
		return status;

	return status;
}

/**
 * Tell whether the process @pid ignores @signal.  Only SIG_IGN can be
 * seen from another process, not SA_NOCLDWAIT.
 */
static bool is_ignoring_signal(pid_t pid, int signal)
{
	uint64_t ignored;

	return (read_proc_status_field(pid, "SigIgn: %" SCNx64, &ignored)
		&& ((ignored >> (signal - 1)) & 1) != 0);
}

/**
 * Tell whether the kernel has released @ptracee, which has just died,
 * without reporting its death to @ptracer, its parent.
 *
 * The kernel doesn't keep a process as a zombie for a parent that
 * ignores SIGCHLD.  A traced process is an exception, since its tracer
 * is told about its death in any case, but the tracer is PRoot here:
 * the kernel releases @ptracee as soon as PRoot is told.
 *
 * A process that doesn't exist anymore isn't a proof though: @ptracer
 * may have been told already, if it was blocked in a wait made by the
 * kernel, waitid(2) for instance.  Such a wait has nothing to report
 * when @ptracer ignores SIGCHLD, unless @ptracee was created to send
 * another signal: this unlikely case is neglected, the death of such a
 * process may be reported twice.
 */
static bool is_released_unreported(const Tracee *ptracer, const Tracee *ptracee)
{
	return (kill(ptracee->pid, 0) < 0 && is_ignoring_signal(ptracer->pid, SIGCHLD));
}

/**
 * Notify asynchronously @ptracer that @ptracee has something to report,
 * as the kernel does, and wake @ptracer up if it is waiting for that.
 */
static void notify_ptracer(Tracee *ptracer, const Tracee *ptracee)
{
	bool is_waited = ((PTRACER.wait_pid == -1 || PTRACER.wait_pid == ptracee->pid)
			&& EXPECTED_WAIT_CLONE(PTRACER.wait_options, ptracee));

	/* One signal is enough most of the time.  It is sent to this very
	 * thread: PRoot can't choose which one a signal sent to the whole
	 * process interrupts.  */
	if (is_waited && PTRACER.is_woken_by_sigchld) {
		PTRACER.wait_pid = 0;
		(void) syscall(SYS_tkill, ptracer->pid, SIGCHLD);
		return;
	}

	kill(ptracer->pid, SIGCHLD);

	if (is_waited)
		interrupt_wait(ptracer);
}

/**
 * For the given @ptracee, put it in the "waiting for ptracer" state, and
 * tell its ptracer that there's an @event to report, see
 * translate_wait_exit().  This function returns whether @ptracee shall
 * be kept in the stop state or not.
 */
bool handle_ptracee_event(Tracee *ptracee, int event)
{
	bool handled_by_proot_first = false;
	bool handled_by_proot_first_may_suppress = false;
	Tracee *ptracer = PTRACEE.ptracer;
	bool keep_stopped;

	assert(ptracer != NULL);

	/* Remember what the event initially was, this will be
	 * required by PRoot to handle this event later.  */
	PTRACEE.event4.proot.value   = event;
	PTRACEE.event4.proot.pending = true;

	/* By default, this ptracee should be kept stopped until its
	 * ptracer restarts it.  */
	keep_stopped = true;

	/* PRoot has seized this new ptracee, but its ptracer expects it to
	 * start with a SIGSTOP, given the requests PRoot supports.  If it
	 * was attached, the SIGSTOP of this request is still to come.  */
	if (   is_start_or_resume(event)
	    && ptracee->last_restart_how == 0
	    && !PTRACEE.is_attaching)
		event = SIGSTOP << 8 | 0x7f;

	/* Its ptracer knows this signal, it has replaced this SIGSTOP with
	 * it: just deliver it.  */
	if (PTRACEE.first_signal != 0 && event == (PTRACEE.first_signal << 8 | 0x7f)) {
		PTRACEE.first_signal = 0;
		return false;
	}

	/* Not all events are expected for this ptracee.  */
	if (WIFSTOPPED(event)) {
		switch ((event & 0xffff00) >> 8) {
		case SIGTRAP | 0x80:
			if (PTRACEE.ignore_syscalls || PTRACEE.ignore_loader_syscalls)
				return false;

			if ((PTRACEE.options & PTRACE_O_TRACESYSGOOD) == 0)
				event &= ~(0x80 << 8);

			handled_by_proot_first = IS_IN_SYSEXIT(ptracee);
			break;

#define PTRACE_EVENT_VFORKDONE PTRACE_EVENT_VFORK_DONE
#define CASE_FILTER_EVENT(name) \
		case SIGTRAP | PTRACE_EVENT_ ##name << 8:			\
			if ((PTRACEE.options & PTRACE_O_TRACE ##name) == 0)	\
				return false;					\
			PTRACEE.tracing_started = true;				\
			handled_by_proot_first = true;				\
			break;

		CASE_FILTER_EVENT(FORK);
		CASE_FILTER_EVENT(VFORK);
		CASE_FILTER_EVENT(VFORKDONE);
		CASE_FILTER_EVENT(CLONE);
		CASE_FILTER_EVENT(EXIT);
		CASE_FILTER_EVENT(EXEC);

			/* Never reached.  */
			assert(0);

		case SIGTRAP | PTRACE_EVENT_SECCOMP2 << 8:
		case SIGTRAP | PTRACE_EVENT_SECCOMP << 8:
			/* These events are not supported [yet?] under
			 * ptrace emulation.  */
			return false;

		case SIGTRAP | PTRACE_EVENT_STOP << 8:
			/* The process of this ptracee got SIGCONT: its
			 * ptracer is told only about the signal itself, if
			 * this ptracee is the one that receives it.  Or it
			 * has just started and it was attached, see above.  */
			return false;

		case SIGSYS:
			handled_by_proot_first = true;
			handled_by_proot_first_may_suppress = true;
			break;

		case SIGSTOP:
			if (PTRACEE.is_attaching) {
				/* PRoot ignores this one, either the first
				 * one of a new process or its own (see
				 * interrupt_wait()).  It may have been
				 * merged with the one of the ATTACH request,
				 * so send the latter again: if it is still
				 * pending, this has no effect.  */
				if (ptracee->sigstop == SIGSTOP_IGNORED) {
					(void) syscall(SYS_tkill, ptracee->pid, SIGSTOP);
					return false;
				}
				PTRACEE.is_attaching = false;
			}
			/* Its ptracer must not see this one, unless it is
			 * the first stop of a new process: it stands for
			 * the SIGSTOP of the kernel then, whether both were
			 * merged or not.  */
			else if (ptracee->last_restart_how != 0 && is_stopped_by_proot(ptracee))
				return false;
			/* Fall through.  */
		default:
			/* The process of this ptracee is stopped: its
			 * ptracer is told only which signal did it.  */
			if (is_event_stop(event))
				event &= 0xffff;

			PTRACEE.tracing_started = true;

			/* Disable the seccomp acceleration, as for the
			 * TRACEME request, if this ptracee was attached: its
			 * ptracer may be interested in any syscall.  This is
			 * done now because it could have been anywhere in a
			 * syscall when it was attached, and the remaining
			 * stops of this syscall depend on the way it was
			 * restarted.  A process that receives a signal isn't
			 * in a syscall.  */
			if (ptracee->seccomp == ENABLED)
				ptracee->seccomp = DISABLED;
			break;
		}
	}
	/* In these cases, the ptracee isn't really alive anymore.  To
	 * ensure it will not be in limbo, PRoot restarts it whether
	 * its ptracer is waiting for it or not.  */
	else if (WIFEXITED(event) || WIFSIGNALED(event)) {
		PTRACEE.tracing_started = true;
		keep_stopped = false;

		/* PRoot has to report this death by itself if the kernel
		 * doesn't, as it does for the processes that aren't
		 * children of their ptracer.  */
		if (ptracee->parent == ptracer && is_released_unreported(ptracer, ptracee))
			ptracee->parent = NULL;
	}

	/* A process is not traced right from the TRACEME request; it
	 * is traced from the first received signal, whether it was
	 * raised by the process itself (implicitly or explicitly), or
	 * it was induced by a PTRACE_EVENT_*.  */
	if (!PTRACEE.tracing_started)
		return false;

	/* Under some circumstances, the event must be handled by
	 * PRoot first.  */
	if (handled_by_proot_first) {
		int signal;
		signal = handle_tracee_event(ptracee, PTRACEE.event4.proot.value);
		PTRACEE.event4.proot.value = signal;

		if (handled_by_proot_first_may_suppress) {
			/* If we've decided to suppress signal
			 * (e.g. because seccomp policy blocked syscall
			 * but we emulate that syscall),
			 * don't notify ptracer and let ptracee resume.  */
			if (signal == 0) {
				if (seccomp_event_happens_after_enter_sigtrap()) {
					if (PTRACEE.ignore_syscalls)
					{
						restart_tracee(ptracee, 0);
						return true;
					}
					/* However if we've already notified ptracer about syscall entry
					 * before knowing it'll be blocked, notify ptracer about exit.  */
					PTRACEE.event4.proot.value = 0;
					if (PTRACEE.options & PTRACE_O_TRACESYSGOOD) {
						event = (SIGTRAP | 0x80) << 8 | 0x7f;
					} else {
						event = SIGTRAP << 8 | 0x7f;
					}
				} else {
					restart_tracee(ptracee, 0);
					return true;
				}
			}
		} else {
			/* The computed signal is always 0 since we can come
			 * in this block only on sysexit and special events
			 * (as for now).  */
			assert(signal == 0);
		}
	}

	/* Remember what the new event is, this will be required by
	   the ptracer in translate_ptrace_exit() in order to restart
	   this ptracee.  */
	PTRACEE.event4.ptracer.value   = event;
	PTRACEE.event4.ptracer.pending = true;

	notify_ptracer(ptracer, ptracee);

	return keep_stopped;
}
