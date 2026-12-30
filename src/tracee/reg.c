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

#include <sys/types.h>  /* off_t */
#include <sys/user.h>   /* struct user*, */
#include <sys/ptrace.h> /* ptrace(2), PTRACE*, */
#include <assert.h>     /* assert(3), */
#include <errno.h>      /* errno(3), */
#include <stddef.h>     /* offsetof(), */
#include <stdint.h>     /* *int*_t, */
#include <inttypes.h>   /* PRI*, */
#include <limits.h>     /* ULONG_MAX, */
#include <string.h>     /* memcpy(3), */
#include <sys/uio.h>    /* struct iovec, */

#include "arch.h"

#if defined(ARCH_ARM64)
#include <linux/elf.h>  /* NT_PRSTATUS */
#endif

#include "syscall/sysnum.h"
#include "tracee/reg.h"
#include "tracee/abi.h"
#include "cli/note.h"
#include "compat.h"

/**
 * Compute the offset of the register @reg_name in the USER area.
 */
#define USER_REGS_OFFSET(reg_name)			\
	(offsetof(struct user, regs)			\
	 + offsetof(struct user_regs_struct, reg_name))

#define REG(tracee, version, index)			\
	(*(word_t*) (((uint8_t *) &tracee->_regs[version]) + reg_offset[index]))

/* Specify the ABI registers (syscall argument passing, stack pointer).
 * See sysdeps/unix/sysv/linux/${ARCH}/syscall.S from the GNU C Library. */
#if defined(ARCH_X86_64)

    static off_t reg_offset[] = {
	[SYSARG_NUM]    = USER_REGS_OFFSET(orig_rax),
	[SYSARG_1]      = USER_REGS_OFFSET(rdi),
	[SYSARG_2]      = USER_REGS_OFFSET(rsi),
	[SYSARG_3]      = USER_REGS_OFFSET(rdx),
	[SYSARG_4]      = USER_REGS_OFFSET(r10),
	[SYSARG_5]      = USER_REGS_OFFSET(r8),
	[SYSARG_6]      = USER_REGS_OFFSET(r9),
	[SYSARG_RESULT] = USER_REGS_OFFSET(rax),
	[STACK_POINTER] = USER_REGS_OFFSET(rsp),
	[INSTR_POINTER] = USER_REGS_OFFSET(rip),
	[RTLD_FINI]     = USER_REGS_OFFSET(rdx),
	[STATE_FLAGS]   = USER_REGS_OFFSET(eflags),
	[USERARG_1]     = USER_REGS_OFFSET(rdi),
    };

    static off_t reg_offset_x86[] = {
	[SYSARG_NUM]    = USER_REGS_OFFSET(orig_rax),
	[SYSARG_1]      = USER_REGS_OFFSET(rbx),
	[SYSARG_2]      = USER_REGS_OFFSET(rcx),
	[SYSARG_3]      = USER_REGS_OFFSET(rdx),
	[SYSARG_4]      = USER_REGS_OFFSET(rsi),
	[SYSARG_5]      = USER_REGS_OFFSET(rdi),
	[SYSARG_6]      = USER_REGS_OFFSET(rbp),
	[SYSARG_RESULT] = USER_REGS_OFFSET(rax),
	[STACK_POINTER] = USER_REGS_OFFSET(rsp),
	[INSTR_POINTER] = USER_REGS_OFFSET(rip),
	[RTLD_FINI]     = USER_REGS_OFFSET(rdx),
	[STATE_FLAGS]   = USER_REGS_OFFSET(eflags),
	[USERARG_1]     = USER_REGS_OFFSET(rax),
    };

    #undef  REG
    #define REG(tracee, version, index)					\
	(*(word_t*) (tracee->_regs[version].cs == 0x23			\
		? (((uint8_t *) &tracee->_regs[version]) + reg_offset_x86[index]) \
		: (((uint8_t *) &tracee->_regs[version]) + reg_offset[index])))

#elif defined(ARCH_ARM_EABI)

    static off_t reg_offset[] = {
	[SYSARG_NUM]    = USER_REGS_OFFSET(uregs[7]),
	[SYSARG_1]      = USER_REGS_OFFSET(uregs[0]),
	[SYSARG_2]      = USER_REGS_OFFSET(uregs[1]),
	[SYSARG_3]      = USER_REGS_OFFSET(uregs[2]),
	[SYSARG_4]      = USER_REGS_OFFSET(uregs[3]),
	[SYSARG_5]      = USER_REGS_OFFSET(uregs[4]),
	[SYSARG_6]      = USER_REGS_OFFSET(uregs[5]),
	[SYSARG_RESULT] = USER_REGS_OFFSET(uregs[0]),
	[STACK_POINTER] = USER_REGS_OFFSET(uregs[13]),
	[INSTR_POINTER] = USER_REGS_OFFSET(uregs[15]),
	[USERARG_1]     = USER_REGS_OFFSET(uregs[0]),
    };

#elif defined(ARCH_ARM64)

    #undef  USER_REGS_OFFSET
    #define USER_REGS_OFFSET(reg_name) offsetof(struct user_regs_struct, reg_name)
    #define USER_REGS_OFFSET_32(reg_number) ((reg_number) * 4)

    static off_t reg_offset[] = {
	[SYSARG_NUM]    = USER_REGS_OFFSET(regs[8]),
	[SYSARG_1]      = USER_REGS_OFFSET(regs[0]),
	[SYSARG_2]      = USER_REGS_OFFSET(regs[1]),
	[SYSARG_3]      = USER_REGS_OFFSET(regs[2]),
	[SYSARG_4]      = USER_REGS_OFFSET(regs[3]),
	[SYSARG_5]      = USER_REGS_OFFSET(regs[4]),
	[SYSARG_6]      = USER_REGS_OFFSET(regs[5]),
	[SYSARG_RESULT] = USER_REGS_OFFSET(regs[0]),
	[STACK_POINTER] = USER_REGS_OFFSET(sp),
	[INSTR_POINTER] = USER_REGS_OFFSET(pc),
	[USERARG_1]     = USER_REGS_OFFSET(regs[0]),
    };

    static off_t reg_offset_armeabi[] = {
	[SYSARG_NUM]    = USER_REGS_OFFSET_32(7),
	[SYSARG_1]      = USER_REGS_OFFSET_32(0),
	[SYSARG_2]      = USER_REGS_OFFSET_32(1),
	[SYSARG_3]      = USER_REGS_OFFSET_32(2),
	[SYSARG_4]      = USER_REGS_OFFSET_32(3),
	[SYSARG_5]      = USER_REGS_OFFSET_32(4),
	[SYSARG_6]      = USER_REGS_OFFSET_32(5),
	[SYSARG_RESULT] = USER_REGS_OFFSET_32(0),
	[STACK_POINTER] = USER_REGS_OFFSET_32(13),
	[INSTR_POINTER] = USER_REGS_OFFSET_32(15),
	[USERARG_1]     = USER_REGS_OFFSET_32(0),
    };

    #undef  REG
    #define REG(tracee, version, index)					\
	(*(word_t*) (is_aarch32_regs(tracee, version)					\
		? (((uint8_t *) &tracee->_regs[version]) + reg_offset_armeabi[index]) \
		: (((uint8_t *) &tracee->_regs[version]) + reg_offset[index])))

#elif defined(ARCH_X86)

    static off_t reg_offset[] = {
	[SYSARG_NUM]    = USER_REGS_OFFSET(orig_eax),
	[SYSARG_1]      = USER_REGS_OFFSET(ebx),
	[SYSARG_2]      = USER_REGS_OFFSET(ecx),
	[SYSARG_3]      = USER_REGS_OFFSET(edx),
	[SYSARG_4]      = USER_REGS_OFFSET(esi),
	[SYSARG_5]      = USER_REGS_OFFSET(edi),
	[SYSARG_6]      = USER_REGS_OFFSET(ebp),
	[SYSARG_RESULT] = USER_REGS_OFFSET(eax),
	[STACK_POINTER] = USER_REGS_OFFSET(esp),
	[INSTR_POINTER] = USER_REGS_OFFSET(eip),
	[RTLD_FINI]     = USER_REGS_OFFSET(edx),
	[STATE_FLAGS]   = USER_REGS_OFFSET(eflags),
	[USERARG_1]     = USER_REGS_OFFSET(eax),
    };

#elif defined(ARCH_SH4)

    static off_t reg_offset[] = {
	[SYSARG_NUM]    = USER_REGS_OFFSET(regs[3]),
	[SYSARG_1]      = USER_REGS_OFFSET(regs[4]),
	[SYSARG_2]      = USER_REGS_OFFSET(regs[5]),
	[SYSARG_3]      = USER_REGS_OFFSET(regs[6]),
	[SYSARG_4]      = USER_REGS_OFFSET(regs[7]),
	[SYSARG_5]      = USER_REGS_OFFSET(regs[0]),
	[SYSARG_6]      = USER_REGS_OFFSET(regs[1]),
	[SYSARG_RESULT] = USER_REGS_OFFSET(regs[0]),
	[STACK_POINTER] = USER_REGS_OFFSET(regs[15]),
	[INSTR_POINTER] = USER_REGS_OFFSET(pc),
	[RTLD_FINI]     = USER_REGS_OFFSET(r4),
    };

#else

    #error "Unsupported architecture"

#endif

/**
 * Return the *cached* value of the given @tracees' @reg.
 */
word_t peek_reg(const Tracee *tracee, RegVersion version, Reg reg)
{
	word_t result;

	assert(version < NB_REG_VERSION);

	result = REG(tracee, version, reg);

	/* Use only the 32 least significant bits (LSB) when running
	 * 32-bit processes on a 64-bit kernel.  */
#if defined(ARCH_ARM64)
	/* The registers of an AArch32 bank are 32-bit wide: the upper
	 * half of this word is the next register.  The banks of a
	 * tracee may differ while execve(2) changes its mode.  */
	if (is_aarch32_regs(tracee, version))
#else
	if (is_32on64_mode(tracee))
#endif
		result &= 0xFFFFFFFF;

	return result;
}

/**
 * Set the *cached* value of the given @tracees' @reg.
 */
void poke_reg(Tracee *tracee, Reg reg, word_t value)
{
	if (peek_reg(tracee, CURRENT, reg) == value)
		return;

#ifdef ARCH_ARM64
	if (is_32on64_mode(tracee)) {
		*(uint32_t *) &REG(tracee, CURRENT, reg) = value;
	} else
#endif
	REG(tracee, CURRENT, reg) = value;
	tracee->_regs_were_changed = true;
}

/**
 * Print the value of the current @tracee's registers according
 * to the @verbose_level.  Note: @message is mixed to the output.
 */
void print_current_regs(Tracee *tracee, int verbose_level, const char *message)
{
	if (tracee->verbose < verbose_level)
		return;

	note(tracee, INFO, INTERNAL,
		"vpid %" PRIu64 ": %s: %s(0x%lx, 0x%lx, 0x%lx, 0x%lx, 0x%lx, 0x%lx) = 0x%lx [0x%lx, %d]",
		tracee->vpid, message,
		stringify_sysnum(get_sysnum(tracee, CURRENT)),
		peek_reg(tracee, CURRENT, SYSARG_1), peek_reg(tracee, CURRENT, SYSARG_2),
		peek_reg(tracee, CURRENT, SYSARG_3), peek_reg(tracee, CURRENT, SYSARG_4),
		peek_reg(tracee, CURRENT, SYSARG_5), peek_reg(tracee, CURRENT, SYSARG_6),
		peek_reg(tracee, CURRENT, SYSARG_RESULT),
		peek_reg(tracee, CURRENT, STACK_POINTER),
		get_abi(tracee));
}

/**
 * Save the @tracee's current register bank into the @version register
 * bank.
 */
void save_current_regs(Tracee *tracee, RegVersion version)
{
	/* Optimization: don't restore original register values if
	 * they were never changed.  */
	if (version == ORIGINAL)
		tracee->_regs_were_changed = false;

	memcpy(&tracee->_regs[version], &tracee->_regs[CURRENT], sizeof(tracee->_regs[CURRENT]));
}

/**
 * Copy all @tracee's general purpose registers into a dedicated
 * cache.  This function returns -errno if an error occured, 0
 * otherwise.
 */
int fetch_regs(Tracee *tracee)
{
	int status;

#if defined(ARCH_ARM64)
	struct iovec regs;

	regs.iov_base = &tracee->_regs[CURRENT];
	regs.iov_len  = sizeof(tracee->_regs[CURRENT]);

	status = ptrace(PTRACE_GETREGSET, tracee->pid, NT_PRSTATUS, &regs);
#else
	status = ptrace(PTRACE_GETREGS, tracee->pid, NULL, &tracee->_regs[CURRENT]);
#endif
	if (status < 0)
		return status;

#if defined(ARCH_ARM64)
	/* The kernel reports the registers of an AArch32 process in
	 * the shorter ARM EABI layout, mark them so, see
	 * is_aarch32_regs().  This is the layout of the process right
	 * now, even at the exit stage of the execve(2) which changed
	 * it, unlike the ABI (see get_abi()).  */
	if (regs.iov_len < sizeof(tracee->_regs[CURRENT]))
		tracee->_regs[CURRENT].pstate = PSR_MODE32_BIT;
#endif

	return 0;
}

int push_specific_regs(Tracee *tracee, bool including_sysnum)
{
	int status;

#if defined(ARCH_ARM_EABI)
	/* The number the kernel has in mind may not be the one in the
	 * registers, even if PRoot didn't change this latter.  */
	if (including_sysnum && tracee->has_stale_sysnum) {
		tracee->has_stale_sysnum = false;
		(void) ptrace(PTRACE_SET_SYSCALL, tracee->pid, 0,
			REG(tracee, CURRENT, SYSARG_NUM));
	}
#endif

	if (tracee->_regs_were_changed
			|| (tracee->restore_original_regs && tracee->restore_original_regs_after_seccomp_event)) {
		/* At the very end of a syscall, with regard to the
		 * entry, only the result register can be modified by
		 * PRoot.  */
		if (tracee->restore_original_regs) {
			RegVersion restore_from = ORIGINAL;
			if (tracee->restore_original_regs_after_seccomp_event) {
				restore_from = ORIGINAL_SECCOMP_REWRITE;
				tracee->restore_original_regs_after_seccomp_event = false;
			}
			/* Restore the sysarg register only if it is
			 * not the same as the result register.  Note:
			 * it's never the case on x86 architectures,
			 * so don't make this check, otherwise it
			 * would introduce useless complexity because
			 * of the multiple ABI support.  */
#if defined(ARCH_X86) || defined(ARCH_X86_64)
#    define		RESTORE(sysarg)	(REG(tracee, CURRENT, sysarg) = REG(tracee, restore_from, sysarg))
#else
#    define	 	RESTORE(sysarg) (void) (reg_offset[SYSARG_RESULT] != reg_offset[sysarg] && \
				(REG(tracee, CURRENT, sysarg) = REG(tracee, restore_from, sysarg)))
#endif

			RESTORE(SYSARG_NUM);
			RESTORE(SYSARG_1);
			RESTORE(SYSARG_2);
			RESTORE(SYSARG_3);
			RESTORE(SYSARG_4);
			RESTORE(SYSARG_5);
			RESTORE(SYSARG_6);
			RESTORE(STACK_POINTER);
		}

#if defined(ARCH_ARM64)
		struct iovec regs;
		word_t current_sysnum = REG(tracee, CURRENT, SYSARG_NUM);

		/* Update syscall number if needed.  On arm64, a new
		 * subcommand has been added to PTRACE_{S,G}ETREGSET
		 * to allow write/read of current sycall number.  */
		if (including_sysnum && current_sysnum != REG(tracee, ORIGINAL, SYSARG_NUM)) {
			regs.iov_base = &current_sysnum;
			regs.iov_len = sizeof(current_sysnum);
			status = ptrace(PTRACE_SETREGSET, tracee->pid, NT_ARM_SYSTEM_CALL, &regs);
			if (status < 0) {
				//note(tracee, WARNING, SYSTEM, "can't set the syscall number");
				return status;
			}
		}

		/* Update other registers.  */
		regs.iov_base = &tracee->_regs[CURRENT];
		regs.iov_len  = sizeof(tracee->_regs[CURRENT]);

		status = ptrace(PTRACE_SETREGSET, tracee->pid, NT_PRSTATUS, &regs);
#else
#    if defined(ARCH_ARM_EABI)
		/* On ARM, a special ptrace request is required to
		 * change effectively the syscall number during a
		 * ptrace-stop.  */
		word_t current_sysnum = REG(tracee, CURRENT, SYSARG_NUM);
		if (including_sysnum && current_sysnum != REG(tracee, ORIGINAL, SYSARG_NUM)) {
			status = ptrace(PTRACE_SET_SYSCALL, tracee->pid, 0, current_sysnum);
			if (status < 0) {
				//note(tracee, WARNING, SYSTEM, "can't set the syscall number");
				return status;
			}
		}
#    endif

		status = ptrace(PTRACE_SETREGS, tracee->pid, NULL, &tracee->_regs[CURRENT]);
#endif
		if (status < 0)
			return status;
	}

	return 0;
}

/**
 * Copy the cached values of all @tracee's general purpose registers
 * back to the process, if necessary.  This function returns -errno if
 * an error occured, 0 otherwise.
 */
int push_regs(Tracee *tracee) {
	return push_specific_regs(tracee, true);
}

/**
 * Give @child, stopped for the first time, the registers its parent
 * had before PRoot rewrote the syscall which created it, after the
 * outer seccomp policy rejected that syscall (see attach_child()).
 * They are restored as the parent's are at the exit stage (see
 * push_specific_regs()), except the result register, which holds
 * the child's own result, and the stack pointer, which is the
 * child's own.
 */
void restore_child_regs_after_seccomp(Tracee *child)
{
	Reg reg;

	if (!child->restore_regs_at_first_stop)
		return;
	child->restore_regs_at_first_stop = false;

	if (fetch_regs(child) < 0) {
		VERBOSE(child, 1, "vpid %" PRIu64 ": can't restore the registers of a new child",
			child->vpid);
		return;
	}

	/* It has its own values in these registers if it wasn't stopped
	 * before it ran, see hold_child().  */
	if (peek_reg(child, CURRENT, INSTR_POINTER)
	    != peek_reg(child, ORIGINAL_SECCOMP_REWRITE, INSTR_POINTER))
		return;

	for (reg = SYSARG_NUM; reg <= SYSARG_6; reg++) {
		/* On ARM, SYSARG_1 is also the result register.  */
		if (reg_offset[reg] != reg_offset[SYSARG_RESULT])
			poke_reg(child, reg, peek_reg(child, ORIGINAL_SECCOMP_REWRITE, reg));
	}

	if (push_specific_regs(child, false) < 0)
		VERBOSE(child, 1, "vpid %" PRIu64 ": can't restore the registers of a new child",
			child->vpid);
}

#if defined(ARCH_X86_64) || defined(ARCH_ARM64)
/**
 * Make the host kernel skip the syscall @tracee is entering, which must
 * be stopped by seccomp.  This function returns -errno if the kernel
 * can't do that, 0 otherwise: push_regs_of_skipped_syscall() has to be
 * called then, before @tracee is restarted.
 */
int skip_syscall(Tracee *tracee UNUSED)
{
#if defined(ARCH_ARM64)
	/* This isn't a register for the kernel, and it can't be changed
	 * on the oldest ones.  */
	int sysnum = (int) SYSCALL_AVOIDER;
	struct iovec regs = { .iov_base = &sysnum, .iov_len = sizeof(sysnum) };

	if (ptrace(PTRACE_SETREGSET, tracee->pid, NT_ARM_SYSTEM_CALL, &regs) < 0)
		return -errno;
#endif
	return 0;
}

/**
 * Give @tracee the registers it has to return to user-space with, once
 * skip_syscall() succeeded: the result is the CURRENT one, and the other
 * registers PRoot may have changed get back the value they had when
 * @tracee made this syscall.  That includes the syscall number, when
 * the register it was in is visible from user-space: compilers assume
 * it is preserved.  This function returns -errno if an error occurred,
 * 0 otherwise.
 */
int push_regs_of_skipped_syscall(Tracee *tracee)
{
	Reg reg;

	for (reg = SYSARG_NUM; reg <= SYSARG_6; reg++) {
		/* On AArch64, SYSARG_1 is also the result register.  */
		if (reg_offset[reg] != reg_offset[SYSARG_RESULT])
			poke_reg(tracee, reg, peek_reg(tracee, ORIGINAL, reg));
	}
	poke_reg(tracee, STACK_POINTER, peek_reg(tracee, ORIGINAL, STACK_POINTER));

	print_current_regs(tracee, 4, "early sysexit end");

#if defined(ARCH_X86_64)
	/* User-space doesn't see "orig_rax", but the kernel looks for
	 * the number of the syscall there.  */
	poke_reg(tracee, SYSARG_NUM, SYSCALL_AVOIDER);
#endif

	tracee->restore_original_regs = false;
	return push_specific_regs(tracee, false);
}
#endif

word_t get_systrap_size(Tracee *tracee) {
#if defined(ARCH_ARM_EABI)
	/* On ARM thumb mode systrap size is 2.  uregs[16] is CPSR and 0x20 its
	 * Thumb bit: ARM_cpsr and PSR_T_BIT come from bionic's headers only,
	 * while struct user_regs is uregs[18] on both bionic and glibc. */
	if (tracee->_regs[CURRENT].uregs[16] & 0x20) {
		return 2;
	}
#elif defined(ARCH_ARM64)
	/* Same for AArch32, but we don't have nice macros */
	if (is_32on64_mode(tracee) && (((unsigned char *) &tracee->_regs[CURRENT])[0x40] & 0x20) != 0) {
		return 2;
	}
#else
	(void) tracee;
#endif
	return SYSTRAP_SIZE;
}
