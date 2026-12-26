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

#ifndef RERUN_H
#define RERUN_H

#include <stdbool.h>

#include "tracee/tracee.h"
#include "arch.h"
#include "attribute.h"

#if defined(UNSTOPPED_SYSCALL_MARK)

extern bool may_kernel_interrupt_syscalls(void);
extern bool may_have_to_rerun(const Tracee *tracee);
extern void rerun_interrupted_syscall(Tracee *tracee);
extern void check_rerun_syscall(Tracee *tracee, int event);

#else

static inline bool may_have_to_rerun(const Tracee *tracee UNUSED)
{
	return false;
}

static inline void rerun_interrupted_syscall(Tracee *tracee UNUSED)
{
}

static inline void check_rerun_syscall(Tracee *tracee UNUSED, int event UNUSED)
{
}

#endif

#endif /* RERUN_H */
