/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/* Host stub of chopstx.h: only what the u2f transport uses.  Threads are
   pthreads (see hidsim.c). */
#ifndef HOST_CHOPSTX_H
#define HOST_CHOPSTX_H
#include <stdint.h>
#include <stddef.h>

typedef void *(*voidfunc) (void *);
typedef uintptr_t chopstx_t;

chopstx_t chopstx_create (uint32_t flags_and_prio, uintptr_t stack_addr,
                          size_t size, voidfunc thread_entry, void *arg);
void chopstx_usec_wait (uint32_t usec);
#endif
