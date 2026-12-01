/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/* Host emulation of the Tomu platform: flash with NOR semantics, power
   loss injection, RNG. */
#ifndef HOSTLIB_H
#define HOSTLIB_H
#include <stdint.h>
#include <stddef.h>
#include <setjmp.h>

#define HOST_PAGE 1024

extern uint8_t *host_flash;
extern unsigned host_rk_pages;
extern size_t host_flash_size;

/* Allocate the flash; if PATH is non-NULL, load it from (and persist every
   change to) that file. */
void host_flash_open (const char *path, unsigned rk_pages);

/* Power loss injection.  After FAIL_AFTER more word writes / page erases
   succeed, the next one "loses power": with mode 0 it is not performed,
   with mode 1 it is torn (a word gets a random subset of the bits it should
   clear, an erase sets a random subset of the bits), then
   longjmp (*host_fail_jmp, 1).  -1 disables. */
extern long host_fail_after;
extern int host_fail_mode;
extern jmp_buf *host_fail_jmp;
extern unsigned long host_n_writes, host_n_erases;
/* Worn out flash: programming silently has no effect. */
extern int host_flash_worn;

/* Pseudo-random bytes from /dev/urandom (or a seeded PRNG for
   reproducible fuzzing when host_rng_seed() was called). */
void host_rng_seed (uint64_t seed);
void host_random (void *buf, size_t len);

#endif
