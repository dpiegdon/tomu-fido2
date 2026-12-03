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
   succeed, the next one "loses power" and longjmp (*host_fail_jmp, 1)
   follows.  -1 disables.  HOST_FAIL_MODE says what the cut leaves:
     0  nothing changed
     1  torn: a word gets a random subset of the bits it should clear, an
        erase sets a random subset of the bits
     2  cut early: a word as with 1; an erase has set only a few bits
     3  cut at the very start: a word unchanged; an erase leaves the
        markers of valid credentials intact and sets a few bits elsewhere
        (the adversarial case for marker checks) */
extern long host_fail_after;
extern int host_fail_mode;
extern jmp_buf *host_fail_jmp;
extern unsigned long host_n_writes, host_n_erases;
/* Erases per flash page (index: page number in the storage). */
extern unsigned long host_erases_per_page[64];
/* Worn out flash: 1 programming silently has no effect; 2 neither has
   erasing; 3 programming takes only in the first 152 bytes of each
   256-byte record (marker, hashes, lengths, names), not in the user ID
   and display name. */
extern int host_flash_worn;
/* With HOST_WORN_PAGE >= 0 only that page (number in the storage) is
   worn; -1: all of the flash. */
extern int host_worn_page;
/* With HOST_TORN_COUNTS set, a cut programming counts as one towards the
   two programmings a word may get between erases, even if it changed
   nothing (the real flash can not tell either). */
extern int host_torn_counts;
/* Flash operations left before the run counts as not terminating:
   longjmp (*host_fail_jmp, 2).  -1 disables. */
extern long host_op_budget;
/* Programs a word, as the flash rules allow, how many times (word index). */
extern uint8_t *host_write_count;
/* A breach of the flash rules aborts, unless this is set: then it is
   called with a description and the operation goes on. */
extern void (*host_on_violation) (const char *msg);

/* Pseudo-random bytes from /dev/urandom (or a seeded PRNG for
   reproducible fuzzing when host_rng_seed() was called). */
void host_rng_seed (uint64_t seed);
/* State of the seeded PRNG (to save and restore it). */
extern uint64_t host_rng_state;
void host_random (void *buf, size_t len);

#endif
