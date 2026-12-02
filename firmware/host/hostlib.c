/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/*
 * hostlib.c - host emulation of the Tomu platform pieces the firmware
 * touches: NOR flash, power loss injection, RNG (random.h API).
 *
 * Flash semantics enforced (abort () on violation, so a test fails loudly):
 *   - erase works on whole 1024-byte pages, page aligned address
 *   - write: destination, source pointer and length word aligned (the
 *     real flash_write casts SRC to uint32_t * on a Cortex-M0+, which
 *     faults on unaligned access, and silently drops a length remainder)
 *   - programming can only clear bits: writing DATA over OLD requires
 *     (OLD & DATA) == DATA ... i.e. DATA must not need a 0 -> 1 transition
 *   - a word may be programmed at most twice between erases (EFM32 MSC)
 *   - everything stays inside the storage area
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <setjmp.h>
#include <stdarg.h>
#include "hostlib.h"

uint8_t *host_flash;
unsigned host_rk_pages = 4;
size_t host_flash_size;
uint8_t *host_write_count;
#define write_count host_write_count
static int flash_fd = -1;

long host_fail_after = -1;
int host_fail_mode;
jmp_buf *host_fail_jmp;
unsigned long host_n_writes, host_n_erases;
unsigned long host_erases_per_page[64];
int host_torn_counts;
long host_op_budget = -1;
void (*host_on_violation) (const char *msg);

const uint8_t sys_version[8] = { 0 };

static void
violation (const char *fmt, ...)
{
  char msg[256];
  va_list ap;

  va_start (ap, fmt);
  vsnprintf (msg, sizeof (msg), fmt, ap);
  va_end (ap);
  if (host_on_violation)
    {
      host_on_violation (msg);
      return;
    }
  fprintf (stderr, "FLASH VIOLATION: %s\n", msg);
  abort ();
}

#define DIE(...) violation (__VA_ARGS__)

/* The marker of a valid resident credential (store.c), for the
   adversarial erase cut. */
#define RK_VALID 0x32464b52u

/* ------------------------------------------------------------------ */
/* RNG */

static int rng_seeded;
uint64_t host_rng_state;
#define rng_state host_rng_state

void
host_rng_seed (uint64_t seed)
{
  rng_seeded = 1;
  rng_state = seed ^ 0x9e3779b97f4a7c15ULL;
}

static uint64_t
splitmix (void)
{
  uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

void
host_random (void *buf, size_t len)
{
  static int fd = -1;
  uint8_t *p = buf;

  if (rng_seeded)
    {
      while (len)
        {
          uint64_t v = splitmix ();
          size_t n = len < 8 ? len : 8;
          memcpy (p, &v, n);
          p += n;
          len -= n;
        }
      return;
    }

  if (fd < 0)
    fd = open ("/dev/urandom", O_RDONLY);
  while (len)
    {
      ssize_t r = read (fd, p, len);
      if (r <= 0)
        abort ();
      p += r;
      len -= r;
    }
}

/* random.h API, normally backed by NeuG */
static uint8_t random_word[32];

void random_init (void) { }
void random_fini (void) { }

const uint8_t *
random_bytes_get (void)
{
  host_random (random_word, sizeof (random_word));
  return random_word;
}

void
random_bytes_free (const uint8_t *p)
{
  (void)p;
  memset (random_word, 0, sizeof (random_word));
}

void
random_get_salt (uint8_t *p)
{
  host_random (p, 8);
}

int
random_gen (void *arg, unsigned char *out, size_t out_len)
{
  (void)arg;
  host_random (out, out_len);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Flash */

void
host_flash_open (const char *path, unsigned rk_pages)
{
  host_rk_pages = rk_pages;
  host_flash_size = (3 + rk_pages) * HOST_PAGE;
  /* Heap, not mmap: ASan then catches any access past the storage area. */
  free (host_flash);
  free (write_count);
  host_flash = aligned_alloc (HOST_PAGE, host_flash_size);
  write_count = calloc (host_flash_size / 4, 1);
  if (!host_flash || !write_count)
    abort ();
  /* A Toboot-erased flash. */
  memset (host_flash, 0xff, host_flash_size);

  if (flash_fd >= 0)
    close (flash_fd);
  flash_fd = -1;

  if (path)
    {
      flash_fd = open (path, O_RDWR | O_CREAT, 0644);
      if (flash_fd < 0)
        {
          perror (path);
          exit (1);
        }
      ssize_t r = pread (flash_fd, host_flash, host_flash_size, 0);
      if (r != (ssize_t)host_flash_size)
        {
          memset (host_flash, 0xff, host_flash_size);
          if (pwrite (flash_fd, host_flash, host_flash_size, 0)
              != (ssize_t)host_flash_size)
            abort ();
        }
      /* Unknown write history: allow one more write per non-erased word. */
      for (size_t i = 0; i < host_flash_size / 4; i++)
        write_count[i] = ((uint32_t *)host_flash)[i] != 0xffffffff;
    }
}

static void
persist (size_t off, size_t len)
{
  if (flash_fd >= 0
      && pwrite (flash_fd, host_flash + off, len, off) != (ssize_t)len)
    abort ();
}

static size_t
flash_off (uintptr_t addr, size_t len)
{
  uintptr_t base = (uintptr_t)host_flash;

  if (addr < base || addr + len > base + host_flash_size || addr + len < addr)
    {
      fprintf (stderr, "FLASH VIOLATION: access outside storage: addr=%#lx "
               "len=%zu (base %#lx size %zu)\n", (unsigned long)addr, len,
               (unsigned long)base, host_flash_size);
      abort ();
    }
  return addr - base;
}

/* Counts one flash operation against host_op_budget. */
static void
budget (void)
{
  if (host_op_budget >= 0 && host_op_budget-- == 0)
    {
      if (!host_fail_jmp)
        abort ();
      longjmp (*host_fail_jmp, 2);
    }
}

/* Returns only if power stays on for this operation. */
static void
power_check (uint8_t *torn, size_t len, int is_erase, uint32_t data)
{
  size_t i;

  if (host_fail_after < 0)
    return;
  if (host_fail_after > 0)
    {
      host_fail_after--;
      return;
    }

  host_fail_after = -1;
  if (is_erase && host_fail_mode)
    {
      /* An interrupted erase: some bits already went to 1. */
      uint8_t r[HOST_PAGE], r2[HOST_PAGE];

      host_random (r, len);
      host_random (r2, len);
      for (i = 0; i < len; i += 4)
        {
          uint32_t w;

          memcpy (&w, torn + i, 4);
          if (host_fail_mode == 3 && w == RK_VALID)
            continue;
          if (host_fail_mode == 1)
            *(uint32_t *)(void *)(torn + i) |= *(uint32_t *)(void *)(r + i);
          else              /* a few bits only */
            torn[i + (r2[i] & 3)] |= 1 << (r[i] & 7) & (r2[i] >> 2 & 1 ? 0xff : 0);
        }
    }
  else if (!is_erase && host_fail_mode)
    {
      /* An interrupted programming. */
      uint32_t old, r;

      memcpy (&old, torn, 4);
      host_random (&r, 4);
      if (host_fail_mode != 3)
        old &= data | r;
      memcpy (torn, &old, 4);
      if (host_torn_counts)
        write_count[(torn - host_flash) / 4]++;
    }
  if (host_fail_mode)
    persist (torn - host_flash, len);
  if (!host_fail_jmp)
    abort ();
  longjmp (*host_fail_jmp, 1);
}

void flash_unlock (void) { }
void set_led (int on) { (void)on; }

const uint8_t *
unique_device_id (void)
{
  static const uint8_t id[16] = "HOSTHOSTHOSTHOST";
  return id;
}

int host_flash_worn;
int host_worn_page = -1;

/* Is the flash at storage offset OFF worn (host_flash_worn applies)? */
static int
worn_here (size_t off)
{
  return host_worn_page < 0 || off / HOST_PAGE == (size_t)host_worn_page;
}

int
flash_erase_page (uintptr_t addr)
{
  size_t off = flash_off (addr, HOST_PAGE);

  if (off % HOST_PAGE)
    DIE ("erase of unaligned page address %#lx", (unsigned long)addr);

  budget ();
  power_check (host_flash + off, HOST_PAGE, 1, 0);
  host_n_erases++;
  host_erases_per_page[off / HOST_PAGE % 64]++;
  if (host_flash_worn == 2 && worn_here (off))
    return 0;
  memset (host_flash + off, 0xff, HOST_PAGE);
  memset (write_count + off / 4, 0, HOST_PAGE / 4);
  persist (off, HOST_PAGE);
  return 0;
}

int
flash_write (uintptr_t dst, const uint8_t *src, size_t len)
{
  size_t off = flash_off (dst, len);
  size_t i;

  if (dst % 4)
    DIE ("write to unaligned address %#lx", (unsigned long)dst);
  if ((uintptr_t)src % 4)
    DIE ("write from unaligned source %p (faults on Cortex-M0+)",
         (const void *)src);
  if (len % 4)
    DIE ("write length %zu not a multiple of 4 (tail silently dropped)", len);

  for (i = 0; i < len; i += 4)
    {
      uint32_t old, data;

      memcpy (&old, host_flash + off + i, 4);
      memcpy (&data, src + i, 4);
      budget ();
      if ((off + i) % HOST_PAGE == 0x94 && data != 0 && data != 0xffffffff)
        DIE ("%08x written at offset 0x94 of a page (offset %#zx), where "
             "Toboot looks for a header", data, off + i);
      if ((old & data) != data)
        DIE ("write %08x over %08x at offset %#zx needs 0->1 bit change",
             data, old, off + i);
      if (worn_here (off + i)
          && (host_flash_worn == 1 || host_flash_worn == 2
              || (host_flash_worn == 3 && (off + i) % 256 >= 152)))
        {
          /* Nothing changes.  Checked as above, but not counted as a
             programming: the word is worn out already, and a retry of
             what did not take (a deletion, say) can not be avoided. */
          host_n_writes++;
          continue;
        }
      if (write_count[(off + i) / 4] >= 2)
        DIE ("word at offset %#zx programmed more than twice without erase",
             off + i);
      power_check (host_flash + off + i, 4, 0, data);
      old &= data;
      memcpy (host_flash + off + i, &old, 4);
      write_count[(off + i) / 4]++;
      host_n_writes++;
    }
  persist (off, len);
  return 0;
}
