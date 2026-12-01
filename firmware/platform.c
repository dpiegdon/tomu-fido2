/*
 * platform.c - platform specific hacks
 *
 * Copyright (C) 2018 Sean Cross,
 *                    Sergei Glushchenko
 * Author: Sergei Glushchenko <gl.sergei@gmail.com>
 *
 * Modified 2026 for tomu-fido2 by David Piegdon <dgit@piegdon.de>:
 * erase mask for the new storage layout, debug lock write.
 *
 * This file is a part of U2F firmware
 * Bootloader-spcific parts were copied ftom toboot.
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 * As additional permission under GNU GPL version 3 section 7, you may
 * distribute non-source form of the Program without the copy of the
 * GNU GPL normally required by section 4, provided you inform the
 * recipients of GNU GPL by a written offer.
 *
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "board.h"
#include "sys.h"
#include "toboot.h"

#include <mcu/efm32.h>

/*
 * Pages Toboot erases when a firmware download starts: all persistent
 * storage (device key, state log, resident credentials, see tomu-fido2.ld), so
 * that no secret survives a firmware update.  Toboot up to v2.0-rc7 only
 * does this for a download starting at block 0 (see README, Security).  The storage occupies the
 * last 3 + RK_PAGES of the 64 one-KiB flash pages; bit n of
 * erase_mask_hi stands for page 32 + n.
 */
#ifndef RK_PAGES
#error RK_PAGES must be defined (see Makefile)
#endif
#define FLASH_PAGES     64
#define STORAGE_PAGES   (3 + RK_PAGES)
#define STORAGE_FIRST   (FLASH_PAGES - STORAGE_PAGES)

_Static_assert (STORAGE_PAGES <= 32 && STORAGE_FIRST >= 32,
                "storage must lie within the pages covered by erase_mask_hi");
_Static_assert (STORAGE_FIRST > 16, "storage overlaps the application start");

#define ERASE_MASK_HI   (0xffffffffu << (STORAGE_FIRST - 32))

static struct toboot_configuration
__attribute__ ((used, section(".toboot.config")))
toboot_config = {
  .align = 0,
  .magic = TOBOOT_V2_MAGIC,
  .reserved_gen = 0,
  .start = 16,
  .config = TOBOOT_CONFIG_FLAG_AUTORUN,
  .lock_entry = 0,
  .erase_mask_lo = 0x00000000,
  .erase_mask_hi = ERASE_MASK_HI,
  .reserved_hash = 0
};

#define LOCKBITS_BASE   (0x0FE04000UL) /* Lock-bits page base address */
#define DEBUG_LOCK_WORD (LOCKBITS_BASE + (127 * 4))

const volatile uint32_t *dlw = (volatile uint32_t *) DEBUG_LOCK_WORD;

#if defined(ENFORCE_DEBUG_LOCK)
/* Debug lock EFM32HG device by clearing DEBUG LOCK WORD */
static void
debug_lock_maybe (void)
{
  /* A word, so that it is aligned as flash_write requires. */
  static const uint32_t zero = 0;

  if (*dlw != 0)
    {
      flash_unlock ();
      flash_write ((uintptr_t) dlw, (const uint8_t *) &zero, sizeof (zero));
    }
}
#endif

/* Preform platform-specific actions */
void
platform_init (void)
{

#if defined(ENFORCE_DEBUG_LOCK)
  debug_lock_maybe ();
#endif
}
