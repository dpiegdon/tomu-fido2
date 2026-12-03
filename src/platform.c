/*
 * platform.c - platform specific hacks
 *
 * Copyright (C) 2018 Sean Cross,
 *                    Sergei Glushchenko
 * Author: Sergei Glushchenko <gl.sergei@gmail.com>
 *
 * Modified 2026 for tomu-fido2 by David Piegdon <dgit@piegdon.de>:
 * header for toboot-strict 3.0 (own magic number, start page 8, no erase
 * mask), debug lock write, boot_count clear.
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
#include "platform.h"

#include <mcu/efm32.h>

/*
 * The application header, at offset 0x94 of the first page (tomu-fido2.ld):
 * the structure of a Toboot V2 header, with the magic number of
 * toboot-strict 3.0 instead of Toboot's TOBOOT_V2_MAGIC: a "page-8 program"
 * in toboot-strict's API.md, which requires this magic number together
 * with start = 8.  toboot-strict 3.0 erases the whole application area
 * (pages 8-63, so all persistent storage too) before every download.
 * Upstream Toboot and toboot-strict.1 do not recognise the header, write
 * the image at page 16 and never start it (see the reset-entry assertion
 * in tomu-fido2.ld, and DESIGN.md, "Bootloader").
 *
 * The erase masks are left zero: toboot-strict 3.0 ignores them, and no
 * bootloader that reads them accepts this header, so filled-in masks
 * would only suggest a protection they do not give.  reserved_gen is
 * ignored and reserved_hash filled in by the bootloader.
 */
#define TOBOOT_STRICT2_MAGIC    0x57c7b002  /* toboot-strict 3.0 and later */
#define APP_START               8           /* first page of the app area */

static struct toboot_configuration
__attribute__ ((used, section(".toboot.config")))
toboot_config = {
  .align = 0,
  .magic = TOBOOT_STRICT2_MAGIC,
  .reserved_gen = 0,
  .start = APP_START,
  .config = TOBOOT_CONFIG_FLAG_AUTORUN,
  .lock_entry = 0,
  .erase_mask_lo = 0,
  .erase_mask_hi = 0,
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

/*
 * The boot token at the start of RAM (toboot-strict API.md, section 6;
 * reserved in tomu-fido2.ld).  The bootloader counts the starts that were
 * not followed by the program clearing boot_count, and after three in a
 * row (power-on resets excepted) stays in DFU mode.  Only boot_count is
 * written; magic is the bootloader's.
 */
extern struct toboot_runtime __toboot_runtime__;

void
platform_started (void)
{
  ((volatile struct toboot_runtime *) &__toboot_runtime__)->boot_count = 0;
}

/*
 * The watchdog (set up in chopstx/mcu/clk_gpio_init-efm32.c, period nominally
 * 16 s, with the tolerance of the ULFRCO roughly 9 to 23 s).  It is fed
 * only from the thread that handles requests: before every wait for a
 * frame, which is at least every 500 ms when idle and every 100 ms while
 * waiting for a touch.  If that thread hangs or a single request takes
 * longer than the period, the key resets; the storage is safe against
 * that as it is against a power cut.  A clear still being synchronised is
 * not written again.
 */
#define WDOG_SYNCBUSY_CMD 2

void
platform_alive (void)
{
#ifndef NO_WATCHDOG
  if (!(WDOG->SYNCBUSY & WDOG_SYNCBUSY_CMD))
    WDOG->CMD = 1;
#endif
}

/* Preform platform-specific actions */
void
platform_init (void)
{

#if defined(ENFORCE_DEBUG_LOCK)
  debug_lock_maybe ();
#endif
}
