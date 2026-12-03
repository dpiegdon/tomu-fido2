/*
 * clk_gpio_init-efm32.c - Clock and GPIO initialization for EFM32HG
 *
 * Copyright (C) 2017-2018 Sergei Glushchenko
 * Author: Sergei Glushchenko <gl.sergei@gmail.com>
 *
 * This file is a part of Chpostx port to EFM32HG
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

#include <mcu/efm32.h>

static void __attribute__((used))
clock_init (void)
{
  /*
   * The bootloader hands over with the watchdog running, period about
   * 65 ms (tomu-fido2: it used to be switched off here).  Keep it running
   * and lengthen the period to 2^16 + 1 cycles of the ULFRCO, nominally
   * 65 s; the firmware feeds it from its request loop (platform_alive in
   * firmware/platform.c).
   *
   * The bootloader has cleared the counter just before it started us,
   * and that write may still be on its way to the watchdog's clock
   * domain: a register must not be written again before its SYNCBUSY
   * flag is clear.  The waits below end, because the watchdog is running
   * (and it would end them itself otherwise).  The counter is cleared
   * before PERSEL changes, as the reference manual asks.  The watchdog
   * is never switched off: a disabled one must not be written, and its
   * SYNCBUSY flags may stay set (see toboot-strict, booster/README.md);
   * if we find it disabled, we only enable it.
   * EM2RUN, EM3RUN and DEBUGRUN stay 0: it stops in deep sleep and while
   * a debugger halts the CPU.
   */
#ifdef NO_WATCHDOG
  WDOG->CTRL = 0;
#else
  if (WDOG->CTRL & 1)                   /* EN */
    {
      while (WDOG->SYNCBUSY & 3)        /* CTRL, CMD */
        ;
      WDOG->CMD = 1;                    /* CLEAR */
      while (WDOG->SYNCBUSY & 3)
        ;
    }
  WDOG->CTRL = (13 << 8) | 1;           /* PERSEL 13, ULFRCO, EN */
#endif

  CMU->HFPERCLKEN0 = CMU_HFPERCLKEN0_GPIO;
  CMU->HFPERCLKDIV = 1 << 8;

#if (MHZ == 21)
  /* Set HFRCO freq 21 MHz */
  CMU->HFRCOCTRL = (4 << 8) | (DEVINFO->HFRCOCAL1 & 0xff << 0);
#elif (MHZ != 14)
  #error "Unsuppored clock frequency."
#endif

  CMU->OSCENCMD = CMU_OSCENCMD_HFRCOEN;
  while (!(CMU->STATUS & CMU_STATUS_HFRCORDY));

  CMU->CMD |= CMU_CMD_HFCLKSEL_HFRCO;
  while ((CMU->STATUS & CMU_STATUS_HFRCOSEL) == 0);
}

static void __attribute__((used))
gpio_init (void)
{
  GPIO->P[0].DOUT = 0xffffffff;
  GPIO->P[1].DOUT = 0xffffffff;
  GPIO->P[0].MODEL = 0x88888888;
  GPIO->P[0].MODEH = 0x88888888;
  GPIO->P[1].MODEL = 0x88888888;
  GPIO->P[1].MODEH = 0x88888888;
}
