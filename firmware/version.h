/*
 * version.h - the version of the tomu-fido2 firmware
 *
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 *
 * This file is part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public
 * License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef __VERSION_H__
#define __VERSION_H__

/*
 * The one place the version is set.  A key reports it in three places:
 * the USB product string ("FIDO2/U2F key (Tomu) v0.1.0"), bcdDevice
 * (major and minor: 0.10) and the three version bytes of the CTAPHID_INIT
 * response.  Each number must stay below 10 (bcdDevice has one digit for
 * the minor number, and the tests read single digits).
 */
#define FW_VERSION_MAJOR 0
#define FW_VERSION_MINOR 1
#define FW_VERSION_BUILD 0

#define FW_VERSION_STR_(a, b, c) #a "." #b "." #c
#define FW_VERSION_STR__(a, b, c) FW_VERSION_STR_ (a, b, c)
#ifdef NO_WATCHDOG
#define FW_VERSION_SUFFIX "-nowdog"
#else
#define FW_VERSION_SUFFIX ""
#endif
#define FW_VERSION_STRING \
  FW_VERSION_STR__ (FW_VERSION_MAJOR, FW_VERSION_MINOR, FW_VERSION_BUILD) \
  FW_VERSION_SUFFIX

_Static_assert (FW_VERSION_MAJOR < 10 && FW_VERSION_MINOR < 10
                && FW_VERSION_BUILD < 10, "one digit each");

#endif /* __VERSION_H__ */
