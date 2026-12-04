/*
 * aes.h - small AES-256-CBC for the CTAP2 PIN protocols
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
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef __U2F_AES_H__
#define __U2F_AES_H__

#include <stdint.h>

/* AES-256-CBC, in place.  LEN must be a multiple of 16.  KEY is 32
   bytes, IV 16 (NULL: all zero, as PIN protocol 1 has it). */
void aes256_cbc (const uint8_t *key, const uint8_t *iv, uint8_t *data,
                 unsigned len, int decrypt);

#endif
