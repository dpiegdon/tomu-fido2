/*
 * cbor.h - minimal CBOR reader/writer for CTAP2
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

#ifndef __U2F_CBOR_H__
#define __U2F_CBOR_H__

#include <stdint.h>

#define CBOR_UINT   0
#define CBOR_NINT   1
#define CBOR_BSTR   2
#define CBOR_TSTR   3
#define CBOR_ARRAY  4
#define CBOR_MAP    5
#define CBOR_TAG    6
#define CBOR_SIMPLE 7

#define CBOR_FALSE  20
#define CBOR_TRUE   21

/* Reader.  All functions return 0 on success, -1 on malformed/unexpected
   input.  Only definite-length items are accepted (CTAP2 canonical CBOR). */
struct cbor
{
  const uint8_t *p;
  const uint8_t *end;
};

int cbor_head (struct cbor *c, uint8_t *major, uint32_t *val);
int cbor_expect (struct cbor *c, uint8_t major, uint32_t *val);
int cbor_skip (struct cbor *c);
/* Byte or text string; pointer into the input buffer. */
int cbor_str (struct cbor *c, uint8_t major, const uint8_t **s, uint32_t *len);
int cbor_int (struct cbor *c, int32_t *val);
int cbor_bool (struct cbor *c, uint8_t *val);
/* Next map key is a text string: compare with NUL terminated STR.
   Returns 1 if equal, 0 if not, -1 on error.  Key is consumed. */
int cbor_key_is (const uint8_t *s, uint32_t len, const char *str);

/* Writer.  On overflow nothing is written and ERR is set. */
struct cbw
{
  uint8_t *p;
  uint8_t *end;
  uint8_t err;
};

void cbw_head (struct cbw *w, uint8_t major, uint32_t val);
void cbw_raw (struct cbw *w, const void *data, uint32_t len);
void cbw_str (struct cbw *w, uint8_t major, const void *data, uint32_t len);
void cbw_text (struct cbw *w, const char *str);

#endif
