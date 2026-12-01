/*
 * cbor.h - minimal CBOR reader/writer for CTAP2
 *
 * This file is a part of FIDO2 firmware for Tomu.
 * License: GPLv3 or later, see u2f.c for the full notice.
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
