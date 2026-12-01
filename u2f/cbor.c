/*
 * cbor.c - minimal CBOR reader/writer for CTAP2
 *
 * This file is a part of FIDO2 firmware for Tomu.
 * License: GPLv3 or later, see u2f.c for the full notice.
 */

#include <stdint.h>
#include <string.h>
#include "cbor.h"

int
cbor_head (struct cbor *c, uint8_t *major, uint32_t *val)
{
  uint8_t b, ai;
  uint32_t v;
  int n;

  if (c->p >= c->end)
    return -1;

  b = *c->p++;
  *major = b >> 5;
  ai = b & 0x1f;

  if (ai < 24)
    v = ai;
  else
    {
      if (ai > 26)
        /* 64-bit values and indefinite lengths are not supported. */
        return -1;
      n = 1 << (ai - 24);
      if (c->end - c->p < n)
        return -1;
      v = 0;
      while (n--)
        v = (v << 8) | *c->p++;
    }

  *val = v;
  return 0;
}

int
cbor_expect (struct cbor *c, uint8_t major, uint32_t *val)
{
  uint8_t m;

  if (cbor_head (c, &m, val) || m != major)
    return -1;
  /* Every element of a container takes at least one byte. */
  if ((major == CBOR_ARRAY || major == CBOR_MAP)
      && *val > (uint32_t)(c->end - c->p))
    return -1;
  return 0;
}

int
cbor_skip (struct cbor *c)
{
  uint32_t remaining = 1;
  uint32_t val;
  uint8_t major;

  while (remaining)
    {
      if (cbor_head (c, &major, &val))
        return -1;
      remaining--;

      switch (major)
        {
        case CBOR_BSTR:
        case CBOR_TSTR:
          if (val > (uint32_t)(c->end - c->p))
            return -1;
          c->p += val;
          break;
        case CBOR_MAP:
          if (val > (uint32_t)(c->end - c->p))
            return -1;
          remaining += val;
          /* fall through */
        case CBOR_ARRAY:
          if (val > (uint32_t)(c->end - c->p))
            return -1;
          remaining += val;
          break;
        case CBOR_TAG:
          remaining++;
          break;
        default:
          break;
        }
    }

  return 0;
}

int
cbor_str (struct cbor *c, uint8_t major, const uint8_t **s, uint32_t *len)
{
  if (cbor_expect (c, major, len) || *len > (uint32_t)(c->end - c->p))
    return -1;
  *s = c->p;
  c->p += *len;
  return 0;
}

int
cbor_int (struct cbor *c, int32_t *val)
{
  uint8_t major;
  uint32_t v;

  if (cbor_head (c, &major, &v) || major > CBOR_NINT || v > 0x7ffffffe)
    return -1;
  *val = major == CBOR_UINT ? (int32_t)v : -1 - (int32_t)v;
  return 0;
}

int
cbor_bool (struct cbor *c, uint8_t *val)
{
  uint32_t v;

  if (cbor_expect (c, CBOR_SIMPLE, &v) || (v != CBOR_FALSE && v != CBOR_TRUE))
    return -1;
  *val = (v == CBOR_TRUE);
  return 0;
}

int
cbor_key_is (const uint8_t *s, uint32_t len, const char *str)
{
  return strlen (str) == len && memcmp (s, str, len) == 0;
}

void
cbw_head (struct cbw *w, uint8_t major, uint32_t val)
{
  uint8_t buf[5];
  uint8_t n;

  major <<= 5;
  if (val < 24)
    {
      buf[0] = major | val;
      n = 1;
    }
  else if (val < 0x100)
    {
      buf[0] = major | 24;
      buf[1] = val;
      n = 2;
    }
  else
    {
      /* Nothing in CTAP2 on this device needs more than 16 bits, except
         the signature counter which is never CBOR encoded. */
      buf[0] = major | 25;
      buf[1] = val >> 8;
      buf[2] = val;
      n = 3;
    }

  cbw_raw (w, buf, n);
}

void
cbw_raw (struct cbw *w, const void *data, uint32_t len)
{
  if (len > (uint32_t)(w->end - w->p))
    {
      w->err = 1;
      return;
    }
  memcpy (w->p, data, len);
  w->p += len;
}

void
cbw_str (struct cbw *w, uint8_t major, const void *data, uint32_t len)
{
  cbw_head (w, major, len);
  cbw_raw (w, data, len);
}

void
cbw_text (struct cbw *w, const char *str)
{
  cbw_str (w, CBOR_TSTR, str, strlen (str));
}
