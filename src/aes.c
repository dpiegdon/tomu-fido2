/*
 * aes.c - small AES-256-CBC for the CTAP2 PIN protocols
 *
 * Size-optimised, byte-oriented implementation.  Only what PIN protocols
 * 1 and 2 and hmac-secret need: whole blocks, in place, with the all-zero
 * IV of protocol 1 or a given one (protocol 2).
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

#include <stdint.h>
#include <string.h>
#include "aes.h"

#define NR 14                   /* rounds for AES-256 */

static const uint8_t sbox[256] = {
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
  0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
  0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
  0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
  0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
  0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
  0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
  0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
  0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
  0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
  0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
  0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
  0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
  0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
  0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
  0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
  0xb0, 0x54, 0xbb, 0x16
};

/*
 * Inverse S-box by exhaustive search instead of a second 256-byte table.
 * Always walks the whole table, so timing does not depend on the data.
 */
static uint8_t
inv_sbox (uint8_t x)
{
  unsigned i;
  uint8_t r = 0;

  for (i = 0; i < 256; i++)
    r |= i & -(sbox[i] == x);

  return r;
}

static uint8_t
xtime (uint8_t x)
{
  return (x << 1) ^ ((x >> 7) * 0x1b);
}

static void
expand_key (uint8_t *rk, const uint8_t *key)
{
  uint8_t t[4];
  uint8_t rcon = 1;
  unsigned i, j;

  memcpy (rk, key, 32);

  for (i = 32; i < 16 * (NR + 1); i += 4)
    {
      memcpy (t, rk + i - 4, 4);

      if ((i & 15) == 0)
        {
          if ((i & 31) == 0)
            {
              uint8_t t0 = t[0];

              t[0] = t[1];
              t[1] = t[2];
              t[2] = t[3];
              t[3] = t0;
            }
          for (j = 0; j < 4; j++)
            t[j] = sbox[t[j]];
          if ((i & 31) == 0)
            {
              t[0] ^= rcon;
              rcon = xtime (rcon);
            }
        }

      for (j = 0; j < 4; j++)
        rk[i + j] = rk[i - 32 + j] ^ t[j];
    }
}

static void
add_round_key (uint8_t *s, const uint8_t *rk)
{
  unsigned i;

  for (i = 0; i < 16; i++)
    s[i] ^= rk[i];
}

/* SubBytes + ShiftRows (or their inverses) in one pass. */
static void
sub_shift (uint8_t *s, int inverse)
{
  uint8_t t[16];
  unsigned i;

  memcpy (t, s, 16);
  for (i = 0; i < 16; i++)
    {
      if (inverse)
        s[(i + 4 * (i & 3)) & 15] = inv_sbox (t[i]);
      else
        s[i] = sbox[t[(i + 4 * (i & 3)) & 15]];
    }
}

static void
mix_columns (uint8_t *s, int inverse)
{
  unsigned i;

  for (i = 0; i < 16; i += 4)
    {
      uint8_t *c = s + i;
      uint8_t a0, a1, a2, a3, all;

      if (inverse)
        {
          /* InvMixColumns = MixColumns after this preprocessing step. */
          uint8_t u = xtime (xtime (c[0] ^ c[2]));
          uint8_t v = xtime (xtime (c[1] ^ c[3]));

          c[0] ^= u;
          c[1] ^= v;
          c[2] ^= u;
          c[3] ^= v;
        }

      a0 = c[0];
      a1 = c[1];
      a2 = c[2];
      a3 = c[3];
      all = a0 ^ a1 ^ a2 ^ a3;

      c[0] ^= all ^ xtime (a0 ^ a1);
      c[1] ^= all ^ xtime (a1 ^ a2);
      c[2] ^= all ^ xtime (a2 ^ a3);
      c[3] ^= all ^ xtime (a3 ^ a0);
    }
}

static void
crypt_block (const uint8_t *rk, uint8_t *s, int decrypt)
{
  int r;

  if (!decrypt)
    {
      add_round_key (s, rk);
      for (r = 1; r <= NR; r++)
        {
          sub_shift (s, 0);
          if (r < NR)
            mix_columns (s, 0);
          add_round_key (s, rk + 16 * r);
        }
    }
  else
    {
      add_round_key (s, rk + 16 * NR);
      for (r = NR - 1; r >= 0; r--)
        {
          sub_shift (s, 1);
          add_round_key (s, rk + 16 * r);
          if (r > 0)
            mix_columns (s, 1);
        }
    }
}

void
aes256_cbc (const uint8_t *key, const uint8_t *iv, uint8_t *data,
            unsigned len, int decrypt)
{
  uint8_t rk[16 * (NR + 1)];
  uint8_t prev[16], cur[16];
  unsigned i;

  expand_key (rk, key);
  /* IV may lie just before DATA: copied before DATA changes. */
  if (iv)
    memcpy (prev, iv, sizeof (prev));
  else
    memset (prev, 0, sizeof (prev));

  for (; len >= 16; len -= 16, data += 16)
    {
      if (decrypt)
        {
          memcpy (cur, data, 16);
          crypt_block (rk, data, 1);
          for (i = 0; i < 16; i++)
            data[i] ^= prev[i];
          memcpy (prev, cur, 16);
        }
      else
        {
          for (i = 0; i < 16; i++)
            data[i] ^= prev[i];
          crypt_block (rk, data, 0);
          memcpy (prev, data, 16);
        }
    }

  memset (rk, 0, sizeof (rk));
}
