/*                                                    -*- coding: utf-8 -*-
 * ecc-ed25519.c - Elliptic curve computation for
 *                 the twisted Edwards curve: -x^2 + y^2 = 1 + d*x^2*y^2
 *                 d = -121665/121666
 *
 * Copyright (C) 2014, 2017, 2023  Free Software Initiative of Japan
 * Author: NIIBE Yutaka <gniibe@fsij.org>
 *
 * Modified 2026 for tomu-fido2 by David Piegdon <dgit@piegdon.de>:
 * one table of 16 points for the fixed-base comb instead of three, read
 * in constant time; ec_progress () in the scalar multiplication; the
 * inversion by mod_inv () of mod.c; the scalar reduction modulo the
 * group order bit by bit; the message in two parts; the public key and
 * signature functions with byte arrays; table printing and test code
 * removed.
 *
 * This file is a part of Gnuk, a GnuPG USB Token implementation.
 *
 * Gnuk is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Gnuk is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public
 * License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 */

#include <stdint.h>
#include <string.h>

#include "bn.h"
#include "mod.h"
#include "mod25638.h"
#include "sha512.h"
#include "affine.h"
#include "ec_p256r1.h"          /* ec_progress () */
#include "ecc.h"

/*
 * References:
 *
 * [1] Daniel J. Bernstein, Niels Duif, Tanja Lange, Peter Schwabe, Bo-Yin Yang.
 *     High-speed high-security signatures.
 *     Journal of Cryptographic Engineering 2 (2012), 77--89.
 *     http://cr.yp.to/papers.html#ed25519
 *
 * [2] Daniel J. Bernstein, Peter Birkner, Marc Joye, Tanja Lange,
 *     Christiane Peters.
 *     Twisted Edwards curves.
 *     Pages 389--405 in Progress in cryptology---AFRICACRYPT 2008.
 *     http://cr.yp.to/papers.html#twisted
 *
 * [3] RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA).
 */

/*
 * IMPLEMENTATION NOTE
 *
 * (0) Gnuk assumes a processor without cache and indexes its tables
 *     with secret values.  Here the table of the comb is read whole for
 *     every point taken from it, so that no memory address depends on
 *     the scalar, whatever the flash controller caches.  There are no
 *     branches on secret data.
 *
 * (1) We use Radix-32 field arithmetic.  It's a representation like
 *     2^256-38, but it's more redundant.  For example, "1" can be
 *     represented in three ways in 256-bit: 1, 2^255-18, and
 *     2^256-37.
 *
 * (2) We use fixed base comb multiplication with a single table of 16
 *     points (1 KiB of flash): W = 4 teeth, 64 bits apart, so a 256-bit
 *     scalar takes 64 doublings and 64 additions.  (Gnuk uses three
 *     tables and 21 rounds of a doubling and three additions, 3 KiB.)
 *
 *     [ bits 192..255 ][ bits 128..191 ][ bits 64..127 ][ bits 0..63 ]
 *       bit 192+i        bit 128+i        bit 64+i        bit i
 *       -> bit 3         -> bit 2         -> bit 1        -> bit 0
 *          of the table index used in round i (i = 63 down to 0)
 *
 *     The scalars are below 2^255 (the clamped secret) or below the
 *     group order (the nonce), so 256 bits cover them all.
 */

/*
 * Identity element: (0,1)
 * Negation: -(x,y) = (-x,y)
 *
 * d: -0x2DFC9311D490018C7338BF8688861767FF8FF5B2BEBE27548A14B235ECA6874A
 * order:
 *     0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED
 * Gx: 0x216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A
 * Gy: 0x6666666666666666666666666666666666666666666666666666666666666658
 */

/* d + 2^255 - 19 */
static const bn256 coefficient_d[1] = {
  {{ 0x135978a3, 0x75eb4dca, 0x4141d8ab, 0x00700a4d,
     0x7779e898, 0x8cc74079, 0x2b6ffe73, 0x52036cee }} };


/**
 * @brief	Projective Twisted Coordinates
 */
typedef struct
{
  bn256 x[1];
  bn256 y[1];
  bn256 z[1];
} ptc;


/**
 * @brief  X = 2 * A
 *
 * Compute (X3 : Y3 : Z3) = 2 * (X1 : Y1 : Z1)
 */
static void
point_double (ptc *X, const ptc *A)
{
  bn256 b[1], d[1], e[1];

  /* Compute: B = (X1 + Y1)^2 */
  mod25638_add (b, A->x, A->y);
  mod25638_sqr (b, b);

  /* Compute: C = X1^2        : E      */
  mod25638_sqr (e, A->x);

  /* Compute: D = Y1^2             */
  mod25638_sqr (d, A->y);

  /* E = aC; where a = -1 */
  /* Compute: D - E = D + C : Y3_tmp */
  mod25638_add (X->y, e, d);

  /* Compute: -F = -(E + D) = C - D; where a = -1 : E */
  mod25638_sub (e, e, d);

  /* Compute: H = Z1^2        : D     */
  mod25638_sqr (d, A->z);

  /* Compute: -J = 2*H - F    : D     */
  mod25638_add (d, d, d);
  mod25638_add (d, d, e);

  /* Compute: X3 = (B-C-D)*J = -J*(C+D-B) = -J*(Y3_tmp-B)  */
  mod25638_sub (X->x, X->y, b);
  mod25638_mul (X->x, X->x, d);

  /* Compute: Y3 = -F*(D-E) = -F*Y3_tmp            */
  mod25638_mul (X->y, X->y, e);

  /* Z3 = -F*-J             */
  mod25638_mul (X->z, e, d);
}


/**
 * @brief	X = A + B
 *
 * @param X	Destination PTC
 * @param A	PTC
 * @param B	AC
 *
 * Compute: (X3 : Y3 : Z3) = (X1 : Y1 : Z1) + (X2 : Y2 : 1)
 */
static void
point_add (ptc *X, const ptc *A, const ac *B)
{
  bn256 c[1], d[1], e[1], tmp[1];

  /* Compute: C = X1 * X2 */
  mod25638_mul (c, A->x, B->x);

  /* Compute: D = Y1 * Y2 */
  mod25638_mul (d, A->y, B->y);

  /* Compute: E = d * C * D */
  mod25638_mul (e, c, d);
  mod25638_mul (e, coefficient_d, e);

  /* Compute: C_1 = C + D */
  mod25638_add (c, c, d);

  /* Compute: D_1 = Z1^2 : B */
  mod25638_sqr (d, A->z);

  /* tmp = D_1 - E : F */
  mod25638_sub (tmp, d, e);

  /* D_2 = D_1 + E : G */
  mod25638_add (d, d, e);

  /* X3_final = Z1 * tmp * ((X1 + Y1) * (X2 + Y2) - C_1) */
  mod25638_add (X->x, A->x, A->y);
  mod25638_add (e, B->x, B->y);
  mod25638_mul (e, X->x, e);
  mod25638_sub (e, e, c);
  mod25638_mul (e, tmp, e);
  mod25638_mul (X->x, A->z, e);

  /* Y3_final = Z1 * D_2 * C_1 */
  mod25638_mul (c, d, c);
  mod25638_mul (X->y, A->z, c);

  /* Z3_final = tmp * D_2 */
  mod25638_mul (X->z, tmp, d);

  /* A = Z1 */
  /* B = A^2 */
  /* C = X1 * X2 */
  /* D = Y1 * Y2 */
  /* E = d * C * D */
  /* F = B - E */
  /* G = B + E */
  /* X3 = A * F * ((X1 + Y1) * (X2 + Y2) - C - D) */
  /* Y3 = A * G * (D - aC); where a = -1 */
  /* Z3 = F * G */
}


/**
 * @brief	X = convert A
 *
 * @param X	Destination AC
 * @param A	PTC
 *
 * (X1:Y1:Z1) represents the affine point (x=X1/Z1, y=Y1/Z1)
 */
static void
point_ptc_to_ac (ac *X, const ptc *A)
{
  bn256 z_inv[1];

  /*
   * A->z may be bigger than p25519, up to 2^256-1.  mod_inv () works
   * with any number below 2^256 that is coprime to the modulus, in a
   * fixed number of steps, and returns a result below the modulus.
   */
  mod_inv (z_inv, A->z, p25519);

  mod25638_mul (X->x, A->x, z_inv);
  mod25519_reduce (X->x);
  mod25638_mul (X->y, A->y, z_inv);
  mod25519_reduce (X->y);
}


/*
 * precomputed_KG[J] = the sum of 2^(64 T) * G over the bits T set in J
 * (T = 0..3), in affine coordinates reduced modulo 2^255-19.  The first
 * entry is the identity, so that every round adds a point.
 */
static const ac precomputed_KG[16] = {
  { {{{ 0x00000000, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000 }}},
    {{{ 0x00000001, 0x00000000, 0x00000000, 0x00000000,
        0x00000000, 0x00000000, 0x00000000, 0x00000000 }}} },
  { {{{ 0x8f25d51a, 0xc9562d60, 0x9525a7b2, 0x692cc760,
        0xfdd6dc5c, 0xc0a4e231, 0xcd6e53fe, 0x216936d3 }}},
    {{{ 0x66666658, 0x66666666, 0x66666666, 0x66666666,
        0x66666666, 0x66666666, 0x66666666, 0x66666666 }}} },
  { {{{ 0xf4eda202, 0x3e0b6b8f, 0xd51a35eb, 0x0078db7e,
        0xb4a08a96, 0xd44b60cf, 0xbf2df9d5, 0x6222bd88 }}},
    {{{ 0x82e45313, 0x8f1efa57, 0xba902b06, 0x5410b608,
        0x261b7c4f, 0xdd6bdaed, 0xea4ed025, 0x0325bb42 }}} },
  { {{{ 0x61ccfba2, 0x1a700667, 0xff3a78c4, 0x2cdd6232,
        0x3b1950ab, 0xb87d9bf2, 0x9c294ffd, 0x0eba91a7 }}},
    {{{ 0xfe515e46, 0xe5e5bf1d, 0x670d959b, 0x5ab5d1f8,
        0xc32c93a1, 0x85970ede, 0xabea7f2d, 0x1830473e }}} },
  { {{{ 0x60b7e824, 0xfc8047ae, 0xc2e723e5, 0x98e685c9,
        0xe14e29a0, 0x952d3984, 0x3c45f32c, 0x4c27afff }}},
    {{{ 0x4bf5a66b, 0x5bbabd11, 0x51a4c49e, 0x90d0be1e,
        0x26c29c3a, 0x95f11eb6, 0x526dc87d, 0x5f2c99e6 }}} },
  { {{{ 0x680c969a, 0xfbe2fd29, 0x31ecbce6, 0xb0e6ec08,
        0x8cc36053, 0x8ab3c1be, 0x2b88e48f, 0x6e64e555 }}},
    {{{ 0x7bafd09b, 0x25352a64, 0x9ec55210, 0x36391158,
        0x39b85145, 0x6a9dfc93, 0xa4cb58be, 0x383c510f }}} },
  { {{{ 0x43abca05, 0x8bf30e63, 0x9bf8a641, 0x53807053,
        0xe38f5e86, 0xc8180dc3, 0xd81f344b, 0x6df2bc1d }}},
    {{{ 0xdfbe3a34, 0x89f3f6d9, 0x9f94e1a1, 0xe95d4c5d,
        0xef9249a1, 0x8981530e, 0x37a68758, 0x6062ddf1 }}} },
  { {{{ 0x1b9d5a63, 0x527dc68c, 0x6a0970ea, 0x73f332e1,
        0x7b071f21, 0xd8499b7c, 0x7225f3c0, 0x31ed9d6f }}},
    {{{ 0x54363667, 0xe6719240, 0xad112811, 0x7b853293,
        0x493bb73e, 0xb0071c13, 0xfdaa932e, 0x3d4728fd }}} },
  { {{{ 0xc7dad28d, 0xdb7ad644, 0xb81d7d26, 0x7a9ddee1,
        0x1c7e177d, 0x2d8d0437, 0x38185e7c, 0x1bc7af1e }}},
    {{{ 0x00314833, 0xcaf2f659, 0x631b270f, 0x1d027e12,
        0x795dc049, 0x7a5eef87, 0x55661f2f, 0x61d909d8 }}} },
  { {{{ 0x07b06838, 0x85ccfca3, 0x654c7f10, 0xfafab365,
        0xdb6f53a5, 0x46564c74, 0x7ad5e203, 0x02c61c29 }}},
    {{{ 0x04f259bc, 0x84c06375, 0x671c602f, 0x8663fd76,
        0xdcbffaf3, 0x91902dd2, 0xe5a933bd, 0x42da0c66 }}} },
  { {{{ 0x66f4ca27, 0x1492ecc2, 0xd0630657, 0xeb06154d,
        0x774f5869, 0xf0c78bc5, 0xa064ed8e, 0x71663cb3 }}},
    {{{ 0x0ada2dc6, 0x2770fe0d, 0xfa27f864, 0xa5305ff6,
        0xf2da6c0d, 0x47785e62, 0x1c0066d3, 0x5d1f56fd }}} },
  { {{{ 0x4cf46f3f, 0x270efdd8, 0xbc2b5cc9, 0x23e7a4c0,
        0x319f0229, 0x96d7e9d6, 0x0b5ee0f4, 0x3cee130e }}},
    {{{ 0x3df2ed09, 0xa4c39176, 0x87d4ae97, 0x18f65dd0,
        0x671d1f47, 0xa063cff2, 0x93f82791, 0x3f237545 }}} },
  { {{{ 0x23adf1d1, 0x969364dd, 0xf77f7041, 0xa289a9f5,
        0x1b8db034, 0x491519ae, 0x876d2358, 0x76814f15 }}},
    {{{ 0xeab523fb, 0x8d54accf, 0xeb2f424e, 0x68db630f,
        0x8bcfa837, 0x6ea4f5ab, 0xd6b22a96, 0x0dbd9ebe }}} },
  { {{{ 0xcfa942b4, 0x178a8301, 0xc6c47647, 0x0b950483,
        0x62c911fc, 0x84760cb8, 0xfa37b9d9, 0x6dc27cfc }}},
    {{{ 0x04b33e58, 0x488f8cbb, 0xcc2791bc, 0x1922b7f9,
        0xb5092e83, 0x1c54d972, 0x0beaa14d, 0x7208c6f1 }}} },
  { {{{ 0x6e7a8746, 0x8a0a5680, 0x6b11ddc0, 0xdf47ddd6,
        0xead8d910, 0x038fb07c, 0x8fc12e00, 0x30d3a844 }}},
    {{{ 0xf9a28906, 0x03dcad34, 0xa751ed85, 0x5de79c82,
        0x320c9352, 0xaae15b9a, 0x6d02b8ca, 0x3ab1d43a }}} },
  { {{{ 0xb5be5ff0, 0x386b100d, 0x8076ac32, 0x7194cabd,
        0x35c9f27a, 0x429fde2a, 0xab011849, 0x647cefbc }}},
    {{{ 0x923d583f, 0xdb13db59, 0xe00a6e58, 0x084a91b7,
        0x3c2ed620, 0x178bc945, 0x90c7e779, 0x25183a99 }}} }
};

/* P = precomputed_KG[IDX], reading every entry: no address depends on
   IDX. */
static void
get_point (ac *P, uint32_t idx)
{
  const uint32_t *s = (const uint32_t *)precomputed_KG;
  uint32_t *d = (uint32_t *)P;
  uint32_t i, j, mask;

  memset (P, 0, sizeof (ac));
  for (i = 0; i < 16; i++)
    {
      /* all ones if I == IDX, else zero */
      mask = 0UL - (((i ^ idx) - 1) >> 31);
      asm volatile ("" : "+r" (mask) : : "memory");
      for (j = 0; j < sizeof (ac) / sizeof (uint32_t); j++)
        d[j] |= *s++ & mask;
    }
}

/**
 * @brief	X  = k * G
 *
 * @param K	scalar k, below 2^256
 *
 * ec_progress () is called four times, every 16 rounds.
 */
static void
compute_kG_25519 (ac *X, const bn256 *K)
{
  ptc Q[1];
  ac P[1];
  uint32_t idx;
  int i, t;

  /* identity element */
  memset (Q, 0, sizeof (ptc));
  Q->y->word[0] = 1;
  Q->z->word[0] = 1;

  for (i = 63; i >= 0; i--)
    {
      if ((i & 15) == 15)
        ec_progress ();
      for (idx = 0, t = 0; t < 4; t++)
        idx |= ((K->word[2 * t + i / 32] >> (i % 32)) & 1) << t;
      point_double (Q, Q);
      get_point (P, idx);
      point_add (Q, Q, P);
    }

  point_ptc_to_ac (X, Q);
}

/* The encoding of K * G (RFC 8032, 5.1.2): y, and the sign of x in the
   top bit.  The byte order is that of the CPU: little endian. */
static void
encode_kG (uint8_t *out, const bn256 *K)
{
  ac R[1];

  compute_kG_25519 (R, K);
  R->y->word[7] ^= (R->x->word[0] & 1) << 31;
  memcpy (out, R->y, sizeof (bn256));
}


/* L: The order of the generator G.  */
static const bn256 L[1] = {
  {{  0x5CF5D3ED, 0x5812631A, 0xA2F79CD6, 0x14DEF9DE,
      0x00000000, 0x00000000, 0x00000000, 0x10000000  }}
};

/*
 * R = A mod L, one bit of A at a time: 512 rounds of a shift and a
 * conditional subtraction, slower than a Barrett reduction (a few ms per
 * call here), but small and without branches on A.
 */
static void
mod_l (bn256 *R, const bn512 *A)
{
  bn256 t[1];
  uint32_t borrow;
  int i;

  memset (R, 0, sizeof (bn256));
  for (i = 511; i >= 0; i--)
    {
      /* R < L < 2^253: no carry out */
      bn256_shift (R, R, 1);
      R->word[0] |= (A->word[i / 32] >> (i % 32)) & 1;
      borrow = bn256_sub (t, R, L);
      bn256_set_cond (R, t, borrow ^ 1);
    }
}

/* H = SHA-512 (SEED); A = the secret scalar, its first half clamped
   (RFC 8032, 5.1.5). */
static void
expand (const uint8_t *seed, bn512 *h, bn256 *a)
{
  sha512 (seed, 32, (uint8_t *)h);
  memcpy (a, h, sizeof (bn256));
  a->word[0] &= ~7UL;
  a->word[7] = (a->word[7] & 0x7fffffff) | 0x40000000;
}

/* OUT = SHA-512 (PRE || M1 || M2).  PRE may be inside OUT. */
static void __attribute__ ((noinline))
hash_msg (bn512 *out, const uint8_t *pre, uint32_t pre_len,
          const uint8_t *m1, uint32_t l1, const uint8_t *m2, uint32_t l2)
{
  sha512_context ctx;

  sha512_start (&ctx);
  sha512_update (&ctx, pre, pre_len);
  sha512_update (&ctx, m1, l1);
  sha512_update (&ctx, m2, l2);
  sha512_finish (&ctx, (uint8_t *)out);
}

void
ed25519_public (const uint8_t *seed, uint8_t *pub)
{
  bn512 h[1];
  bn256 a[1];

  expand (seed, h, a);
  encode_kG (pub, a);
}

/*
 * RFC 8032, 5.1.6.  The signature (R || S) is put together in SIG: the
 * public key A, which is hashed with R, waits in its second half until S
 * replaces it.
 */
void
ed25519_sign (const uint8_t *seed, const uint8_t *pub,
              const uint8_t *m1, uint32_t l1,
              const uint8_t *m2, uint32_t l2, uint8_t *sig)
{
  bn512 h[1];
  bn256 a[1], r[1], k[1];
  uint32_t carry;

  expand (seed, h, a);
  if (pub)
    memcpy (sig + 32, pub, 32);
  else
    encode_kG (sig + 32, a);

  /* r = SHA-512 (prefix || M) mod L, R = r * G */
  hash_msg (h, (const uint8_t *)h + 32, 32, m1, l1, m2, l2);
  mod_l (r, h);
  encode_kG (sig, r);

  /* k = SHA-512 (R || A || M) mod L, S = (r + k * a) mod L */
  hash_msg (h, sig, 64, m1, l1, m2, l2);
  mod_l (k, h);
  bn256_mul (h, k, a);
  carry = bn256_add ((bn256 *)h->word, (bn256 *)h->word, r);
  bn256_add_uint ((bn256 *)&h->word[8], (bn256 *)&h->word[8], carry);
  mod_l (k, h);
  memcpy (sig + 32, k, sizeof (bn256));
}
