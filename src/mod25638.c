/*
 * mod25638.c -- modulo arithmetic of 2^256-38 for 2^255-19 field
 *
 * Copyright (C) 2014 Free Software Initiative of Japan
 * Author: NIIBE Yutaka <gniibe@fsij.org>
 *
 * Modified 2026 for tomu-fido2 by David Piegdon <dgit@piegdon.de>:
 * C only (the Thumb-2 assembly does not assemble for the Cortex-M0+),
 * the reduction without 64-bit multiplications, mod25638_shift removed,
 * bn256_set_cond added (from Gnuk's bn.c).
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
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

/*
 * The field is \Z/(2^255-19)
 *
 * We use radix-32.  During computation, it's not reduced to 2^255-19,
 * but it is represented in 256-bit (it is redundant representation),
 * that is, something like 2^256-38.
 *
 * The idea is, keeping within 256-bit until it will be converted to
 * affine coordinates.
 */

#include <stdint.h>
#include <string.h>

#include "bn.h"
#include "mod25638.h"

/*
256      224      192      160      128       96       64       32        0
2^256
  1 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
2^256 - 16
  0 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff fffffff0
2^256 - 16 - 2
  0 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffee
2^256 - 16 - 2 - 1
  0 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffed
*/
const bn256 p25519[1] = {
  {{ 0xffffffed, 0xffffffff, 0xffffffff, 0xffffffff,
     0xffffffff, 0xffffffff, 0xffffffff, 0x7fffffff }} };


/*
 * Implementation Note.
 *
 * It's not always modulo n25638.  The representation is redundant
 * during computation.  For example, when we add the number - 1 and 1,
 * it won't overflow to 2^256, and the result is represented within
 * 256-bit.
 */


/**
 * @brief  X = (A + B) mod 2^256-38
 */
void
mod25638_add (bn256 *X, const bn256 *A, const bn256 *B)
{
  uint32_t carry;

  carry = bn256_add (X, A, B);
  carry = bn256_add_uint (X, X, carry*38);
  X->word[0] += carry * 38;
}

/**
 * @brief  X = (A - B) mod 2^256-38
 */
void
mod25638_sub (bn256 *X, const bn256 *A, const bn256 *B)
{
  uint32_t borrow;

  borrow = bn256_sub (X, A, B);
  borrow = bn256_sub_uint (X, X, borrow*38);
  X->word[0] -= borrow * 38;
}


/**
 * @brief  X = A mod 2^256-38
 *
 * Note that the second argument is not "const bn512 *".
 * A is modified during the computation of modulo.
 *
 * It's not precisely modulo 2^256-38 for all cases,
 * but result may be redundant.
 */
static void
mod25638_reduce (bn256 *X, bn512 *A)
{
  uint64_t r = 0;
  uint32_t carry, h;
  int i;

  /*
   * X = A_low + 38 * A_high.  The CPU multiplies 32 by 32 bits to 32, so
   * 38 * h is taken in two halves of h, each product below 2^22.  R stays
   * below 2^39 and carries less than 2^7 to the next word.
   */
  for (i = 0; i < BN256_WORDS; i++)
    {
      h = A->word[i + BN256_WORDS];
      r += (uint64_t)A->word[i] + (h & 0xffff) * 38
           + ((uint64_t)((h >> 16) * 38) << 16);
      A->word[i] = (uint32_t)r;
      r >>= 32;
    }

  /* R * 2^256 is R * 38; R < 39. */
  carry = bn256_add_uint (X, (bn256 *)A, (uint32_t)r * 38);
  X->word[0] += carry * 38;
}

/**
 * @brief  X = (A * B) mod 2^256-38
 */
void
mod25638_mul (bn256 *X, const bn256 *A, const bn256 *B)
{
  bn512 tmp[1];

  bn256_mul (tmp, A, B);
  mod25638_reduce (X, tmp);
}

/**
 * @brief  X = A * A mod 2^256-38
 */
void
mod25638_sqr (bn256 *X, const bn256 *A)
{
  bn512 tmp[1];

  bn256_sqr (tmp, A);
  mod25638_reduce (X, tmp);
}


/**
 * @brief  X = B if COND (0 or 1), else unchanged; without a branch
 */
void
bn256_set_cond (bn256 *X, const bn256 *B, uint32_t cond)
{
  int i;
  uint32_t mask1 = 0UL - cond;
  uint32_t mask2 = cond - 1UL;
  uint32_t *p = X->word;
  const uint32_t *q = B->word;

  asm volatile ("" : "+r" (mask1) : : "memory");
  asm volatile ("" : "+r" (mask2) : : "memory");
  for (i = 0; i < BN256_WORDS; i++)
    {
      *p = (*p & mask2) | (*q++ & mask1);
      p++;
    }
}


/*
 * @brief  X = A mod 2^255-19
 *
 * It's precisely modulo 2^255-19 (unlike mod25638_reduce).
 */
void
mod25519_reduce (bn256 *X)
{
  uint32_t q;
  bn256 R[1];

  q = (X->word[7] >> 31);
  X->word[7] &= 0x7fffffff;

  bn256_add_uint (X, X, q * 19);

  bn256_add_uint (R, X, 19);
  q = (R->word[7] >> 31);
  R->word[7] &= 0x7fffffff;

  bn256_set_cond (X, R, q);
}
