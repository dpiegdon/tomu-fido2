/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/*
 * sha512.c - SHA-512 (FIPS 180-4), small rather than fast
 *
 * Ed25519 (RFC 8032) hashes a few hundred bytes per signature, so this
 * is written for code size and stack: one loop over the 80 rounds, the
 * rotations computed by one function, and the message schedule kept as
 * the 16 words of a sliding window in the block buffer itself.  Input is
 * taken a byte at a time.
 */

#include <stdint.h>
#include <string.h>
#include "sha512.h"

static const uint64_t K[80] = {
  0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
  0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
  0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
  0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
  0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
  0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
  0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
  0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
  0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
  0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
  0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
  0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
  0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
  0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
  0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
  0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
  0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
  0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
  0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
  0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
  0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
  0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
  0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
  0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
  0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
  0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
  0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static const uint64_t IV[8] = {
  0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
  0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
  0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

/*
 * The four sigma functions, on 32-bit halves (the CPU has no 64-bit
 * shifts): the XOR of rotations to the right by the counts in the low
 * three bytes of R, the third one a shift if R has SHIFT set.  All counts
 * are between 1 and 63, and none is 32.
 */
#define SHIFT 0x1000000
static uint64_t __attribute__ ((noinline))
sigma (uint64_t x, uint32_t r)
{
  uint32_t lo, hi, t, n, rlo = 0, rhi = 0;
  int i;

  for (i = 0; i < 3; i++, r >>= 8)
    {
      lo = x;
      hi = x >> 32;
      n = r & 0xff;
      if (n > 32)
        {
          t = lo;
          lo = hi;
          hi = t;
          n -= 32;
        }
      t = lo;
      lo = (lo >> n) | (hi << (32 - n));
      hi = (hi >> n) | (t << (32 - n));
      if (i == 2 && (r & 0x100))
        hi &= 0xffffffff >> n;
      rlo ^= lo;
      rhi ^= hi;
    }
  return ((uint64_t)rhi << 32) | rlo;
}

#define S0(x)           sigma (x, 28 | 34 << 8 | 39 << 16)
#define S1(x)           sigma (x, 14 | 18 << 8 | 41 << 16)
#define s0(x)           sigma (x, 1 | 8 << 8 | 7 << 16 | SHIFT)
#define s1(x)           sigma (x, 19 | 61 << 8 | 6 << 16 | SHIFT)
#define CH(x, y, z)     ((z) ^ ((x) & ((y) ^ (z))))
#define MAJ(x, y, z)    (((x) & (y)) | ((z) & ((x) | (y))))

static void
sha512_block (sha512_context *ctx)
{
  uint64_t v[8], *w = ctx->block, t1, t2;
  const uint8_t *p;
  unsigned i, j;

  /* The block arrived as bytes: make big-endian words of it, in place. */
  for (i = 0; i < 16; i++)
    {
      p = (const uint8_t *)&w[i];
      for (t1 = 0, j = 0; j < 8; j++)
        t1 = (t1 << 8) | p[j];
      w[i] = t1;
    }

  memcpy (v, ctx->state, sizeof (v));

  /* a..h are v[0..7]. */
  for (i = 0; i < 80; i++)
    {
      if (i >= 16)
        w[i & 15] += s1 (w[(i - 2) & 15]) + w[(i - 7) & 15]
                     + s0 (w[(i - 15) & 15]);
      t1 = v[7] + S1 (v[4]) + CH (v[4], v[5], v[6]) + K[i] + w[i & 15];
      t2 = S0 (v[0]) + MAJ (v[0], v[1], v[2]);
      memmove (v + 1, v, 7 * sizeof (v[0]));
      v[4] += t1;
      v[0] = t1 + t2;
    }

  for (i = 0; i < 8; i++)
    ctx->state[i] += v[i];
}

void
sha512_start (sha512_context *ctx)
{
  memcpy (ctx->state, IV, sizeof (IV));
  ctx->len = 0;
}

void
sha512_update (sha512_context *ctx, const uint8_t *in, uint32_t len)
{
  uint8_t *b = (uint8_t *)ctx->block;

  while (len--)
    {
      b[ctx->len++ % SHA512_BLOCK_SIZE] = *in++;
      if (ctx->len % SHA512_BLOCK_SIZE == 0)
        sha512_block (ctx);
    }
}

void
sha512_finish (sha512_context *ctx, uint8_t *out)
{
  uint8_t *b = (uint8_t *)ctx->block;
  uint32_t n = ctx->len % SHA512_BLOCK_SIZE;
  uint64_t x = (uint64_t)ctx->len << 3;
  int i;

  /* 0x80, zeros, and the length in bits as a 128-bit number. */
  b[n++] = 0x80;
  if (n > SHA512_BLOCK_SIZE - 16)
    {
      memset (b + n, 0, SHA512_BLOCK_SIZE - n);
      sha512_block (ctx);
      n = 0;
    }
  memset (b + n, 0, SHA512_BLOCK_SIZE - n);
  for (i = SHA512_BLOCK_SIZE - 1; x; i--, x >>= 8)
    b[i] = x;
  sha512_block (ctx);

  for (i = SHA512_DIGEST_SIZE - 1; i >= 0; i--)
    {
      if (i % 8 == 7)
        x = ctx->state[i / 8];
      out[i] = x;
      x >>= 8;
    }
}

void
sha512 (const uint8_t *in, uint32_t len, uint8_t *out)
{
  sha512_context ctx;

  sha512_start (&ctx);
  sha512_update (&ctx, in, len);
  sha512_finish (&ctx, out);
}
