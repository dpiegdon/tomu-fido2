/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/*
 * sha512.h - SHA-512 (FIPS 180-4), for Ed25519
 */

#ifndef __SHA512_H__
#define __SHA512_H__

#include <stdint.h>

#define SHA512_DIGEST_SIZE  64
#define SHA512_BLOCK_SIZE   128

typedef struct
{
  uint64_t state[8];
  uint64_t block[16];   /* input block, then the message schedule */
  uint32_t len;         /* bytes so far: messages up to 2^32 - 1 bytes */
} sha512_context;

void sha512_start (sha512_context *ctx);
void sha512_update (sha512_context *ctx, const uint8_t *in, uint32_t len);
/* OUT may be anywhere, also inside data hashed with this context. */
void sha512_finish (sha512_context *ctx, uint8_t *out);
void sha512 (const uint8_t *in, uint32_t len, uint8_t *out);

#endif
