/*
 * store.h - persistent storage and credential key derivation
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

#ifndef __U2F_STORE_H__
#define __U2F_STORE_H__

#include <stdint.h>
#include <stddef.h>

#define FLASH_PAGE_SIZE 1024

#define KEY_SIZE        32      /* EC private key / HMAC key size */
#define HASH_SIZE       32
#define NONCE_SIZE      32
#define CRED_ID_SIZE    (HASH_SIZE + NONCE_SIZE)

#define PIN_RETRIES     8
#define PIN_HASH_SIZE   16

/*
 * Mutable device state: signature counter and PIN.  Kept as an append-only
 * log of fixed-size records spread over two flash pages, so that neither a
 * power loss nor a page erase can ever lose the current record.
 */
struct state
{
  uint32_t seq;                 /* record sequence number, starts at 1 */
  uint32_t ctr;                 /* signature counter */
  uint8_t pin_hash[PIN_HASH_SIZE];
  uint8_t retries;              /* PIN retries left */
  uint8_t pin_set;
  uint8_t reserved[2];
  uint32_t check;               /* ~seq, written last */
};

/* RAM copy of the current state.  Modify, then call state_save (). */
extern struct state st;

/* Returns 0 if the record was written and reads back correctly. */
int state_save (void);

/*
 * Signature counter.  Flash holds an upper bound (st.ctr) which is moved
 * CTR_LEASE ahead at a time, so that an assertion normally costs no flash
 * write; after a power cycle counting resumes from that bound.
 */
#define CTR_LEASE 64
extern uint32_t sign_ctr;       /* last value used */
/* Advance sign_ctr.  Returns non-zero if the new bound can not be stored;
   nothing must be signed then. */
int ctr_next (void);

/*
 * Resident (discoverable) credential.  One slot is a quarter of a page.
 */
#define RK_UID_MAX      64
#define RK_NAME_MAX     44
#define RK_DISP_MAX     40

/*
 * Toboot looks for a firmware header at offset 0x94 of every flash page,
 * recognises it by a magic number and an unkeyed checksum, and lets it
 * decide which pages are erased before new firmware is written.  Data
 * that comes from the host must therefore never be stored there, or a
 * relying party could plant a "header" that switches the erase off.
 * Only the first slot of a page covers that offset; the layout puts a
 * word there which is always zero.
 */
#define TOBOOT_HEADER_OFFSET 0x94

struct rk
{
  uint32_t marker;              /* erased / RK_VALID / 0 = deleted */
  uint8_t rp_id_hash[HASH_SIZE];
  uint8_t cred_id[CRED_ID_SIZE];
  uint8_t uid_len;
  uint8_t name_len;
  uint8_t disp_len;
  uint8_t reserved;
  uint8_t name[RK_NAME_MAX];
  uint32_t guard;               /* always 0, see TOBOOT_HEADER_OFFSET */
  uint8_t uid[RK_UID_MAX];
  uint8_t disp[RK_DISP_MAX];
};

_Static_assert (offsetof (struct rk, guard) == TOBOOT_HEADER_OFFSET,
                "guard word is not where Toboot looks for a header");
_Static_assert (sizeof (struct rk) == 256, "struct rk size");

/* Next valid slot after PREV (NULL to start) for RP_ID_HASH. */
const struct rk *rk_find (const struct rk *prev, const uint8_t *rp_id_hash);
/* Store RK, replacing a credential of the same RP and user.  The marker
   is set by this function.  Returns 0, or -1 when the store is full. */
int rk_store (struct rk *rk);

/* Generate the device key on first boot, load the state. */
void store_init (void);
/* Wipe everything and generate a new device key. */
void store_reset (void);

/*
 * Credentials.  A credential ID is TAG || NONCE; the private key is
 * derived from the device key, the application/RP ID hash and the nonce,
 * so nothing has to be stored for non-resident credentials.  The scheme
 * is shared by U2F and CTAP2.
 */
int cred_new (const uint8_t *app_id, uint8_t *cred_id, uint8_t *priv);
int cred_recover (const uint8_t *app_id, const uint8_t *cred_id,
                  uint32_t cred_id_len, uint8_t *priv);
/* hmac-secret CredRandom for a credential, separate for UV / no UV. */
void cred_random (const uint8_t *cred_id, uint8_t uv, uint8_t *out);

/* Helpers */
int rng (uint8_t *buf, size_t size);
/* HMAC-SHA-256 of A || B with a 32-byte key.  B may be NULL. */
void hmac2 (const uint8_t *key, const uint8_t *a, uint32_t a_len,
            const uint8_t *b, uint32_t b_len, uint8_t *out);
/* Constant time comparison; returns 0 if equal. */
int ct_cmp (const uint8_t *a, const uint8_t *b, uint32_t len);
/* ECDSA sign HASH with PRIV, write DER signature; returns its length. */
int sign_der (const uint8_t *priv, const uint8_t *hash, uint8_t *der);

#endif
