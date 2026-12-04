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
 * The credential ID is not stored, only its nonce: the tag is derived
 * again when it is needed (see cred_derive).
 */
#define RK_UID_MAX      64
#define RK_NAME_MAX     48
#define RK_DISP_MAX     36
#define RK_RP_ID_MAX    32      /* RP IDs are truncated as CTAP 2.1 says */

struct rk
{
  uint32_t marker;              /* erased / RK_VALID / 0 = deleted */
  uint8_t rp_id_hash[HASH_SIZE];
  uint8_t nonce[NONCE_SIZE];    /* credential ID = tag || nonce */
  uint8_t uid_len;
  uint8_t name_len;
  uint8_t disp_len : 6;         /* up to RK_DISP_MAX */
  /* RK_ES256 or RK_ED25519; others make the slot invalid. */
  uint8_t alg : 2;
  uint8_t rp_id_len : 6;        /* up to RK_RP_ID_MAX */
  /* credProtect level 1..3; 0 (never written) makes the slot invalid.
     Set by the firmware from a checked value, not host data as such. */
  uint8_t cred_protect : 2;
  /* Order of creation: set by rk_store above that of every credential
     stored then.  Never leaves the key. */
  uint32_t stamp;
  uint8_t rp_id[RK_RP_ID_MAX];  /* for credential management only */
  uint8_t name[RK_NAME_MAX];
  uint8_t uid[RK_UID_MAX];
  uint8_t disp[RK_DISP_MAX];
};

_Static_assert (sizeof (struct rk) == 256, "struct rk size");
_Static_assert (RK_RP_ID_MAX < 64, "rp_id_len has 6 bits");
_Static_assert (RK_DISP_MAX < 64, "disp_len has 6 bits");

#define RK_ES256        0
#define RK_ED25519      1

/* Next valid slot after PREV (NULL to start) for RP_ID_HASH (NULL: for
   any RP). */
const struct rk *rk_find (const struct rk *prev, const uint8_t *rp_id_hash);
/* Store RK, replacing a credential of the same RP and user.  The marker
   and the stamp are set by this function.  Returns 0, -1 when the store
   is full, -2 if the record does not read back. */
int rk_store (struct rk *rk);
/* credProtect level of a stored credential, 1..3 (0 is an invalid slot). */
#define rk_protect(p) ((p)->cred_protect)
/* Is the stored credential an Ed25519 one? */
#define rk_ed25519(p) ((p)->alg == RK_ED25519)
/* Was the stored credential A made after B?  Slots of equal stamp (the
   copies an interrupted garbage collection leaves, or damaged flash) are
   ordered by address, so that this is a strict order of all slots. */
#define rk_newer(a, b) ((a)->stamp > (b)->stamp \
                        || ((a)->stamp == (b)->stamp && (a) > (b)))
/* Replace the stored credential OLD by RK, a copy of its record (marker
   included) with other names: the same credential, in the same place in
   the order of creation.  Call rk_gc () first, and only if it returned
   0.  Returns 0, -1 if there is no room, -2 if worn flash did not take
   it (the old record, the new one, or both, are left). */
int rk_update (const struct rk *old, const struct rk *rk);
/* Garbage collection; call before deleting credentials, so that no
   credential is left twice by an interrupted earlier collection.
   Returns 0, or -1 if worn out flash stopped it. */
int rk_gc (void);
/* Delete the credential in slot P and overwrite its record.  Returns 0
   if it is gone from flash. */
int rk_remove (const struct rk *p);
/* How many credentials can be stored: one page's worth of slots less
   than there are (see rk_store).  RK_PAGES must be 2 or more. */
unsigned rk_capacity (void);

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
/* Kinds of credential: the domain of its key derivation. */
#define CRED_PLAIN      0       /* non-resident, credProtect 1 or 2 */
#define CRED_UV         3       /* non-resident, credProtect 3 */
/* resident with credProtect level L (1..3): valid while its slot exists */
#define CRED_RK(l)      (0x10 | (l))
/* Added to one of the above: an Ed25519 credential, whose private key
   is the seed of RFC 8032.  Without it, ES256 (the key is the P-256
   scalar). */
#define CRED_ED25519    0x20
/* Make a credential of KIND: random nonce, ID and private key. */
int cred_new (const uint8_t *app_id, uint8_t kind, uint8_t *cred_id,
              uint8_t *priv);
/* Private key and tag of the credential NONCE of KIND for APP_ID. */
void cred_derive (const uint8_t *app_id, const uint8_t *nonce, uint8_t kind,
                  uint8_t *priv, uint8_t *tag);
/* cred_derive for the resident credential in slot P. */
void rk_derive (const struct rk *p, uint8_t *priv, uint8_t *tag);
/* Check a CRED_ID_SIZE credential ID presented for APP_ID and derive its
   private key.  Returns its credProtect level (1..3), plus CRED_ED25519
   for an Ed25519 credential, or -1 if it is not a credential of this
   device for APP_ID or a resident credential that no longer exists.  *RK
   (RK may be NULL) is set to the slot of a resident credential, else
   NULL. */
int cred_check (const uint8_t *app_id, const uint8_t *cred_id, uint8_t *priv,
                const struct rk **rk);
#define CRED_LEVEL(c)   ((c) & 3)
/* hmac-secret CredRandom for the credential with TAG (the first half of
   its ID), separate for UV / no UV.  OUT may be TAG. */
void cred_random (const uint8_t *tag, uint8_t uv, uint8_t *out);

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
