/*
 * store.c - persistent storage and credential key derivation
 *
 * Flash layout (see tomu-fido2.ld), all at the top of the flash and all named
 * in the erase mask Toboot applies when a firmware download starts:
 *
 *   1 page   device key
 *   2 pages  state log (signature counter, PIN hash, PIN retries)
 *   N pages  resident credentials, 4 per page
 *
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 *
 * The device key handling, the key handle scheme and the DER encoding
 * of signatures were taken from u2f-apdu.c of the U2F firmware for Tomu,
 * Copyright (C) 2017 Sergei Glushchenko <gl.sergei@gmail.com>.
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
#include "sha256.h"
#include "ecc.h"
#include "hmac.h"
#include "random.h"
#include "board.h"
#include "sys.h"
#include "store.h"

#ifdef HOST_BUILD
extern uint8_t *host_flash;
extern unsigned host_rk_pages;
#define KEY_BASE   ((uintptr_t)host_flash)
#define STATE_BASE (KEY_BASE + FLASH_PAGE_SIZE)
#define RK_BASE    (STATE_BASE + 2 * FLASH_PAGE_SIZE)
#define RK_END     (RK_BASE + host_rk_pages * FLASH_PAGE_SIZE)
#else
extern uint8_t _device_key_base[], _state_base[], _rk_base[], _rk_end[];
#define KEY_BASE   ((uintptr_t)_device_key_base)
#define STATE_BASE ((uintptr_t)_state_base)
#define RK_BASE    ((uintptr_t)_rk_base)
#define RK_END     ((uintptr_t)_rk_end)
#endif

#define ERASED 0xffffffff

/* ------------------------------------------------------------------ */
/* Helpers                                                             */

int
rng (uint8_t *buf, size_t size)
{
  uint8_t rng_index = 0;
  int res;

  res = random_gen (&rng_index, buf, size);
  random_bytes_free (NULL);   /* parameter isn't used. invokes neug_flush. */

  return res;
}

void
hmac2 (const uint8_t *key, const uint8_t *a, uint32_t a_len,
       const uint8_t *b, uint32_t b_len, uint8_t *out)
{
  hmac_sha256_context ctx;

  hmac_sha256_init (&ctx, key);
  hmac_sha256_update (&ctx, a, a_len);
  if (b)
    hmac_sha256_update (&ctx, b, b_len);
  hmac_sha256_finish (&ctx, key, out);
}

int
ct_cmp (const uint8_t *a, const uint8_t *b, uint32_t len)
{
  uint8_t r = 0;

  while (len--)
    r |= *a++ ^ *b++;

  return r;
}

static int
is_erased (uintptr_t addr, uint32_t len)
{
  const uint32_t *p = (const uint32_t *)addr;

  for (; len; len -= 4)
    if (*p++ != ERASED)
      return 0;

  return 1;
}

/* ------------------------------------------------------------------ */
/* Device key                                                          */

struct device_key
{
  /* Secret unique for each device, all credential keys derive from it */
  uint8_t key[KEY_SIZE];
  /* SHA256 of the key to verify its integrity */
  uint8_t key_hash[HASH_SIZE];
};

#define DEVICE_KEY ((const struct device_key *)KEY_BASE)

/* ------------------------------------------------------------------ */
/* State log                                                           */

#define STATE_SLOTS (FLASH_PAGE_SIZE / sizeof (struct state))
#define STATE_PAGE0 ((const struct state *)STATE_BASE)
#define STATE_PAGE1 (STATE_PAGE0 + STATE_SLOTS)

struct state st;
uint32_t sign_ctr;
/* Where the current record lives in flash, NULL if there is none. */
static const struct state *st_pos;

static void
state_load (void)
{
  const struct state *p;

  memset (&st, 0, sizeof (st));
  st.retries = PIN_RETRIES;
  st_pos = NULL;

  for (p = STATE_PAGE0; p < STATE_PAGE0 + 2 * STATE_SLOTS; p++)
    if (p->check == ~p->seq && p->seq > st.seq)
      {
        memcpy (&st, p, sizeof (st));
        st_pos = p;
      }

  /* Every value up to the stored bound may have been used. */
  sign_ctr = st.ctr;
}

int
state_save (void)
{
  const struct state *p = st_pos ? st_pos + 1 : STATE_PAGE0;

  st.seq++;
  st.check = ~st.seq;

  /* The record which would cover TOBOOT_HEADER_OFFSET is never used:
     the PIN hash would sit there (see store.h). */
  if (((uintptr_t)p - STATE_BASE) % FLASH_PAGE_SIZE
      == TOBOOT_HEADER_OFFSET / sizeof (st) * sizeof (st))
    p++;

  if (st_pos == NULL || p == STATE_PAGE1 || p == STATE_PAGE1 + STATE_SLOTS
      || !is_erased ((uintptr_t)p, sizeof (st)))
    {
      /*
       * No room after the current record: start over in the other page.
       * The current record stays intact until the new one is complete,
       * and from then on it loses by sequence number.
       */
      p = (st_pos && st_pos < STATE_PAGE1) ? STATE_PAGE1 : STATE_PAGE0;
      flash_erase_page ((uintptr_t)p);
    }

  flash_write ((uintptr_t)p, (const uint8_t *)&st, sizeof (st));
  st_pos = p;

  /* Worn out flash must not go unnoticed: the PIN retry counter and the
     signature counter depend on this record. */
  if (memcmp (p, &st, sizeof (st)) == 0)
    return 0;

  /*
   * The record did not take.  Go back to what flash really holds, so
   * that nothing in RAM (a counter bound, a new PIN, a retry count) is
   * acted on without being stored; the caller refuses the operation.
   * This also points st_pos at the last good record again.
   */
  state_load ();
  return -1;
}

int
ctr_next (void)
{
  if (sign_ctr >= st.ctr)
    {
      /* The counter never wraps: at the end of its range the key stops
         signing. */
      if (sign_ctr == 0xffffffff)
        return -1;
      st.ctr = sign_ctr < 0xffffffff - CTR_LEASE
               ? sign_ctr + CTR_LEASE : 0xffffffff;
      if (state_save ())
        return -1;
    }

  sign_ctr++;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Resident credentials                                                */

#define RK_VALID 0x32464b52     /* "RKF2" */
#define RK_PER_PAGE (FLASH_PAGE_SIZE / sizeof (struct rk))
#define RK_FIRST ((const struct rk *)RK_BASE)
#define RK_LAST ((const struct rk *)RK_END)

const struct rk *
rk_find (const struct rk *prev, const uint8_t *rp_id_hash)
{
  const struct rk *p = prev ? prev + 1 : RK_FIRST;

  for (; p < RK_LAST; p++)
    if (p->marker == RK_VALID
        && memcmp (p->rp_id_hash, rp_id_hash, HASH_SIZE) == 0)
      return p;

  return NULL;
}

static void
rk_delete (const struct rk *p)
{
  static const uint32_t zero = 0;

  /* Flash bits can be cleared without an erase. */
  flash_write ((uintptr_t)&p->marker, (const uint8_t *)&zero, sizeof (zero));
}

/* Copy RK (in RAM or flash, marker already RK_VALID) to the free SLOT:
   body first, marker last, so a torn write never looks valid. */
static void
rk_write (const struct rk *slot, const struct rk *rk)
{
  flash_write ((uintptr_t)slot + sizeof (rk->marker),
               (const uint8_t *)rk + sizeof (rk->marker),
               sizeof (*rk) - sizeof (rk->marker));
  flash_write ((uintptr_t)slot, (const uint8_t *)rk, sizeof (rk->marker));
}

static int
rk_is_free (const struct rk *p)
{
  return is_erased ((uintptr_t)p, sizeof (*p));
}

/* A free slot outside the page SKIP (NULL: anywhere). */
static const struct rk *
rk_alloc (const struct rk *skip)
{
  const struct rk *p;

  for (p = RK_FIRST; p < RK_LAST; p++)
    if (p->marker == ERASED
        && (!skip || p < skip || p >= skip + RK_PER_PAGE))
      {
        if (rk_is_free (p))
          return p;
        /* Interrupted write: the slot is unusable until its page is
           erased. */
        rk_delete (p);
      }

  return NULL;
}

/*
 * Reclaim dead slots (deleted, or torn by a power loss).  A page can only
 * be erased as a whole, so its valid credentials first move to free slots
 * in other pages, each copy complete before its original is deleted:
 * a power loss can at worst leave a credential twice, and the duplicate
 * is dropped here next time.  With a single page, or no room left
 * elsewhere, dead slots stay until a page holds nothing valid.
 */
static void
rk_gc (void)
{
  const struct rk *pg, *p, *q;
  unsigned valid, used, room;

  for (pg = RK_FIRST; pg < RK_LAST; pg += RK_PER_PAGE)
    {
      valid = used = room = 0;
      for (p = RK_FIRST; p < RK_LAST; p++)
        if (p >= pg && p < pg + RK_PER_PAGE)
          {
            used += !rk_is_free (p);
            valid += p->marker == RK_VALID;
          }
        else
          room += rk_is_free (p);

      if (used == valid || room < valid)
        continue;

      for (p = pg; p < pg + RK_PER_PAGE; p++)
        if (p->marker == RK_VALID)
          {
            for (q = NULL; (q = rk_find (q, p->rp_id_hash)) != NULL; )
              if (q != p && memcmp (q->cred_id, p->cred_id, CRED_ID_SIZE) == 0)
                break;
            if (q == NULL)
              rk_write (rk_alloc (pg), p);
            rk_delete (p);
          }
      flash_erase_page ((uintptr_t)pg);
    }
}

int
rk_store (struct rk *rk)
{
  const struct rk *slot, *p;

  rk_gc ();
  slot = rk_alloc (NULL);
  if (slot == NULL)
    return -1;

  rk->marker = RK_VALID;
  rk->guard = 0;
  rk_write (slot, rk);

  /* Replace older credentials for the same account. */
  p = NULL;
  while ((p = rk_find (p, rk->rp_id_hash)) != NULL)
    if (p != slot && p->uid_len == rk->uid_len
        && memcmp (p->uid, rk->uid, rk->uid_len) == 0)
      rk_delete (p);

  return 0;
}

/* ------------------------------------------------------------------ */
/* Initialisation                                                      */

void
store_reset (void)
{
  /* The buffer must be word aligned for flash_write. */
  union {
    struct device_key dk;
    uint32_t align;
  } u;
  uintptr_t a;

  /*
   * Erase the device key first: if we lose power anywhere below, the
   * next boot finds no valid key and runs this function again.
   */
  flash_erase_page (KEY_BASE);
  for (a = STATE_BASE; a < RK_END; a += FLASH_PAGE_SIZE)
    flash_erase_page (a);

  rng (u.dk.key, KEY_SIZE);
  sha256 (u.dk.key, KEY_SIZE, u.dk.key_hash);
  flash_write (KEY_BASE, (const uint8_t *)&u, sizeof (u));
  memset (&u, 0, sizeof (u));

  state_load ();
}

void
store_init (void)
{
  uint8_t key_hash[HASH_SIZE];

  sha256 (DEVICE_KEY->key, KEY_SIZE, key_hash);
  if (memcmp (key_hash, DEVICE_KEY->key_hash, HASH_SIZE) != 0)
    store_reset ();
  else
    state_load ();
}

/* ------------------------------------------------------------------ */
/* Credentials                                                         */

static void
cred_derive (const uint8_t *app_id, const uint8_t *nonce, uint8_t *priv,
             uint8_t *tag)
{
  hmac2 (DEVICE_KEY->key, app_id, HASH_SIZE, nonce, NONCE_SIZE, priv);
  hmac2 (DEVICE_KEY->key, priv, KEY_SIZE, app_id, HASH_SIZE, tag);
}

int
cred_new (const uint8_t *app_id, uint8_t *cred_id, uint8_t *priv)
{
  if (rng (cred_id + HASH_SIZE, NONCE_SIZE))
    return -1;

  cred_derive (app_id, cred_id + HASH_SIZE, priv, cred_id);
  return 0;
}

int
cred_recover (const uint8_t *app_id, const uint8_t *cred_id,
              uint32_t cred_id_len, uint8_t *priv)
{
  uint8_t tag[HASH_SIZE];

  if (cred_id_len != CRED_ID_SIZE)
    return -1;

  cred_derive (app_id, cred_id + HASH_SIZE, priv, tag);
  return ct_cmp (tag, cred_id, HASH_SIZE);
}

void
cred_random (const uint8_t *cred_id, uint8_t uv, uint8_t *out)
{
  /* 33 byte message: can not collide with the 64 byte messages used
     for key derivation above. */
  hmac2 (DEVICE_KEY->key, cred_id, HASH_SIZE, &uv, 1, out);
}

/* ------------------------------------------------------------------ */
/* Signatures                                                          */

static uint8_t
der_encode_uint (uint8_t *der, const uint8_t *x, uint8_t x_len)
{
  uint8_t len = 0;

  /* integer */
  der[len++] = 0x02;

  /* reserve field for length, works only for short form */
  der[len++] = 0;

  /* omit leading zeros */
  while (x_len > 1 && x[0] == 0)
    {
      ++x;
      --x_len;
    }

  /* positive integer: 8th bit must be zero */
  if (x[0] > 0x7f)
    der[len++] = 0;

  /* copy actual data */
  memcpy (der + len, x, x_len);
  len += x_len;

  /* set length field */
  der[1] = len - 2;

  return len;
}

int
sign_der (const uint8_t *priv, const uint8_t *hash, uint8_t *der)
{
  uint8_t sig[64];
  uint8_t len = 2;

  if (ecdsa_sign_p256r1 (hash, sig, priv))
    return -1;

  der[0] = 0x30;
  len += der_encode_uint (der + len, sig, 32);
  len += der_encode_uint (der + len, sig + 32, 32);
  der[1] = len - 2;

  return len;
}
