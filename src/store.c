/*
 * store.c - persistent storage and credential key derivation
 *
 * Flash layout (see tomu-fido2.ld), all at the top of the flash.  The
 * bootloader (toboot-strict 3.0) erases it with the rest of the application
 * area when a firmware download starts:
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

/* HMAC-SHA-256 of A || B || C with a 32-byte key; B may be NULL, C is
   NULL or a single byte. */
static void __attribute__ ((noinline))
hmac3 (const uint8_t *key, const uint8_t *a, uint32_t a_len,
       const uint8_t *b, uint32_t b_len, const uint8_t *c, uint8_t *out)
{
  hmac_sha256_context ctx;

  hmac_sha256_init (&ctx, key);
  hmac_sha256_update (&ctx, a, a_len);
  if (b)
    hmac_sha256_update (&ctx, b, b_len);
  if (c)
    hmac_sha256_update (&ctx, c, 1);
  hmac_sha256_finish (&ctx, key, out);
}

void
hmac2 (const uint8_t *key, const uint8_t *a, uint32_t a_len,
       const uint8_t *b, uint32_t b_len, uint8_t *out)
{
  hmac3 (key, a, a_len, b, b_len, NULL, out);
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

/*
 * A valid credential: complete (marker written last), with every length
 * in range, a credProtect level (the firmware always writes 1 to 3) and
 * a known algorithm.
 * A slot that fails the second test, which only damaged flash can
 * produce, is dead everywhere: responses never read past it, garbage
 * collection reclaims it, and cleared level bits never make a hidden
 * credential discoverable.
 */
static int
rk_ok (const struct rk *p)
{
  return p->marker == RK_VALID && p->uid_len <= RK_UID_MAX
         && p->name_len <= RK_NAME_MAX && p->disp_len <= RK_DISP_MAX
         && p->rp_id_len <= RK_RP_ID_MAX && p->cred_protect
         && p->alg <= RK_ED25519;
}

const struct rk *
rk_find (const struct rk *prev, const uint8_t *rp_id_hash)
{
  const struct rk *p = prev ? prev + 1 : RK_FIRST;

  for (; p < RK_LAST; p++)
    if (rk_ok (p)
        && (!rp_id_hash || memcmp (p->rp_id_hash, rp_id_hash, HASH_SIZE) == 0))
      return p;

  return NULL;
}

/* One page's worth of slots is kept in reserve, see rk_store. */
unsigned
rk_capacity (void)
{
  return RK_LAST - RK_FIRST - RK_PER_PAGE;
}

static void
rk_delete (const struct rk *p)
{
  static const uint32_t zero = 0;

  /* Flash bits can be cleared without an erase. */
  flash_write ((uintptr_t)&p->marker, (const uint8_t *)&zero, sizeof (zero));
}

int
rk_remove (const struct rk *p)
{
  static const uint32_t zero = 0;
  uintptr_t a;

  /*
   * The marker first: a single word, so a power loss leaves the
   * credential either valid or dead (a torn marker counts as dead).
   * Then the record itself, user and RP names included, is overwritten
   * with zeros; every word of it was programmed once by rk_write, this
   * is the second time.  Read back for worn out flash, where the write
   * may not take.
   */
  rk_delete (p);
  if (p->marker == RK_VALID)
    return -1;
  for (a = (uintptr_t)p + sizeof (zero); a < (uintptr_t)(p + 1);
       a += sizeof (zero))
    flash_write (a, (const uint8_t *)&zero, sizeof (zero));
  return 0;
}

/*
 * Copy RK (in RAM or flash, marker already RK_VALID) to the free SLOT:
 * body first, marker last, so a torn write never looks valid; and the
 * marker only once the body reads back, so that worn out flash never
 * makes a valid-looking altered record.  Returns 0 if the whole record
 * reads back; else the slot is left dead.
 */
static int
rk_write (const struct rk *slot, const struct rk *rk)
{
  flash_write ((uintptr_t)slot + sizeof (rk->marker),
               (const uint8_t *)rk + sizeof (rk->marker),
               sizeof (*rk) - sizeof (rk->marker));
  if (memcmp (&slot->marker + 1, &rk->marker + 1,
              sizeof (*rk) - sizeof (rk->marker)) == 0)
    {
      flash_write ((uintptr_t)slot, (const uint8_t *)rk, sizeof (rk->marker));
      if (slot->marker == RK_VALID)
        return 0;
    }
  rk_delete (slot);
  return -1;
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

/* Is the valid credential P stored a second time outside the page PG
   (left behind by an interrupted garbage collection)? */
static int
rk_dup (const struct rk *p, const struct rk *pg)
{
  const struct rk *q = NULL;

  while ((q = rk_find (q, p->rp_id_hash)) != NULL)
    if ((q < pg || q >= pg + RK_PER_PAGE)
        && memcmp (q->nonce, p->nonce, NONCE_SIZE) == 0)
      return 1;

  return 0;
}

/*
 * Erase the page PG of a collection.  Its valid slots all have a
 * verified copy elsewhere; their markers are cleared first (the second
 * programming of that word), so that an erase cut short can not leave
 * a valid-looking, perhaps altered, second copy.  Returns 0 if the page
 * reads back erased.
 */
static int
rk_erase (const struct rk *pg)
{
  const struct rk *p;

  for (p = pg; p < pg + RK_PER_PAGE; p++)
    if (rk_ok (p))
      {
        rk_delete (p);
        /* Worn out: an erase cut short could leave it altered. */
        if (p->marker == RK_VALID)
          return -1;
      }
  flash_erase_page ((uintptr_t)pg);
  return !is_erased ((uintptr_t)pg, FLASH_PAGE_SIZE);
}

/*
 * Copy the valid credentials of the page PG into the free page TO, RK
 * instead of OLD (NULL: all as they are), and read them back; then
 * erase PG.  Returns 0 if all of that took.
 */
static int
rk_move (const struct rk *pg, const struct rk *to, const struct rk *old,
         const struct rk *rk)
{
  const struct rk *p;

  for (p = pg; p < pg + RK_PER_PAGE; p++)
    /* Worn out: keep the original. */
    if (rk_ok (p) && rk_write (to++, p == old ? rk : p))
      return -1;
  return rk_erase (pg);
}

/* The last free page in address order, NULL if there is none. */
static const struct rk *
rk_spare (void)
{
  const struct rk *p, *spare = NULL;

  for (p = RK_FIRST; p < RK_LAST; p += RK_PER_PAGE)
    if (is_erased ((uintptr_t)p, FLASH_PAGE_SIZE))
      spare = p;
  return spare;
}

/*
 * Reclaim dead slots (deleted, torn by a power loss, or damaged).  A
 * page can only be erased as a whole, so the valid credentials of a page
 * with dead slots are first copied into a free page (never into a page
 * which holds anything else) and read back, and then the page is erased.
 * A power loss in between leaves a page that holds only copies of
 * credentials still present elsewhere (and perhaps a torn copy), or a
 * page with nothing valid left: such a page is erased first, which
 * brings back the free page.  rk_store keeps one page free, so every
 * page with a dead slot can be reclaimed.  Flash that no longer programs
 * or erases stops the collection (nothing is erased whose copies did not
 * take), and the number of rounds is bounded.  Returns 0 if it got to the
 * end, -1 if it had to stop.
 */
int
rk_gc (void)
{
  const struct rk *pg, *p, *spare;
  unsigned dead, valid, dups, rounds;
  int again;

  /* Every round reclaims at least one dead slot or one page of copies. */
  for (rounds = 0; rounds < 2 * (unsigned)(RK_LAST - RK_FIRST); rounds++)
    {
      again = 0;
      spare = NULL;
      for (pg = RK_FIRST; pg < RK_LAST && !again; pg += RK_PER_PAGE)
        {
          dead = valid = dups = 0;
          for (p = pg; p < pg + RK_PER_PAGE; p++)
            if (rk_ok (p))
              {
                valid++;
                dups += rk_dup (p, pg);
              }
            else
              dead += !rk_is_free (p);
          if (!valid && !dead)
            spare = pg;
          else if (valid == dups)
            {
              /* Left over by an interrupted collection: every
                 credential in it exists elsewhere. */
              if (rk_erase (pg))
                return -1;
              again = 1;
            }
        }
      for (pg = RK_FIRST; pg < RK_LAST && spare && !again;
           pg += RK_PER_PAGE)
        {
          dead = 0;
          for (p = pg; p < pg + RK_PER_PAGE; p++)
            dead += !rk_ok (p) && !rk_is_free (p);
          if (!dead)
            continue;
          if (rk_move (pg, spare, NULL, NULL))
            return -1;
          again = 1;
        }
      if (!again)
        return 0;
    }
  return -1;
}

/*
 * Store a credential.  One whole page is kept free (the last erased one
 * in address order), so that garbage collection can always move the
 * valid credentials out of a page with dead slots, also after power
 * losses in the middle of it: copies only go to the free page, so an
 * interrupted collection leaves a page that can simply be erased again.
 * With fewer than rk_capacity () credentials there is therefore always
 * room.  Three slots in reserve would do without power losses, but with
 * them a torn copy into a page that also holds credentials can leave
 * every page with a dead slot and too little room elsewhere.
 */
int
rk_store (struct rk *rk)
{
  const struct rk *slot, *p = NULL;
  unsigned n = 0;

  /* A collection that worn flash stopped may have left the free page
     full of copies: storing into it would make that permanent. */
  if (rk_gc ())
    return -2;
  /* The new credential is the newest: its stamp is above those of all
     that are stored (CTAP 2.1 returns discoverable credentials newest
     first).  The record it replaces is still there, so a replacement
     counts as newly made, as it is (a new key). */
  rk->stamp = 0;
  while ((p = rk_find (p, NULL)) != NULL)
    {
      n++;
      if (p->stamp >= rk->stamp)
        rk->stamp = p->stamp + 1;
    }
  if (n >= rk_capacity ())
    return -1;

  slot = rk_alloc (rk_spare ());
  if (slot == NULL)
    /* A single page; or flash left in a state this does not foresee. */
    slot = rk_alloc (NULL);
  if (slot == NULL)
    return -1;

  rk->marker = RK_VALID;
  /* A resident ID is only valid with its slot, so a record that did not
     take (worn out flash) must not be reported as made. */
  if (rk_write (slot, rk))
    return -2;

  /* Replace older credentials for the same account.  One that worn
     flash will not let go of stays, and the new one goes instead: a
     replaced credential must not stay usable. */
  p = NULL;
  while ((p = rk_find (p, rk->rp_id_hash)) != NULL)
    if (p != slot && p->uid_len == rk->uid_len
        && memcmp (p->uid, rk->uid, rk->uid_len) == 0 && rk_remove (p))
      {
        rk_remove (slot);
        return -2;
      }

  return 0;
}

/*
 * Replace the credential in slot OLD by RK, the same credential (RP, ID,
 * stamp) with other names, after a collection that succeeded.  This is
 * what a collection does with a page, but with RK instead of OLD: the
 * valid credentials of OLD's page are copied into the free page and read
 * back, then the page is erased.  So a power loss leaves the old or the
 * new record, never both after the next start-up (a page of copies is
 * erased then, a copy of OLD and RK counting as copies of each other),
 * nor neither; worn flash leaves the old one; and it needs no room of its
 * own, so it works with a full store.  The erase overwrites the old
 * names.  Returns 0, -1 if there is no free page, -2 if a record did not
 * read back or the page did not erase.
 */
int
rk_update (const struct rk *old, const struct rk *rk)
{
  const struct rk *spare = rk_spare ();

  if (!spare)
    return -1;
  return rk_move (RK_FIRST + (old - RK_FIRST) / RK_PER_PAGE * RK_PER_PAGE,
                  spare, old, rk) ? -2 : 0;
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
    {
      state_load ();
      /* Finish what a power loss interrupted (duplicates would be listed
         twice); does nothing otherwise. */
      rk_gc ();
    }
}

/* ------------------------------------------------------------------ */
/* Credentials                                                         */

/*
 * KIND is the domain of the derivation: CRED_PLAIN derives what every
 * version of this firmware has derived, the other kinds append their
 * number to the input, so that a credential ID of one kind is never
 * accepted as another.  The algorithm is part of the kind: an Ed25519
 * ID is never taken for an ES256 one, nor the other way round.
 */
void
cred_derive (const uint8_t *app_id, const uint8_t *nonce, uint8_t kind,
             uint8_t *priv, uint8_t *tag)
{
  hmac3 (DEVICE_KEY->key, app_id, HASH_SIZE, nonce, NONCE_SIZE,
         kind ? &kind : NULL, priv);
  hmac2 (DEVICE_KEY->key, priv, KEY_SIZE, app_id, HASH_SIZE, tag);
}

int
cred_new (const uint8_t *app_id, uint8_t kind, uint8_t *cred_id,
          uint8_t *priv)
{
  if (rng (cred_id + HASH_SIZE, NONCE_SIZE))
    return -1;

  cred_derive (app_id, cred_id + HASH_SIZE, kind, priv, cred_id);
  return 0;
}

/* The kind of the resident credential in slot P (with P NULL: what a
   resident ID without a slot is checked as). */
static uint8_t
rk_kind (const struct rk *p)
{
  return p ? CRED_RK (rk_protect (p)) | (rk_ed25519 (p) ? CRED_ED25519 : 0)
         : CRED_RK (1);
}

void
rk_derive (const struct rk *p, uint8_t *priv, uint8_t *tag)
{
  cred_derive (p->rp_id_hash, p->nonce, rk_kind (p), priv, tag);
}

int
cred_check (const uint8_t *app_id, const uint8_t *cred_id, uint8_t *priv,
            const struct rk **rk)
{
  uint8_t kinds[5], key[KEY_SIZE], tag[HASH_SIZE];
  const struct rk *p = NULL, *slot = NULL;
  int match = -1;
  unsigned i;

  /*
   * The same work whatever the ID turns out to be: the whole store is
   * scanned and every kind derived, so that the time taken does not
   * tell a plain, a resident (live or deleted) and a credProtect 3 ID
   * apart, nor an ES256 and an Ed25519 one.  A resident ID is derived
   * with the level and algorithm of the slot that holds its nonce, or as
   * ES256 with level 1 if there is none (and then refused).
   */
  while ((p = rk_find (p, app_id)) != NULL)
    if (!slot && memcmp (p->nonce, cred_id + HASH_SIZE, NONCE_SIZE) == 0)
      slot = p;
  kinds[0] = CRED_PLAIN;
  kinds[1] = CRED_UV;
  kinds[2] = CRED_PLAIN | CRED_ED25519;
  kinds[3] = CRED_UV | CRED_ED25519;
  kinds[4] = rk_kind (slot);
  for (i = 0; i < sizeof (kinds); i++)
    {
      cred_derive (app_id, cred_id + HASH_SIZE, kinds[i], key, tag);
      if (!ct_cmp (tag, cred_id, HASH_SIZE) && match < 0)
        {
          memcpy (priv, key, KEY_SIZE);
          match = i;
        }
    }
  memset (key, 0, sizeof (key));
  if (rk)
    *rk = match == 4 ? slot : NULL;
  if (match < 0 || (match == 4 && !slot))
    return -1;
  /* CRED_PLAIN is level 1, CRED_UV 3, CRED_RK (l) l. */
  i = kinds[match];
  return (i & CRED_ED25519) | (CRED_LEVEL (i) ? CRED_LEVEL (i) : 1);
}

void
cred_random (const uint8_t *tag, uint8_t uv, uint8_t *out)
{
  /* 33 byte message: can not collide with the 64 byte messages used
     for key derivation above. */
  hmac2 (DEVICE_KEY->key, tag, HASH_SIZE, &uv, 1, out);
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
