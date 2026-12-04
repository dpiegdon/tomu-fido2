/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/*
 * storecheck.c - model-based check of the resident credential store
 * (store.c) under power losses and worn flash.
 *
 * Random sequences of stores (new accounts and replacements), deletions
 * (as deleteCredential does them), updates of the names (as
 * updateUserInformation does them) and resets run against store.c on
 * the emulated flash, and an independent model of what must be stored.
 * After every operation, and after every reboot that follows a power
 * loss, the store must hold exactly the model's credentials, byte for
 * byte: nothing lost, nothing altered, nothing deleted or replaced back,
 * no duplicate after a completed operation, stores refused exactly at
 * the capacity, flash rules (hostlib.c) kept, and every operation must
 * terminate with a bounded number of erases.  The stamp rk_store gives a
 * credential must be one above the highest stored, so that the stamps
 * of the credentials present always follow the order of their making.
 * An update keeps everything but the names, the stamp included; an
 * interrupted one leaves the old or the new record (both only until the
 * boot that follows completes), and a completed one leaves no trace of
 * the old names in flash.
 *
 * Usage: storecheck PAGES SEEDS LENGTH [CUTS [MODES [SEED0]]]
 *   CUTS 0  random power losses during random operations
 *        1  every cut point of every operation, then a probe
 *        2  every cut point, and every cut point of the reboot and the
 *           operation that follow it
 *   MODES  the hostlib fail modes to use, as digits (default "0123")
 * Environment: USERS, RPS (accounts), PDEL, PUPD, PRESET, PWORN (percent
 * of operations that delete / update / reset / run on worn flash),
 * WORNMODE (1-3).
 * Exits non-zero on the first failures; prints the seed and the history.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include "hostlib.h"
#include "store.h"

#define RK_VALID        0x32464b52u
#define MAXC            64
#define NSLOT           (host_rk_pages * 4)
#define SLOT(i)         ((const struct rk *)(host_flash + 3 * HOST_PAGE) + (i))

/* The stamp of a record kept as bytes. */
static uint32_t
stamp_of (const uint8_t *rec)
{
  uint32_t v;

  memcpy (&v, rec + offsetof (struct rk, stamp), sizeof (v));
  return v;
}

/* ------------------------------------------------------------------ */
/* The model: the credentials that must be stored                      */

struct cred
{
  uint8_t rec[256];             /* the slot, as rk_store writes it */
  /* Records interrupted updates may have left: REC or one of these may
     be stored (two of them, until the next boot completes).  An update
     needs a completed collection, which leaves one; so versions add up
     only while worn flash keeps stopping collections. */
  uint8_t alt[4][256];
  int nalt;
  uint8_t rp, user;
  unsigned long born;           /* when it was stored, in operations */
};

struct model
{
  struct cred c[MAXC];
  int n;
  uint8_t key[64];              /* the device key */
};

static struct model M;
static uint64_t op_rng = 1;     /* drives the operations, not the flash */
static unsigned cap;
static unsigned long n_checks, n_branches, n_ops, n_born;
static unsigned long max_erases_op, max_writes_op, sum_erases, sum_cred_ops;
static long fails;
static int dups_seen, cur_seed;
static char hist[1 << 16];
static int hlen;
static char vmsg[256];
static int violations;

static uint64_t
orand (void)
{
  uint64_t z = (op_rng += 0x9e3779b97f4a7c15ULL);

  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

static unsigned
rnd (unsigned n)
{
  return n ? orand () % n : 0;
}

static void
H (const char *fmt, ...)
{
  va_list ap;

  va_start (ap, fmt);
  hlen += vsnprintf (hist + hlen, sizeof (hist) - hlen, fmt, ap);
  va_end (ap);
  if (hlen > (int)sizeof (hist) - 200)
    hlen = 0;
}

static void
fail (const char *fmt, ...)
{
  char b[600];
  va_list ap;

  va_start (ap, fmt);
  vsnprintf (b, sizeof (b), fmt, ap);
  va_end (ap);
  if (++fails <= 5)
    {
      printf ("FAIL (pages %u, seed %d): %s\n  history: %s\n",
              host_rk_pages, cur_seed, b, hist);
      if (violations)
        printf ("  flash rule: %s\n", vmsg);
      if (getenv ("DUMP"))
        {
          unsigned i;
          for (i = 0; i < NSLOT; i++)
            printf ("  slot %2u: marker %08x nonce %02x%02x "
                    "level %d alg %d stamp %u%s\n", i, SLOT (i)->marker,
                    SLOT (i)->nonce[0], SLOT (i)->nonce[1],
                    SLOT (i)->cred_protect, SLOT (i)->alg, SLOT (i)->stamp,
                    rk_find (i ? SLOT (i) - 1 : NULL, NULL) == SLOT (i)
                    ? " valid" : "");
        }
    }
}

static void
on_violation (const char *msg)
{
  if (!violations++)
    snprintf (vmsg, sizeof (vmsg), "%s", msg);
}

/* ------------------------------------------------------------------ */
/* Operations                                                          */

enum { OP_STORE, OP_DEL, OP_RESET, OP_BOOT, OP_UPD };

struct op
{
  int kind;
  struct rk rk;                 /* OP_UPD: the new names */
  uint8_t nonce[32];
  uint8_t rp, user;
  int worn;
  int worn_page;                /* -1: all of the flash */
};

static void
make_rk (struct op *o, int rp, int user)
{
  struct rk *r = &o->rk;
  unsigned i;

  memset (r, 0, sizeof (*r));
  memset (r->rp_id_hash, 0xa0 + rp, 32);
  for (i = 0; i < 32; i++)
    r->nonce[i] = orand ();
  /* An account is RP and user ID; the user ID length is fixed per user. */
  r->uid_len = 1 + (user * 13) % 64;
  for (i = 0; i < r->uid_len; i++)
    r->uid[i] = 0x55 ^ i ^ (user * 7);
  r->uid[0] = user;
  r->name_len = rnd (RK_NAME_MAX + 1);
  for (i = 0; i < r->name_len; i++)
    r->name[i] = orand ();
  r->disp_len = rnd (RK_DISP_MAX + 1);
  for (i = 0; i < r->disp_len; i++)
    r->disp[i] = orand ();
  r->rp_id_len = rnd (RK_RP_ID_MAX + 1);
  for (i = 0; i < r->rp_id_len; i++)
    r->rp_id[i] = 'a' + rnd (26);
  r->cred_protect = 1 + rnd (3);
  r->alg = rnd (2);             /* RK_ES256 or RK_ED25519 */
  /* rk_store sets the stamp, whatever the caller left there. */
  r->stamp = rnd (2) ? (uint32_t)orand () : 0;
  o->rp = rp;
  o->user = user;
  memcpy (o->nonce, r->nonce, 32);
}

/* DELGC=0: delete without a collection first (as round 2 of this
   change at first did: for checking the checker). */
static int gc_before_delete = 1;

/* What deleteCredential does in the store (ctap2.c). */
static int
delete_cred (const uint8_t *nonce)
{
  const struct rk *p = NULL;
  int r = 1;

  if (gc_before_delete)
    rk_gc ();
  while ((p = rk_find (p, NULL)) != NULL)
    if (memcmp (p->nonce, nonce, 32) == 0)
      {
        if (rk_remove (p))
          return -1;
        r = 0;
      }
  return r;
}

/* The record REC with the names of O (OP_UPD), as updateUserInformation
   stores them: nothing of the old names stays. */
static void
with_names (uint8_t *rec, const struct op *o)
{
  struct rk t;

  memcpy (&t, rec, sizeof (t));
  memset (t.name, 0, sizeof (t.name));
  memset (t.disp, 0, sizeof (t.disp));
  t.name_len = o->rk.name_len;
  t.disp_len = o->rk.disp_len;
  memcpy (t.name, o->rk.name, t.name_len);
  memcpy (t.disp, o->rk.disp, t.disp_len);
  memcpy (rec, &t, sizeof (t));
}

/* What updateUserInformation does in the store (ctap2.c): 0, 1 if there
   is no such credential, else what rk_update returns (-2 also if the
   collection before it failed). */
static int
update_cred (const struct op *o)
{
  const struct rk *p = NULL;
  struct rk t;

  if (rk_gc ())
    return -2;
  while ((p = rk_find (p, NULL)) != NULL)
    if (memcmp (p->nonce, o->nonce, 32) == 0)
      {
        t = *p;
        with_names ((uint8_t *)&t, o);
        return rk_update (p, &t);
      }
  return 1;
}

static jmp_buf jb;
static unsigned long op_writes, op_erases;
static int defer_boot;          /* after a cut, the caller boots */

/* Run O with a power loss after CUT flash operations (-1: none) in fail
   mode MODE; then reboot.  Returns 0 if O completed (result in *RET), 1
   after a power loss, 2 if it did not terminate. */
static int
run (struct op *o, long cut, int mode, int *ret)
{
  volatile int r = 0;
  unsigned long w0 = host_n_writes, e0 = host_n_erases;
  int j;

  host_fail_jmp = &jb;
  host_fail_after = cut;
  host_fail_mode = mode;
  host_op_budget = 100000;
  host_flash_worn = o->worn;
  host_worn_page = o->worn ? o->worn_page : -1;
  j = setjmp (jb);
  if (j)
    {
      host_flash_worn = 0;
      host_fail_after = -1;
      host_op_budget = -1;
      op_writes = host_n_writes - w0;
      op_erases = host_n_erases - e0;
      if (j == 1 && !defer_boot)
        {
          host_fail_jmp = NULL;
          store_init ();
        }
      return j;
    }
  switch (o->kind)
    {
    case OP_STORE:
      {
        struct rk tmp = o->rk;
        r = rk_store (&tmp);
        break;
      }
    case OP_DEL:
      r = delete_cred (o->nonce);
      break;
    case OP_UPD:
      r = update_cred (o);
      break;
    case OP_RESET:
      store_reset ();
      break;
    case OP_BOOT:
      store_init ();
      break;
    }
  host_fail_after = -1;
  host_op_budget = -1;
  host_flash_worn = 0;
  op_writes = host_n_writes - w0;
  op_erases = host_n_erases - e0;
  *ret = r;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Checking                                                            */

struct obs
{
  int n, ndup;
  const struct rk *slot[MAXC];
  uint64_t both;                /* model entries stored with REC and ALT */
};

static int model_index (const uint8_t *nonce);

/* Is R a record the model's credential I may be stored as? */
static int
is_version (int i, const void *r)
{
  int k;

  if (!memcmp (M.c[i].rec, r, 256))
    return 1;
  for (k = 0; k < M.c[i].nalt; k++)
    if (!memcmp (M.c[i].alt[k], r, 256))
      return 1;
  return 0;
}

static void
observe (struct obs *O)
{
  const struct rk *p = NULL;
  int i, j, dup;

  O->n = O->ndup = 0;
  O->both = 0;
  while ((p = rk_find (p, NULL)) != NULL)
    {
      for (dup = j = 0; j < O->n; j++)
        if (!memcmp (O->slot[j]->nonce, p->nonce, 32)
            && !memcmp (O->slot[j]->rp_id_hash, p->rp_id_hash, 32))
          {
            dup = 1;
            if (memcmp (O->slot[j], p, 256))
              {
                /* The old and the new record of an interrupted update
                   (resolve () checks that duplicates are allowed). */
                i = model_index (p->nonce);
                if (i >= 0 && is_version (i, O->slot[j]) && is_version (i, p))
                  O->both |= 1ull << i;
                else
                  fail ("duplicate with different contents");
              }
          }
      if (dup)
        O->ndup++;
      else if (O->n < MAXC)
        O->slot[O->n++] = p;
    }
}

static int
model_index (const uint8_t *nonce)
{
  int i;

  for (i = 0; i < M.n; i++)
    if (!memcmp (M.c[i].rec + 36, nonce, 32))
      return i;
  return -1;
}

/* Compare the store with the model.  Entries in OPT may be missing (an
   interrupted operation); then the model follows the store. */
static void
resolve (struct obs *O, uint64_t opt, int allow_dup, const char *ctx)
{
  struct model N;
  int i, j, vis;

  n_checks++;
  if (O->ndup)
    {
      dups_seen++;
      if (!allow_dup)
        fail ("%s: %d duplicate(s) after a completed operation", ctx,
              O->ndup);
    }
  for (j = 0; j < O->n; j++)
    {
      i = model_index (O->slot[j]->nonce);
      if (i < 0)
        fail ("%s: unknown, deleted or replaced credential back (slot %ld)",
              ctx, (long)(O->slot[j] - SLOT (0)));
      else if (!is_version (i, O->slot[j]))
        fail ("%s: credential altered", ctx);
      else if (!(O->both >> i & 1))
        {
          /* One record of it left: what an interrupted update left, if
             it took. */
          memcpy (M.c[i].rec, O->slot[j], 256);
          M.c[i].nalt = 0;
        }
    }
  N = M;
  N.n = 0;
  for (i = 0; i < M.n; i++)
    {
      for (vis = j = 0; j < O->n; j++)
        vis |= !memcmp (O->slot[j]->nonce, M.c[i].rec + 36, 32);
      if (!vis && !(opt >> i & 1))
        fail ("%s: credential %d lost", ctx, i);
      if (vis)
        N.c[N.n++] = M.c[i];
    }
  M = N;
  /* What is stored is ordered by stamp as it was made (the stamps are
     compared with the store above, byte for byte). */
  for (i = 0; i < M.n; i++)
    for (j = 0; j < M.n; j++)
      if (M.c[i].born < M.c[j].born
          && stamp_of (M.c[i].rec) >= stamp_of (M.c[j].rec))
        fail ("%s: stamps out of order", ctx);
}

/* The record rk_store must write for O: marked valid, stamped one above
   the highest stamp stored (0 in an empty store). */
static void
expected_rec (const struct op *o, uint8_t *rec)
{
  struct rk t = o->rk;
  int i;

  t.marker = RK_VALID;
  t.stamp = 0;
  for (i = 0; i < M.n; i++)
    if (stamp_of (M.c[i].rec) >= t.stamp)
      t.stamp = stamp_of (M.c[i].rec) + 1;
  memcpy (rec, &t, 256);
}

/* Run O and check the result against the model. */
static int
step (struct op *o, long cut, int mode)
{
  struct obs O;
  char ctx[64];
  uint64_t opt = 0;
  uint8_t rec[256];
  int ret = 0, st, i, full, done, maybe;

  st = run (o, cut, mode, &ret);
  n_ops++;
  if (!o->worn && o->kind != OP_RESET && o->kind != OP_BOOT)
    {
      if (op_erases > max_erases_op)
        max_erases_op = op_erases;
      if (op_writes > max_writes_op)
        max_writes_op = op_writes;
    }
  /* Each page is collected at most once, plus pages of copies an
     interrupted collection left: flash that does not erase must not
     make it try again and again. */
  if (o->kind != OP_RESET && op_erases > 2 * host_rk_pages)
    fail ("%lu page erases in one operation", op_erases);
  if (st == 2)
    {
      fail ("operation did not terminate");
      store_init ();
    }
  if (violations)
    {
      fail ("flash rule broken");
      violations = 0;
    }
  /* An update that did not complete may have left the new record, the
     old one, or (until the next boot completes) both. */
  if (o->kind == OP_UPD && (i = model_index (o->nonce)) >= 0
      && (st != 0 || ret != 0))
    {
      /* The names replace all names: the same, whichever record the
         collection before it kept. */
      memcpy (rec, M.c[i].rec, 256);
      with_names (rec, o);
      if (!is_version (i, rec))
        memcpy (M.c[i].alt[M.c[i].nalt < 4 ? M.c[i].nalt++ : 3], rec, 256);
    }
  observe (&O);
  snprintf (ctx, sizeof (ctx), "after %s%s",
            o->kind == OP_STORE ? "store" : o->kind == OP_DEL ? "delete"
            : o->kind == OP_UPD ? "update"
            : o->kind == OP_RESET ? "reset" : "boot", st ? " (cut)" : "");
  switch (o->kind)
    {
    case OP_STORE:
      full = (unsigned)M.n >= cap;
      done = st == 0 && ret == 0;
      if (st == 0 && ret == -1 && !full && !o->worn)
        fail ("store refused with %d < capacity %u", M.n, cap);
      if (done && full)
        fail ("store accepted beyond the capacity");
      if (st == 0 && ret == -2 && !o->worn)
        fail ("read-back failed on good flash");
      if (done && o->worn && o->worn_page < 0)
        fail ("store reported success on worn flash");
      /* After a cut, or when worn flash made it fail, the new record may
         or may not be there, and the old one of the account with it. */
      maybe = st != 0 || ret == -2;
      if (done || maybe)
        {
          /* Stamped before the credential it replaces goes. */
          expected_rec (o, rec);
          for (i = 0; i < M.n; i++)
            if (M.c[i].rp == o->rp && M.c[i].user == o->user)
              {
                if (maybe)
                  opt |= 1ull << i;
                else
                  M.c[i--] = M.c[--M.n];
              }
          if (M.n < MAXC && (!full || st))
            {
              memcpy (M.c[M.n].rec, rec, 256);
              M.c[M.n].nalt = 0;
              M.c[M.n].born = ++n_born;
              M.c[M.n].rp = o->rp;
              M.c[M.n].user = o->user;
              if (maybe)
                opt |= 1ull << M.n;
              M.n++;
            }
        }
      resolve (&O, opt, st != 0 || o->worn, ctx);
      break;
    case OP_DEL:
      i = model_index (o->nonce);
      if (st == 0 && !o->worn && i >= 0 && ret != 0)
        fail ("delete failed (%d)", ret);
      if (i >= 0)
        {
          if (st == 0 && ret == 0)
            M.c[i] = M.c[--M.n];
          else
            opt = 1ull << i;
        }
      resolve (&O, opt, st != 0 || o->worn, ctx);
      /* Deleted means wiped: the record is nowhere in flash any more. */
      if (st == 0 && ret == 0 && !o->worn)
        for (i = 0; i < (int)NSLOT; i++)
          if (!memcmp (SLOT (i)->nonce, o->nonce, 32))
            fail ("%s: record still in flash (slot %d)", ctx, i);
      break;
    case OP_UPD:
      i = model_index (o->nonce);
      if (st == 0 && !o->worn && ret != (i < 0))
        fail ("update returned %d", ret);
      if (st == 0 && ret == 0 && o->worn && o->worn_page < 0)
        fail ("update reported success on worn flash");
      if (i >= 0)
        {
          memcpy (rec, M.c[i].rec, 256);
          with_names (rec, o);
          if (st == 0 && ret == 0)
            {
              /* The old names are nowhere in flash any more. */
              if (memcmp (rec, M.c[i].rec, 256))
                for (full = 0; full < (int)NSLOT; full++)
                  if (!memcmp ((const uint8_t *)SLOT (full) + 4,
                               M.c[i].rec + 4, 252))
                    fail ("%s: old record still in flash (slot %d)", ctx,
                          full);
              memcpy (M.c[i].rec, rec, 256);
              M.c[i].nalt = 0;
            }
        }
      resolve (&O, 0, st != 0 || o->worn, ctx);
      break;
    case OP_RESET:
      if (st == 0 || memcmp (host_flash, M.key, 64))
        M.n = 0;                /* a new device key: all gone */
      resolve (&O, 0, 0, ctx);
      memcpy (M.key, host_flash, 64);
      break;
    case OP_BOOT:
      /* (A collection that worn flash stopped leaves duplicates; the
         next operation on good flash must clear them.) */
      resolve (&O, 0, st != 0 || o->worn, ctx);
      break;
    }
  return st;
}

/* ------------------------------------------------------------------ */
/* Snapshots, for running every cut point of an operation              */

struct snap
{
  uint8_t *flash, *wc;
  struct model m;
  uint64_t r1, r2;
  int hlen;
};

static void
snap_save (struct snap *s)
{
  if (!s->flash)
    {
      s->flash = malloc (host_flash_size);
      s->wc = malloc (host_flash_size / 4);
    }
  memcpy (s->flash, host_flash, host_flash_size);
  memcpy (s->wc, host_write_count, host_flash_size / 4);
  s->m = M;
  s->r1 = host_rng_state;
  s->r2 = op_rng;
  s->hlen = hlen;
}

static void
snap_load (const struct snap *s)
{
  memcpy (host_flash, s->flash, host_flash_size);
  memcpy (host_write_count, s->wc, host_flash_size / 4);
  M = s->m;
  host_rng_state = s->r1;
  op_rng = s->r2;
  hlen = s->hlen;
  hist[hlen] = 0;
}

static int n_users = 6, n_rps = 2, p_del = 40, p_reset = 0, p_worn = 0;
static int p_upd = 15;
static int worn_page = 0, p_boot = 0;
static int worn_mode = 1;

static void
gen (struct op *o)
{
  unsigned x = rnd (100);

  memset (o, 0, sizeof (*o));
  if (x < (unsigned)p_reset)
    o->kind = OP_RESET;
  else if (M.n && x < (unsigned)(p_reset + p_del + p_upd)
           && x >= (unsigned)(p_reset + p_del))
    {
      unsigned i;

      /* New names, of a credential stored or (now and then) not. */
      o->kind = OP_UPD;
      memcpy (o->nonce, M.c[rnd (M.n)].rec + 36, 32);
      if (rnd (10) == 0)
        for (i = 0; i < 32; i++)
          o->nonce[i] = orand ();
      o->rk.name_len = rnd (RK_NAME_MAX + 1);
      for (i = 0; i < o->rk.name_len; i++)
        o->rk.name[i] = orand ();
      o->rk.disp_len = rnd (RK_DISP_MAX + 1);
      for (i = 0; i < o->rk.disp_len; i++)
        o->rk.disp[i] = orand ();
    }
  else if (M.n && x < (unsigned)(p_reset + p_del))
    {
      o->kind = OP_DEL;
      if (rnd (10) == 0)
        {
          unsigned i;
          for (i = 0; i < 32; i++)
            o->nonce[i] = orand ();
        }
      else
        memcpy (o->nonce, M.c[rnd (M.n)].rec + 36, 32);
    }
  else
    {
      o->kind = OP_STORE;
      make_rk (o, rnd (n_rps), rnd (n_users));
    }
  o->worn_page = -1;
  if (p_worn && rnd (100) < (unsigned)p_worn)
    {
      o->worn = worn_mode;
      if (worn_page && rnd (2))
        o->worn_page = 3 + rnd (host_rk_pages);
    }
}

static void
note (const struct op *o, long cut, int mode)
{
  if (o->kind == OP_STORE)
    H ("S(rp%d,u%d)", o->rp, o->user);
  else if (o->kind == OP_DEL)
    H ("D(%s)", model_index (o->nonce) < 0 ? "none" : "x");
  else if (o->kind == OP_UPD)
    H ("U(%s)", model_index (o->nonce) < 0 ? "none" : "x");
  else
    H (o->kind == OP_RESET ? "R" : "B");
  if (o->worn)
    H ("[worn%d%s]", o->worn, o->worn_page >= 0 ? " page" : "");
  if (cut >= 0)
    H ("!cut@%ld/m%d", cut, mode);
  H (" ");
}

/* After a branch: fill the store to its capacity, delete everything,
   store one (FULL); or one more operation. */
static void
probe (int full)
{
  struct op o;
  int guard = 0, base = hlen;
  int before;

  if (!full)
    {
      gen (&o);
      o.worn = 0;
      note (&o, -1, 0);
      step (&o, -1, 0);
    }
  else
    {
      while (guard++ < 200)
        {
          memset (&o, 0, sizeof (o));
          o.kind = OP_STORE;
          make_rk (&o, rnd (n_rps), 100 + guard);
          note (&o, -1, 0);
          before = M.n;
          if (step (&o, -1, 0) || M.n == before)
            break;
        }
      if ((unsigned)M.n != cap)
        fail ("probe: filled to %d, capacity %u", M.n, cap);
      while (M.n && guard++ < 400)
        {
          memset (&o, 0, sizeof (o));
          o.kind = OP_DEL;
          memcpy (o.nonce, M.c[0].rec + 36, 32);
          note (&o, -1, 0);
          step (&o, -1, 0);
        }
      memset (&o, 0, sizeof (o));
      o.kind = OP_STORE;
      make_rk (&o, 0, 1);
      note (&o, -1, 0);
      step (&o, -1, 0);
    }
  hlen = base;
  hist[hlen] = 0;
}

/*
 * The boots after a power cut (PBOOT percent of them on worn flash, in
 * WORNMODE, of a single page with WORNPAGE; each perhaps cut again),
 * until one completes on good flash.  Each must keep exactly the
 * credentials that were there.
 */
static void
boots (int mode)
{
  struct op b;
  long cut;
  int n;

  for (n = 0; n < 8; n++)
    {
      memset (&b, 0, sizeof (b));
      b.kind = OP_BOOT;
      b.worn_page = -1;
      if (rnd (100) < (unsigned)p_boot)
        {
          b.worn = 1 + rnd (3);
          if (worn_page && rnd (2))
            b.worn_page = 3 + rnd (host_rk_pages);
        }
      cut = rnd (2) ? (long)rnd (100) : -1;
      mode = 1 + rnd (3);
      note (&b, cut, mode);
      defer_boot = 1;
      if (step (&b, cut, mode) == 0 && !b.worn)
        {
          defer_boot = 0;
          return;
        }
      defer_boot = 0;
    }
  memset (&b, 0, sizeof (b));
  b.kind = OP_BOOT;
  b.worn_page = -1;
  step (&b, -1, 0);
}

static int
env (const char *name, int dflt)
{
  const char *v = getenv (name);

  return v ? atoi (v) : dflt;
}

int
main (int argc, char **argv)
{
  struct snap s0 = { 0 }, s1 = { 0 }, after = { 0 };
  struct op o, o0, r, r0;
  const char *modes, *mp;
  int pages, seeds, len, cuts, seed0, seed, t, m, st;
  long c, c2, k, k2;

  if (argc < 4)
    {
      fprintf (stderr, "usage: %s PAGES SEEDS LENGTH [CUTS [MODES [SEED0]]]\n",
               argv[0]);
      return 2;
    }
  pages = atoi (argv[1]);
  seeds = atoi (argv[2]);
  len = atoi (argv[3]);
  cuts = argc > 4 ? atoi (argv[4]) : 0;
  modes = argc > 5 ? argv[5] : "0123";
  seed0 = argc > 6 ? atoi (argv[6]) : 0;
  p_del = env ("PDEL", p_del);
  p_upd = env ("PUPD", p_upd);
  p_reset = env ("PRESET", p_reset);
  p_worn = env ("PWORN", p_worn);
  worn_page = env ("WORNPAGE", 0);
  p_boot = env ("PBOOT", 0);
  worn_mode = env ("WORNMODE", worn_mode);
  n_users = env ("USERS", n_users);
  n_rps = env ("RPS", n_rps);
  host_torn_counts = env ("TORN_COUNTS", 0);
  gc_before_delete = env ("DELGC", 1);
  host_on_violation = on_violation;
  host_flash_open (NULL, pages);
  cap = rk_capacity ();

  for (seed = seed0; seed < seed0 + seeds; seed++)
    {
      cur_seed = seed;
      op_rng = seed * 0x1234567ull + pages;
      host_rng_seed (seed);
      memset (host_flash, 0xff, host_flash_size);
      memset (host_write_count, 0, host_flash_size / 4);
      M.n = 0;
      store_init ();
      memcpy (M.key, host_flash, 64);
      hlen = 0;
      hist[0] = 0;
      for (t = 0; t < len; t++)
        {
          gen (&o);
          if (cuts == 0)
            {
              unsigned long e0 = host_n_erases;
              c = rnd (3) == 0 ? (long)rnd (400) : -1;
              m = modes[rnd (strlen (modes))] - '0';
              note (&o, c, m);
              defer_boot = p_boot > 0;
              st = step (&o, c, m);
              defer_boot = 0;
              if (st == 1 && p_boot)
                boots (m);
              if (!o.worn && o.kind != OP_RESET && o.kind != OP_BOOT)
                {
                  sum_cred_ops++;
                  sum_erases += host_n_erases - e0;
                }
              if (fails > 20)
                return 1;
              continue;
            }
          /* every cut point of this operation */
          snap_save (&s0);
          o0 = o;
          note (&o, -1, 0);
          step (&o, -1, 0);
          k = op_writes + op_erases;
          snap_save (&after);
          for (c = 0; c < k; c++)
            for (mp = modes; *mp; mp++)
              {
                m = *mp - '0';
                snap_load (&s0);
                o = o0;
                note (&o, c, m);
                n_branches++;
                defer_boot = cuts == 2;
                st = step (&o, c, m);
                defer_boot = 0;
                if (st == 1 && cuts == 2)
                  {
                    /* every cut of the boot after it ... */
                    snap_save (&s1);
                    memset (&r, 0, sizeof (r));
                    r.kind = OP_BOOT;
                    r0 = r;
                    step (&r, -1, 0);
                    k2 = op_writes + op_erases;
                    for (c2 = 0; c2 < k2; c2++)
                      {
                        snap_load (&s1);
                        r = r0;
                        note (&r, c2, m);
                        n_branches++;
                        step (&r, c2, m);
                        probe (0);
                      }
                    /* ... and of the operation after the boot */
                    snap_load (&s1);
                    r = r0;
                    step (&r, -1, 0);
                    snap_save (&s1);
                    gen (&r);
                    r.worn = 0;
                    r0 = r;
                    step (&r, -1, 0);
                    k2 = op_writes + op_erases;
                    for (c2 = 0; c2 < k2; c2++)
                      {
                        snap_load (&s1);
                        r = r0;
                        note (&r, c2, m);
                        n_branches++;
                        step (&r, c2, m);
                        probe (0);
                      }
                    snap_load (&s1);
                  }
                probe (cuts == 1);
                if (fails > 20)
                  return 1;
              }
          snap_load (&after);
          o = o0;
          note (&o, -1, 0);
        }
    }
  free (s0.flash);
  free (s0.wc);
  free (s1.flash);
  free (s1.wc);
  free (after.flash);
  free (after.wc);
  printf ("pages %d capacity %u: seeds %d-%d length %d cuts %d modes %s: "
          "%lu operations, %lu branches, %d duplicates seen, "
          "at most %lu erases and %lu writes per operation",
          pages, cap, seed0, seed0 + seeds - 1, len, cuts, modes, n_ops,
          n_branches, dups_seen, max_erases_op, max_writes_op);
  if (sum_cred_ops)
    printf (", %.2f erases per store/delete/update",
            (double)sum_erases / sum_cred_ops);
  printf (": %s\n", fails ? "FAILED" : "ok");
  return fails != 0;
}
