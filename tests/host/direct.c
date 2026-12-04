/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/*
 * direct.c - drive ctap2_process () and the store directly.
 *
 * Usage: direct FLASHFILE|- RK_PAGES
 *
 * Speaks a tiny binary protocol on stdin/stdout:
 *   request:  op (1) | len (4, LE) | data
 *   response: status (1) | len (4, LE) | data
 * status 0 = done, 1 = simulated power loss happened during the operation
 * (the device has been "rebooted" since), 2 = bad request.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <setjmp.h>
#include "hostlib.h"
#include "ctap2.h"
#include "store.h"
#include "aes.h"
#include "cbor.h"
#include "sha256.h"
#include "sha512.h"
#include "ecc.h"
#include "sys.h"

static uint8_t touch_mode;      /* 0 touch, 1 timeout, 2 cancel */
static uint32_t up_calls;
static uint8_t last_alert;      /* what the last ctap_wait_up () asked */
static uint32_t resp_max = 1024;

uint8_t
ctap_wait_up (uint8_t alert)
{
  up_calls++;
  last_alert = alert;
  switch (touch_mode)
    {
    case 0:
      return CTAP2_OK;
    case 1:
      return CTAP2_ERR_USER_ACTION_TIMEOUT;
    default:
      return CTAP2_ERR_KEEPALIVE_CANCEL;
    }
}

static void
reboot (void)
{
  host_fail_after = -1;
  host_op_budget = -1;
  store_init ();
  ctap2_init ();
  ctap_reset_allowed = 1;
}

static void
read_all (void *buf, size_t len)
{
  uint8_t *p = buf;
  while (len)
    {
      ssize_t r = read (0, p, len);
      if (r <= 0)
        exit (0);
      p += r;
      len -= r;
    }
}

static void
write_all (const void *buf, size_t len)
{
  const uint8_t *p = buf;
  while (len)
    {
      ssize_t r = write (1, p, len);
      if (r <= 0)
        exit (1);
      p += r;
      len -= r;
    }
}

static void
reply (uint8_t status, const void *data, uint32_t len)
{
  write_all (&status, 1);
  write_all (&len, 4);
  write_all (data, len);
}

/* ------------------------------------------------------------------ */
/* Fuzzer */

static uint32_t
rnd (uint32_t n)
{
  uint32_t v;
  host_random (&v, sizeof (v));
  return n ? v % n : 0;
}

static const uint8_t interesting[] = {
  0x00, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1f, 0x20, 0x38, 0x40, 0x58, 0x59,
  0x5a, 0x5f, 0x60, 0x78, 0x79, 0x7a, 0x7f, 0x80, 0x81, 0x98, 0x9a, 0x9f,
  0xa0, 0xa1, 0xb8, 0xba, 0xbf, 0xc0, 0xd8, 0xf4, 0xf5, 0xf6, 0xf7, 0xf9,
  0xfa, 0xfb, 0xff
};

struct fuzz_stats
{
  uint32_t iters;
  uint32_t ok;
  uint32_t status_hist[256];
};

/* PIN "1234" */
static void
fuzz_set_pin (void)
{
  uint8_t hash[32];

  sha256 ((const uint8_t *)"1234", 4, hash);
  memcpy (st.pin_hash, hash, PIN_HASH_SIZE);
  st.pin_set = 1;
  st.retries = PIN_RETRIES;
  state_save ();
}

static void
fuzz (const uint8_t *data, uint32_t len)
{
  static struct fuzz_stats fs;
  const uint8_t *corp[256];
  uint32_t corp_len[256];
  uint32_t n = 0, iters, i, off;
  uint64_t seed;
  uint8_t buf[2048];

  memset (&fs, 0, sizeof (fs));
  uint8_t with_pin;

  memcpy (&seed, data, 8);
  memcpy (&iters, data + 8, 4);
  with_pin = data[12];
  for (off = 13; off + 2 <= len && n < 256; )
    {
      uint16_t l;
      memcpy (&l, data + off, 2);
      corp[n] = data + off + 2;
      corp_len[n++] = l;
      off += 2 + l;
    }
  if (!n)
    {
      reply (2, NULL, 0);
      return;
    }
  host_rng_seed (seed);
  touch_mode = 0;
  if (with_pin)
    fuzz_set_pin ();

  for (i = 0; i < iters; i++)
    {
      uint32_t k = rnd (n), l = corp_len[k], m, j, nmut;
      uint8_t *req, *resp;
      uint32_t rl;

      if (l > sizeof (buf))
        l = sizeof (buf);
      memcpy (buf, corp[k], l);
      nmut = 1 + rnd (4);
      for (m = 0; m < nmut; m++)
        {
          uint32_t pos = l ? rnd (l) : 0;
          switch (rnd (9))
            {
            case 0:             /* bit flip */
              if (l)
                buf[pos] ^= 1 << rnd (8);
              break;
            case 1:             /* random byte */
              if (l)
                buf[pos] = rnd (256);
              break;
            case 2:             /* interesting CBOR head */
              if (l)
                buf[pos] = interesting[rnd (sizeof (interesting))];
              break;
            case 3:             /* truncate */
              l = pos;
              break;
            case 4:             /* delete a run */
              j = rnd (16);
              if (pos + j > l)
                j = l - pos;
              memmove (buf + pos, buf + pos + j, l - pos - j);
              l -= j;
              break;
            case 5:             /* insert a run */
              j = 1 + rnd (16);
              if (l + j <= sizeof (buf))
                {
                  memmove (buf + pos + j, buf + pos, l - pos);
                  host_random (buf + pos, j);
                  l += j;
                }
              break;
            case 6:             /* splice from another entry */
              {
                uint32_t k2 = rnd (n), l2 = corp_len[k2];
                uint32_t p2 = l2 ? rnd (l2) : 0;
                j = rnd (64);
                if (p2 + j > l2)
                  j = l2 - p2;
                if (pos + j <= sizeof (buf))
                  {
                    memcpy (buf + pos, corp[k2] + p2, j);
                    if (pos + j > l)
                      l = pos + j;
                  }
              }
              break;
            case 7:             /* big length */
              if (l >= 5)
                {
                  buf[pos] = (buf[pos] & 0xe0) | 0x1a;
                  if (pos + 5 <= l)
                    memset (buf + pos + 1, rnd (2) ? 0xff : 0x7f, 4);
                }
              break;
            default:            /* change command byte */
              if (l)
                buf[0] = rnd (10);
              break;
            }
        }

      /* Exact-size heap copies: ASan flags any read past the end. */
      req = malloc (l ? l : 1);
      memcpy (req, buf, l);
      resp = malloc (resp_max);
      rl = ctap2_process (req, l, resp, resp_max);
      if (rl < 1 || rl > resp_max)
        abort ();
      fs.status_hist[resp[0]]++;
      if (resp[0] == 0)
        {
          fs.ok++;
          if (rl > 1)
            {
              /* A successful response is one well-formed CBOR item. */
              struct cbor c = { resp + 1, resp + rl };
              if (cbor_skip (&c) || c.p != resp + rl)
                {
                  fprintf (stderr, "malformed response to fuzz input\n");
                  abort ();
                }
            }
        }
      free (req);
      free (resp);
      fs.iters++;

      /* Keep the PIN unset and the store from being permanently full. */
      if ((i & 1023) == 1023)
        {
          store_reset ();
          ctap2_init ();
          if (with_pin)
            fuzz_set_pin ();
        }
    }
  reply (0, &fs, sizeof (fs));
}

/* ------------------------------------------------------------------ */

static void
store_op (const uint8_t *d, uint32_t len)
{
  static uint8_t out[64 * 1024];
  uint32_t n, o = 0;
  struct rk rk;
  int r;

  if (len < 1)
    {
      reply (2, NULL, 0);
      return;
    }
  switch (d[0])
    {
    case 'i':                   /* increment counter N times */
      memcpy (&n, d + 1, 4);
      while (n--)
        {
          st.ctr++;
          state_save ();
        }
      reply (0, NULL, 0);
      break;
    case 'p':                   /* set PIN hash 16 | retries | pin_set */
      memcpy (st.pin_hash, d + 1, PIN_HASH_SIZE);
      st.retries = d[17];
      st.pin_set = d[18];
      state_save ();
      reply (0, NULL, 0);
      break;
    case 'k':           /* rk_store rp_hash 32 | uid_len | uid | nonce 32 */
      memset (&rk, 0, sizeof (rk));
      memcpy (rk.rp_id_hash, d + 1, 32);
      rk.uid_len = d[33];
      memcpy (rk.uid, d + 34, rk.uid_len);
      memcpy (rk.nonce, d + 34 + rk.uid_len, sizeof (rk.nonce));
      rk.name_len = 4;
      memcpy (rk.name, "name", 4);
      rk.rp_id_len = 2;
      rk.cred_protect = 1;
      memcpy (rk.rp_id, "rp", 2);
      r = rk_store (&rk);
      reply (0, &r, 4);
      break;
    case 'l':                   /* list valid slots */
      {
        const struct rk *p = (const struct rk *)
          (host_flash + 3 * HOST_PAGE);
        uint32_t i, slots = host_rk_pages * HOST_PAGE / sizeof (*p);
        for (i = 0; i < slots; i++)
          {
            uint32_t marker = p[i].marker;
            out[o++] = i;
            memcpy (out + o, &marker, 4);
            o += 4;
            memcpy (out + o, &p[i], sizeof (*p));
            o += sizeof (*p);
          }
        reply (0, out, o);
      }
      break;
    case 'd':
      reply (0, host_flash, host_flash_size);
      break;
    case 'g':                   /* rk_gc */
      rk_gc ();
      reply (0, NULL, 0);
      break;
    case 'c':                   /* rk_capacity */
      n = rk_capacity ();
      reply (0, &n, 4);
      break;
    case 'x':                   /* rk_remove slot index (4) */
      {
        const struct rk *p = (const struct rk *)
          (host_flash + 3 * HOST_PAGE);
        memcpy (&n, d + 1, 4);
        r = rk_remove (p + n);
        reply (0, &r, 4);
      }
      break;
    case 'w':                   /* raw flash_write: slot index (4) | 256 */
      {
        uint8_t *dst = host_flash + 3 * HOST_PAGE;
        memcpy (&n, d + 1, 4);
        memcpy (&rk, d + 5, sizeof (rk));
        flash_write ((uintptr_t)(dst + n * sizeof (rk)),
                     (const uint8_t *)&rk, sizeof (rk));
        reply (0, NULL, 0);
      }
      break;
    case 'r':                   /* store_reset */
      store_reset ();
      ctap2_init ();
      reply (0, NULL, 0);
      break;
    default:
      reply (2, NULL, 0);
    }
}

int
main (int argc, char **argv)
{
  static uint8_t data[64 * 1024], resp[64 * 1024];
  jmp_buf jb;

  if (argc < 3)
    {
      fprintf (stderr, "usage: %s FLASHFILE|- RK_PAGES\n", argv[0]);
      return 1;
    }
  host_flash_open (strcmp (argv[1], "-") ? argv[1] : NULL, atoi (argv[2]));
  host_fail_jmp = &jb;
  if (setjmp (jb))
    {
      fprintf (stderr, "power loss during boot\n");
      return 3;
    }
  reboot ();

  for (;;)
    {
      uint8_t op;
      uint32_t len;
      volatile int in_op = 0;

      read_all (&op, 1);
      read_all (&len, 4);
      if (len > sizeof (data))
        return 2;
      /* Exact-size heap copy of the request so ASan sees over-reads. */
      read_all (data, len);

      if (setjmp (jb))
        {
          /* Power was lost inside the operation: reboot. */
          (void)in_op;
          reboot ();
          reply (1, NULL, 0);
          continue;
        }
      in_op = 1;

      switch (op)
        {
        case 'C':
          {
            uint8_t *req = malloc (len ? len : 1);
            uint8_t *r = malloc (resp_max);
            uint32_t rl;
            memcpy (req, data, len);
            rl = ctap2_process (req, len, r, resp_max);
            memcpy (resp, r, rl);
            free (req);
            free (r);
            reply (0, resp, rl);
          }
          break;
        case 'U':
          touch_mode = data[0];
          reply (0, NULL, 0);
          break;
        case 'B':
          reboot ();
          reply (0, NULL, 0);
          break;
        case 'P':
          {
            int64_t n;
            memcpy (&n, data, 8);
            host_fail_after = n;
            host_fail_mode = data[8];
            reply (0, NULL, 0);
          }
          break;
        case 'T':               /* ctap_next_ttl (1; the main thread's
                                   countdown): set it if given, answer
                                   what it is */
          if (len == 1)
            ctap_next_ttl = data[0];
          reply (0, &ctap_next_ttl, 1);
          break;
        case 'A':
          ctap_reset_allowed = data[0];
          reply (0, NULL, 0);
          break;
        case 'K':               /* ctap_token_ttl (2, LE; the main
                                   thread's countdown): set it if given,
                                   answer what it is */
          if (len == 2)
            ctap_token_ttl = data[0] | data[1] << 8;
          reply (0, &ctap_token_ttl, 2);
          break;
        case 'L':               /* flash operation budget (8, LE; -1 off):
                                   when used up, reported as a power loss */
          memcpy (&host_op_budget, data, 8);
          reply (0, NULL, 0);
          break;
        case 'W':
          host_flash_worn = data[0];
          reply (0, NULL, 0);
          break;
        case 'M':
          memcpy (&resp_max, data, 4);
          reply (0, NULL, 0);
          break;
        case 'S':
          {
            uint8_t o[32 + 8 + 8 + 4 + 1];
            uint64_t w = host_n_writes, e = host_n_erases;
            memcpy (o, &st, 32);
            memcpy (o + 32, &w, 8);
            memcpy (o + 40, &e, 8);
            memcpy (o + 48, &up_calls, 4);
            o[52] = last_alert;
            reply (0, o, sizeof (o));
          }
          break;
        case 'X':
          store_op (data, len);
          break;
        case 'E':               /* key 32 | decrypt 1 | data (zero IV) */
          memcpy (resp, data + 33, len - 33);
          aes256_cbc (data, NULL, resp, len - 33, data[32]);
          reply (0, resp, len - 33);
          break;
        case 'V':               /* key 32 | IV 16 | decrypt 1 | data */
          memcpy (resp, data + 49, len - 49);
          aes256_cbc (data, data + 32, resp, len - 49, data[48]);
          reply (0, resp, len - 49);
          break;
        case 'F':               /* PIN protocol 1 | Z 32 -> the shared
                                   secret, HMAC key || AES key */
          ctap2_test_kdf (data[0], data + 1, resp);
          reply (0, resp, 64);
          break;
        case 'H':               /* 'h' data -> sha256; 'm' key32 data;
                                   's' data -> sha512 */
          if (data[0] == 'h')
            sha256 (data + 1, len - 1, resp);
          else if (data[0] == 's')
            sha512 (data + 1, len - 1, resp);
          else
            hmac2 (data + 1, data + 33, len - 33, NULL, 0, resp);
          reply (0, resp, data[0] == 's' ? 64 : 32);
          break;
        case 'D':               /* Ed25519: 'p' seed32 -> public key;
                                   's' seed32 | with_pub | split (4) | msg
                                   -> signature of msg, given as two parts
                                   split there, the public key passed in
                                   if with_pub */
          if (data[0] == 'p')
            {
              ed25519_public (data + 1, resp);
              reply (0, resp, 32);
            }
          else
            {
              uint32_t split, mlen = len - 38;
              uint8_t *m = malloc (mlen ? mlen : 1);
              memcpy (&split, data + 34, 4);
              memcpy (m, data + 38, mlen);
              if (data[33])
                ed25519_public (data + 1, resp + 64);
              ed25519_sign (data + 1, data[33] ? resp + 64 : NULL,
                            m, split, split < mlen ? m + split : NULL,
                            mlen - split, resp);
              free (m);
              reply (0, resp, 64);
            }
          break;
        case 'Z':
          fuzz (data, len);
          break;
        case 'Q':
          reply (0, NULL, 0);
          return 0;
        default:
          reply (2, NULL, 0);
        }
    }
}
