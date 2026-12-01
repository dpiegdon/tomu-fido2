/*
 * ctap2.c - FIDO2 / CTAP2 authenticator commands
 *
 * Implements CTAP 2.0: authenticatorMakeCredential, GetAssertion,
 * GetNextAssertion, GetInfo, ClientPIN (PIN protocol 1) and Reset, plus
 * the hmac-secret extension.  ES256 only, "packed" self attestation.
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
 *
 */

#include <stdint.h>
#include <string.h>
#include "sha256.h"
#include "ecc.h"
#include "aes.h"
#include "cbor.h"
#include "store.h"
#include "ctap2.h"

/* Commands */
#define CMD_MAKE_CREDENTIAL     0x01
#define CMD_GET_ASSERTION       0x02
#define CMD_GET_INFO            0x04
#define CMD_CLIENT_PIN          0x06
#define CMD_RESET               0x07
#define CMD_GET_NEXT_ASSERTION  0x08

/* authenticatorData flags */
#define AD_UP   0x01
#define AD_UV   0x04
#define AD_AT   0x40
#define AD_ED   0x80

/* Fields of MakeCredential / GetAssertion.  The values are the
   MakeCredential map keys; GetAssertion keys are translated. */
#define K_CDH           1
#define K_RP            2
#define K_USER          3
#define K_PARAMS        4
#define K_LIST          5
#define K_EXT           6
#define K_OPT           7
#define K_PIN_AUTH      8
#define K_PIN_PROTO     9
#define K_RP_ID         10

static const uint8_t ga_keys[] = {
  K_RP_ID, K_CDH, K_LIST, K_EXT, K_OPT, K_PIN_AUTH, K_PIN_PROTO
};

/* Request flags.  The first three match the order of OPTION_NAMES. */
#define F_UP            0x01
#define F_UV            0x02
#define F_RK            0x04
#define F_PIN_AUTH      0x08
#define F_ALG           0x10
#define F_HMAC          0x20
#define F_LIST          0x40
#define F_USER          0x80
#define F_PARAMS        0x100

static const char option_names[] = "up\0uv\0rk\0";

struct req
{
  const uint8_t *cdh;
  const uint8_t *rp_id;
  const uint8_t *uid;
  const uint8_t *name;
  const uint8_t *disp;
  const uint8_t *pin_auth;
  const uint8_t *peer[2];       /* hmac-secret: platform key x, y */
  const uint8_t *salt_enc;
  const uint8_t *salt_auth;
  struct cbor list;             /* excludeList / allowList */
  uint32_t rp_id_len;
  uint32_t uid_len;
  uint32_t name_len;
  uint32_t disp_len;
  uint32_t pin_auth_len;
  uint32_t salt_len;
  uint32_t pin_proto;
  uint16_t flags;
  uint8_t rp_id_hash[HASH_SIZE];
};

static const uint8_t aaguid[16] = {
  0x94, 0x15, 0x16, 0xfd, 0x44, 0xfe, 0xda, 0x7a,
  0xa5, 0xcd, 0x1a, 0x1c, 0x73, 0xbe, 0x58, 0xda
};

/* authenticatorGetInfo response, split around the clientPin value. */
static const char info_a[] =
  "\xa6"
  "\x01\x82\x66" "U2F_V2" "\x68" "FIDO_2_0"
  "\x02\x81\x6b" "hmac-secret"
  "\x03\x50"
  "\x94\x15\x16\xfd\x44\xfe\xda\x7a\xa5\xcd\x1a\x1c\x73\xbe\x58\xda"
  "\x04\xa3\x62" "rk" "\xf5\x62" "up" "\xf5\x69" "clientPin";
static const char info_b[] =
  "\x05\x19\x04\x00"            /* maxMsgSize: CTAP2_MAX_MSG_SIZE */
  "\x06\x81\x01";               /* pinProtocols: [1] */

/* PIN protocol state, regenerated on every power up. */
static uint8_t ka_priv[KEY_SIZE];       /* key agreement key */
static uint8_t pin_token[32];
static uint8_t pin_fails;               /* consecutive mismatches */

/* authenticatorGetNextAssertion state */
static struct
{
  const struct rk *rk;
  uint8_t left;
  uint8_t flags;
  uint8_t cdh[HASH_SIZE];
} ga_next;

uint8_t ctap_reset_allowed = 1;

/* authenticatorGetNextAssertion is honoured for 30 s. */
#define NEXT_TTL 60
uint8_t ctap_next_ttl;

#define TRY(x) do { if (x) return CTAP2_ERR_CBOR_UNEXPECTED_TYPE; } while (0)

/* ------------------------------------------------------------------ */
/* Parsing                                                             */

/*
 * Read a text map key.  Returns its 1-based index in KEYS (strings
 * separated by NUL, terminated by an empty string), 0 if it is not in
 * the list, -1 on error.
 */
static int
tkey (struct cbor *c, const char *keys)
{
  const uint8_t *s;
  uint32_t len;
  int i;

  if (cbor_str (c, CBOR_TSTR, &s, &len))
    return -1;

  for (i = 1; *keys; keys += strlen (keys) + 1, i++)
    if (cbor_key_is (s, len, keys))
      return i;

  return 0;
}

/* COSE_Key: we only need the coordinates. */
static int
parse_cose (struct cbor *c, const uint8_t **xy)
{
  uint32_t m, len;
  int32_t k;

  xy[0] = xy[1] = NULL;

  if (cbor_expect (c, CBOR_MAP, &m))
    return -1;

  while (m--)
    {
      if (cbor_int (c, &k))
        return -1;
      if (k == -2 || k == -3)
        {
          if (cbor_str (c, CBOR_BSTR, &xy[-2 - k], &len) || len != 32)
            return -1;
        }
      else if (cbor_skip (c))
        return -1;
    }

  return (xy[0] && xy[1]) ? 0 : -1;
}

static uint8_t
parse_request (struct req *r, struct cbor *c, int ga)
{
  uint32_t n, m, len;
  int32_t k;
  int t;

  memset (r, 0, sizeof (*r));
  /* Absent strings are empty: never hand NULL to memcpy. */
  r->uid = r->name = r->disp = r->rp_id_hash;
  r->flags = F_UP;

  TRY (cbor_expect (c, CBOR_MAP, &n));

  while (n--)
    {
      TRY (cbor_int (c, &k));

      if (ga)
        k = (k >= 1 && k <= (int32_t)sizeof (ga_keys)) ? ga_keys[k - 1] : 0;
      else if (k > K_PIN_PROTO)
        /* e.g. CTAP 2.1 enterpriseAttestation (0x0a) is not an rpId */
        k = 0;

      switch (k)
        {
        case K_CDH:
          TRY (cbor_str (c, CBOR_BSTR, &r->cdh, &len) || len != HASH_SIZE);
          break;

        case K_RP_ID:
          TRY (cbor_str (c, CBOR_TSTR, &r->rp_id, &r->rp_id_len));
          break;

        case K_RP:
          TRY (cbor_expect (c, CBOR_MAP, &m));
          while (m--)
            {
              t = tkey (c, "id\0");
              TRY (t < 0);
              if (t)
                TRY (cbor_str (c, CBOR_TSTR, &r->rp_id, &r->rp_id_len));
              else
                TRY (cbor_skip (c));
            }
          break;

        case K_USER:
          TRY (cbor_expect (c, CBOR_MAP, &m));
          while (m--)
            {
              t = tkey (c, "id\0name\0displayName\0");
              TRY (t < 0);
              if (t == 1)
                {
                  TRY (cbor_str (c, CBOR_BSTR, &r->uid, &r->uid_len)
                       || r->uid_len > RK_UID_MAX);
                  r->flags |= F_USER;
                }
              else if (t == 2)
                TRY (cbor_str (c, CBOR_TSTR, &r->name, &r->name_len));
              else if (t == 3)
                TRY (cbor_str (c, CBOR_TSTR, &r->disp, &r->disp_len));
              else
                TRY (cbor_skip (c));
            }
          break;

        case K_PARAMS:
          r->flags |= F_PARAMS;
          TRY (cbor_expect (c, CBOR_ARRAY, &m));
          while (m--)
            {
              uint32_t e;
              int32_t alg = 0;
              uint8_t type_ok = 0;
              const uint8_t *s;

              TRY (cbor_expect (c, CBOR_MAP, &e));
              while (e--)
                {
                  t = tkey (c, "alg\0type\0");
                  TRY (t < 0);
                  if (t == 1)
                    TRY (cbor_int (c, &alg));
                  else if (t == 2)
                    {
                      TRY (cbor_str (c, CBOR_TSTR, &s, &len));
                      type_ok = cbor_key_is (s, len, "public-key");
                    }
                  else
                    TRY (cbor_skip (c));
                }
              if (alg == -7 && type_ok)
                r->flags |= F_ALG;
            }
          break;

        case K_LIST:
          /* Walked later, once the RP ID is known. */
          r->list = *c;
          r->flags |= F_LIST;
          TRY (cbor_skip (c));
          break;

        case K_EXT:
          TRY (cbor_expect (c, CBOR_MAP, &m));
          while (m--)
            {
              t = tkey (c, "hmac-secret\0");
              TRY (t < 0);
              if (!t)
                TRY (cbor_skip (c));
              else if (!ga)
                {
                  uint8_t b;

                  TRY (cbor_bool (c, &b));
                  if (b)
                    r->flags |= F_HMAC;
                }
              else
                {
                  uint32_t e;
                  uint32_t alen = 0;

                  TRY (cbor_expect (c, CBOR_MAP, &e));
                  while (e--)
                    {
                      TRY (cbor_int (c, &k));
                      if (k == 1)
                        TRY (parse_cose (c, r->peer));
                      else if (k == 2)
                        TRY (cbor_str (c, CBOR_BSTR, &r->salt_enc,
                                       &r->salt_len));
                      else if (k == 3)
                        TRY (cbor_str (c, CBOR_BSTR, &r->salt_auth, &alen));
                      else
                        TRY (cbor_skip (c));
                    }
                  if (!r->peer[0] || alen != 16
                      || (r->salt_len != 32 && r->salt_len != 64))
                    return CTAP2_ERR_MISSING_PARAMETER;
                  r->flags |= F_HMAC;
                }
            }
          break;

        case K_OPT:
          TRY (cbor_expect (c, CBOR_MAP, &m));
          while (m--)
            {
              uint8_t b;

              t = tkey (c, option_names);
              TRY (t < 0);
              if (t)
                {
                  TRY (cbor_bool (c, &b));
                  r->flags &= ~(1 << (t - 1));
                  r->flags |= b << (t - 1);
                }
              else
                TRY (cbor_skip (c));
            }
          break;

        case K_PIN_AUTH:
          TRY (cbor_str (c, CBOR_BSTR, &r->pin_auth, &r->pin_auth_len));
          r->flags |= F_PIN_AUTH;
          break;

        case K_PIN_PROTO:
          TRY (cbor_expect (c, CBOR_UINT, &r->pin_proto));
          break;

        default:
          TRY (cbor_skip (c));
        }
    }

  if (!r->cdh || !r->rp_id)
    return CTAP2_ERR_MISSING_PARAMETER;

  sha256 (r->rp_id, r->rp_id_len, r->rp_id_hash);
  return CTAP2_OK;
}

/*
 * Walk the exclude/allow list.  *ID is set to the first credential ID
 * which belongs to this device and RP (NULL if there is none).
 */
static uint8_t
find_in_list (const struct req *r, const uint8_t **id)
{
  struct cbor c = r->list;
  uint8_t priv[KEY_SIZE];
  uint32_t n, m;

  *id = NULL;

  TRY (cbor_expect (&c, CBOR_ARRAY, &n));

  while (n--)
    {
      const uint8_t *cid = NULL;
      uint32_t cid_len = 0;
      int t;

      TRY (cbor_expect (&c, CBOR_MAP, &m));
      while (m--)
        {
          t = tkey (&c, "id\0");
          TRY (t < 0);
          if (t)
            TRY (cbor_str (&c, CBOR_BSTR, &cid, &cid_len));
          else
            TRY (cbor_skip (&c));
        }

      if (*id == NULL && cid
          && cred_recover (r->rp_id_hash, cid, cid_len, priv) == 0)
        *id = cid;
    }

  return CTAP2_OK;
}

/* ------------------------------------------------------------------ */
/* PIN protocol 1                                                      */

static void
new_ka_key (void)
{
  rng (ka_priv, sizeof (ka_priv));
  /* Guarantees a scalar below the group order. */
  ka_priv[0] &= 0x7f;
}

void
ctap2_init (void)
{
  new_ka_key ();
  rng (pin_token, sizeof (pin_token));
  pin_fails = 0;
  ga_next.left = 0;
}

/* sharedSecret = SHA-256 ((ka_priv * peer).x) */
static int
ecdh_shared (const uint8_t *const *xy, uint8_t *shared)
{
  uint8_t in[65], out[65];

  memcpy (in + 1, xy[0], 32);
  memcpy (in + 33, xy[1], 32);
  /* Fails if the peer's point is not on the curve. */
  if (ecdh_decrypt_p256r1 (in, out, ka_priv))
    return -1;

  sha256 (out + 1, 32, shared);
  return 0;
}

/* Verify the first 16 bytes of HMAC (KEY, A || B) against AUTH. */
static int
check_mac (const uint8_t *key, const uint8_t *a, uint32_t a_len,
           const uint8_t *b, uint32_t b_len, const uint8_t *auth)
{
  uint8_t mac[HASH_SIZE];

  hmac2 (key, a, a_len, b, b_len, mac);
  return ct_cmp (mac, auth, 16);
}

/*
 * Decide whether the request carries a valid pinAuth.  *UV is set to
 * AD_UV if the user has been verified by PIN.
 */
static uint8_t
check_pin_auth (const struct req *r, uint8_t *uv)
{
  uint8_t err;

  *uv = 0;

  if (!(r->flags & F_PIN_AUTH))
    return CTAP2_OK;

  if (r->pin_auth_len == 0)
    {
      /* Platform is probing which authenticator the user wants. */
      err = ctap_wait_up ();
      if (err)
        return err;
      return st.pin_set ? CTAP2_ERR_PIN_INVALID : CTAP2_ERR_PIN_NOT_SET;
    }

  if (!st.pin_set)
    return CTAP2_ERR_PIN_NOT_SET;

  if (r->pin_proto != 1 || r->pin_auth_len != 16
      || check_mac (pin_token, r->cdh, HASH_SIZE, NULL, 0, r->pin_auth))
    return CTAP2_ERR_PIN_AUTH_INVALID;

  *uv = AD_UV;
  return CTAP2_OK;
}

/* Check the PIN hash sent by the platform, maintaining retry counters. */
static uint8_t
verify_pin (const uint8_t *shared, const uint8_t *pin_hash_enc)
{
  uint8_t buf[16];

  if (st.retries == 0)
    return CTAP2_ERR_PIN_BLOCKED;
  if (pin_fails >= 3)
    return CTAP2_ERR_PIN_AUTH_BLOCKED;

  /* Count the attempt before looking at it.  If that can not be
     recorded, no attempt is granted. */
  st.retries--;
  if (state_save ())
    return CTAP2_ERR_PIN_BLOCKED;

  memcpy (buf, pin_hash_enc, sizeof (buf));
  aes256_cbc (shared, buf, sizeof (buf), 1);

  if (ct_cmp (buf, st.pin_hash, PIN_HASH_SIZE))
    {
      new_ka_key ();
      pin_fails++;
      if (st.retries == 0)
        return CTAP2_ERR_PIN_BLOCKED;
      if (pin_fails >= 3)
        return CTAP2_ERR_PIN_AUTH_BLOCKED;
      return CTAP2_ERR_PIN_INVALID;
    }

  /* The decrement above must be undone on flash too: otherwise every
     power cycle after a correct PIN would cost one of the 8 attempts. */
  pin_fails = 0;
  st.retries = PIN_RETRIES;
  state_save ();

  return CTAP2_OK;
}

static uint8_t
set_new_pin (const uint8_t *shared, const uint8_t *new_pin_enc)
{
  uint8_t pin[64];
  uint8_t hash[HASH_SIZE];
  uint32_t len, chars;

  memcpy (pin, new_pin_enc, sizeof (pin));
  aes256_cbc (shared, pin, sizeof (pin), 1);

  /* Zero padded; at least 4 code points, at most 63 bytes. */
  for (len = 0, chars = 0; len < sizeof (pin) && pin[len]; len++)
    if ((pin[len] & 0xc0) != 0x80)
      chars++;

  if (chars < 4 || len == sizeof (pin))
    return CTAP2_ERR_PIN_POLICY_VIOLATION;

  sha256 (pin, len, hash);
  memcpy (st.pin_hash, hash, PIN_HASH_SIZE);
  st.pin_set = 1;
  st.retries = PIN_RETRIES;
  if (state_save ())
    return CTAP1_ERR_OTHER;

  /* Tokens handed out for the old PIN die here. */
  rng (pin_token, sizeof (pin_token));
  memset (pin, 0, sizeof (pin));

  return CTAP2_OK;
}

static void
put_cose_key (struct cbw *w, const uint8_t *xy, uint8_t alg)
{
  cbw_head (w, CBOR_MAP, 5);
  cbw_head (w, CBOR_UINT, 1);           /* kty: EC2 */
  cbw_head (w, CBOR_UINT, 2);
  cbw_head (w, CBOR_UINT, 3);           /* alg */
  cbw_head (w, CBOR_NINT, alg);
  cbw_head (w, CBOR_NINT, 0);           /* crv: P-256 */
  cbw_head (w, CBOR_UINT, 1);
  cbw_head (w, CBOR_NINT, 1);           /* x */
  cbw_str (w, CBOR_BSTR, xy, 32);
  cbw_head (w, CBOR_NINT, 2);           /* y */
  cbw_str (w, CBOR_BSTR, xy + 32, 32);
}

#define COSE_ES256      6       /* -7 */
#define COSE_ECDH       24      /* -25: ECDH-ES + HKDF-256 */

static uint8_t __attribute__ ((noinline))
client_pin (struct cbor *c, struct cbw *w)
{
  const uint8_t *peer[2] = { NULL, NULL };
  const uint8_t *pin_auth = NULL, *new_pin_enc = NULL, *pin_hash_enc = NULL;
  uint32_t proto = 0, sub = 0;
  uint32_t auth_len = 0, new_len = 0, hash_len = 0;
  uint32_t n;
  int32_t k;
  uint8_t shared[HASH_SIZE];
  uint8_t buf[64];
  uint8_t err;

  TRY (cbor_expect (c, CBOR_MAP, &n));
  while (n--)
    {
      TRY (cbor_int (c, &k));
      switch (k)
        {
        case 1:
          TRY (cbor_expect (c, CBOR_UINT, &proto));
          break;
        case 2:
          TRY (cbor_expect (c, CBOR_UINT, &sub));
          break;
        case 3:
          TRY (parse_cose (c, peer));
          break;
        case 4:
          TRY (cbor_str (c, CBOR_BSTR, &pin_auth, &auth_len));
          break;
        case 5:
          TRY (cbor_str (c, CBOR_BSTR, &new_pin_enc, &new_len));
          break;
        case 6:
          TRY (cbor_str (c, CBOR_BSTR, &pin_hash_enc, &hash_len));
          break;
        default:
          TRY (cbor_skip (c));
        }
    }

  if (proto != 1)
    return proto ? CTAP1_ERR_INVALID_PARAMETER : CTAP2_ERR_MISSING_PARAMETER;

  cbw_head (w, CBOR_MAP, 1);

  switch (sub)
    {
    case 1:                     /* getRetries */
      cbw_head (w, CBOR_UINT, 3);
      cbw_head (w, CBOR_UINT, st.retries);
      return CTAP2_OK;

    case 2:                     /* getKeyAgreement */
      if (ecc_compute_public_p256r1 (ka_priv, buf))
        return CTAP1_ERR_OTHER;
      cbw_head (w, CBOR_UINT, 1);
      put_cose_key (w, buf, COSE_ECDH);
      return CTAP2_OK;

    case 3:                     /* setPIN */
    case 4:                     /* changePIN */
    case 5:                     /* getPINToken */
      break;

    default:
      return sub ? CTAP1_ERR_INVALID_PARAMETER : CTAP2_ERR_MISSING_PARAMETER;
    }

  /* The remaining subcommands all start with a key agreement. */
  if (!peer[0]
      || (sub != 5 && (auth_len != 16 || new_len != 64))
      || (sub != 3 && hash_len != 16))
    return CTAP2_ERR_MISSING_PARAMETER;

  if (!st.pin_set != (sub == 3))
    return sub == 3 ? CTAP2_ERR_PIN_AUTH_INVALID : CTAP2_ERR_PIN_NOT_SET;

  if (ecdh_shared (peer, shared))
    return CTAP1_ERR_INVALID_PARAMETER;

  if (sub != 5
      && check_mac (shared, new_pin_enc, new_len,
                    sub == 4 ? pin_hash_enc : NULL, hash_len, pin_auth))
    return CTAP2_ERR_PIN_AUTH_INVALID;

  if (sub != 3)
    {
      err = verify_pin (shared, pin_hash_enc);
      if (err)
        return err;
    }

  if (sub != 5)
    {
      w->p--;                   /* no response body */
      return set_new_pin (shared, new_pin_enc);
    }

  memcpy (buf, pin_token, sizeof (pin_token));
  aes256_cbc (shared, buf, sizeof (pin_token), 0);
  cbw_head (w, CBOR_UINT, 2);
  cbw_str (w, CBOR_BSTR, buf, sizeof (pin_token));
  return CTAP2_OK;
}

/* ------------------------------------------------------------------ */
/* Responses                                                           */

/* rpIdHash || flags || signCount */
static void
put_auth_data_head (struct cbw *w, const uint8_t *rp_id_hash, uint8_t flags)
{
  uint8_t buf[5];

  buf[0] = flags;
  buf[1] = sign_ctr >> 24;
  buf[2] = sign_ctr >> 16;
  buf[3] = sign_ctr >> 8;
  buf[4] = sign_ctr;

  cbw_raw (w, rp_id_hash, HASH_SIZE);
  cbw_raw (w, buf, sizeof (buf));
}

/* SHA-256 (AD || CDH).  Kept out of line so that the hash context is
   off the stack again while the signature is computed. */
static void __attribute__ ((noinline))
hash_signed_data (const uint8_t *ad, uint32_t ad_len, const uint8_t *cdh,
                  uint8_t *hash)
{
  sha256_context ctx;

  sha256_start (&ctx);
  sha256_update (&ctx, ad, ad_len);
  sha256_update (&ctx, cdh, HASH_SIZE);
  sha256_finish (&ctx, hash);
}

/* Sign AD || CDH with the credential key and append the signature as a
   byte string. */
static uint8_t
put_signature (struct cbw *w, const uint8_t *priv, const uint8_t *ad,
               uint32_t ad_len, const uint8_t *cdh)
{
  uint8_t hash[HASH_SIZE];
  uint8_t der[72];
  int len;

  /* AD is only complete if nothing overflowed so far. */
  if (w->err)
    return CTAP1_ERR_OTHER;

  hash_signed_data (ad, ad_len, cdh, hash);

  len = sign_der (priv, hash, der);
  if (len < 0)
    return CTAP1_ERR_OTHER;

  cbw_str (w, CBOR_BSTR, der, len);
  return CTAP2_OK;
}

/* Keep at most MAX bytes of a UTF-8 string without splitting a
   character. */
static uint32_t
utf8_trunc (const uint8_t *s, uint32_t len, uint32_t max)
{
  if (len <= max)
    return len;

  len = max;
  while (len && (s[len] & 0xc0) == 0x80)
    len--;

  return len;
}

static int __attribute__ ((noinline))
store_resident (const struct req *r, const uint8_t *cred_id)
{
  struct rk rk;

  memset (&rk, 0, sizeof (rk));
  memcpy (rk.rp_id_hash, r->rp_id_hash, HASH_SIZE);
  memcpy (rk.cred_id, cred_id, CRED_ID_SIZE);
  rk.uid_len = r->uid_len;
  rk.name_len = utf8_trunc (r->name, r->name_len, RK_NAME_MAX);
  rk.disp_len = utf8_trunc (r->disp, r->disp_len, RK_DISP_MAX);
  memcpy (rk.uid, r->uid, rk.uid_len);
  memcpy (rk.name, r->name, rk.name_len);
  memcpy (rk.disp, r->disp, rk.disp_len);

  return rk_store (&rk);
}

static uint8_t __attribute__ ((noinline))
make_credential (const struct req *r, struct cbw *w)
{
  uint8_t priv[KEY_SIZE];
  uint8_t cred_id[CRED_ID_SIZE];
  uint8_t pub[64];
  const uint8_t *id;
  const uint8_t *ad;
  uint32_t ad_len;
  uint8_t uv, err;

  if ((r->flags & (F_USER | F_PARAMS)) != (F_USER | F_PARAMS))
    return CTAP2_ERR_MISSING_PARAMETER;
  if (!(r->flags & F_ALG))
    return CTAP2_ERR_UNSUPPORTED_ALGORITHM;
  if (r->flags & F_UV)
    /* No built-in user verification; PIN goes through pinAuth. */
    return CTAP2_ERR_UNSUPPORTED_OPTION;

  err = check_pin_auth (r, &uv);
  if (err)
    return err;
  if (st.pin_set && !uv)
    return CTAP2_ERR_PIN_REQUIRED;

  if (r->flags & F_LIST)
    {
      err = find_in_list (r, &id);
      if (err)
        return err;
      if (id)
        {
          err = ctap_wait_up ();
          return err ? err : CTAP2_ERR_CREDENTIAL_EXCLUDED;
        }
    }

  err = ctap_wait_up ();
  if (err)
    return err;

  if (cred_new (r->rp_id_hash, cred_id, priv)
      || ecc_compute_public_p256r1 (priv, pub))
    return CTAP1_ERR_OTHER;

  if ((r->flags & F_RK) && store_resident (r, cred_id))
    return CTAP2_ERR_KEY_STORE_FULL;

  cbw_head (w, CBOR_MAP, 3);

  cbw_head (w, CBOR_UINT, 1);           /* fmt */
  cbw_text (w, "packed");

  cbw_head (w, CBOR_UINT, 2);           /* authData */
  ad_len = 37 + 16 + 2 + CRED_ID_SIZE + 77;
  if (r->flags & F_HMAC)
    {
      ad_len += 14;
      uv |= AD_ED;
    }
  cbw_head (w, CBOR_BSTR, ad_len);
  ad = w->p;
  put_auth_data_head (w, r->rp_id_hash, AD_UP | AD_AT | uv);
  cbw_raw (w, aaguid, sizeof (aaguid));
  cbw_raw (w, "\0\x40", 2);             /* credentialIdLength */
  cbw_raw (w, cred_id, CRED_ID_SIZE);
  put_cose_key (w, pub, COSE_ES256);
  if (r->flags & F_HMAC)
    {
      cbw_head (w, CBOR_MAP, 1);
      cbw_text (w, "hmac-secret");
      cbw_head (w, CBOR_SIMPLE, CBOR_TRUE);
    }

  cbw_head (w, CBOR_UINT, 3);           /* attStmt: self attestation */
  cbw_head (w, CBOR_MAP, 2);
  cbw_text (w, "alg");
  cbw_head (w, CBOR_NINT, COSE_ES256);
  cbw_text (w, "sig");

  return put_signature (w, priv, ad, ad_len, r->cdh);
}

/*
 * Write an authenticatorGetAssertion response.  RK is non-NULL for a
 * resident credential, COUNT is numberOfCredentials (omitted if < 2).
 */
static uint8_t
put_assertion (struct cbw *w, const uint8_t *rp_id_hash,
               const uint8_t *cred_id, const uint8_t *cdh,
               const struct rk *rk, uint8_t flags,
               const uint8_t *ext, uint32_t ext_len, uint8_t count)
{
  uint8_t priv[KEY_SIZE];
  const uint8_t *ad;
  uint8_t err;

  if (cred_recover (rp_id_hash, cred_id, CRED_ID_SIZE, priv))
    return CTAP2_ERR_NO_CREDENTIALS;

  /* The counter bound is durable before a value is signed. */
  if (ctr_next ())
    return CTAP1_ERR_OTHER;

  cbw_head (w, CBOR_MAP, 3 + (rk != NULL) + (count > 1));

  cbw_head (w, CBOR_UINT, 1);           /* credential */
  cbw_head (w, CBOR_MAP, 2);
  cbw_text (w, "id");
  cbw_str (w, CBOR_BSTR, cred_id, CRED_ID_SIZE);
  cbw_text (w, "type");
  cbw_text (w, "public-key");

  cbw_head (w, CBOR_UINT, 2);           /* authData */
  cbw_head (w, CBOR_BSTR, 37 + ext_len);
  ad = w->p;
  put_auth_data_head (w, rp_id_hash, flags);
  cbw_raw (w, ext, ext_len);

  cbw_head (w, CBOR_UINT, 3);           /* signature */
  err = put_signature (w, priv, ad, 37 + ext_len, cdh);
  if (err)
    return err;

  if (rk)
    {
      /* Only a verified user gets to see account names. */
      uint8_t names = (flags & AD_UV) != 0;

      cbw_head (w, CBOR_UINT, 4);       /* user */
      cbw_head (w, CBOR_MAP, 1 + (names && rk->name_len)
                             + (names && rk->disp_len));
      cbw_text (w, "id");
      cbw_str (w, CBOR_BSTR, rk->uid, rk->uid_len);
      if (names && rk->name_len)
        {
          cbw_text (w, "name");
          cbw_str (w, CBOR_TSTR, rk->name, rk->name_len);
        }
      if (names && rk->disp_len)
        {
          cbw_text (w, "displayName");
          cbw_str (w, CBOR_TSTR, rk->disp, rk->disp_len);
        }
    }

  if (count > 1)
    {
      cbw_head (w, CBOR_UINT, 5);       /* numberOfCredentials */
      cbw_head (w, CBOR_UINT, count);
    }

  return CTAP2_OK;
}

/* hmac-secret: build the extension output for CRED_ID in EXT. */
static uint8_t __attribute__ ((noinline))
hmac_secret (const struct req *r, const uint8_t *cred_id, uint8_t uv,
             struct cbw *ext)
{
  uint8_t shared[HASH_SIZE];
  uint8_t cred_rnd[HASH_SIZE];
  uint8_t salt[64];
  uint32_t i;

  if (ecdh_shared (r->peer, shared))
    return CTAP1_ERR_INVALID_PARAMETER;

  if (check_mac (shared, r->salt_enc, r->salt_len, NULL, 0, r->salt_auth))
    return CTAP2_ERR_PIN_AUTH_INVALID;

  memcpy (salt, r->salt_enc, r->salt_len);
  aes256_cbc (shared, salt, r->salt_len, 1);

  cred_random (cred_id, uv, cred_rnd);
  for (i = 0; i < r->salt_len; i += 32)
    hmac2 (cred_rnd, salt + i, 32, NULL, 0, salt + i);

  aes256_cbc (shared, salt, r->salt_len, 0);

  cbw_head (ext, CBOR_MAP, 1);
  cbw_text (ext, "hmac-secret");
  cbw_str (ext, CBOR_BSTR, salt, r->salt_len);

  return CTAP2_OK;
}

static uint8_t __attribute__ ((noinline))
get_assertion (const struct req *r, struct cbw *w)
{
  /* {"hmac-secret": h'<64 bytes>'} */
  uint8_t ext_buf[1 + 12 + 2 + 64];
  struct cbw ext = { ext_buf, ext_buf + sizeof (ext_buf), 0 };
  const struct rk *rk = NULL, *p;
  const uint8_t *id = NULL;
  uint8_t count = 0;
  uint8_t flags, err;

  if (r->flags & F_UV)
    return CTAP2_ERR_UNSUPPORTED_OPTION;

  /*
   * "up": false asks for an assertion without a touch.  That is only
   * granted for a plain signature over a credential ID the caller
   * already knows.  It never yields an hmac-secret output and never
   * looks up discoverable credentials: both would hand secrets or
   * account identifiers to any program that can talk to the token.
   */
  if (!(r->flags & F_UP) && (r->flags & (F_HMAC | F_LIST)) != F_LIST)
    return CTAP2_ERR_UNSUPPORTED_OPTION;

  err = check_pin_auth (r, &flags);
  if (err)
    return err;

  if (r->flags & F_LIST)
    {
      err = find_in_list (r, &id);
      if (err)
        return err;
    }
  else if (!st.pin_set || flags)
    {
      /*
       * Discoverable credentials.  Once a PIN is set they are only
       * revealed after it has been entered: holding the token is then
       * not enough to learn which accounts live on it.
       */
      for (p = NULL; (p = rk_find (p, r->rp_id_hash)) != NULL; count++)
        if (!rk)
          rk = p;
      if (rk)
        id = rk->cred_id;
    }

  if (!id)
    return CTAP2_ERR_NO_CREDENTIALS;

  if (r->flags & F_UP)
    {
      err = ctap_wait_up ();
      if (err)
        return err;
      flags |= AD_UP;
    }

  if (r->flags & F_HMAC)
    {
      err = hmac_secret (r, id, flags & AD_UV, &ext);
      if (err)
        return err;
      flags |= AD_ED;
    }

  if (count > 1)
    {
      ga_next.rk = rk;
      ga_next.left = count - 1;
      ctap_next_ttl = NEXT_TTL;
      ga_next.flags = flags & ~AD_ED;
      memcpy (ga_next.cdh, r->cdh, HASH_SIZE);
    }

  return put_assertion (w, r->rp_id_hash, id, r->cdh, rk, flags,
                        ext_buf, ext.p - ext_buf, count);
}

static uint8_t
get_next_assertion (struct cbw *w)
{
  const struct rk *rk;

  if (!ga_next.left || !ctap_next_ttl)
    return CTAP2_ERR_NOT_ALLOWED;

  rk = rk_find (ga_next.rk, ga_next.rk->rp_id_hash);
  if (!rk)
    {
      ga_next.left = 0;
      return CTAP2_ERR_NOT_ALLOWED;
    }

  ga_next.rk = rk;
  ga_next.left--;

  return put_assertion (w, rk->rp_id_hash, rk->cred_id, ga_next.cdh, rk,
                        ga_next.flags, ga_next.cdh, 0, 0);
}

/* ------------------------------------------------------------------ */

uint32_t
ctap2_process (const uint8_t *req, uint32_t req_len,
               uint8_t *resp, uint32_t resp_max)
{
  struct cbor c = { req + 1, req + req_len };
  struct cbw w = { resp + 1, resp + resp_max, 0 };
  struct req r;
  uint8_t cmd;
  uint8_t err;

  if (req_len == 0)
    {
      resp[0] = CTAP1_ERR_INVALID_LENGTH;
      return 1;
    }

  cmd = req[0];

  if (cmd != CMD_GET_NEXT_ASSERTION)
    ga_next.left = 0;

  switch (cmd)
    {
    case CMD_MAKE_CREDENTIAL:
    case CMD_GET_ASSERTION:
      err = parse_request (&r, &c, cmd == CMD_GET_ASSERTION);
      if (err)
        break;
      if (cmd == CMD_MAKE_CREDENTIAL)
        err = make_credential (&r, &w);
      else
        err = get_assertion (&r, &w);
      break;

    case CMD_GET_INFO:
      cbw_raw (&w, info_a, sizeof (info_a) - 1);
      cbw_head (&w, CBOR_SIMPLE, st.pin_set ? CBOR_TRUE : CBOR_FALSE);
      cbw_raw (&w, info_b, sizeof (info_b) - 1);
      err = CTAP2_OK;
      break;

    case CMD_CLIENT_PIN:
      err = client_pin (&c, &w);
      break;

    case CMD_RESET:
      /* Destroys every credential: insist on a touch, and only right
         after the token was plugged in. */
      if (!ctap_reset_allowed)
        err = CTAP2_ERR_NOT_ALLOWED;
      else
        {
          err = ctap_wait_up ();
          if (!err)
            {
              store_reset ();
              ctap2_init ();
            }
        }
      break;

    case CMD_GET_NEXT_ASSERTION:
      err = get_next_assertion (&w);
      break;

    default:
      err = CTAP1_ERR_INVALID_COMMAND;
    }

  if (!err && w.err)
    err = CTAP1_ERR_OTHER;

  resp[0] = err;
  return err ? 1 : (uint32_t)(w.p - resp);
}
