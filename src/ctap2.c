/*
 * ctap2.c - FIDO2 / CTAP2 authenticator commands
 *
 * Implements CTAP 2.1 ("FIDO_2_1"): authenticatorMakeCredential,
 * GetAssertion, GetNextAssertion, GetInfo, ClientPIN (PIN/UV auth
 * protocols 1 and 2, pinUvAuthToken with permissions), Reset,
 * CredentialManagement (also as its prototype, "FIDO_2_1_PRE") and
 * Selection, the hmac-secret and credProtect extensions.  ES256 and EdDSA
 * (Ed25519), "packed" self attestation.  Where this deviates from CTAP
 * 2.1, on purpose or for want of room, is listed in DESIGN.md.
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
#include "version.h"

/* Commands */
#define CMD_MAKE_CREDENTIAL     0x01
#define CMD_GET_ASSERTION       0x02
#define CMD_GET_INFO            0x04
#define CMD_CLIENT_PIN          0x06
#define CMD_RESET               0x07
#define CMD_GET_NEXT_ASSERTION  0x08
#define CMD_CRED_MGMT           0x0a
#define CMD_SELECTION           0x0b
#define CMD_CRED_MGMT_PRE       0x41    /* prototype, see cred_mgmt () */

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
#define F_EDDSA         0x200   /* with F_ALG: EdDSA chosen, not ES256 */
#define F_HS_V2         0x400   /* hmac-secret uses PIN protocol 2 */
#define F_EP            0x800   /* enterpriseAttestation given */
#define F_RK_GIVEN      0x1000  /* the "rk" option given, true or false */
#define F_HS_BADAUTH    0x2000  /* hmac-secret: saltAuth of a wrong length */

static const char option_names[] = "up\0uv\0rk\0";

/* PIN/UV auth protocols 1 and 2 (CTAP 2.1, 6.5.6 and 6.5.7): their
   numbers, the length of their MACs (pinUvAuthParam, saltAuth), and of
   the IV which protocol 2 puts before every ciphertext. */
#define PP_KNOWN(p)     ((uint32_t)(p) - 1 < 2)
#define PP_MAC_LEN(p)   ((p) == 2 ? 32 : 16)
#define PP_IV_LEN(p)    ((p) == 2 ? 16 : 0)
#define NO_PROTO        0xffffffff      /* pinUvAuthProtocol absent */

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
  uint32_t salt_len;            /* of saltEnc, the IV included */
  uint32_t pin_proto;           /* NO_PROTO if absent */
  uint16_t flags;
  uint8_t prot;                 /* credProtect requested, 0 if not */
  uint8_t rp_id_hash[HASH_SIZE];
};

static const uint8_t aaguid[16] = {
  0x94, 0x15, 0x16, 0xfd, 0x44, 0xfe, 0xda, 0x7a,
  0xa5, 0xcd, 0x1a, 0x1c, 0x73, 0xbe, 0x58, 0xda
};

/* authenticatorGetInfo response, split around the clientPin value. */
static const char info_a[] =
  "\xab"
  "\x01\x84\x66" "U2F_V2" "\x68" "FIDO_2_0" "\x6c" "FIDO_2_1_PRE"
  "\x68" "FIDO_2_1"
  "\x02\x82\x6b" "credProtect" "\x6b" "hmac-secret"
  "\x03\x50"
  "\x94\x15\x16\xfd\x44\xfe\xda\x7a\xa5\xcd\x1a\x1c\x73\xbe\x58\xda"
  /* options, in canonical order: shorter keys first */
  "\x04\xa7\x62" "rk" "\xf5\x62" "up" "\xf5"
  "\x68" "credMgmt" "\xf5"     /* authenticatorCredentialManagement */
  "\x69" "clientPin";
/* The rest.  Its last member, firmwareVersion (6.4: it "MUST increase"
   whenever a code change is released), is the version of version.mk,
   major.minor.build, as the 32-bit 0x00MMmmbb after INFO_B. */
#define INFO_B \
  /* clientPIN getPinUvAuthTokenUsingPinWithPermissions */ \
  "\x6e" "pinUvAuthToken" "\xf5" \
  /* non-discoverable credentials without the PIN, make_credential () */ \
  "\x70" "makeCredUvNotRqd" "\xf5" \
  /* the prototype of credential management, command 0x41 */ \
  "\x75" "credentialMgmtPreview" "\xf5" \
  "\x05\x19\x04\x00"            /* maxMsgSize: CTAP2_MAX_MSG_SIZE */ \
  "\x06\x82\x02\x01"            /* pinUvAuthProtocols: [2, 1] */ \
  /* Without these two a client assumes it may send one credential ID per \
     request and asks about each of an account's credentials in turn. */ \
  "\x07\x08"                    /* maxCredentialCountInList: 8 */ \
  "\x08\x18\x40"                /* maxCredentialIdLength: CRED_ID_SIZE */ \
  /* algorithms (CTAP 2.1), preferred first: ES256 is the faster here */ \
  "\x0a\x82" \
  "\xa2\x63" "alg" "\x26" "\x64" "type" "\x6a" "public-key" \
  "\xa2\x63" "alg" "\x27" "\x64" "type" "\x6a" "public-key" \
  "\x0d\x04"                    /* minPINLength: 4 code points */ \
  "\x0e\x1a"                    /* firmwareVersion: 4 bytes follow */
static const struct
{
  char s[sizeof (INFO_B) - 1] __attribute__ ((nonstring));
  uint8_t version[4];
} info_b = {
  INFO_B, { 0, FW_VERSION_MAJOR, FW_VERSION_MINOR, FW_VERSION_BUILD }
};
_Static_assert (sizeof (info_b) == sizeof (INFO_B) - 1 + 4, "no padding");
/* Canonical CBOR wants the shortest form: four bytes only from 0x10000. */
_Static_assert (FW_VERSION_MAJOR >= 1 && FW_VERSION_MAJOR <= 255
                && FW_VERSION_MINOR <= 255 && FW_VERSION_BUILD <= 255,
                "firmwareVersion needs a 32-bit CBOR integer");

/*
 * PIN protocol state, regenerated on every power up.  One key agreement
 * key serves both PIN/UV auth protocols (CTAP 2.1, 6.5.6 and 6.5.7 give
 * each its own; nothing a client sees depends on that, as every client
 * asks for the key before each use, and the two protocols derive
 * different keys from the shared point; see DESIGN.md).  A wrong PIN
 * replaces it, whichever protocol it came with.
 */
static uint8_t ka_priv[KEY_SIZE];       /* key agreement key */
static uint8_t pin_fails;               /* consecutive mismatches */

/*
 * The PIN token (CTAP 2.1, 6.5.2.1: one pinUvAuthToken): valid while
 * ctap_token_ttl is not 0, for what TOK_PERM grants and, with TP_RP, only
 * for the RP whose RP ID hash is TOK_RP; and only with the PIN protocol
 * it was handed out with (TP_V2: 2, else 1).  Every token handed out
 * replaces the one before.  (CTAP 2.1 has a token per protocol, but
 * handing one out resets those of all protocols, so that only the newest
 * one is ever in use: one token, tagged with its protocol, is the same.)
 */
#define TP_MC           0x01    /* permissions as in CTAP 2.1 */
#define TP_GA           0x02
#define TP_CM           0x04
#define TP_LCM          0x08    /* getPINToken's: cm for the prototype only */
#define TP_V2           0x20    /* handed out with PIN protocol 2 */
#define TP_RP           0x40    /* bound to TOK_RP */
#define TP_USED         0x80    /* used at least once */
#define TOKEN_FIRST     60      /* 30 s to the first use, */
#define TOKEN_TTL       1200    /* 10 min in all */

static uint8_t pin_token[32];
static uint8_t tok_perm;
static uint8_t tok_rp[HASH_SIZE];
uint16_t ctap_token_ttl;

/* End the token.  The permissions go too: the main thread counts
   ctap_token_ttl down and, interrupted by this thread between reading
   and writing it, would write back a value that is not 0. */
static void
token_end (void)
{
  tok_perm = 0;
  ctap_token_ttl = 0;
}

/*
 * State of an enumeration: authenticatorGetNextAssertion, or the
 * GetNext sub-commands of credential management.  Only the message right
 * after the one which started it may continue it (ctap2_process () ends
 * it on every other), and only within NEXT_TTL.
 */
static struct
{
  const struct rk *rk;          /* slot returned last */
  uint8_t left;                 /* slots still to return */
  uint8_t what;                 /* the (sub)command which continues */
  uint8_t mode;                 /* STEP_ flags for rk_step () */
  uint8_t flags;                /* getNextAssertion: AD flags */
  uint8_t cdh[HASH_SIZE];       /* getNextAssertion: clientDataHash */
} seq;

uint8_t ctap_reset_allowed = 1;

/* An enumeration is honoured for 30 s. */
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

/* PublicKeyCredentialUserEntity: id, name and displayName to S[0], S[1]
   and S[2], their lengths to LEN[0..2]; what is absent is left as it was,
   other members are skipped. */
static int
parse_user (struct cbor *c, const uint8_t **s, uint32_t *len)
{
  uint32_t m;
  int t;

  if (cbor_expect (c, CBOR_MAP, &m))
    return -1;

  while (m--)
    {
      t = tkey (c, "id\0name\0displayName\0");
      if (t < 0 || (t ? cbor_str (c, t == 1 ? CBOR_BSTR : CBOR_TSTR,
                                  &s[t - 1], &len[t - 1])
                      : cbor_skip (c)))
        return -1;
    }

  return 0;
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
  r->pin_proto = NO_PROTO;

  TRY (cbor_expect (c, CBOR_MAP, &n));

  while (n--)
    {
      TRY (cbor_int (c, &k));

      if (ga)
        k = (k >= 1 && k <= (int32_t)sizeof (ga_keys)) ? ga_keys[k - 1] : 0;
      else if (k > K_PIN_PROTO)
        {
          /* enterpriseAttestation (0x0a) is not an rpId */
          if (k == 10)
            r->flags |= F_EP;
          k = 0;
        }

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
          /* uid, name and disp are in this order, so are their lengths. */
          TRY (parse_user (c, &r->uid, &r->uid_len)
               || r->uid_len > RK_UID_MAX);
          if (r->uid != r->rp_id_hash)
            r->flags |= F_USER;
          break;

        case K_PARAMS:
          r->flags |= F_PARAMS;
          TRY (cbor_expect (c, CBOR_ARRAY, &m));
          while (m--)
            {
              uint32_t e;
              int32_t alg = 0;
              uint8_t type_ok = 0, got = 0;
              const uint8_t *s;

              TRY (cbor_expect (c, CBOR_MAP, &e));
              while (e--)
                {
                  t = tkey (c, "alg\0type\0");
                  TRY (t < 0);
                  got |= t;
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
              /* CTAP 2.1, 6.1.2 step 3: every element is checked, and one
                 without "alg" or "type" makes the parameter as good as
                 missing.  The first one we support, in the platform's
                 order. */
              if (got != 3)
                r->flags &= ~F_PARAMS;
              else if (type_ok && !(r->flags & F_ALG)
                       && (alg == -7 || alg == -8))
                r->flags |= F_ALG | (alg == -8 ? F_EDDSA : 0);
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
              t = tkey (c, "hmac-secret\0credProtect\0");
              TRY (t < 0);
              if (t == 2 && !ga)
                {
                  /* credProtect (CTAP 2.1, 12.1): level 1..3 */
                  TRY (cbor_expect (c, CBOR_UINT, &len) || len - 1 > 2);
                  r->prot = len;
                }
              else if (t != 1)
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
                  uint32_t proto = NO_PROTO;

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
                      else if (k == 4)
                        TRY (cbor_expect (c, CBOR_UINT, &proto));
                      else
                        TRY (cbor_skip (c));
                    }
                  /* Absent: protocol 1 (CTAP 2.1, 12.5).  But Firefox
                     (authenticator-rs 0.6.2) leaves it out whenever it
                     has no PIN token, also when it used protocol 2: a
                     32-byte saltAuth can only be protocol 2's. */
                  if (proto == NO_PROTO)
                    proto = alen == 32 ? 2 : 1;
                  if (!PP_KNOWN (proto))
                    return CTAP1_ERR_INVALID_PARAMETER;
                  if (!r->peer[0] || !r->salt_enc || !r->salt_auth)
                    return CTAP2_ERR_MISSING_PARAMETER;
                  /* The lengths are looked at once the shared secret is
                     known, as CTAP 2.1, 12.5 has it (hmac_secret_out ()). */
                  r->flags |= F_HMAC | (proto == 2 ? F_HS_V2 : 0)
                              | (alen != PP_MAC_LEN (proto) ? F_HS_BADAUTH : 0);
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
              if (t == 3)
                r->flags |= F_RK_GIVEN;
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

/* PublicKeyCredentialDescriptor: we only need the ID. */
static int
parse_desc (struct cbor *c, const uint8_t **id, uint32_t *len)
{
  uint32_t m;
  int t;

  if (cbor_expect (c, CBOR_MAP, &m))
    return -1;

  while (m--)
    {
      t = tkey (c, "id\0");
      if (t < 0 || (t ? cbor_str (c, CBOR_BSTR, id, len) : cbor_skip (c)))
        return -1;
    }

  return 0;
}

/*
 * Walk the exclude/allow list.  *ID is set to the first credential ID
 * which belongs to this device and RP and is usable (NULL if there is
 * none), *RK to its slot if it is resident.  Deleted and replaced
 * resident credentials are not usable, nor without UV those with
 * credProtect 3 (which are then also not excluded, CTAP 2.1, 6.1.2).
 */
static uint8_t
find_in_list (const struct req *r, uint8_t uv, const uint8_t **id,
              const struct rk **rk)
{
  struct cbor c = r->list;
  uint8_t priv[KEY_SIZE];
  uint32_t n;
  int level;

  *id = NULL;
  *rk = NULL;

  TRY (cbor_expect (&c, CBOR_ARRAY, &n));

  while (n--)
    {
      const uint8_t *cid = NULL;
      uint32_t cid_len = 0;

      TRY (parse_desc (&c, &cid, &cid_len));

      if (*id == NULL && cid)
        {
          level = cid_len == CRED_ID_SIZE
                  ? cred_check (r->rp_id_hash, cid, priv, rk) : -1;
          if (level > 0 && (CRED_LEVEL (level) < 3 || uv))
            *id = cid;
        }
    }

  if (!*id)
    *rk = NULL;
  return CTAP2_OK;
}

/* ------------------------------------------------------------------ */
/* PIN/UV auth protocols 1 and 2                                       */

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
  token_end ();
  pin_fails = 0;
  seq.left = 0;
}

/*
 * The shared secret of protocol P, kept as 32 bytes, S, from Z, the x
 * coordinate of the shared point.  Protocol 1: S = SHA-256 (Z), the key
 * for both HMAC and AES.  Protocol 2: S = HKDF-Extract (32 zero bytes, Z)
 * = HMAC-SHA-256 (0^32, Z), from which pp_key () expands the HMAC key and
 * the AES key, the two halves of its 64-byte shared secret, when they are
 * needed: holding them would cost the deepest path 32 bytes of stack.
 * Not inlined, for the same reason.
 */
static void __attribute__ ((noinline))
kdf (uint32_t p, const uint8_t *z, uint8_t *s)
{
  uint8_t salt[HASH_SIZE];

  if (p == 1)
    sha256 (z, HASH_SIZE, s);
  else
    {
      memset (salt, 0, sizeof (salt));
      hmac2 (salt, z, HASH_SIZE, NULL, 0, s);
    }
}

/* Key AES (else HMAC) of protocol P's shared secret, kept as S (see
   kdf ()): S itself for protocol 1; for protocol 2 HKDF-Expand (S, info,
   32) = HMAC-SHA-256 (S, info || 0x01), written to BUF. */
static const uint8_t *
pp_key (uint32_t p, const uint8_t *s, int aes, uint8_t *buf)
{
  static const char info[] = "CTAP2 HMAC key\001CTAP2 AES key\001";

  if (p == 1)
    return s;
  hmac2 (s, (const uint8_t *)info + (aes ? 15 : 0), aes ? 14 : 15,
         NULL, 0, buf);
  return buf;
}

/* decapsulate (CTAP 2.1, 6.5.6): ECDH with the peer's point XY and kdf
   () for protocol P into S. */
static int
ecdh_shared (const uint8_t *const *xy, uint32_t p, uint8_t *s)
{
  uint8_t in[65], out[65];

  memcpy (in + 1, xy[0], 32);
  memcpy (in + 33, xy[1], 32);
  /* Fails if the peer's point is not on the curve. */
  if (ecdh_decrypt_p256r1 (in, out, ka_priv))
    return -1;

  kdf (p, out + 1, s);
  return 0;
}

/*
 * verify of protocol P: is AUTH (PP_MAC_LEN (P) bytes, which the caller
 * has checked) HMAC-SHA-256 (key, A || B), for protocol 1 its first 16
 * bytes?  The key is the PIN token if KEY is the token, else the HMAC key
 * of the shared secret KEY (see kdf ()).  Not inlined: its buffers would
 * deepen the frames of client_pin () and hmac_secret ().
 */
static int __attribute__ ((noinline))
check_mac (uint32_t p, const uint8_t *key, const uint8_t *a, uint32_t a_len,
           const uint8_t *b, uint32_t b_len, const uint8_t *auth)
{
  uint8_t mac[HASH_SIZE];
  uint8_t k[HASH_SIZE];

  if (key != pin_token)
    key = pp_key (p, key, 0, k);
  hmac2 (key, a, a_len, b, b_len, mac);
  return ct_cmp (mac, auth, PP_MAC_LEN (p));
}

/*
 * encrypt / decrypt of protocol P, in place, LEN bytes (a multiple of 16)
 * at DATA, with the AES key of the shared secret S (see kdf ()).  IV is
 * protocol 2's IV; protocol 1 has an all-zero IV.  Not inlined, see
 * check_mac ().
 */
static void __attribute__ ((noinline))
pp_crypt (uint32_t p, const uint8_t *s, const uint8_t *iv, uint8_t *data,
          unsigned len, int decrypt)
{
  uint8_t k[HASH_SIZE];

  aes256_cbc (pp_key (p, s, 1, k), p == 2 ? iv : NULL, data, len, decrypt);
}

#ifdef HOST_BUILD
/* For tests/host: the 64-byte shared secret, HMAC key || AES key, which
   protocol P derives from Z. */
void
ctap2_test_kdf (uint32_t p, const uint8_t *z, uint8_t *out)
{
  uint8_t s[HASH_SIZE], k[HASH_SIZE];

  kdf (p, z, s);
  memcpy (out, pp_key (p, s, 0, k), HASH_SIZE);
  memcpy (out + 32, pp_key (p, s, 1, k), HASH_SIZE);
}
#endif

/* Is the token bound to an RP other than the one with RP ID hash HASH?
   With HASH NULL: is it bound at all? */
static int
tok_rp_differs (const uint8_t *hash)
{
  return (tok_perm & TP_RP) && (!hash || memcmp (tok_rp, hash, HASH_SIZE));
}

/*
 * Check AUTH (AUTH_LEN bytes), the MAC of protocol P with the token over
 * A || B, and that the token is valid, was handed out with protocol P,
 * has permission PERM and is not bound to an RP other than RP (see
 * tok_rp_differs ()).  Every failure is CTAP2_ERR_PIN_AUTH_INVALID, as in
 * CTAP 2.1.  P is 1 or 2.
 */
static uint8_t
token_use (uint32_t p, const uint8_t *a, uint32_t a_len, const uint8_t *b,
           uint32_t b_len, const uint8_t *auth, uint32_t auth_len,
           uint8_t perm, const uint8_t *rp)
{
  if (auth_len != PP_MAC_LEN (p)
      || check_mac (p, pin_token, a, a_len, b, b_len, auth)
      || !ctap_token_ttl || !(tok_perm & perm) || tok_rp_differs (rp)
      || !(tok_perm & TP_V2) != (p == 1))
    return CTAP2_ERR_PIN_AUTH_INVALID;

  /* The first use within 30 s gives it the rest of its 10 minutes.  (The
     main thread may count down in between: that is half a second.) */
  if (!(tok_perm & TP_USED))
    {
      tok_perm |= TP_USED;
      ctap_token_ttl += TOKEN_TTL - TOKEN_FIRST;
    }
  return CTAP2_OK;
}

/* The touch of makeCredential and getAssertion: one that does not come
   is CTAP2_ERR_OPERATION_DENIED there (CTAP 2.1, 6.1.2 steps 1 and 14,
   6.2.2 steps 1 and 9). */
static uint8_t
wait_up (void)
{
  uint8_t err = ctap_wait_up (UP_NORMAL);

  return err == CTAP2_ERR_USER_ACTION_TIMEOUT ? CTAP2_ERR_OPERATION_DENIED
                                               : err;
}

/* CTAP 2.1, 6.1.2 and 6.2.2, steps 1 and 2: the zero-length
   pinUvAuthParam, and the protocol of any other. */
static uint8_t
check_pin_proto (const struct req *r)
{
  uint8_t err;

  if (!(r->flags & F_PIN_AUTH))
    return CTAP2_OK;

  if (r->pin_auth_len == 0)
    {
      /* Platform is probing which authenticator the user wants. */
      err = wait_up ();
      if (err)
        return err;
      return st.pin_set ? CTAP2_ERR_PIN_INVALID : CTAP2_ERR_PIN_NOT_SET;
    }

  if (!PP_KNOWN (r->pin_proto))
    return r->pin_proto == NO_PROTO ? CTAP2_ERR_MISSING_PARAMETER
                                    : CTAP1_ERR_INVALID_PARAMETER;
  return CTAP2_OK;
}

/*
 * Decide whether the request carries a valid pinAuth for PERM (TP_MC or
 * TP_GA), after check_pin_proto ().  *UV is set to AD_UV if the user has
 * been verified by PIN.  A token not yet bound to an RP is bound to this
 * request's.
 */
static uint8_t
check_pin_auth (const struct req *r, uint8_t perm, uint8_t *uv)
{
  uint8_t err;

  *uv = 0;

  if (!(r->flags & F_PIN_AUTH))
    return CTAP2_OK;

  /* CTAP 2.0's answer: CTAP 2.1 would ignore the pinUvAuthParam. */
  if (!st.pin_set)
    return CTAP2_ERR_PIN_NOT_SET;

  err = token_use (r->pin_proto, r->cdh, HASH_SIZE, NULL, 0, r->pin_auth,
                   r->pin_auth_len, perm, r->rp_id_hash);
  if (err)
    return err;

  if (!(tok_perm & TP_RP))
    {
      memcpy (tok_rp, r->rp_id_hash, HASH_SIZE);
      tok_perm |= TP_RP;
    }

  *uv = AD_UV;
  return CTAP2_OK;
}

/* Check the PIN hash sent by the platform, encrypted with protocol P
   (LEN bytes: 16, after protocol 2's IV), maintaining retry counters.
   The caller has checked that attempts are left. */
static uint8_t
verify_pin (uint32_t p, const uint8_t *shared, const uint8_t *pin_hash_enc,
            uint32_t len)
{
  uint8_t buf[16];

  /* Count the attempt before looking at it.  If that can not be
     recorded, no attempt is granted. */
  st.retries--;
  if (state_save ())
    return CTAP2_ERR_PIN_BLOCKED;

  /* Another length does not decrypt to a PIN hash: a mismatch, as CTAP
     2.1 (6.5.5.6, 6.5.5.7.1 and .2) has it. */
  if (len != PP_IV_LEN (p) + sizeof (buf)
      || (memcpy (buf, pin_hash_enc + PP_IV_LEN (p), sizeof (buf)),
          pp_crypt (p, shared, pin_hash_enc, buf, sizeof (buf), 1),
          ct_cmp (buf, st.pin_hash, PIN_HASH_SIZE)))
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

/* Set the PIN, padded to 64 bytes and encrypted with protocol P (after
   protocol 2's IV) into LEN bytes. */
static uint8_t
set_new_pin (uint32_t p, const uint8_t *shared, const uint8_t *new_pin_enc,
             uint32_t len)
{
  uint8_t pin[64];
  uint8_t hash[HASH_SIZE];
  uint32_t n, chars;

  /* CTAP 2.1, 6.5.5.5 and 6.5.5.6: what does not decrypt (protocol 1:
     not whole blocks; protocol 2: no IV or not whole blocks after it) is
     CTAP2_ERR_PIN_AUTH_INVALID, a paddedNewPin of other than 64 bytes
     CTAP1_ERR_INVALID_PARAMETER. */
  n = len - PP_IV_LEN (p);
  if (len < PP_IV_LEN (p) || n % 16)
    return CTAP2_ERR_PIN_AUTH_INVALID;
  if (n != sizeof (pin))
    return CTAP1_ERR_INVALID_PARAMETER;

  memcpy (pin, new_pin_enc + PP_IV_LEN (p), sizeof (pin));
  pp_crypt (p, shared, new_pin_enc, pin, sizeof (pin), 1);

  /* Zero padded; at least 4 code points (minPINLength), at most 63
     bytes.  A zero byte is padding, never part of the PIN: one followed
     by more of the PIN is refused (CTAP 2.1 allows additional
     constraints), rather than the PIN cut there. */
  for (len = 0, chars = 0; len < sizeof (pin) && pin[len]; len++)
    if ((pin[len] & 0xc0) != 0x80)
      chars++;
  for (n = len; n < sizeof (pin) && !pin[n]; n++)
    ;

  if (chars < 4 || len == sizeof (pin) || n != sizeof (pin))
    return CTAP2_ERR_PIN_POLICY_VIOLATION;

  /*
   * The first PIN needs a touch (not in CTAP): without one, any program
   * could set a PIN on a key that has none and then list, delete and use
   * every credential, credProtect 3 included, without the user's
   * knowledge.  Changing the PIN needs the old one instead.
   */
  if (!st.pin_set)
    {
      uint8_t err = ctap_wait_up (UP_ALERT);

      if (err)
        return err;
    }

  sha256 (pin, len, hash);
  memcpy (st.pin_hash, hash, PIN_HASH_SIZE);
  st.pin_set = 1;
  st.retries = PIN_RETRIES;
  if (state_save ())
    return CTAP1_ERR_OTHER;

  /* A token handed out for the old PIN dies here. */
  token_end ();
  memset (pin, 0, sizeof (pin));

  return CTAP2_OK;
}

#define COSE_ES256      6       /* -7 */
#define COSE_EDDSA      7       /* -8 */
#define COSE_ECDH       24      /* -25: ECDH-ES + HKDF-256 */

/* COSE_Key of ALG: P-256 (x, y in XY) or, for EdDSA, Ed25519 (the
   public key in XY). */
static void
put_cose_key (struct cbw *w, const uint8_t *xy, uint8_t alg)
{
  uint8_t okp = alg == COSE_EDDSA;

  cbw_head (w, CBOR_MAP, 5 - okp);
  cbw_head (w, CBOR_UINT, 1);           /* kty: EC2, OKP */
  cbw_head (w, CBOR_UINT, 2 - okp);
  cbw_head (w, CBOR_UINT, 3);           /* alg */
  cbw_head (w, CBOR_NINT, alg);
  cbw_head (w, CBOR_NINT, 0);           /* crv: P-256, Ed25519 */
  cbw_head (w, CBOR_UINT, okp ? 6 : 1);
  cbw_head (w, CBOR_NINT, 1);           /* x */
  cbw_str (w, CBOR_BSTR, xy, 32);
  if (okp)
    return;
  cbw_head (w, CBOR_NINT, 2);           /* y */
  cbw_str (w, CBOR_BSTR, xy + 32, 32);
}

static uint8_t __attribute__ ((noinline))
client_pin (struct cbor *c, struct cbw *w)
{
  const uint8_t *peer[2] = { NULL, NULL };
  const uint8_t *pin_auth = NULL, *new_pin_enc = NULL, *pin_hash_enc = NULL;
  const uint8_t *rp_id = NULL;
  uint32_t proto = NO_PROTO, sub = 0, perm = 0;
  uint32_t auth_len = 0, new_len = 0, hash_len = 0, rp_len = 0;
  uint32_t n, iv;
  int32_t k;
  uint8_t shared[HASH_SIZE];
  uint8_t buf[64];
  uint8_t got = 0;              /* 1: permissions, 2: rpId given */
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
        case 9:
          got |= 1;
          TRY (cbor_expect (c, CBOR_UINT, &perm));
          break;
        case 10:
          got |= 2;
          TRY (cbor_str (c, CBOR_TSTR, &rp_id, &rp_len));
          break;
        default:
          TRY (cbor_skip (c));
        }
    }

  /* Every subcommand but getPINRetries needs the protocol (CTAP 2.1,
     6.5.5.2). */
  if (!PP_KNOWN (proto) && (proto != NO_PROTO || sub != 1))
    return proto == NO_PROTO ? CTAP2_ERR_MISSING_PARAMETER
                             : CTAP1_ERR_INVALID_PARAMETER;
  iv = PP_IV_LEN (proto);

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
    case 9:                     /* getPinUvAuthTokenUsingPinWithPermissions */
      break;

    default:
      return sub ? CTAP2_ERR_INVALID_SUBCOMMAND : CTAP2_ERR_MISSING_PARAMETER;
    }

  /* The remaining subcommands all start with a key agreement, in the
     order of CTAP 2.1, 6.5.5.5 to 6.5.5.7.2.  First the parameters
     they must have; their lengths are looked at where those steps use
     them. */
  if (!peer[0] || (sub < 5 && (!pin_auth || !new_pin_enc))
      || (sub != 3 && !pin_hash_enc) || (sub == 9 && !(got & 1)))
    return CTAP2_ERR_MISSING_PARAMETER;

  /* be, lbw, acfg (2.1) and pcmr (2.2) are not supported; undefined
     bits are ignored. */
  if (sub == 9 ? !perm : sub == 5 && got)
    return CTAP1_ERR_INVALID_PARAMETER;
  if (sub == 9 && (perm & 0x78))
    return CTAP2_ERR_UNAUTHORIZED_PERMISSION;

  /* CTAP 2.0's answer for a key without a PIN, which CTAP 2.1 leaves
     open. */
  if (!st.pin_set != (sub == 3))
    return sub == 3 ? CTAP2_ERR_PIN_AUTH_INVALID : CTAP2_ERR_PIN_NOT_SET;

  /* No attempts left, before the key agreement; and those left only
     after a power cycle (pin_fails, see verify_pin ()). */
  if (sub != 3)
    {
      if (st.retries == 0)
        return CTAP2_ERR_PIN_BLOCKED;
      if (pin_fails >= 3)
        return CTAP2_ERR_PIN_AUTH_BLOCKED;
    }

  if (ecdh_shared (peer, proto, shared))
    return CTAP1_ERR_INVALID_PARAMETER;

  if (sub < 5
      && (auth_len != PP_MAC_LEN (proto)
          || check_mac (proto, shared, new_pin_enc, new_len,
                        sub == 4 ? pin_hash_enc : NULL, hash_len, pin_auth)))
    return CTAP2_ERR_PIN_AUTH_INVALID;

  if (sub != 3)
    {
      err = verify_pin (proto, shared, pin_hash_enc, hash_len);
      if (err)
        return err;
    }

  if (sub < 5)
    {
      w->p--;                   /* no response body */
      return set_new_pin (proto, shared, new_pin_enc, new_len);
    }

  /*
   * A new token, which replaces the one before (CTAP 2.1, 6.5.5.7).
   * getPINToken's has the default permissions mc and ga, and for the
   * prototype credential management (command 0x41), which asks for no
   * permission (6.13), TP_LCM; like a token without rpId, it is bound to
   * the RP of its first makeCredential or getAssertion.
   */
  rng (pin_token, sizeof (pin_token));
  tok_perm = sub == 5 ? TP_MC | TP_GA | TP_LCM
                      : perm & (TP_MC | TP_GA | TP_CM);
  if (proto == 2)
    tok_perm |= TP_V2;
  if (rp_id)
    {
      sha256 (rp_id, rp_len, tok_rp);
      tok_perm |= TP_RP;
    }
  ctap_token_ttl = TOKEN_FIRST;

  /* encrypt (shared secret, token): protocol 2 puts a random IV first. */
  if (iv)
    rng (buf, iv);
  memcpy (buf + iv, pin_token, sizeof (pin_token));
  pp_crypt (proto, shared, buf, buf + iv, sizeof (pin_token), 0);
  cbw_head (w, CBOR_UINT, 2);
  cbw_str (w, CBOR_BSTR, buf, iv + sizeof (pin_token));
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

/*
 * Sign AD || CDH with the credential key PRIV and append the signature
 * as a byte string: with ED, Ed25519 (R || S, 64 bytes; PUB is the public
 * key, or NULL to have it computed); else ECDSA with SHA-256, in DER.
 */
static uint8_t
put_signature (struct cbw *w, const uint8_t *priv, uint8_t ed,
               const uint8_t *pub, const uint8_t *ad, uint32_t ad_len,
               const uint8_t *cdh)
{
  uint8_t sig[72];
  int len = 64;

  /* AD is only complete if nothing overflowed so far. */
  if (w->err)
    return CTAP1_ERR_OTHER;

  if (ed)
    /* Ed25519 hashes the message twice: AD (in the response) and CDH
       (in the request, or kept for getNextAssertion) are read where
       they are. */
    ed25519_sign (priv, pub, ad, ad_len, cdh, HASH_SIZE, sig);
  else
    {
      /* The hash is read before the DER signature is written: it can
         wait at the end of the same buffer (no more stack than before
         Ed25519). */
      hash_signed_data (ad, ad_len, cdh, sig + sizeof (sig) - HASH_SIZE);
      len = sign_der (priv, sig + sizeof (sig) - HASH_SIZE, sig);
      if (len < 0)
        return CTAP1_ERR_OTHER;
    }

  cbw_str (w, CBOR_BSTR, sig, len);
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

/*
 * Text that is stored and shown again later: valid UTF-8 (no overlong
 * forms, surrogates or code points above U+10FFFF) without control
 * characters (C0, DEL, C1), which terminal tools would print verbatim,
 * and without the bidirectional overrides and isolates (U+202A..U+202E,
 * U+2066..U+2069), which make text display as something else.
 */
static int
text_ok (const uint8_t *s, uint32_t len)
{
  static const uint32_t min[] = { 0x80, 0x800, 0x10000 };
  uint32_t c, n, i;

  while (len--)
    {
      c = *s++;
      if (c < 0x80)
        {
          if (c < 0x20 || c == 0x7f)
            return 0;
          continue;
        }
      if (c < 0xc2 || c > 0xf4)
        return 0;
      n = (c >= 0xe0) + (c >= 0xf0);
      c &= 0x1f >> n;
      for (i = 0; i <= n; i++, len--, s++)
        {
          if (!len || (*s & 0xc0) != 0x80)
            return 0;
          c = (c << 6) | (*s & 0x3f);
        }
      if (c < min[n] || c < 0xa0 || c > 0x10ffff || (c >> 11) == 0x1b
          || (c - 0x202a) < 5 || (c - 0x2066) < 4)
        return 0;
    }

  return 1;
}

/*
 * Store at most RK_RP_ID_MAX bytes of the RP ID: what CTAP 2.1, 6.8.7
 * "Truncation of relying party identifiers" prescribes, with the same
 * results as the code given there, except that a character is never
 * cut: the prefix ends and the suffix starts at a character boundary
 * (the spec's code can produce invalid UTF-8).  Only used to show the
 * RP ID in credential management; comparisons always use the hash.
 */
static uint32_t
rp_id_trunc (uint8_t *out, const uint8_t *id, uint32_t len)
{
  uint32_t used = 0, n;

  if (len <= RK_RP_ID_MAX)
    n = len;
  else
    {
      /* A protocol prefix up to and including the first colon stays. */
      while (used < len && id[used++] != ':')
        ;
      if (id[used - 1] != ':')
        used = 0;
      used = utf8_trunc (id, used, RK_RP_ID_MAX);
      memcpy (out, id, used);

      if (RK_RP_ID_MAX - used < 3)
        return used;

      /* U+2026 horizontal ellipsis, then the end of the RP ID. */
      memcpy (out + used, "\xe2\x80\xa6", 3);
      used += 3;
      n = RK_RP_ID_MAX - used;
      id += len - n;
      while (n && (*id & 0xc0) == 0x80)
        {
          id++;
          n--;
        }
    }

  memcpy (out + used, id, n);
  return used + n;
}

/* The user name S[0] (LEN[0] bytes) and display name S[1] of RK, as they
   are stored: not at all if they are not acceptable text, cut to the
   stored size at a character boundary if they are long.  Nothing of
   names stored before stays in RK. */
static void
set_names (struct rk *rk, const uint8_t *const *s, const uint32_t *len)
{
  uint8_t *const to[2] = { rk->name, rk->disp };
  static const uint8_t max[2] = { RK_NAME_MAX, RK_DISP_MAX };
  uint32_t n[2];
  int i;

  for (i = 0; i < 2; i++)
    {
      n[i] = text_ok (s[i], len[i]) ? utf8_trunc (s[i], len[i], max[i]) : 0;
      memset (to[i], 0, max[i]);
      memcpy (to[i], s[i], n[i]);
    }
  rk->name_len = n[0];
  rk->disp_len = n[1];
}

/* The status for what rk_store () or rk_update () returned. */
static uint8_t
store_status (int r)
{
  return !r ? CTAP2_OK : r == -1 ? CTAP2_ERR_KEY_STORE_FULL : CTAP1_ERR_OTHER;
}

static uint8_t __attribute__ ((noinline))
store_resident (const struct req *r, const uint8_t *cred_id)
{
  struct rk rk;

  memset (&rk, 0, sizeof (rk));
  memcpy (rk.rp_id_hash, r->rp_id_hash, HASH_SIZE);
  /* The tag half of the ID can be derived again. */
  memcpy (rk.nonce, cred_id + HASH_SIZE, NONCE_SIZE);
  rk.rp_id_len = rp_id_trunc (rk.rp_id, r->rp_id, r->rp_id_len);
  rk.cred_protect = r->prot ? r->prot : 1;
  if (r->flags & F_EDDSA)
    rk.alg = RK_ED25519;
  rk.uid_len = r->uid_len;
  memcpy (rk.uid, r->uid, rk.uid_len);
  /* name and disp are in this order, so are their lengths. */
  set_names (&rk, &r->name, &r->name_len);

  return store_status (rk_store (&rk));
}

static uint8_t __attribute__ ((noinline))
make_credential (const struct req *r, struct cbw *w)
{
  uint8_t priv[KEY_SIZE];
  uint8_t cred_id[CRED_ID_SIZE];
  uint8_t pub[64];
  const uint8_t *id;
  const struct rk *rk;
  const uint8_t *ad;
  uint32_t ad_len;
  uint8_t uv, err;
  uint8_t ed = r->flags & F_EDDSA ? CRED_ED25519 : 0;
  uint8_t alg = ed ? COSE_EDDSA : COSE_ES256;

  /* In the order of CTAP 2.1, 6.1.2.  Steps 1 and 2. */
  err = check_pin_proto (r);
  if (err)
    return err;
  /* Step 3 (see parse_request ()) */
  if ((r->flags & (F_USER | F_PARAMS)) != (F_USER | F_PARAMS))
    return CTAP2_ERR_MISSING_PARAMETER;
  if (!(r->flags & F_ALG))
    return CTAP2_ERR_UNSUPPORTED_ALGORITHM;
  /* Step 5: no built-in user verification (a pinUvAuthParam makes "uv"
     false), and never without a touch. */
  if ((r->flags & (F_UV | F_PIN_AUTH)) == F_UV || !(r->flags & F_UP))
    return CTAP2_ERR_INVALID_OPTION;
  /* Step 7, with makeCredUvNotRqd: only a discoverable credential needs
     the PIN ("uv" is false here).  A non-discoverable one without a
     pinUvAuthParam skips step 11 ("rk" and "uv" options are both set to
     false or omitted ... the pinUvAuthParam parameter is not present.
     Then go to Step 12.") and gets no UV flag, as over U2F. */
  if (st.pin_set && (r->flags & (F_PIN_AUTH | F_RK)) == F_RK)
    return CTAP2_ERR_PIN_REQUIRED;
  /* Step 9: no enterprise attestation. */
  if (r->flags & F_EP)
    return CTAP1_ERR_INVALID_PARAMETER;
  /* A stored RP ID is listed by credential management: one that is not
     acceptable text would break the listing for every RP. */
  if ((r->flags & F_RK) && !text_ok (r->rp_id, r->rp_id_len))
    return CTAP1_ERR_INVALID_PARAMETER;

  /* Step 11 */
  err = check_pin_auth (r, TP_MC, &uv);
  if (err)
    return err;

  /* Step 13: excluded once touched, or when the touch does not come. */
  if (r->flags & F_LIST)
    {
      err = find_in_list (r, uv, &id, &rk);
      if (err)
        return err;
      if (id)
        {
          err = ctap_wait_up (UP_NORMAL);
          return err == CTAP2_ERR_KEEPALIVE_CANCEL
                 ? err : CTAP2_ERR_CREDENTIAL_EXCLUDED;
        }
    }

  err = wait_up ();
  if (err)
    return err;
  /* A touch uses the PIN token up, whether this request used it or not
     (CTAP 2.1, 6.1.2 step 14.4: the permissions of the token in use are
     cleared). */
  token_end ();

  /* The kind is part of the derivation (see store.h): a resident ID is
     only valid with its slot, a credProtect 3 one only with UV, and
     either only with its algorithm. */
  if (cred_new (r->rp_id_hash,
                ((r->flags & F_RK) ? CRED_RK (r->prot ? r->prot : 1)
                 : r->prot == 3 ? CRED_UV : CRED_PLAIN) | ed, cred_id, priv))
    return CTAP1_ERR_OTHER;
  if (ed)
    ed25519_public (priv, pub);
  else if (ecc_compute_public_p256r1 (priv, pub))
    return CTAP1_ERR_OTHER;

  cbw_head (w, CBOR_MAP, 3);

  cbw_head (w, CBOR_UINT, 1);           /* fmt */
  cbw_text (w, "packed");

  cbw_head (w, CBOR_UINT, 2);           /* authData */
  /* The COSE_Key is 42 bytes for Ed25519, 77 for P-256. */
  ad_len = 37 + 16 + 2 + CRED_ID_SIZE + (ed ? 42 : 77);
  if (r->flags & F_HMAC || r->prot)
    {
      /* {"credProtect": n, "hmac-secret": true}, either or both */
      ad_len += 1 + (r->flags & F_HMAC ? 13 : 0) + (r->prot ? 13 : 0);
      uv |= AD_ED;
    }
  cbw_head (w, CBOR_BSTR, ad_len);
  ad = w->p;
  put_auth_data_head (w, r->rp_id_hash, AD_UP | AD_AT | uv);
  cbw_raw (w, aaguid, sizeof (aaguid));
  cbw_raw (w, "\0\x40", 2);             /* credentialIdLength */
  cbw_raw (w, cred_id, CRED_ID_SIZE);
  put_cose_key (w, pub, alg);
  if (uv & AD_ED)
    {
      cbw_head (w, CBOR_MAP, !!(r->flags & F_HMAC) + !!r->prot);
      if (r->prot)
        {
          cbw_text (w, "credProtect");
          cbw_head (w, CBOR_UINT, r->prot);
        }
      if (r->flags & F_HMAC)
        {
          cbw_text (w, "hmac-secret");
          cbw_head (w, CBOR_SIMPLE, CBOR_TRUE);
        }
    }

  cbw_head (w, CBOR_UINT, 3);           /* attStmt: self attestation */
  cbw_head (w, CBOR_MAP, 2);
  cbw_text (w, "alg");
  cbw_head (w, CBOR_NINT, alg);
  cbw_text (w, "sig");

  /* The public key just computed saves Ed25519 a second one. */
  err = put_signature (w, priv, ed, pub, ad, ad_len, r->cdh);
  if (err || !(r->flags & F_RK))
    return err;

  /* Stored last: an error before this point leaves the store (and an
     older credential of the account, which this replaces) as it was. */
  return store_resident (r, cred_id);
}

/* PublicKeyCredentialDescriptor of the credential TAG || NONCE. */
static void
put_cred_desc (struct cbw *w, const uint8_t *tag, const uint8_t *nonce)
{
  cbw_head (w, CBOR_MAP, 2);
  cbw_text (w, "id");
  cbw_head (w, CBOR_BSTR, CRED_ID_SIZE);
  cbw_raw (w, tag, HASH_SIZE);
  cbw_raw (w, nonce, NONCE_SIZE);
  cbw_text (w, "type");
  cbw_text (w, "public-key");
}

/* PublicKeyCredentialUserEntity of a resident credential; the names only
   with NAMES set. */
static void
put_user (struct cbw *w, const struct rk *rk, uint8_t names)
{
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

/*
 * Write an authenticatorGetAssertion response.  RK is non-NULL for a
 * resident credential (CRED_ID is then not used), COUNT is
 * numberOfCredentials (omitted if < 2).
 */
static uint8_t
put_assertion (struct cbw *w, const uint8_t *rp_id_hash,
               const uint8_t *cred_id, const uint8_t *cdh,
               const struct rk *rk, uint8_t flags,
               const uint8_t *ext, uint32_t ext_len, uint8_t count)
{
  uint8_t priv[KEY_SIZE];
  uint8_t tag[HASH_SIZE];
  const uint8_t *nonce = cred_id + HASH_SIZE;
  const uint8_t *ad;
  uint8_t err;
  int c;

  if (rk)
    {
      nonce = rk->nonce;
      rk_derive (rk, priv, tag);
      cred_id = tag;
      c = rk_ed25519 (rk) ? CRED_ED25519 : 0;
    }
  else if ((c = cred_check (rp_id_hash, cred_id, priv, NULL)) < 0)
    return CTAP2_ERR_NO_CREDENTIALS;

  /* The counter bound is durable before a value is signed. */
  if (ctr_next ())
    return CTAP1_ERR_OTHER;

  cbw_head (w, CBOR_MAP, 3 + (rk != NULL) + (count > 1));

  cbw_head (w, CBOR_UINT, 1);           /* credential */
  put_cred_desc (w, cred_id, nonce);

  cbw_head (w, CBOR_UINT, 2);           /* authData */
  cbw_head (w, CBOR_BSTR, 37 + ext_len);
  ad = w->p;
  put_auth_data_head (w, rp_id_hash, flags);
  cbw_raw (w, ext, ext_len);

  cbw_head (w, CBOR_UINT, 3);           /* signature */
  err = put_signature (w, priv, c & CRED_ED25519, NULL, ad, 37 + ext_len,
                       cdh);
  if (err)
    return err;

  if (rk)
    {
      /* Only a verified user gets to see account names. */
      cbw_head (w, CBOR_UINT, 4);       /* user */
      put_user (w, rk, (flags & AD_UV) != 0);
    }

  if (count > 1)
    {
      cbw_head (w, CBOR_UINT, 5);       /* numberOfCredentials */
      cbw_head (w, CBOR_UINT, count);
    }

  return CTAP2_OK;
}

/* hmac-secret, once the shared secret SHARED is known: check saltAuth,
   decrypt the salts, compute the outputs with CredRandom from the tag
   TAG and UV, encrypt them into EXT.  Out of line: SALT is not on the
   stack during the key agreement. */
static uint8_t __attribute__ ((noinline))
hmac_secret_out (const struct req *r, const uint8_t *shared, uint8_t *tag,
                 uint8_t uv, struct cbw *ext)
{
  uint8_t salt[64];
  uint32_t p = r->flags & F_HS_V2 ? 2 : 1;
  uint32_t iv = PP_IV_LEN (p);
  uint32_t n = r->salt_len - iv;
  uint32_t i;

  if ((r->flags & F_HS_BADAUTH)
      || check_mac (p, shared, r->salt_enc, r->salt_len, NULL, 0,
                    r->salt_auth))
    return CTAP2_ERR_PIN_AUTH_INVALID;
  /* Decrypted, one or two salts; else CTAP1_ERR_INVALID_PARAMETER.  (A
     saltEnc shorter than protocol 2's IV makes N huge.) */
  if (n != 32 && n != 64)
    return CTAP1_ERR_INVALID_PARAMETER;

  memcpy (salt, r->salt_enc + iv, n);
  pp_crypt (p, shared, r->salt_enc, salt, n, 1);

  cred_random (tag, uv, tag);
  for (i = 0; i < n; i += 32)
    hmac2 (tag, salt + i, 32, NULL, 0, salt + i);

  /* Protocol 2 puts a random IV before the outputs; it goes where
     CredRandom was, which is not needed any more. */
  if (iv)
    rng (tag, iv);
  pp_crypt (p, shared, tag, salt, n, 0);

  cbw_head (ext, CBOR_MAP, 1);
  cbw_text (ext, "hmac-secret");
  cbw_head (ext, CBOR_BSTR, iv + n);
  cbw_raw (ext, tag, iv);
  cbw_raw (ext, salt, n);

  return CTAP2_OK;
}

/* hmac-secret: build the extension output in EXT for the credential
   CRED_ID, or the resident credential RK, with the PIN protocol which
   the extension names (not necessarily that of the pinUvAuthParam). */
static uint8_t __attribute__ ((noinline))
hmac_secret (const struct req *r, const uint8_t *cred_id,
             const struct rk *rk, uint8_t uv, struct cbw *ext)
{
  uint8_t shared[HASH_SIZE];
  uint8_t tag[HASH_SIZE];

  /* CredRandom is derived from the tag, the first half of the
     credential ID.  A resident credential's tag is derived again here,
     before the deepest call below, with SHARED as scratch for the
     private key: no extra stack. */
  if (rk)
    rk_derive (rk, shared, tag);
  else
    memcpy (tag, cred_id, HASH_SIZE);

  if (ecdh_shared (r->peer, r->flags & F_HS_V2 ? 2 : 1, shared))
    return CTAP1_ERR_INVALID_PARAMETER;

  return hmac_secret_out (r, shared, tag, uv, ext);
}

#define STEP_RPS        1       /* only the first slot of each RP */
#define STEP_HIDE       2       /* skip credProtect 2 and 3 (no UV) */

/*
 * Stored credentials, newest first (CTAP 2.1, 6.2.2 step 12; credential
 * management uses the same order).  The newest valid slot made before P
 * (NULL: the newest of all) which, with HASH, belongs to that RP,
 * filtered as MODE says.  rk_newer () orders all slots strictly, so each
 * comes exactly once, whatever the stamps hold.  No state but P: the
 * store is scanned again for every step.
 */
static const struct rk *
rk_step (const struct rk *p, const uint8_t *hash, uint8_t mode)
{
  const struct rk *q = NULL, *best = NULL;

  while ((q = rk_find (q, hash)) != NULL)
    if (!((mode & STEP_RPS) && rk_find (NULL, q->rp_id_hash) != q)
        && !((mode & STEP_HIDE) && rk_protect (q) > 1)
        && (!p || rk_newer (p, q)) && (!best || rk_newer (q, best)))
      best = q;
  return best;
}

/* Count what rk_step () goes through; *FIRST is set to the first one if
   there is one. */
static uint8_t
rk_count (const uint8_t *hash, uint8_t mode, const struct rk **first)
{
  const struct rk *p = NULL;
  uint8_t n = 0;

  while ((p = rk_step (p, hash, mode)) != NULL)
    if (!n++)
      *first = p;

  return n;
}

/* Start an enumeration at slot P with LEFT more to come, continued by
   (sub)command WHAT, going through slots as MODE says. */
static void
seq_start (const struct rk *p, uint8_t left, uint8_t what, uint8_t mode)
{
  seq.rk = p;
  seq.left = left;
  seq.what = what;
  seq.mode = mode;
  ctap_next_ttl = NEXT_TTL;
}

/* Continue the enumeration for (sub)command WHAT.  LEFT is what was
   left before this message.  Returns the next slot, or NULL if the
   enumeration can not continue. */
static const struct rk *
seq_next (uint8_t what, uint8_t left)
{
  const struct rk *p;

  /* Credential management's ends with its token (CTAP 2.1, 6). */
  if (!left || seq.what != what || !ctap_next_ttl
      || (what != CMD_GET_NEXT_ASSERTION && !ctap_token_ttl))
    return NULL;

  p = rk_step (seq.rk, seq.mode & STEP_RPS ? NULL : seq.rk->rp_id_hash,
               seq.mode);
  if (p)
    {
      seq.rk = p;
      seq.left = left - 1;
      /* Another 30 s from this one (CTAP 2.1, 6.3). */
      ctap_next_ttl = NEXT_TTL;
    }

  return p;
}

static uint8_t __attribute__ ((noinline))
get_assertion (const struct req *r, struct cbw *w)
{
  /* {"hmac-secret": h'<IV of protocol 2, 16 bytes><64 bytes>'} */
  uint8_t ext_buf[1 + 12 + 2 + 16 + 64];
  struct cbw ext = { ext_buf, ext_buf + sizeof (ext_buf), 0 };
  const struct rk *rk = NULL;
  const uint8_t *id = NULL;
  uint8_t count = 0;
  uint8_t flags, list_uv, mode, err;

  /* In the order of CTAP 2.1, 6.2.2.  Steps 1 and 2. */
  err = check_pin_proto (r);
  if (err)
    return err;
  /* Step 4: no built-in user verification (a pinUvAuthParam makes "uv"
     false); no "rk" option. */
  if ((r->flags & (F_UV | F_PIN_AUTH)) == F_UV)
    return CTAP2_ERR_INVALID_OPTION;
  /*
   * "up": false asks for an assertion without a touch.  It never yields
   * an hmac-secret output (CTAP 2.1, 12.5): that would hand a secret to
   * any program that can talk to the token.  Discoverable credentials are
   * looked up as with a touch (OpenSSH asks whether a key exists that
   * way).
   */
  if ((r->flags & F_RK_GIVEN) || (!(r->flags & F_UP) && (r->flags & F_HMAC)))
    return CTAP2_ERR_UNSUPPORTED_OPTION;

  /* Step 6 */
  err = check_pin_auth (r, TP_GA, &flags);
  if (err)
    return err;
  /* A pinAuth is a MAC over the clientDataHash only, and its token stays
     valid until it is used with a touch (or expires): anybody who saw a
     request could replay it until then.  Without a touch it therefore
     verifies nobody: no UV flag, no names, no discovery.  It does let a
     credProtect 3 credential in the allowList be found, though: Chromium
     asks that way, with the PIN token and without touch, which of
     several credentials of an account are on this key, before it sends
     the real request with the same pinAuth. */
  list_uv = flags;
  if (!(r->flags & F_UP))
    flags = 0;
  /* Without UV, credentials with credProtect 2 or 3 stay hidden from
     discovery (CTAP 2.1, 6.2.2); decided now, for getNextAssertion too. */
  mode = flags ? 0 : STEP_HIDE;

  if (r->flags & F_LIST)
    {
      err = find_in_list (r, list_uv, &id, &rk);
      if (err)
        return err;
    }
  else if (!st.pin_set || flags)
    /*
     * Discoverable credentials.  Once a PIN is set they are only
     * revealed after it has been entered (and touched, see above):
     * holding the token is then not enough to learn which accounts live
     * on it.
     */
    count = rk_count (r->rp_id_hash, mode, &rk);

  if (!id && !rk)
    return CTAP2_ERR_NO_CREDENTIALS;

  if (r->flags & F_UP)
    {
      err = wait_up ();
      if (err)
        return err;
      /* Used up by the touch, as by makeCredential's (CTAP 2.1, 6.2.2
         step 9.4); a probe without touch does not. */
      token_end ();
      flags |= AD_UP;
    }

  if (r->flags & F_HMAC)
    {
      err = hmac_secret (r, id, rk, flags & AD_UV, &ext);
      if (err)
        return err;
      flags |= AD_ED;
    }

  if (count > 1)
    {
      seq_start (rk, count - 1, CMD_GET_NEXT_ASSERTION, mode);
      seq.flags = flags & ~AD_ED;
      memcpy (seq.cdh, r->cdh, HASH_SIZE);
    }

  return put_assertion (w, r->rp_id_hash, id, r->cdh, rk, flags,
                        ext_buf, ext.p - ext_buf, count);
}

static uint8_t
get_next_assertion (struct cbw *w, uint8_t left)
{
  const struct rk *rk = seq_next (CMD_GET_NEXT_ASSERTION, left);

  if (!rk)
    return CTAP2_ERR_NOT_ALLOWED;

  return put_assertion (w, rk->rp_id_hash, NULL, seq.cdh, rk,
                        seq.flags, seq.cdh, 0, 0);
}

/* ------------------------------------------------------------------ */
/* Credential management                                               */

/* Sub-commands */
#define CM_METADATA     1       /* getCredsMetadata */
#define CM_RP_BEGIN     2       /* enumerateRPsBegin */
#define CM_RP_NEXT      3       /* enumerateRPsGetNextRP */
#define CM_CRED_BEGIN   4       /* enumerateCredentialsBegin */
#define CM_CRED_NEXT    5       /* enumerateCredentialsGetNextCredential */
#define CM_DELETE       6       /* deleteCredential */
#define CM_UPDATE       7       /* updateUserInformation */

/*
 * updateUserInformation (CTAP 2.1, 6.8.6) of the credential in slot P:
 * the user entity U (id, name, displayName; their lengths in UL).  Only
 * the names change; ID, key, credProtect level, hmac-secret outputs and
 * the stamp, i.e. the place in the order of creation, stay.  Out of line:
 * the record is not on the stack of the other subcommands.
 */
static uint8_t __attribute__ ((noinline))
cm_update (const struct rk *p, const uint8_t *const *u, const uint32_t *ul)
{
  struct rk rk;

  if (ul[0] != p->uid_len || memcmp (u[0], p->uid, ul[0]))
    return CTAP1_ERR_INVALID_PARAMETER;

  rk = *p;
  set_names (&rk, u + 1, ul + 1);
  return store_status (rk_update (p, &rk));
}

/*
 * authenticatorCredentialManagement, command CMD: 0x0a (CTAP 2.1, 6.8),
 * authorised by a PIN token (PIN protocol 1 or 2) with the cm permission,
 * or its prototype 0x41 (6.13, advertised with "FIDO_2_1_PRE" and
 * "credentialMgmtPreview"), which also takes getPINToken's tokens (which
 * have no cm, see client_pin ()).  LEFT is what was left of an
 * enumeration before this message.
 */
static uint8_t __attribute__ ((noinline))
cred_mgmt (struct cbor *c, struct cbw *w, uint8_t left, uint8_t cmd)
{
  const uint8_t *params = NULL, *rp_hash = NULL, *cid = NULL, *auth = NULL;
  uint32_t sub = 0, proto = NO_PROTO, params_len = 0, cid_len = 0;
  uint32_t auth_len = 0;
  uint32_t n, m, len;
  const struct rk *p = NULL;
  uint8_t priv[KEY_SIZE];
  uint8_t tag[HASH_SIZE];
  uint8_t pub[64];
  /* updateUserInformation: id, name, displayName; absent ones empty,
     never NULL (an absent id is told by its pointer). */
  const uint8_t *u[3] = { tag, tag, tag };
  uint32_t ul[3] = { 0, 0, 0 };
  uint8_t total = 0;
  uint8_t seen = 0;
  uint8_t err;
  int32_t k;

  TRY (cbor_expect (c, CBOR_MAP, &n));
  while (n--)
    {
      TRY (cbor_int (c, &k));
      /* What the MAC covers and what is acted on must be the same
         parameters: a key may appear only once. */
      if ((uint32_t)k < 8)
        {
          TRY (seen & (1 << k));
          seen |= 1 << k;
        }
      switch (k)
        {
        case 1:
          TRY (cbor_expect (c, CBOR_UINT, &sub));
          break;
        case 2:
          /* The MAC covers the parameters as sent. */
          params = c->p;
          TRY (cbor_expect (c, CBOR_MAP, &m));
          while (m--)
            {
              TRY (cbor_int (c, &k));
              if (k == 1)
                TRY (cbor_str (c, CBOR_BSTR, &rp_hash, &len)
                     || len != HASH_SIZE);
              else if (k == 2)
                TRY (parse_desc (c, &cid, &cid_len));
              else if (k == 3)
                TRY (parse_user (c, u, ul));
              else
                TRY (cbor_skip (c));
            }
          params_len = c->p - params;
          break;
        case 3:
          TRY (cbor_expect (c, CBOR_UINT, &proto));
          break;
        case 4:
          TRY (cbor_str (c, CBOR_BSTR, &auth, &auth_len));
          break;
        default:
          TRY (cbor_skip (c));
        }
    }

  if (sub - 1 > CM_UPDATE - 1)
    return sub ? CTAP2_ERR_INVALID_SUBCOMMAND : CTAP2_ERR_MISSING_PARAMETER;

  if (sub == CM_RP_NEXT || sub == CM_CRED_NEXT)
    {
      /* These carry no pinUvAuthParam: they continue an enumeration
         which a request with one started right before. */
      p = seq_next (sub, left);
      if (!p)
        return CTAP2_ERR_NOT_ALLOWED;
    }
  else
    {
      uint8_t sb = sub;

      /* Every other sub-command needs the PIN, even to count; in the
         order of CTAP 2.1, 6.8.2 to 6.8.6 (CTAP2_ERR_PUAT_REQUIRED is
         CTAP2_ERR_PIN_REQUIRED). */
      if (!auth)
        return CTAP2_ERR_PIN_REQUIRED;
      if ((sub == CM_CRED_BEGIN && !rp_hash) || (sub >= CM_DELETE && !cid)
          || (sub == CM_UPDATE && u[0] == tag))
        return CTAP2_ERR_MISSING_PARAMETER;
      if (!PP_KNOWN (proto))
        return proto == NO_PROTO ? CTAP2_ERR_MISSING_PARAMETER
                                 : CTAP1_ERR_INVALID_PARAMETER;
      /* Without a PIN there is no token: said as CTAP 2.0 did. */
      if (!st.pin_set)
        return CTAP2_ERR_PIN_NOT_SET;
      /* authenticate (pinToken, subCommand || subCommandParams) of the
         protocol, from a token with the cm permission; for the prototype
         getPINToken's do too.  One bound to an RP (6.8): only for that
         RP's credentials, so not for the counts and the list of RPs;
         deleteCredential and updateUserInformation check below. */
      err = token_use (proto, &sb, 1, params, params_len, auth, auth_len,
                       cmd == CMD_CRED_MGMT ? TP_CM : TP_CM | TP_LCM,
                       sub >= CM_DELETE ? tok_rp
                       : sub == CM_CRED_BEGIN ? rp_hash : NULL);
      if (err)
        return err;

      if (sub == CM_METADATA)
        {
          total = rk_count (NULL, 0, &p);
          cbw_head (w, CBOR_MAP, 2);
          cbw_head (w, CBOR_UINT, 1);   /* existingResidentCredentialsCount */
          cbw_head (w, CBOR_UINT, total);
          cbw_head (w, CBOR_UINT, 2);   /* maxPossibleRemaining... */
          cbw_head (w, CBOR_UINT,
                    total < rk_capacity () ? rk_capacity () - total : 0);
          return CTAP2_OK;
        }

      if (sub >= CM_DELETE)
        {
          /* After a collection there is one copy of each credential
             (see rk_gc), and a deletion that a power loss interrupts
             leaves nothing that can not be reclaimed.  An update needs
             the free page that a collection leaves (see rk_update). */
          if (rk_gc () && sub == CM_UPDATE)
            return CTAP1_ERR_OTHER;
          err = CTAP2_ERR_NO_CREDENTIALS;
          if (cid_len == CRED_ID_SIZE)
            while ((p = rk_find (p, NULL)) != NULL)
              if (memcmp (p->nonce, cid + HASH_SIZE, NONCE_SIZE) == 0
                  && (rk_derive (p, priv, tag),
                      !ct_cmp (tag, cid, HASH_SIZE)))
                {
                  if (tok_rp_differs (p->rp_id_hash))
                    return CTAP2_ERR_PIN_AUTH_INVALID;
                  if (sub == CM_UPDATE)
                    return cm_update (p, u, ul);
                  if (rk_remove (p))
                    return CTAP1_ERR_OTHER;
                  err = CTAP2_OK;
                }
          return err;
        }

      total = rk_count (sub == CM_CRED_BEGIN ? rp_hash : NULL,
                        sub == CM_RP_BEGIN ? STEP_RPS : 0, &p);
      if (!total)
        return CTAP2_ERR_NO_CREDENTIALS;
      seq_start (p, total - 1, sub + 1, sub == CM_RP_BEGIN ? STEP_RPS : 0);
    }

  if (sub <= CM_RP_NEXT)
    {
      cbw_head (w, CBOR_MAP, 2 + (total != 0));
      cbw_head (w, CBOR_UINT, 3);       /* rp */
      cbw_head (w, CBOR_MAP, 1);
      cbw_text (w, "id");
      cbw_str (w, CBOR_TSTR, p->rp_id, p->rp_id_len);
      cbw_head (w, CBOR_UINT, 4);       /* rpIDHash */
      cbw_str (w, CBOR_BSTR, p->rp_id_hash, HASH_SIZE);
    }
  else
    {
      /* Only the public key leaves the token. */
      rk_derive (p, priv, tag);
      if (rk_ed25519 (p))
        ed25519_public (priv, pub);
      else if (ecc_compute_public_p256r1 (priv, pub))
        return CTAP1_ERR_OTHER;
      cbw_head (w, CBOR_MAP, 4 + (total != 0));
      cbw_head (w, CBOR_UINT, 6);       /* user */
      put_user (w, p, 1);
      cbw_head (w, CBOR_UINT, 7);       /* credentialID */
      put_cred_desc (w, tag, p->nonce);
      cbw_head (w, CBOR_UINT, 8);       /* publicKey */
      put_cose_key (w, pub, rk_ed25519 (p) ? COSE_EDDSA : COSE_ES256);
    }

  if (total)
    {
      /* totalRPs, totalCredentials */
      cbw_head (w, CBOR_UINT, sub == CM_RP_BEGIN ? 5 : 9);
      cbw_head (w, CBOR_UINT, total);
    }

  if (sub > CM_RP_NEXT)
    {
      cbw_head (w, CBOR_UINT, 10);      /* credProtect */
      cbw_head (w, CBOR_UINT, rk_protect (p));
    }

  return CTAP2_OK;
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
  uint8_t left = seq.left;

  /* Every message ends an enumeration; only the commands which continue
     one get to see LEFT. */
  seq.left = 0;

  if (req_len == 0)
    {
      resp[0] = CTAP1_ERR_INVALID_LENGTH;
      return 1;
    }

  cmd = req[0];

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
      cbw_raw (&w, &info_b, sizeof (info_b));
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
          err = ctap_wait_up (UP_ALERT);
          if (!err)
            {
              store_reset ();
              ctap2_init ();
            }
        }
      break;

    case CMD_GET_NEXT_ASSERTION:
      err = get_next_assertion (&w, left);
      break;

    case CMD_CRED_MGMT:
    case CMD_CRED_MGMT_PRE:
      err = cred_mgmt (&c, &w, left, cmd);
      break;

    case CMD_SELECTION:
      /* CTAP 2.1, 6.9: a touch, nothing else.  A timeout stays
         CTAP2_ERR_USER_ACTION_TIMEOUT here. */
      err = ctap_wait_up (UP_NORMAL);
      break;

    default:
      err = CTAP1_ERR_INVALID_COMMAND;
    }

  if (!err && w.err)
    err = CTAP1_ERR_OTHER;

  resp[0] = err;
  return err ? 1 : (uint32_t)(w.p - resp);
}
