/*
 * u2f-apdu.c - U2F apdu commands
 *
 * Copyright (C) 2017 Sergei Glushchenko
 * Author: Sergei Glushchenko <gl.sergei@gmail.com>
 *
 * Modified 2026 for tomu-fido2 by David Piegdon <dgit@piegdon.de>:
 * storage and key handles moved to store.c, touch handling, only
 * ES256 credentials which need no user verification.
 *
 * This file is a part of U2F firmware for STM32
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
 * As additional permission under GNU GPL version 3 section 7, you may
 * distribute non-source form of the Program without the copy of the
 * GNU GPL normally required by section 4, provided you inform the
 * recipients of GNU GPL by a written offer.
 *
 */

#include <stdint.h>
#include <string.h>
#include "sha256.h"
#include "ecc.h"
#include "csn.h"
#include "store.h"
#include "u2f-apdu.h"

#define CLA(apdu)  ((apdu)[0])
#define INS(apdu)  ((apdu)[1])
#define P1(apdu)   ((apdu)[2])
#define P2(apdu)   ((apdu)[3])
#define LC(apdu)   (((apdu)[4] << 16) | ((apdu)[5] << 8) | (apdu)[6])
#define DATA(apdu) ((apdu) + 7)


// General constants

#define U2F_EC_KEY_SIZE         32      // EC key size in bytes
#define U2F_KH_SIZE             CRED_ID_SIZE // size of key handle
#define U2F_PRIV_K_SIZE         KEY_SIZE // size of private key
#define U2F_MAX_EC_SIG_SIZE     72      // Max size of DER coded EC signature
#define U2F_CTR_SIZE            4       // Size of counter field
#define U2F_APPID_SIZE          32      // Size of application id
#define U2F_CHAL_SIZE           32      // Size of challenge

// EC (uncompressed) point

#define U2F_POINT_UNCOMPRESSED  0x04    // Uncompressed point format

typedef struct {
    uint8_t pointFormat;                // Point type
    uint8_t x[U2F_EC_KEY_SIZE];         // X-value
    uint8_t y[U2F_EC_KEY_SIZE];         // Y-value
} U2F_EC_POINT;

// U2F native commands

#define U2F_REGISTER            0x01    // Registration command
#define U2F_AUTHENTICATE        0x02    // Authenticate/sign command
#define U2F_VERSION             0x03    // Read version string command

// U2F_CMD_REGISTER command defines

#define U2F_REGISTER_ID         0x05    // Version 2 registration identifier

#include "cert/certificates.c"

typedef struct {
    uint8_t chal[U2F_CHAL_SIZE];        // Challenge
    uint8_t appId[U2F_APPID_SIZE];      // Application id
} __attribute__ ((packed)) U2F_REGISTER_REQ;

typedef struct {
    uint8_t registerId;                 // Registration identifier (U2F_REGISTER_ID_V2)
    U2F_EC_POINT pubKey;                // Generated public key
    uint8_t keyHandleLen;               // Length of key handle
    uint8_t keyHandle[U2F_KH_SIZE];     // Key handle
    uint8_t attCert[ATTESTATION_DER_LEN]; // Attestation certificate
    uint8_t sig[U2F_MAX_EC_SIG_SIZE];   // Registration signature
    uint8_t pad[2];                     // For SW1 and SW2
} __attribute__ ((packed)) U2F_REGISTER_RESP;

/* The transport's response buffer must hold the largest response. */
_Static_assert (sizeof (U2F_REGISTER_RESP) <= U2F_APDU_RESP_MIN,
                "U2F register response does not fit the response buffer");

// U2F_CMD_AUTHENTICATE command defines

// Authentication control byte

#define U2F_AUTH_ENFORCE        0x03    // Enforce user presence and sign
#define U2F_AUTH_CHECK_ONLY     0x07    // Check only
#define U2F_AUTH_FLAG_TUP       0x01    // Test of user presence set

typedef struct {
    uint8_t chal[U2F_CHAL_SIZE];        // Challenge
    uint8_t appId[U2F_APPID_SIZE];      // Application id
    uint8_t keyHandleLen;               // Length of key handle
    uint8_t keyHandle[U2F_KH_SIZE];     // Key handle
} __attribute__ ((packed)) U2F_AUTHENTICATE_REQ;

typedef struct {
    uint8_t flags;                      // U2F_AUTH_FLAG_ values
    uint8_t ctr[U2F_CTR_SIZE];          // Counter field (big-endian)
    uint8_t sig[U2F_MAX_EC_SIG_SIZE];   // Signature
    uint8_t pad[2];                     // For SW1 and SW2
} __attribute__ ((packed)) U2F_AUTHENTICATE_RESP;

// Command status responses

#define U2F_SW_NO_ERROR                 0x9000 // SW_NO_ERROR
#define U2F_SW_WRONG_DATA               0x6A80 // SW_WRONG_DATA
#define U2F_SW_CONDITIONS_NOT_SATISFIED 0x6985 // SW_CONDITIONS_NOT_SATISFIED
#define U2F_SW_COMMAND_NOT_ALLOWED      0x6986 // SW_COMMAND_NOT_ALLOWED
#define U2F_SW_INS_NOT_SUPPORTED        0x6D00 // SW_INS_NOT_SUPPORTED
#define U2F_SW_WRONG_LENGTH             0x6700 // SW_INS_WRONG_LENGTH
#define U2F_SW_BAD_CLA                  0x6E00 // SW_BAD_CLA

/*
 * Key handles are credential IDs as made by store.c (tag || nonce), so
 * U2F registrations also work as CTAP2 credentials and vice versa.
 */

static void
register_req_hash (const U2F_REGISTER_REQ *req, const U2F_REGISTER_RESP *resp,
                   uint8_t *hash)
{
  sha256_context ctx;
  uint8_t reserved = 0;

  sha256_start (&ctx);
  sha256_update (&ctx, &reserved, 1);
  sha256_update (&ctx, req->appId, U2F_APPID_SIZE);
  sha256_update (&ctx, req->chal, U2F_CHAL_SIZE);
  sha256_update (&ctx, resp->keyHandle, resp->keyHandleLen);
  sha256_update (&ctx, (const uint8_t *) &resp->pubKey, sizeof (resp->pubKey));
  sha256_finish (&ctx, hash);
}

static int
u2f_register (const U2F_REGISTER_REQ *req, U2F_REGISTER_RESP *resp)
{
  uint8_t private[U2F_PRIV_K_SIZE];
  uint8_t hash[HASH_SIZE];
  int sig_len;

  if (cred_new (req->appId, CRED_PLAIN, resp->keyHandle, private)
      || ecc_compute_public_p256r1 (private, resp->pubKey.x))
    sig_len = -1;
  else
    {
      resp->registerId = U2F_REGISTER_ID;
      resp->pubKey.pointFormat = U2F_POINT_UNCOMPRESSED;
      resp->keyHandleLen = U2F_KH_SIZE;
      memcpy (resp->attCert, attestation_der, ATTESTATION_DER_LEN);

      register_req_hash (req, resp, hash);
      sig_len = sign_der (attestation_key, hash, resp->sig);
    }

  memset (private, 0, sizeof (private));

  if (sig_len < 0)
    return -1;

  return 1                        // Registration identifier (U2F_REGISTER_ID_V2)
         + sizeof (U2F_EC_POINT)  // Generated public key
         + 1                      // Length of key handle
         + U2F_KH_SIZE            // Key handle
         + ATTESTATION_DER_LEN    // Attestation certificate
         + sig_len;               // Registration signature
}

static void
auth_req_hash (const U2F_AUTHENTICATE_REQ *req,
               const U2F_AUTHENTICATE_RESP *resp, uint8_t *hash)
{
  sha256_context ctx;

  sha256_start (&ctx);
  sha256_update (&ctx, req->appId, U2F_APPID_SIZE);
  sha256_update (&ctx, &resp->flags, 1);
  sha256_update (&ctx, resp->ctr, U2F_CTR_SIZE);
  sha256_update (&ctx, req->chal, U2F_CHAL_SIZE);
  sha256_finish (&ctx, hash);
}

/*
 * U2F has no way to wait: the host polls until the user has touched the
 * device.  Only a touch made after a refused request counts, and only
 * while the host keeps polling, so that a stray touch is not picked up by
 * whatever asks next.
 */
static uint8_t touch_armed;

static int
u2f_touched (void)
{
  if (touch_armed && user_presence_get ())
    {
      touch_armed = 0;
      user_presence_reset ();
      return 1;
    }

  if (!touch_armed)
    {
      touch_armed = 1;
      user_presence_reset ();
    }

  return 0;
}

/* Called when the host has been quiet for a while: whatever request armed
   the touch has been given up, a later touch does not belong to it. */
void
u2f_disarm (void)
{
  touch_armed = 0;
}

/* Sign an assertion with PRIVATE (already recovered from the key
   handle).  The counter is incremented and saved before it is signed. */
static int
u2f_authenticate (const U2F_AUTHENTICATE_REQ *req,
                  U2F_AUTHENTICATE_RESP *resp, const uint8_t *private)
{
  uint8_t hash[HASH_SIZE];
  uint32_t ctr;
  int sig_len;

  if (ctr_next ())
    return -1;
  ctr = sign_ctr;

  resp->flags = U2F_AUTH_FLAG_TUP;
  resp->ctr[0] = ctr >> 24 & 0xff;
  resp->ctr[1] = ctr >> 16 & 0xff;
  resp->ctr[2] = ctr >>  8 & 0xff;
  resp->ctr[3] = ctr       & 0xff;

  auth_req_hash (req, resp, hash);

  sig_len = sign_der (private, hash, resp->sig);
  if (sig_len < 0)
    return -1;

  return 1                        // U2F_AUTH_FLAG_ values
         + U2F_CTR_SIZE           // Counter field (big-endian)
         + sig_len;               // Signature
}

static uint32_t
append_sw (uint8_t *msg, uint32_t len, uint16_t sw)
{
  msg[len++] = (sw >> 8) & 0xff;
  msg[len++] = sw & 0xff;
  return len;
}

/* Returns the status word, the response body length in *BODY_LEN. */
static uint16_t
u2f_apdu_dispatch (const uint8_t *apdu, uint32_t len,
                   uint8_t *resp, uint32_t resp_max, uint32_t *body_len)
{
  uint8_t private[U2F_PRIV_K_SIZE];
  uint32_t Lc;
  int ret;

  *body_len = 0;

  if (len < 7)
    return U2F_SW_WRONG_LENGTH;

  if (CLA (apdu) != 0)
    return U2F_SW_BAD_CLA;

  Lc = LC (apdu);

  if (Lc + 7 > len)
    return U2F_SW_WRONG_LENGTH;

  switch (INS (apdu))
    {
    case U2F_REGISTER:
      if (Lc != sizeof (U2F_REGISTER_REQ))
        return U2F_SW_WRONG_LENGTH;
      if (resp_max < sizeof (U2F_REGISTER_RESP))
        return U2F_SW_WRONG_DATA;
      if (!u2f_touched ())
        return U2F_SW_CONDITIONS_NOT_SATISFIED;
      ret = u2f_register ((const U2F_REGISTER_REQ *) DATA (apdu),
                          (U2F_REGISTER_RESP *) resp);
      if (ret < 0)
        return U2F_SW_WRONG_DATA;
      user_presence_reset ();
      *body_len = ret;
      return U2F_SW_NO_ERROR;

    case U2F_AUTHENTICATE:
      {
        const U2F_AUTHENTICATE_REQ *req
          = (const U2F_AUTHENTICATE_REQ *) DATA (apdu);

        if (Lc < 2 * 32 + 1 || Lc != 2 * 32 + 1 + (uint32_t) req->keyHandleLen)
          return U2F_SW_WRONG_LENGTH;
        if (resp_max < sizeof (U2F_AUTHENTICATE_RESP))
          return U2F_SW_WRONG_DATA;
        /* Key handles of other authenticators, deleted passkeys,
           credentials which need user verification (credProtect 3) and
           Ed25519 credentials (cred_check () adds CRED_ED25519 to the
           level): wrong data. */
        ret = req->keyHandleLen != CRED_ID_SIZE ? -1
              : cred_check (req->appId, req->keyHandle, private, NULL);
        if (ret != 1 && ret != 2)
          ret = U2F_SW_WRONG_DATA;
        else if (P1 (apdu) == U2F_AUTH_CHECK_ONLY || !u2f_touched ())
          ret = U2F_SW_CONDITIONS_NOT_SATISFIED;
        else
          {
            ret = u2f_authenticate (req, (U2F_AUTHENTICATE_RESP *) resp,
                                    private);
            if (ret < 0)
              ret = U2F_SW_WRONG_DATA;
            else
              {
                user_presence_reset ();
                *body_len = ret;
                ret = U2F_SW_NO_ERROR;
              }
          }
        memset (private, 0, sizeof (private));
        return ret;
      }

    case U2F_VERSION:
      if (Lc > 0)
        return U2F_SW_WRONG_LENGTH;
      memcpy (resp, "U2F_V2", 6);
      *body_len = 6;
      return U2F_SW_NO_ERROR;

    default:
      return U2F_SW_INS_NOT_SUPPORTED;
    }
}

int
u2f_apdu_command_do (const uint8_t *apdu, uint32_t len,
                     uint8_t *resp, uint32_t resp_max, uint32_t *resp_len)
{
  uint32_t body_len;
  uint16_t sw;

  sw = u2f_apdu_dispatch (apdu, len, resp, resp_max, &body_len);
  /* Errors carry no body.  resp_max >= 2 is assumed. */
  *resp_len = append_sw (resp, sw == U2F_SW_NO_ERROR ? body_len : 0, sw);

  return 0;
}
