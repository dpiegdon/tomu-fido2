/*
 * ctap2.h - FIDO2 / CTAP2 authenticator commands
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

#ifndef __U2F_CTAP2_H__
#define __U2F_CTAP2_H__

#include <stdint.h>

/* Largest CBOR request we accept (advertised in authenticatorGetInfo). */
#define CTAP2_MAX_MSG_SIZE 1024

/* Status codes */
#define CTAP2_OK                        0x00
#define CTAP1_ERR_INVALID_COMMAND       0x01
#define CTAP1_ERR_INVALID_PARAMETER     0x02
#define CTAP1_ERR_INVALID_LENGTH        0x03
#define CTAP2_ERR_CBOR_UNEXPECTED_TYPE  0x11
#define CTAP2_ERR_MISSING_PARAMETER     0x14
#define CTAP2_ERR_CREDENTIAL_EXCLUDED   0x19
#define CTAP2_ERR_UNSUPPORTED_ALGORITHM 0x26
#define CTAP2_ERR_OPERATION_DENIED      0x27
#define CTAP2_ERR_KEY_STORE_FULL        0x28
#define CTAP2_ERR_UNSUPPORTED_OPTION    0x2b
#define CTAP2_ERR_INVALID_OPTION        0x2c
#define CTAP2_ERR_KEEPALIVE_CANCEL      0x2d
#define CTAP2_ERR_NO_CREDENTIALS        0x2e
#define CTAP2_ERR_USER_ACTION_TIMEOUT   0x2f
#define CTAP2_ERR_NOT_ALLOWED           0x30
#define CTAP2_ERR_PIN_INVALID           0x31
#define CTAP2_ERR_PIN_BLOCKED           0x32
#define CTAP2_ERR_PIN_AUTH_INVALID      0x33
#define CTAP2_ERR_PIN_AUTH_BLOCKED      0x34
#define CTAP2_ERR_PIN_NOT_SET           0x35
#define CTAP2_ERR_PIN_REQUIRED          0x36
#define CTAP2_ERR_PIN_POLICY_VIOLATION  0x37
#define CTAP2_ERR_INVALID_SUBCOMMAND    0x3e
#define CTAP2_ERR_UNAUTHORIZED_PERMISSION 0x40
#define CTAP1_ERR_OTHER                 0x7f

void ctap2_init (void);

#ifdef HOST_BUILD
/* Tests only: the shared secret of PIN protocol P (1 or 2) for the ECDH
   x coordinate Z, HMAC key || AES key (64 bytes) to OUT. */
void ctap2_test_kdf (uint32_t p, const uint8_t *z, uint8_t *out);
#endif

/*
 * Process one CTAPHID_CBOR message.  REQ is the command byte followed by
 * the CBOR parameters.  The response (status byte followed by CBOR) is
 * written to RESP; its length is returned.  REQ and RESP must not overlap.
 */
uint32_t ctap2_process (const uint8_t *req, uint32_t req_len,
                        uint8_t *resp, uint32_t resp_max);

/*
 * Provided by the transport: block until the user touches the device,
 * sending keepalives meanwhile.  Only a touch made after this call counts.
 * ALERT (UP_ALERT) asks for the touch with both LEDs, for the requests
 * which wipe the key or set its first PIN; otherwise (UP_NORMAL) green.
 * The LEDs are back to the normal pattern when it returns.  Returns
 * CTAP2_OK, CTAP2_ERR_KEEPALIVE_CANCEL or CTAP2_ERR_USER_ACTION_TIMEOUT
 * (which makeCredential and getAssertion answer as
 * CTAP2_ERR_OPERATION_DENIED, as CTAP 2.1 has it).
 */
#define UP_NORMAL       0
#define UP_ALERT        1
uint8_t ctap_wait_up (uint8_t alert);

/* Non-zero while authenticatorReset is permitted (shortly after power
   up).  Cleared by the main thread. */
extern uint8_t ctap_reset_allowed;

/*
 * Lifetime of the state of an enumeration (authenticatorGetNextAssertion,
 * the GetNext sub-commands of credential management) in half seconds,
 * counted down by the main thread.  The transport also clears it when it
 * dispatches anything but a CBOR message on the same channel.  That keeps
 * well-behaved clients apart; it is no protection against a hostile one,
 * which can simply use the other channel's ID.
 */
extern uint8_t ctap_next_ttl;

/*
 * What is left of the PIN token's life in half seconds, counted down by
 * the main thread; the token is valid while it is not 0.  The CTAP2 code
 * sets it when it hands out a token (30 s for the first use), extends it
 * at the first use (to 10 min from the token's start) and clears it
 * when the token dies.
 */
extern uint16_t ctap_token_ttl;

#endif
