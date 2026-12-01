#ifndef __U2F_U2F_APDU_H__

#define __U2F_U2F_APDU_H__

#include <stdint.h>

/* Minimum size of the response buffer handed to u2f_apdu_command_do
   (largest response: register, 205 bytes + the attestation certificate,
   540 with a 335-byte certificate).  Checked at compile time against the
   actual certificate size.  The largest CTAP2 response is ~470 bytes. */
#define U2F_APDU_RESP_MIN 576

/*
 * Process the U2F APDU at APDU (LEN bytes, extended length encoding) and
 * write the response including SW1 SW2 to RESP (RESP_MAX bytes, which
 * must not overlap APDU).  Its length is stored in *RESP_LEN.
 */
int
u2f_apdu_command_do (const uint8_t *apdu, uint32_t len,
                     uint8_t *resp, uint32_t resp_max, uint32_t *resp_len);

/* The host has stopped polling: forget a pending request for a touch. */
void
u2f_disarm (void);

#endif
