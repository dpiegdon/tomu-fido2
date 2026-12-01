#ifndef __U2F_AES_H__
#define __U2F_AES_H__

#include <stdint.h>

/* AES-256-CBC with an all-zero IV, in place.  LEN must be a multiple
   of 16.  KEY is 32 bytes. */
void aes256_cbc (const uint8_t *key, uint8_t *data, unsigned len,
                 int decrypt);

#endif
