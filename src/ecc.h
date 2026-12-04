
int ecdsa_sign_p256r1 (const uint8_t *hash, uint8_t *output,
           const uint8_t *key_data);
int ecc_compute_public_p256r1 (const uint8_t *key_data, uint8_t *public);
int ecc_check_secret_p256r1 (const uint8_t *d0, uint8_t *d1);
int ecdh_decrypt_p256r1 (const uint8_t *input, uint8_t *output,
       const uint8_t *key_data);

/* Ed25519 (RFC 8032) with the 32-byte private key SEED: the 32-byte
   public key, and the 64-byte signature of the message M1 || M2 (M2 may
   be NULL if L2 is 0).  PUB is the public key of SEED, or NULL to have it
   computed: a wrong one would give the key away. */
void ed25519_public (const uint8_t *seed, uint8_t *pub);
void ed25519_sign (const uint8_t *seed, const uint8_t *pub,
                   const uint8_t *m1, uint32_t l1,
                   const uint8_t *m2, uint32_t l2, uint8_t *sig);
