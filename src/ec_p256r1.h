int compute_kP_p256r1 (ac *X, const bn256 *K, const ac *P);
int compute_kG_p256r1 (ac *X, const bn256 *K);
void ecdsa_p256r1 (bn256 *r, bn256 *s, const bn256 *z, const bn256 *d);
int check_secret_p256r1 (const bn256 *q, bn256 *d1);

/*
 * Called every few steps of a scalar multiplication, which takes from
 * half a second (compute_kG) to more than two (compute_kP) on a
 * Cortex-M0+: the transport tells the host that the device is alive.
 * Always at the same steps, whatever the scalar.
 */
void ec_progress (void);
