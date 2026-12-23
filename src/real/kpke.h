/* SPDX-License-Identifier: Apache-2.0 */
/* Canonical mod-q K-PKE linear algebra for the binding predicate. */

#ifndef TDEC_KPKE_H
#define TDEC_KPKE_H

#include <stdint.h>

#define KP_MAX_K 4U

typedef struct {
    unsigned k;
    /* A_hat[i][j] = SampleNTT(rho || j || i). */
    uint16_t a_hat[KP_MAX_K][KP_MAX_K][256];
    uint16_t t_hat[KP_MAX_K][256];
    /* t = NTT^-1(t_hat), normal domain. */
    uint16_t t[KP_MAX_K][256];
} kp_key;

/* Forward and inverse NTT of FIPS 203 on canonical coefficients. */
void kp_ntt(uint16_t f[256]);
void kp_invntt(uint16_t f[256]);

/* Decodes t_hat and expands A_hat from ek (384 k + 32 bytes). 0 or -1. */
int kp_init(kp_key *key, unsigned k, const uint8_t *ek);

/* out = -NTT^-1(A_hat o NTT(x)) for a normal-domain vector x of k
 * polynomials: the linear part of e = t - A s. */
void kp_lin_e(const kp_key *key, const uint16_t *x, uint16_t *out);

#endif
