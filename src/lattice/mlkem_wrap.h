/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Internal wrapper interface to vendored mlkem-native primitives.
 * All polynomial pointers passed to these functions must be 32-byte
 * aligned.
 */

#ifndef TDEC_LATTICE_MLKEM_WRAP_H
#define TDEC_LATTICE_MLKEM_WRAP_H

#include "lattice.h"

const char *lat_wrap_backend_name(void);

int lat_wrap_check_pk(lat_paramset_t ps, const uint8_t *ek);

void lat_wrap_gen_matrix_t(lat_paramset_t ps, int16_t *a_hat_t,
                           const uint8_t rho[LAT_SYMBYTES]);

void lat_wrap_polyvec_frombytes(lat_paramset_t ps, int16_t *out,
                                const uint8_t *in);

void lat_wrap_polyvec_decompress_du(lat_paramset_t ps, int16_t *u,
                                    const uint8_t *c1);

void lat_wrap_poly_decompress_dv(lat_paramset_t ps, int16_t v[LAT_N],
                                 const uint8_t *c2);

void lat_wrap_polyvec_compress_du(lat_paramset_t ps, uint8_t *c1,
                                  const int16_t *u);

void lat_wrap_poly_compress_dv(lat_paramset_t ps, uint8_t *c2,
                               const int16_t v[LAT_N]);

void lat_wrap_poly_tomsg(uint8_t msg[LAT_MSG_BYTES],
                         const int16_t w[LAT_N]);

void lat_wrap_polyvec_ntt(lat_paramset_t ps, int16_t *r);

void lat_wrap_polyvec_invntt_tomont(lat_paramset_t ps, int16_t *r);

void lat_wrap_poly_invntt_tomont(int16_t r[LAT_N]);

void lat_wrap_polyvec_mulcache_compute(lat_paramset_t ps, int16_t *cache,
                                       const int16_t *a);

void lat_wrap_polyvec_basemul_acc(lat_paramset_t ps, int16_t r[LAT_N],
                                  const int16_t *a, const int16_t *b,
                                  const int16_t *b_cache);

void lat_wrap_poly_sub(int16_t r[LAT_N], const int16_t b[LAT_N]);

void lat_wrap_poly_reduce(int16_t r[LAT_N]);

void lat_wrap_polyvec_reduce(lat_paramset_t ps, int16_t *r);

#endif /* TDEC_LATTICE_MLKEM_WRAP_H */
