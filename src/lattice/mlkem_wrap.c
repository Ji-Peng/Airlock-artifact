/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Small wrapper translation unit forwarding to vendored mlkem-native
 * internal symbols across all three FIPS 203 parameter sets
 * (512/768/1024).
 */

#include "mlkem_wrap.h"

#include <stddef.h>
#include <stdint.h>

/* Public multi-level headers for mlkem{512,768,1024}_check_pk. */
/* clang-format off */
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

/*
 * Include mlkem-native internal headers for 512 (with shared symbols),
 * then re-include the level-specific headers for 768 and 1024.
 */
#define MLK_CONFIG_PARAMETER_SET 512
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#include "src/common.h"
#include "src/poly.h"
#include "src/compress.h"
#include "src/poly_k.h"
#include "src/indcpa.h"
/* clang-format on */

_Static_assert(sizeof(mlk_poly) == LAT_N * sizeof(int16_t),
               "mlk_poly size mismatch");
_Static_assert(sizeof(mlk_poly_mulcache) == (LAT_N / 2U) * sizeof(int16_t),
               "mlk_poly_mulcache size mismatch");
_Static_assert(sizeof(mlk_polyvec512) == 2U * sizeof(mlk_poly),
               "mlk_polyvec512 size mismatch");
_Static_assert(sizeof(mlk_polymat512) == 4U * sizeof(mlk_poly),
               "mlk_polymat512 size mismatch");

/* Save shared polynomial/compress symbols before undefining level macros.
 */
static void wrap_poly_invntt_tomont(int16_t r[LAT_N])
{
    mlk_poly_invntt_tomont((mlk_poly *)r);
}

static void wrap_poly_sub(int16_t r[LAT_N], const int16_t b[LAT_N])
{
    mlk_poly_sub((mlk_poly *)r, (const mlk_poly *)b);
}

static void wrap_poly_reduce(int16_t r[LAT_N])
{
    mlk_poly_reduce((mlk_poly *)r);
}

static void wrap_poly_decompress_d4(int16_t r[LAT_N], const uint8_t *in)
{
    mlk_poly_decompress_d4((mlk_poly *)r, in);
}

static void wrap_poly_decompress_d5(int16_t r[LAT_N], const uint8_t *in)
{
    mlk_poly_decompress_d5((mlk_poly *)r, in);
}

static void wrap_poly_compress_d4(uint8_t *out, const int16_t a[LAT_N])
{
    mlk_poly_compress_d4(out, (const mlk_poly *)a);
}

static void wrap_poly_compress_d5(uint8_t *out, const int16_t a[LAT_N])
{
    mlk_poly_compress_d5(out, (const mlk_poly *)a);
}

static void wrap_poly_tomsg(uint8_t msg[LAT_MSG_BYTES],
                            const int16_t w[LAT_N])
{
    mlk_poly_tomsg(msg, (const mlk_poly *)w);
}

/* 512 level-specific forwarders. */
static void wrap512_gen_matrix_t(int16_t *a,
                                 const uint8_t rho[LAT_SYMBYTES])
{
    mlk_gen_matrix((mlk_polymat512 *)a, rho, 1);
}

static void wrap512_polyvec_frombytes(int16_t *out, const uint8_t *in)
{
    mlk_polyvec_frombytes((mlk_polyvec512 *)out, in);
}

static void wrap512_polyvec_decompress_du(int16_t *u, const uint8_t *c1)
{
    mlk_polyvec_decompress_du((mlk_polyvec512 *)u, c1);
}

static void wrap512_polyvec_compress_du(uint8_t *c1, const int16_t *u)
{
    mlk_polyvec_compress_du(c1, (const mlk_polyvec512 *)u);
}

static void wrap512_polyvec_ntt(int16_t *r)
{
    mlk_polyvec_ntt((mlk_polyvec512 *)r);
}

static void wrap512_polyvec_invntt_tomont(int16_t *r)
{
    mlk_polyvec_invntt_tomont((mlk_polyvec512 *)r);
}

static void wrap512_polyvec_mulcache_compute(int16_t *cache,
                                             const int16_t *a)
{
    mlk_polyvec_mulcache_compute((mlk_polyvec_mulcache512 *)cache,
                                 (const mlk_polyvec512 *)a);
}

static void wrap512_polyvec_basemul_acc(int16_t r[LAT_N], const int16_t *a,
                                        const int16_t *b,
                                        const int16_t *b_cache)
{
    mlk_polyvec_basemul_acc_montgomery_cached(
        (mlk_poly *)r, (const mlk_polyvec512 *)a,
        (const mlk_polyvec512 *)b,
        (const mlk_polyvec_mulcache512 *)b_cache);
}

static void wrap512_polyvec_reduce(int16_t *r)
{
    mlk_polyvec_reduce((mlk_polyvec512 *)r);
}

/* Undefine parameter-set-specific macros before including 768. */
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED
#undef MLK_PARAMS_H
#undef MLKEM_K
#undef MLKEM_N
#undef MLKEM_Q
#undef MLKEM_Q_HALF
#undef MLKEM_UINT12_LIMIT
#undef MLKEM_SYMBYTES
#undef MLKEM_SSBYTES
#undef MLKEM_POLYBYTES
#undef MLKEM_POLYVECBYTES
#undef MLKEM_ETA1
#undef MLKEM_ETA2
#undef MLKEM_DU
#undef MLKEM_DV
#undef MLKEM_POLYCOMPRESSEDBYTES_D4
#undef MLKEM_POLYCOMPRESSEDBYTES_D5
#undef MLKEM_POLYCOMPRESSEDBYTES_D10
#undef MLKEM_POLYCOMPRESSEDBYTES_D11
#undef MLKEM_POLYCOMPRESSEDBYTES_DU
#undef MLKEM_POLYCOMPRESSEDBYTES_DV
#undef MLKEM_POLYVECCOMPRESSEDBYTES_DU
#undef MLKEM_INDCPA_MSGBYTES
#undef MLKEM_INDCPA_PUBLICKEYBYTES
#undef MLKEM_INDCPA_SECRETKEYBYTES
#undef MLKEM_INDCPA_BYTES
#undef MLKEM_INDCCA_PUBLICKEYBYTES
#undef MLKEM_INDCCA_SECRETKEYBYTES
#undef MLKEM_INDCCA_CIPHERTEXTBYTES
#undef MLK_POLY_K_H
#undef mlk_polyvec
#undef mlk_polymat
#undef mlk_polyvec_mulcache
#undef mlk_poly_compress_du
#undef mlk_poly_decompress_du
#undef mlk_poly_compress_dv
#undef mlk_poly_decompress_dv
#undef mlk_polyvec_compress_du
#undef mlk_polyvec_decompress_du
#undef mlk_polyvec_tobytes
#undef mlk_polyvec_frombytes
#undef mlk_polyvec_ntt
#undef mlk_polyvec_invntt_tomont
#undef mlk_polyvec_basemul_acc_montgomery_cached
#undef mlk_polyvec_mulcache_compute
#undef mlk_polyvec_reduce
#undef mlk_polyvec_add
#undef mlk_polyvec_tomont
#undef mlk_poly_getnoise_eta1_4x
#undef mlk_poly_getnoise_eta2_4x
#undef mlk_poly_getnoise_eta2
#undef mlk_poly_getnoise_eta1122_4x
#undef MLK_INDCPA_H
#undef mlk_gen_matrix
#undef mlk_indcpa_keypair_derand
#undef mlk_indcpa_enc
#undef mlk_indcpa_dec

/* 768 level-specific declarations and forwarders. */
/* clang-format off */
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#include "src/params.h"
#include "src/poly_k.h"
#include "src/indcpa.h"
/* clang-format on */

_Static_assert(sizeof(mlk_polyvec768) == 3U * sizeof(mlk_poly),
               "mlk_polyvec768 size mismatch");
_Static_assert(sizeof(mlk_polymat768) == 9U * sizeof(mlk_poly),
               "mlk_polymat768 size mismatch");

static void wrap768_gen_matrix_t(int16_t *a,
                                 const uint8_t rho[LAT_SYMBYTES])
{
    mlk_gen_matrix((mlk_polymat768 *)a, rho, 1);
}

static void wrap768_polyvec_frombytes(int16_t *out, const uint8_t *in)
{
    mlk_polyvec_frombytes((mlk_polyvec768 *)out, in);
}

static void wrap768_polyvec_decompress_du(int16_t *u, const uint8_t *c1)
{
    mlk_polyvec_decompress_du((mlk_polyvec768 *)u, c1);
}

static void wrap768_polyvec_compress_du(uint8_t *c1, const int16_t *u)
{
    mlk_polyvec_compress_du(c1, (const mlk_polyvec768 *)u);
}

static void wrap768_polyvec_ntt(int16_t *r)
{
    mlk_polyvec_ntt((mlk_polyvec768 *)r);
}

static void wrap768_polyvec_invntt_tomont(int16_t *r)
{
    mlk_polyvec_invntt_tomont((mlk_polyvec768 *)r);
}

static void wrap768_polyvec_mulcache_compute(int16_t *cache,
                                             const int16_t *a)
{
    mlk_polyvec_mulcache_compute((mlk_polyvec_mulcache768 *)cache,
                                 (const mlk_polyvec768 *)a);
}

static void wrap768_polyvec_basemul_acc(int16_t r[LAT_N], const int16_t *a,
                                        const int16_t *b,
                                        const int16_t *b_cache)
{
    mlk_polyvec_basemul_acc_montgomery_cached(
        (mlk_poly *)r, (const mlk_polyvec768 *)a,
        (const mlk_polyvec768 *)b,
        (const mlk_polyvec_mulcache768 *)b_cache);
}

static void wrap768_polyvec_reduce(int16_t *r)
{
    mlk_polyvec_reduce((mlk_polyvec768 *)r);
}

/* Undefine parameter-set-specific macros before including 1024. */
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_NO_SHARED
#undef MLK_PARAMS_H
#undef MLKEM_K
#undef MLKEM_N
#undef MLKEM_Q
#undef MLKEM_Q_HALF
#undef MLKEM_UINT12_LIMIT
#undef MLKEM_SYMBYTES
#undef MLKEM_SSBYTES
#undef MLKEM_POLYBYTES
#undef MLKEM_POLYVECBYTES
#undef MLKEM_ETA1
#undef MLKEM_ETA2
#undef MLKEM_DU
#undef MLKEM_DV
#undef MLKEM_POLYCOMPRESSEDBYTES_D4
#undef MLKEM_POLYCOMPRESSEDBYTES_D5
#undef MLKEM_POLYCOMPRESSEDBYTES_D10
#undef MLKEM_POLYCOMPRESSEDBYTES_D11
#undef MLKEM_POLYCOMPRESSEDBYTES_DU
#undef MLKEM_POLYCOMPRESSEDBYTES_DV
#undef MLKEM_POLYVECCOMPRESSEDBYTES_DU
#undef MLKEM_INDCPA_MSGBYTES
#undef MLKEM_INDCPA_PUBLICKEYBYTES
#undef MLKEM_INDCPA_SECRETKEYBYTES
#undef MLKEM_INDCPA_BYTES
#undef MLKEM_INDCCA_PUBLICKEYBYTES
#undef MLKEM_INDCCA_SECRETKEYBYTES
#undef MLKEM_INDCCA_CIPHERTEXTBYTES
#undef MLK_POLY_K_H
#undef mlk_polyvec
#undef mlk_polymat
#undef mlk_polyvec_mulcache
#undef mlk_poly_compress_du
#undef mlk_poly_decompress_du
#undef mlk_poly_compress_dv
#undef mlk_poly_decompress_dv
#undef mlk_polyvec_compress_du
#undef mlk_polyvec_decompress_du
#undef mlk_polyvec_tobytes
#undef mlk_polyvec_frombytes
#undef mlk_polyvec_ntt
#undef mlk_polyvec_invntt_tomont
#undef mlk_polyvec_basemul_acc_montgomery_cached
#undef mlk_polyvec_mulcache_compute
#undef mlk_polyvec_reduce
#undef mlk_polyvec_add
#undef mlk_polyvec_tomont
#undef mlk_poly_getnoise_eta1_4x
#undef mlk_poly_getnoise_eta2_4x
#undef mlk_poly_getnoise_eta2
#undef mlk_poly_getnoise_eta1122_4x
#undef MLK_INDCPA_H
#undef mlk_gen_matrix
#undef mlk_indcpa_keypair_derand
#undef mlk_indcpa_enc
#undef mlk_indcpa_dec

/* 1024 level-specific declarations and forwarders. */
/* clang-format off */
#define MLK_CONFIG_PARAMETER_SET 1024
#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#include "src/params.h"
#include "src/poly_k.h"
#include "src/indcpa.h"
/* clang-format on */

_Static_assert(sizeof(mlk_polyvec1024) == 4U * sizeof(mlk_poly),
               "mlk_polyvec1024 size mismatch");
_Static_assert(sizeof(mlk_polymat1024) == 16U * sizeof(mlk_poly),
               "mlk_polymat1024 size mismatch");

static void wrap1024_gen_matrix_t(int16_t *a,
                                  const uint8_t rho[LAT_SYMBYTES])
{
    mlk_gen_matrix((mlk_polymat1024 *)a, rho, 1);
}

static void wrap1024_polyvec_frombytes(int16_t *out, const uint8_t *in)
{
    mlk_polyvec_frombytes((mlk_polyvec1024 *)out, in);
}

static void wrap1024_polyvec_decompress_du(int16_t *u, const uint8_t *c1)
{
    mlk_polyvec_decompress_du((mlk_polyvec1024 *)u, c1);
}

static void wrap1024_polyvec_compress_du(uint8_t *c1, const int16_t *u)
{
    mlk_polyvec_compress_du(c1, (const mlk_polyvec1024 *)u);
}

static void wrap1024_polyvec_ntt(int16_t *r)
{
    mlk_polyvec_ntt((mlk_polyvec1024 *)r);
}

static void wrap1024_polyvec_invntt_tomont(int16_t *r)
{
    mlk_polyvec_invntt_tomont((mlk_polyvec1024 *)r);
}

static void wrap1024_polyvec_mulcache_compute(int16_t *cache,
                                              const int16_t *a)
{
    mlk_polyvec_mulcache_compute((mlk_polyvec_mulcache1024 *)cache,
                                 (const mlk_polyvec1024 *)a);
}

static void wrap1024_polyvec_basemul_acc(int16_t r[LAT_N],
                                         const int16_t *a,
                                         const int16_t *b,
                                         const int16_t *b_cache)
{
    mlk_polyvec_basemul_acc_montgomery_cached(
        (mlk_poly *)r, (const mlk_polyvec1024 *)a,
        (const mlk_polyvec1024 *)b,
        (const mlk_polyvec_mulcache1024 *)b_cache);
}

static void wrap1024_polyvec_reduce(int16_t *r)
{
    mlk_polyvec_reduce((mlk_polyvec1024 *)r);
}

/* Exported level-dispatched wrappers. */

const char *lat_wrap_backend_name(void)
{
    return TDEC_MLKEM_BACKEND_NAME;
}

int lat_wrap_check_pk(lat_paramset_t ps, const uint8_t *ek)
{
    switch (ps) {
        case LAT_MLKEM_512:
            return mlkem512_check_pk(ek);
        case LAT_MLKEM_768:
            return mlkem768_check_pk(ek);
        case LAT_MLKEM_1024:
            return mlkem1024_check_pk(ek);
        default:
            return -1;
    }
}

void lat_wrap_gen_matrix_t(lat_paramset_t ps, int16_t *a_hat_t,
                           const uint8_t rho[LAT_SYMBYTES])
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_gen_matrix_t(a_hat_t, rho);
            break;
        case LAT_MLKEM_768:
            wrap768_gen_matrix_t(a_hat_t, rho);
            break;
        case LAT_MLKEM_1024:
            wrap1024_gen_matrix_t(a_hat_t, rho);
            break;
    }
}

void lat_wrap_polyvec_frombytes(lat_paramset_t ps, int16_t *out,
                                const uint8_t *in)
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_polyvec_frombytes(out, in);
            break;
        case LAT_MLKEM_768:
            wrap768_polyvec_frombytes(out, in);
            break;
        case LAT_MLKEM_1024:
            wrap1024_polyvec_frombytes(out, in);
            break;
    }
}

void lat_wrap_polyvec_decompress_du(lat_paramset_t ps, int16_t *u,
                                    const uint8_t *c1)
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_polyvec_decompress_du(u, c1);
            break;
        case LAT_MLKEM_768:
            wrap768_polyvec_decompress_du(u, c1);
            break;
        case LAT_MLKEM_1024:
            wrap1024_polyvec_decompress_du(u, c1);
            break;
    }
}

void lat_wrap_poly_decompress_dv(lat_paramset_t ps, int16_t v[LAT_N],
                                 const uint8_t *c2)
{
    switch (ps) {
        case LAT_MLKEM_512:
        case LAT_MLKEM_768:
            wrap_poly_decompress_d4(v, c2);
            break;
        case LAT_MLKEM_1024:
            wrap_poly_decompress_d5(v, c2);
            break;
    }
}

void lat_wrap_polyvec_compress_du(lat_paramset_t ps, uint8_t *c1,
                                  const int16_t *u)
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_polyvec_compress_du(c1, u);
            break;
        case LAT_MLKEM_768:
            wrap768_polyvec_compress_du(c1, u);
            break;
        case LAT_MLKEM_1024:
            wrap1024_polyvec_compress_du(c1, u);
            break;
    }
}

void lat_wrap_poly_compress_dv(lat_paramset_t ps, uint8_t *c2,
                               const int16_t v[LAT_N])
{
    switch (ps) {
        case LAT_MLKEM_512:
        case LAT_MLKEM_768:
            wrap_poly_compress_d4(c2, v);
            break;
        case LAT_MLKEM_1024:
            wrap_poly_compress_d5(c2, v);
            break;
    }
}

void lat_wrap_poly_tomsg(uint8_t msg[LAT_MSG_BYTES],
                         const int16_t w[LAT_N])
{
    wrap_poly_tomsg(msg, w);
}

void lat_wrap_polyvec_ntt(lat_paramset_t ps, int16_t *r)
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_polyvec_ntt(r);
            break;
        case LAT_MLKEM_768:
            wrap768_polyvec_ntt(r);
            break;
        case LAT_MLKEM_1024:
            wrap1024_polyvec_ntt(r);
            break;
    }
}

void lat_wrap_polyvec_invntt_tomont(lat_paramset_t ps, int16_t *r)
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_polyvec_invntt_tomont(r);
            break;
        case LAT_MLKEM_768:
            wrap768_polyvec_invntt_tomont(r);
            break;
        case LAT_MLKEM_1024:
            wrap1024_polyvec_invntt_tomont(r);
            break;
    }
}

void lat_wrap_poly_invntt_tomont(int16_t r[LAT_N])
{
    wrap_poly_invntt_tomont(r);
}

void lat_wrap_polyvec_mulcache_compute(lat_paramset_t ps, int16_t *cache,
                                       const int16_t *a)
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_polyvec_mulcache_compute(cache, a);
            break;
        case LAT_MLKEM_768:
            wrap768_polyvec_mulcache_compute(cache, a);
            break;
        case LAT_MLKEM_1024:
            wrap1024_polyvec_mulcache_compute(cache, a);
            break;
    }
}

void lat_wrap_polyvec_basemul_acc(lat_paramset_t ps, int16_t r[LAT_N],
                                  const int16_t *a, const int16_t *b,
                                  const int16_t *b_cache)
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_polyvec_basemul_acc(r, a, b, b_cache);
            break;
        case LAT_MLKEM_768:
            wrap768_polyvec_basemul_acc(r, a, b, b_cache);
            break;
        case LAT_MLKEM_1024:
            wrap1024_polyvec_basemul_acc(r, a, b, b_cache);
            break;
    }
}

void lat_wrap_poly_sub(int16_t r[LAT_N], const int16_t b[LAT_N])
{
    wrap_poly_sub(r, b);
}

void lat_wrap_poly_reduce(int16_t r[LAT_N])
{
    wrap_poly_reduce(r);
}

void lat_wrap_polyvec_reduce(lat_paramset_t ps, int16_t *r)
{
    switch (ps) {
        case LAT_MLKEM_512:
            wrap512_polyvec_reduce(r);
            break;
        case LAT_MLKEM_768:
            wrap768_polyvec_reduce(r);
            break;
        case LAT_MLKEM_1024:
            wrap1024_polyvec_reduce(r);
            break;
    }
}
