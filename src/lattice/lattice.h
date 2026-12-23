/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Lattice arithmetic layer for two-server threshold ML-KEM decapsulation.
 *
 * Implements:
 *   1. Per-party decryption share lat_w_share:
 *        w^0 = v - (s^0)^T u  (mod q)
 *        w^1 =   - (s^1)^T u  (mod q)
 *      so w^0 + w^1 = v - s^T u (mod q) = pre-Compress_1 decryption value.
 *   2. Linear re-encryption map L(x) with cached public key (A^T, t_hat):
 *        x = (y in R_q^k, e1 in R_q^k, e2 in R_q, m' in R_q)
 *        L(x) = (A^T y + e1, t^T y + e2 + round(q/2) * m') in R_q^{k+1}
 *      accepting arbitrary canonical inputs in Z_q (masked inputs) and
 *      strictly linear modulo q.
 *   3. Cyclic preimage interval bounds lat_reenc_compare_bounds for
 *      Compress_d^{-1}(digit) matching the garbled-circuit interval tests.
 *
 * Domain conventions:
 *   - All polynomial coefficients exposed at this API are unsigned
 *     canonical uint16_t values in [0, LAT_Q), where LAT_Q = 3329 and
 *     LAT_N = 256.
 *   - Secret shares s = s^0 + s^1 (mod q) are held inside lat_sk_share_t
 *     in the active backend's native NTT domain with canonical [0, q)
 *     coefficients. Shares may be initialized from standard FIPS 203 NTT
 *     coefficients, serialized FIPS 203 dk_pke bytes, or normal-domain
 *     coefficients.
 */

#ifndef TDEC_LATTICE_H
#define TDEC_LATTICE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LAT_Q 3329U
#define LAT_N 256U
#define LAT_Q_HALF_ROUND 1665U
#define LAT_MAX_K 4U
#define LAT_POLY_BYTES 384U
#define LAT_SYMBYTES 32U
#define LAT_MSG_BYTES 32U

typedef enum {
    LAT_MLKEM_512 = 512,
    LAT_MLKEM_768 = 768,
    LAT_MLKEM_1024 = 1024
} lat_paramset_t;

typedef struct {
    lat_paramset_t paramset;
    unsigned k;
    unsigned du;
    unsigned dv;
    unsigned eta1;
    unsigned eta2;
    size_t ek_bytes;
    size_t dk_pke_bytes;
    size_t sk_bytes;
    size_t u_bytes;
    size_t v_bytes;
    size_t ct_bytes;
    size_t reenc_in_polys;
    size_t reenc_out_polys;
} lat_params_t;

/*
 * Prepared per-party additive share of s_hat in the active backend's
 * native NTT domain with coefficients in [0, LAT_Q). Internally pads to a
 * 32-byte boundary for direct SIMD loads regardless of stack or malloc
 * alignment.
 */
typedef struct {
    int16_t buf[LAT_MAX_K * LAT_N + 16U];
    lat_paramset_t paramset;
    unsigned k;
    uint8_t pad_i16;
} lat_sk_share_t;

/*
 * Pre-expanded public key (A^T, t_hat) cached in the active backend's
 * native NTT domain with coefficients in [0, LAT_Q). Internally pads to a
 * 32-byte boundary for direct SIMD loads regardless of stack or malloc
 * alignment.
 */
typedef struct {
    int16_t buf[(LAT_MAX_K * LAT_MAX_K + LAT_MAX_K) * LAT_N + 16U];
    lat_paramset_t paramset;
    unsigned k;
    uint8_t pad_i16;
} lat_reenc_key_t;

/*
 * Half-open cyclic interval [lo, hi) mod q for garbled-circuit interval
 * tests. Both lo and hi fit in 12 bits ([0, LAT_Q]) and wrap = (lo > hi).
 * For canonical x in [0, LAT_Q), membership is ((x < lo) ^ (x < hi) ^
 * wrap).
 */
typedef struct {
    uint16_t lo;
    uint16_t hi;
    uint8_t wrap;
} lat_interval_t;

/* Query parameter-set dimensions and byte lengths. Returns 0 or -1. */
int lat_params_get(lat_paramset_t ps, lat_params_t *out);

/* Return the active compiled mlkem-native backend identifier string. */
const char *lat_backend_name(void);

/*
 * Decode a FIPS 203 serialized K-PKE secret key dk_pke (384 * k bytes)
 * into k * LAT_N canonical uint16_t NTT coefficients in [0, LAT_Q).
 * Returns 0 on success, -1 on invalid arguments or non-canonical entries.
 */
int lat_dk_pke_decode(lat_paramset_t ps, const uint8_t *dk_pke,
                      uint16_t *s_hat_out);

/*
 * Initialize a secret key share from k * LAT_N canonical uint16_t
 * coefficients in standard FIPS 203 (bitreversed) NTT order.
 * Returns 0 on success, -1 on invalid arguments or coefficients >= LAT_Q.
 */
int lat_sk_share_init_ntt(lat_sk_share_t *out, lat_paramset_t ps,
                          const uint16_t *s_hat_coeffs);

/*
 * Initialize a secret key share from 384 * k bytes in FIPS 203
 * ByteEncode_12 NTT format. Returns 0 on success, -1 on invalid arguments
 * or coefficients
 * >= LAT_Q.
 */
int lat_sk_share_init_bytes(lat_sk_share_t *out, lat_paramset_t ps,
                            const uint8_t *s_hat_bytes);

/*
 * Initialize a secret key share from k * LAT_N canonical uint16_t
 * coefficients in the normal (coefficient) domain. Applies NTT once and
 * reduces to [0, LAT_Q). Returns 0 on success, -1 on invalid arguments or
 * coefficients >= LAT_Q.
 */
int lat_sk_share_init_normal(lat_sk_share_t *out, lat_paramset_t ps,
                             const uint16_t *s_coeffs);

/* Zeroize a secret key share structure. */
void lat_sk_share_clear(lat_sk_share_t *share);

/*
 * Compute party's additive share of the K-PKE decryption polynomial w:
 *   party == 0: w^0 = v - (s^0)^T u  (mod q)
 *   party == 1: w^1 =   - (s^1)^T u  (mod q)
 * Output w_out contains LAT_N canonical coefficients in [0, LAT_Q).
 * Returns 0 on success, -1 on invalid arguments.
 */
int lat_w_share(unsigned party, const lat_sk_share_t *s_share,
                const uint8_t *c, uint16_t w_out[LAT_N]);

/*
 * Expand and cache A^T and t_hat in native NTT domain from a FIPS 203
 * encapsulation key ek (384 * k + 32 bytes). Performs the FIPS 203 modulus
 * check on t_hat. Returns 0 on success, -1 on invalid key or arguments.
 */
int lat_reenc_key_init(lat_reenc_key_t *key, lat_paramset_t ps,
                       const uint8_t *ek);

/*
 * Evaluate the linear re-encryption map L(y, e1, e2, m') = (u', v'):
 *   u' = A^T y + e1                  (k * LAT_N coeffs in [0, LAT_Q))
 *   v' = t^T y + e2 + round(q/2) m'  (LAT_N coeffs in [0, LAT_Q))
 * All input arrays must contain canonical coefficients in [0, LAT_Q).
 * Returns 0 on success, -1 on invalid arguments or non-canonical inputs.
 */
int lat_reenc_eval(const lat_reenc_key_t *key, const uint16_t *y,
                   const uint16_t *e1, const uint16_t e2[LAT_N],
                   const uint16_t m_prime[LAT_N], uint16_t *u_out,
                   uint16_t v_out[LAT_N]);

/*
 * Flat-buffer variant of lat_reenc_eval:
 *   x   holds (2 * k + 2) * LAT_N coefficients ordered (y || e1 || e2 ||
 * m') out holds (k + 1) * LAT_N coefficients ordered (u' || v'). Returns 0
 * on success, -1 on invalid arguments or non-canonical inputs.
 */
int lat_reenc_eval_flat(const lat_reenc_key_t *key, const uint16_t *x,
                        uint16_t *out);

/*
 * Compute cyclic half-open preimage interval [lo, hi) mod q of
 * Compress_d^{-1}(digit) for 1 <= d <= 11 and 0 <= digit < 2^d.
 * Returns 0 on success, -1 on invalid arguments.
 */
int lat_compress_preimage_bounds(unsigned d, uint16_t digit,
                                 lat_interval_t *out);

/*
 * Compute the cyclic preimage interval [lo, hi) mod q for ciphertext c at
 * global coefficient index coeff_idx in [0, (k + 1) * LAT_N):
 *   - coeff_idx < k * LAT_N: u' coefficient against c1 digit (du bits)
 *   - coeff_idx >= k * LAT_N: v' coefficient against c2 digit (dv bits).
 * Returns 0 on success, -1 on invalid arguments or out-of-range index.
 */
int lat_reenc_compare_bounds(lat_paramset_t ps, const uint8_t *c,
                             size_t coeff_idx, lat_interval_t *out);

/*
 * Shift a cyclic half-open interval [lo, hi) mod q by a public masked
 * value delta in [0, LAT_Q) to [lo', hi') mod q so that (delta - r) mod q
 * lies in [lo, hi) iff r lies in [lo', hi'). Returns 0 on success, -1 on
 * invalid arguments.
 */
int lat_interval_shift(const lat_interval_t *iv, uint16_t delta,
                       lat_interval_t *out);

/*
 * Batch-compute preimage intervals for all (k + 1) * LAT_N coefficients of
 * ciphertext c. If delta_pub != NULL, shifts each interval by delta_pub[i]
 * (must lie in [0, LAT_Q)). Returns 0 on success, -1 on invalid arguments.
 */
int lat_reenc_compare_bounds_all(lat_paramset_t ps, const uint8_t *c,
                                 const uint16_t *delta_pub,
                                 lat_interval_t *out);

/*
 * Compress canonical u (k * LAT_N coeffs) and v (LAT_N coeffs) into a FIPS
 * 203 ciphertext c_out of ct_bytes bytes using mlkem-native's compressors.
 * Returns 0 on success, -1 on invalid arguments or non-canonical inputs.
 */
int lat_compress_ciphertext(lat_paramset_t ps, const uint16_t *u,
                            const uint16_t v[LAT_N], uint8_t *c_out);

/*
 * Compress canonical w (LAT_N coeffs in [0, LAT_Q)) via Compress_1 and
 * ByteEncode_1 into 32 message bytes using mlkem-native's poly_tomsg.
 * Returns 0 on success, -1 on invalid arguments or non-canonical inputs.
 */
int lat_compress_msg(const uint16_t w[LAT_N],
                     uint8_t msg_out[LAT_MSG_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* TDEC_LATTICE_H */
