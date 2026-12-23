/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Lattice arithmetic layer implementation for two-server threshold ML-KEM
 * decapsulation.
 */

#include "lattice.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "mlkem_wrap.h"

static void zeroize_bytes(void *ptr, size_t len)
{
#if defined(__GNUC__) || defined(__clang__)
    memset(ptr, 0, len);
    __asm__ volatile("" : : "r"(ptr) : "memory");
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

static int is_aligned32(const void *p)
{
    return (((uintptr_t)p & 31U) == 0U);
}

static uint8_t compute_pad_i16(const int16_t *buf)
{
    uintptr_t rem = (uintptr_t)buf & 31U;
    uintptr_t pad_bytes = (32U - rem) & 31U;
    return (uint8_t)(pad_bytes >> 1);
}

static int16_t *sk_share_ptr(lat_sk_share_t *s)
{
    return s->buf + (size_t)s->pad_i16;
}

static const int16_t *sk_share_cptr(const lat_sk_share_t *s)
{
    return s->buf + (size_t)s->pad_i16;
}

static int16_t *reenc_a_ptr(lat_reenc_key_t *key)
{
    return key->buf + (size_t)key->pad_i16;
}

static const int16_t *reenc_a_cptr(const lat_reenc_key_t *key)
{
    return key->buf + (size_t)key->pad_i16;
}

static int16_t *reenc_t_ptr(lat_reenc_key_t *key)
{
    return key->buf + (size_t)key->pad_i16 +
           (size_t)(LAT_MAX_K * LAT_MAX_K * LAT_N);
}

static const int16_t *reenc_t_cptr(const lat_reenc_key_t *key)
{
    return key->buf + (size_t)key->pad_i16 +
           (size_t)(LAT_MAX_K * LAT_MAX_K * LAT_N);
}

static int check_canonical(const uint16_t *coeffs, size_t count)
{
    uint16_t max_v = 0;
    for (size_t i = 0; i < count; i++) {
        if (coeffs[i] > max_v) {
            max_v = coeffs[i];
        }
    }
    return (max_v < LAT_Q) ? 0 : -1;
}

/* FIPS 203 ByteEncode_12 on one canonical polynomial in [0, q). */
static void poly_encode_12(uint8_t out[LAT_POLY_BYTES],
                           const uint16_t in[LAT_N])
{
    for (size_t i = 0; i < LAT_N / 2U; i++) {
        uint16_t t0 = in[2U * i];
        uint16_t t1 = in[2U * i + 1U];
        out[3U * i + 0U] = (uint8_t)(t0 & 0xFFU);
        out[3U * i + 1U] = (uint8_t)((t0 >> 8) | ((t1 << 4) & 0xF0U));
        out[3U * i + 2U] = (uint8_t)(t1 >> 4);
    }
}

/*
 * FIPS 203 ByteDecode_12 with modulus check (< q) on one polynomial.
 * Returns 0 on success, -1 if any 12-bit coefficient is >= LAT_Q.
 */
static int poly_decode_12_checked(uint16_t out[LAT_N],
                                  const uint8_t in[LAT_POLY_BYTES])
{
    uint16_t max_v = 0;
    for (size_t i = 0; i < LAT_N / 2U; i++) {
        uint16_t t0 =
            (uint16_t)((uint16_t)in[3U * i + 0U] |
                       (((uint16_t)in[3U * i + 1U] << 8) & 0x0FFFU));
        uint16_t t1 = (uint16_t)(((uint16_t)in[3U * i + 1U] >> 4) |
                                 ((uint16_t)in[3U * i + 2U] << 4));
        out[2U * i + 0U] = t0;
        out[2U * i + 1U] = t1;
        if (t0 > max_v) {
            max_v = t0;
        }
        if (t1 > max_v) {
            max_v = t1;
        }
    }
    return (max_v < LAT_Q) ? 0 : -1;
}

/*
 * Compute (round(q/2) * m) mod q = (1665 * m) mod 3329 for canonical m in
 * [0, 3329). Since 2 * 1665 = 3330 = q + 1, 1665 == 2^{-1} mod q:
 *   - even m = 2a:     1665 * (2a)     == a        (mod q), in [0, 1664]
 *   - odd  m = 2a + 1: 1665 * (2a + 1) == a + 1665 (mod q), in [1665,
 * 3328]
 */
static uint16_t mul_half_q_mod_q(uint16_t m)
{
    uint16_t odd_mask = (uint16_t)(0U - (m & 1U));
    return (uint16_t)((m >> 1) + (odd_mask & (uint16_t)LAT_Q_HALF_ROUND));
}

/* Extract a single d-bit little-endian digit (1 <= d <= 11) from packed
 * bytes. */
static uint16_t extract_packed_digit(const uint8_t *poly_bytes, unsigned d,
                                     size_t j)
{
    size_t total_bytes = (size_t)32U * d;
    size_t bit_pos = j * (size_t)d;
    size_t byte_pos = bit_pos >> 3;
    unsigned bit_off = (unsigned)(bit_pos & 7U);
    uint32_t word = (uint32_t)poly_bytes[byte_pos];
    if (byte_pos + 1U < total_bytes) {
        word |= (uint32_t)poly_bytes[byte_pos + 1U] << 8;
    }
    if (byte_pos + 2U < total_bytes) {
        word |= (uint32_t)poly_bytes[byte_pos + 2U] << 16;
    }
    return (uint16_t)((word >> bit_off) & ((1U << d) - 1U));
}

int lat_params_get(lat_paramset_t ps, lat_params_t *out)
{
    if (out == NULL) {
        return -1;
    }
    switch (ps) {
        case LAT_MLKEM_512:
            out->paramset = LAT_MLKEM_512;
            out->k = 2U;
            out->du = 10U;
            out->dv = 4U;
            out->eta1 = 3U;
            out->eta2 = 2U;
            break;
        case LAT_MLKEM_768:
            out->paramset = LAT_MLKEM_768;
            out->k = 3U;
            out->du = 10U;
            out->dv = 4U;
            out->eta1 = 2U;
            out->eta2 = 2U;
            break;
        case LAT_MLKEM_1024:
            out->paramset = LAT_MLKEM_1024;
            out->k = 4U;
            out->du = 11U;
            out->dv = 5U;
            out->eta1 = 2U;
            out->eta2 = 2U;
            break;
        default:
            return -1;
    }
    out->dk_pke_bytes = (size_t)out->k * LAT_POLY_BYTES;
    out->ek_bytes = out->dk_pke_bytes + LAT_SYMBYTES;
    out->sk_bytes = out->dk_pke_bytes + out->ek_bytes + 2U * LAT_SYMBYTES;
    out->u_bytes = (size_t)out->k * 32U * (size_t)out->du;
    out->v_bytes = 32U * (size_t)out->dv;
    out->ct_bytes = out->u_bytes + out->v_bytes;
    out->reenc_in_polys = 2U * (size_t)out->k + 2U;
    out->reenc_out_polys = (size_t)out->k + 1U;
    return 0;
}

const char *lat_backend_name(void)
{
    return lat_wrap_backend_name();
}

int lat_dk_pke_decode(lat_paramset_t ps, const uint8_t *dk_pke,
                      uint16_t *s_hat_out)
{
    lat_params_t p;
    if (lat_params_get(ps, &p) != 0 || dk_pke == NULL ||
        s_hat_out == NULL) {
        return -1;
    }
    for (unsigned i = 0; i < p.k; i++) {
        if (poly_decode_12_checked(s_hat_out + (size_t)i * LAT_N,
                                   dk_pke + (size_t)i * LAT_POLY_BYTES) !=
            0) {
            return -1;
        }
    }
    return 0;
}

int lat_sk_share_init_bytes(lat_sk_share_t *out, lat_paramset_t ps,
                            const uint8_t *s_hat_bytes)
{
    lat_params_t p;
    if (out == NULL || s_hat_bytes == NULL ||
        lat_params_get(ps, &p) != 0) {
        return -1;
    }

    /* Validate that all 12-bit coefficients are strictly less than q. */
    uint16_t check_buf[LAT_N];
    for (unsigned i = 0; i < p.k; i++) {
        if (poly_decode_12_checked(
                check_buf, s_hat_bytes + (size_t)i * LAT_POLY_BYTES) !=
            0) {
            zeroize_bytes(check_buf, sizeof(check_buf));
            return -1;
        }
    }
    zeroize_bytes(check_buf, sizeof(check_buf));

    memset(out, 0, sizeof(*out));
    out->paramset = ps;
    out->k = p.k;
    out->pad_i16 = compute_pad_i16(out->buf);

    lat_wrap_polyvec_frombytes(ps, sk_share_ptr(out), s_hat_bytes);
    return 0;
}

int lat_sk_share_init_ntt(lat_sk_share_t *out, lat_paramset_t ps,
                          const uint16_t *s_hat_coeffs)
{
    lat_params_t p;
    if (out == NULL || s_hat_coeffs == NULL ||
        lat_params_get(ps, &p) != 0) {
        return -1;
    }
    if (check_canonical(s_hat_coeffs, (size_t)p.k * LAT_N) != 0) {
        return -1;
    }

    /*
     * Pack to FIPS 203 ByteEncode_12 and unpack via mlkem-native's
     * polyvec_frombytes so any backend-specific custom NTT permutation
     * (such as AVX2) is applied transparently.
     */
    uint8_t packed[LAT_MAX_K * LAT_POLY_BYTES];
    for (unsigned i = 0; i < p.k; i++) {
        poly_encode_12(packed + (size_t)i * LAT_POLY_BYTES,
                       s_hat_coeffs + (size_t)i * LAT_N);
    }

    memset(out, 0, sizeof(*out));
    out->paramset = ps;
    out->k = p.k;
    out->pad_i16 = compute_pad_i16(out->buf);

    lat_wrap_polyvec_frombytes(ps, sk_share_ptr(out), packed);
    zeroize_bytes(packed, sizeof(packed));
    return 0;
}

int lat_sk_share_init_normal(lat_sk_share_t *out, lat_paramset_t ps,
                             const uint16_t *s_coeffs)
{
    lat_params_t p;
    if (out == NULL || s_coeffs == NULL || lat_params_get(ps, &p) != 0) {
        return -1;
    }
    if (check_canonical(s_coeffs, (size_t)p.k * LAT_N) != 0) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->paramset = ps;
    out->k = p.k;
    out->pad_i16 = compute_pad_i16(out->buf);

    int16_t *dst = sk_share_ptr(out);
    for (size_t idx = 0; idx < (size_t)p.k * LAT_N; idx++) {
        dst[idx] = (int16_t)s_coeffs[idx];
    }
    lat_wrap_polyvec_ntt(ps, dst);
    lat_wrap_polyvec_reduce(ps, dst);
    return 0;
}

void lat_sk_share_clear(lat_sk_share_t *share)
{
    if (share != NULL) {
        zeroize_bytes(share, sizeof(*share));
    }
}

int lat_w_share(unsigned party, const lat_sk_share_t *s_share,
                const uint8_t *c, uint16_t w_out[LAT_N])
{
    lat_params_t p;
    if ((party != 0U && party != 1U) || s_share == NULL || c == NULL ||
        w_out == NULL) {
        return -1;
    }
    if (lat_params_get(s_share->paramset, &p) != 0 || s_share->k != p.k ||
        s_share->pad_i16 >= 16U) {
        return -1;
    }

    _Alignas(32) int16_t u[LAT_MAX_K][LAT_N];
    _Alignas(32) int16_t u_cache[LAT_MAX_K][LAT_N / 2U];
    _Alignas(32) int16_t sb[LAT_N];

    lat_wrap_polyvec_decompress_du(p.paramset, &u[0][0], c);
    lat_wrap_polyvec_ntt(p.paramset, &u[0][0]);
    lat_wrap_polyvec_mulcache_compute(p.paramset, &u_cache[0][0],
                                      &u[0][0]);

    const int16_t *s_hat = sk_share_cptr(s_share);
    if (is_aligned32(s_hat)) {
        lat_wrap_polyvec_basemul_acc(p.paramset, sb, s_hat, &u[0][0],
                                     &u_cache[0][0]);
    } else {
        _Alignas(32) int16_t s_aligned[LAT_MAX_K][LAT_N];
        memcpy(s_aligned, s_hat, (size_t)p.k * LAT_N * sizeof(int16_t));
        lat_wrap_polyvec_basemul_acc(p.paramset, sb, &s_aligned[0][0],
                                     &u[0][0], &u_cache[0][0]);
        zeroize_bytes(s_aligned, sizeof(s_aligned));
    }

    /* sb = (s^i)^T u in normal domain, |sb[j]| < 8 * q = 26632. */
    lat_wrap_poly_invntt_tomont(sb);

    if (party == 0U) {
        _Alignas(32) int16_t v[LAT_N];
        lat_wrap_poly_decompress_dv(p.paramset, v, c + p.u_bytes);
        /* v in [0, q), |sb| < 8*q => v - sb in (-26632, 29960), fits
         * int16. */
        lat_wrap_poly_sub(v, sb);
        lat_wrap_poly_reduce(v);
        memcpy(w_out, v, LAT_N * sizeof(uint16_t));
        zeroize_bytes(v, sizeof(v));
    } else {
        /* |sb| < 26632 < 32768, so negation cannot overflow int16_t. */
        for (size_t j = 0; j < LAT_N; j++) {
            sb[j] = (int16_t)(-sb[j]);
        }
        lat_wrap_poly_reduce(sb);
        memcpy(w_out, sb, LAT_N * sizeof(uint16_t));
    }

    zeroize_bytes(sb, sizeof(sb));
    return 0;
}

int lat_reenc_key_init(lat_reenc_key_t *key, lat_paramset_t ps,
                       const uint8_t *ek)
{
    lat_params_t p;
    if (key == NULL || ek == NULL || lat_params_get(ps, &p) != 0) {
        return -1;
    }
    if (lat_wrap_check_pk(ps, ek) != 0) {
        return -1;
    }

    memset(key, 0, sizeof(*key));
    key->paramset = ps;
    key->k = p.k;
    key->pad_i16 = compute_pad_i16(key->buf);

    const uint8_t *rho = ek + p.dk_pke_bytes;
    lat_wrap_polyvec_frombytes(ps, reenc_t_ptr(key), ek);
    lat_wrap_gen_matrix_t(ps, reenc_a_ptr(key), rho);
    return 0;
}

int lat_reenc_eval(const lat_reenc_key_t *key, const uint16_t *y,
                   const uint16_t *e1, const uint16_t e2[LAT_N],
                   const uint16_t m_prime[LAT_N], uint16_t *u_out,
                   uint16_t v_out[LAT_N])
{
    lat_params_t p;
    if (key == NULL || y == NULL || e1 == NULL || e2 == NULL ||
        m_prime == NULL || u_out == NULL || v_out == NULL) {
        return -1;
    }
    if (lat_params_get(key->paramset, &p) != 0 || key->k != p.k ||
        key->pad_i16 >= 16U) {
        return -1;
    }

    size_t k_coeffs = (size_t)p.k * LAT_N;
    if (check_canonical(y, k_coeffs) != 0) {
        return -1;
    }

    _Alignas(32) int16_t y_hat[LAT_MAX_K][LAT_N];
    _Alignas(32) int16_t y_cache[LAT_MAX_K][LAT_N / 2U];
    _Alignas(32) int16_t u_acc[LAT_MAX_K][LAT_N];
    _Alignas(32) int16_t v_acc[LAT_N];

    memcpy(&y_hat[0][0], y, k_coeffs * sizeof(uint16_t));

    /* Forward NTT of y and shared mulcache for all k + 1 dot products. */
    lat_wrap_polyvec_ntt(p.paramset, &y_hat[0][0]);
    lat_wrap_polyvec_mulcache_compute(p.paramset, &y_cache[0][0],
                                      &y_hat[0][0]);

    const int16_t *a_hat_t = reenc_a_cptr(key);
    const int16_t *t_hat = reenc_t_cptr(key);
    if (is_aligned32(a_hat_t)) {
        for (unsigned i = 0; i < p.k; i++) {
            lat_wrap_polyvec_basemul_acc(p.paramset, u_acc[i],
                                         a_hat_t + (size_t)i * k_coeffs,
                                         &y_hat[0][0], &y_cache[0][0]);
        }
        lat_wrap_polyvec_basemul_acc(p.paramset, v_acc, t_hat,
                                     &y_hat[0][0], &y_cache[0][0]);
    } else {
        _Alignas(32) int16_t row_aligned[LAT_MAX_K][LAT_N];
        for (unsigned i = 0; i < p.k; i++) {
            memcpy(row_aligned, a_hat_t + (size_t)i * k_coeffs,
                   k_coeffs * sizeof(int16_t));
            lat_wrap_polyvec_basemul_acc(p.paramset, u_acc[i],
                                         &row_aligned[0][0], &y_hat[0][0],
                                         &y_cache[0][0]);
        }
        memcpy(row_aligned, t_hat, k_coeffs * sizeof(int16_t));
        lat_wrap_polyvec_basemul_acc(p.paramset, v_acc, &row_aligned[0][0],
                                     &y_hat[0][0], &y_cache[0][0]);
    }

    /* Inverse NTT: outputs bounded in absolute value by 8 * q = 26632. */
    lat_wrap_polyvec_invntt_tomont(p.paramset, &u_acc[0][0]);
    lat_wrap_poly_invntt_tomont(v_acc);

    /*
     * u' = invntt(A^T y_hat) + e1 (mod q).
     * |u_acc| < 26632 and e1 in [0, 3328] => sum in (-26632, 29960),
     * strictly inside int16_t without overflow.
     */
    uint16_t max_e1 = 0;
    for (unsigned i = 0; i < p.k; i++) {
        const uint16_t *e1_row = e1 + (size_t)i * LAT_N;
        for (size_t j = 0; j < LAT_N; j++) {
            uint16_t ej = e1_row[j];
            if (ej > max_e1) {
                max_e1 = ej;
            }
            u_acc[i][j] = (int16_t)((uint16_t)u_acc[i][j] + ej);
        }
    }
    if (max_e1 >= LAT_Q) {
        return -1;
    }

    /*
     * Combine (e2 + 1665 * m') mod q into [0, q) before adding to v_acc so
     * v_acc + s stays strictly within (-26632, 29960) <= INT16_MAX.
     */
    uint16_t max_v_in = 0;
    for (size_t j = 0; j < LAT_N; j++) {
        uint16_t e2j = e2[j];
        uint16_t mj = m_prime[j];
        if (e2j > max_v_in) {
            max_v_in = e2j;
        }
        if (mj > max_v_in) {
            max_v_in = mj;
        }
        uint16_t mu = mul_half_q_mod_q(mj);
        uint16_t s = (uint16_t)(e2j + mu);
        if (s >= LAT_Q) {
            s = (uint16_t)(s - LAT_Q);
        }
        v_acc[j] = (int16_t)((uint16_t)v_acc[j] + s);
    }
    if (max_v_in >= LAT_Q) {
        return -1;
    }

    lat_wrap_polyvec_reduce(p.paramset, &u_acc[0][0]);
    lat_wrap_poly_reduce(v_acc);

    memcpy(u_out, &u_acc[0][0], k_coeffs * sizeof(uint16_t));
    memcpy(v_out, v_acc, LAT_N * sizeof(uint16_t));
    return 0;
}

int lat_reenc_eval_flat(const lat_reenc_key_t *key, const uint16_t *x,
                        uint16_t *out)
{
    lat_params_t p;
    if (key == NULL || x == NULL || out == NULL) {
        return -1;
    }
    if (lat_params_get(key->paramset, &p) != 0 || key->k != p.k) {
        return -1;
    }
    size_t k_coeffs = (size_t)p.k * LAT_N;
    const uint16_t *y = x;
    const uint16_t *e1 = x + k_coeffs;
    const uint16_t *e2 = x + 2U * k_coeffs;
    const uint16_t *m_prime = x + 2U * k_coeffs + LAT_N;
    uint16_t *u_out = out;
    uint16_t *v_out = out + k_coeffs;
    return lat_reenc_eval(key, y, e1, e2, m_prime, u_out, v_out);
}

int lat_compress_preimage_bounds(unsigned d, uint16_t digit,
                                 lat_interval_t *out)
{
    if (d < 1U || d > 11U || out == NULL) {
        return -1;
    }
    uint32_t m = 1U << d;
    if ((uint32_t)digit >= m) {
        return -1;
    }
    const uint32_t q = LAT_Q;
    const uint32_t half = q / 2U;
    uint32_t lo;
    uint32_t hi;
    if (digit == 0U) {
        lo = ((m * q - half) + m - 1U) >> d;
        hi = ((q - half) + m - 1U) >> d;
        if (lo >= q) {
            lo -= q;
        }
        if (hi >= q) {
            hi -= q;
        }
    } else {
        uint32_t y = (uint32_t)digit;
        lo = ((y * q - half) + m - 1U) >> d;
        hi = (((y + 1U) * q - half) + m - 1U) >> d;
    }
    out->lo = (uint16_t)lo;
    out->hi = (uint16_t)hi;
    out->wrap = (lo > hi) ? 1U : 0U;
    return 0;
}

int lat_reenc_compare_bounds(lat_paramset_t ps, const uint8_t *c,
                             size_t coeff_idx, lat_interval_t *out)
{
    lat_params_t p;
    if (c == NULL || out == NULL || lat_params_get(ps, &p) != 0) {
        return -1;
    }
    size_t n_u = (size_t)p.k * LAT_N;
    size_t n_tot = n_u + LAT_N;
    if (coeff_idx >= n_tot) {
        return -1;
    }
    if (coeff_idx < n_u) {
        size_t poly_idx = coeff_idx / LAT_N;
        size_t j = coeff_idx % LAT_N;
        const uint8_t *poly_ptr = c + poly_idx * (32U * (size_t)p.du);
        uint16_t digit = extract_packed_digit(poly_ptr, p.du, j);
        return lat_compress_preimage_bounds(p.du, digit, out);
    } else {
        size_t j = coeff_idx - n_u;
        const uint8_t *v_ptr = c + p.u_bytes;
        uint16_t digit = extract_packed_digit(v_ptr, p.dv, j);
        return lat_compress_preimage_bounds(p.dv, digit, out);
    }
}

int lat_interval_shift(const lat_interval_t *iv, uint16_t delta,
                       lat_interval_t *out)
{
    if (iv == NULL || out == NULL || delta >= LAT_Q || iv->lo >= LAT_Q ||
        iv->hi > LAT_Q) {
        return -1;
    }
    uint32_t lo = (uint32_t)delta + 1U + LAT_Q - (uint32_t)iv->hi;
    if (lo >= LAT_Q) {
        lo -= LAT_Q;
    }
    if (lo >= LAT_Q) {
        lo -= LAT_Q;
    }
    uint32_t hi = (uint32_t)delta + 1U + LAT_Q - (uint32_t)iv->lo;
    if (hi >= LAT_Q) {
        hi -= LAT_Q;
    }
    if (hi >= LAT_Q) {
        hi -= LAT_Q;
    }
    out->lo = (uint16_t)lo;
    out->hi = (uint16_t)hi;
    out->wrap = (lo > hi) ? 1U : 0U;
    return 0;
}

int lat_reenc_compare_bounds_all(lat_paramset_t ps, const uint8_t *c,
                                 const uint16_t *delta_pub,
                                 lat_interval_t *out)
{
    lat_params_t p;
    if (c == NULL || out == NULL || lat_params_get(ps, &p) != 0) {
        return -1;
    }
    size_t n_tot = ((size_t)p.k + 1U) * LAT_N;
    if (delta_pub != NULL && check_canonical(delta_pub, n_tot) != 0) {
        return -1;
    }
    for (size_t idx = 0; idx < n_tot; idx++) {
        lat_interval_t iv;
        if (lat_reenc_compare_bounds(ps, c, idx, &iv) != 0) {
            return -1;
        }
        if (delta_pub != NULL) {
            if (lat_interval_shift(&iv, delta_pub[idx], &out[idx]) != 0) {
                return -1;
            }
        } else {
            out[idx] = iv;
        }
    }
    return 0;
}

int lat_compress_ciphertext(lat_paramset_t ps, const uint16_t *u,
                            const uint16_t v[LAT_N], uint8_t *c_out)
{
    lat_params_t p;
    if (u == NULL || v == NULL || c_out == NULL ||
        lat_params_get(ps, &p) != 0) {
        return -1;
    }
    size_t k_coeffs = (size_t)p.k * LAT_N;
    if (check_canonical(u, k_coeffs) != 0 ||
        check_canonical(v, LAT_N) != 0) {
        return -1;
    }

    _Alignas(32) int16_t u_i16[LAT_MAX_K][LAT_N];
    _Alignas(32) int16_t v_i16[LAT_N];
    for (unsigned i = 0; i < p.k; i++) {
        for (size_t j = 0; j < LAT_N; j++) {
            u_i16[i][j] = (int16_t)u[(size_t)i * LAT_N + j];
        }
    }
    for (size_t j = 0; j < LAT_N; j++) {
        v_i16[j] = (int16_t)v[j];
    }

    lat_wrap_polyvec_compress_du(ps, c_out, &u_i16[0][0]);
    lat_wrap_poly_compress_dv(ps, c_out + p.u_bytes, v_i16);
    return 0;
}

int lat_compress_msg(const uint16_t w[LAT_N],
                     uint8_t msg_out[LAT_MSG_BYTES])
{
    if (w == NULL || msg_out == NULL || check_canonical(w, LAT_N) != 0) {
        return -1;
    }
    _Alignas(32) int16_t w_i16[LAT_N];
    for (size_t j = 0; j < LAT_N; j++) {
        w_i16[j] = (int16_t)w[j];
    }
    lat_wrap_poly_tomsg(msg_out, w_i16);
    return 0;
}
