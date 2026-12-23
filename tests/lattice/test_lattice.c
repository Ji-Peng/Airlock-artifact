/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Correctness tests for src/lattice:
 *   (a) lat_w_share sum compressed to 1 bit matches K-PKE.Decrypt
 *   (b) lat_reenc_eval(y, e1, e2, m') compressed matches K-PKE.Encrypt
 *   (c) Linearity L(x + r) - L(r) = L(x) (mod q) on arbitrary x, r in Z_q
 *   (d) Exhaustive interval preimage verification plus CLI query modes for
 *       cross-checking against tools/circuits Python bound helpers.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lattice.h"

/* Public multi-level mlkem-native headers for keypair / encaps. */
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

/* FIPS 202 helpers from mlkem-native for PRF / H / G in test (b). */
#define MLK_CONFIG_PARAMETER_SET 512
#include "src/fips202/fips202.h"
#undef MLK_CONFIG_PARAMETER_SET

/* Internal K-PKE entry points already exported by
 * libmlkem{512,768,1024}.a. */
extern int mlkem512_indcpa_enc(uint8_t c[768], const uint8_t m[32],
                               const uint8_t pk[800],
                               const uint8_t coins[32]);
extern int mlkem512_indcpa_dec(uint8_t m[32], const uint8_t c[768],
                               const uint8_t sk[768]);
extern int mlkem768_indcpa_enc(uint8_t c[1088], const uint8_t m[32],
                               const uint8_t pk[1184],
                               const uint8_t coins[32]);
extern int mlkem768_indcpa_dec(uint8_t m[32], const uint8_t c[1088],
                               const uint8_t sk[1152]);
extern int mlkem1024_indcpa_enc(uint8_t c[1568], const uint8_t m[32],
                                const uint8_t pk[1568],
                                const uint8_t coins[32]);
extern int mlkem1024_indcpa_dec(uint8_t m[32], const uint8_t c[1568],
                                const uint8_t sk[1536]);

#define NROUNDS 200U

static uint64_t rng_state = 0xd1b54a32d192ed03ULL;

static uint64_t splitmix64_next(void)
{
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

int randombytes(uint8_t *out, size_t outlen)
{
    size_t i = 0;
    while (i < outlen) {
        uint64_t r = splitmix64_next();
        size_t take = (outlen - i < sizeof(r)) ? (outlen - i) : sizeof(r);
        memcpy(out + i, &r, take);
        i += take;
    }
    return 0;
}

static uint16_t rand_mod_q(void)
{
    return (uint16_t)(splitmix64_next() % LAT_Q);
}

static void fail(const char *msg, const char *scheme, unsigned iter)
{
    fprintf(stderr, "FAIL [%s iter=%u]: %s\n", scheme, iter, msg);
    exit(EXIT_FAILURE);
}

static uint16_t ref_compress(unsigned d, uint16_t x)
{
    uint32_t m = 1U << d;
    return (uint16_t)(((((uint32_t)x << d) + (LAT_Q / 2U)) / LAT_Q) &
                      (m - 1U));
}

/* FIPS 203 PRF_eta(s, b) = SHAKE256(s || b, 64 * eta) + SamplePolyCBD_eta.
 */
static void sample_cbd_from_prf(uint16_t out[LAT_N],
                                const uint8_t coins[32], uint8_t nonce,
                                unsigned eta)
{
    uint8_t in[33];
    uint8_t buf[64U * 3U];
    size_t outlen = (size_t)64U * eta;

    memcpy(in, coins, 32U);
    in[32] = nonce;
    mlk_shake256(buf, outlen, in, sizeof(in));

    for (size_t i = 0; i < LAT_N; i++) {
        unsigned a = 0;
        unsigned b = 0;
        for (unsigned j = 0; j < eta; j++) {
            size_t bit_a = 2U * i * (size_t)eta + (size_t)j;
            size_t bit_b = 2U * i * (size_t)eta + (size_t)eta + (size_t)j;
            a += (unsigned)((buf[bit_a >> 3] >> (bit_a & 7U)) & 1U);
            b += (unsigned)((buf[bit_b >> 3] >> (bit_b & 7U)) & 1U);
        }
        int32_t diff = (int32_t)a - (int32_t)b;
        if (diff < 0) {
            diff += (int32_t)LAT_Q;
        }
        out[i] = (uint16_t)diff;
    }
}

typedef struct {
    const char *name;
    lat_paramset_t ps;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*enc_derand)(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                      const uint8_t *coins);
    int (*indcpa_enc)(uint8_t *c, const uint8_t *m, const uint8_t *pk,
                      const uint8_t *coins);
    int (*indcpa_dec)(uint8_t *m, const uint8_t *c, const uint8_t *sk);
} scheme_desc_t;

static const scheme_desc_t schemes[3] = {
    {
        "ML-KEM-512",
        LAT_MLKEM_512,
        mlkem512_keypair,
        mlkem512_enc_derand,
        mlkem512_indcpa_enc,
        mlkem512_indcpa_dec,
    },
    {
        "ML-KEM-768",
        LAT_MLKEM_768,
        mlkem768_keypair,
        mlkem768_enc_derand,
        mlkem768_indcpa_enc,
        mlkem768_indcpa_dec,
    },
    {
        "ML-KEM-1024",
        LAT_MLKEM_1024,
        mlkem1024_keypair,
        mlkem1024_enc_derand,
        mlkem1024_indcpa_enc,
        mlkem1024_indcpa_dec,
    },
};

/* Test (a): w^0 + w^1 compressed to 1 bit equals K-PKE.Decrypt(dk, c). */
static void test_w_share(const scheme_desc_t *s)
{
    lat_params_t p;
    if (lat_params_get(s->ps, &p) != 0) {
        fail("lat_params_get failed", s->name, 0);
    }

    uint8_t ek[MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ct_bad[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss[MLKEM_BYTES];
    uint8_t m_in[32];
    uint8_t m_ref[32];
    uint8_t m_got[32];
    uint16_t s_hat[LAT_MAX_K * LAT_N];
    uint16_t s0[LAT_MAX_K * LAT_N];
    uint16_t s1[LAT_MAX_K * LAT_N];
    uint16_t w0[LAT_N];
    uint16_t w1[LAT_N];
    uint16_t w_sum[LAT_N];
    lat_sk_share_t sh0;
    lat_sk_share_t sh1;

    size_t k_coeffs = (size_t)p.k * LAT_N;

    for (unsigned iter = 0; iter < NROUNDS; iter++) {
        if (s->keypair(ek, sk) != 0) {
            fail("keypair failed", s->name, iter);
        }
        randombytes(m_in, sizeof(m_in));
        if (s->enc_derand(ct, ss, ek, m_in) != 0) {
            fail("enc_derand failed", s->name, iter);
        }

        if (lat_dk_pke_decode(s->ps, sk, s_hat) != 0) {
            fail("lat_dk_pke_decode failed", s->name, iter);
        }
        for (size_t j = 0; j < k_coeffs; j++) {
            s0[j] = rand_mod_q();
            s1[j] = (uint16_t)((s_hat[j] + LAT_Q - s0[j]) % LAT_Q);
        }

        if (lat_sk_share_init_ntt(&sh0, s->ps, s0) != 0 ||
            lat_sk_share_init_ntt(&sh1, s->ps, s1) != 0) {
            fail("lat_sk_share_init_ntt failed", s->name, iter);
        }

        /* Valid ciphertext check. */
        if (lat_w_share(0U, &sh0, ct, w0) != 0 ||
            lat_w_share(1U, &sh1, ct, w1) != 0) {
            fail("lat_w_share failed on valid ct", s->name, iter);
        }
        for (size_t j = 0; j < LAT_N; j++) {
            if (w0[j] >= LAT_Q || w1[j] >= LAT_Q) {
                fail("w share non-canonical", s->name, iter);
            }
            w_sum[j] = (uint16_t)((w0[j] + w1[j]) % LAT_Q);
        }
        if (lat_compress_msg(w_sum, m_got) != 0) {
            fail("lat_compress_msg failed", s->name, iter);
        }
        if (s->indcpa_dec(m_ref, ct, sk) != 0) {
            fail("indcpa_dec failed", s->name, iter);
        }
        if (memcmp(m_got, m_ref, 32U) != 0 ||
            memcmp(m_got, m_in, 32U) != 0) {
            fail("w^0 + w^1 compressed != K-PKE.Decrypt on valid ct",
                 s->name, iter);
        }

        /* Corrupted ciphertext check (still matches K-PKE.Decrypt). */
        memcpy(ct_bad, ct, p.ct_bytes);
        ct_bad[iter % p.ct_bytes] ^= (uint8_t)(1U << (iter & 7U));
        if (lat_w_share(0U, &sh0, ct_bad, w0) != 0 ||
            lat_w_share(1U, &sh1, ct_bad, w1) != 0) {
            fail("lat_w_share failed on corrupted ct", s->name, iter);
        }
        for (size_t j = 0; j < LAT_N; j++) {
            if (w0[j] >= LAT_Q || w1[j] >= LAT_Q) {
                fail("w share non-canonical on corrupted ct", s->name,
                     iter);
            }
            w_sum[j] = (uint16_t)((w0[j] + w1[j]) % LAT_Q);
            uint16_t bit = ref_compress(1U, w_sum[j]);
            uint16_t ref_bit =
                (uint16_t)((m_got[j >> 3] >> (j & 7U)) & 1U);
            (void)ref_bit;
            if (bit > 1U) {
                fail("invalid bit", s->name, iter);
            }
        }
        if (lat_compress_msg(w_sum, m_got) != 0) {
            fail("lat_compress_msg failed on corrupted ct", s->name, iter);
        }
        if (s->indcpa_dec(m_ref, ct_bad, sk) != 0) {
            fail("indcpa_dec failed on corrupted ct", s->name, iter);
        }
        if (memcmp(m_got, m_ref, 32U) != 0) {
            fail("w^0 + w^1 compressed != K-PKE.Decrypt on corrupted ct",
                 s->name, iter);
        }
    }

    /*
     * Also verify:
     *   1. lat_sk_share_init_bytes directly on dk_pke (single share +
     * zero)
     *   2. lat_sk_share_init_normal additivity: w_share(s0)+w_share(s1) ==
     *      w_share(s0+s1 mod q)
     *   3. Unaligned lat_sk_share_t storage (offset +8 from 32-byte
     * boundary).
     */
    {
        uint16_t zero_poly[LAT_MAX_K * LAT_N];
        memset(zero_poly, 0, sizeof(zero_poly));
        if (lat_sk_share_init_bytes(&sh0, s->ps, sk) != 0 ||
            lat_sk_share_init_ntt(&sh1, s->ps, zero_poly) != 0) {
            fail("init_bytes/zero failed", s->name, 0);
        }
        if (lat_w_share(0U, &sh0, ct, w0) != 0 ||
            lat_w_share(1U, &sh1, ct, w1) != 0) {
            fail("w_share with init_bytes failed", s->name, 0);
        }
        for (size_t j = 0; j < LAT_N; j++) {
            if (w1[j] != 0U) {
                fail("zero s1 should yield w1 == 0", s->name, 0);
            }
        }
        if (lat_compress_msg(w0, m_got) != 0 ||
            s->indcpa_dec(m_ref, ct, sk) != 0 ||
            memcmp(m_got, m_ref, 32U) != 0) {
            fail("init_bytes decryption mismatch", s->name, 0);
        }

        uint16_t n0[LAT_MAX_K * LAT_N];
        uint16_t n1[LAT_MAX_K * LAT_N];
        uint16_t nsum[LAT_MAX_K * LAT_N];
        for (size_t j = 0; j < k_coeffs; j++) {
            n0[j] = rand_mod_q();
            n1[j] = rand_mod_q();
            nsum[j] = (uint16_t)((n0[j] + n1[j]) % LAT_Q);
        }
        lat_sk_share_t sn0;
        lat_sk_share_t sn1;
        lat_sk_share_t snsum;
        if (lat_sk_share_init_normal(&sn0, s->ps, n0) != 0 ||
            lat_sk_share_init_normal(&sn1, s->ps, n1) != 0 ||
            lat_sk_share_init_normal(&snsum, s->ps, nsum) != 0) {
            fail("lat_sk_share_init_normal failed", s->name, 0);
        }
        uint16_t wn0[LAT_N];
        uint16_t wn1[LAT_N];
        uint16_t wnsum[LAT_N];
        if (lat_w_share(0U, &sn0, ct, wn0) != 0 ||
            lat_w_share(1U, &sn1, ct, wn1) != 0 ||
            lat_w_share(0U, &snsum, ct, wnsum) != 0) {
            fail("lat_w_share normal domain failed", s->name, 0);
        }
        for (size_t j = 0; j < LAT_N; j++) {
            if (((wn0[j] + wn1[j]) % LAT_Q) != wnsum[j]) {
                fail("normal-domain share additivity mismatch", s->name,
                     0);
            }
        }

        /* Unaligned lat_sk_share_t test. */
        _Alignas(32) uint8_t raw[sizeof(lat_sk_share_t) + 32U];
        lat_sk_share_t *unaligned = (lat_sk_share_t *)(void *)(raw + 8U);
        if (lat_sk_share_init_ntt(unaligned, s->ps, s_hat) != 0) {
            fail("unaligned lat_sk_share_init_ntt failed", s->name, 0);
        }
        if (lat_w_share(0U, unaligned, ct, w0) != 0 ||
            lat_compress_msg(w0, m_got) != 0 ||
            memcmp(m_got, m_ref, 32U) != 0) {
            fail("unaligned lat_w_share mismatch", s->name, 0);
        }
        lat_sk_share_clear(unaligned);
    }

    lat_sk_share_clear(&sh0);
    lat_sk_share_clear(&sh1);
}

/* Test (b): L(y, e1, e2, m') compressed matches K-PKE.Encrypt(ek, m,
 * coins). */
static void test_reenc_matches_encrypt(const scheme_desc_t *s)
{
    lat_params_t p;
    if (lat_params_get(s->ps, &p) != 0) {
        fail("lat_params_get failed", s->name, 0);
    }

    uint8_t ek[MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM1024_SECRETKEYBYTES];
    uint8_t ct_ref[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ct_got[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ct_kem[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss[MLKEM_BYTES];
    uint8_t m[32];
    uint8_t coins[32];
    uint16_t y[LAT_MAX_K * LAT_N];
    uint16_t e1[LAT_MAX_K * LAT_N];
    uint16_t e2[LAT_N];
    uint16_t m_bits[LAT_N];
    uint16_t u_out[LAT_MAX_K * LAT_N];
    uint16_t v_out[LAT_N];
    uint16_t x_flat[(2U * LAT_MAX_K + 2U) * LAT_N];
    uint16_t out_flat[(LAT_MAX_K + 1U) * LAT_N];
    lat_reenc_key_t key;

    size_t k_coeffs = (size_t)p.k * LAT_N;

    for (unsigned iter = 0; iter < NROUNDS; iter++) {
        if (s->keypair(ek, sk) != 0) {
            fail("keypair failed", s->name, iter);
        }
        if (lat_reenc_key_init(&key, s->ps, ek) != 0) {
            fail("lat_reenc_key_init failed", s->name, iter);
        }

        randombytes(m, sizeof(m));
        randombytes(coins, sizeof(coins));

        if (s->indcpa_enc(ct_ref, m, ek, coins) != 0) {
            fail("indcpa_enc failed", s->name, iter);
        }

        uint8_t nonce = 0;
        for (unsigned i = 0; i < p.k; i++) {
            sample_cbd_from_prf(y + (size_t)i * LAT_N, coins, nonce++,
                                p.eta1);
        }
        for (unsigned i = 0; i < p.k; i++) {
            sample_cbd_from_prf(e1 + (size_t)i * LAT_N, coins, nonce++,
                                p.eta2);
        }
        sample_cbd_from_prf(e2, coins, nonce++, p.eta2);

        for (size_t j = 0; j < LAT_N; j++) {
            m_bits[j] = (uint16_t)((m[j >> 3] >> (j & 7U)) & 1U);
        }

        if (lat_reenc_eval(&key, y, e1, e2, m_bits, u_out, v_out) != 0) {
            fail("lat_reenc_eval failed", s->name, iter);
        }
        for (size_t j = 0; j < k_coeffs; j++) {
            if (u_out[j] >= LAT_Q) {
                fail("u_out non-canonical", s->name, iter);
            }
        }
        for (size_t j = 0; j < LAT_N; j++) {
            if (v_out[j] >= LAT_Q) {
                fail("v_out non-canonical", s->name, iter);
            }
        }

        if (lat_compress_ciphertext(s->ps, u_out, v_out, ct_got) != 0) {
            fail("lat_compress_ciphertext failed", s->name, iter);
        }
        if (memcmp(ct_got, ct_ref, p.ct_bytes) != 0) {
            fail("compressed L(y,e1,e2,m') != indcpa_enc(ek,m,coins)",
                 s->name, iter);
        }

        /* Verify flat wrapper yields identical output. */
        memcpy(x_flat, y, k_coeffs * sizeof(uint16_t));
        memcpy(x_flat + k_coeffs, e1, k_coeffs * sizeof(uint16_t));
        memcpy(x_flat + 2U * k_coeffs, e2, LAT_N * sizeof(uint16_t));
        memcpy(x_flat + 2U * k_coeffs + LAT_N, m_bits,
               LAT_N * sizeof(uint16_t));
        if (lat_reenc_eval_flat(&key, x_flat, out_flat) != 0) {
            fail("lat_reenc_eval_flat failed", s->name, iter);
        }
        if (memcmp(out_flat, u_out, k_coeffs * sizeof(uint16_t)) != 0 ||
            memcmp(out_flat + k_coeffs, v_out, LAT_N * sizeof(uint16_t)) !=
                0) {
            fail("lat_reenc_eval_flat mismatch", s->name, iter);
        }

        /* Every uncompressed (u', v') coeff must satisfy its preimage
         * bound. */
        for (size_t idx = 0; idx < k_coeffs + LAT_N; idx++) {
            lat_interval_t iv;
            if (lat_reenc_compare_bounds(s->ps, ct_ref, idx, &iv) != 0) {
                fail("lat_reenc_compare_bounds failed", s->name, iter);
            }
            uint16_t val = out_flat[idx];
            uint8_t in_iv =
                (uint8_t)(((val < iv.lo) ^ (val < iv.hi) ^ iv.wrap) & 1U);
            if (in_iv != 1U) {
                fail("valid (u', v') coeff outside preimage interval",
                     s->name, iter);
            }
        }

        /* Also cross-check against full ML-KEM.Encaps_internal on iter
         * < 20. */
        if (iter < 20U) {
            uint8_t h_ek[32];
            uint8_t g_in[64];
            uint8_t g_out[64];
            if (s->enc_derand(ct_kem, ss, ek, m) != 0) {
                fail("enc_derand failed", s->name, iter);
            }
            mlk_sha3_256(h_ek, ek, p.ek_bytes);
            memcpy(g_in, m, 32U);
            memcpy(g_in + 32U, h_ek, 32U);
            mlk_sha3_512(g_out, g_in, sizeof(g_in));
            const uint8_t *r_coins = g_out + 32U;

            nonce = 0;
            for (unsigned i = 0; i < p.k; i++) {
                sample_cbd_from_prf(y + (size_t)i * LAT_N, r_coins,
                                    nonce++, p.eta1);
            }
            for (unsigned i = 0; i < p.k; i++) {
                sample_cbd_from_prf(e1 + (size_t)i * LAT_N, r_coins,
                                    nonce++, p.eta2);
            }
            sample_cbd_from_prf(e2, r_coins, nonce++, p.eta2);

            if (lat_reenc_eval(&key, y, e1, e2, m_bits, u_out, v_out) !=
                    0 ||
                lat_compress_ciphertext(s->ps, u_out, v_out, ct_got) !=
                    0 ||
                memcmp(ct_got, ct_kem, p.ct_bytes) != 0) {
                fail("compressed L != ML-KEM.Encaps_internal", s->name,
                     iter);
            }
        }
    }

    /* Unaligned lat_reenc_key_t check (offset +8 from 32-byte boundary).
     */
    {
        _Alignas(32) uint8_t raw[sizeof(lat_reenc_key_t) + 32U];
        lat_reenc_key_t *unaligned = (lat_reenc_key_t *)(void *)(raw + 8U);
        uint16_t out_u[(LAT_MAX_K + 1U) * LAT_N];
        if (lat_reenc_key_init(unaligned, s->ps, ek) != 0 ||
            lat_reenc_eval_flat(unaligned, x_flat, out_u) != 0) {
            fail("unaligned lat_reenc_key failed", s->name, 0);
        }
        if (memcmp(out_u, out_flat,
                   (k_coeffs + LAT_N) * sizeof(uint16_t)) != 0) {
            fail("unaligned lat_reenc_eval mismatch", s->name, 0);
        }
    }
}

/* Test (c): Linearity L(x + r) - L(r) = L(x) (mod q) on arbitrary x, r. */
static void test_linearity(const scheme_desc_t *s)
{
    lat_params_t p;
    if (lat_params_get(s->ps, &p) != 0) {
        fail("lat_params_get failed", s->name, 0);
    }

    uint8_t ek[MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM1024_SECRETKEYBYTES];
    lat_reenc_key_t key;
    size_t n_in = p.reenc_in_polys * LAT_N;
    size_t n_out = p.reenc_out_polys * LAT_N;

    uint16_t x[(2U * LAT_MAX_K + 2U) * LAT_N];
    uint16_t r[(2U * LAT_MAX_K + 2U) * LAT_N];
    uint16_t xr[(2U * LAT_MAX_K + 2U) * LAT_N];
    uint16_t lx[(LAT_MAX_K + 1U) * LAT_N];
    uint16_t lr[(LAT_MAX_K + 1U) * LAT_N];
    uint16_t lxr[(LAT_MAX_K + 1U) * LAT_N];

    if (s->keypair(ek, sk) != 0) {
        fail("keypair failed", s->name, 0);
    }
    if (lat_reenc_key_init(&key, s->ps, ek) != 0) {
        fail("lat_reenc_key_init failed", s->name, 0);
    }

    /* L(0) == 0 check. */
    memset(x, 0, n_in * sizeof(uint16_t));
    if (lat_reenc_eval_flat(&key, x, lx) != 0) {
        fail("L(0) eval failed", s->name, 0);
    }
    for (size_t j = 0; j < n_out; j++) {
        if (lx[j] != 0U) {
            fail("L(0) != 0", s->name, 0);
        }
    }

    for (unsigned iter = 0; iter < NROUNDS; iter++) {
        if (iter == 0U) {
            /* Extremal stress test: all q - 1 = 3328. */
            for (size_t j = 0; j < n_in; j++) {
                x[j] = (uint16_t)(LAT_Q - 1U);
                r[j] = (uint16_t)(LAT_Q - 1U);
            }
        } else if (iter == 1U) {
            /* Alternating extremal values (0, q-1, 1664, 1665). */
            static const uint16_t vals[4] = {0U, 3328U, 1664U, 1665U};
            for (size_t j = 0; j < n_in; j++) {
                x[j] = vals[j & 3U];
                r[j] = vals[(j + 1U) & 3U];
            }
        } else {
            if ((iter % 25U) == 0U) {
                if (s->keypair(ek, sk) != 0 ||
                    lat_reenc_key_init(&key, s->ps, ek) != 0) {
                    fail("keypair/key_init failed", s->name, iter);
                }
            }
            for (size_t j = 0; j < n_in; j++) {
                x[j] = rand_mod_q();
                r[j] = rand_mod_q();
            }
        }

        for (size_t j = 0; j < n_in; j++) {
            xr[j] = (uint16_t)((x[j] + r[j]) % LAT_Q);
        }

        if (lat_reenc_eval_flat(&key, x, lx) != 0 ||
            lat_reenc_eval_flat(&key, r, lr) != 0 ||
            lat_reenc_eval_flat(&key, xr, lxr) != 0) {
            fail("lat_reenc_eval_flat failed", s->name, iter);
        }

        for (size_t j = 0; j < n_out; j++) {
            if (lx[j] >= LAT_Q || lr[j] >= LAT_Q || lxr[j] >= LAT_Q) {
                fail("L output non-canonical", s->name, iter);
            }
            uint16_t diff = (uint16_t)((lxr[j] + LAT_Q - lr[j]) % LAT_Q);
            if (diff != lx[j]) {
                fail("linearity failed: L(x + r) - L(r) != L(x)", s->name,
                     iter);
            }
        }

        /* Also check homogeneity L(alpha * x) == alpha * L(x) on 10 iters.
         */
        if (iter < 10U) {
            uint16_t alpha = rand_mod_q();
            for (size_t j = 0; j < n_in; j++) {
                xr[j] = (uint16_t)(((uint32_t)alpha * x[j]) % LAT_Q);
            }
            if (lat_reenc_eval_flat(&key, xr, lxr) != 0) {
                fail("homogeneity eval failed", s->name, iter);
            }
            for (size_t j = 0; j < n_out; j++) {
                uint16_t exp =
                    (uint16_t)(((uint32_t)alpha * lx[j]) % LAT_Q);
                if (lxr[j] != exp) {
                    fail("homogeneity L(alpha*x) != alpha*L(x)", s->name,
                         iter);
                }
            }
        }
    }

    /* Non-canonical input rejection test. */
    memset(x, 0, n_in * sizeof(uint16_t));
    x[n_in - 1U] = (uint16_t)LAT_Q;
    if (lat_reenc_eval_flat(&key, x, lx) == 0) {
        fail("accepted non-canonical m' == q", s->name, 0);
    }
    x[n_in - 1U] = 0U;
    x[0] = (uint16_t)LAT_Q;
    if (lat_reenc_eval_flat(&key, x, lx) == 0) {
        fail("accepted non-canonical y == q", s->name, 0);
    }
}

/* Exhaustive C verification of bounds for every d in {1..11}. */
static void test_bounds_exhaustive(void)
{
    for (unsigned d = 1U; d <= 11U; d++) {
        uint32_t m = 1U << d;
        for (uint32_t digit = 0; digit < m; digit++) {
            lat_interval_t iv;
            if (lat_compress_preimage_bounds(d, (uint16_t)digit, &iv) !=
                0) {
                fail("lat_compress_preimage_bounds failed", "bounds", d);
            }
            if (iv.lo >= 4096U || iv.hi >= 4096U) {
                fail("bound exceeds 12 bits", "bounds", d);
            }
            if (iv.wrap != (uint8_t)(iv.lo > iv.hi ? 1U : 0U)) {
                fail("wrap bit mismatch", "bounds", d);
            }
            for (uint16_t x = 0; x < LAT_Q; x++) {
                uint8_t in_iv =
                    (uint8_t)(((x < iv.lo) ^ (x < iv.hi) ^ iv.wrap) & 1U);
                uint8_t exp =
                    (ref_compress(d, x) == (uint16_t)digit) ? 1U : 0U;
                if (in_iv != exp) {
                    fail("interval membership != Compress_d(x) == digit",
                         "bounds", d);
                }
            }
        }
    }

    /* Verify lat_interval_shift on representative intervals across all d.
     */
    static const unsigned ds[5] = {1U, 4U, 5U, 10U, 11U};
    for (size_t di = 0; di < 5U; di++) {
        unsigned d = ds[di];
        uint32_t m = 1U << d;
        uint16_t sample_digits[5] = {
            0U,
            1U,
            (uint16_t)(m / 2U),
            (uint16_t)(m - 2U),
            (uint16_t)(m - 1U),
        };
        for (size_t si = 0; si < 5U; si++) {
            uint16_t digit = sample_digits[si] & (uint16_t)(m - 1U);
            lat_interval_t iv;
            if (lat_compress_preimage_bounds(d, digit, &iv) != 0) {
                fail("bounds failed in shift test", "bounds", d);
            }
            uint16_t deltas[4] = {0U, 1U, 3328U, rand_mod_q()};
            for (size_t ti = 0; ti < 4U; ti++) {
                lat_interval_t sh;
                if (lat_interval_shift(&iv, deltas[ti], &sh) != 0) {
                    fail("lat_interval_shift failed", "bounds", d);
                }
                for (uint16_t r = 0; r < LAT_Q; r++) {
                    uint16_t u =
                        (uint16_t)((deltas[ti] + LAT_Q - r) % LAT_Q);
                    uint8_t in_sh =
                        (uint8_t)(((r < sh.lo) ^ (r < sh.hi) ^ sh.wrap) &
                                  1U);
                    uint8_t exp = (ref_compress(d, u) == digit) ? 1U : 0U;
                    if (in_sh != exp) {
                        fail("shifted interval mismatch", "bounds", d);
                    }
                }
            }
        }
    }
}

static int parse_hex(const char *hex, uint8_t *out, size_t expected_len)
{
    if (strlen(hex) != expected_len * 2U) {
        return -1;
    }
    for (size_t i = 0; i < expected_len; i++) {
        unsigned hi;
        unsigned lo;
        char c0 = hex[2U * i];
        char c1 = hex[2U * i + 1U];
        if (c0 >= '0' && c0 <= '9') {
            hi = (unsigned)(c0 - '0');
        } else if (c0 >= 'a' && c0 <= 'f') {
            hi = (unsigned)(c0 - 'a' + 10);
        } else if (c0 >= 'A' && c0 <= 'F') {
            hi = (unsigned)(c0 - 'A' + 10);
        } else {
            return -1;
        }
        if (c1 >= '0' && c1 <= '9') {
            lo = (unsigned)(c1 - '0');
        } else if (c1 >= 'a' && c1 <= 'f') {
            lo = (unsigned)(c1 - 'a' + 10);
        } else if (c1 >= 'A' && c1 <= 'F') {
            lo = (unsigned)(c1 - 'A' + 10);
        } else {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/*
 * CLI helper modes for Python cross-checking against tools/circuits:
 *   --bounds-digits: reads "<d> <digit>\n" lines from stdin and prints
 *                    "<lo> <hi> <wrap>\n" for each.
 *   --bounds-ct <512|768|1024> <ct_hex> [delta_comma_list]:
 *                    prints "<lo> <hi> <wrap>\n" for every coefficient.
 */
static int run_bounds_digits_cli(void)
{
    unsigned d;
    unsigned digit;
    while (scanf("%u %u", &d, &digit) == 2) {
        lat_interval_t iv;
        if (lat_compress_preimage_bounds(d, (uint16_t)digit, &iv) != 0) {
            fprintf(stderr, "ERROR: invalid d=%u digit=%u\n", d, digit);
            return EXIT_FAILURE;
        }
        printf("%u %u %u\n", (unsigned)iv.lo, (unsigned)iv.hi,
               (unsigned)iv.wrap);
    }
    return EXIT_SUCCESS;
}

static int run_bounds_ct_cli(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr,
                "usage: --bounds-ct <512|768|1024> <ct_hex> "
                "[--shifted]\n");
        return EXIT_FAILURE;
    }
    int ps_num = atoi(argv[2]);
    lat_paramset_t ps = (lat_paramset_t)ps_num;
    lat_params_t p;
    if (lat_params_get(ps, &p) != 0) {
        fprintf(stderr, "ERROR: invalid paramset %d\n", ps_num);
        return EXIT_FAILURE;
    }
    uint8_t ct[MLKEM1024_CIPHERTEXTBYTES];
    if (parse_hex(argv[3], ct, p.ct_bytes) != 0) {
        fprintf(stderr, "ERROR: invalid ct_hex\n");
        return EXIT_FAILURE;
    }

    size_t n_tot = ((size_t)p.k + 1U) * LAT_N;
    uint16_t deltas[(LAT_MAX_K + 1U) * LAT_N];
    const uint16_t *delta_ptr = NULL;
    if (argc >= 5 && strcmp(argv[4], "--shifted") == 0) {
        for (size_t i = 0; i < n_tot; i++) {
            unsigned v;
            if (scanf("%u", &v) != 1 || v >= LAT_Q) {
                fprintf(stderr, "ERROR: expected %zu delta values\n",
                        n_tot);
                return EXIT_FAILURE;
            }
            deltas[i] = (uint16_t)v;
        }
        delta_ptr = deltas;
    }

    lat_interval_t all[(LAT_MAX_K + 1U) * LAT_N];
    if (lat_reenc_compare_bounds_all(ps, ct, delta_ptr, all) != 0) {
        fprintf(stderr, "ERROR: lat_reenc_compare_bounds_all failed\n");
        return EXIT_FAILURE;
    }

    /* Cross-check per-index call against batch call when unshifted. */
    for (size_t i = 0; i < n_tot; i++) {
        lat_interval_t iv;
        if (lat_reenc_compare_bounds(ps, ct, i, &iv) != 0) {
            fprintf(stderr, "ERROR: lat_reenc_compare_bounds failed\n");
            return EXIT_FAILURE;
        }
        if (delta_ptr != NULL) {
            lat_interval_t sh;
            if (lat_interval_shift(&iv, delta_ptr[i], &sh) != 0) {
                fprintf(stderr, "ERROR: lat_interval_shift failed\n");
                return EXIT_FAILURE;
            }
            iv = sh;
        }
        if (iv.lo != all[i].lo || iv.hi != all[i].hi ||
            iv.wrap != all[i].wrap) {
            fprintf(stderr, "ERROR: batch vs per-index mismatch at %zu\n",
                    i);
            return EXIT_FAILURE;
        }
        printf("%u %u %u\n", (unsigned)iv.lo, (unsigned)iv.hi,
               (unsigned)iv.wrap);
    }
    return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--bounds-digits") == 0) {
        return run_bounds_digits_cli();
    }
    if (argc >= 2 && strcmp(argv[1], "--bounds-ct") == 0) {
        return run_bounds_ct_cli(argc, argv);
    }

    printf("Lattice arithmetic test (backend=%s)\n", lat_backend_name());
    for (size_t i = 0; i < 3U; i++) {
        test_w_share(&schemes[i]);
        test_reenc_matches_encrypt(&schemes[i]);
        test_linearity(&schemes[i]);
        printf("  %s: w_share (%u), reenc (%u), linearity (%u) ok\n",
               schemes[i].name, NROUNDS, NROUNDS, NROUNDS);
    }
    test_bounds_exhaustive();
    printf("  bounds: exhaustive d=1..11 + shift ok\n");
    return EXIT_SUCCESS;
}
