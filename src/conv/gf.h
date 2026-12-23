/* GF(2^128) = GF(2)[X]/(X^128 + X^7 + X^2 + X + 1). Bit i of a block
 * (lo holds bits 0..63) is the coefficient of X^i, so field addition is
 * the XOR used by the IT-MAC relation M = K xor x Delta. */
#ifndef CONV_GF_H
#define CONV_GF_H
#include <stdint.h>

#include "gc.h"

#if defined(__PCLMUL__) && defined(__SSE2__)
#    include <emmintrin.h>
#    include <wmmintrin.h>
#    define CONV_GF_BACKEND "pclmul"
#elif defined(__aarch64__) && \
    (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
#    include <arm_neon.h>
#    define CONV_GF_BACKEND "pmull"
#else
#    define CONV_GF_BACKEND "portable"
#endif

/* Unreduced product: w[0] holds bits 0..63, w[3] bits 192..255. */
typedef struct {
    uint64_t w[4];
} gf_wide;

static inline gc_block gf_xor(gc_block a, gc_block b)
{
    gc_block r = {a.lo ^ b.lo, a.hi ^ b.hi};
    return r;
}
/* Branch-free select: bit ? a : 0. */
static inline gc_block gf_select(gc_block a, unsigned bit)
{
    uint64_t m = (uint64_t)0 - (uint64_t)(bit & 1);
    gc_block r = {a.lo & m, a.hi & m};
    return r;
}
static inline void gf_wide_xor(gf_wide *acc, gf_wide x)
{
    acc->w[0] ^= x.w[0];
    acc->w[1] ^= x.w[1];
    acc->w[2] ^= x.w[2];
    acc->w[3] ^= x.w[3];
}

/* Constant-time carry-less 64x64 multiplication. */
static inline void gf_clmul64_portable(uint64_t a, uint64_t b,
                                       uint64_t *lo, uint64_t *hi)
{
    uint64_t l = 0, h = 0;
    for (unsigned i = 0; i < 64; ++i) {
        uint64_t m = (uint64_t)0 - ((b >> i) & 1);
        l ^= (a << i) & m;
        if (i)
            h ^= (a >> (64 - i)) & m;
    }
    *lo = l;
    *hi = h;
}
static inline gf_wide gf_clmul_portable(gc_block a, gc_block b)
{
    uint64_t l0, h0, l1, h1, l2, h2, l3, h3;
    gf_clmul64_portable(a.lo, b.lo, &l0, &h0);
    gf_clmul64_portable(a.hi, b.lo, &l1, &h1);
    gf_clmul64_portable(a.lo, b.hi, &l2, &h2);
    gf_clmul64_portable(a.hi, b.hi, &l3, &h3);
    gf_wide r = {{l0, h0 ^ l1 ^ l2, h1 ^ h2 ^ l3, h3}};
    return r;
}

static inline gf_wide gf_clmul(gc_block a, gc_block b)
{
#if defined(__PCLMUL__) && defined(__SSE2__)
    __m128i x = _mm_set_epi64x((long long)a.hi, (long long)a.lo);
    __m128i y = _mm_set_epi64x((long long)b.hi, (long long)b.lo);
    __m128i t0 = _mm_clmulepi64_si128(x, y, 0x00);
    __m128i t1 = _mm_xor_si128(_mm_clmulepi64_si128(x, y, 0x10),
                               _mm_clmulepi64_si128(x, y, 0x01));
    __m128i t3 = _mm_clmulepi64_si128(x, y, 0x11);
    t0 = _mm_xor_si128(t0, _mm_slli_si128(t1, 8));
    t3 = _mm_xor_si128(t3, _mm_srli_si128(t1, 8));
    gf_wide r;
    _mm_storeu_si128((__m128i *)(void *)&r.w[0], t0);
    _mm_storeu_si128((__m128i *)(void *)&r.w[2], t3);
    return r;
#elif defined(__aarch64__) && \
    (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO))
    poly128_t p0 = vmull_p64((poly64_t)a.lo, (poly64_t)b.lo);
    poly128_t p1 = vmull_p64((poly64_t)a.hi, (poly64_t)b.lo);
    poly128_t p2 = vmull_p64((poly64_t)a.lo, (poly64_t)b.hi);
    poly128_t p3 = vmull_p64((poly64_t)a.hi, (poly64_t)b.hi);
    uint64x2_t q0 = vreinterpretq_u64_p128(p0);
    uint64x2_t q1 =
        veorq_u64(vreinterpretq_u64_p128(p1), vreinterpretq_u64_p128(p2));
    uint64x2_t q3 = vreinterpretq_u64_p128(p3);
    gf_wide r = {{vgetq_lane_u64(q0, 0),
                  vgetq_lane_u64(q0, 1) ^ vgetq_lane_u64(q1, 0),
                  vgetq_lane_u64(q3, 0) ^ vgetq_lane_u64(q1, 1),
                  vgetq_lane_u64(q3, 1)}};
    return r;
#else
    return gf_clmul_portable(a, b);
#endif
}

/* Reduction by X^128 = X^7 + X^2 + X + 1 (0x87). */
static inline gc_block gf_reduce(gf_wide x)
{
    uint64_t h0 = x.w[2], h1 = x.w[3];
    /* h1 * 0x87 spans bits 64..198 of the product's upper half. */
    uint64_t a_lo = h1 ^ (h1 << 1) ^ (h1 << 2) ^ (h1 << 7);
    uint64_t a_hi = (h1 >> 63) ^ (h1 >> 62) ^ (h1 >> 57);
    uint64_t b_lo = h0 ^ (h0 << 1) ^ (h0 << 2) ^ (h0 << 7);
    uint64_t b_hi = (h0 >> 63) ^ (h0 >> 62) ^ (h0 >> 57);
    uint64_t c = a_hi ^ (a_hi << 1) ^ (a_hi << 2) ^ (a_hi << 7);
    gc_block r = {x.w[0] ^ b_lo ^ c, x.w[1] ^ b_hi ^ a_lo};
    return r;
}
static inline gc_block gf_mul(gc_block a, gc_block b)
{
    return gf_reduce(gf_clmul(a, b));
}
/* Multiplication by X. */
static inline gc_block gf_mulx(gc_block a)
{
    uint64_t carry = a.hi >> 63;
    gc_block r = {(a.lo << 1) ^ (((uint64_t)0 - carry) & 0x87),
                  (a.hi << 1) | (a.lo >> 63)};
    return r;
}
#endif
