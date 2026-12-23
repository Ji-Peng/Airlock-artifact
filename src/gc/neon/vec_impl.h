/* Shared AArch64 NEON compiled-circuit XOR and masked-XOR helpers.
 * Included by kernel.c (ARMv8-A+crypto) and sha3.c
 * (ARMv8.2-A+crypto+sha3).
 */
#include <arm_neon.h>

#include "../internal.h"

#ifndef GC_NEON_V_TYPEDEF
#    define GC_NEON_V_TYPEDEF
typedef uint8x16_t V;
#endif
#define LOAD(p) vld1q_u8((const uint8_t *)(p))
#define STORE(p, x) vst1q_u8((uint8_t *)(p), (x))
#define XOR(a, b) veorq_u8((a), (b))
#define AND(a, b) vandq_u8((a), (b))

#ifdef GC_NEON_USE_SHA3
#    define XOR3(a, b, c) veor3q_u8((a), (b), (c))
#    define XOR4(a, b, c, d) veor3q_u8(veorq_u8((a), (b)), (c), (d))
#    define XOR5(a, b, c, d, e) \
        veor3q_u8(veor3q_u8((a), (b), (c)), (d), (e))
#    define XOR6(a, b, c, d, e, f) \
        veor3q_u8(veor3q_u8((a), (b), (c)), veorq_u8((d), (e)), (f))
#    define XOR7(a, b, c, d, e, f, g) \
        veor3q_u8(veor3q_u8((a), (b), (c)), veor3q_u8((d), (e), (f)), (g))
#    define XOR8(a, b, c, d, e, f, g, h)                              \
        veor3q_u8(veor3q_u8((a), (b), (c)), veor3q_u8((d), (e), (f)), \
                  veorq_u8((g), (h)))
#else
#    define XOR3(a, b, c) veorq_u8(veorq_u8((a), (b)), (c))
#    define XOR4(a, b, c, d) \
        veorq_u8(veorq_u8((a), (b)), veorq_u8((c), (d)))
#    define XOR5(a, b, c, d, e) \
        veorq_u8(veorq_u8(veorq_u8((a), (b)), veorq_u8((c), (d))), (e))
#    define XOR6(a, b, c, d, e, f)                                 \
        veorq_u8(veorq_u8(veorq_u8((a), (b)), veorq_u8((c), (d))), \
                 veorq_u8((e), (f)))
#    define XOR7(a, b, c, d, e, f, g)                              \
        veorq_u8(veorq_u8(veorq_u8((a), (b)), veorq_u8((c), (d))), \
                 veorq_u8(veorq_u8((e), (f)), (g)))
#    define XOR8(a, b, c, d, e, f, g, h)                           \
        veorq_u8(veorq_u8(veorq_u8((a), (b)), veorq_u8((c), (d))), \
                 veorq_u8(veorq_u8((e), (f)), veorq_u8((g), (h))))
#endif

static inline void neon_vec_blk_xor(size_t len, uint32_t ar,
                                    const uint32_t *tp, gc_block *w,
                                    gc_block *dst)
{
    size_t i = 0;
    if (ar == 2) {
        const gc_block *p0 = w + tp[0];
        const gc_block *p1 = w + tp[1];
        for (; i + 4 <= len; i += 4) {
            V v0 = XOR(LOAD(p0 + i + 0), LOAD(p1 + i + 0));
            V v1 = XOR(LOAD(p0 + i + 1), LOAD(p1 + i + 1));
            V v2 = XOR(LOAD(p0 + i + 2), LOAD(p1 + i + 2));
            V v3 = XOR(LOAD(p0 + i + 3), LOAD(p1 + i + 3));
            STORE(dst + i + 0, v0);
            STORE(dst + i + 1, v1);
            STORE(dst + i + 2, v2);
            STORE(dst + i + 3, v3);
        }
        for (; i < len; i++)
            STORE(dst + i, XOR(LOAD(p0 + i), LOAD(p1 + i)));
    } else if (ar == 3) {
        const gc_block *p0 = w + tp[0];
        const gc_block *p1 = w + tp[1];
        const gc_block *p2 = w + tp[2];
        for (; i + 4 <= len; i += 4) {
            V v0 =
                XOR3(LOAD(p0 + i + 0), LOAD(p1 + i + 0), LOAD(p2 + i + 0));
            V v1 =
                XOR3(LOAD(p0 + i + 1), LOAD(p1 + i + 1), LOAD(p2 + i + 1));
            V v2 =
                XOR3(LOAD(p0 + i + 2), LOAD(p1 + i + 2), LOAD(p2 + i + 2));
            V v3 =
                XOR3(LOAD(p0 + i + 3), LOAD(p1 + i + 3), LOAD(p2 + i + 3));
            STORE(dst + i + 0, v0);
            STORE(dst + i + 1, v1);
            STORE(dst + i + 2, v2);
            STORE(dst + i + 3, v3);
        }
        for (; i < len; i++)
            STORE(dst + i, XOR3(LOAD(p0 + i), LOAD(p1 + i), LOAD(p2 + i)));
    } else if (ar == 4) {
        const gc_block *p0 = w + tp[0];
        const gc_block *p1 = w + tp[1];
        const gc_block *p2 = w + tp[2];
        const gc_block *p3 = w + tp[3];
        for (; i + 2 <= len; i += 2) {
            V v0 = XOR4(LOAD(p0 + i + 0), LOAD(p1 + i + 0),
                        LOAD(p2 + i + 0), LOAD(p3 + i + 0));
            V v1 = XOR4(LOAD(p0 + i + 1), LOAD(p1 + i + 1),
                        LOAD(p2 + i + 1), LOAD(p3 + i + 1));
            STORE(dst + i + 0, v0);
            STORE(dst + i + 1, v1);
        }
        for (; i < len; i++)
            STORE(dst + i, XOR4(LOAD(p0 + i), LOAD(p1 + i), LOAD(p2 + i),
                                LOAD(p3 + i)));
    } else if (ar == 5) {
        const gc_block *p0 = w + tp[0];
        const gc_block *p1 = w + tp[1];
        const gc_block *p2 = w + tp[2];
        const gc_block *p3 = w + tp[3];
        const gc_block *p4 = w + tp[4];
        for (; i + 2 <= len; i += 2) {
            V v0 =
                XOR5(LOAD(p0 + i + 0), LOAD(p1 + i + 0), LOAD(p2 + i + 0),
                     LOAD(p3 + i + 0), LOAD(p4 + i + 0));
            V v1 =
                XOR5(LOAD(p0 + i + 1), LOAD(p1 + i + 1), LOAD(p2 + i + 1),
                     LOAD(p3 + i + 1), LOAD(p4 + i + 1));
            STORE(dst + i + 0, v0);
            STORE(dst + i + 1, v1);
        }
        for (; i < len; i++)
            STORE(dst + i, XOR5(LOAD(p0 + i), LOAD(p1 + i), LOAD(p2 + i),
                                LOAD(p3 + i), LOAD(p4 + i)));
    } else if (ar == 6) {
        const gc_block *p0 = w + tp[0];
        const gc_block *p1 = w + tp[1];
        const gc_block *p2 = w + tp[2];
        const gc_block *p3 = w + tp[3];
        const gc_block *p4 = w + tp[4];
        const gc_block *p5 = w + tp[5];
        for (; i + 2 <= len; i += 2) {
            V v0 =
                XOR6(LOAD(p0 + i + 0), LOAD(p1 + i + 0), LOAD(p2 + i + 0),
                     LOAD(p3 + i + 0), LOAD(p4 + i + 0), LOAD(p5 + i + 0));
            V v1 =
                XOR6(LOAD(p0 + i + 1), LOAD(p1 + i + 1), LOAD(p2 + i + 1),
                     LOAD(p3 + i + 1), LOAD(p4 + i + 1), LOAD(p5 + i + 1));
            STORE(dst + i + 0, v0);
            STORE(dst + i + 1, v1);
        }
        for (; i < len; i++)
            STORE(dst + i, XOR6(LOAD(p0 + i), LOAD(p1 + i), LOAD(p2 + i),
                                LOAD(p3 + i), LOAD(p4 + i), LOAD(p5 + i)));
    } else if (ar == 7) {
        const gc_block *p0 = w + tp[0];
        const gc_block *p1 = w + tp[1];
        const gc_block *p2 = w + tp[2];
        const gc_block *p3 = w + tp[3];
        const gc_block *p4 = w + tp[4];
        const gc_block *p5 = w + tp[5];
        const gc_block *p6 = w + tp[6];
        for (; i < len; i++)
            STORE(dst + i, XOR7(LOAD(p0 + i), LOAD(p1 + i), LOAD(p2 + i),
                                LOAD(p3 + i), LOAD(p4 + i), LOAD(p5 + i),
                                LOAD(p6 + i)));
    } else if (ar == 8) {
        const gc_block *p0 = w + tp[0];
        const gc_block *p1 = w + tp[1];
        const gc_block *p2 = w + tp[2];
        const gc_block *p3 = w + tp[3];
        const gc_block *p4 = w + tp[4];
        const gc_block *p5 = w + tp[5];
        const gc_block *p6 = w + tp[6];
        const gc_block *p7 = w + tp[7];
        for (; i < len; i++)
            STORE(dst + i, XOR8(LOAD(p0 + i), LOAD(p1 + i), LOAD(p2 + i),
                                LOAD(p3 + i), LOAD(p4 + i), LOAD(p5 + i),
                                LOAD(p6 + i), LOAD(p7 + i)));
    } else {
        for (; i + 2 <= len; i += 2) {
            V a0 = XOR(LOAD(w + tp[0] + i + 0), LOAD(w + tp[1] + i + 0));
            V a1 = XOR(LOAD(w + tp[0] + i + 1), LOAD(w + tp[1] + i + 1));
            uint32_t p = 2;
            for (; p + 2 <= ar; p += 2) {
                a0 = XOR3(a0, LOAD(w + tp[p] + i + 0),
                          LOAD(w + tp[p + 1] + i + 0));
                a1 = XOR3(a1, LOAD(w + tp[p] + i + 1),
                          LOAD(w + tp[p + 1] + i + 1));
            }
            if (p < ar) {
                a0 = XOR(a0, LOAD(w + tp[p] + i + 0));
                a1 = XOR(a1, LOAD(w + tp[p] + i + 1));
            }
            STORE(dst + i + 0, a0);
            STORE(dst + i + 1, a1);
        }
        for (; i < len; i++) {
            V a0 = XOR(LOAD(w + tp[0] + i), LOAD(w + tp[1] + i));
            uint32_t p = 2;
            for (; p + 2 <= ar; p += 2)
                a0 =
                    XOR3(a0, LOAD(w + tp[p] + i), LOAD(w + tp[p + 1] + i));
            if (p < ar)
                a0 = XOR(a0, LOAD(w + tp[p] + i));
            STORE(dst + i, a0);
        }
    }
}

static inline void neon_vec_mask_xor(size_t len, uint32_t ar,
                                     const uint32_t *tp, uint8_t *mask,
                                     uint8_t *md)
{
    size_t i = 0;
    if (ar == 2) {
        const uint8_t *m0 = mask + tp[0];
        const uint8_t *m1 = mask + tp[1];
        for (; i + 32 <= len; i += 32) {
            V v0 = XOR(LOAD(m0 + i), LOAD(m1 + i));
            V v1 = XOR(LOAD(m0 + i + 16), LOAD(m1 + i + 16));
            STORE(md + i, v0);
            STORE(md + i + 16, v1);
        }
        for (; i + 16 <= len; i += 16)
            STORE(md + i, XOR(LOAD(m0 + i), LOAD(m1 + i)));
        if (i + 8 <= len) {
            vst1_u8(md + i, veor_u8(vld1_u8(m0 + i), vld1_u8(m1 + i)));
            i += 8;
        }
        for (; i < len; i++)
            md[i] = (uint8_t)(m0[i] ^ m1[i]);
    } else if (ar == 3) {
        const uint8_t *m0 = mask + tp[0];
        const uint8_t *m1 = mask + tp[1];
        const uint8_t *m2 = mask + tp[2];
        for (; i + 16 <= len; i += 16)
            STORE(md + i, XOR3(LOAD(m0 + i), LOAD(m1 + i), LOAD(m2 + i)));
        for (; i < len; i++)
            md[i] = (uint8_t)(m0[i] ^ m1[i] ^ m2[i]);
    } else if (ar == 4) {
        const uint8_t *m0 = mask + tp[0];
        const uint8_t *m1 = mask + tp[1];
        const uint8_t *m2 = mask + tp[2];
        const uint8_t *m3 = mask + tp[3];
        for (; i + 16 <= len; i += 16)
            STORE(md + i, XOR4(LOAD(m0 + i), LOAD(m1 + i), LOAD(m2 + i),
                               LOAD(m3 + i)));
        for (; i < len; i++)
            md[i] = (uint8_t)(m0[i] ^ m1[i] ^ m2[i] ^ m3[i]);
    } else if (ar == 5) {
        const uint8_t *m0 = mask + tp[0];
        const uint8_t *m1 = mask + tp[1];
        const uint8_t *m2 = mask + tp[2];
        const uint8_t *m3 = mask + tp[3];
        const uint8_t *m4 = mask + tp[4];
        for (; i + 16 <= len; i += 16)
            STORE(md + i, XOR5(LOAD(m0 + i), LOAD(m1 + i), LOAD(m2 + i),
                               LOAD(m3 + i), LOAD(m4 + i)));
        for (; i < len; i++)
            md[i] = (uint8_t)(m0[i] ^ m1[i] ^ m2[i] ^ m3[i] ^ m4[i]);
    } else if (ar == 6) {
        const uint8_t *m0 = mask + tp[0];
        const uint8_t *m1 = mask + tp[1];
        const uint8_t *m2 = mask + tp[2];
        const uint8_t *m3 = mask + tp[3];
        const uint8_t *m4 = mask + tp[4];
        const uint8_t *m5 = mask + tp[5];
        for (; i + 16 <= len; i += 16)
            STORE(md + i, XOR6(LOAD(m0 + i), LOAD(m1 + i), LOAD(m2 + i),
                               LOAD(m3 + i), LOAD(m4 + i), LOAD(m5 + i)));
        for (; i < len; i++)
            md[i] =
                (uint8_t)(m0[i] ^ m1[i] ^ m2[i] ^ m3[i] ^ m4[i] ^ m5[i]);
    } else if (ar == 7) {
        const uint8_t *m0 = mask + tp[0];
        const uint8_t *m1 = mask + tp[1];
        const uint8_t *m2 = mask + tp[2];
        const uint8_t *m3 = mask + tp[3];
        const uint8_t *m4 = mask + tp[4];
        const uint8_t *m5 = mask + tp[5];
        const uint8_t *m6 = mask + tp[6];
        for (; i + 16 <= len; i += 16)
            STORE(md + i, XOR7(LOAD(m0 + i), LOAD(m1 + i), LOAD(m2 + i),
                               LOAD(m3 + i), LOAD(m4 + i), LOAD(m5 + i),
                               LOAD(m6 + i)));
        for (; i < len; i++)
            md[i] = (uint8_t)(m0[i] ^ m1[i] ^ m2[i] ^ m3[i] ^ m4[i] ^
                              m5[i] ^ m6[i]);
    } else if (ar == 8) {
        const uint8_t *m0 = mask + tp[0];
        const uint8_t *m1 = mask + tp[1];
        const uint8_t *m2 = mask + tp[2];
        const uint8_t *m3 = mask + tp[3];
        const uint8_t *m4 = mask + tp[4];
        const uint8_t *m5 = mask + tp[5];
        const uint8_t *m6 = mask + tp[6];
        const uint8_t *m7 = mask + tp[7];
        for (; i + 16 <= len; i += 16)
            STORE(md + i, XOR8(LOAD(m0 + i), LOAD(m1 + i), LOAD(m2 + i),
                               LOAD(m3 + i), LOAD(m4 + i), LOAD(m5 + i),
                               LOAD(m6 + i), LOAD(m7 + i)));
        for (; i < len; i++)
            md[i] = (uint8_t)(m0[i] ^ m1[i] ^ m2[i] ^ m3[i] ^ m4[i] ^
                              m5[i] ^ m6[i] ^ m7[i]);
    } else {
        for (; i + 16 <= len; i += 16) {
            V acc = XOR(LOAD(mask + tp[0] + i), LOAD(mask + tp[1] + i));
            uint32_t p = 2;
            for (; p + 2 <= ar; p += 2)
                acc = XOR3(acc, LOAD(mask + tp[p] + i),
                           LOAD(mask + tp[p + 1] + i));
            if (p < ar)
                acc = XOR(acc, LOAD(mask + tp[p] + i));
            STORE(md + i, acc);
        }
        for (; i < len; i++) {
            uint8_t acc = (uint8_t)(mask[tp[0] + i] ^ mask[tp[1] + i]);
            for (uint32_t p = 2; p < ar; p++)
                acc ^= mask[tp[p] + i];
            md[i] = acc;
        }
    }
}

NEON_LINKAGE void NEON_FN(gc_run_vec_garble_neon)(size_t n_ops,
                                                  const gc_vec_xor_op *ops,
                                                  const uint32_t *terms,
                                                  gc_block *w)
{
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        neon_vec_blk_xor(vo->len, vo->arity, terms + vo->term_off, w,
                         w + vo->out_base);
    }
}

NEON_LINKAGE void NEON_FN(gc_run_vec_eval_neon)(size_t n_ops,
                                                const gc_vec_xor_op *ops,
                                                const uint32_t *terms,
                                                gc_block *w, uint8_t *mask)
{
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        neon_vec_blk_xor(vo->len, vo->arity, tp, w, w + vo->out_base);
        neon_vec_mask_xor(vo->len, vo->arity, tp, mask,
                          mask + vo->out_base);
    }
}

NEON_LINKAGE void NEON_FN(gc_run_vec_masks_neon)(size_t n_ops,
                                                 const gc_vec_xor_op *ops,
                                                 const uint32_t *terms,
                                                 uint8_t *mask)
{
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        neon_vec_mask_xor(vo->len, vo->arity, terms + vo->term_off, mask,
                          mask + vo->out_base);
    }
}

static const uint8_t neon_mxor_bit_pos[16] = {1, 2, 4, 8, 16, 32, 64, 128,
                                              1, 2, 4, 8, 16, 32, 64, 128};

static const uint8_t neon_mxor_byte_dup[4][16] = {
    {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1},
    {2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3},
    {4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5},
    {6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7}};

static inline V neon_expand_mask16(V mv, unsigned chunk, V bpos)
{
    V b = vqtbl1q_u8(mv, LOAD(neon_mxor_byte_dup[chunk]));
    return vtstq_u8(b, bpos);
}

static inline void neon_mxor_garble_one(const gc_vec_mxor_op *mo,
                                        gc_block *w)
{
    size_t n = mo->len;
    uint32_t nb = mo->nb;
    gc_block *dst = w + mo->out_base;
    const gc_block *p0 = w + mo->base[0];
    const gc_block *p1 = w + mo->base[1];
    uint64_t m0 = mo->bmask[0];
    uint64_t m1 = mo->bmask[1];
    uint64_t lm = (n == 64) ? ~UINT64_C(0) : ((UINT64_C(1) << n) - 1);
    int full01 = (nb >= 2) && ((m0 & lm) == lm) && ((m1 & lm) == lm);
    V bpos = LOAD(neon_mxor_bit_pos);
    size_t i = 0;

    if (nb == 4 && full01) {
        const gc_block *p2 = w + mo->base[2];
        const gc_block *p3 = w + mo->base[3];
        V mv2 = vreinterpretq_u8_u64(vdupq_n_u64(mo->bmask[2]));
        V mv3 = vreinterpretq_u8_u64(vdupq_n_u64(mo->bmask[3]));
        for (size_t base_i = 0; base_i + 4 <= n; base_i += 16) {
            unsigned ch = (unsigned)(base_i >> 4);
            V mm2 = neon_expand_mask16(mv2, ch, bpos);
            V mm3 = neon_expand_mask16(mv3, ch, bpos);
            size_t lim =
                (base_i + 16 <= n) ? (base_i + 16) : (n & ~(size_t)3);
            for (size_t j = base_i; j < lim; j += 4) {
                V r0 = XOR3(XOR(LOAD(p0 + j + 0), LOAD(p1 + j + 0)),
                            AND(LOAD(p2 + j + 0), vdupq_laneq_u8(mm2, 0)),
                            AND(LOAD(p3 + j + 0), vdupq_laneq_u8(mm3, 0)));
                V r1 = XOR3(XOR(LOAD(p0 + j + 1), LOAD(p1 + j + 1)),
                            AND(LOAD(p2 + j + 1), vdupq_laneq_u8(mm2, 1)),
                            AND(LOAD(p3 + j + 1), vdupq_laneq_u8(mm3, 1)));
                V r2 = XOR3(XOR(LOAD(p0 + j + 2), LOAD(p1 + j + 2)),
                            AND(LOAD(p2 + j + 2), vdupq_laneq_u8(mm2, 2)),
                            AND(LOAD(p3 + j + 2), vdupq_laneq_u8(mm3, 2)));
                V r3 = XOR3(XOR(LOAD(p0 + j + 3), LOAD(p1 + j + 3)),
                            AND(LOAD(p2 + j + 3), vdupq_laneq_u8(mm2, 3)),
                            AND(LOAD(p3 + j + 3), vdupq_laneq_u8(mm3, 3)));
                STORE(dst + j + 0, r0);
                STORE(dst + j + 1, r1);
                STORE(dst + j + 2, r2);
                STORE(dst + j + 3, r3);
                mm2 = vextq_u8(mm2, mm2, 4);
                mm3 = vextq_u8(mm3, mm3, 4);
            }
            i = lim;
        }
    } else if (nb == 3 && full01) {
        const gc_block *p2 = w + mo->base[2];
        V mv2 = vreinterpretq_u8_u64(vdupq_n_u64(mo->bmask[2]));
        for (size_t base_i = 0; base_i + 4 <= n; base_i += 16) {
            unsigned ch = (unsigned)(base_i >> 4);
            V mm2 = neon_expand_mask16(mv2, ch, bpos);
            size_t lim =
                (base_i + 16 <= n) ? (base_i + 16) : (n & ~(size_t)3);
            for (size_t j = base_i; j < lim; j += 4) {
                V r0 = XOR3(LOAD(p0 + j + 0), LOAD(p1 + j + 0),
                            AND(LOAD(p2 + j + 0), vdupq_laneq_u8(mm2, 0)));
                V r1 = XOR3(LOAD(p0 + j + 1), LOAD(p1 + j + 1),
                            AND(LOAD(p2 + j + 1), vdupq_laneq_u8(mm2, 1)));
                V r2 = XOR3(LOAD(p0 + j + 2), LOAD(p1 + j + 2),
                            AND(LOAD(p2 + j + 2), vdupq_laneq_u8(mm2, 2)));
                V r3 = XOR3(LOAD(p0 + j + 3), LOAD(p1 + j + 3),
                            AND(LOAD(p2 + j + 3), vdupq_laneq_u8(mm2, 3)));
                STORE(dst + j + 0, r0);
                STORE(dst + j + 1, r1);
                STORE(dst + j + 2, r2);
                STORE(dst + j + 3, r3);
                mm2 = vextq_u8(mm2, mm2, 4);
            }
            i = lim;
        }
    } else if (nb == 4) {
        const gc_block *p2 = w + mo->base[2];
        const gc_block *p3 = w + mo->base[3];
        V mv0 = vreinterpretq_u8_u64(vdupq_n_u64(m0));
        V mv1 = vreinterpretq_u8_u64(vdupq_n_u64(m1));
        V mv2 = vreinterpretq_u8_u64(vdupq_n_u64(mo->bmask[2]));
        V mv3 = vreinterpretq_u8_u64(vdupq_n_u64(mo->bmask[3]));
        for (size_t base_i = 0; base_i + 4 <= n; base_i += 16) {
            unsigned ch = (unsigned)(base_i >> 4);
            V mm0 = neon_expand_mask16(mv0, ch, bpos);
            V mm1 = neon_expand_mask16(mv1, ch, bpos);
            V mm2 = neon_expand_mask16(mv2, ch, bpos);
            V mm3 = neon_expand_mask16(mv3, ch, bpos);
            size_t lim =
                (base_i + 16 <= n) ? (base_i + 16) : (n & ~(size_t)3);
            for (size_t j = base_i; j < lim; j += 4) {
                V r0 = XOR4(AND(LOAD(p0 + j + 0), vdupq_laneq_u8(mm0, 0)),
                            AND(LOAD(p1 + j + 0), vdupq_laneq_u8(mm1, 0)),
                            AND(LOAD(p2 + j + 0), vdupq_laneq_u8(mm2, 0)),
                            AND(LOAD(p3 + j + 0), vdupq_laneq_u8(mm3, 0)));
                V r1 = XOR4(AND(LOAD(p0 + j + 1), vdupq_laneq_u8(mm0, 1)),
                            AND(LOAD(p1 + j + 1), vdupq_laneq_u8(mm1, 1)),
                            AND(LOAD(p2 + j + 1), vdupq_laneq_u8(mm2, 1)),
                            AND(LOAD(p3 + j + 1), vdupq_laneq_u8(mm3, 1)));
                V r2 = XOR4(AND(LOAD(p0 + j + 2), vdupq_laneq_u8(mm0, 2)),
                            AND(LOAD(p1 + j + 2), vdupq_laneq_u8(mm1, 2)),
                            AND(LOAD(p2 + j + 2), vdupq_laneq_u8(mm2, 2)),
                            AND(LOAD(p3 + j + 2), vdupq_laneq_u8(mm3, 2)));
                V r3 = XOR4(AND(LOAD(p0 + j + 3), vdupq_laneq_u8(mm0, 3)),
                            AND(LOAD(p1 + j + 3), vdupq_laneq_u8(mm1, 3)),
                            AND(LOAD(p2 + j + 3), vdupq_laneq_u8(mm2, 3)),
                            AND(LOAD(p3 + j + 3), vdupq_laneq_u8(mm3, 3)));
                STORE(dst + j + 0, r0);
                STORE(dst + j + 1, r1);
                STORE(dst + j + 2, r2);
                STORE(dst + j + 3, r3);
                mm0 = vextq_u8(mm0, mm0, 4);
                mm1 = vextq_u8(mm1, mm1, 4);
                mm2 = vextq_u8(mm2, mm2, 4);
                mm3 = vextq_u8(mm3, mm3, 4);
            }
            i = lim;
        }
    } else {
        V mv[4];
        for (uint32_t p = 0; p < nb; p++)
            mv[p] = vreinterpretq_u8_u64(vdupq_n_u64(mo->bmask[p]));
        for (size_t base_i = 0; base_i + 4 <= n; base_i += 16) {
            unsigned ch = (unsigned)(base_i >> 4);
            V mm[4];
            for (uint32_t p = 0; p < nb; p++)
                mm[p] = neon_expand_mask16(mv[p], ch, bpos);
            size_t lim =
                (base_i + 16 <= n) ? (base_i + 16) : (n & ~(size_t)3);
            for (size_t j = base_i; j < lim; j += 4) {
                V r0 = AND(LOAD(p0 + j + 0), vdupq_laneq_u8(mm[0], 0));
                V r1 = AND(LOAD(p0 + j + 1), vdupq_laneq_u8(mm[0], 1));
                V r2 = AND(LOAD(p0 + j + 2), vdupq_laneq_u8(mm[0], 2));
                V r3 = AND(LOAD(p0 + j + 3), vdupq_laneq_u8(mm[0], 3));
                for (uint32_t p = 1; p < nb; p++) {
                    const gc_block *pp = w + mo->base[p];
                    r0 = XOR(r0, AND(LOAD(pp + j + 0),
                                     vdupq_laneq_u8(mm[p], 0)));
                    r1 = XOR(r1, AND(LOAD(pp + j + 1),
                                     vdupq_laneq_u8(mm[p], 1)));
                    r2 = XOR(r2, AND(LOAD(pp + j + 2),
                                     vdupq_laneq_u8(mm[p], 2)));
                    r3 = XOR(r3, AND(LOAD(pp + j + 3),
                                     vdupq_laneq_u8(mm[p], 3)));
                }
                STORE(dst + j + 0, r0);
                STORE(dst + j + 1, r1);
                STORE(dst + j + 2, r2);
                STORE(dst + j + 3, r3);
                for (uint32_t p = 0; p < nb; p++)
                    mm[p] = vextq_u8(mm[p], mm[p], 4);
            }
            i = lim;
        }
    }

    for (; i < n; i++) {
        V acc = vdupq_n_u8(0);
        for (uint32_t p = 0; p < nb; p++) {
            uint8_t mb =
                (uint8_t)(0u - (unsigned)((mo->bmask[p] >> i) & 1));
            acc = XOR(acc, AND(LOAD(w + mo->base[p] + i), vdupq_n_u8(mb)));
        }
        STORE(dst + i, acc);
    }
}

NEON_LINKAGE void NEON_FN(gc_run_mxor_garble_neon)(
    size_t n_ops, const gc_vec_mxor_op *ops, gc_block *w)
{
    for (size_t mv = 0; mv < n_ops; mv++)
        neon_mxor_garble_one(&ops[mv], w);
}

static inline void neon_mxor_masks_one(const gc_vec_mxor_op *mo,
                                       uint8_t *mask, V bpos)
{
    size_t n = mo->len;
    uint32_t nb = mo->nb;
    uint8_t *mdst = mask + mo->out_base;
    V mv[4];
    for (uint32_t p = 0; p < nb; p++)
        mv[p] = vreinterpretq_u8_u64(vdupq_n_u64(mo->bmask[p]));

    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        unsigned ch = (unsigned)(i >> 4);
        V acc = AND(LOAD(mask + mo->base[0] + i),
                    neon_expand_mask16(mv[0], ch, bpos));
        if (nb == 4) {
            V t1 = AND(LOAD(mask + mo->base[1] + i),
                       neon_expand_mask16(mv[1], ch, bpos));
            V t2 = AND(LOAD(mask + mo->base[2] + i),
                       neon_expand_mask16(mv[2], ch, bpos));
            V t3 = AND(LOAD(mask + mo->base[3] + i),
                       neon_expand_mask16(mv[3], ch, bpos));
            acc = XOR4(acc, t1, t2, t3);
        } else if (nb == 3) {
            V t1 = AND(LOAD(mask + mo->base[1] + i),
                       neon_expand_mask16(mv[1], ch, bpos));
            V t2 = AND(LOAD(mask + mo->base[2] + i),
                       neon_expand_mask16(mv[2], ch, bpos));
            acc = XOR3(acc, t1, t2);
        } else {
            for (uint32_t p = 1; p < nb; p++) {
                V tp = AND(LOAD(mask + mo->base[p] + i),
                           neon_expand_mask16(mv[p], ch, bpos));
                acc = XOR(acc, tp);
            }
        }
        STORE(mdst + i, acc);
    }
    if (i + 8 <= n) {
        unsigned ch = (unsigned)(i >> 4);
        uint8x8_t acc =
            vand_u8(vld1_u8(mask + mo->base[0] + i),
                    vget_low_u8(neon_expand_mask16(mv[0], ch, bpos)));
        for (uint32_t p = 1; p < nb; p++) {
            uint8x8_t tp =
                vand_u8(vld1_u8(mask + mo->base[p] + i),
                        vget_low_u8(neon_expand_mask16(mv[p], ch, bpos)));
            acc = veor_u8(acc, tp);
        }
        vst1_u8(mdst + i, acc);
        i += 8;
    }
    for (; i < n; i++) {
        uint8_t acc = 0;
        for (uint32_t p = 0; p < nb; p++)
            acc ^=
                (uint8_t)(mask[mo->base[p] + i] &
                          (uint8_t)(0u -
                                    (unsigned)((mo->bmask[p] >> i) & 1)));
        mdst[i] = acc;
    }
}

NEON_LINKAGE void NEON_FN(gc_run_mxor_eval_neon)(size_t n_ops,
                                                 const gc_vec_mxor_op *ops,
                                                 gc_block *w,
                                                 uint8_t *mask)
{
    V bpos = LOAD(neon_mxor_bit_pos);
    for (size_t idx = 0; idx < n_ops; idx++) {
        const gc_vec_mxor_op *mo = &ops[idx];
        neon_mxor_garble_one(mo, w);
        neon_mxor_masks_one(mo, mask, bpos);
    }
}

NEON_LINKAGE void NEON_FN(gc_run_mxor_masks_neon)(
    size_t n_ops, const gc_vec_mxor_op *ops, uint8_t *mask)
{
    V bpos = LOAD(neon_mxor_bit_pos);
    for (size_t idx = 0; idx < n_ops; idx++)
        neon_mxor_masks_one(&ops[idx], mask, bpos);
}

NEON_LINKAGE void NEON_FN(gc_run_xor_buckets_garble_neon)(
    gc_block *w, const gc_xor2_op *x2, size_t n2, const gc_xor3_op *x3,
    size_t n3, const gc_xor4_op *x4, size_t n4, const gc_xor5_op *x5,
    size_t n5, const gc_xor6_op *x6, size_t n6, const gc_xor7_op *x7,
    size_t n7, const gc_xor8_op *x8, size_t n8, const uint32_t *xp,
    const uint32_t *xpe)
{
    for (size_t j = 0; j < n2; j++)
        STORE(w + x2[j].out, XOR(LOAD(w + x2[j].a), LOAD(w + x2[j].b)));

    for (size_t j = 0; j < n3; j++)
        STORE(w + x3[j].out, XOR3(LOAD(w + x3[j].a), LOAD(w + x3[j].b),
                                  LOAD(w + x3[j].c)));

    for (size_t j = 0; j < n4; j++)
        STORE(w + x4[j].out, XOR4(LOAD(w + x4[j].a), LOAD(w + x4[j].b),
                                  LOAD(w + x4[j].c), LOAD(w + x4[j].d)));

    for (size_t j = 0; j < n5; j++)
        STORE(w + x5[j].out,
              XOR5(LOAD(w + x5[j].a), LOAD(w + x5[j].b), LOAD(w + x5[j].c),
                   LOAD(w + x5[j].d), LOAD(w + x5[j].e)));

    for (size_t j = 0; j < n6; j++) {
        const uint32_t *s = x6[j].s;
        STORE(w + x6[j].out,
              XOR6(LOAD(w + s[0]), LOAD(w + s[1]), LOAD(w + s[2]),
                   LOAD(w + s[3]), LOAD(w + s[4]), LOAD(w + s[5])));
    }

    for (size_t j = 0; j < n7; j++) {
        const uint32_t *s = x7[j].s;
        STORE(w + x7[j].out,
              XOR7(LOAD(w + s[0]), LOAD(w + s[1]), LOAD(w + s[2]),
                   LOAD(w + s[3]), LOAD(w + s[4]), LOAD(w + s[5]),
                   LOAD(w + s[6])));
    }

    for (size_t j = 0; j < n8; j++) {
        const uint32_t *s = x8[j].s;
        STORE(w + x8[j].out,
              XOR8(LOAD(w + s[0]), LOAD(w + s[1]), LOAD(w + s[2]),
                   LOAD(w + s[3]), LOAD(w + s[4]), LOAD(w + s[5]),
                   LOAD(w + s[6]), LOAD(w + s[7])));
    }

    while (xp < xpe) {
        uint32_t o = *xp++;
        uint32_t k = *xp++;
        V a0 = vdupq_n_u8(0);
        V a1 = vdupq_n_u8(0);
        uint32_t u = 0;
        for (; u + 4 <= k; u += 4) {
            a0 = XOR3(a0, LOAD(w + xp[u]), LOAD(w + xp[u + 1]));
            a1 = XOR3(a1, LOAD(w + xp[u + 2]), LOAD(w + xp[u + 3]));
        }
        V acc = XOR(a0, a1);
        for (; u + 2 <= k; u += 2)
            acc = XOR3(acc, LOAD(w + xp[u]), LOAD(w + xp[u + 1]));
        if (u < k)
            acc = XOR(acc, LOAD(w + xp[u]));
        STORE(w + o, acc);
        xp += k;
    }
}

NEON_LINKAGE void NEON_FN(gc_run_xor_buckets_eval_neon)(
    gc_block *w, uint8_t *mask, const gc_xor2_op *x2, size_t n2,
    const gc_xor3_op *x3, size_t n3, const gc_xor4_op *x4, size_t n4,
    const gc_xor5_op *x5, size_t n5, const gc_xor6_op *x6, size_t n6,
    const gc_xor7_op *x7, size_t n7, const gc_xor8_op *x8, size_t n8,
    const uint32_t *xp, const uint32_t *xpe)
{
    for (size_t j = 0; j < n2; j++) {
        uint32_t a = x2[j].a;
        uint32_t b = x2[j].b;
        uint32_t o = x2[j].out;
        STORE(w + o, XOR(LOAD(w + a), LOAD(w + b)));
        mask[o] = (uint8_t)(mask[a] ^ mask[b]);
    }

    for (size_t j = 0; j < n3; j++) {
        uint32_t a = x3[j].a;
        uint32_t b = x3[j].b;
        uint32_t c = x3[j].c;
        uint32_t o = x3[j].out;
        STORE(w + o, XOR3(LOAD(w + a), LOAD(w + b), LOAD(w + c)));
        mask[o] = (uint8_t)(mask[a] ^ mask[b] ^ mask[c]);
    }

    for (size_t j = 0; j < n4; j++) {
        uint32_t a = x4[j].a;
        uint32_t b = x4[j].b;
        uint32_t c = x4[j].c;
        uint32_t d = x4[j].d;
        uint32_t o = x4[j].out;
        STORE(w + o,
              XOR4(LOAD(w + a), LOAD(w + b), LOAD(w + c), LOAD(w + d)));
        mask[o] = (uint8_t)(mask[a] ^ mask[b] ^ mask[c] ^ mask[d]);
    }

    for (size_t j = 0; j < n5; j++) {
        uint32_t a = x5[j].a;
        uint32_t b = x5[j].b;
        uint32_t c = x5[j].c;
        uint32_t d = x5[j].d;
        uint32_t e = x5[j].e;
        uint32_t o = x5[j].out;
        STORE(w + o, XOR5(LOAD(w + a), LOAD(w + b), LOAD(w + c),
                          LOAD(w + d), LOAD(w + e)));
        mask[o] =
            (uint8_t)(mask[a] ^ mask[b] ^ mask[c] ^ mask[d] ^ mask[e]);
    }

    for (size_t j = 0; j < n6; j++) {
        const uint32_t *s = x6[j].s;
        uint32_t o = x6[j].out;
        STORE(w + o, XOR6(LOAD(w + s[0]), LOAD(w + s[1]), LOAD(w + s[2]),
                          LOAD(w + s[3]), LOAD(w + s[4]), LOAD(w + s[5])));
        mask[o] = (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^
                            mask[s[3]] ^ mask[s[4]] ^ mask[s[5]]);
    }

    for (size_t j = 0; j < n7; j++) {
        const uint32_t *s = x7[j].s;
        uint32_t o = x7[j].out;
        STORE(w + o, XOR7(LOAD(w + s[0]), LOAD(w + s[1]), LOAD(w + s[2]),
                          LOAD(w + s[3]), LOAD(w + s[4]), LOAD(w + s[5]),
                          LOAD(w + s[6])));
        mask[o] =
            (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^ mask[s[3]] ^
                      mask[s[4]] ^ mask[s[5]] ^ mask[s[6]]);
    }

    for (size_t j = 0; j < n8; j++) {
        const uint32_t *s = x8[j].s;
        uint32_t o = x8[j].out;
        STORE(w + o, XOR8(LOAD(w + s[0]), LOAD(w + s[1]), LOAD(w + s[2]),
                          LOAD(w + s[3]), LOAD(w + s[4]), LOAD(w + s[5]),
                          LOAD(w + s[6]), LOAD(w + s[7])));
        mask[o] =
            (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^ mask[s[3]] ^
                      mask[s[4]] ^ mask[s[5]] ^ mask[s[6]] ^ mask[s[7]]);
    }

    while (xp < xpe) {
        uint32_t o = *xp++;
        uint32_t k = *xp++;
        V a0 = vdupq_n_u8(0);
        V a1 = vdupq_n_u8(0);
        uint8_t macc = 0;
        uint32_t u = 0;
        for (; u + 4 <= k; u += 4) {
            uint32_t s0 = xp[u];
            uint32_t s1 = xp[u + 1];
            uint32_t s2 = xp[u + 2];
            uint32_t s3 = xp[u + 3];
            a0 = XOR3(a0, LOAD(w + s0), LOAD(w + s1));
            a1 = XOR3(a1, LOAD(w + s2), LOAD(w + s3));
            macc ^= (uint8_t)(mask[s0] ^ mask[s1] ^ mask[s2] ^ mask[s3]);
        }
        V acc = XOR(a0, a1);
        for (; u + 2 <= k; u += 2) {
            uint32_t s0 = xp[u];
            uint32_t s1 = xp[u + 1];
            acc = XOR3(acc, LOAD(w + s0), LOAD(w + s1));
            macc ^= (uint8_t)(mask[s0] ^ mask[s1]);
        }
        if (u < k) {
            uint32_t s = xp[u];
            acc = XOR(acc, LOAD(w + s));
            macc ^= mask[s];
        }
        STORE(w + o, acc);
        mask[o] = macc;
        xp += k;
    }
}

#undef LOAD
#undef STORE
#undef XOR
#undef AND
#undef XOR3
#undef XOR4
#undef XOR5
#undef XOR6
#undef XOR7
#undef XOR8
