/* Shared AArch64 NEON AES key schedule and garble/evaluate kernels.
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
#define SHUF(a, b) vqtbl1q_u8((a), (b))
#define AES_ROUND(s, rk) vaesmcq_u8(vaeseq_u8((s), (rk)))
#define AES_LAST(s, rk) vaeseq_u8((s), (rk))
#ifdef GC_NEON_USE_SHA3
#    define XOR3(a, b, c) veor3q_u8((a), (b), (c))
#else
#    define XOR3(a, b, c) veorq_u8(veorq_u8((a), (b)), (c))
#endif

static inline V neon_selector(uint8_t bit)
{
    return vdupq_n_u8((uint8_t)(0u - (unsigned)(bit & 1)));
}

static inline uint64_t neon_low64(V v)
{
    return vgetq_lane_u64(vreinterpretq_u64_u8(v), 0);
}

static const uint8_t neon_ctl[8][3][16] = {
    {{8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7},
     {128, 128, 128, 128, 128, 128, 128, 128, 8, 9, 10, 11, 12, 13, 14,
      15},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128}},
    {{0, 1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7},
     {8, 9, 10, 11, 12, 13, 14, 15, 128, 128, 128, 128, 128, 128, 128,
      128},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128}},
    {{0, 1, 2, 3, 0, 1, 2, 3, 8, 9, 10, 11, 0, 1, 2, 3},
     {4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 128, 128, 128, 128},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128}},
    {{4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 0, 1, 2, 3},
     {128, 128, 128, 128, 4, 5, 6, 7, 128, 128, 128, 128, 12, 13, 14, 15},
     {128, 128, 128, 128, 8, 9, 10, 11, 128, 128, 128, 128, 128, 128, 128,
      128}},
    {{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3},
     {4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 4, 5, 6, 7},
     {8, 9, 10, 11, 12, 13, 14, 15, 128, 128, 128, 128, 12, 13, 14, 15}},
    {{0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 8, 9, 10, 11},
     {8, 9, 10, 11, 4, 5, 6, 7, 4, 5, 6, 7, 12, 13, 14, 15},
     {12, 13, 14, 15, 128, 128, 128, 128, 12, 13, 14, 15, 128, 128, 128,
      128}},
    {{12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 4, 5, 6, 7},
     {128, 128, 128, 128, 12, 13, 14, 15, 12, 13, 14, 15, 8, 9, 10, 11},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 12, 13,
      14, 15}},
    {{0, 1, 2, 3, 0, 1, 2, 3, 4, 5, 6, 7, 4, 5, 6, 7},
     {12, 13, 14, 15, 4, 5, 6, 7, 8, 9, 10, 11, 8, 9, 10, 11},
     {128, 128, 128, 128, 12, 13, 14, 15, 12, 13, 14, 15, 128, 128, 128,
      128}}};

static inline V neon_map_const(V x, unsigned slot)
{
    if (slot == 0) {
        uint64x2_t x64 = vreinterpretq_u64_u8(x);
        uint64x1_t lo = vget_low_u64(x64);
        uint64x1_t hi = vget_high_u64(x64);
        return vreinterpretq_u8_u64(vcombine_u64(hi, veor_u64(lo, hi)));
    }
    if (slot == 1) {
        uint64x2_t x64 = vreinterpretq_u64_u8(x);
        uint64x1_t lo = vget_low_u64(x64);
        uint64x1_t hi = vget_high_u64(x64);
        return vreinterpretq_u8_u64(vcombine_u64(veor_u64(lo, hi), lo));
    }
    if (slot == 2) {
        return XOR(SHUF(x, LOAD(neon_ctl[2][0])),
                   SHUF(x, LOAD(neon_ctl[2][1])));
    }
    return XOR3(SHUF(x, LOAD(neon_ctl[slot][0])),
                SHUF(x, LOAD(neon_ctl[slot][1])),
                SHUF(x, LOAD(neon_ctl[slot][2])));
}

static inline V neon_map(V x, unsigned slot)
{
    return XOR3(SHUF(x, LOAD(neon_ctl[slot][0])),
                SHUF(x, LOAD(neon_ctl[slot][1])),
                SHUF(x, LOAD(neon_ctl[slot][2])));
}

/* ShiftRows maps column 3 bytes (12, 13, 14, 15) to (12, 9, 6, 3);
 * RotWord(SubWord(w3)) selects (9, 6, 3, 12) and replicates across all
 * four 32-bit words. */
static const uint8_t neon_ks_shuf[16] = {9, 6, 3, 12, 9, 6, 3, 12,
                                         9, 6, 3, 12, 9, 6, 3, 12};

static inline V neon_ks_round(V k, V zero, V shuf, uint32_t rcon)
{
    V s = vaeseq_u8(k, zero);
    V t = vqtbl1q_u8(s, shuf);
    V rc = vreinterpretq_u8_u32(vdupq_n_u32(rcon));
    k = XOR(k, vextq_u8(zero, k, 12));
    k = XOR(k, vextq_u8(zero, k, 8));
    return XOR3(k, t, rc);
}

static inline V neon_block_to_v(gc_block x)
{
    uint64x2_t v = vdupq_n_u64(x.lo);
    return vreinterpretq_u8_u64(vsetq_lane_u64(x.hi, v, 1));
}

NEON_LINKAGE void NEON_FN(gc_expand_neon)(gc_block key, gc_block out[11])
{
    static const uint32_t rcons[10] = {1,  2,  4,   8,  16,
                                       32, 64, 128, 27, 54};
    V zero = vdupq_n_u8(0);
    V shuf = LOAD(neon_ks_shuf);
    V k = neon_block_to_v(key);
    STORE(out, k);
    for (unsigned r = 0; r < 10; r++) {
        k = neon_ks_round(k, zero, shuf, rcons[r]);
        STORE(out + r + 1, k);
    }
}

#define NEON_KS_MANY_STEP(R, C)                        \
    do {                                               \
        V s[8];                                        \
        V rc = vreinterpretq_u8_u32(vdupq_n_u32(C));   \
        for (unsigned j = 0; j < 8; j++)               \
            s[j] = vaeseq_u8(k[j], zero);              \
        for (unsigned j = 0; j < 8; j++) {             \
            V t = vqtbl1q_u8(s[j], shuf);              \
            V x = XOR(k[j], vextq_u8(zero, k[j], 12)); \
            x = XOR(x, vextq_u8(zero, x, 8));          \
            k[j] = XOR3(x, t, rc);                     \
            STORE(out + 11 * (i + j) + (R), k[j]);     \
        }                                              \
    } while (0)

NEON_LINKAGE void NEON_FN(gc_expand_neon_many)(gc_block seed, size_t n,
                                               gc_block *out)
{
    V zero = vdupq_n_u8(0);
    V shuf = LOAD(neon_ks_shuf);
    uint64x2_t seed_lo = vdupq_n_u64(seed.lo);
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        V k[8];
        for (unsigned j = 0; j < 8; j++) {
            k[j] = vreinterpretq_u8_u64(
                vsetq_lane_u64(seed.hi ^ (uint64_t)(i + j), seed_lo, 1));
            STORE(out + 11 * (i + j), k[j]);
        }
        NEON_KS_MANY_STEP(1, 1);
        NEON_KS_MANY_STEP(2, 2);
        NEON_KS_MANY_STEP(3, 4);
        NEON_KS_MANY_STEP(4, 8);
        NEON_KS_MANY_STEP(5, 16);
        NEON_KS_MANY_STEP(6, 32);
        NEON_KS_MANY_STEP(7, 64);
        NEON_KS_MANY_STEP(8, 128);
        NEON_KS_MANY_STEP(9, 27);
        NEON_KS_MANY_STEP(10, 54);
    }
    for (; i < n; i++) {
        gc_block key = seed;
        key.hi ^= i;
        NEON_FN(gc_expand_neon)(key, out + 11 * i);
    }
}
#undef NEON_KS_MANY_STEP

NEON_LINKAGE void NEON_FN(gc_aes_ctr_xor_neon)(gc_block key,
                                               gc_block nonce,
                                               uint8_t *dst,
                                               const uint8_t *src,
                                               size_t len)
{
    if (!len)
        return;
    gc_block rk_blk[11];
    V rk[11];
    NEON_FN(gc_expand_neon)(key, rk_blk);
    for (unsigned r = 0; r < 11; r++)
        rk[r] = LOAD(rk_blk + r);

    uint64x2_t step1 = vsetq_lane_u64(0, vdupq_n_u64(1), 1);
    uint64x2_t c = vsetq_lane_u64(nonce.hi, vdupq_n_u64(nonce.lo), 1);
    size_t off = 0;
    while (off + 128 <= len) {
        V b0 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b1 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b2 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b3 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b4 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b5 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b6 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b7 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        for (unsigned r = 0; r < 9; r++) {
            V k = rk[r];
            b0 = AES_ROUND(b0, k);
            b1 = AES_ROUND(b1, k);
            b2 = AES_ROUND(b2, k);
            b3 = AES_ROUND(b3, k);
            b4 = AES_ROUND(b4, k);
            b5 = AES_ROUND(b5, k);
            b6 = AES_ROUND(b6, k);
            b7 = AES_ROUND(b7, k);
        }
        V k9 = rk[9];
        V k10 = rk[10];
        STORE(dst + off + 0,
              XOR3(AES_LAST(b0, k9), k10, LOAD(src + off + 0)));
        STORE(dst + off + 16,
              XOR3(AES_LAST(b1, k9), k10, LOAD(src + off + 16)));
        STORE(dst + off + 32,
              XOR3(AES_LAST(b2, k9), k10, LOAD(src + off + 32)));
        STORE(dst + off + 48,
              XOR3(AES_LAST(b3, k9), k10, LOAD(src + off + 48)));
        STORE(dst + off + 64,
              XOR3(AES_LAST(b4, k9), k10, LOAD(src + off + 64)));
        STORE(dst + off + 80,
              XOR3(AES_LAST(b5, k9), k10, LOAD(src + off + 80)));
        STORE(dst + off + 96,
              XOR3(AES_LAST(b6, k9), k10, LOAD(src + off + 96)));
        STORE(dst + off + 112,
              XOR3(AES_LAST(b7, k9), k10, LOAD(src + off + 112)));
        off += 128;
    }
    while (off + 64 <= len) {
        V b0 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b1 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b2 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        V b3 = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        for (unsigned r = 0; r < 9; r++) {
            V k = rk[r];
            b0 = AES_ROUND(b0, k);
            b1 = AES_ROUND(b1, k);
            b2 = AES_ROUND(b2, k);
            b3 = AES_ROUND(b3, k);
        }
        V k9 = rk[9];
        V k10 = rk[10];
        STORE(dst + off + 0,
              XOR3(AES_LAST(b0, k9), k10, LOAD(src + off + 0)));
        STORE(dst + off + 16,
              XOR3(AES_LAST(b1, k9), k10, LOAD(src + off + 16)));
        STORE(dst + off + 32,
              XOR3(AES_LAST(b2, k9), k10, LOAD(src + off + 32)));
        STORE(dst + off + 48,
              XOR3(AES_LAST(b3, k9), k10, LOAD(src + off + 48)));
        off += 64;
    }
    while (off < len) {
        V b = vreinterpretq_u8_u64(c);
        c = vaddq_u64(c, step1);
        for (unsigned r = 0; r < 9; r++)
            b = AES_ROUND(b, rk[r]);
        b = XOR(AES_LAST(b, rk[9]), rk[10]);
        if (len - off >= 16) {
            STORE(dst + off, XOR(b, LOAD(src + off)));
            off += 16;
        } else {
            uint8_t ks[16];
            STORE(ks, b);
            for (size_t j = 0; off < len; j++, off++)
                dst[off] = (uint8_t)(src[off] ^ ks[j]);
        }
    }
}

static inline void neon_garble_one(const gc_ctx *ctx, const V dm[8],
                                   size_t gid, const gc_block *a,
                                   const gc_block *b, gc_material m,
                                   gc_rows rows, gc_block *out, size_t j)
{
    unsigned sa = (unsigned)((2 * gid) & 7);
    unsigned sb = sa + 1;
    V va = LOAD(a + j);
    V vb = LOAD(b + j);
    V e0 = neon_map(va, sa);
    V e1 = XOR(e0, dm[sa]);
    V e2 = neon_map(vb, sb);
    V e3 = XOR(e2, dm[sb]);
    V y02 = XOR(e0, e2);
    const gc_block *rk = ctx->keys + 11 * (gid / 4);
    for (unsigned r = 0; r < 9; r++) {
        V k = LOAD(rk + r);
        e0 = AES_ROUND(e0, k);
        e1 = AES_ROUND(e1, k);
        e2 = AES_ROUND(e2, k);
        e3 = AES_ROUND(e3, k);
    }
    V k9 = LOAD(rk + 9);
    e0 = AES_LAST(e0, k9);
    e1 = AES_LAST(e1, k9);
    e2 = AES_LAST(e2, k9);
    e3 = AES_LAST(e3, k9);
    /* The final round key rk[10] cancels in every pairwise hash XOR. */
    STORE(rows.g0 + j, XOR3(XOR(e0, e1), dm[sa], LOAD(m.b + j)));
    STORE(rows.g1 + j, XOR3(XOR3(e2, e3, dm[sb]), va, LOAD(m.a + j)));
    V ov = XOR3(XOR(e0, e2), y02, LOAD(m.c + j));
    STORE(out + j, ov);
    rows.bit[j] = (uint8_t)((neon_low64(ov) >> ctx->mask_bit) & 1);
}

static inline void neon_garble_pair(const V rk[10], const V dm[8],
                                    unsigned mask_bit, unsigned s0,
                                    unsigned s1, const gc_block *a,
                                    const gc_block *b, gc_material m,
                                    gc_rows rows, gc_block *out, size_t j0)
{
    size_t j1 = j0 + 1;
    V va0 = LOAD(a + j0);
    V vb0 = LOAD(b + j0);
    V va1 = LOAD(a + j1);
    V vb1 = LOAD(b + j1);
    V e0 = neon_map_const(va0, s0);
    V e1 = XOR(e0, dm[s0]);
    V e2 = neon_map_const(vb0, s0 + 1);
    V e3 = XOR(e2, dm[s0 + 1]);
    V y02_0 = XOR(e0, e2);
    V e4 = neon_map_const(va1, s1);
    V e5 = XOR(e4, dm[s1]);
    V e6 = neon_map_const(vb1, s1 + 1);
    V e7 = XOR(e6, dm[s1 + 1]);
    V y02_1 = XOR(e4, e6);

    for (unsigned r = 0; r < 9; r++) {
        V k = rk[r];
        e0 = AES_ROUND(e0, k);
        e1 = AES_ROUND(e1, k);
        e2 = AES_ROUND(e2, k);
        e3 = AES_ROUND(e3, k);
        e4 = AES_ROUND(e4, k);
        e5 = AES_ROUND(e5, k);
        e6 = AES_ROUND(e6, k);
        e7 = AES_ROUND(e7, k);
    }
    V k9 = rk[9];
    e0 = AES_LAST(e0, k9);
    e1 = AES_LAST(e1, k9);
    e2 = AES_LAST(e2, k9);
    e3 = AES_LAST(e3, k9);
    e4 = AES_LAST(e4, k9);
    e5 = AES_LAST(e5, k9);
    e6 = AES_LAST(e6, k9);
    e7 = AES_LAST(e7, k9);

    STORE(rows.g0 + j0, XOR3(XOR(e0, e1), dm[s0], LOAD(m.b + j0)));
    STORE(rows.g1 + j0,
          XOR3(XOR3(e2, e3, dm[s0 + 1]), LOAD(a + j0), LOAD(m.a + j0)));
    V ov0 = XOR3(XOR(e0, e2), y02_0, LOAD(m.c + j0));
    STORE(out + j0, ov0);
    rows.bit[j0] = (uint8_t)((neon_low64(ov0) >> mask_bit) & 1);

    STORE(rows.g0 + j1, XOR3(XOR(e4, e5), dm[s1], LOAD(m.b + j1)));
    STORE(rows.g1 + j1,
          XOR3(XOR3(e6, e7, dm[s1 + 1]), LOAD(a + j1), LOAD(m.a + j1)));
    V ov1 = XOR3(XOR(e4, e6), y02_1, LOAD(m.c + j1));
    STORE(out + j1, ov1);
    rows.bit[j1] = (uint8_t)((neon_low64(ov1) >> mask_bit) & 1);
}

NEON_LINKAGE void NEON_FN(gc_garble_neon)(GC_GARGS)
{
    V d = LOAD(&ctx->delta);
    V dm[8];
    dm[0] = neon_map_const(d, 0);
    dm[1] = neon_map_const(d, 1);
    dm[2] = neon_map_const(d, 2);
    dm[3] = neon_map_const(d, 3);
    dm[4] = neon_map_const(d, 4);
    dm[5] = neon_map_const(d, 5);
    dm[6] = neon_map_const(d, 6);
    dm[7] = neon_map_const(d, 7);

    unsigned mask_bit = ctx->mask_bit;
    size_t i = 0;
    while (i < n && ((first + i) & 3) != 0) {
        neon_garble_one(ctx, dm, first + i, a, b, m, rows, out, i);
        ++i;
    }
    for (; i + 4 <= n; i += 4) {
        const gc_block *kp = ctx->keys + 11 * ((first + i) / 4);
        V rk[10];
        for (unsigned r = 0; r < 10; r++)
            rk[r] = LOAD(kp + r);
        neon_garble_pair(rk, dm, mask_bit, 0, 2, a, b, m, rows, out, i);
        neon_garble_pair(rk, dm, mask_bit, 4, 6, a, b, m, rows, out,
                         i + 2);
    }
    while (i < n) {
        neon_garble_one(ctx, dm, first + i, a, b, m, rows, out, i);
        ++i;
    }
}

static inline void neon_eval_one(const gc_ctx *ctx, size_t gid,
                                 const gc_block *a, const gc_block *b,
                                 const uint8_t *la, const uint8_t *lb,
                                 gc_material m, gc_rows rows,
                                 gc_block *out, uint8_t *lg, size_t j)
{
    unsigned sa = (unsigned)((2 * gid) & 7);
    unsigned sb = sa + 1;
    V va = LOAD(a + j);
    V vb = LOAD(b + j);
    V e0 = neon_map(va, sa);
    V e1 = neon_map(vb, sb);
    V y01 = XOR(e0, e1);
    const gc_block *rk = ctx->keys + 11 * (gid / 4);
    for (unsigned r = 0; r < 9; r++) {
        V k = LOAD(rk + r);
        e0 = AES_ROUND(e0, k);
        e1 = AES_ROUND(e1, k);
    }
    V k9 = LOAD(rk + 9);
    e0 = AES_LAST(e0, k9);
    e1 = AES_LAST(e1, k9);
    V v = XOR(XOR3(e0, e1, y01), LOAD(m.c + j));
    V ta =
        AND(XOR(LOAD(m.a + j), LOAD(rows.g0 + j)), neon_selector(la[j]));
    V tb = AND(XOR3(LOAD(m.b + j), LOAD(rows.g1 + j), va),
               neon_selector(lb[j]));
    v = XOR3(v, ta, tb);
    STORE(out + j, v);
    lg[j] =
        (uint8_t)(rows.bit[j] ^ ((neon_low64(v) >> ctx->mask_bit) & 1));
}

NEON_LINKAGE void NEON_FN(gc_evaluate_neon)(GC_EARGS)
{
    unsigned mask_bit = ctx->mask_bit;
    size_t i = 0;
    while (i < n && ((first + i) & 3) != 0) {
        neon_eval_one(ctx, first + i, a, b, la, lb, m, rows, out, lg, i);
        ++i;
    }
    /* Four aligned gates share one AES key bucket and issue 8 parallel
     * AES chains to saturate the crypto pipeline. */
    for (; i + 4 <= n; i += 4) {
        V e0 = neon_map_const(LOAD(a + i + 0), 0);
        V e1 = neon_map_const(LOAD(b + i + 0), 1);
        V y0 = XOR(e0, e1);
        V e2 = neon_map_const(LOAD(a + i + 1), 2);
        V e3 = neon_map_const(LOAD(b + i + 1), 3);
        V y1 = XOR(e2, e3);
        V e4 = neon_map_const(LOAD(a + i + 2), 4);
        V e5 = neon_map_const(LOAD(b + i + 2), 5);
        V y2 = XOR(e4, e5);
        V e6 = neon_map_const(LOAD(a + i + 3), 6);
        V e7 = neon_map_const(LOAD(b + i + 3), 7);
        V y3 = XOR(e6, e7);

        const gc_block *rk = ctx->keys + 11 * ((first + i) / 4);
        for (unsigned r = 0; r < 9; r++) {
            V k = LOAD(rk + r);
            e0 = AES_ROUND(e0, k);
            e1 = AES_ROUND(e1, k);
            e2 = AES_ROUND(e2, k);
            e3 = AES_ROUND(e3, k);
            e4 = AES_ROUND(e4, k);
            e5 = AES_ROUND(e5, k);
            e6 = AES_ROUND(e6, k);
            e7 = AES_ROUND(e7, k);
        }
        V k9 = LOAD(rk + 9);
        e0 = AES_LAST(e0, k9);
        e1 = AES_LAST(e1, k9);
        e2 = AES_LAST(e2, k9);
        e3 = AES_LAST(e3, k9);
        e4 = AES_LAST(e4, k9);
        e5 = AES_LAST(e5, k9);
        e6 = AES_LAST(e6, k9);
        e7 = AES_LAST(e7, k9);

        V eh[4] = {XOR3(e0, e1, y0), XOR3(e2, e3, y1), XOR3(e4, e5, y2),
                   XOR3(e6, e7, y3)};
        for (unsigned t = 0; t < 4; t++) {
            size_t j = i + t;
            V v = XOR(eh[t], LOAD(m.c + j));
            V ta = AND(XOR(LOAD(m.a + j), LOAD(rows.g0 + j)),
                       neon_selector(la[j]));
            V tb = AND(XOR3(LOAD(m.b + j), LOAD(rows.g1 + j), LOAD(a + j)),
                       neon_selector(lb[j]));
            v = XOR3(v, ta, tb);
            STORE(out + j, v);
            lg[j] =
                (uint8_t)(rows.bit[j] ^ ((neon_low64(v) >> mask_bit) & 1));
        }
    }
    while (i < n) {
        neon_eval_one(ctx, first + i, a, b, la, lb, m, rows, out, lg, i);
        ++i;
    }
}

static void neon_wrk_hash(const gc_wrk_ctx *ctx, size_t gate, gc_block a,
                          gc_block b, const gc_block *delta, gc_block h[8])
{
    V y[8], e[8];
    unsigned count = delta ? 8 : 4;
    unsigned slot = (unsigned)(4 * gate & 7);
    const gc_block *keys = ctx->hash.keys + 11 * (gate / 2);
    for (unsigned j = 0; j < 4; j++) {
        y[j] = neon_map(j & 1 ? LOAD(&b) : LOAD(&a), slot + j);
        e[j] = y[j];
        if (delta) {
            y[j + 4] = XOR(y[j], neon_map(LOAD(delta), slot + j));
            e[j + 4] = y[j + 4];
        }
    }
    for (unsigned r = 0; r < 9; r++) {
        V k = LOAD(keys + r);
        for (unsigned j = 0; j < count; j++)
            e[j] = AES_ROUND(e[j], k);
    }
    V k9 = LOAD(keys + 9);
    V k10 = LOAD(keys + 10);
    for (unsigned j = 0; j < count; j++)
        STORE(h + j, XOR3(AES_LAST(e[j], k9), k10, y[j]));
}

#define WRK_HASH neon_wrk_hash
#define WRK_GARBLE NEON_FN(gc_wrk_garble_neon)
#define WRK_EVALUATE NEON_FN(gc_wrk_evaluate_neon)
#include "../wrk_impl.h"

#undef LOAD
#undef STORE
#undef XOR
#undef AND
#undef SHUF
#undef AES_ROUND
#undef AES_LAST
#undef XOR3
