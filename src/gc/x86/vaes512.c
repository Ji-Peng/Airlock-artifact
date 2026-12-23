#include <immintrin.h>

#include "../internal.h"

typedef __m512i V;
#define LOAD(p) _mm512_loadu_si512((const void *)(p))
#define STORE(p, x) _mm512_storeu_si512((void *)(p), x)
#define XOR(a, b) _mm512_xor_si512(a, b)
#define AND(a, b) _mm512_and_si512(a, b)
#define SHUF(a, b) _mm512_shuffle_epi8(a, b)
#define ROUND(a, k) _mm512_aesenc_epi128(a, k)
#define LAST(a, k) _mm512_aesenclast_epi128(a, k)
#define KEY(p) \
    _mm512_broadcast_i32x4(_mm_loadu_si128((const __m128i *)(p)))
static V selectors(const uint8_t *s)
{
    return _mm512_set_epi64(-(int64_t)(s[3] & 1), -(int64_t)(s[3] & 1),
                            -(int64_t)(s[2] & 1), -(int64_t)(s[2] & 1),
                            -(int64_t)(s[1] & 1), -(int64_t)(s[1] & 1),
                            -(int64_t)(s[0] & 1), -(int64_t)(s[0] & 1));
}
static const uint8_t ctl[2][3][64] = {
    {{8,  9,  10, 11, 12, 13, 14, 15, 0, 1, 2,  3,  4, 5, 6, 7,
      0,  1,  2,  3,  0,  1,  2,  3,  8, 9, 10, 11, 0, 1, 2, 3,
      0,  1,  2,  3,  0,  1,  2,  3,  0, 1, 2,  3,  0, 1, 2, 3,
      12, 13, 14, 15, 0,  1,  2,  3,  4, 5, 6,  7,  4, 5, 6, 7},
     {128, 128, 128, 128, 128, 128, 128, 128, 8, 9,   10,  11,  12,
      13,  14,  15,  4,   5,   6,   7,   8,   9, 10,  11,  12,  13,
      14,  15,  128, 128, 128, 128, 4,   5,   6, 7,   8,   9,   10,
      11,  12,  13,  14,  15,  4,   5,   6,   7, 128, 128, 128, 128,
      12,  13,  14,  15,  12,  13,  14,  15,  8, 9,   10,  11},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 8,   9,   10,  11,  12,  13,  14,
      15,  128, 128, 128, 128, 12,  13,  14,  15,  128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 12,  13,  14,  15}},
    {{0, 1, 2,  3,  4,  5,  6, 7, 0, 1, 2, 3, 4, 5, 6, 7, 4, 5, 6, 7, 0, 1,
      2, 3, 12, 13, 14, 15, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3,
      8, 9, 10, 11, 0,  1,  2, 3, 0, 1, 2, 3, 4, 5, 6, 7, 4, 5, 6, 7},
     {8,   9,   10,  11,  12,  13,  14,  15, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 4,  5,   6,   7,   128, 128,
      128, 128, 12,  13,  14,  15,  8,   9,  10,  11,  4,   5,   6,
      7,   4,   5,   6,   7,   12,  13,  14, 15,  12,  13,  14,  15,
      4,   5,   6,   7,   8,   9,   10,  11, 8,   9,   10,  11},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 8,   9,   10,  11,  128, 128,
      128, 128, 128, 128, 128, 128, 12,  13,  14,  15,  128, 128, 128,
      128, 12,  13,  14,  15,  128, 128, 128, 128, 128, 128, 128, 128,
      12,  13,  14,  15,  12,  13,  14,  15,  128, 128, 128, 128}}};
static V map(V x, unsigned parity)
{
    return XOR(
        XOR(SHUF(x, LOAD(ctl[parity][0])), SHUF(x, LOAD(ctl[parity][1]))),
        SHUF(x, LOAD(ctl[parity][2])));
}

#define W 4
/* Multiple independent AES chains hide round latency across public key
 * buckets. */
void gc_garble_vaes512(GC_GARGS)
{
    size_t i = 0;
    while (i < n && (first + i) % W) {
        gc_garble_avx2(ctx, first + i, 1, a + i, b + i,
                       (gc_material){m.a + i, m.b + i, m.c + i},
                       (gc_rows){rows.g0 + i, rows.g1 + i, rows.bit + i},
                       out + i);
        ++i;
    }
    for (; i + W * 2 <= n; i += W * 2) {
        V y[2][4], e[2][4];
        for (unsigned t = 0; t < 2; t++) {
            size_t j = i + W * t;
            unsigned sa = W == 1 ? (unsigned)(2 * (first + j) % 8) : 0;
            unsigned sb = W == 1 ? sa + 1 : 1;
            V d = KEY(&ctx->delta);
            y[t][0] = map(LOAD(a + j), sa);
            y[t][2] = map(LOAD(b + j), sb);
            y[t][1] = XOR(y[t][0], map(d, sa));
            y[t][3] = XOR(y[t][2], map(d, sb));
            V k = KEY(ctx->keys + 11 * ((first + j) / 4));
            for (unsigned h = 0; h < 4; h++)
                e[t][h] = XOR(y[t][h], k);
        }
        for (unsigned r = 1; r < 10; r++)
            for (unsigned t = 0; t < 2; t++) {
                V k = KEY(ctx->keys + 11 * ((first + i + W * t) / 4) + r);
                for (unsigned h = 0; h < 4; h++)
                    e[t][h] = ROUND(e[t][h], k);
            }
        for (unsigned t = 0; t < 2; t++) {
            size_t j = i + W * t;
            V k = KEY(ctx->keys + 11 * ((first + j) / 4) + 10);
            for (unsigned h = 0; h < 4; h++)
                e[t][h] = XOR(LAST(e[t][h], k), y[t][h]);
            STORE(rows.g0 + j, XOR(XOR(e[t][0], e[t][1]), LOAD(m.b + j)));
            STORE(rows.g1 + j, XOR(XOR(e[t][2], e[t][3]),
                                   XOR(LOAD(a + j), LOAD(m.a + j))));
            STORE(out + j, XOR(XOR(e[t][0], e[t][2]), LOAD(m.c + j)));
            for (unsigned h = 0; h < W; h++)
                rows.bit[j + h] =
                    (uint8_t)((out[j + h].lo >> ctx->mask_bit) & 1);
        }
    }
    if (i < n)
        gc_garble_avx2(ctx, first + i, n - i, a + i, b + i,
                       (gc_material){m.a + i, m.b + i, m.c + i},
                       (gc_rows){rows.g0 + i, rows.g1 + i, rows.bit + i},
                       out + i);
}
void gc_evaluate_vaes512(GC_EARGS)
{
    size_t i = 0;
    while (i < n && (first + i) % W) {
        gc_evaluate_avx2(ctx, first + i, 1, a + i, b + i, la + i, lb + i,
                         (gc_material){m.a + i, m.b + i, m.c + i},
                         (gc_rows){rows.g0 + i, rows.g1 + i, rows.bit + i},
                         out + i, lg + i);
        ++i;
    }
    for (; i + W * 2 <= n; i += W * 2) {
        V y[2][2], e[2][2];
        for (unsigned t = 0; t < 2; t++) {
            size_t j = i + W * t;
            unsigned sa = W == 1 ? (unsigned)(2 * (first + j) % 8) : 0;
            y[t][0] = map(LOAD(a + j), sa);
            y[t][1] = map(LOAD(b + j), W == 1 ? sa + 1 : 1);
            V k = KEY(ctx->keys + 11 * ((first + j) / 4));
            e[t][0] = XOR(y[t][0], k);
            e[t][1] = XOR(y[t][1], k);
        }
        for (unsigned r = 1; r < 10; r++)
            for (unsigned t = 0; t < 2; t++) {
                V k = KEY(ctx->keys + 11 * ((first + i + W * t) / 4) + r);
                e[t][0] = ROUND(e[t][0], k);
                e[t][1] = ROUND(e[t][1], k);
            }
        for (unsigned t = 0; t < 2; t++) {
            size_t j = i + W * t;
            V k = KEY(ctx->keys + 11 * ((first + j) / 4) + 10);
            V v = XOR(XOR(XOR(LAST(e[t][0], k), y[t][0]),
                          XOR(LAST(e[t][1], k), y[t][1])),
                      LOAD(m.c + j));
            v = XOR(v, AND(XOR(LOAD(m.a + j), LOAD(rows.g0 + j)),
                           selectors(la + j)));
            v = XOR(v, AND(XOR(XOR(LOAD(m.b + j), LOAD(rows.g1 + j)),
                               LOAD(a + j)),
                           selectors(lb + j)));
            STORE(out + j, v);
            for (unsigned h = 0; h < W; h++)
                lg[j + h] =
                    (uint8_t)(rows.bit[j + h] ^
                              ((out[j + h].lo >> ctx->mask_bit) & 1));
        }
    }
    if (i < n)
        gc_evaluate_avx2(ctx, first + i, n - i, a + i, b + i, la + i,
                         lb + i, (gc_material){m.a + i, m.b + i, m.c + i},
                         (gc_rows){rows.g0 + i, rows.g1 + i, rows.bit + i},
                         out + i, lg + i);
}

void gc_xor_vaes512(size_t n, gc_block *out, const gc_block *a,
                    const gc_block *b)
{
    size_t i = 0;
    for (; i + 4 <= n; i += 4)
        STORE(out + i, XOR(LOAD(a + i), LOAD(b + i)));
    for (; i < n; i++)
        out[i] = gc_xor(a[i], b[i]);
}

static inline void xor2_eval_vaes512(size_t n, gc_block *dst,
                                     const gc_block *a, const gc_block *b,
                                     uint8_t *md, const uint8_t *ma,
                                     const uint8_t *mb)
{
    gc_xor_vaes512(n, dst, a, b);
    size_t i = 0;
    for (; i + 64 <= n; i += 64)
        STORE(md + i, XOR(LOAD(ma + i), LOAD(mb + i)));
    if (i < n) {
        __mmask64 lm = (UINT64_C(1) << (n - i)) - 1;
        V va = _mm512_maskz_loadu_epi8(lm, ma + i);
        V vb = _mm512_maskz_loadu_epi8(lm, mb + i);
        _mm512_mask_storeu_epi8(md + i, lm, XOR(va, vb));
    }
}

static inline void xor5_garble_vaes512(
    size_t n, gc_block *dst, const gc_block *a, const gc_block *b,
    const gc_block *c, const gc_block *d, const gc_block *e)
{
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        V v0 = XOR(LOAD(a + i), LOAD(b + i));
        V v1 = XOR(LOAD(c + i), LOAD(d + i));
        STORE(dst + i, XOR(XOR(v0, v1), LOAD(e + i)));
    }
    for (; i < n; i++)
        dst[i] = gc_bxor(gc_bxor(gc_bxor(a[i], b[i]), gc_bxor(c[i], d[i])),
                         e[i]);
}

void gc_run_vec_garble_vaes512(size_t n_ops, const gc_vec_xor_op *ops,
                               const uint32_t *terms, gc_block *w)
{
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        gc_block *dst = w + vo->out_base;
        size_t len = vo->len;
        uint32_t ar = vo->arity;
        if (ar == 2) {
            gc_xor_vaes512(len, dst, w + tp[0], w + tp[1]);
        } else if (ar == 5) {
            xor5_garble_vaes512(len, dst, w + tp[0], w + tp[1], w + tp[2],
                                w + tp[3], w + tp[4]);
        } else {
            gc_xor_vaes512(len, dst, w + tp[0], w + tp[1]);
            for (uint32_t p = 2; p < ar; p++)
                gc_xor_vaes512(len, dst, dst, w + tp[p]);
        }
    }
}

void gc_run_vec_eval_vaes512(size_t n_ops, const gc_vec_xor_op *ops,
                             const uint32_t *terms, gc_block *w,
                             uint8_t *mask)
{
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        gc_block *dst = w + vo->out_base;
        uint8_t *md = mask + vo->out_base;
        size_t len = vo->len;
        uint32_t ar = vo->arity;
        if (ar == 2) {
            xor2_eval_vaes512(len, dst, w + tp[0], w + tp[1], md,
                              mask + tp[0], mask + tp[1]);
        } else if (ar == 5) {
            xor5_garble_vaes512(len, dst, w + tp[0], w + tp[1], w + tp[2],
                                w + tp[3], w + tp[4]);
            const uint8_t *ma = mask + tp[0], *mb = mask + tp[1],
                          *mc = mask + tp[2], *md1 = mask + tp[3],
                          *me = mask + tp[4];
            size_t i = 0;
            for (; i + 64 <= len; i += 64) {
                V v0 = XOR(LOAD(ma + i), LOAD(mb + i));
                V v1 = XOR(LOAD(mc + i), LOAD(md1 + i));
                STORE(md + i, XOR(XOR(v0, v1), LOAD(me + i)));
            }
            if (i < len) {
                __mmask64 lm = (UINT64_C(1) << (len - i)) - 1;
                V v0 = XOR(_mm512_maskz_loadu_epi8(lm, ma + i),
                           _mm512_maskz_loadu_epi8(lm, mb + i));
                V v1 = XOR(_mm512_maskz_loadu_epi8(lm, mc + i),
                           _mm512_maskz_loadu_epi8(lm, md1 + i));
                V v2 = _mm512_maskz_loadu_epi8(lm, me + i);
                _mm512_mask_storeu_epi8(md + i, lm, XOR(XOR(v0, v1), v2));
            }
        } else {
            xor2_eval_vaes512(len, dst, w + tp[0], w + tp[1], md,
                              mask + tp[0], mask + tp[1]);
            for (uint32_t p = 2; p < ar; p++)
                xor2_eval_vaes512(len, dst, dst, w + tp[p], md, md,
                                  mask + tp[p]);
        }
    }
}

void gc_xor_const_vaes512(size_t n, gc_block *dst, const gc_block *src,
                          gc_block c)
{
    V vc = KEY(&c);
    size_t i = 0;
    for (; i + 4 <= n; i += 4)
        STORE(dst + i, XOR(LOAD(src + i), vc));
    for (; i < n; i++)
        dst[i] = gc_bxor(src[i], c);
}

void gc_xor_byte1_vaes512(size_t n, uint8_t *dst, const uint8_t *src)
{
    V ones = _mm512_set1_epi8(1);
    size_t i = 0;
    for (; i + 64 <= n; i += 64)
        STORE(dst + i, XOR(LOAD(src + i), ones));
    if (i < n) {
        __mmask64 lm = (UINT64_C(1) << (n - i)) - 1;
        V v = _mm512_maskz_loadu_epi8(lm, src + i);
        _mm512_mask_storeu_epi8(dst + i, lm, XOR(v, ones));
    }
}

void gc_run_gather_garble_vaes512(const gc_block *restrict w,
                                  const uint32_t *restrict code,
                                  size_t start, size_t end,
                                  gc_block *restrict dst, gc_block delta)
{
    const uint32_t smask = (UINT32_C(1) << 30) - 1;
    V vd = KEY(&delta);
    size_t pos = 0;
    size_t p = start;
    while (p < end) {
        uint32_t hdr = code[p++];
        uint32_t len = hdr >> 2;
        uint32_t is_scat = hdr & 1u;
        uint32_t has_flip = (hdr >> 1) & 1u;
        if (!is_scat) {
            const gc_block *src = w + code[p++];
            gc_block *d = dst + pos;
            size_t i = 0;
            if (has_flip) {
                for (; i + 4 <= len; i += 4)
                    STORE(d + i, XOR(LOAD(src + i), vd));
                for (; i < len; i++)
                    d[i] = gc_bxor(src[i], delta);
            } else {
                for (; i + 4 <= len; i += 4)
                    STORE(d + i, LOAD(src + i));
                for (; i < len; i++)
                    d[i] = src[i];
            }
            pos += len;
        } else {
            const uint32_t *idx = code + p;
            gc_block *d = dst + pos;
            if (has_flip) {
                for (uint32_t j = 0; j < len; j++) {
                    uint32_t r = idx[j];
                    gc_block v = w[r & smask];
                    uint64_t mf = -(uint64_t)(r >> 31);
                    d[j] = (gc_block){v.lo ^ (delta.lo & mf),
                                      v.hi ^ (delta.hi & mf)};
                }
            } else {
                for (uint32_t j = 0; j < len; j++)
                    _mm_store_si128(
                        (__m128i *)(d + j),
                        _mm_load_si128((const __m128i *)(w + idx[j])));
            }
            p += len;
            pos += len;
        }
    }
}

void gc_run_gather_eval_vaes512(const gc_block *restrict w,
                                const uint8_t *restrict mask,
                                const uint32_t *restrict code,
                                size_t start, size_t end,
                                gc_block *restrict dst,
                                uint8_t *restrict ldst)
{
    const uint32_t smask = (UINT32_C(1) << 30) - 1;
    V ones = _mm512_set1_epi8(1);
    size_t pos = 0;
    size_t p = start;
    while (p < end) {
        uint32_t hdr = code[p++];
        uint32_t len = hdr >> 2;
        uint32_t is_scat = hdr & 1u;
        uint32_t has_flip = (hdr >> 1) & 1u;
        if (!is_scat) {
            uint32_t base = code[p++];
            const gc_block *src = w + base;
            gc_block *d = dst + pos;
            size_t i = 0;
            for (; i + 4 <= len; i += 4)
                STORE(d + i, LOAD(src + i));
            for (; i < len; i++)
                d[i] = src[i];
            const uint8_t *ms = mask + base;
            uint8_t *md = ldst + pos;
            i = 0;
            if (has_flip) {
                for (; i + 64 <= len; i += 64)
                    STORE(md + i, XOR(LOAD(ms + i), ones));
                if (i < len) {
                    __mmask64 lm = (UINT64_C(1) << (len - i)) - 1;
                    V v = _mm512_maskz_loadu_epi8(lm, ms + i);
                    _mm512_mask_storeu_epi8(md + i, lm, XOR(v, ones));
                }
            } else {
                for (; i + 64 <= len; i += 64)
                    STORE(md + i, LOAD(ms + i));
                if (i < len) {
                    __mmask64 lm = (UINT64_C(1) << (len - i)) - 1;
                    V v = _mm512_maskz_loadu_epi8(lm, ms + i);
                    _mm512_mask_storeu_epi8(md + i, lm, v);
                }
            }
            pos += len;
        } else {
            const uint32_t *idx = code + p;
            gc_block *d = dst + pos;
            uint8_t *md = ldst + pos;
            if (has_flip) {
                for (uint32_t j = 0; j < len; j++) {
                    uint32_t r = idx[j];
                    uint32_t s = r & smask;
                    _mm_store_si128(
                        (__m128i *)(d + j),
                        _mm_load_si128((const __m128i *)(w + s)));
                    md[j] = (uint8_t)(mask[s] ^ (r >> 31));
                }
            } else {
                for (uint32_t j = 0; j < len; j++) {
                    uint32_t s = idx[j];
                    _mm_store_si128(
                        (__m128i *)(d + j),
                        _mm_load_si128((const __m128i *)(w + s)));
                    md[j] = mask[s];
                }
            }
            p += len;
            pos += len;
        }
    }
}

static const uint8_t expand4_to_8[16] = {
    0x00, 0x03, 0x0C, 0x0F, 0x30, 0x33, 0x3C, 0x3F,
    0xC0, 0xC3, 0xCC, 0xCF, 0xF0, 0xF3, 0xFC, 0xFF};

static inline void mxor_garble_one_vaes512(const gc_vec_mxor_op *mo,
                                           gc_block *w)
{
    size_t n = mo->len;
    uint32_t nb = mo->nb;
    gc_block *dst = w + mo->out_base;
    size_t i = 0;
    const gc_block *p0 = w + mo->base[0];
    const gc_block *p1 = w + mo->base[1];
    uint64_t m0 = mo->bmask[0], m1 = mo->bmask[1];
    uint64_t lm = (n == 64) ? ~UINT64_C(0) : ((UINT64_C(1) << n) - 1);
    int full01 = ((m0 & lm) == lm) && ((m1 & lm) == lm);

    if (nb == 4 && full01) {
        const gc_block *p2 = w + mo->base[2];
        const gc_block *p3 = w + mo->base[3];
        uint64_t m2 = mo->bmask[2], m3 = mo->bmask[3];
        for (; i + 4 <= n; i += 4) {
            V v = XOR(LOAD(p0 + i), LOAD(p1 + i));
            __mmask8 k2 = expand4_to_8[(m2 >> i) & 15];
            __mmask8 k3 = expand4_to_8[(m3 >> i) & 15];
            v = _mm512_mask_xor_epi64(v, k2, v, LOAD(p2 + i));
            v = _mm512_mask_xor_epi64(v, k3, v, LOAD(p3 + i));
            STORE(dst + i, v);
        }
    } else if (nb == 3 && full01) {
        const gc_block *p2 = w + mo->base[2];
        uint64_t m2 = mo->bmask[2];
        for (; i + 4 <= n; i += 4) {
            V v = XOR(LOAD(p0 + i), LOAD(p1 + i));
            __mmask8 k2 = expand4_to_8[(m2 >> i) & 15];
            v = _mm512_mask_xor_epi64(v, k2, v, LOAD(p2 + i));
            STORE(dst + i, v);
        }
    } else if (nb == 4) {
        const gc_block *p2 = w + mo->base[2];
        const gc_block *p3 = w + mo->base[3];
        uint64_t m2 = mo->bmask[2], m3 = mo->bmask[3];
        for (; i + 4 <= n; i += 4) {
            __mmask8 k0 = expand4_to_8[(m0 >> i) & 15];
            __mmask8 k1 = expand4_to_8[(m1 >> i) & 15];
            __mmask8 k2 = expand4_to_8[(m2 >> i) & 15];
            __mmask8 k3 = expand4_to_8[(m3 >> i) & 15];
            V v = _mm512_maskz_loadu_epi64(k0, p0 + i);
            v = _mm512_mask_xor_epi64(v, k1, v, LOAD(p1 + i));
            v = _mm512_mask_xor_epi64(v, k2, v, LOAD(p2 + i));
            v = _mm512_mask_xor_epi64(v, k3, v, LOAD(p3 + i));
            STORE(dst + i, v);
        }
    } else {
        for (; i + 4 <= n; i += 4) {
            __mmask8 k0 = expand4_to_8[(m0 >> i) & 15];
            V v = _mm512_maskz_loadu_epi64(k0, p0 + i);
            for (uint32_t p = 1; p < nb; p++) {
                __mmask8 kp = expand4_to_8[(mo->bmask[p] >> i) & 15];
                v = _mm512_mask_xor_epi64(v, kp, v,
                                          LOAD(w + mo->base[p] + i));
            }
            STORE(dst + i, v);
        }
    }
    for (; i < n; i++) {
        gc_block acc = {0, 0};
        for (uint32_t p = 0; p < nb; p++)
            if ((mo->bmask[p] >> i) & 1)
                acc = gc_bxor(acc, w[mo->base[p] + i]);
        dst[i] = acc;
    }
}

void gc_run_mxor_garble_vaes512(size_t n_ops, const gc_vec_mxor_op *ops,
                                gc_block *w)
{
    for (size_t mv = 0; mv < n_ops; mv++)
        mxor_garble_one_vaes512(&ops[mv], w);
}

void gc_run_mxor_eval_vaes512(size_t n_ops, const gc_vec_mxor_op *ops,
                              gc_block *w, uint8_t *mask)
{
    for (size_t mv = 0; mv < n_ops; mv++) {
        const gc_vec_mxor_op *mo = &ops[mv];
        mxor_garble_one_vaes512(mo, w);
        size_t n = mo->len;
        uint32_t nb = mo->nb;
        __mmask64 lm = (n == 64) ? ~UINT64_C(0) : ((UINT64_C(1) << n) - 1);
        V mv0 = _mm512_maskz_loadu_epi8(lm & (__mmask64)mo->bmask[0],
                                        mask + mo->base[0]);
        for (uint32_t p = 1; p < nb; p++)
            mv0 = XOR(mv0,
                      _mm512_maskz_loadu_epi8(lm & (__mmask64)mo->bmask[p],
                                              mask + mo->base[p]));
        _mm512_mask_storeu_epi8(mask + mo->out_base, lm, mv0);
    }
}

static inline void xor2_masks_vaes512(size_t n, uint8_t *md,
                                      const uint8_t *ma, const uint8_t *mb)
{
    size_t i = 0;
    for (; i + 64 <= n; i += 64)
        STORE(md + i, XOR(LOAD(ma + i), LOAD(mb + i)));
    if (i < n) {
        __mmask64 lm = (UINT64_C(1) << (n - i)) - 1;
        V va = _mm512_maskz_loadu_epi8(lm, ma + i);
        V vb = _mm512_maskz_loadu_epi8(lm, mb + i);
        _mm512_mask_storeu_epi8(md + i, lm, XOR(va, vb));
    }
}

void gc_run_vec_masks_vaes512(size_t n_ops, const gc_vec_xor_op *ops,
                              const uint32_t *terms, uint8_t *mask)
{
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        uint8_t *md = mask + vo->out_base;
        size_t len = vo->len;
        uint32_t ar = vo->arity;
        if (ar == 2) {
            xor2_masks_vaes512(len, md, mask + tp[0], mask + tp[1]);
        } else if (ar == 5) {
            const uint8_t *ma = mask + tp[0], *mb = mask + tp[1],
                          *mc = mask + tp[2], *md1 = mask + tp[3],
                          *me = mask + tp[4];
            size_t i = 0;
            for (; i + 64 <= len; i += 64) {
                V v0 = XOR(LOAD(ma + i), LOAD(mb + i));
                V v1 = XOR(LOAD(mc + i), LOAD(md1 + i));
                STORE(md + i, XOR(XOR(v0, v1), LOAD(me + i)));
            }
            if (i < len) {
                __mmask64 lm = (UINT64_C(1) << (len - i)) - 1;
                V v0 = XOR(_mm512_maskz_loadu_epi8(lm, ma + i),
                           _mm512_maskz_loadu_epi8(lm, mb + i));
                V v1 = XOR(_mm512_maskz_loadu_epi8(lm, mc + i),
                           _mm512_maskz_loadu_epi8(lm, md1 + i));
                V v2 = _mm512_maskz_loadu_epi8(lm, me + i);
                _mm512_mask_storeu_epi8(md + i, lm, XOR(XOR(v0, v1), v2));
            }
        } else {
            xor2_masks_vaes512(len, md, mask + tp[0], mask + tp[1]);
            for (uint32_t p = 2; p < ar; p++)
                xor2_masks_vaes512(len, md, md, mask + tp[p]);
        }
    }
}

void gc_run_mxor_masks_vaes512(size_t n_ops, const gc_vec_mxor_op *ops,
                               uint8_t *mask)
{
    for (size_t mv = 0; mv < n_ops; mv++) {
        const gc_vec_mxor_op *mo = &ops[mv];
        size_t n = mo->len;
        uint32_t nb = mo->nb;
        __mmask64 lm = (n == 64) ? ~UINT64_C(0) : ((UINT64_C(1) << n) - 1);
        V mv0 = _mm512_maskz_loadu_epi8(lm & (__mmask64)mo->bmask[0],
                                        mask + mo->base[0]);
        for (uint32_t p = 1; p < nb; p++)
            mv0 = XOR(mv0,
                      _mm512_maskz_loadu_epi8(lm & (__mmask64)mo->bmask[p],
                                              mask + mo->base[p]));
        _mm512_mask_storeu_epi8(mask + mo->out_base, lm, mv0);
    }
}

void gc_pack_bits_at_vaes512(const uint8_t *bits, size_t n_bits,
                             uint8_t *dst, size_t bit_offset)
{
    size_t i = 0;
    size_t shift = bit_offset & 7U;
    size_t byte_off = bit_offset >> 3;
    if (shift != 0) {
        uint8_t acc = (uint8_t)(dst[byte_off] & ((1U << shift) - 1U));
        size_t take = 8U - shift;
        if (take > n_bits)
            take = n_bits;
        for (size_t k = 0; k < take; k++)
            acc |= (uint8_t)((bits[k] & 1U) << (shift + k));
        dst[byte_off] = acc;
        i += take;
        byte_off++;
    }
    V ones = _mm512_set1_epi8(1);
    for (; i + 64 <= n_bits; i += 64) {
        uint64_t w = (uint64_t)_mm512_test_epi8_mask(LOAD(bits + i), ones);
        memcpy(dst + byte_off, &w, 8);
        byte_off += 8;
    }
    if (i < n_bits) {
        size_t rem = n_bits - i;
        __mmask64 lm = (UINT64_C(1) << rem) - 1;
        V v = _mm512_maskz_loadu_epi8(lm, bits + i);
        uint64_t w = (uint64_t)_mm512_test_epi8_mask(v, ones);
        size_t nbytes = (rem + 7U) >> 3;
        for (size_t b = 0; b < nbytes; b++)
            dst[byte_off + b] = (uint8_t)(w >> (8U * b));
    }
}

void gc_unpack_bits_at_vaes512(const uint8_t *src, size_t bit_offset,
                               size_t n_bits, uint8_t *bits)
{
    size_t i = 0;
    size_t shift = bit_offset & 7U;
    size_t byte_off = bit_offset >> 3;
    if (shift != 0) {
        uint8_t cur = (uint8_t)(src[byte_off++] >> shift);
        size_t take = 8U - shift;
        if (take > n_bits)
            take = n_bits;
        for (size_t k = 0; k < take; k++) {
            bits[i + k] = (uint8_t)(cur & 1U);
            cur >>= 1;
        }
        i += take;
    }
    for (; i + 64 <= n_bits; i += 64) {
        uint64_t w;
        memcpy(&w, src + byte_off, 8);
        STORE(bits + i, _mm512_maskz_set1_epi8((__mmask64)w, 1));
        byte_off += 8;
    }
    if (i < n_bits) {
        size_t rem = n_bits - i;
        size_t nbytes = (rem + 7U) >> 3;
        uint64_t w = 0;
        for (size_t b = 0; b < nbytes; b++)
            w |= ((uint64_t)src[byte_off + b]) << (8U * b);
        __mmask64 lm = (UINT64_C(1) << rem) - 1;
        _mm512_mask_storeu_epi8(bits + i, lm,
                                _mm512_maskz_set1_epi8((__mmask64)w, 1));
    }
}

void gc_select_labels_bytes_vaes512(size_t n, const gc_block *zero,
                                    const uint8_t *bits, gc_block delta,
                                    uint8_t *out_bytes)
{
    V vd = KEY(&delta);
    V ones = _mm512_set1_epi8(1);
    size_t i = 0;
    for (; i + 64 <= n; i += 64) {
        uint64_t m64 =
            (uint64_t)_mm512_test_epi8_mask(LOAD(bits + i), ones);
        for (unsigned j = 0; j < 16; j++) {
            V v = LOAD(zero + i + 4U * j);
            __mmask8 k = expand4_to_8[(m64 >> (4U * j)) & 15U];
            STORE(out_bytes + 16U * (i + 4U * j),
                  _mm512_mask_xor_epi64(v, k, v, vd));
        }
    }
    for (; i + 4 <= n; i += 4) {
        unsigned m = (unsigned)(bits[i] & 1U) |
                     ((unsigned)(bits[i + 1] & 1U) << 1) |
                     ((unsigned)(bits[i + 2] & 1U) << 2) |
                     ((unsigned)(bits[i + 3] & 1U) << 3);
        __mmask8 k = expand4_to_8[m];
        V v = LOAD(zero + i);
        STORE(out_bytes + 16U * i, _mm512_mask_xor_epi64(v, k, v, vd));
    }
    for (; i < n; i++) {
        gc_block lbl = gc_bxor(zero[i], gc_bselect(delta, bits[i]));
        memcpy(out_bytes + 16U * i, &lbl, 16U);
    }
}

void gc_select_labels_vaes512(size_t n, const gc_block *zero,
                              const uint8_t *bits, gc_block delta,
                              gc_block *out)
{
    gc_select_labels_bytes_vaes512(n, zero, bits, delta, (uint8_t *)out);
}

void gc_aes_ctr_xor_vaes512(gc_block key, gc_block nonce, uint8_t *dst,
                            const uint8_t *src, size_t len)
{
    gc_block rk_blk[11];
    V rk[11];
    gc_expand_x86(key, rk_blk);
    for (unsigned r = 0; r < 11; r++)
        rk[r] = KEY(&rk_blk[r]);

    V c0 = _mm512_set_epi64((long long)nonce.hi, (long long)(nonce.lo + 3),
                            (long long)nonce.hi, (long long)(nonce.lo + 2),
                            (long long)nonce.hi, (long long)(nonce.lo + 1),
                            (long long)nonce.hi, (long long)nonce.lo);
    V step4 = _mm512_set_epi64(0, 4, 0, 4, 0, 4, 0, 4);
    uint64_t ctr = 0;
    size_t off = 0;
    while (off + 256 <= len) {
        V b0 = c0;
        V b1 = _mm512_add_epi64(b0, step4);
        V b2 = _mm512_add_epi64(b1, step4);
        V b3 = _mm512_add_epi64(b2, step4);
        c0 = _mm512_add_epi64(b3, step4);
        b0 = XOR(b0, rk[0]);
        b1 = XOR(b1, rk[0]);
        b2 = XOR(b2, rk[0]);
        b3 = XOR(b3, rk[0]);
        for (unsigned r = 1; r < 10; r++) {
            b0 = ROUND(b0, rk[r]);
            b1 = ROUND(b1, rk[r]);
            b2 = ROUND(b2, rk[r]);
            b3 = ROUND(b3, rk[r]);
        }
        b0 = LAST(b0, rk[10]);
        b1 = LAST(b1, rk[10]);
        b2 = LAST(b2, rk[10]);
        b3 = LAST(b3, rk[10]);
        STORE(dst + off, XOR(b0, LOAD(src + off)));
        STORE(dst + off + 64, XOR(b1, LOAD(src + off + 64)));
        STORE(dst + off + 128, XOR(b2, LOAD(src + off + 128)));
        STORE(dst + off + 192, XOR(b3, LOAD(src + off + 192)));
        off += 256;
        ctr += 16;
    }
    while (off + 64 <= len) {
        V b0 = XOR(c0, rk[0]);
        c0 = _mm512_add_epi64(c0, step4);
        for (unsigned r = 1; r < 10; r++)
            b0 = ROUND(b0, rk[r]);
        b0 = LAST(b0, rk[10]);
        STORE(dst + off, XOR(b0, LOAD(src + off)));
        off += 64;
        ctr += 4;
    }
    while (off < len) {
        __m128i b = _mm_set_epi64x((long long)nonce.hi,
                                   (long long)(nonce.lo + ctr));
        b = _mm_xor_si128(b, _mm_loadu_si128((const __m128i *)&rk_blk[0]));
        for (unsigned r = 1; r < 10; r++)
            b = _mm_aesenc_si128(
                b, _mm_loadu_si128((const __m128i *)&rk_blk[r]));
        b = _mm_aesenclast_si128(
            b, _mm_loadu_si128((const __m128i *)&rk_blk[10]));
        if (len - off >= 16) {
            _mm_storeu_si128(
                (__m128i *)(dst + off),
                _mm_xor_si128(
                    b, _mm_loadu_si128((const __m128i *)(src + off))));
            off += 16;
        } else {
            uint8_t ks[16];
            _mm_storeu_si128((__m128i *)ks, b);
            for (size_t j = 0; off < len; j++, off++)
                dst[off] = (uint8_t)(src[off] ^ ks[j]);
        }
        ctr++;
    }
}

/* Each SIMD lane follows one of four consecutive gates. */
static const uint8_t wrk_ctl[4][3][64] = {
    {{8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
      0, 1, 2,  3,  0,  1,  2,  3,  0, 1, 2, 3, 0, 1, 2, 3,
      8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
      0, 1, 2,  3,  0,  1,  2,  3,  0, 1, 2, 3, 0, 1, 2, 3},
     {128, 128, 128, 128, 128, 128, 128, 128, 8,   9,   10,  11,  12,
      13,  14,  15,  4,   5,   6,   7,   8,   9,   10,  11,  12,  13,
      14,  15,  4,   5,   6,   7,   128, 128, 128, 128, 128, 128, 128,
      128, 8,   9,   10,  11,  12,  13,  14,  15,  4,   5,   6,   7,
      8,   9,   10,  11,  12,  13,  14,  15,  4,   5,   6,   7},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 8,   9,   10,  11,  12,  13,  14,  15,  128, 128,
      128, 128, 12,  13,  14,  15,  128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 8,   9,   10,  11,
      12,  13,  14,  15,  128, 128, 128, 128, 12,  13,  14,  15}},
    {{0, 1, 2, 3, 4, 5, 6, 7, 0,  1,  2, 3, 4, 5, 6, 7, 0, 1, 2,  3, 0, 1,
      2, 3, 0, 1, 2, 3, 8, 9, 10, 11, 0, 1, 2, 3, 4, 5, 6, 7, 0,  1, 2, 3,
      4, 5, 6, 7, 0, 1, 2, 3, 0,  1,  2, 3, 0, 1, 2, 3, 8, 9, 10, 11},
     {8, 9, 10, 11, 12, 13, 14, 15, 128, 128, 128, 128, 128, 128, 128, 128,
      8, 9, 10, 11, 4,  5,  6,  7,  4,   5,   6,   7,   12,  13,  14,  15,
      8, 9, 10, 11, 12, 13, 14, 15, 128, 128, 128, 128, 128, 128, 128, 128,
      8, 9, 10, 11, 4,  5,  6,  7,  4,   5,   6,   7,   12,  13,  14,  15},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 12,  13,  14,  15,  128, 128, 128, 128, 12,  13,
      14,  15,  128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 12,  13,  14,  15,
      128, 128, 128, 128, 12,  13,  14,  15,  128, 128, 128, 128}},
    {{0,  1,  2,  3,  0, 1, 2, 3, 8, 9, 10, 11, 0, 1, 2, 3,
      12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6,  7,  4, 5, 6, 7,
      0,  1,  2,  3,  0, 1, 2, 3, 8, 9, 10, 11, 0, 1, 2, 3,
      12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6,  7,  4, 5, 6, 7},
     {4,   5,   6,   7,   8,   9,   10,  11,  12,  13,  14,  15,  128,
      128, 128, 128, 128, 128, 128, 128, 12,  13,  14,  15,  12,  13,
      14,  15,  8,   9,   10,  11,  4,   5,   6,   7,   8,   9,   10,
      11,  12,  13,  14,  15,  128, 128, 128, 128, 128, 128, 128, 128,
      12,  13,  14,  15,  12,  13,  14,  15,  8,   9,   10,  11},
     {128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 12,  13,  14,  15,  128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 12,  13,  14,  15}},
    {{4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 0, 1, 2, 3,
      0, 1, 2, 3, 0, 1, 2, 3, 4,  5,  6,  7,  4, 5, 6, 7,
      4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 0, 1, 2, 3,
      0, 1, 2, 3, 0, 1, 2, 3, 4,  5,  6,  7,  4, 5, 6, 7},
     {128, 128, 128, 128, 4, 5, 6, 7, 128, 128, 128, 128, 12, 13, 14, 15,
      12,  13,  14,  15,  4, 5, 6, 7, 8,   9,   10,  11,  8,  9,  10, 11,
      128, 128, 128, 128, 4, 5, 6, 7, 128, 128, 128, 128, 12, 13, 14, 15,
      12,  13,  14,  15,  4, 5, 6, 7, 8,   9,   10,  11,  8,  9,  10, 11},
     {128, 128, 128, 128, 8,   9,   10,  11,  128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 12,  13,  14,  15,  12,  13,
      14,  15,  128, 128, 128, 128, 128, 128, 128, 128, 8,   9,   10,
      11,  128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      12,  13,  14,  15,  12,  13,  14,  15,  128, 128, 128, 128}}};
static V wrk_map(V x, unsigned input)
{
    return XOR(XOR(SHUF(x, LOAD(wrk_ctl[input][0])),
                   SHUF(x, LOAD(wrk_ctl[input][1]))),
               SHUF(x, LOAD(wrk_ctl[input][2])));
}
/* Two adjacent public keys, each used by two gates. */
static V wrk_key(const gc_block *k)
{
    __m256i lo =
        _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)k));
    __m256i hi = _mm256_broadcastsi128_si256(
        _mm_loadu_si128((const __m128i *)(k + 11)));
    return _mm512_inserti64x4(_mm512_castsi256_si512(lo), hi, 1);
}
static void wrk_hash4(const gc_wrk_ctx *ctx, size_t first,
                      const gc_block *a, const gc_block *b,
                      const gc_block *delta, V h[8])
{
    V y[8];
    unsigned count = delta ? 8 : 4;
    const gc_block *keys = ctx->hash.keys + 11 * (first / 2);
    V k = wrk_key(keys);
    V va = LOAD(a), vb = LOAD(b);
    for (unsigned j = 0; j < 4; j++) {
        y[j] = wrk_map(j & 1 ? vb : va, j);
        h[j] = XOR(y[j], k);
        if (delta) {
            y[j + 4] = XOR(y[j], wrk_map(KEY(delta), j));
            h[j + 4] = XOR(y[j + 4], k);
        }
    }
    for (unsigned r = 1; r < 10; r++) {
        k = wrk_key(keys + r);
        for (unsigned j = 0; j < count; j++)
            h[j] = ROUND(h[j], k);
    }
    k = wrk_key(keys + 10);
    for (unsigned j = 0; j < count; j++)
        h[j] = XOR(LAST(h[j], k), y[j]);
}
#define WRK_ROWS_AT(i)                                              \
    (gc_wrk_rows)                                                   \
    {                                                               \
        rows.g0 + (i), rows.g1 + (i), rows.t0 + (i), rows.t1 + (i), \
            rows.t2 + (i)                                           \
    }
#define WRK_MAT_AT(m, i)                      \
    (gc_material)                             \
    {                                         \
        (m).a + (i), (m).b + (i), (m).c + (i) \
    }
void gc_wrk_garble_vaes512(GC_WGARGS)
{
    size_t i = 0;
    for (; i < n && (first + i) % 4; i++)
        gc_wrk_garble_avx2(ctx, delta2, first + i, 1, a + i, b + i,
                           WRK_MAT_AT(m, i), WRK_MAT_AT(macs, i),
                           WRK_ROWS_AT(i), out + i);
    V window = KEY(&ctx->window);
    for (; n - i >= 4; i += 4) {
        V h[8];
        wrk_hash4(ctx, first + i, a + i, b + i, &delta2, h);
        STORE(rows.g0 + i, XOR(XOR(h[0], h[4]), LOAD(m.b + i)));
        STORE(rows.g1 + i,
              XOR(XOR(h[1], h[5]), XOR(LOAD(a + i), LOAD(m.a + i))));
        STORE(out + i, XOR(XOR(h[0], h[1]), LOAD(m.c + i)));
        STORE(rows.t0 + i,
              AND(XOR(XOR(h[2], h[6]), LOAD(macs.a + i)), window));
        STORE(rows.t1 + i,
              AND(XOR(XOR(h[3], h[7]), LOAD(macs.b + i)), window));
        STORE(rows.t2 + i,
              AND(XOR(XOR(h[2], h[3]), LOAD(macs.c + i)), window));
    }
    if (i < n)
        gc_wrk_garble_avx2(ctx, delta2, first + i, n - i, a + i, b + i,
                           WRK_MAT_AT(m, i), WRK_MAT_AT(macs, i),
                           WRK_ROWS_AT(i), out + i);
}
size_t gc_wrk_evaluate_vaes512(GC_WEARGS)
{
    size_t i = 0;
    for (; i < n && (first + i) % 4; i++) {
        size_t failure = gc_wrk_evaluate_avx2(
            ctx, delta1, first + i, 1, a + i, b + i, la + i, lb + i,
            WRK_MAT_AT(m, i),
            (gc_wrk_auth){WRK_MAT_AT(auth.keys, i), auth.bits + i},
            WRK_ROWS_AT(i), out + i, lg + i);
        if (failure != SIZE_MAX)
            return failure;
    }
    V window = KEY(&ctx->window), delta = AND(KEY(&delta1), window);
    for (; n - i >= 4; i += 4) {
        V h[8];
        wrk_hash4(ctx, first + i, a + i, b + i, NULL, h);
        V sa = selectors(la + i), sb = selectors(lb + i);
        V v = XOR(XOR(h[2], h[3]),
                  XOR(LOAD(rows.t2 + i), LOAD(auth.keys.c + i)));
        v = XOR(v, AND(sa, XOR(LOAD(rows.t0 + i), LOAD(auth.keys.a + i))));
        v = AND(
            XOR(v, AND(sb, XOR(LOAD(rows.t1 + i), LOAD(auth.keys.b + i)))),
            window);
        /* Duplicate each block's low word before expanding its bit 0. */
        V u = AND(_mm512_permutex_epi64(v, _MM_SHUFFLE(2, 2, 0, 0)),
                  _mm512_set1_epi64(1));
        V selected = _mm512_sub_epi64(_mm512_setzero_si512(), u);
        unsigned bad = _mm512_cmpneq_epi64_mask(v, AND(selected, delta));
        unsigned valid = bad ? (unsigned)__builtin_ctz(bad) / 2 : 4;
        V c = XOR(XOR(h[0], h[1]), LOAD(m.c + i));
        c = XOR(c, AND(sa, XOR(LOAD(m.a + i), LOAD(rows.g0 + i))));
        c = XOR(c, AND(sb, XOR(XOR(LOAD(m.b + i), LOAD(rows.g1 + i)),
                               LOAD(a + i))));
        gc_block words[4];
        STORE(words, v);
        if (bad) {
            gc_block labels[4];
            STORE(labels, c);
            memcpy(out + i, labels, valid * sizeof(gc_block));
        } else
            STORE(out + i, c);
        for (unsigned j = 0; j < valid; j++) {
            unsigned r = auth.bits[i + j];
            lg[i + j] =
                (uint8_t)(((la[i + j] & lb[i + j]) ^ (la[i + j] & r) ^
                           (lb[i + j] & (r >> 1)) ^ (r >> 2) ^
                           words[j].lo) &
                          1);
        }
        if (bad)
            return first + i + valid;
    }
    if (i < n)
        return gc_wrk_evaluate_avx2(
            ctx, delta1, first + i, n - i, a + i, b + i, la + i, lb + i,
            WRK_MAT_AT(m, i),
            (gc_wrk_auth){WRK_MAT_AT(auth.keys, i), auth.bits + i},
            WRK_ROWS_AT(i), out + i, lg + i);
    return SIZE_MAX;
}
#undef WRK_ROWS_AT
#undef WRK_MAT_AT
