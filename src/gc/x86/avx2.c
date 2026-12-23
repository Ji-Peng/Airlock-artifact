#include <immintrin.h>

#include "../internal.h"

typedef __m128i V;
#define LOAD(p) _mm_loadu_si128((const __m128i *)(p))
#define STORE(p, x) _mm_storeu_si128((__m128i *)(p), x)
#define XOR(a, b) _mm_xor_si128(a, b)
#define AND(a, b) _mm_and_si128(a, b)
#define SHUF(a, b) _mm_shuffle_epi8(a, b)
#define ROUND(a, k) _mm_aesenc_si128(a, k)
#define LAST(a, k) _mm_aesenclast_si128(a, k)
#define KEY(p) LOAD(p)
static V selectors(const uint8_t *s)
{
    return _mm_set1_epi64x(-(int64_t)(s[0] & 1));
}
static const uint8_t ctl[8][3][16] = {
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
static V map(V x, unsigned slot)
{
    return XOR(
        XOR(SHUF(x, LOAD(ctl[slot][0])), SHUF(x, LOAD(ctl[slot][1]))),
        SHUF(x, LOAD(ctl[slot][2])));
}

#define W 1
/* Multiple independent AES chains hide round latency across public key
 * buckets. */
void gc_garble_avx2(GC_GARGS)
{
    size_t i = 0;
    while (i < n && (first + i) % W) {
        gc_garble_ref(ctx, first + i, 1, a + i, b + i,
                      (gc_material){m.a + i, m.b + i, m.c + i},
                      (gc_rows){rows.g0 + i, rows.g1 + i, rows.bit + i},
                      out + i);
        ++i;
    }
    for (; i + W * 1 <= n; i += W * 1) {
        V y[1][4], e[1][4];
        for (unsigned t = 0; t < 1; t++) {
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
            for (unsigned t = 0; t < 1; t++) {
                V k = KEY(ctx->keys + 11 * ((first + i + W * t) / 4) + r);
                for (unsigned h = 0; h < 4; h++)
                    e[t][h] = ROUND(e[t][h], k);
            }
        for (unsigned t = 0; t < 1; t++) {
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
        gc_garble_ref(ctx, first + i, n - i, a + i, b + i,
                      (gc_material){m.a + i, m.b + i, m.c + i},
                      (gc_rows){rows.g0 + i, rows.g1 + i, rows.bit + i},
                      out + i);
}
void gc_evaluate_avx2(GC_EARGS)
{
    size_t i = 0;
    while (i < n && (first + i) % W) {
        gc_evaluate_aesni_tail(
            ctx, first + i, 1, a + i, b + i, la + i, lb + i,
            (gc_material){m.a + i, m.b + i, m.c + i},
            (gc_rows){rows.g0 + i, rows.g1 + i, rows.bit + i}, out + i,
            lg + i);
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
        gc_evaluate_aesni_tail(
            ctx, first + i, n - i, a + i, b + i, la + i, lb + i,
            (gc_material){m.a + i, m.b + i, m.c + i},
            (gc_rows){rows.g0 + i, rows.g1 + i, rows.bit + i}, out + i,
            lg + i);
}

void gc_xor_avx2(size_t n, gc_block *out, const gc_block *a,
                 const gc_block *b)
{
    size_t i = 0;
    for (; i + 2 <= n; i += 2)
        _mm256_storeu_si256(
            (__m256i *)(out + i),
            _mm256_xor_si256(
                _mm256_loadu_si256((const __m256i *)(a + i)),
                _mm256_loadu_si256((const __m256i *)(b + i))));
    for (; i < n; i++)
        out[i] = gc_xor(a[i], b[i]);
}

static inline void xor2_eval_avx2(size_t n, gc_block *dst,
                                  const gc_block *a, const gc_block *b,
                                  uint8_t *md, const uint8_t *ma,
                                  const uint8_t *mb)
{
    gc_xor_avx2(n, dst, a, b);
    size_t i = 0;
    for (; i + 32 <= n; i += 32)
        _mm256_storeu_si256(
            (__m256i *)(md + i),
            _mm256_xor_si256(
                _mm256_loadu_si256((const __m256i *)(ma + i)),
                _mm256_loadu_si256((const __m256i *)(mb + i))));
    for (; i < n; i++)
        md[i] = (uint8_t)(ma[i] ^ mb[i]);
}

static inline void xor5_garble_avx2(size_t n, gc_block *dst,
                                    const gc_block *a, const gc_block *b,
                                    const gc_block *c, const gc_block *d,
                                    const gc_block *e)
{
    size_t i = 0;
    for (; i + 2 <= n; i += 2) {
        __m256i v0 =
            _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(a + i)),
                             _mm256_loadu_si256((const __m256i *)(b + i)));
        __m256i v1 =
            _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)(c + i)),
                             _mm256_loadu_si256((const __m256i *)(d + i)));
        __m256i v2 = _mm256_loadu_si256((const __m256i *)(e + i));
        _mm256_storeu_si256(
            (__m256i *)(dst + i),
            _mm256_xor_si256(_mm256_xor_si256(v0, v1), v2));
    }
    for (; i < n; i++)
        dst[i] = gc_bxor(gc_bxor(gc_bxor(a[i], b[i]), gc_bxor(c[i], d[i])),
                         e[i]);
}

void gc_run_vec_garble_avx2(size_t n_ops, const gc_vec_xor_op *ops,
                            const uint32_t *terms, gc_block *w)
{
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        gc_block *dst = w + vo->out_base;
        size_t len = vo->len;
        uint32_t ar = vo->arity;
        if (ar == 2) {
            gc_xor_avx2(len, dst, w + tp[0], w + tp[1]);
        } else if (ar == 5) {
            xor5_garble_avx2(len, dst, w + tp[0], w + tp[1], w + tp[2],
                             w + tp[3], w + tp[4]);
        } else {
            gc_xor_avx2(len, dst, w + tp[0], w + tp[1]);
            for (uint32_t p = 2; p < ar; p++)
                gc_xor_avx2(len, dst, dst, w + tp[p]);
        }
    }
}

void gc_run_vec_eval_avx2(size_t n_ops, const gc_vec_xor_op *ops,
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
            xor2_eval_avx2(len, dst, w + tp[0], w + tp[1], md,
                           mask + tp[0], mask + tp[1]);
        } else if (ar == 5) {
            xor5_garble_avx2(len, dst, w + tp[0], w + tp[1], w + tp[2],
                             w + tp[3], w + tp[4]);
            const uint8_t *ma = mask + tp[0], *mb = mask + tp[1],
                          *mc = mask + tp[2], *md1 = mask + tp[3],
                          *me = mask + tp[4];
            size_t i = 0;
            for (; i + 32 <= len; i += 32) {
                __m256i v0 = _mm256_xor_si256(
                    _mm256_loadu_si256((const __m256i *)(ma + i)),
                    _mm256_loadu_si256((const __m256i *)(mb + i)));
                __m256i v1 = _mm256_xor_si256(
                    _mm256_loadu_si256((const __m256i *)(mc + i)),
                    _mm256_loadu_si256((const __m256i *)(md1 + i)));
                __m256i v2 = _mm256_loadu_si256((const __m256i *)(me + i));
                _mm256_storeu_si256(
                    (__m256i *)(md + i),
                    _mm256_xor_si256(_mm256_xor_si256(v0, v1), v2));
            }
            for (; i < len; i++)
                md[i] = (uint8_t)(ma[i] ^ mb[i] ^ mc[i] ^ md1[i] ^ me[i]);
        } else {
            xor2_eval_avx2(len, dst, w + tp[0], w + tp[1], md,
                           mask + tp[0], mask + tp[1]);
            for (uint32_t p = 2; p < ar; p++)
                xor2_eval_avx2(len, dst, dst, w + tp[p], md, md,
                               mask + tp[p]);
        }
    }
}

void gc_xor_const_avx2(size_t n, gc_block *dst, const gc_block *src,
                       gc_block c)
{
    __m128i c128 = _mm_loadu_si128((const __m128i *)&c);
    __m256i c256 = _mm256_broadcastsi128_si256(c128);
    size_t i = 0;
    for (; i + 2 <= n; i += 2)
        _mm256_storeu_si256(
            (__m256i *)(dst + i),
            _mm256_xor_si256(
                _mm256_loadu_si256((const __m256i *)(src + i)), c256));
    for (; i < n; i++)
        dst[i] = gc_bxor(src[i], c);
}

void gc_xor_byte1_avx2(size_t n, uint8_t *dst, const uint8_t *src)
{
    __m256i ones = _mm256_set1_epi8(1);
    size_t i = 0;
    for (; i + 32 <= n; i += 32)
        _mm256_storeu_si256(
            (__m256i *)(dst + i),
            _mm256_xor_si256(
                _mm256_loadu_si256((const __m256i *)(src + i)), ones));
    for (; i < n; i++)
        dst[i] = (uint8_t)(src[i] ^ 1);
}

void gc_run_gather_garble_avx2(const gc_block *restrict w,
                               const uint32_t *restrict code, size_t start,
                               size_t end, gc_block *restrict dst,
                               gc_block delta)
{
    const uint32_t smask = (UINT32_C(1) << 30) - 1;
    __m128i d128 = _mm_loadu_si128((const __m128i *)&delta);
    __m256i d256 = _mm256_broadcastsi128_si256(d128);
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
                for (; i + 2 <= len; i += 2)
                    _mm256_storeu_si256(
                        (__m256i *)(d + i),
                        _mm256_xor_si256(
                            _mm256_loadu_si256((const __m256i *)(src + i)),
                            d256));
                for (; i < len; i++)
                    d[i] = gc_bxor(src[i], delta);
            } else {
                for (; i + 2 <= len; i += 2)
                    _mm256_storeu_si256(
                        (__m256i *)(d + i),
                        _mm256_loadu_si256((const __m256i *)(src + i)));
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

void gc_run_gather_eval_avx2(const gc_block *restrict w,
                             const uint8_t *restrict mask,
                             const uint32_t *restrict code, size_t start,
                             size_t end, gc_block *restrict dst,
                             uint8_t *restrict ldst)
{
    const uint32_t smask = (UINT32_C(1) << 30) - 1;
    __m256i ones = _mm256_set1_epi8(1);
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
            for (; i + 2 <= len; i += 2)
                _mm256_storeu_si256(
                    (__m256i *)(d + i),
                    _mm256_loadu_si256((const __m256i *)(src + i)));
            for (; i < len; i++)
                d[i] = src[i];
            const uint8_t *ms = mask + base;
            uint8_t *md = ldst + pos;
            i = 0;
            if (has_flip) {
                for (; i + 32 <= len; i += 32)
                    _mm256_storeu_si256(
                        (__m256i *)(md + i),
                        _mm256_xor_si256(
                            _mm256_loadu_si256((const __m256i *)(ms + i)),
                            ones));
                for (; i < len; i++)
                    md[i] = (uint8_t)(ms[i] ^ 1);
            } else {
                for (; i + 32 <= len; i += 32)
                    _mm256_storeu_si256(
                        (__m256i *)(md + i),
                        _mm256_loadu_si256((const __m256i *)(ms + i)));
                for (; i < len; i++)
                    md[i] = ms[i];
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

static const uint64_t mxor_m256[4][4] = {
    {0, 0, 0, 0},
    {UINT64_MAX, UINT64_MAX, 0, 0},
    {0, 0, UINT64_MAX, UINT64_MAX},
    {UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX}};

static inline void mxor_garble_one_avx2(const gc_vec_mxor_op *mo,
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
    if (nb == 4 && (m0 & lm) == lm && (m1 & lm) == lm) {
        const gc_block *p2 = w + mo->base[2];
        const gc_block *p3 = w + mo->base[3];
        uint64_t m2 = mo->bmask[2], m3 = mo->bmask[3];
        for (; i + 2 <= n; i += 2) {
            __m256i v01 = _mm256_xor_si256(
                _mm256_loadu_si256((const __m256i *)(p0 + i)),
                _mm256_loadu_si256((const __m256i *)(p1 + i)));
            __m256i v2 = _mm256_and_si256(
                _mm256_loadu_si256((const __m256i *)(p2 + i)),
                _mm256_loadu_si256(
                    (const __m256i *)mxor_m256[(m2 >> i) & 3]));
            __m256i v3 = _mm256_and_si256(
                _mm256_loadu_si256((const __m256i *)(p3 + i)),
                _mm256_loadu_si256(
                    (const __m256i *)mxor_m256[(m3 >> i) & 3]));
            _mm256_storeu_si256(
                (__m256i *)(dst + i),
                _mm256_xor_si256(v01, _mm256_xor_si256(v2, v3)));
        }
    } else {
        for (; i + 2 <= n; i += 2) {
            __m256i acc = _mm256_setzero_si256();
            for (uint32_t p = 0; p < nb; p++) {
                __m256i vm = _mm256_loadu_si256(
                    (const __m256i *)mxor_m256[(mo->bmask[p] >> i) & 3]);
                __m256i v = _mm256_loadu_si256(
                    (const __m256i *)(w + mo->base[p] + i));
                acc = _mm256_xor_si256(acc, _mm256_and_si256(v, vm));
            }
            _mm256_storeu_si256((__m256i *)(dst + i), acc);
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

void gc_run_mxor_garble_avx2(size_t n_ops, const gc_vec_mxor_op *ops,
                             gc_block *w)
{
    for (size_t mv = 0; mv < n_ops; mv++)
        mxor_garble_one_avx2(&ops[mv], w);
}

void gc_run_mxor_eval_avx2(size_t n_ops, const gc_vec_mxor_op *ops,
                           gc_block *w, uint8_t *mask)
{
    for (size_t mv = 0; mv < n_ops; mv++) {
        const gc_vec_mxor_op *mo = &ops[mv];
        mxor_garble_one_avx2(mo, w);
        size_t n = mo->len;
        uint32_t nb = mo->nb;
        uint8_t *mdst = mask + mo->out_base;
        for (size_t i = 0; i < n; i++) {
            uint8_t acc = 0;
            for (uint32_t p = 0; p < nb; p++)
                acc ^= (uint8_t)(mask[mo->base[p] + i] &
                                 (uint8_t)(0u -
                                           (unsigned)((mo->bmask[p] >> i) &
                                                      1)));
            mdst[i] = acc;
        }
    }
}

static inline void xor2_masks_avx2(size_t n, uint8_t *md,
                                   const uint8_t *ma, const uint8_t *mb)
{
    size_t i = 0;
    for (; i + 32 <= n; i += 32)
        _mm256_storeu_si256(
            (__m256i *)(md + i),
            _mm256_xor_si256(
                _mm256_loadu_si256((const __m256i *)(ma + i)),
                _mm256_loadu_si256((const __m256i *)(mb + i))));
    for (; i < n; i++)
        md[i] = (uint8_t)(ma[i] ^ mb[i]);
}

void gc_run_vec_masks_avx2(size_t n_ops, const gc_vec_xor_op *ops,
                           const uint32_t *terms, uint8_t *mask)
{
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        uint8_t *md = mask + vo->out_base;
        size_t len = vo->len;
        uint32_t ar = vo->arity;
        if (ar == 2) {
            xor2_masks_avx2(len, md, mask + tp[0], mask + tp[1]);
        } else if (ar == 5) {
            const uint8_t *ma = mask + tp[0], *mb = mask + tp[1],
                          *mc = mask + tp[2], *md1 = mask + tp[3],
                          *me = mask + tp[4];
            size_t i = 0;
            for (; i + 32 <= len; i += 32) {
                __m256i v0 = _mm256_xor_si256(
                    _mm256_loadu_si256((const __m256i *)(ma + i)),
                    _mm256_loadu_si256((const __m256i *)(mb + i)));
                __m256i v1 = _mm256_xor_si256(
                    _mm256_loadu_si256((const __m256i *)(mc + i)),
                    _mm256_loadu_si256((const __m256i *)(md1 + i)));
                __m256i v2 = _mm256_loadu_si256((const __m256i *)(me + i));
                _mm256_storeu_si256(
                    (__m256i *)(md + i),
                    _mm256_xor_si256(_mm256_xor_si256(v0, v1), v2));
            }
            for (; i < len; i++)
                md[i] = (uint8_t)(ma[i] ^ mb[i] ^ mc[i] ^ md1[i] ^ me[i]);
        } else {
            xor2_masks_avx2(len, md, mask + tp[0], mask + tp[1]);
            for (uint32_t p = 2; p < ar; p++)
                xor2_masks_avx2(len, md, md, mask + tp[p]);
        }
    }
}

static inline __m256i expand32_mask_avx2(uint32_t w)
{
    __m256i v = _mm256_set1_epi32((int)w);
    const __m256i shuf =
        _mm256_setr_epi8(0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 2,
                         2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3);
    const __m256i bmask =
        _mm256_setr_epi8(1, 2, 4, 8, 16, 32, 64, (char)128, 1, 2, 4, 8, 16,
                         32, 64, (char)128, 1, 2, 4, 8, 16, 32, 64,
                         (char)128, 1, 2, 4, 8, 16, 32, 64, (char)128);
    __m256i b = _mm256_shuffle_epi8(v, shuf);
    return _mm256_cmpeq_epi8(_mm256_and_si256(b, bmask), bmask);
}

void gc_run_mxor_masks_avx2(size_t n_ops, const gc_vec_mxor_op *ops,
                            uint8_t *mask)
{
    for (size_t mv = 0; mv < n_ops; mv++) {
        const gc_vec_mxor_op *mo = &ops[mv];
        size_t n = mo->len;
        uint32_t nb = mo->nb;
        uint8_t *mdst = mask + mo->out_base;
        size_t i = 0;
        for (; i + 32 <= n; i += 32) {
            __m256i acc = _mm256_setzero_si256();
            for (uint32_t p = 0; p < nb; p++) {
                uint32_t m32 = (uint32_t)(mo->bmask[p] >> i);
                __m256i vm = expand32_mask_avx2(m32);
                __m256i v = _mm256_loadu_si256(
                    (const __m256i *)(mask + mo->base[p] + i));
                acc = _mm256_xor_si256(acc, _mm256_and_si256(v, vm));
            }
            _mm256_storeu_si256((__m256i *)(mdst + i), acc);
        }
        for (; i < n; i++) {
            uint8_t acc = 0;
            for (uint32_t p = 0; p < nb; p++)
                acc ^= (uint8_t)(mask[mo->base[p] + i] &
                                 (uint8_t)(0u -
                                           (unsigned)((mo->bmask[p] >> i) &
                                                      1)));
            mdst[i] = acc;
        }
    }
}

void gc_pack_bits_at_avx2(const uint8_t *bits, size_t n_bits, uint8_t *dst,
                          size_t bit_offset)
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
    for (; i + 32 <= n_bits; i += 32) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(bits + i));
        uint32_t w =
            (uint32_t)_mm256_movemask_epi8(_mm256_slli_epi16(v, 7));
        memcpy(dst + byte_off, &w, 4);
        byte_off += 4;
    }
    while (i + 8 <= n_bits) {
        uint8_t b = 0;
        for (unsigned k = 0; k < 8; k++)
            b |= (uint8_t)((bits[i + k] & 1U) << k);
        dst[byte_off++] = b;
        i += 8;
    }
    if (i < n_bits) {
        uint8_t b = 0;
        for (size_t k = 0; i + k < n_bits; k++)
            b |= (uint8_t)((bits[i + k] & 1U) << k);
        dst[byte_off] = b;
    }
}

void gc_unpack_bits_at_avx2(const uint8_t *src, size_t bit_offset,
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
    __m256i ones = _mm256_set1_epi8(1);
    for (; i + 32 <= n_bits; i += 32) {
        uint32_t w;
        memcpy(&w, src + byte_off, 4);
        _mm256_storeu_si256((__m256i *)(bits + i),
                            _mm256_and_si256(expand32_mask_avx2(w), ones));
        byte_off += 4;
    }
    while (i + 8 <= n_bits) {
        uint8_t cur = src[byte_off++];
        for (unsigned k = 0; k < 8; k++)
            bits[i + k] = (uint8_t)((cur >> k) & 1U);
        i += 8;
    }
    if (i < n_bits) {
        uint8_t cur = src[byte_off];
        for (size_t k = 0; i + k < n_bits; k++)
            bits[i + k] = (uint8_t)((cur >> k) & 1U);
    }
}

void gc_select_labels_bytes_avx2(size_t n, const gc_block *zero,
                                 const uint8_t *bits, gc_block delta,
                                 uint8_t *out_bytes)
{
    __m128i d128 = _mm_loadu_si128((const __m128i *)&delta);
    __m256i d256 = _mm256_broadcastsi128_si256(d128);
    size_t i = 0;
    for (; i + 2 <= n; i += 2) {
        unsigned m =
            (unsigned)(bits[i] & 1U) | ((unsigned)(bits[i + 1] & 1U) << 1);
        __m256i vm = _mm256_loadu_si256((const __m256i *)mxor_m256[m]);
        __m256i v = _mm256_loadu_si256((const __m256i *)(zero + i));
        _mm256_storeu_si256(
            (__m256i *)(out_bytes + 16U * i),
            _mm256_xor_si256(v, _mm256_and_si256(d256, vm)));
    }
    for (; i < n; i++) {
        gc_block lbl = gc_bxor(zero[i], gc_bselect(delta, bits[i]));
        memcpy(out_bytes + 16U * i, &lbl, 16U);
    }
}

void gc_select_labels_avx2(size_t n, const gc_block *zero,
                           const uint8_t *bits, gc_block delta,
                           gc_block *out)
{
    gc_select_labels_bytes_avx2(n, zero, bits, delta, (uint8_t *)out);
}

static void wrk_hash(const gc_wrk_ctx *ctx, size_t gate, gc_block a,
                     gc_block b, const gc_block *delta, gc_block h[8])
{
    V y[8], e[8];
    unsigned count = delta ? 8 : 4;
    unsigned slot = (unsigned)(4 * gate & 7);
    const gc_block *keys = ctx->hash.keys + 11 * (gate / 2);
    V k = KEY(keys);
    for (unsigned j = 0; j < 4; j++) {
        y[j] = map(j & 1 ? LOAD(&b) : LOAD(&a), slot + j);
        if (delta)
            y[j + 4] = XOR(y[j], map(LOAD(delta), slot + j));
    }
    for (unsigned j = 0; j < count; j++)
        e[j] = XOR(y[j], k);
    for (unsigned r = 1; r < 10; r++) {
        k = KEY(keys + r);
        for (unsigned j = 0; j < count; j++)
            e[j] = ROUND(e[j], k);
    }
    k = KEY(keys + 10);
    for (unsigned j = 0; j < count; j++)
        STORE(h + j, XOR(LAST(e[j], k), y[j]));
}
#define WRK_HASH wrk_hash
#define WRK_GARBLE gc_wrk_garble_avx2
#define WRK_EVALUATE gc_wrk_evaluate_avx2
#include "../wrk_impl.h"
