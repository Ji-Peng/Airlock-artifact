#include <immintrin.h>

#include "../internal.h"

#define EXPAND(R, C)                                 \
    do {                                             \
        __m128i t = _mm_aeskeygenassist_si128(k, C); \
        t = _mm_shuffle_epi32(t, 255);               \
        k = _mm_xor_si128(k, _mm_slli_si128(k, 4));  \
        k = _mm_xor_si128(k, _mm_slli_si128(k, 4));  \
        k = _mm_xor_si128(k, _mm_slli_si128(k, 4));  \
        k = _mm_xor_si128(k, t);                     \
        _mm_storeu_si128((__m128i *)(out + R), k);   \
    } while (0)
void gc_expand_x86(gc_block key, gc_block out[11])
{
    __m128i k = _mm_loadu_si128((const __m128i *)&key);
    _mm_storeu_si128((__m128i *)out, k);
    EXPAND(1, 1);
    EXPAND(2, 2);
    EXPAND(3, 4);
    EXPAND(4, 8);
    EXPAND(5, 16);
    EXPAND(6, 32);
    EXPAND(7, 64);
    EXPAND(8, 128);
    EXPAND(9, 27);
    EXPAND(10, 54);
}
/* Scalar hardware tail keeps short batches off the table-based oracle. */
static gc_block hash_one(const gc_ctx *ctx, gc_block x, size_t gid)
{
    gc_block y = gc_map(x, (unsigned)(gid & 7));
    const gc_block *rk = ctx->keys + 11 * (gid / 8);
    __m128i v = _mm_xor_si128(_mm_loadu_si128((const __m128i *)&y),
                              _mm_loadu_si128((const __m128i *)rk));
    for (unsigned r = 1; r < 10; r++)
        v = _mm_aesenc_si128(v,
                             _mm_loadu_si128((const __m128i *)(rk + r)));
    v = _mm_aesenclast_si128(v,
                             _mm_loadu_si128((const __m128i *)(rk + 10)));
    gc_block e;
    _mm_storeu_si128((__m128i *)&e, v);
    return gc_xor(e, y);
}
void gc_evaluate_aesni_tail(GC_EARGS)
{
    for (size_t i = 0; i < n; i++) {
        gc_block t = gc_xor(hash_one(ctx, a[i], 2 * (first + i)),
                            hash_one(ctx, b[i], 2 * (first + i) + 1));
        t = gc_xor(t, m.c[i]);
        t = gc_xor(t, gc_select(gc_xor(m.a[i], rows.g0[i]), la[i]));
        t = gc_xor(
            t, gc_select(gc_xor(gc_xor(m.b[i], rows.g1[i]), a[i]), lb[i]));
        out[i] = t;
        lg[i] = (uint8_t)(rows.bit[i] ^ ((t.lo >> ctx->mask_bit) & 1));
    }
}
/* Replicated RotWord columns make AESENCLAST perform SubWord. */
static inline __m128i key_round(__m128i k, int rcon)
{
    __m128i t =
        _mm_shuffle_epi8(k, _mm_setr_epi8(13, 14, 15, 12, 13, 14, 15, 12,
                                          13, 14, 15, 12, 13, 14, 15, 12));
    t = _mm_aesenclast_si128(t, _mm_set1_epi32(rcon));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 8));
    return _mm_xor_si128(k, t);
}
#define EXPAND_MANY(R, C)                                                \
    do {                                                                 \
        _Pragma("GCC unroll 8") for (unsigned j = 0; j < 8; j++)         \
        {                                                                \
            k[j] = key_round(k[j], C);                                   \
            _mm_storeu_si128((__m128i *)(out + 11 * (i + j) + R), k[j]); \
        }                                                                \
    } while (0)
void gc_expand_x86_many(gc_block seed, size_t n, gc_block *out)
{
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        __m128i k[8];
        for (unsigned j = 0; j < 8; j++) {
            gc_block key = seed;
            key.hi ^= i + j;
            k[j] = _mm_loadu_si128((const __m128i *)&key);
            _mm_storeu_si128((__m128i *)(out + 11 * (i + j)), k[j]);
        }
        EXPAND_MANY(1, 1);
        EXPAND_MANY(2, 2);
        EXPAND_MANY(3, 4);
        EXPAND_MANY(4, 8);
        EXPAND_MANY(5, 16);
        EXPAND_MANY(6, 32);
        EXPAND_MANY(7, 64);
        EXPAND_MANY(8, 128);
        EXPAND_MANY(9, 27);
        EXPAND_MANY(10, 54);
    }
    for (; i < n; i++) {
        gc_block key = seed;
        key.hi ^= i;
        gc_expand_x86(key, out + 11 * i);
    }
}

void gc_aes_ctr_xor_x86(gc_block key, gc_block nonce, uint8_t *dst,
                        const uint8_t *src, size_t len)
{
    gc_block rk_blk[11];
    __m128i rk[11];
    gc_expand_x86(key, rk_blk);
    for (unsigned r = 0; r < 11; r++)
        rk[r] = _mm_loadu_si128((const __m128i *)(rk_blk + r));

    uint64_t ctr = 0;
    size_t off = 0;
    while (off + 64 <= len) {
        __m128i b0 = _mm_set_epi64x((long long)nonce.hi,
                                    (long long)(nonce.lo + ctr));
        __m128i b1 = _mm_set_epi64x((long long)nonce.hi,
                                    (long long)(nonce.lo + ctr + 1));
        __m128i b2 = _mm_set_epi64x((long long)nonce.hi,
                                    (long long)(nonce.lo + ctr + 2));
        __m128i b3 = _mm_set_epi64x((long long)nonce.hi,
                                    (long long)(nonce.lo + ctr + 3));
        b0 = _mm_xor_si128(b0, rk[0]);
        b1 = _mm_xor_si128(b1, rk[0]);
        b2 = _mm_xor_si128(b2, rk[0]);
        b3 = _mm_xor_si128(b3, rk[0]);
        for (unsigned r = 1; r < 10; r++) {
            b0 = _mm_aesenc_si128(b0, rk[r]);
            b1 = _mm_aesenc_si128(b1, rk[r]);
            b2 = _mm_aesenc_si128(b2, rk[r]);
            b3 = _mm_aesenc_si128(b3, rk[r]);
        }
        b0 = _mm_aesenclast_si128(b0, rk[10]);
        b1 = _mm_aesenclast_si128(b1, rk[10]);
        b2 = _mm_aesenclast_si128(b2, rk[10]);
        b3 = _mm_aesenclast_si128(b3, rk[10]);
        _mm_storeu_si128(
            (__m128i *)(dst + off),
            _mm_xor_si128(b0,
                          _mm_loadu_si128((const __m128i *)(src + off))));
        _mm_storeu_si128(
            (__m128i *)(dst + off + 16),
            _mm_xor_si128(
                b1, _mm_loadu_si128((const __m128i *)(src + off + 16))));
        _mm_storeu_si128(
            (__m128i *)(dst + off + 32),
            _mm_xor_si128(
                b2, _mm_loadu_si128((const __m128i *)(src + off + 32))));
        _mm_storeu_si128(
            (__m128i *)(dst + off + 48),
            _mm_xor_si128(
                b3, _mm_loadu_si128((const __m128i *)(src + off + 48))));
        off += 64;
        ctr += 4;
    }
    while (off < len) {
        __m128i b = _mm_set_epi64x((long long)nonce.hi,
                                   (long long)(nonce.lo + ctr));
        b = _mm_xor_si128(b, rk[0]);
        for (unsigned r = 1; r < 10; r++)
            b = _mm_aesenc_si128(b, rk[r]);
        b = _mm_aesenclast_si128(b, rk[10]);
        uint8_t ks[16];
        _mm_storeu_si128((__m128i *)ks, b);
        size_t take = (len - off < 16) ? (len - off) : 16;
        for (size_t j = 0; j < take; j++)
            dst[off + j] = (uint8_t)(src[off + j] ^ ks[j]);
        off += take;
        ctr += 1;
    }
}
