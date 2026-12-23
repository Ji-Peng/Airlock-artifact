#include <stdlib.h>

#include "../internal.h"
static const unsigned rho[25] = {0,  1, 62, 28, 27, 36, 44, 6,  55,
                                 20, 3, 10, 43, 25, 39, 41, 45, 15,
                                 21, 8, 18, 2,  61, 56, 14};
static const uint64_t rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static uint64_t rol(uint64_t x, unsigned n)
{
    return n ? (x << n) | (x >> (64 - n)) : x;
}
void gc_keccak_plain(uint64_t s[25])
{
    for (unsigned r = 0; r < 24; r++) {
        uint64_t c[5], d[5], b[25];
        for (unsigned x = 0; x < 5; x++)
            c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        for (unsigned x = 0; x < 5; x++)
            d[x] = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1);
        for (unsigned y = 0; y < 5; y++)
            for (unsigned x = 0; x < 5; x++) {
                unsigned l = x + 5 * y;
                b[y + 5 * ((2 * x + 3 * y) % 5)] =
                    rol(s[l] ^ d[x], rho[l]);
            }
        for (unsigned y = 0; y < 5; y++)
            for (unsigned x = 0; x < 5; x++)
                s[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) &
                                               b[(x + 2) % 5 + 5 * y]);
        s[0] ^= rc[r];
    }
}
/* Theta is lane-contiguous; rho and pi are copies, requiring no hashing.
 */
static void linear(const gc_ctx *ctx, size_t instances, gc_block *s,
                   gc_block *b, uint8_t *mask, uint8_t *bm)
{
    for (size_t k = 0; k < instances; k++) {
        gc_block c[320], d[320];
        uint8_t cm[320] = {0}, dm[320] = {0};
        size_t base = 1600 * k;
        for (unsigned x = 0; x < 5; x++) {
            memcpy(c + 64 * x, s + base + 64 * x, 64 * sizeof(gc_block));
            if (mask)
                memcpy(cm + 64 * x, mask + base + 64 * x, 64);
            for (unsigned y = 1; y < 5; y++) {
                gc_xor_layer(ctx->backend, 64, c + 64 * x, c + 64 * x,
                             s + base + 64 * (x + 5 * y));
                if (mask)
                    for (unsigned z = 0; z < 64; z++)
                        cm[64 * x + z] ^=
                            mask[base + 64 * (x + 5 * y) + z];
            }
        }
        for (unsigned x = 0; x < 5; x++) {
            unsigned prev = 64 * ((x + 4) % 5), next = 64 * ((x + 1) % 5);
            d[64 * x] = gc_bxor(c[prev], c[next + 63]);
            gc_xor_layer(ctx->backend, 63, d + 64 * x + 1, c + prev + 1,
                         c + next);
            if (mask) {
                dm[64 * x] = cm[prev] ^ cm[next + 63];
                for (unsigned z = 1; z < 64; z++)
                    dm[64 * x + z] = cm[prev + z] ^ cm[next + z - 1];
            }
        }
        for (unsigned y = 0; y < 5; y++)
            for (unsigned x = 0; x < 5; x++) {
                unsigned l = x + 5 * y,
                         dest = y + 5 * ((2 * x + 3 * y) % 5),
                         shift = rho[l], tail = 64 - shift;
                gc_block *src = s + base + 64 * l,
                         *dst = b + base + 64 * dest;
                gc_xor_layer(ctx->backend, 64, src, src, d + 64 * x);
                memcpy(dst + shift, src, tail * sizeof(gc_block));
                memcpy(dst, src + tail, shift * sizeof(gc_block));
                if (mask) {
                    uint8_t *sm = mask + base + 64 * l,
                            *bm_dst = bm + base + 64 * dest;
                    for (unsigned z = 0; z < 64; z++)
                        sm[z] ^= dm[64 * x + z];
                    memcpy(bm_dst + shift, sm, tail);
                    memcpy(bm_dst, sm + tail, shift);
                }
            }
    }
}
typedef struct {
    const gc_wrk_ctx *ctx;
    gc_block delta;
    gc_material macs;
    gc_wrk_auth auth;
    gc_wrk_rows rows;
    size_t *failure;
} wrk_walk;
static int permutation(const gc_ctx *ctx, size_t instances, gc_material m,
                       gc_rows rows, gc_block *s, uint8_t *mask,
                       const wrk_walk *wrk)
{
    if (instances > SIZE_MAX / (1600 * 24) ||
        (wrk ? wrk->ctx->gates : ctx->gates) < instances * 1600 * 24)
        return -1;
    size_t n = instances * 1600;
    if (!n)
        return 0;
    if (n > SIZE_MAX / (4 * sizeof(gc_block)))
        return -1;
    gc_block *work = malloc(4 * n * sizeof(gc_block));
    uint8_t *bits = mask ? malloc(4 * n) : NULL;
    if (!work || (mask && !bits)) {
        free(work);
        free(bits);
        return -1;
    }
    gc_block *b = work, *a = work + n, *bb = work + 2 * n,
             *o = work + 3 * n;
    for (unsigned r = 0; r < 24; r++) {
        linear(ctx, instances, s, b, mask, bits);
        for (size_t k = 0; k < instances; k++)
            for (unsigned y = 0; y < 5; y++)
                for (unsigned x = 0; x < 5; x++)
                    for (unsigned z = 0; z < 64; z++) {
                        size_t j = k * 1600 + 64 * (x + 5 * y) + z,
                               j1 = k * 1600 + 64 * ((x + 1) % 5 + 5 * y) +
                                    z,
                               j2 = k * 1600 + 64 * ((x + 2) % 5 + 5 * y) +
                                    z;
                        a[j] = mask ? b[j1] : gc_bxor(b[j1], ctx->delta);
                        bb[j] = b[j2];
                        if (mask) {
                            bits[n + j] = bits[j1] ^ 1;
                            bits[2 * n + j] = bits[j2];
                        }
                    }
        size_t off = r * n;
        gc_material mm = {m.a + off, m.b + off, m.c + off};
        if (wrk) {
            gc_wrk_rows rr = {wrk->rows.g0 + off, wrk->rows.g1 + off,
                              wrk->rows.t0 + off, wrk->rows.t1 + off,
                              wrk->rows.t2 + off};
            if (mask) {
                gc_wrk_auth auth = {
                    {wrk->auth.keys.a + off, wrk->auth.keys.b + off,
                     wrk->auth.keys.c + off},
                    wrk->auth.bits + off};
                size_t failure = gc_wrk_evaluate(
                    wrk->ctx, wrk->delta, off, n, a, bb, bits + n,
                    bits + 2 * n, mm, auth, rr, o, bits + 3 * n);
                if (failure != SIZE_MAX) {
                    *wrk->failure = failure;
                    free(work);
                    free(bits);
                    return 1;
                }
            } else {
                gc_material macs = {wrk->macs.a + off, wrk->macs.b + off,
                                    wrk->macs.c + off};
                gc_wrk_garble(wrk->ctx, wrk->delta, off, n, a, bb, mm,
                              macs, rr, o);
            }
        } else {
            gc_rows rr = {rows.g0 + off, rows.g1 + off, rows.bit + off};
            if (mask)
                gc_evaluate(ctx, off, n, a, bb, bits + n, bits + 2 * n, mm,
                            rr, o, bits + 3 * n);
            else
                gc_garble(ctx, off, n, a, bb, mm, rr, o);
        }
        gc_xor_layer(ctx->backend, n, s, b, o);
        if (mask)
            for (size_t j = 0; j < n; j++)
                mask[j] = bits[j] ^ bits[3 * n + j];
        for (size_t k = 0; k < instances; k++)
            for (unsigned z = 0; z < 64; z++)
                if ((rc[r] >> z) & 1) {
                    size_t j = k * 1600 + z;
                    if (mask)
                        mask[j] ^= 1;
                    else
                        s[j] = gc_bxor(s[j], ctx->delta);
                }
    }
    free(work);
    free(bits);
    return 0;
}
int gc_keccak_garble(const gc_ctx *ctx, size_t instances, gc_material m,
                     gc_rows rows, gc_block *s)
{
    return permutation(ctx, instances, m, rows, s, NULL, NULL);
}
int gc_keccak_evaluate(const gc_ctx *ctx, size_t instances, gc_material m,
                       gc_rows rows, gc_block *s, uint8_t *mask)
{
    if (!mask)
        return -1;
    return permutation(ctx, instances, m, rows, s, mask, NULL);
}

int gc_keccak_wrk_garble(const gc_wrk_ctx *ctx, gc_block delta2,
                         size_t instances, gc_material m, gc_material macs,
                         gc_wrk_rows rows, gc_block *s)
{
    gc_ctx hash = ctx->hash;
    hash.delta = delta2;
    wrk_walk wrk = {
        .ctx = ctx, .delta = delta2, .macs = macs, .rows = rows};
    return permutation(&hash, instances, m, (gc_rows){0}, s, NULL, &wrk);
}
int gc_keccak_wrk_evaluate(const gc_wrk_ctx *ctx, gc_block delta1,
                           size_t instances, gc_material m,
                           gc_wrk_auth auth, gc_wrk_rows rows, gc_block *s,
                           uint8_t *mask, size_t *failure)
{
    if (!mask || !failure)
        return -1;
    *failure = SIZE_MAX;
    wrk_walk wrk = {.ctx = ctx,
                    .delta = delta1,
                    .auth = auth,
                    .rows = rows,
                    .failure = failure};
    return permutation(&ctx->hash, instances, m, (gc_rows){0}, s, mask,
                       &wrk);
}
