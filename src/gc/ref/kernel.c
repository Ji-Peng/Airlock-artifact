#include "../internal.h"
gc_block gc_xor(gc_block a, gc_block b)
{
    return (gc_block){a.lo ^ b.lo, a.hi ^ b.hi};
}
gc_block gc_select(gc_block a, unsigned bit)
{
    uint64_t m = 0 - (uint64_t)(bit & 1);
    return (gc_block){a.lo & m, a.hi & m};
}
int gc_equal(gc_block a, gc_block b)
{
    return ((a.lo ^ b.lo) | (a.hi ^ b.hi)) == 0;
}
gc_block gc_map(gc_block x, unsigned slot)
{
    uint32_t w[4] = {(uint32_t)x.lo, (uint32_t)(x.lo >> 32),
                     (uint32_t)x.hi, (uint32_t)(x.hi >> 32)},
             v[4] = {0};
    for (unsigned r = 0; r < 4; r++)
        for (unsigned k = 0; k < 4; k++)
            v[r] ^=
                w[k] & (0u - (unsigned)((gc_maps[slot & 7][r] >> k) & 1));
    return (gc_block){(uint64_t)v[0] | ((uint64_t)v[1] << 32),
                      (uint64_t)v[2] | ((uint64_t)v[3] << 32)};
}
gc_block gc_hash(const gc_ctx *ctx, gc_block in, uint64_t gid)
{
    gc_block y = gc_map(in, (unsigned)(gid & 7));
    return gc_xor(y, gc_aes_encrypt(y, ctx->keys + 11 * (gid >> 3)));
}
void gc_garble_ref(GC_GARGS)
{
    for (size_t i = 0; i < n; i++) {
        uint64_t gid = 2 * (first + i);
        gc_block ha = gc_hash(ctx, a[i], gid),
                 hb = gc_hash(ctx, b[i], gid + 1);
        rows.g0[i] =
            gc_xor(gc_xor(ha, gc_hash(ctx, gc_xor(a[i], ctx->delta), gid)),
                   m.b[i]);
        rows.g1[i] = gc_xor(
            gc_xor(hb, gc_hash(ctx, gc_xor(b[i], ctx->delta), gid + 1)),
            gc_xor(a[i], m.a[i]));
        out[i] = gc_xor(gc_xor(ha, hb), m.c[i]);
        rows.bit[i] = (uint8_t)((out[i].lo >> ctx->mask_bit) & 1);
    }
}
void gc_evaluate_ref(GC_EARGS)
{
    for (size_t i = 0; i < n; i++) {
        gc_block t = gc_xor(gc_hash(ctx, a[i], 2 * (first + i)),
                            gc_hash(ctx, b[i], 2 * (first + i) + 1));
        t = gc_xor(t, m.c[i]);
        t = gc_xor(t, gc_select(gc_xor(m.a[i], rows.g0[i]), la[i]));
        t = gc_xor(
            t, gc_select(gc_xor(gc_xor(m.b[i], rows.g1[i]), a[i]), lb[i]));
        out[i] = t;
        lg[i] = (uint8_t)(rows.bit[i] ^ ((t.lo >> ctx->mask_bit) & 1));
    }
}
gc_block gc_witness(gc_block delta, gc_block s0, gc_block s1, gc_block s2,
                    unsigned la, unsigned lb, unsigned lg)
{
    return gc_xor(gc_xor(s0, gc_select(delta, (la & lb) ^ lg)),
                  gc_xor(gc_select(s1, la), gc_select(s2, lb)));
}
int gc_label_check(gc_block zero, gc_block active, unsigned masked,
                   gc_block delta)
{
    return gc_equal(active, gc_xor(zero, gc_select(delta, masked)));
}

static void wrk_hash(const gc_wrk_ctx *ctx, size_t gate, gc_block a,
                     gc_block b, const gc_block *delta, gc_block h[8])
{
    for (unsigned j = 0; j < 4; j++) {
        gc_block x = j & 1 ? b : a;
        h[j] = gc_hash(&ctx->hash, x, 4 * gate + j);
        if (delta)
            h[j + 4] =
                gc_hash(&ctx->hash, gc_bxor(x, *delta), 4 * gate + j);
    }
}
#define WRK_HASH wrk_hash
#define WRK_GARBLE gc_wrk_garble_ref
#define WRK_EVALUATE gc_wrk_evaluate_ref
#include "../wrk_impl.h"
