#include <stdlib.h>
#ifdef GC_HAVE_X86
#    include <cpuid.h>
static int have_vaes(void)
{
    unsigned a, b, c, d;
    return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (c & (1u << 9));
}
#endif

#include "internal.h"
#ifdef GC_HAVE_NEON
#    include <asm/hwcap.h>
#    include <sys/auxv.h>
#endif
int gc_backend_available(gc_backend b)
{
    if (b == GC_AUTO || b == GC_REF)
        return 1;
#ifdef GC_HAVE_X86
    __builtin_cpu_init();
    if (b == GC_AVX2)
        return __builtin_cpu_supports("aes") &&
               __builtin_cpu_supports("avx2");
    if (b == GC_VAES512)
        return __builtin_cpu_supports("avx2") &&
               __builtin_cpu_supports("aes") && have_vaes() &&
               __builtin_cpu_supports("avx512f") &&
               __builtin_cpu_supports("avx512bw") &&
               __builtin_cpu_supports("avx512dq");
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON)
        return (getauxval(AT_HWCAP) & HWCAP_AES) != 0;
#endif
    return 0;
}
const char *gc_backend_name(gc_backend b)
{
    const char *names[] = {"auto", "ref", "aesni-avx2", "vaes-avx512",
                           "neon-aes"};
    return (unsigned)b < 5 ? names[b] : "invalid";
}
int gc_ctx_init(gc_ctx *ctx, gc_block seed, gc_block delta, size_t gates,
                gc_backend b)
{
    return gc_ctx_init_mask_bit(ctx, seed, delta, gates, b, 1);
}
gc_backend gc_resolve_backend(gc_backend b)
{
    if (b != GC_AUTO)
        return b;
    b = GC_REF;
    if (gc_backend_available(GC_NEON))
        b = GC_NEON;
    if (gc_backend_available(GC_AVX2))
        b = GC_AVX2;
    if (gc_backend_available(GC_VAES512))
        b = GC_VAES512;
    return b;
}
int gc_ctx_init_mask_bit(gc_ctx *ctx, gc_block seed, gc_block delta,
                         size_t gates, gc_backend b, unsigned bit)
{
    memset(ctx, 0, sizeof(*ctx));
    b = gc_resolve_backend(b);
    if (!gc_backend_available(b) || gates > SIZE_MAX / 176 * 4 - 4 ||
        (bit != 1 && bit != 2) || !(delta.lo & 1) ||
        !((delta.lo >> bit) & 1))
        return -1;
    size_t buckets = gates / 4 + (gates % 4 != 0);
    ctx->keys = malloc((buckets ? buckets : 1) * 11 * sizeof(gc_block));
    if (!ctx->keys)
        return -1;
    ctx->gates = gates;
    ctx->delta = delta;
    ctx->backend = b;
    ctx->mask_bit = bit;
    seed.lo ^= 2;
#ifdef GC_HAVE_X86
    if (b == GC_AVX2 || b == GC_VAES512)
        gc_expand_x86_many(seed, buckets, ctx->keys);
    else
#endif
#ifdef GC_HAVE_NEON
        if (b == GC_NEON)
        gc_expand_neon_many(seed, buckets, ctx->keys);
    else
#endif
        for (size_t i = 0; i < buckets; i++) {
            gc_block key = seed;
            key.hi ^= i;
            gc_aes_expand(key, ctx->keys + 11 * i);
        }
    return 0;
}
void gc_ctx_free(gc_ctx *ctx)
{
    free(ctx->keys);
    memset(ctx, 0, sizeof(*ctx));
}
void gc_garble(GC_GARGS)
{
#ifdef GC_HAVE_X86
    if (ctx->backend == GC_AVX2) {
        gc_garble_avx2(ctx, first, n, a, b, m, rows, out);
        return;
    }
    if (ctx->backend == GC_VAES512) {
        gc_garble_vaes512(ctx, first, n, a, b, m, rows, out);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (ctx->backend == GC_NEON) {
        gc_garble_neon(ctx, first, n, a, b, m, rows, out);
        return;
    }
#endif
    gc_garble_ref(ctx, first, n, a, b, m, rows, out);
}
void gc_evaluate(GC_EARGS)
{
#ifdef GC_HAVE_X86
    if (ctx->backend == GC_AVX2) {
        gc_evaluate_avx2(ctx, first, n, a, b, la, lb, m, rows, out, lg);
        return;
    }
    if (ctx->backend == GC_VAES512) {
        gc_evaluate_vaes512(ctx, first, n, a, b, la, lb, m, rows, out, lg);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (ctx->backend == GC_NEON) {
        gc_evaluate_neon(ctx, first, n, a, b, la, lb, m, rows, out, lg);
        return;
    }
#endif
    gc_evaluate_ref(ctx, first, n, a, b, la, lb, m, rows, out, lg);
}
void gc_xor_layer(gc_backend backend, size_t n, gc_block *out,
                  const gc_block *a, const gc_block *b)
{
#ifdef GC_HAVE_X86
    if (backend == GC_AVX2) {
        gc_xor_avx2(n, out, a, b);
        return;
    }
    if (backend == GC_VAES512) {
        gc_xor_vaes512(n, out, a, b);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (backend == GC_NEON) {
        gc_xor_neon(n, out, a, b);
        return;
    }
#endif
    for (size_t i = 0; i < n; i++)
        out[i] = gc_xor(a[i], b[i]);
}

void gc_aes_ctr_xor(gc_block key, gc_block nonce, uint8_t *dst,
                    const uint8_t *src, size_t len)
{
#ifdef GC_HAVE_X86
    if (gc_backend_available(GC_VAES512)) {
        gc_aes_ctr_xor_vaes512(key, nonce, dst, src, len);
        return;
    }
    if (gc_backend_available(GC_AVX2)) {
        gc_aes_ctr_xor_x86(key, nonce, dst, src, len);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (gc_backend_available(GC_NEON)) {
        gc_aes_ctr_xor_neon(key, nonce, dst, src, len);
        return;
    }
#endif
    gc_block rk[11];
    gc_aes_expand(key, rk);
    uint64_t ctr = 0;
    size_t off = 0;
    while (off < len) {
        gc_block in = {nonce.lo + ctr, nonce.hi};
        gc_block out = gc_aes_encrypt(in, rk);
        uint8_t ks[16];
        for (unsigned j = 0; j < 8; j++) {
            ks[j] = (uint8_t)((out.lo >> (8 * j)) & 0xFFU);
            ks[8 + j] = (uint8_t)((out.hi >> (8 * j)) & 0xFFU);
        }
        size_t take = (len - off < 16) ? (len - off) : 16;
        for (size_t j = 0; j < take; j++)
            dst[off + j] = (uint8_t)(src[off + j] ^ ks[j]);
        off += take;
        ctr++;
    }
}

void gc_pack_bits_at(gc_backend backend, const uint8_t *bits,
                     size_t n_bits, uint8_t *dst, size_t bit_offset)
{
    if (!n_bits)
        return;
    backend = gc_resolve_backend(backend);
#ifdef GC_HAVE_X86
    if (backend == GC_VAES512) {
        gc_pack_bits_at_vaes512(bits, n_bits, dst, bit_offset);
        return;
    }
    if (backend == GC_AVX2) {
        gc_pack_bits_at_avx2(bits, n_bits, dst, bit_offset);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (backend == GC_NEON) {
        gc_pack_bits_at_neon(bits, n_bits, dst, bit_offset);
        return;
    }
#endif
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

void gc_unpack_bits_at(gc_backend backend, const uint8_t *src,
                       size_t bit_offset, size_t n_bits, uint8_t *bits)
{
    if (!n_bits)
        return;
    backend = gc_resolve_backend(backend);
#ifdef GC_HAVE_X86
    if (backend == GC_VAES512) {
        gc_unpack_bits_at_vaes512(src, bit_offset, n_bits, bits);
        return;
    }
    if (backend == GC_AVX2) {
        gc_unpack_bits_at_avx2(src, bit_offset, n_bits, bits);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (backend == GC_NEON) {
        gc_unpack_bits_at_neon(src, bit_offset, n_bits, bits);
        return;
    }
#endif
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

void gc_select_labels(gc_backend backend, size_t n, const gc_block *zero,
                      const uint8_t *bits, gc_block delta, gc_block *out)
{
    if (!n)
        return;
    backend = gc_resolve_backend(backend);
#ifdef GC_HAVE_X86
    if (backend == GC_VAES512) {
        gc_select_labels_vaes512(n, zero, bits, delta, out);
        return;
    }
    if (backend == GC_AVX2) {
        gc_select_labels_avx2(n, zero, bits, delta, out);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (backend == GC_NEON) {
        gc_select_labels_neon(n, zero, bits, delta, out);
        return;
    }
#endif
    for (size_t i = 0; i < n; i++)
        out[i] = gc_bxor(zero[i], gc_bselect(delta, bits[i]));
}

void gc_select_labels_bytes(gc_backend backend, size_t n,
                            const gc_block *zero, const uint8_t *bits,
                            gc_block delta, uint8_t *out_bytes)
{
    if (!n)
        return;
    backend = gc_resolve_backend(backend);
#ifdef GC_HAVE_X86
    if (backend == GC_VAES512) {
        gc_select_labels_bytes_vaes512(n, zero, bits, delta, out_bytes);
        return;
    }
    if (backend == GC_AVX2) {
        gc_select_labels_bytes_avx2(n, zero, bits, delta, out_bytes);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (backend == GC_NEON) {
        gc_select_labels_bytes_neon(n, zero, bits, delta, out_bytes);
        return;
    }
#endif
    for (size_t i = 0; i < n; i++) {
        gc_block lbl = gc_bxor(zero[i], gc_bselect(delta, bits[i]));
        uint8_t *dst = out_bytes + 16U * i;
        for (unsigned j = 0; j < 8; j++) {
            dst[j] = (uint8_t)((lbl.lo >> (8U * j)) & 0xFFU);
            dst[8U + j] = (uint8_t)((lbl.hi >> (8U * j)) & 0xFFU);
        }
    }
}

static unsigned block_popcount(gc_block x)
{
    unsigned n = 0;
    for (; x.lo; x.lo &= x.lo - 1)
        ++n;
    for (; x.hi; x.hi &= x.hi - 1)
        ++n;
    return n;
}
gc_block gc_wrk_default_window(unsigned rho)
{
    if (rho < 1 || rho > 125)
        return (gc_block){0, 0};
    unsigned bits = rho + 3;
    gc_block w = {bits >= 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1,
                  bits == 128  ? UINT64_MAX
                  : bits <= 64 ? 0
                               : (UINT64_C(1) << (bits - 64)) - 1};
    w.lo &= ~UINT64_C(6);
    return w;
}
int gc_wrk_ctx_set_window(gc_wrk_ctx *ctx, gc_block window, unsigned rho,
                          gc_block public_bits)
{
    gc_block secret = {window.lo & ~public_bits.lo,
                       window.hi & ~public_bits.hi};
    if (!ctx || !ctx->hash.keys || rho < 1 || rho > 126 ||
        !(window.lo & 1) || !(public_bits.lo & 1) ||
        block_popcount(secret) < rho)
        return -1;
    ctx->window = window;
    ctx->rho = rho;
    return 0;
}
int gc_wrk_ctx_init(gc_wrk_ctx *ctx, gc_block seed, size_t gates,
                    unsigned rho, gc_backend backend)
{
    if (!ctx)
        return -1;
    memset(ctx, 0, sizeof(*ctx));
    if (rho < 1 || rho > 125 || gates > SIZE_MAX / 2)
        return -1;
    if (gc_ctx_init(&ctx->hash, seed, (gc_block){3, 0}, 2 * gates,
                    backend))
        return -1;
    ctx->gates = gates;
    return gc_wrk_ctx_set_window(ctx, gc_wrk_default_window(rho), rho,
                                 (gc_block){7, 0});
}
void gc_wrk_ctx_free(gc_wrk_ctx *ctx)
{
    gc_ctx_free(&ctx->hash);
    memset(ctx, 0, sizeof(*ctx));
}
void gc_wrk_garble(GC_WGARGS)
{
#ifdef GC_HAVE_X86
    if (ctx->hash.backend == GC_AVX2) {
        gc_wrk_garble_avx2(ctx, delta2, first, n, a, b, m, macs, rows,
                           out);
        return;
    }
    if (ctx->hash.backend == GC_VAES512) {
        gc_wrk_garble_vaes512(ctx, delta2, first, n, a, b, m, macs, rows,
                              out);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (ctx->hash.backend == GC_NEON) {
        gc_wrk_garble_neon(ctx, delta2, first, n, a, b, m, macs, rows,
                           out);
        return;
    }
#endif
    gc_wrk_garble_ref(ctx, delta2, first, n, a, b, m, macs, rows, out);
}
size_t gc_wrk_evaluate(GC_WEARGS)
{
#ifdef GC_HAVE_X86
    if (ctx->hash.backend == GC_AVX2)
        return gc_wrk_evaluate_avx2(ctx, delta1, first, n, a, b, la, lb, m,
                                    auth, rows, out, lg);
    if (ctx->hash.backend == GC_VAES512)
        return gc_wrk_evaluate_vaes512(ctx, delta1, first, n, a, b, la, lb,
                                       m, auth, rows, out, lg);
#endif
#ifdef GC_HAVE_NEON
    if (ctx->hash.backend == GC_NEON)
        return gc_wrk_evaluate_neon(ctx, delta1, first, n, a, b, la, lb, m,
                                    auth, rows, out, lg);
#endif
    return gc_wrk_evaluate_ref(ctx, delta1, first, n, a, b, la, lb, m,
                               auth, rows, out, lg);
}
