#ifdef GC_HAVE_NEON_SHA3
#    include <asm/hwcap.h>
#    include <sys/auxv.h>
#endif

#define NEON_FN(name) name##_base
#define NEON_LINKAGE static
#include "aes_impl.h"
#include "vec_impl.h"
#undef NEON_FN
#undef NEON_LINKAGE

#ifdef GC_HAVE_NEON_SHA3
static int gc_neon_have_sha3(void)
{
    static int cached = -1;
    int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (v < 0) {
#    ifdef HWCAP_SHA3
        v = (getauxval(AT_HWCAP) & HWCAP_SHA3) != 0;
#    else
        v = 0;
#    endif
        __atomic_store_n(&cached, v, __ATOMIC_RELAXED);
    }
    return v;
}
#endif

void gc_expand_neon(gc_block key, gc_block out[11])
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_expand_neon_sha3(key, out);
        return;
    }
#endif
    gc_expand_neon_base(key, out);
}

void gc_expand_neon_many(gc_block seed, size_t n, gc_block *out)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_expand_neon_many_sha3(seed, n, out);
        return;
    }
#endif
    gc_expand_neon_many_base(seed, n, out);
}

void gc_aes_ctr_xor_neon(gc_block key, gc_block nonce, uint8_t *dst,
                         const uint8_t *src, size_t len)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_aes_ctr_xor_neon_sha3(key, nonce, dst, src, len);
        return;
    }
#endif
    gc_aes_ctr_xor_neon_base(key, nonce, dst, src, len);
}

void gc_garble_neon(GC_GARGS)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_garble_neon_sha3(ctx, first, n, a, b, m, rows, out);
        return;
    }
#endif
    gc_garble_neon_base(ctx, first, n, a, b, m, rows, out);
}

void gc_evaluate_neon(GC_EARGS)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_evaluate_neon_sha3(ctx, first, n, a, b, la, lb, m, rows, out,
                              lg);
        return;
    }
#endif
    gc_evaluate_neon_base(ctx, first, n, a, b, la, lb, m, rows, out, lg);
}

void gc_wrk_garble_neon(GC_WGARGS)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_wrk_garble_neon_sha3(ctx, delta2, first, n, a, b, m, macs, rows,
                                out);
        return;
    }
#endif
    gc_wrk_garble_neon_base(ctx, delta2, first, n, a, b, m, macs, rows,
                            out);
}

size_t gc_wrk_evaluate_neon(GC_WEARGS)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3())
        return gc_wrk_evaluate_neon_sha3(ctx, delta1, first, n, a, b, la,
                                         lb, m, auth, rows, out, lg);
#endif
    return gc_wrk_evaluate_neon_base(ctx, delta1, first, n, a, b, la, lb,
                                     m, auth, rows, out, lg);
}

void gc_run_vec_garble_neon(size_t n_ops, const gc_vec_xor_op *ops,
                            const uint32_t *terms, gc_block *w)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_run_vec_garble_neon_sha3(n_ops, ops, terms, w);
        return;
    }
#endif
    gc_run_vec_garble_neon_base(n_ops, ops, terms, w);
}

void gc_run_vec_eval_neon(size_t n_ops, const gc_vec_xor_op *ops,
                          const uint32_t *terms, gc_block *w,
                          uint8_t *mask)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_run_vec_eval_neon_sha3(n_ops, ops, terms, w, mask);
        return;
    }
#endif
    gc_run_vec_eval_neon_base(n_ops, ops, terms, w, mask);
}

void gc_run_mxor_garble_neon(size_t n_ops, const gc_vec_mxor_op *ops,
                             gc_block *w)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_run_mxor_garble_neon_sha3(n_ops, ops, w);
        return;
    }
#endif
    gc_run_mxor_garble_neon_base(n_ops, ops, w);
}

void gc_run_mxor_eval_neon(size_t n_ops, const gc_vec_mxor_op *ops,
                           gc_block *w, uint8_t *mask)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_run_mxor_eval_neon_sha3(n_ops, ops, w, mask);
        return;
    }
#endif
    gc_run_mxor_eval_neon_base(n_ops, ops, w, mask);
}

void gc_run_vec_masks_neon(size_t n_ops, const gc_vec_xor_op *ops,
                           const uint32_t *terms, uint8_t *mask)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_run_vec_masks_neon_sha3(n_ops, ops, terms, mask);
        return;
    }
#endif
    gc_run_vec_masks_neon_base(n_ops, ops, terms, mask);
}

void gc_run_mxor_masks_neon(size_t n_ops, const gc_vec_mxor_op *ops,
                            uint8_t *mask)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_run_mxor_masks_neon_sha3(n_ops, ops, mask);
        return;
    }
#endif
    gc_run_mxor_masks_neon_base(n_ops, ops, mask);
}

void gc_run_xor_buckets_garble_neon(
    gc_block *w, const gc_xor2_op *x2, size_t n2, const gc_xor3_op *x3,
    size_t n3, const gc_xor4_op *x4, size_t n4, const gc_xor5_op *x5,
    size_t n5, const gc_xor6_op *x6, size_t n6, const gc_xor7_op *x7,
    size_t n7, const gc_xor8_op *x8, size_t n8, const uint32_t *xp,
    const uint32_t *xpe)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_run_xor_buckets_garble_neon_sha3(w, x2, n2, x3, n3, x4, n4, x5,
                                            n5, x6, n6, x7, n7, x8, n8, xp,
                                            xpe);
        return;
    }
#endif
    gc_run_xor_buckets_garble_neon_base(w, x2, n2, x3, n3, x4, n4, x5, n5,
                                        x6, n6, x7, n7, x8, n8, xp, xpe);
}

void gc_run_xor_buckets_eval_neon(
    gc_block *w, uint8_t *mask, const gc_xor2_op *x2, size_t n2,
    const gc_xor3_op *x3, size_t n3, const gc_xor4_op *x4, size_t n4,
    const gc_xor5_op *x5, size_t n5, const gc_xor6_op *x6, size_t n6,
    const gc_xor7_op *x7, size_t n7, const gc_xor8_op *x8, size_t n8,
    const uint32_t *xp, const uint32_t *xpe)
{
#ifdef GC_HAVE_NEON_SHA3
    if (gc_neon_have_sha3()) {
        gc_run_xor_buckets_eval_neon_sha3(w, mask, x2, n2, x3, n3, x4, n4,
                                          x5, n5, x6, n6, x7, n7, x8, n8,
                                          xp, xpe);
        return;
    }
#endif
    gc_run_xor_buckets_eval_neon_base(w, mask, x2, n2, x3, n3, x4, n4, x5,
                                      n5, x6, n6, x7, n7, x8, n8, xp, xpe);
}

void gc_xor_neon(size_t n, gc_block *out, const gc_block *a,
                 const gc_block *b)
{
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        V x0 = veorq_u8(vld1q_u8((const uint8_t *)(a + i + 0)),
                        vld1q_u8((const uint8_t *)(b + i + 0)));
        V x1 = veorq_u8(vld1q_u8((const uint8_t *)(a + i + 1)),
                        vld1q_u8((const uint8_t *)(b + i + 1)));
        V x2 = veorq_u8(vld1q_u8((const uint8_t *)(a + i + 2)),
                        vld1q_u8((const uint8_t *)(b + i + 2)));
        V x3 = veorq_u8(vld1q_u8((const uint8_t *)(a + i + 3)),
                        vld1q_u8((const uint8_t *)(b + i + 3)));
        vst1q_u8((uint8_t *)(out + i + 0), x0);
        vst1q_u8((uint8_t *)(out + i + 1), x1);
        vst1q_u8((uint8_t *)(out + i + 2), x2);
        vst1q_u8((uint8_t *)(out + i + 3), x3);
    }
    for (; i < n; i++)
        vst1q_u8((uint8_t *)(out + i),
                 veorq_u8(vld1q_u8((const uint8_t *)(a + i)),
                          vld1q_u8((const uint8_t *)(b + i))));
}

void gc_xor_const_neon(size_t n, gc_block *dst, const gc_block *src,
                       gc_block c)
{
    V vc = neon_block_to_v(c);
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        V x0 = veorq_u8(vld1q_u8((const uint8_t *)(src + i + 0)), vc);
        V x1 = veorq_u8(vld1q_u8((const uint8_t *)(src + i + 1)), vc);
        V x2 = veorq_u8(vld1q_u8((const uint8_t *)(src + i + 2)), vc);
        V x3 = veorq_u8(vld1q_u8((const uint8_t *)(src + i + 3)), vc);
        vst1q_u8((uint8_t *)(dst + i + 0), x0);
        vst1q_u8((uint8_t *)(dst + i + 1), x1);
        vst1q_u8((uint8_t *)(dst + i + 2), x2);
        vst1q_u8((uint8_t *)(dst + i + 3), x3);
    }
    for (; i < n; i++)
        vst1q_u8((uint8_t *)(dst + i),
                 veorq_u8(vld1q_u8((const uint8_t *)(src + i)), vc));
}

void gc_xor_byte1_neon(size_t n, uint8_t *dst, const uint8_t *src)
{
    V ones = vdupq_n_u8(1);
    size_t i = 0;
    for (; i + 64 <= n; i += 64) {
        V x0 = veorq_u8(vld1q_u8(src + i + 0), ones);
        V x1 = veorq_u8(vld1q_u8(src + i + 16), ones);
        V x2 = veorq_u8(vld1q_u8(src + i + 32), ones);
        V x3 = veorq_u8(vld1q_u8(src + i + 48), ones);
        vst1q_u8(dst + i + 0, x0);
        vst1q_u8(dst + i + 16, x1);
        vst1q_u8(dst + i + 32, x2);
        vst1q_u8(dst + i + 48, x3);
    }
    for (; i + 16 <= n; i += 16)
        vst1q_u8(dst + i, veorq_u8(vld1q_u8(src + i), ones));
    if (i + 8 <= n) {
        vst1_u8(dst + i, veor_u8(vld1_u8(src + i), vdup_n_u8(1)));
        i += 8;
    }
    for (; i < n; i++)
        dst[i] = (uint8_t)(src[i] ^ 1);
}

void gc_run_gather_garble_neon(const gc_block *restrict w,
                               const uint32_t *restrict code, size_t start,
                               size_t end, gc_block *restrict dst,
                               gc_block delta)
{
    const uint32_t smask = (UINT32_C(1) << 30) - 1;
    V vd = neon_block_to_v(delta);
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
                for (; i + 4 <= len; i += 4) {
                    V x0 = veorq_u8(
                        vld1q_u8((const uint8_t *)(src + i + 0)), vd);
                    V x1 = veorq_u8(
                        vld1q_u8((const uint8_t *)(src + i + 1)), vd);
                    V x2 = veorq_u8(
                        vld1q_u8((const uint8_t *)(src + i + 2)), vd);
                    V x3 = veorq_u8(
                        vld1q_u8((const uint8_t *)(src + i + 3)), vd);
                    vst1q_u8((uint8_t *)(d + i + 0), x0);
                    vst1q_u8((uint8_t *)(d + i + 1), x1);
                    vst1q_u8((uint8_t *)(d + i + 2), x2);
                    vst1q_u8((uint8_t *)(d + i + 3), x3);
                }
                for (; i < len; i++)
                    vst1q_u8((uint8_t *)(d + i),
                             veorq_u8(vld1q_u8((const uint8_t *)(src + i)),
                                      vd));
            } else {
                for (; i + 4 <= len; i += 4) {
                    V x0 = vld1q_u8((const uint8_t *)(src + i + 0));
                    V x1 = vld1q_u8((const uint8_t *)(src + i + 1));
                    V x2 = vld1q_u8((const uint8_t *)(src + i + 2));
                    V x3 = vld1q_u8((const uint8_t *)(src + i + 3));
                    vst1q_u8((uint8_t *)(d + i + 0), x0);
                    vst1q_u8((uint8_t *)(d + i + 1), x1);
                    vst1q_u8((uint8_t *)(d + i + 2), x2);
                    vst1q_u8((uint8_t *)(d + i + 3), x3);
                }
                for (; i < len; i++)
                    vst1q_u8((uint8_t *)(d + i),
                             vld1q_u8((const uint8_t *)(src + i)));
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
                uint32_t j = 0;
                for (; j + 2 <= len; j += 2) {
                    V x0 = vld1q_u8((const uint8_t *)(w + idx[j + 0]));
                    V x1 = vld1q_u8((const uint8_t *)(w + idx[j + 1]));
                    vst1q_u8((uint8_t *)(d + j + 0), x0);
                    vst1q_u8((uint8_t *)(d + j + 1), x1);
                }
                for (; j < len; j++)
                    vst1q_u8((uint8_t *)(d + j),
                             vld1q_u8((const uint8_t *)(w + idx[j])));
            }
            p += len;
            pos += len;
        }
    }
}

void gc_run_gather_eval_neon(const gc_block *restrict w,
                             const uint8_t *restrict mask,
                             const uint32_t *restrict code, size_t start,
                             size_t end, gc_block *restrict dst,
                             uint8_t *restrict ldst)
{
    const uint32_t smask = (UINT32_C(1) << 30) - 1;
    V ones = vdupq_n_u8(1);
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
            for (; i + 4 <= len; i += 4) {
                V x0 = vld1q_u8((const uint8_t *)(src + i + 0));
                V x1 = vld1q_u8((const uint8_t *)(src + i + 1));
                V x2 = vld1q_u8((const uint8_t *)(src + i + 2));
                V x3 = vld1q_u8((const uint8_t *)(src + i + 3));
                vst1q_u8((uint8_t *)(d + i + 0), x0);
                vst1q_u8((uint8_t *)(d + i + 1), x1);
                vst1q_u8((uint8_t *)(d + i + 2), x2);
                vst1q_u8((uint8_t *)(d + i + 3), x3);
            }
            for (; i < len; i++)
                vst1q_u8((uint8_t *)(d + i),
                         vld1q_u8((const uint8_t *)(src + i)));
            const uint8_t *ms = mask + base;
            uint8_t *md = ldst + pos;
            i = 0;
            if (has_flip) {
                for (; i + 64 <= len; i += 64) {
                    V m0 = veorq_u8(vld1q_u8(ms + i + 0), ones);
                    V m1 = veorq_u8(vld1q_u8(ms + i + 16), ones);
                    V m2 = veorq_u8(vld1q_u8(ms + i + 32), ones);
                    V m3 = veorq_u8(vld1q_u8(ms + i + 48), ones);
                    vst1q_u8(md + i + 0, m0);
                    vst1q_u8(md + i + 16, m1);
                    vst1q_u8(md + i + 32, m2);
                    vst1q_u8(md + i + 48, m3);
                }
                for (; i + 16 <= len; i += 16)
                    vst1q_u8(md + i, veorq_u8(vld1q_u8(ms + i), ones));
                if (i + 8 <= len) {
                    vst1_u8(md + i,
                            veor_u8(vld1_u8(ms + i), vdup_n_u8(1)));
                    i += 8;
                }
                for (; i < len; i++)
                    md[i] = (uint8_t)(ms[i] ^ 1);
            } else {
                for (; i + 64 <= len; i += 64) {
                    V m0 = vld1q_u8(ms + i + 0);
                    V m1 = vld1q_u8(ms + i + 16);
                    V m2 = vld1q_u8(ms + i + 32);
                    V m3 = vld1q_u8(ms + i + 48);
                    vst1q_u8(md + i + 0, m0);
                    vst1q_u8(md + i + 16, m1);
                    vst1q_u8(md + i + 32, m2);
                    vst1q_u8(md + i + 48, m3);
                }
                for (; i + 16 <= len; i += 16)
                    vst1q_u8(md + i, vld1q_u8(ms + i));
                if (i + 8 <= len) {
                    vst1_u8(md + i, vld1_u8(ms + i));
                    i += 8;
                }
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
                    vst1q_u8((uint8_t *)(d + j),
                             vld1q_u8((const uint8_t *)(w + s)));
                    md[j] = (uint8_t)(mask[s] ^ (r >> 31));
                }
            } else {
                uint32_t j = 0;
                for (; j + 2 <= len; j += 2) {
                    uint32_t s0 = idx[j + 0];
                    uint32_t s1 = idx[j + 1];
                    V x0 = vld1q_u8((const uint8_t *)(w + s0));
                    V x1 = vld1q_u8((const uint8_t *)(w + s1));
                    vst1q_u8((uint8_t *)(d + j + 0), x0);
                    vst1q_u8((uint8_t *)(d + j + 1), x1);
                    md[j + 0] = mask[s0];
                    md[j + 1] = mask[s1];
                }
                for (; j < len; j++) {
                    uint32_t s = idx[j];
                    vst1q_u8((uint8_t *)(d + j),
                             vld1q_u8((const uint8_t *)(w + s)));
                    md[j] = mask[s];
                }
            }
            p += len;
            pos += len;
        }
    }
}

void gc_pack_bits_at_neon(const uint8_t *bits, size_t n_bits, uint8_t *dst,
                          size_t bit_offset)
{
    if (!n_bits)
        return;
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
    V weights = vld1q_u8(neon_mxor_bit_pos);
    V ones = vdupq_n_u8(1);
    for (; i + 64 <= n_bits; i += 64) {
        V t0 = vandq_u8(vtstq_u8(vld1q_u8(bits + i + 0), ones), weights);
        V t1 = vandq_u8(vtstq_u8(vld1q_u8(bits + i + 16), ones), weights);
        V t2 = vandq_u8(vtstq_u8(vld1q_u8(bits + i + 32), ones), weights);
        V t3 = vandq_u8(vtstq_u8(vld1q_u8(bits + i + 48), ones), weights);
        V p0 = vpaddq_u8(t0, t1);
        V p1 = vpaddq_u8(t2, t3);
        V q0 = vpaddq_u8(p0, p1);
        V r = vpaddq_u8(q0, q0);
        vst1_u8(dst + byte_off, vget_low_u8(r));
        byte_off += 8;
    }
    for (; i + 16 <= n_bits; i += 16) {
        V t0 = vandq_u8(vtstq_u8(vld1q_u8(bits + i), ones), weights);
        V p0 = vpaddq_u8(t0, t0);
        V q0 = vpaddq_u8(p0, p0);
        V r = vpaddq_u8(q0, q0);
        dst[byte_off++] = vgetq_lane_u8(r, 0);
        dst[byte_off++] = vgetq_lane_u8(r, 1);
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

void gc_unpack_bits_at_neon(const uint8_t *src, size_t bit_offset,
                            size_t n_bits, uint8_t *bits)
{
    if (!n_bits)
        return;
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
    V bpos = vld1q_u8(neon_mxor_bit_pos);
    V dup0 = vld1q_u8(neon_mxor_byte_dup[0]);
    V dup1 = vld1q_u8(neon_mxor_byte_dup[1]);
    V dup2 = vld1q_u8(neon_mxor_byte_dup[2]);
    V dup3 = vld1q_u8(neon_mxor_byte_dup[3]);
    uint8x8_t zero8 = vdup_n_u8(0);
    for (; i + 64 <= n_bits; i += 64) {
        V raw = vcombine_u8(vld1_u8(src + byte_off), zero8);
        V o0 = vshrq_n_u8(vtstq_u8(vqtbl1q_u8(raw, dup0), bpos), 7);
        V o1 = vshrq_n_u8(vtstq_u8(vqtbl1q_u8(raw, dup1), bpos), 7);
        V o2 = vshrq_n_u8(vtstq_u8(vqtbl1q_u8(raw, dup2), bpos), 7);
        V o3 = vshrq_n_u8(vtstq_u8(vqtbl1q_u8(raw, dup3), bpos), 7);
        vst1q_u8(bits + i + 0, o0);
        vst1q_u8(bits + i + 16, o1);
        vst1q_u8(bits + i + 32, o2);
        vst1q_u8(bits + i + 48, o3);
        byte_off += 8;
    }
    for (; i + 16 <= n_bits; i += 16) {
        uint16_t w;
        memcpy(&w, src + byte_off, 2);
        V raw = vreinterpretq_u8_u16(vdupq_n_u16(w));
        vst1q_u8(bits + i,
                 vshrq_n_u8(vtstq_u8(vqtbl1q_u8(raw, dup0), bpos), 7));
        byte_off += 2;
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

void gc_select_labels_bytes_neon(size_t n, const gc_block *zero,
                                 const uint8_t *bits, gc_block delta,
                                 uint8_t *out_bytes)
{
    V vd = neon_block_to_v(delta);
    V ones = vdupq_n_u8(1);
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        V m = vtstq_u8(vld1q_u8(bits + i), ones);
        for (unsigned g = 0; g < 4; g++) {
            size_t j = i + 4U * g;
            V v0 = veorq_u8(vld1q_u8((const uint8_t *)(zero + j + 0)),
                            vandq_u8(vd, vdupq_laneq_u8(m, 0)));
            V v1 = veorq_u8(vld1q_u8((const uint8_t *)(zero + j + 1)),
                            vandq_u8(vd, vdupq_laneq_u8(m, 1)));
            V v2 = veorq_u8(vld1q_u8((const uint8_t *)(zero + j + 2)),
                            vandq_u8(vd, vdupq_laneq_u8(m, 2)));
            V v3 = veorq_u8(vld1q_u8((const uint8_t *)(zero + j + 3)),
                            vandq_u8(vd, vdupq_laneq_u8(m, 3)));
            vst1q_u8(out_bytes + 16U * (j + 0), v0);
            vst1q_u8(out_bytes + 16U * (j + 1), v1);
            vst1q_u8(out_bytes + 16U * (j + 2), v2);
            vst1q_u8(out_bytes + 16U * (j + 3), v3);
            m = vextq_u8(m, m, 4);
        }
    }
    for (; i < n; i++) {
        V m = neon_selector(bits[i]);
        vst1q_u8(out_bytes + 16U * i,
                 veorq_u8(vld1q_u8((const uint8_t *)(zero + i)),
                          vandq_u8(vd, m)));
    }
}

void gc_select_labels_neon(size_t n, const gc_block *zero,
                           const uint8_t *bits, gc_block delta,
                           gc_block *out)
{
    gc_select_labels_bytes_neon(n, zero, bits, delta, (uint8_t *)out);
}
