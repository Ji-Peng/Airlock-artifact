#ifndef GC_INTERNAL_H
#define GC_INTERNAL_H
#include <string.h>

#include "gc.h"
static inline gc_block gc_bxor(gc_block a, gc_block b)
{
    return (gc_block){a.lo ^ b.lo, a.hi ^ b.hi};
}
static inline gc_block gc_bselect(gc_block a, unsigned bit)
{
    uint64_t mask = 0 - (uint64_t)(bit & 1);
    return (gc_block){a.lo & mask, a.hi & mask};
}
static const uint8_t gc_maps[8][4] = {
    {4, 8, 5, 10},  {5, 10, 1, 2},   {3, 5, 12, 1},  {2, 7, 8, 9},
    {7, 13, 9, 11}, {13, 3, 11, 12}, {8, 9, 10, 14}, {9, 11, 14, 6}};
gc_block gc_map(gc_block x, unsigned slot);
#define GC_KERNEL_ARGS                                            \
    const gc_ctx *ctx, size_t first, size_t n, const gc_block *a, \
        const gc_block *b
#define GC_GARGS GC_KERNEL_ARGS, gc_material m, gc_rows rows, gc_block *out
#define GC_EARGS                                                         \
    GC_KERNEL_ARGS, const uint8_t *la, const uint8_t *lb, gc_material m, \
        gc_rows rows, gc_block *out, uint8_t *lg
#define GC_WGARGS                                                   \
    const gc_wrk_ctx *ctx, gc_block delta2, size_t first, size_t n, \
        const gc_block *a, const gc_block *b, gc_material m,        \
        gc_material macs, gc_wrk_rows rows, gc_block *out
#define GC_WEARGS                                                   \
    const gc_wrk_ctx *ctx, gc_block delta1, size_t first, size_t n, \
        const gc_block *a, const gc_block *b, const uint8_t *la,    \
        const uint8_t *lb, gc_material m, gc_wrk_auth auth,         \
        gc_wrk_rows rows, gc_block *out, uint8_t *lg
#define GC_WRK_DECLARE(suffix)              \
    void gc_wrk_garble_##suffix(GC_WGARGS); \
    size_t gc_wrk_evaluate_##suffix(GC_WEARGS)
GC_WRK_DECLARE(ref);
gc_backend gc_resolve_backend(gc_backend b);
void gc_garble_ref(GC_GARGS);
void gc_evaluate_ref(GC_EARGS);
typedef struct {
    uint32_t out_base;
    uint32_t len;
    uint32_t arity;
    uint32_t term_off;
} gc_vec_xor_op;
typedef struct {
    uint32_t out_base;
    uint32_t len;
    uint32_t nb;
    uint32_t base[4];
    uint64_t bmask[4];
} gc_vec_mxor_op;
typedef struct {
    uint32_t a, b, out;
} gc_xor2_op;
typedef struct {
    uint32_t a, b, c, out;
} gc_xor3_op;
typedef struct {
    uint32_t a, b, c, d, out;
} gc_xor4_op;
typedef struct {
    uint32_t a, b, c, d, e, out;
} gc_xor5_op;
typedef struct {
    uint32_t s[6], out;
} gc_xor6_op;
typedef struct {
    uint32_t s[7], out;
} gc_xor7_op;
typedef struct {
    uint32_t s[8], out;
} gc_xor8_op;
#ifdef GC_HAVE_X86
GC_WRK_DECLARE(avx2);
GC_WRK_DECLARE(vaes512);
void gc_garble_avx2(GC_GARGS);
void gc_evaluate_avx2(GC_EARGS);
void gc_evaluate_aesni_tail(GC_EARGS);
void gc_garble_vaes512(GC_GARGS);
void gc_evaluate_vaes512(GC_EARGS);
void gc_expand_x86(gc_block key, gc_block out[11]);
void gc_expand_x86_many(gc_block seed, size_t n, gc_block *out);
void gc_aes_ctr_xor_x86(gc_block key, gc_block nonce, uint8_t *dst,
                        const uint8_t *src, size_t len);
void gc_aes_ctr_xor_vaes512(gc_block key, gc_block nonce, uint8_t *dst,
                            const uint8_t *src, size_t len);
void gc_pack_bits_at_avx2(const uint8_t *bits, size_t n_bits, uint8_t *dst,
                          size_t bit_offset);
void gc_unpack_bits_at_avx2(const uint8_t *src, size_t bit_offset,
                            size_t n_bits, uint8_t *bits);
void gc_select_labels_avx2(size_t n, const gc_block *zero,
                           const uint8_t *bits, gc_block delta,
                           gc_block *out);
void gc_select_labels_bytes_avx2(size_t n, const gc_block *zero,
                                 const uint8_t *bits, gc_block delta,
                                 uint8_t *out_bytes);
void gc_pack_bits_at_vaes512(const uint8_t *bits, size_t n_bits,
                             uint8_t *dst, size_t bit_offset);
void gc_unpack_bits_at_vaes512(const uint8_t *src, size_t bit_offset,
                               size_t n_bits, uint8_t *bits);
void gc_select_labels_vaes512(size_t n, const gc_block *zero,
                              const uint8_t *bits, gc_block delta,
                              gc_block *out);
void gc_select_labels_bytes_vaes512(size_t n, const gc_block *zero,
                                    const uint8_t *bits, gc_block delta,
                                    uint8_t *out_bytes);
void gc_run_vec_masks_avx2(size_t n_ops, const gc_vec_xor_op *ops,
                           const uint32_t *terms, uint8_t *mask);
void gc_run_mxor_masks_avx2(size_t n_ops, const gc_vec_mxor_op *ops,
                            uint8_t *mask);
void gc_run_vec_masks_vaes512(size_t n_ops, const gc_vec_xor_op *ops,
                              const uint32_t *terms, uint8_t *mask);
void gc_run_mxor_masks_vaes512(size_t n_ops, const gc_vec_mxor_op *ops,
                               uint8_t *mask);
void gc_xor_avx2(size_t n, gc_block *out, const gc_block *a,
                 const gc_block *b);
void gc_xor_vaes512(size_t n, gc_block *out, const gc_block *a,
                    const gc_block *b);
void gc_run_vec_garble_avx2(size_t n_ops, const gc_vec_xor_op *ops,
                            const uint32_t *terms, gc_block *w);
void gc_run_vec_eval_avx2(size_t n_ops, const gc_vec_xor_op *ops,
                          const uint32_t *terms, gc_block *w,
                          uint8_t *mask);
void gc_run_mxor_garble_avx2(size_t n_ops, const gc_vec_mxor_op *ops,
                             gc_block *w);
void gc_run_mxor_eval_avx2(size_t n_ops, const gc_vec_mxor_op *ops,
                           gc_block *w, uint8_t *mask);
void gc_xor_const_avx2(size_t n, gc_block *dst, const gc_block *src,
                       gc_block c);
void gc_xor_byte1_avx2(size_t n, uint8_t *dst, const uint8_t *src);
void gc_run_gather_garble_avx2(const gc_block *w, const uint32_t *code,
                               size_t start, size_t end, gc_block *dst,
                               gc_block delta);
void gc_run_gather_eval_avx2(const gc_block *w, const uint8_t *mask,
                             const uint32_t *code, size_t start,
                             size_t end, gc_block *dst, uint8_t *ldst);
void gc_run_vec_garble_vaes512(size_t n_ops, const gc_vec_xor_op *ops,
                               const uint32_t *terms, gc_block *w);
void gc_run_vec_eval_vaes512(size_t n_ops, const gc_vec_xor_op *ops,
                             const uint32_t *terms, gc_block *w,
                             uint8_t *mask);
void gc_run_mxor_garble_vaes512(size_t n_ops, const gc_vec_mxor_op *ops,
                                gc_block *w);
void gc_run_mxor_eval_vaes512(size_t n_ops, const gc_vec_mxor_op *ops,
                              gc_block *w, uint8_t *mask);
void gc_xor_const_vaes512(size_t n, gc_block *dst, const gc_block *src,
                          gc_block c);
void gc_xor_byte1_vaes512(size_t n, uint8_t *dst, const uint8_t *src);
void gc_run_gather_garble_vaes512(const gc_block *w, const uint32_t *code,
                                  size_t start, size_t end, gc_block *dst,
                                  gc_block delta);
void gc_run_gather_eval_vaes512(const gc_block *w, const uint8_t *mask,
                                const uint32_t *code, size_t start,
                                size_t end, gc_block *dst, uint8_t *ldst);
#endif
#ifdef GC_HAVE_NEON
GC_WRK_DECLARE(neon);
void gc_garble_neon(GC_GARGS);
void gc_evaluate_neon(GC_EARGS);
void gc_expand_neon(gc_block key, gc_block out[11]);
void gc_expand_neon_many(gc_block seed, size_t n, gc_block *out);
void gc_aes_ctr_xor_neon(gc_block key, gc_block nonce, uint8_t *dst,
                         const uint8_t *src, size_t len);
void gc_pack_bits_at_neon(const uint8_t *bits, size_t n_bits, uint8_t *dst,
                          size_t bit_offset);
void gc_unpack_bits_at_neon(const uint8_t *src, size_t bit_offset,
                            size_t n_bits, uint8_t *bits);
void gc_select_labels_neon(size_t n, const gc_block *zero,
                           const uint8_t *bits, gc_block delta,
                           gc_block *out);
void gc_select_labels_bytes_neon(size_t n, const gc_block *zero,
                                 const uint8_t *bits, gc_block delta,
                                 uint8_t *out_bytes);
void gc_run_vec_masks_neon(size_t n_ops, const gc_vec_xor_op *ops,
                           const uint32_t *terms, uint8_t *mask);
void gc_run_mxor_masks_neon(size_t n_ops, const gc_vec_mxor_op *ops,
                            uint8_t *mask);
void gc_xor_neon(size_t n, gc_block *out, const gc_block *a,
                 const gc_block *b);
void gc_run_vec_garble_neon(size_t n_ops, const gc_vec_xor_op *ops,
                            const uint32_t *terms, gc_block *w);
void gc_run_vec_eval_neon(size_t n_ops, const gc_vec_xor_op *ops,
                          const uint32_t *terms, gc_block *w,
                          uint8_t *mask);
void gc_run_mxor_garble_neon(size_t n_ops, const gc_vec_mxor_op *ops,
                             gc_block *w);
void gc_run_mxor_eval_neon(size_t n_ops, const gc_vec_mxor_op *ops,
                           gc_block *w, uint8_t *mask);
void gc_xor_const_neon(size_t n, gc_block *dst, const gc_block *src,
                       gc_block c);
void gc_xor_byte1_neon(size_t n, uint8_t *dst, const uint8_t *src);
void gc_run_gather_garble_neon(const gc_block *w, const uint32_t *code,
                               size_t start, size_t end, gc_block *dst,
                               gc_block delta);
void gc_run_gather_eval_neon(const gc_block *w, const uint8_t *mask,
                             const uint32_t *code, size_t start,
                             size_t end, gc_block *dst, uint8_t *ldst);
void gc_run_xor_buckets_garble_neon(
    gc_block *w, const gc_xor2_op *x2, size_t n2, const gc_xor3_op *x3,
    size_t n3, const gc_xor4_op *x4, size_t n4, const gc_xor5_op *x5,
    size_t n5, const gc_xor6_op *x6, size_t n6, const gc_xor7_op *x7,
    size_t n7, const gc_xor8_op *x8, size_t n8, const uint32_t *xp,
    const uint32_t *xpe);
void gc_run_xor_buckets_eval_neon(
    gc_block *w, uint8_t *mask, const gc_xor2_op *x2, size_t n2,
    const gc_xor3_op *x3, size_t n3, const gc_xor4_op *x4, size_t n4,
    const gc_xor5_op *x5, size_t n5, const gc_xor6_op *x6, size_t n6,
    const gc_xor7_op *x7, size_t n7, const gc_xor8_op *x8, size_t n8,
    const uint32_t *xp, const uint32_t *xpe);
#    ifdef GC_HAVE_NEON_SHA3
GC_WRK_DECLARE(neon_sha3);
void gc_garble_neon_sha3(GC_GARGS);
void gc_evaluate_neon_sha3(GC_EARGS);
void gc_expand_neon_sha3(gc_block key, gc_block out[11]);
void gc_expand_neon_many_sha3(gc_block seed, size_t n, gc_block *out);
void gc_aes_ctr_xor_neon_sha3(gc_block key, gc_block nonce, uint8_t *dst,
                              const uint8_t *src, size_t len);
void gc_run_vec_masks_neon_sha3(size_t n_ops, const gc_vec_xor_op *ops,
                                const uint32_t *terms, uint8_t *mask);
void gc_run_mxor_masks_neon_sha3(size_t n_ops, const gc_vec_mxor_op *ops,
                                 uint8_t *mask);
void gc_run_vec_garble_neon_sha3(size_t n_ops, const gc_vec_xor_op *ops,
                                 const uint32_t *terms, gc_block *w);
void gc_run_vec_eval_neon_sha3(size_t n_ops, const gc_vec_xor_op *ops,
                               const uint32_t *terms, gc_block *w,
                               uint8_t *mask);
void gc_run_mxor_garble_neon_sha3(size_t n_ops, const gc_vec_mxor_op *ops,
                                  gc_block *w);
void gc_run_mxor_eval_neon_sha3(size_t n_ops, const gc_vec_mxor_op *ops,
                                gc_block *w, uint8_t *mask);
void gc_run_xor_buckets_garble_neon_sha3(
    gc_block *w, const gc_xor2_op *x2, size_t n2, const gc_xor3_op *x3,
    size_t n3, const gc_xor4_op *x4, size_t n4, const gc_xor5_op *x5,
    size_t n5, const gc_xor6_op *x6, size_t n6, const gc_xor7_op *x7,
    size_t n7, const gc_xor8_op *x8, size_t n8, const uint32_t *xp,
    const uint32_t *xpe);
void gc_run_xor_buckets_eval_neon_sha3(
    gc_block *w, uint8_t *mask, const gc_xor2_op *x2, size_t n2,
    const gc_xor3_op *x3, size_t n3, const gc_xor4_op *x4, size_t n4,
    const gc_xor5_op *x5, size_t n5, const gc_xor6_op *x6, size_t n6,
    const gc_xor7_op *x7, size_t n7, const gc_xor8_op *x8, size_t n8,
    const uint32_t *xp, const uint32_t *xpe);
#    endif
#endif
#endif
