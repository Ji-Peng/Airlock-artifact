#ifndef GC_H
#define GC_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Blocks use little-endian byte order; lo contains bits 0..63. */
typedef struct {
    uint64_t lo, hi;
} gc_block;
typedef enum { GC_AUTO, GC_REF, GC_AVX2, GC_VAES512, GC_NEON } gc_backend;
typedef struct {
    gc_block *keys;
    size_t gates;
    gc_block delta;
    gc_backend backend;
    unsigned mask_bit;
} gc_ctx;
/* Prepared garbler coefficients Q(a), Q(b), Q(sigma) XOR Q(out). */
typedef struct {
    const gc_block *a, *b, *c;
} gc_material;
/* Evaluator uses the same view for M(b), M(a), M(sigma) XOR M(out). */
typedef struct {
    gc_block *g0, *g1;
    uint8_t *bit;
} gc_rows;
int gc_backend_available(gc_backend backend);
const char *gc_backend_name(gc_backend backend);
/* Public AES schedules are prepared once. seed is the chunk seed before
 * sender XOR. */
int gc_ctx_init(gc_ctx *ctx, gc_block seed, gc_block delta, size_t gates,
                gc_backend backend);
/* Select designated masked-value bit 1 or 2; Delta must have it set. */
int gc_ctx_init_mask_bit(gc_ctx *ctx, gc_block seed, gc_block delta,
                         size_t gates, gc_backend backend, unsigned bit);
void gc_ctx_free(gc_ctx *ctx);
gc_block gc_xor(gc_block a, gc_block b);
gc_block gc_select(gc_block a, unsigned bit);
int gc_equal(gc_block a, gc_block b);
void gc_aes_expand(gc_block key, gc_block out[11]);
gc_block gc_aes_encrypt(gc_block in, const gc_block key[11]);
/* AES-128-CTR stream XOR using VAES/AES-NI when available. */
void gc_aes_ctr_xor(gc_block key, gc_block nonce, uint8_t *dst,
                    const uint8_t *src, size_t len);
/* Pack canonical 0/1 bytes into little-endian bits starting at bit_offset
 * in dst. Bits before bit_offset in the first touched byte are preserved;
 * trailing bits in the final touched byte are zeroed. */
void gc_pack_bits_at(gc_backend backend, const uint8_t *bits,
                     size_t n_bits, uint8_t *dst, size_t bit_offset);
/* Unpack little-endian bits starting at bit_offset in src into canonical
 * 0/1 bytes. */
void gc_unpack_bits_at(gc_backend backend, const uint8_t *src,
                       size_t bit_offset, size_t n_bits, uint8_t *bits);
/* Select wire labels: out[i] = zero[i] ^ ((bits[i] & 1) ? delta : 0). */
void gc_select_labels(gc_backend backend, size_t n, const gc_block *zero,
                      const uint8_t *bits, gc_block delta, gc_block *out);
/* Same as gc_select_labels, serializing each 16-byte label in
 * little-endian order directly into out_bytes (16 * n bytes, arbitrary
 * alignment). */
void gc_select_labels_bytes(gc_backend backend, size_t n,
                            const gc_block *zero, const uint8_t *bits,
                            gc_block delta, uint8_t *out_bytes);
gc_block gc_hash(const gc_ctx *ctx, gc_block in, uint64_t gid);
/* first+n <= ctx->gates; all label/material/row arrays have n elements.
 * Input arrays may alias each other. Output arrays must not overlap
 * inputs. */
void gc_garble(const gc_ctx *ctx, size_t first, size_t n,
               const gc_block *a, const gc_block *b, gc_material material,
               gc_rows rows, gc_block *out);
void gc_evaluate(const gc_ctx *ctx, size_t first, size_t n,
                 const gc_block *a, const gc_block *b, const uint8_t *la,
                 const uint8_t *lb, gc_material material, gc_rows rows,
                 gc_block *out, uint8_t *lg);
/* WRK contexts contain only public hash schedules and the row window.
 * The safe default supports rho=1..125: bit 0 plus the rho lowest
 * coordinates above bit 2. Four hash lanes are prepared per AND. */
typedef struct {
    gc_ctx hash;
    gc_block window;
    size_t gates;
    unsigned rho;
} gc_wrk_ctx;
typedef struct {
    gc_block *g0, *g1, *t0, *t1, *t2;
} gc_wrk_rows;
/* Evaluator-private keys on (b, a, sigma XOR out), and own bits packed
 * in that order into bits 0, 1, 2. */
typedef struct {
    gc_material keys;
    const uint8_t *bits;
} gc_wrk_auth;
int gc_wrk_ctx_init(gc_wrk_ctx *ctx, gc_block seed, size_t gates,
                    unsigned rho, gc_backend backend);
/* Returns zero for rho outside 1..125. */
gc_block gc_wrk_default_window(unsigned rho);
/* Explicit window selection, including native protocol formats. The
 * caller must declare every public key coordinate in public_bits. Both
 * masks must include bit 0; at least rho window bits must be nonpublic.
 * rho=1..126. Returns 0/-1, leaving the context unchanged on error. */
int gc_wrk_ctx_set_window(gc_wrk_ctx *ctx, gc_block window, unsigned rho,
                          gc_block public_bits);
void gc_wrk_ctx_free(gc_wrk_ctx *ctx);
/* Same array/alias/range contract as gc_garble. macs are P2's MACs
 * under P1's key on (b, a, sigma XOR out). Delta_2 is garbler-only. */
void gc_wrk_garble(const gc_wrk_ctx *ctx, gc_block delta2, size_t first,
                   size_t n, const gc_block *a, const gc_block *b,
                   gc_material material, gc_material macs,
                   gc_wrk_rows rows, gc_block *out);
/* Delta_1 and auth are evaluator-only. Returns SIZE_MAX on success,
 * otherwise the absolute gate index first+i of the first failed check.
 * Outputs at and after a failing gate are untouched. Abort that run;
 * never retry changed rows with the same material. The check covers
 * the recovered mask, not this gate's output label membership. */
size_t gc_wrk_evaluate(const gc_wrk_ctx *ctx, gc_block delta1,
                       size_t first, size_t n, const gc_block *a,
                       const gc_block *b, const uint8_t *la,
                       const uint8_t *lb, gc_material material,
                       gc_wrk_auth auth, gc_wrk_rows rows, gc_block *out,
                       uint8_t *lg);
/* Contiguous free-XOR layers; exact in-place operation is supported. */
void gc_xor_layer(gc_backend backend, size_t n, gc_block *out,
                  const gc_block *a, const gc_block *b);
/* Local KRRW witness from prepared SPDZ coefficients, not a network
 * MACCheck. */
gc_block gc_witness(gc_block delta, gc_block s0, gc_block s1, gc_block s2,
                    unsigned la, unsigned lb, unsigned lg);
/* Trusted two-role test check: never disclose zero labels or Delta to
 * evaluator. */
int gc_label_check(gc_block zero, gc_block active, unsigned masked,
                   gc_block delta);

typedef enum { GC_XOR, GC_AND, GC_NOT, GC_ZERO, GC_ONE, GC_EQW } gc_op;
typedef struct {
    uint32_t a, b, out;
    gc_op op;
} gc_gate;
typedef struct {
    uint32_t wires, inputs, outputs;
    size_t count, ands, layers;
    gc_gate *gates;
    /* layer[d] is the first sorted gate in stage d; final entry is count.
     * Even stages contain linear gates, odd stages independent ANDs. */
    size_t *layer;
} gc_circuit;
int gc_circuit_schedule(gc_circuit *c);
int gc_bristol_read(FILE *file, gc_circuit *c);
void gc_circuit_free(gc_circuit *c);
/* Whole-circuit wire arrays are caller owned and input wires initialized.
 * Materials/rows are in scheduled AND order. Scratch is allocated per
 * call. */
int gc_circuit_garble(const gc_ctx *ctx, const gc_circuit *c,
                      gc_material m, gc_rows rows, gc_block *wires);
int gc_circuit_evaluate(const gc_ctx *ctx, const gc_circuit *c,
                        gc_material m, gc_rows rows, gc_block *wires,
                        uint8_t *masked);
/* Compiled circuit with liveness-allocated wire slots and preallocated
 * scratch buffers. Preserves the scheduled AND-layer order of the source
 * circuit so materials and rows match gc_circuit_garble/evaluate. */
typedef struct gc_compiled gc_compiled;
gc_compiled *gc_circuit_compile(const gc_circuit *c);
void gc_compiled_free(gc_compiled *cc);
size_t gc_compiled_memory(const gc_compiled *cc);
uint32_t gc_compiled_slots(const gc_compiled *cc);
/* Input arrays have c->inputs elements; output arrays have c->outputs
 * elements. Input and output pointers may alias. */
int gc_compiled_garble(const gc_ctx *ctx, gc_compiled *cc, gc_material m,
                       gc_rows rows, const gc_block *in, gc_block *out);
int gc_compiled_evaluate(const gc_ctx *ctx, gc_compiled *cc, gc_material m,
                         gc_rows rows, const gc_block *in,
                         const uint8_t *in_masked, gc_block *out,
                         uint8_t *out_masked);
/* Evaluate a compiled circuit and optionally record every AND gate's
 * masked output bit (cc->ands canonical 0/1 bytes in scheduled AND order).
 */
int gc_compiled_evaluate_record(const gc_ctx *ctx, gc_compiled *cc,
                                gc_material m, gc_rows rows,
                                const gc_block *in,
                                const uint8_t *in_masked, gc_block *out,
                                uint8_t *out_masked,
                                uint8_t *and_masked_out);
/* Evaluate a compiled circuit and pack every AND gate's masked output bit
 * directly into little-endian bit order in and_packed_out ((cc->ands+7)/8
 * bytes) during evaluation. */
int gc_compiled_evaluate_packed(const gc_ctx *ctx, gc_compiled *cc,
                                gc_material m, gc_rows rows,
                                const gc_block *in,
                                const uint8_t *in_masked, gc_block *out,
                                uint8_t *out_masked,
                                uint8_t *and_packed_out);
/* Evaluate as gc_compiled_evaluate_packed and also record, for every AND
 * gate in scheduled order, the masked values of its two inputs (cc->ands
 * canonical 0/1 bytes each in la_out and lb_out). */
int gc_compiled_evaluate_inputs(const gc_ctx *ctx, gc_compiled *cc,
                                gc_material m, gc_rows rows,
                                const gc_block *in,
                                const uint8_t *in_masked, gc_block *out,
                                uint8_t *out_masked,
                                uint8_t *and_packed_out, uint8_t *la_out,
                                uint8_t *lb_out);
/* Propagate masked output bits through linear layers of a compiled circuit
 * using known input masked bits and published AND-gate masked bits. */
int gc_compiled_eval_masks(gc_compiled *cc, const uint8_t *in_masked,
                           const uint8_t *and_masked, uint8_t *out_masked);
/* Propagate masked output bits using bit-packed AND-gate masked bits
 * ((cc->ands+7)/8 bytes in little-endian bit order). */
int gc_compiled_eval_masks_packed(gc_backend backend, gc_compiled *cc,
                                  const uint8_t *in_masked,
                                  const uint8_t *and_packed,
                                  uint8_t *out_masked);
/* As gc_compiled_eval_masks_packed, and also record the masked values of
 * both inputs of every AND gate in scheduled order (cc->ands bytes each).
 */
int gc_compiled_eval_masks_inputs(gc_backend backend, gc_compiled *cc,
                                  const uint8_t *in_masked,
                                  const uint8_t *and_packed,
                                  uint8_t *out_masked, uint8_t *la_out,
                                  uint8_t *lb_out);
/* Dedicated static Keccak schedule: 24 batches of 1600*instances AND
 * gates. Wire index is instance*1600 + lane*64 + bit, lane=x+5*y.
 * Rows/materials are round-major, then instance/lane/bit. */
int gc_keccak_garble(const gc_ctx *ctx, size_t instances, gc_material m,
                     gc_rows rows, gc_block *state);
int gc_keccak_evaluate(const gc_ctx *ctx, size_t instances, gc_material m,
                       gc_rows rows, gc_block *state, uint8_t *masked);
/* WRK static walk. Garble returns 0/-1. Evaluate returns 0 on success,
 * 1 on authentication failure (absolute AND index in *failure), -1 on
 * allocation/range error. State is invalid after any failure. */
int gc_keccak_wrk_garble(const gc_wrk_ctx *ctx, gc_block delta2,
                         size_t instances, gc_material m, gc_material macs,
                         gc_wrk_rows rows, gc_block *state);
int gc_keccak_wrk_evaluate(const gc_wrk_ctx *ctx, gc_block delta1,
                           size_t instances, gc_material m,
                           gc_wrk_auth auth, gc_wrk_rows rows,
                           gc_block *state, uint8_t *masked,
                           size_t *failure);
/* Public clear permutation for semantic tests and SHA3/SHAKE integration.
 */
void gc_keccak_plain(uint64_t state[25]);
#ifdef __cplusplus
}
#endif
#endif
