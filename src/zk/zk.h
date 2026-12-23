#ifndef ZK_H
#define ZK_H
/*
 * Zero-knowledge proof that committed bits satisfy a Boolean circuit
 * (QuickSilver-style check of degree two over GF(2^128)).
 *
 * The prover P owns IT-MAC bits under the verifier's key Delta: P holds
 * the bit x and the MAC M, the verifier V holds K = M xor x Delta. These
 * are the prover's own shares of two-party preprocessing bits (prep_bit:
 * P reads .bit and .mac, V reads .key), so committed outputs can be
 * combined with other material of the same preprocessing session.
 *
 * Statement: a Bristol circuit whose input wires are split into segments
 * that are public bits, committed bits, or constant zero. A plan compiled
 * once per circuit and segment layout classifies every wire as public or
 * committed: gates on public wires are computed in the clear, a gate with
 * one public input is linear in the committed one, and every AND gate on
 * two committed wires commits its output with one fresh preprocessing bit
 * and one correction bit. The number of committed AND gates depends on
 * the layout only, never on the public values. Outputs come back as
 * committed bits in the same own-share form; they are not opened.
 *
 * Messages:
 *   P -> V  one correction bit per committed AND gate
 *   V -> P  a 16-byte seed, chosen after the corrections are received
 *   P -> V  two GF(2^128) elements (32 bytes)
 * The verifier can run its pass as soon as it has sent the seed, in
 * parallel with the prover's response.
 *
 * Fresh bits: the first ZK_MASK_BITS form the random mask of the final
 * check; one more per committed AND gate follows. They must come from the
 * same preprocessing session as the committed inputs and be used by one
 * proof only.
 */
#include <stddef.h>
#include <stdint.h>

#include "gc.h"
#include "prep.h"
#ifdef __cplusplus
extern "C" {
#endif

#define ZK_MASK_BITS 128u
#define ZK_RESPONSE_BYTES 32u

enum { ZK_PUBLIC = 0, ZK_COMMITTED = 1, ZK_ZERO = 2 };
typedef struct {
    /* First input wire and number of wires of the segment. */
    uint32_t start, length;
    int kind;
    /* ZK_PUBLIC: one bit per byte. ZK_COMMITTED: own-share bits. Both
     * are ignored by zk_plan_new. */
    const uint8_t *bits;
    const prep_bit *committed;
} zk_segment;

typedef struct zk_plan zk_plan;
/* Compiles the circuit for a segment layout. The segments must cover
 * every input wire exactly once. NULL on error. */
zk_plan *zk_plan_new(const gc_circuit *, const zk_segment *, size_t count);
void zk_plan_free(zk_plan *);
/* Committed AND gates. */
size_t zk_plan_ands(const zk_plan *);
/* Fresh bits one proof consumes: ZK_MASK_BITS + zk_plan_ands. */
size_t zk_plan_fresh(const zk_plan *);
uint32_t zk_plan_outputs(const zk_plan *);
/* Bytes of the correction message. */
size_t zk_correction_bytes(const zk_plan *);

/* Inputs of one proof: segments in the layout of the plan (same order,
 * starts and lengths), with their bits, and the fresh bits. */
typedef struct {
    const zk_segment *segments;
    size_t segment_count;
    const prep_bit *fresh;
    size_t fresh_count;
    /* Public context, equal at both ends; separates challenge streams. */
    uint64_t domain;
} zk_inputs;

typedef struct zk_prover zk_prover;
/* Prover, first message: evaluates the circuit, writes the corrections
 * (zk_correction_bytes) and the committed outputs (own-share bit and MAC,
 * zk_plan_outputs entries). Returns the state for the response, or
 * NULL. */
zk_prover *zk_prove_commit(const zk_plan *, const zk_inputs *,
                           uint8_t *corrections, prep_bit *outputs);
/* Prover, response to the seed. Returns 0 or -1. */
/* Answers one seed only; a second call fails. */
int zk_prove_respond(zk_prover *, const uint8_t seed[16],
                     uint8_t response[ZK_RESPONSE_BYTES]);
void zk_prover_free(zk_prover *);

/* Verifier pass after the seed is fixed: derives the keys of the
 * committed outputs (own-share .key) and the value the response must
 * match. Returns 0 or -1. */
int zk_verify_pass(const zk_plan *, const zk_inputs *, gc_block delta,
                   const uint8_t *corrections, const uint8_t seed[16],
                   prep_bit *outputs, gc_block *expected);
/* 1 if the response matches, 0 otherwise (discard the instance). */
int zk_verify_check(gc_block expected, gc_block delta,
                    const uint8_t response[ZK_RESPONSE_BYTES]);

#ifdef ZK_TEST_HOOKS
/* Test-only cheating prover: complement the committed value of AND gate
 * index flip_and (SIZE_MAX for none) during zk_prove_commit. */
extern size_t zk_test_flip_and;
/* Test-only chosen error vector, one byte per committed AND. */
extern const uint8_t *zk_test_flip_set;
#endif

#ifdef __cplusplus
}
#endif
#endif
