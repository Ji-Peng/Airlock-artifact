#ifndef CONV_H
#define CONV_H
/*
 * Conversion proof between Boolean and arithmetic commitments (binned
 * linear test). Prover P owns, for each of n + t values, twelve IT-MAC
 * bits under the verifier's GF(2^128) key Delta and one arithmetic value
 * under the verifier's F_{q^6} key. P proves, for every value, that the
 * bits are the canonical binary representation of the arithmetic value (an
 * integer below q = 3329). The last t values are the proof's masks
 * R_1..R_t: fresh, uniform below q, committed in both forms and used
 * nowhere else.
 *
 * Bits are passed as prep_bit arrays in the layout of the two-party
 * preprocessing: the prover reads .bit and .mac of its own share, the
 * verifier reads .key on that share. Arithmetic values are arith_share
 * entries of one arith session: the prover reads .value and .mac, the
 * verifier reads .key. The same arrays and fresh bits serve both proof
 * directions, because each direction uses only its prover's share.
 *
 * Messages (all on the conv channel except the owned opening):
 *   V -> P  coefficient seed (after every input is committed)
 *   P -> V  owned opening of Y_k = sum_v c_{k,v} a_v + A_k (arith channel)
 *   P -> V  corrections committing every AND output of the circuits Acc_k
 *   V -> P  check seed
 *   P -> V  12 masked coefficients of the batched polynomial check and a
 *           digest of the output-bit MACs (zero check against Y_k)
 *   V -> P  verdict
 */
#include <stddef.h>
#include <stdint.h>

#include "arith.h"
#include "prep.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CONV_BITS 12u
/* Degree of the batched check (canonical flag constraint). */
#define CONV_DEGREE 12u
/* Fresh bits reserved for the 11 random GF(2^128) check masks. */
#define CONV_VOLE_BITS (128u * (CONV_DEGREE - 1u))
#define CONV_MAX_VALUES (1u << 20)
#define CONV_MAX_T 32u

typedef struct {
    void *ctx;
    int (*send)(void *, const void *, size_t);
    int (*recv)(void *, void *, size_t);
    int (*flush)(void *);
} conv_channel;

typedef struct {
    /* Number of values, excluding the t masks. */
    size_t n;
    /* Coefficients are uniform in [0, m); m is a power of two <= 2048. */
    unsigned m;
    /* Repetitions of the linear test, one mask value per repetition. */
    unsigned t;
    /* Party index of the prover (0 or 1). */
    unsigned prover;
    /* Arithmetic opening label, unique within the arith session. */
    uint64_t label;
    /* Public instance context, equal at both ends. */
    uint8_t context[32];
} conv_params;

enum {
    CONV_FAIL_NONE = 0,
    CONV_FAIL_PARAMS,
    CONV_FAIL_TRANSPORT,
    /* Arithmetic MAC check of the opened Y_k. */
    CONV_FAIL_OPENING,
    /* Fresh-bit allotment exceeded. */
    CONV_FAIL_FRESH,
    /* Circuit output bits differ from Y_k. */
    CONV_FAIL_ZERO,
    /* Batched multiplication and canonical-flag check. */
    CONV_FAIL_CHECK,
    /* Prover side: the verifier rejected. */
    CONV_FAIL_PEER
};

typedef struct {
    /* AND gates over all t circuits. */
    uint64_t ands;
    uint64_t fresh_used, fresh_bound;
    /* Bytes on the conv channel at this endpoint. */
    uint64_t sent, received;
    double seconds_total, seconds_prover_pass1, seconds_check;
    int fail;
    /* Verifier: outcome of the zero check and of the batched check. */
    int zero_ok, check_ok;
} conv_stats;

/* 1 if the parameters are supported. */
int conv_params_valid(const conv_params *);
/* Upper bound on the AND gates of all t circuits for any coefficients. */
uint64_t conv_and_bound(const conv_params *);
/* Fresh authenticated bits one proof consumes at most: CONV_VOLE_BITS plus
 * conv_and_bound. Allocate them from the same preprocessing session as the
 * input bits, before any long-term input is committed. */
uint64_t conv_fresh_bound(const conv_params *);

/* Chosen-bit commitment by derandomisation. The prover sends
 * d = x xor r for random bits r of its own share; the verifier updates its
 * keys by d Delta. bits[] is updated in place at both ends. */
int conv_commit_bits_send(conv_channel, prep_bit *bits, const uint8_t *x,
                          size_t count);
int conv_commit_bits_recv(conv_channel, gc_block delta, prep_bit *bits,
                          size_t count);

/* One proof. bits: 12 (n + t) entries, value v bit j at 12 v + j (least
 * significant first). values: n + t entries. fresh: at least
 * conv_fresh_bound entries, used by this proof only. delta: the verifier's
 * Delta (prep_delta). Returns 1 if the verifier accepts, 0 otherwise; on 0
 * the whole instance must be discarded. The arith session is aborted on an
 * opening failure. Both endpoints return the verdict. */
int conv_prove(const conv_params *, conv_channel, arith_session *,
               const prep_bit *bits, const arith_share *values,
               const prep_bit *fresh, size_t fresh_count, conv_stats *);
int conv_verify(const conv_params *, conv_channel, arith_session *,
                gc_block delta, const prep_bit *bits,
                const arith_share *values, const prep_bit *fresh,
                size_t fresh_count, conv_stats *);

/* Self-test of the field arithmetic; 1 on success. */
int conv_selftest(void);
const char *conv_gf_backend(void);

#ifdef __cplusplus
}
#endif
#endif
