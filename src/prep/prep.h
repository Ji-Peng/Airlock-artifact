#ifndef PREP_H
#define PREP_H
#include "gc.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Each process holds only its own Delta and its own BDOZ shares. */
typedef struct prep_session prep_session;
typedef struct {
    gc_block mac, key;
    uint8_t bit;
    /* Native MAC coordinates 1,2 in bits 0,1; native key coordinates
     * 1,2 in bits 2,3. Preserve this metadata via prep_xor. */
    uint8_t auxiliary;
} prep_bit;
typedef enum { PREP_BANK = 0, PREP_LEAKY = 1 } prep_mode;
typedef struct {
    unsigned party, workers;
    unsigned port;
    const char *peer_ipv4;
    /* In LEAKY, triples is the total product budget. */
    size_t masks, triples;
    /* BANK only: maximum bank width. Zero selects the narrowest width
     * whose traffic is within 0.1% of the cheapest plan up to 2^22.
     * The planner may use smaller banks to avoid wasting outputs. */
    size_t batch;
    prep_mode mode;
    /* LEAKY: exact nonzero product-call widths, summing to triples.
     * Each width is at most 2^20. Only the constructor reads this array.
     * Wire masks can be assembled across all circuit layers first. */
    const size_t *product_widths;
    size_t product_calls;
    /* Optional 24-bit caller tag bound into the public plan exchange
     * without changing wire length (0 by default). */
    uint32_t plan_tag;
    /* Optional output set to 1 when the peer sent a different public
     * plan. Cleared to 0 on entry when non-NULL. */
    int *plan_mismatch;
    /* BANK only: number of star pairs (each star supplies two products
     * sharing their first input wire). Total products = 2 * stars +
     * triples. When stars > 0 and force_stars == 0, the planner falls
     * back to scalar banks alone if two-kind would cost more bytes or
     * drop a bank kind to a larger bucket size than scalar-only. */
    size_t stars;
    uint8_t force_stars;
} prep_options;
typedef struct {
    uint64_t sent, received;
    double seconds;
} prep_phase;
typedef struct {
    uint64_t sent, received;
    double seconds;
    size_t batch, batches, candidates;
    unsigned combine, sacrifice;
    uint64_t prime, cut;
    /* BANK: last scalar bank's bounds. LEAKY: sums over declared calls. */
    double log2_correctness, log2_leakage;
    prep_mode mode;
    unsigned statistical_bits;
    size_t product_calls;
    /* Disjoint phase counters. Setup prepays all planned COT traffic;
     * draw counters can therefore be zero. Triple protocol excludes COTs.
     * BANK: the candidate and triple counters grow as products consume
     * banks; the bank fields hold the plan until the last bank finishes.
     */
    prep_phase control, setup, mask_cots, candidate_cots;
    prep_phase triple_protocol, products, openings;
    uint64_t predicted_triple_bytes, planned_cots;
    /* BANK only: star bank parameters (zero when scalar-only). */
    size_t star_batch, star_batches, star_candidates;
    unsigned star_combine, star_sacrifice;
    uint64_t star_prime, star_cut;
    double star_log2_correctness, star_log2_leakage;
    /* BANK: exact log2 sum of errors across all star and scalar banks. */
    double total_log2_error;
    /* BANK: peak candidate aShare storage (bytes) for one bank build. */
    uint64_t peak_candidate_bytes;
} prep_stats;
/* Network-free BANK plan at the whole-session budget. cap=0 selects the
 * default. Returns 0/-1; fills bank parameters and exact protocol bytes
 * across both parties, excluding COT/setup and product openings. */
int prep_bank_plan(size_t products, size_t cap, prep_stats *stats);
/* Network-free two-kind (star + scalar) BANK plan under one declared
 * batch count and one 2^-65 total error budget. When force_stars == 0,
 * falls back to scalar-only for all 2*stars + scalars products if
 * two-kind is not cheaper or drops a kind to B >= 5 against scalar B <= 4.
 * Returns 0/-1. */
int prep_bank_plan_mixed(size_t stars, size_t scalars, size_t cap,
                         int force_stars, prep_stats *stats);
/* Blocking two-party generation over emp NetIO. Party 0 listens at
 * port+2; party 1 at port+1. Both call with identical counts and batch.
 * Protocol/transport failures terminate the process; never reuse material
 * after any failure. Returns NULL for invalid local options/allocation.
 * Counts are capped at 2^27. Workers must be >=2 for protocol progress.
 * The session has a 2^-64 whole-preprocessing statistical target.
 * The combined protocol error reserves at least one statistical bit
 * below the target for other authentication/check events.
 */
prep_session *prep_create(const prep_options *options);
void prep_destroy(prep_session *session);
gc_block prep_delta(const prep_session *session);
/* Public seed for one garbling; circuit_id must be unique within a
 * direction. Use distinct ids for KRRW and WRK or any repeated garbling.
 */
gc_block prep_hash_seed(const prep_session *session, unsigned garbler,
                        uint64_t circuit_id);
const prep_bit *prep_masks(const prep_session *session);
void prep_get_stats(const prep_session *session, prep_stats *stats);
prep_bit prep_xor(prep_bit a, prep_bit b);
prep_bit prep_public(const prep_session *session, unsigned bit);
/* Both parties call in identical order, with the same public n. Consumes
 * n fresh products from the selected protocol. BANK generates its triple
 * banks here, as products consume them (each bank completes its checks
 * before any of its triples is used), and checks two masked
 * differences; LEAKY runs the declared function-dependent call. Each
 * call returns authenticated products. Inputs/output must not overlap.
 * At most 2^32 opened bits are permitted through prep_open (including
 * the BANK masked differences). LEAKY checks its native openings. */
int prep_multiply(prep_session *session, size_t n, const prep_bit *a,
                  const prep_bit *b, prep_bit *product);
/* Both parties call in identical order with the same public n. Consumes
 * n star pairs: product0[k] = a0[k] * b0[k], product1[k] = a1[k] * b1[k].
 * Both gates of every star must share the exact same first input wire
 * (a0[k] == a1[k]); any mismatch aborts before any opening leaves.
 * Falls back to 2*n scalar triples when the session planned scalar banks
 * only. Inputs/outputs must not overlap. */
int prep_multiply_stars(prep_session *session, size_t n,
                        const prep_bit *a0, const prep_bit *a1,
                        const prep_bit *b0, const prep_bit *b1,
                        prep_bit *product0, prep_bit *product1);
/* Test diagnostics immediately before the next opening-tag comparison.
 * The observer runs after all opening traffic and is cleared after use.
 * It may snapshot counters but must not invoke a protocol operation. */
void prep_observe_next_open(prep_session *session,
                            void (*observer)(void *), void *context);
/* Public authenticated opening; reveals exactly these bits. */
int prep_open(prep_session *session, size_t n, const prep_bit *bits,
              uint8_t *opened);
/* Caller owns 6*n blocks and n bytes. For role garbler, primary is Q on
 * (a,b,product XOR out), check is own MAC on (b,a,product XOR out).
 * For role evaluator, primary is own MAC on (b,a,product XOR out),
 * check is own key on that same order, packed holds own three bits.
 * These are the exact gc_material / WRK layouts. */
typedef struct {
    gc_material primary, check;
    const uint8_t *packed;
} prep_material;
int prep_pack(const prep_session *session, unsigned garbler, size_t n,
              const prep_bit *a, const prep_bit *b,
              const prep_bit *product, const prep_bit *out,
              gc_block *storage, uint8_t *packed, prep_material *material);
/* Exactly 64 unpinned coordinates plus the share-value bit. */
gc_block prep_wrk_window(void);
/* Compact WRK rows for prep_wrk_window: two full blocks plus three
 * 65-bit rows per AND. Size returns SIZE_MAX on overflow. Arrays and
 * byte buffer must not overlap. Encode rejects nonzero omitted bits;
 * decode requires exact length and zero high padding. Returns 0/-1. */
size_t prep_wrk_payload_size(size_t n);
int prep_wrk_encode(void *dst, size_t capacity, gc_wrk_rows rows,
                    size_t n);
int prep_wrk_decode(gc_wrk_rows rows, size_t n, const void *src,
                    size_t length);
#ifdef __cplusplus
}
#endif
#endif
