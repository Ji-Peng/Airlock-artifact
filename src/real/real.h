/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Two-party preprocessing of one instance (B query slots) for the online
 * decapsulation protocol, replacing the test dealer.
 *
 * Material sources:
 *  - authenticated bits and AND triples under both parties' global keys
 *    (prep session): wire masks of every circuit, products of the AND
 *    input masks, the twelve bits of every arithmetic mask value, the
 *    fresh bits of the conversion proof;
 *  - authenticated shares mod q (arith session): the w-mask rho, the
 *    output masks r of y_hat and the re-encryption masks rho' of every
 *    slot, the binding pads a (of s) and m (of e), and the proof masks of
 *    the conversion proof;
 *  - the conversion proof (one proof per direction for all values of the
 *    instance) binds the bits to the arithmetic values; the mod-q sums of
 *    the two parties' bits are computed on authenticated triples and
 * become the masks of the circuit input wires that carry rho, r and rho'.
 *
 * Checks done here before the long-term shares are committed:
 * preprocessing checks of the prep session, the conversion proofs, the MAC
 * checks of the Beaver openings of the share additions, the MAC-checked
 * openings of phi = L(r) - rho', of P0's y_hat output-mask shares to P1
 * and of the peer's mask shares of every private and bound input wire to
 * its owner.
 *
 * Share commitment: s^i (normal domain) as the opening d^i = s^i - a^i of
 * an arithmetic pad a^i (with bit form), z^i and omega^i as derandomised
 * Boolean authenticated bits. Binding: the bound-input openings of z^i in
 * every beta_J slot and of z^i, omega^i in the binding circuit; the
 * coin-free opening of E^i = e^i + m^i, where e^0 = t - A s^0 and
 * e^1 = -A s^1 are public linear functions of the committed s^i; the
 * binding circuit (per-gate checks, garbled by P1) tests every coefficient
 * of s = D + a and of -e = m - E in [-eta1, eta1] and H(z || omega) = C_z
 * (a = a^0 + a^1 and m = m^0 + m^1 are summed on triples offline) and
 * outputs only b_bind, opened by the evaluator first (masked bit, output
 * label hash, mask share) and by the garbler after.
 */

#ifndef TDEC_REAL_H
#define TDEC_REAL_H

#include <stddef.h>
#include <stdint.h>

#include "online.h"
#include "store.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Faults for negative tests; each is applied by one fixed party. */
typedef enum {
    TDEC_REAL_TAMPER_NONE = 0,
    /* P0 flips the designated bit of one AND row of alpha (slot 0). */
    TDEC_REAL_TAMPER_ALPHA_ROW,
    /* P1 flips the designated bit of one AND row of beta_J (slot 0). */
    TDEC_REAL_TAMPER_BETA_J_ROW,
    /* P1 flips one selected bit of a per-gate check row of beta_tail. */
    TDEC_REAL_TAMPER_BETA_TAIL_ROW,
    /* P0 flips one of its y_hat output-mask shares opened to P1. */
    TDEC_REAL_TAMPER_YHAT_MASK,
    /* P1 flips one of its private-input mask shares opened to P0. */
    TDEC_REAL_TAMPER_INPUT_MASK,
    /* P0 commits a bit pattern different from its arithmetic value. */
    TDEC_REAL_TAMPER_CONV_BIT,
    /* P0 opens a wrong component of phi. */
    TDEC_REAL_TAMPER_PHI,
    /* P0 commits s'^0 = s^0 + 1 in one coefficient (step 3). */
    TDEC_REAL_TAMPER_BIND_S,
    /* P0 commits z'^0 with one bit flipped (step 3). */
    TDEC_REAL_TAMPER_BIND_Z,
    /* P1 commits omega'^1 with one bit flipped (step 3). */
    TDEC_REAL_TAMPER_BIND_OMEGA,
    /* P0 flips one masked bit of its bound-input opening. */
    TDEC_REAL_TAMPER_BOUND_OPEN,
    /* P0 opens a wrong component of E^0. */
    TDEC_REAL_TAMPER_E_OPEN,
    /* P1 flips one selected bit of a check row of the binding circuit. */
    TDEC_REAL_TAMPER_BIND_ROW,
    /* P0 announces the complement of the masked output bit of b_bind. */
    TDEC_REAL_TAMPER_BIND_LABEL,
    TDEC_REAL_TAMPER_KEYGEN_ROW,
    TDEC_REAL_TAMPER_KEYGEN_T,
    TDEC_REAL_TAMPER_KEYGEN_CZ,
    /* P0 changes a share in the first Beaver opening of an addition. */
    TDEC_REAL_TAMPER_ADD_OPEN
} tdec_real_tamper_t;

/* Stage at which an instance failed (0 if it did not). */
typedef enum {
    TDEC_REAL_STAGE_NONE = 0,
    TDEC_REAL_STAGE_PREP,
    TDEC_REAL_STAGE_COMMIT,
    TDEC_REAL_STAGE_CONV,
    TDEC_REAL_STAGE_ADD,
    TDEC_REAL_STAGE_GARBLE,
    TDEC_REAL_STAGE_OPEN,
    /* Step 3: commitments of s, z, omega. */
    TDEC_REAL_STAGE_SHARES,
    /* Step 4: bound-input openings of z and omega. */
    TDEC_REAL_STAGE_BOUND,
    /* Step 4: opening of E^i. */
    TDEC_REAL_STAGE_E,
    /* Step 4: per-gate checked evaluation of the binding circuit. */
    TDEC_REAL_STAGE_BIND_EVAL,
    /* Step 4: output-label check and mask openings of b_bind. */
    TDEC_REAL_STAGE_BIND_OPEN,
    /* Step 4: b_bind = 0. */
    TDEC_REAL_STAGE_BIND_FALSE,
    /* Durable consume-before-send store check or I/O failure. */
    TDEC_REAL_STAGE_STORE,
    /* Peer protocol mode or preprocessing plan mismatch. */
    TDEC_REAL_STAGE_MODE
} tdec_real_stage_t;

/* A caller-owned attempt budget. The record callback must durably log the
 * attempt before returning success, outside the rollback domain. Status is
 * 0 before an attempt, 1 after success, and -1 after failure. attempts and
 * done must be loaded from that log at start-up: the bound on attempts
 * holds only across restarts if the count survives them, and no attempt
 * starts once a key has been delivered (done). At most 65535 attempts,
 * and key identifiers below 2^48. */
typedef struct {
    uint64_t attempts, limit;
    void *ctx;
    int (*record)(void *ctx, uint64_t key_id, uint64_t attempt,
                  int status);
    int done;
} tdec_keygen_guard_t;

typedef struct {
    unsigned party;
    /* KeyGen mode; instance setup uses the loaded circuits and key mode.
     */
    tdec_mode_t mode;
    const char *peer_ipv4;
    /* prep uses port+1 and port+2, the arithmetic layer port+3 and the
     * offline message channel port+4. */
    unsigned port;
    unsigned workers;
    size_t slots;
    uint64_t inst_id;
    gc_backend backend;
    tdec_real_tamper_t tamper;
    /* Directory holding binding_<paramset>.bristol and its layout. */
    const char *circuit_dir;
    /* Maximum width of one triple bank of the prep session (0: the prep
     * default). Smaller banks lower the peak memory of preprocessing at
     * the same statistical target and slightly more traffic. */
    size_t prep_batch;
    /* Optional durable consume-before-send store (rule S1). When non-NULL,
     * tdec_real_offline registers inst_id against the store's monotonic
     * counter, records offline checkpoints with batched fdatasync, and
     * attaches the store to every output slot so online execution durably
     * consumes each slot before sending F1 (P1) or F2 (P0). */
    tdec_store_t *store;
    /* Required for dealer-free key generation, unused by instance setup.
     */
    tdec_keygen_guard_t *keygen_guard;
    /* Force star triple banks even when scalar-only would be cheaper
     * (test and benchmark option; 0 selects the automatic planner). */
    uint8_t prep_force_stars;
} tdec_real_options_t;

typedef struct {
    uint64_t sent, received;
    double seconds;
} tdec_real_phase_t;

typedef struct {
    size_t masks, triples, adder_ands, conv_values, conv_fresh;
    /* Traffic sent/received by this party per phase. */
    /* Bits and COT setup (triple banks run in add and garble). */
    tdec_real_phase_t prep;
    /* COT setup part of prep. */
    tdec_real_phase_t prep_setup;
    /* Triple protocol of all banks, without COTs. */
    tdec_real_phase_t prep_triples;
    /* Bit derandomisation + arith commit. */
    tdec_real_phase_t commit;
    /* Both conversion proofs. */
    tdec_real_phase_t conv;
    /* Share additions on triples. */
    tdec_real_phase_t add;
    /* Products of AND masks + tables. */
    tdec_real_phase_t garble;
    /* Phi and mask openings. */
    tdec_real_phase_t open;
    /* Steps 3 and 4: share commitments, bound inputs, E, b_bind. */
    tdec_real_phase_t bind;
    tdec_real_phase_t total;
    /* Garbled rows and input labels sent. */
    uint64_t table_bytes;
    long peak_rss_kb;
    /* Peak resident set size right after the prep session was built
     * (masks and COT setup; the banks come later). */
    long rss_prep_kb;
    /* Triple banks of the prep session: count, width, bucket size. */
    size_t prep_banks, prep_bank_width;
    unsigned prep_combine;
    /* AND gates of the binding circuit. */
    size_t bind_ands;
    /* tdec_real_stage_t of a failed instance. */
    int fail_stage;
    uint64_t deviation_ns;
    uint64_t abort_ns;
    /* Bytes sent plus received by this party from the start of step 3
     * up to the end of the b_bind opening (or the failure). */
    uint64_t bind_bytes;
    /* Star triple pairs and star bank summary (zero when scalar-only). */
    size_t stars;
    size_t prep_star_banks, prep_star_bank_width;
    unsigned prep_star_combine;
} tdec_real_stats_t;

/* Number of AND gates of one mod-q share addition. */
size_t tdec_real_adder_ands(void);

/*
 * Run the preprocessing, share commitment and binding of one instance at
 * party o->party. key carries the party's long-term shares (s, z, omega
 * and the public C_z) on input and receives the authenticated form of its
 * s share (lambda, s_mac, s_key); auth = 1 is set only after b_bind = 1,
 * so no slot of an instance can be used before its binding check passed.
 * slots points to o->slots structs of type tdec_slot_p0_t for alpha
 * garblers/beta evaluators, or tdec_slot_p1_t for the peer. Server-1
 * requester slots swap these circuit roles between physical servers.
 * options.party and key.party retain the physical identity. exec is a
 * compiled execution context of this
 * party (used for garbling). Returns 0 on success; any failed check
 * returns -1 and the instance must be discarded.
 */
int tdec_real_offline(const tdec_real_options_t *o,
                      const tdec_online_circuits_t *circs,
                      tdec_party_exec_ctx_t *exec, tdec_party_key_t *key,
                      void *slots, tdec_real_stats_t *stats);

/* One fresh dealer-free key-generation attempt. Returns long-term shares
 * with auth=0; the first instance must bind them before use. No failed
 * attempt may be resumed. The required guard caps and logs attempts. */
int tdec_real_keygen(const tdec_real_options_t *o, lat_paramset_t ps,
                     tdec_party_key_t *key, tdec_real_stats_t *stats);

#ifdef __cplusplus
}
#endif

#endif
