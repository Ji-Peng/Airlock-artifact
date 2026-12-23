/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Two-party online phase for threshold ML-KEM decapsulation, using
 * authenticated preprocessing or dealer-generated test fixtures.
 *
 * The preprocessing boundary is isolated into one per-party slot struct
 * (tdec_slot_p0_t, tdec_slot_p1_t) holding strictly the material that
 * party would possess after offline preprocessing.
 */

#ifndef TDEC_ONLINE_H
#define TDEC_ONLINE_H

#include <stddef.h>
#include <stdint.h>

#include "gc.h"
#include "lattice.h"
#include "net.h"
#include "store.h"
#include "zk.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TDEC_ONLINE_MAX_GROUPS 32U
#define TDEC_ONLINE_NAME_MAX 48U
#define TDEC_ONLINE_HASH_BYTES 32U
#define TDEC_ONLINE_KEY_BYTES 32U
#define TDEC_ONLINE_OUT_BITS 512U
#define TDEC_ONLINE_OUT_BYTES 64U
#define TDEC_ONLINE_MAX_EK_BYTES 1568U
#define TDEC_ONLINE_MAX_CT_BYTES 1568U

typedef enum { TDEC_MODE_E = 0, TDEC_MODE_A = 1 } tdec_mode_t;

/* The requester type is fixed when a slot is preprocessed. */
typedef enum {
    TDEC_REQUESTER_EXTERNAL = 0,
    TDEC_REQUESTER_P0,
    TDEC_REQUESTER_P1
} tdec_requester_role_t;

typedef enum {
    TDEC_WCLS_UNKNOWN = 0,
    TDEC_WCLS_CONST,
    TDEC_WCLS_PUBLIC_CONST,
    TDEC_WCLS_PUBLIC_ONLINE,
    TDEC_WCLS_PARTY0,
    TDEC_WCLS_PARTY1,
    TDEC_WCLS_SECRET,
    TDEC_WCLS_CROSS,
    TDEC_WCLS_PUBLIC_OUTPUT,
    TDEC_WCLS_BOUND,
    TDEC_WCLS_AUTH_SHARE
} tdec_wire_class_t;

typedef struct {
    char name[TDEC_ONLINE_NAME_MAX];
    uint32_t start;
    uint32_t length;
    uint32_t wire_start;
    tdec_wire_class_t wire_class;
} tdec_wire_group_t;

typedef struct {
    char name[TDEC_ONLINE_NAME_MAX];
    uint32_t num_wires;
    uint32_t num_inputs;
    uint32_t num_outputs;
    size_t num_gates;
    size_t and_count;
    size_t n_inputs;
    tdec_wire_group_t inputs[TDEC_ONLINE_MAX_GROUPS];
    size_t n_outputs;
    tdec_wire_group_t outputs[TDEC_ONLINE_MAX_GROUPS];
} tdec_circuit_layout_t;

/* Loaded Bristol circuit together with its validated wire layout. */
typedef struct {
    gc_circuit circuit;
    tdec_circuit_layout_t layout;
} tdec_loaded_circuit_t;

/*
 * Circuit bundle for one ML-KEM parameter set (immutable templates shared
 * across slots; each executing thread owns its own compiled scratch).
 */
typedef struct {
    lat_paramset_t ps;
    tdec_mode_t mode;
    zk_plan *rejection_plan;
    size_t zk_fresh_count, zk_correction_size;
    tdec_requester_role_t requester;
    lat_params_t params;
    tdec_loaded_circuit_t alpha;
    tdec_loaded_circuit_t beta_j;
    tdec_loaded_circuit_t beta_tail;
    /* Cached group offsets verified against the JSON layouts. */
    uint32_t a_w_l, a_w_r, a_w_wrap, a_h, a_rho, a_r;
    uint32_t a_out_yhat, a_out_kprime;
    uint32_t bj_c, bj_z0, bj_z1;
    uint32_t bj_out_kbar;
    uint32_t bt_u_l, bt_u_r, bt_u_wrap, bt_v_l, bt_v_r, bt_v_wrap;
    uint32_t bt_rhop, bt_kbar, bt_kprime;
    uint32_t bt_kr0, bt_kpr0, bt_kr1, bt_kpr1;
    uint32_t bt_out_k, bt_out_tau, bt_out_nu;
} tdec_online_circuits_t;

/* Per-party compiled execution contexts (thread-private scratch). */
typedef struct {
    gc_compiled *alpha_cc;
    gc_compiled *beta_j_cc;
    gc_compiled *beta_tail_cc;
    /* Reusable per-party online scratch buffers (allocated once). */
    uint8_t *f1_buf;
    uint8_t *f2a_buf;
    uint8_t *f2b_buf;
    uint8_t *f3_buf;
    uint8_t *f3_plain;
    uint8_t *zk_req_buf;
    uint8_t *yhat_bits_dec;
    uint16_t *yhat_coeffs;
    uint8_t *beta_bounds_bits;
    uint8_t *hash_scratch;
    size_t hash_scratch_cap;
    /* P1 scratch. */
    gc_block *a_in_lbl;
    uint8_t *a_in_mask;
    gc_block *a_out_lbl;
    uint8_t *a_out_mask;
    uint8_t *c_bit_arr;
    /* P0 scratch. */
    gc_block *bj_in_lbl;
    uint8_t *bj_in_mask;
    uint8_t *alpha_in_mask;
    uint8_t *alpha_out_mask;
    gc_block *alpha_exp_lbl;
    uint8_t *yhat_mask_p1;
    gc_block *bt_in_lbl;
    uint8_t *bt_in_mask;
    /* Masked values of both inputs of every AND gate (deferred-check
     * witnesses): alpha and beta_J. */
    uint8_t *a_la, *a_lb;
    uint8_t *j_la, *j_lb;
    uint8_t *j_out_mask;
    /* Wire scratch of the per-gate checked beta_tail evaluation. */
    gc_block *bt_wires;
    uint8_t *bt_wmask;
    lat_sk_share_t zero_share;
} tdec_party_exec_ctx_t;

/* Coordinates of an element of F_{q^6} (arithmetic MACs and keys). */
#define TDEC_FE_DEG 6U

/* Long-term key material held by one server party. */
typedef struct {
    lat_paramset_t ps;
    unsigned party;
    tdec_mode_t mode;
    lat_sk_share_t s_share;
    uint8_t z_share[TDEC_ONLINE_KEY_BYTES];
    /* Share of the commitment randomness omega and the public commitment
     * C_z = SHA3-256(z || omega), both fixed when the key is created. */
    uint8_t omega_share[TDEC_ONLINE_KEY_BYTES];
    uint8_t c_z[TDEC_ONLINE_HASH_BYTES];
    uint8_t ek[TDEC_ONLINE_MAX_EK_BYTES];
    size_t ek_bytes;
    uint8_t h[TDEC_ONLINE_HASH_BYTES];
    lat_reenc_key_t reenc_key;
    /*
     * Authenticated key share (two-party preprocessing; unused by the
     * dealer). lambda is this party's arithmetic global key; s_mac holds
     * the MAC coordinates of its own s share under the peer's key, s_key
     * the key coordinates on the peer's s share, each as an NTT-domain
     * vector so that the linear map of w acts on them directly.
     */
    int auth;
    /* Canonical NTT coefficients (FIPS 203 order) of the s share. */
    uint16_t s_hat[LAT_MAX_K * LAT_N];
    uint16_t lambda[TDEC_FE_DEG];
    lat_sk_share_t s_mac[TDEC_FE_DEG];
    lat_sk_share_t s_key[TDEC_FE_DEG];
} tdec_party_key_t;

/*
 * Per-slot preprocessing state of the alpha garbler/beta evaluator.
 * This is physical P0 except in server-1 requester slots.
 * Strictly excludes P1's secrets (Delta_1, mu^1, r, mu', z^1, P1's output
 * mask shares).
 */
typedef struct {
    lat_paramset_t ps;
    uint64_t inst_id;
    uint32_t slot_id;
    int consumed;
    tdec_requester_role_t requester;

    gc_block delta0;
    uint16_t mu0[LAT_N];
    uint16_t phi[(LAT_MAX_K + 1U) * LAT_N];

    /* Alpha garbler view (P0 garbles alpha offline under Delta_0). */
    gc_block *alpha_pub_in_zero;
    gc_block *alpha_out_zero;
    uint8_t *alpha_yhat_mask_p0;

    /* Beta_J evaluator view (garbled offline by P1 under Delta_1). */
    gc_ctx beta_j_ctx;
    gc_material beta_j_eval_mat;
    gc_block *beta_j_mat_storage;
    gc_rows beta_j_rows;
    gc_block beta_j_z0_active[256];
    uint8_t beta_j_z0_masked[256];
    gc_block beta_j_z1_active[256];
    uint8_t beta_j_z1_masked[256];

    /* Beta_tail evaluator view (garbled offline by P1 under Delta_1). */
    gc_ctx beta_tail_ctx;
    gc_material beta_tail_eval_mat;
    gc_block *beta_tail_mat_storage;
    gc_rows beta_tail_rows;
    gc_block *beta_tail_rhop_active;
    uint8_t beta_tail_kr0_mask[128];
    uint8_t beta_tail_kpr0_mask[128];
    uint8_t beta_tail_out_mask_p0[TDEC_ONLINE_OUT_BITS];

    /*
     * Two-party preprocessing (real != 0): arithmetic MAC material of the
     * w-mask, deferred-check witnesses (three blocks per AND gate in
     * scheduled order: S(sigma)+S(out), S(b), S(a)), keys on P1's y_hat
     * output-mask shares under Delta_0, and the per-gate checked beta_tail
     * evaluator material (MACs then keys, own bits, rows).
     */
    struct tdec_rejection_seeds *zk_seeds;
    tdec_mode_t mode;
    prep_bit *zk_fresh;
    size_t zk_fresh_count;
    prep_bit zk_z[256];
    prep_bit kbar_mask[256];
    /* P1 receives P0 mask bits; P0 keeps its own bits. */
    uint8_t kbar_mask0[256];
    int real;
    uint16_t rho_mac[TDEC_FE_DEG][LAT_N];
    uint16_t rho_key[TDEC_FE_DEG][LAT_N];
    gc_block *alpha_wit;
    gc_block *yhat_key;
    gc_block output_key[256];
    int output_verified;
    gc_block *beta_j_wit;
    gc_wrk_ctx beta_tail_wrk;
    gc_block *beta_tail_wrk_storage;
    uint8_t *beta_tail_wrk_bits;
    gc_wrk_rows beta_tail_wrk_rows;
    /* Optional durable consume-before-send store (NULL in dealer mode). */
    tdec_store_t *store;
} tdec_slot_p0_t;

/*
 * Per-slot preprocessing state of the alpha evaluator/beta garbler.
 * This is physical P1 except in server-1 requester slots.
 * Strictly excludes P0's secrets (Delta_0, mu^0, z^0, P0's beta output
 * mask shares).
 */
typedef struct {
    lat_paramset_t ps;
    uint64_t inst_id;
    uint32_t slot_id;
    int consumed;
    tdec_requester_role_t requester;

    gc_block delta1;
    uint16_t mu1[LAT_N];
    uint16_t phi[(LAT_MAX_K + 1U) * LAT_N];

    /* Alpha evaluator view (garbled offline by P0 under Delta_0). */
    gc_ctx alpha_ctx;
    gc_material alpha_eval_mat;
    gc_block *alpha_mat_storage;
    gc_rows alpha_rows;
    gc_block alpha_h_active[256];
    gc_block *alpha_rho_active;
    gc_block *alpha_r_active;
    uint8_t *alpha_yhat_mask_p0;
    uint8_t *alpha_yhat_mask_p1;

    /* Beta_J garbler view (P1 garbles beta_J offline under Delta_1). */
    gc_block *beta_j_c_zero;

    /* Beta_tail garbler view (P1 garbles beta_tail offline under Delta_1).
     */
    gc_block *beta_tail_bounds_zero;
    gc_block beta_tail_kbar_zero[256];
    gc_block beta_tail_kprime_zero[256];
    gc_block beta_tail_kr0_zero[128];
    gc_block beta_tail_kpr0_zero[128];
    gc_block beta_tail_kr1_zero[128];
    gc_block beta_tail_kpr1_zero[128];
    uint8_t beta_tail_kr1_mask[128];
    uint8_t beta_tail_kpr1_mask[128];
    uint8_t beta_tail_out_mask_p1[TDEC_ONLINE_OUT_BITS];

    /*
     * Two-party preprocessing (real != 0): arithmetic MAC material of the
     * w-mask, deferred-check witnesses of alpha (evaluator view) and
     * beta_J (garbler view), MACs of own y_hat output-mask shares under
     * Delta_0, and the masked bits of the z input wires of beta_J.
     */
    struct tdec_rejection_seeds *zk_seeds;
    tdec_mode_t mode;
    prep_bit *zk_fresh;
    size_t zk_fresh_count;
    prep_bit zk_z[256];
    prep_bit kbar_mask[256];
    /* P1 receives P0 mask bits; P0 keeps its own bits. */
    uint8_t kbar_mask0[256];
    int real;
    uint16_t rho_mac[TDEC_FE_DEG][LAT_N];
    uint16_t rho_key[TDEC_FE_DEG][LAT_N];
    gc_block *alpha_wit;
    gc_block *yhat_mac;
    gc_block output_mac[256];
    gc_block *beta_j_wit;
    uint8_t beta_j_z0_masked[256];
    uint8_t beta_j_z1_masked[256];
    /* Optional durable consume-before-send store (NULL in dealer mode). */
    tdec_store_t *store;
} tdec_slot_p1_t;

/* Requester-generated query inputs (Flight 0). */
typedef struct {
    uint64_t qid;
    uint32_t requester_id;
    lat_paramset_t ps;
    size_t ct_bytes;
    uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES];
    gc_block k_r;
    gc_block kp_r;
    gc_block k_r0;
    gc_block kp_r0;
    gc_block k_r1;
    gc_block kp_r1;
} tdec_req_query_t;

/* Message sent from P1 to R alongside Flight 3. */
typedef struct {
    uint8_t enc_mask_p1[TDEC_ONLINE_OUT_BYTES];
} tdec_p1_to_r_t;

/* Message sent from P0 to R after evaluating beta_tail. */
typedef struct {
    uint8_t masked_xor_p0[TDEC_ONLINE_OUT_BYTES];
    uint8_t rel_key[TDEC_ONLINE_HASH_BYTES];
} tdec_p0_to_r_t;

/* Optional fault-injection configuration for negative tests. */
typedef enum {
    TDEC_TAMPER_NONE = 0,
    TDEC_TAMPER_F1_BIT,
    TDEC_TAMPER_F2A_BIT,
    TDEC_TAMPER_F2B_BIT,
    TDEC_TAMPER_F3_CLEAR_BIT,
    TDEC_TAMPER_F3_SEALED_BIT,
    TDEC_TAMPER_F3_BETA_LABEL_BIT,
    TDEC_TAMPER_P1_TO_R_BIT,
    TDEC_TAMPER_P0_TO_R_BIT,
    TDEC_TAMPER_H_AGREEMENT,
    TDEC_TAMPER_DELTA1_MAC,
    TDEC_TAMPER_DELTA0_MAC,
    TDEC_TAMPER_DELTA1_RANGE,
    TDEC_TAMPER_DELTA0_RANGE,
    TDEC_TAMPER_ALPHA_PUBLIC_LABEL,
    TDEC_TAMPER_J_PUBLIC_LABEL,
    TDEC_TAMPER_BETA_PUBLIC_LABEL,
    TDEC_TAMPER_J_CLAIM,
    TDEC_TAMPER_J_ANSWER,
    TDEC_TAMPER_YHAT_MAC,
    TDEC_TAMPER_LABEL_PROOF,
    TDEC_TAMPER_KPRIME_PROOF,
    TDEC_TAMPER_RELEASE_KEY,
    TDEC_TAMPER_RELEASE_TAG,
    TDEC_TAMPER_RELEASE_CHECK,
    TDEC_TAMPER_SERVER_MASK_MAC,
    TDEC_TAMPER_SERVER_TIMEOUT,
    TDEC_TAMPER_ZK_CORRECTION,
    TDEC_TAMPER_ZK_RESPONSE,
    TDEC_TAMPER_KBAR_OPENING,
    TDEC_TAMPER_KBAR_LABEL,
    TDEC_TAMPER_ZK_SEED_REUSE,
    TDEC_TAMPER_ZK_F1_TRUNCATE
} tdec_tamper_kind_t;

typedef struct {
    tdec_tamper_kind_t kind;
    size_t bit_index;
} tdec_tamper_cfg_t;

/* Failure diagnostics; zero means the query completed at this server. */
typedef enum {
    TDEC_ONLINE_STAGE_NONE = 0,
    TDEC_ONLINE_STAGE_TRANSPORT,
    TDEC_ONLINE_STAGE_H,
    TDEC_ONLINE_STAGE_DELTA_RANGE,
    TDEC_ONLINE_STAGE_DELTA_MAC,
    TDEC_ONLINE_STAGE_J,
    TDEC_ONLINE_STAGE_SEAL,
    TDEC_ONLINE_STAGE_YHAT_MAC,
    TDEC_ONLINE_STAGE_LABEL,
    TDEC_ONLINE_STAGE_YHAT_RANGE,
    TDEC_ONLINE_STAGE_TAIL,
    TDEC_ONLINE_STAGE_OUTPUT_MASK,
    TDEC_ONLINE_STAGE_ZK,
    TDEC_ONLINE_STAGE_KBAR,
    TDEC_ONLINE_STAGE_ZK_SEED
} tdec_online_stage_t;

/* Per-query byte and timing statistics. */
typedef struct {
    int fail_stage;
    /* H disagreement consumes one slot; other server failures end the
     * instance. The caller owns the instance lifecycle. */
    int slot_failure;
    unsigned zk_commits, zk_challenges;
    int zk_commit_durable, zk_masks_erased;
    uint64_t deviation_ns;
    uint64_t abort_ns;
    uint64_t sent_before_abort;
    uint64_t f0_r_to_p0_bytes;
    uint64_t f0_r_to_p1_bytes;
    uint64_t zk_req_bytes;
    uint64_t f1_bytes;
    uint64_t f2a_bytes;
    uint64_t f2b_bytes;
    uint64_t f2_bytes;
    uint64_t f3_clear_bytes;
    uint64_t f3_sealed_bytes;
    uint64_t f3_bytes;
    uint64_t s2s_total_bytes;
    uint64_t p1_to_r_bytes;
    uint64_t p0_to_r_bytes;
    uint64_t r_latency_ns;
    uint64_t p0_cpu_ns;
    uint64_t p1_cpu_ns;
    uint64_t p0_w_ns;
    uint64_t p0_j_ns;
    uint64_t p0_f3_ns;
    uint64_t p0_tail_ns;
    uint64_t p1_f1_ns;
    uint64_t p1_alpha_ns;
    uint64_t p1_f3_ns;
    /* Durable store consume + fdatasync latency (ns). */
    uint64_t p0_store_ns;
    uint64_t p1_store_ns;
    /* Wall-clock monotonic timestamps (ns) along the critical path. */
    uint64_t ts_r_start;
    uint64_t ts_p1_enter;
    uint64_t ts_p1_alloc;
    uint64_t ts_p1_f1_ready;
    uint64_t ts_p1_f1_sent;
    uint64_t ts_p1_f2a_recv;
    uint64_t ts_p1_alpha_prep;
    uint64_t ts_p1_alpha_eval;
    uint64_t ts_p1_f2b_recv;
    uint64_t ts_p1_j_chk;
    uint64_t ts_p1_reenc;
    uint64_t ts_p1_wit_lbl;
    uint64_t ts_p1_seal;
    uint64_t ts_p1_f3_sent;
    uint64_t ts_p0_enter;
    uint64_t ts_p0_alloc;
    uint64_t ts_p0_f1_recv;
    uint64_t ts_p0_f2a_ready;
    uint64_t ts_p0_f2a_sent;
    uint64_t ts_p0_j_eval;
    uint64_t ts_p0_j_pack;
    uint64_t ts_p0_f2b_sent;
    uint64_t ts_p0_f3c_recv;
    uint64_t ts_p0_eval_masks;
    uint64_t ts_p0_lbl_proof;
    uint64_t ts_p0_f3s_recv;
    uint64_t ts_p0_seal_open;
    uint64_t ts_p0_reenc;
    uint64_t ts_p0_tail_eval;
    uint64_t ts_r_end;
    /* Optional transcript digest computed only when record_transcript!=0.
     */
    int record_transcript;
    uint8_t transcript_hash[TDEC_ONLINE_HASH_BYTES];
} tdec_online_stats_t;

/* Parse a single .layout.json file. Returns 0 on success, -1 on error. */
int tdec_layout_load_file(const char *json_path,
                          tdec_circuit_layout_t *out);

/* Look up an input/output group by name in a loaded layout. */
const tdec_wire_group_t *tdec_layout_find_input(
    const tdec_circuit_layout_t *layout, const char *name);
const tdec_wire_group_t *tdec_layout_find_output(
    const tdec_circuit_layout_t *layout, const char *name);

/* Load <dir>/<prefix>_<paramset slug>.bristol with its layout JSON. */
int tdec_loaded_circuit_load(tdec_loaded_circuit_t *out, lat_paramset_t ps,
                             const char *circuit_dir, const char *prefix);
void tdec_loaded_circuit_free(tdec_loaded_circuit_t *c);

/* Load alpha_online, beta_j, beta_tail Bristol + layout JSON from dir. */
int tdec_online_circuits_load(tdec_online_circuits_t *out,
                              lat_paramset_t ps, const char *circuit_dir);
/* Server slots output only K and authenticate the released mask shares. */
int tdec_online_circuits_load_typed(tdec_online_circuits_t *out,
                                    lat_paramset_t ps, const char *dir,
                                    tdec_requester_role_t requester);
/* Mode A fixes physical P1 as rejection prover and physical P0 as
 * verifier. */
int tdec_online_circuits_load_mode(tdec_online_circuits_t *out,
                                   lat_paramset_t ps, const char *dir,
                                   tdec_requester_role_t requester,
                                   tdec_mode_t mode);
void tdec_online_circuits_free(tdec_online_circuits_t *circs);

/* Allocate/free thread-private compiled execution contexts for a party. */
int tdec_party_exec_ctx_init(tdec_party_exec_ctx_t *ctx,
                             const tdec_online_circuits_t *circs,
                             unsigned party);
void tdec_party_exec_ctx_free(tdec_party_exec_ctx_t *ctx);

/* Free per-slot preprocessing structs. */
void tdec_slot_p0_free(tdec_slot_p0_t *slot);
void tdec_slot_p1_free(tdec_slot_p1_t *slot);

/*
 * Dealer-mode key splitting: decode dk_pke, split s_hat additively mod q,
 * split z by XOR, initialize re-encryption keys. Test-only preprocessing.
 */
int tdec_dealer_split_key(lat_paramset_t ps, const uint8_t *ek,
                          const uint8_t *dk, uint64_t seed,
                          tdec_party_key_t *k0, tdec_party_key_t *k1);

/* Import variant with P1-only rejection secrets in mode A. */
int tdec_dealer_split_key_mode(lat_paramset_t ps, const uint8_t *ek,
                               const uint8_t *dk, uint64_t seed,
                               tdec_mode_t mode, tdec_party_key_t *k0,
                               tdec_party_key_t *k1);

/*
 * Dealer-mode slot preprocessing: sample mu, r, mu', compute
 * phi = L_ek(r) - mu', build KRRW garbled tables for alpha_online, beta_j,
 * and beta_tail, and populate strictly each party's own slot struct.
 * dealer_cc may be a party-0 exec context to reuse compiled circuits
 * across slots, or NULL to compile on demand.
 */
int tdec_dealer_gen_slot(const tdec_online_circuits_t *circs,
                         tdec_party_exec_ctx_t *dealer_cc,
                         const tdec_party_key_t *k0,
                         const tdec_party_key_t *k1, uint64_t inst_id,
                         uint32_t slot_id, uint64_t seed,
                         gc_backend backend, tdec_slot_p0_t *slot0,
                         tdec_slot_p1_t *slot1);

/*
 * Folded deferred-check witness sum_g c_g mu(g) (see witness.c). wit holds
 * three blocks per AND gate; la/lb are the masked inputs and lg_packed the
 * packed masked outputs in scheduled order; c_g is AES-CTR keyed by seed.
 */
int tdec_krrw_fold(gc_block delta, const gc_block *wit, size_t n,
                   const uint8_t *la, const uint8_t *lb,
                   const uint8_t *lg_packed, const uint8_t seed[32],
                   gc_block *out);

/* Whole-circuit per-gate checked garbling over a scheduled circuit; wires
 * holds c->wires labels with the input zero labels preset. */
int tdec_wrk_circuit_garble(const gc_wrk_ctx *ctx, gc_block delta,
                            const gc_circuit *c, gc_material m,
                            gc_material macs, gc_wrk_rows rows,
                            gc_block *wires);
/* Evaluation counterpart: returns 0, 1 on a failed per-gate check (index
 * in *failure), or -1 on an argument error. */
int tdec_wrk_circuit_evaluate(const gc_wrk_ctx *ctx, gc_block delta,
                              const gc_circuit *c, gc_material m,
                              gc_wrk_auth auth, gc_wrk_rows rows,
                              gc_block *wires, uint8_t *masked,
                              size_t *failure);

/* Carry-less multiplication in GF(2^128) mod (x^128 + x^7 + x^2 + x + 1).
 */
gc_block tdec_gf128_mul(gc_block a, gc_block b);

/* Prepare a fresh requester query (Flight 0) with random tag key shares.
 * seed 0 takes the shares from the operating system; a nonzero seed makes
 * them reproducible and is for tests only. */
int tdec_requester_init_query(tdec_req_query_t *q, lat_paramset_t ps,
                              uint64_t qid, uint32_t requester_id,
                              const uint8_t *ct, size_t ct_bytes,
                              uint64_t seed);

/*
 * Execute the alpha garbler/beta evaluator for one query over s2s_net.
 * Writes P0 -> R output to out_p0_r and populates P0 stats fields.
 * Returns 0 on success, -1 on protocol abort or transport error.
 */
int tdec_online_p0_exec(const tdec_online_circuits_t *circs,
                        tdec_party_exec_ctx_t *exec_ctx,
                        const tdec_party_key_t *key0,
                        tdec_slot_p0_t *slot0,
                        const tdec_req_query_t *query, tdec_net_t *s2s_net,
                        const tdec_tamper_cfg_t *tamper,
                        tdec_p0_to_r_t *out_p0_r,
                        tdec_online_stats_t *stats);

/*
 * Execute the alpha evaluator/beta garbler for one query over s2s_net.
 * Writes P1 -> R release ciphertext to out_p1_r (and if p1_to_r_net !=
 * NULL, sends out_p1_r over it right alongside Flight 3). Returns 0 on
 * success, -1 on protocol abort or transport error.
 */
int tdec_online_p1_exec(
    const tdec_online_circuits_t *circs, tdec_party_exec_ctx_t *exec_ctx,
    const tdec_party_key_t *key1, tdec_slot_p1_t *slot1,
    const tdec_req_query_t *query, tdec_net_t *s2s_net,
    tdec_net_t *p1_to_r_net, const tdec_tamper_cfg_t *tamper,
    tdec_p1_to_r_t *out_p1_r, tdec_online_stats_t *stats);

/*
 * Requester output reconstruction and constant-time tag verification.
 * Returns 0 and writes 32-byte K to k_out iff tau and nu verify; else -1.
 */
int tdec_requester_finish(const tdec_req_query_t *query,
                          const tdec_p0_to_r_t *p0_msg,
                          const tdec_p1_to_r_t *p1_msg,
                          uint8_t k_out[TDEC_ONLINE_KEY_BYTES]);

/* Called by the server evaluating beta, after the online checks. In a
 * server slot the evaluator's output structure holds the release key and
 * the masked K: it stays local and is never sent to the peer. A nonzero
 * return must end the instance, like every failed server check. */
int tdec_server_finish(const tdec_online_circuits_t *circs,
                       const tdec_slot_p0_t *evaluator_slot,
                       const tdec_p0_to_r_t *evaluated,
                       const tdec_p1_to_r_t *release, uint8_t k_out[32]);

#ifdef __cplusplus
}
#endif

#endif /* TDEC_ONLINE_H */
