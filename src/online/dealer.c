/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Test-only dealer preprocessing for the two-party online phase (MACs
 * omitted). Produces role-separated per-slot structs so that each party
 * holds strictly what real offline preprocessing would deliver.
 */

#include <stdlib.h>
#include <string.h>

#include "online.h"
#include "rejection.h"
#ifdef TDEC_HAVE_ZK
#    include <openssl/crypto.h>
#endif

#define MLK_CONFIG_PARAMETER_SET 512
#include "src/fips202/fips202.h"
#undef MLK_CONFIG_PARAMETER_SET

typedef struct {
    uint64_t state;
} dealer_rng_t;

static void rng_init(dealer_rng_t *rng, uint64_t seed)
{
    rng->state = seed ? seed : UINT64_C(0x9e3779b97f4a7c15);
}

static uint64_t rng_u64(dealer_rng_t *rng)
{
    uint64_t z = (rng->state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static gc_block rng_block(dealer_rng_t *rng)
{
    gc_block b;
    b.lo = rng_u64(rng);
    b.hi = rng_u64(rng);
    return b;
}

static uint16_t rng_mod_q(dealer_rng_t *rng)
{
    /* Rejection sampling for uniform element in [0, LAT_Q). */
    const uint64_t limit = (UINT64_MAX / LAT_Q) * LAT_Q;
    for (;;) {
        uint64_t x = rng_u64(rng);
        if (x < limit) {
            return (uint16_t)(x % LAT_Q);
        }
    }
}

/* Dealer-mode authenticated wire share in garbler/evaluator orientation.
 */
typedef struct {
    gc_block mac_eval;
    gc_block key_garb;
    uint8_t bit_eval;
    uint8_t bit_garb;
} dealer_share_t;

static dealer_share_t share_zero(void)
{
    dealer_share_t s;
    memset(&s, 0, sizeof(s));
    return s;
}

static dealer_share_t share_make(dealer_rng_t *rng, uint8_t bit_eval,
                                 uint8_t bit_garb, gc_block delta_g)
{
    dealer_share_t s;
    s.bit_eval = (uint8_t)(bit_eval & 1U);
    s.bit_garb = (uint8_t)(bit_garb & 1U);
    s.key_garb = rng_block(rng);
    s.key_garb.lo &= ~UINT64_C(1);
    s.mac_eval = gc_xor(s.key_garb, gc_select(delta_g, s.bit_eval));
    return s;
}

static dealer_share_t share_rand_lambda(dealer_rng_t *rng, uint8_t lambda,
                                        gc_block delta_g)
{
    uint8_t bg = (uint8_t)(rng_u64(rng) & 1U);
    uint8_t be = (uint8_t)((lambda & 1U) ^ bg);
    return share_make(rng, be, bg, delta_g);
}

static dealer_share_t share_xor(dealer_share_t a, dealer_share_t b)
{
    dealer_share_t w;
    w.bit_eval = (uint8_t)(a.bit_eval ^ b.bit_eval);
    w.bit_garb = (uint8_t)(a.bit_garb ^ b.bit_garb);
    w.mac_eval = gc_xor(a.mac_eval, b.mac_eval);
    w.key_garb = gc_xor(a.key_garb, b.key_garb);
    return w;
}

static gc_block share_q(dealer_share_t s, gc_block delta_g)
{
    return gc_xor(s.key_garb, gc_select(delta_g, s.bit_garb));
}

static int rows_alloc(gc_rows *r, size_t n)
{
    size_t m = n ? n : 1U;
    r->g0 = calloc(m, sizeof(gc_block));
    r->g1 = calloc(m, sizeof(gc_block));
    r->bit = calloc(m, 1U);
    if (r->g0 == NULL || r->g1 == NULL || r->bit == NULL) {
        free(r->g0);
        free(r->g1);
        free(r->bit);
        memset(r, 0, sizeof(*r));
        return -1;
    }
    return 0;
}

static void rows_free(gc_rows *r)
{
    if (r == NULL) {
        return;
    }
    free(r->g0);
    free(r->g1);
    free(r->bit);
    memset(r, 0, sizeof(*r));
}

/*
 * Propagate dealer wire shares through a scheduled circuit in AND order,
 * filling garbler material (temporary) and evaluator material (kept by the
 * evaluator), and returning the output wire shares.
 */
static int build_krrw_material(dealer_rng_t *rng, const gc_circuit *c,
                               gc_block delta_g,
                               const dealer_share_t *in_shares,
                               gc_block *g_storage, gc_material *g_mat,
                               gc_block *e_storage, gc_material *e_mat,
                               dealer_share_t *out_shares)
{
    dealer_share_t *s = calloc(c->wires ? c->wires : 1U, sizeof(*s));
    size_t ai = 0U;
    uint32_t out_base;

    if (s == NULL) {
        return -1;
    }
    memcpy(s, in_shares, (size_t)c->inputs * sizeof(*s));

    g_mat->a = g_storage;
    g_mat->b = g_storage + c->ands;
    g_mat->c = g_storage + 2U * c->ands;
    e_mat->a = e_storage;
    e_mat->b = e_storage + c->ands;
    e_mat->c = e_storage + 2U * c->ands;

    for (size_t i = 0U; i < c->count; i++) {
        gc_gate g = c->gates[i];
        if (g.op == GC_XOR) {
            s[g.out] = share_xor(s[g.a], s[g.b]);
        } else if (g.op == GC_NOT || g.op == GC_EQW) {
            s[g.out] = s[g.a];
        } else if (g.op == GC_ZERO || g.op == GC_ONE) {
            s[g.out] = share_zero();
        } else {
            uint8_t ma = (uint8_t)(s[g.a].bit_eval ^ s[g.a].bit_garb);
            uint8_t mb = (uint8_t)(s[g.b].bit_eval ^ s[g.b].bit_garb);
            dealer_share_t sig =
                share_rand_lambda(rng, (uint8_t)(ma & mb), delta_g);
            dealer_share_t out = share_rand_lambda(
                rng, (uint8_t)(rng_u64(rng) & 1U), delta_g);
            s[g.out] = out;
            g_storage[ai] = share_q(s[g.a], delta_g);
            g_storage[c->ands + ai] = share_q(s[g.b], delta_g);
            g_storage[2U * c->ands + ai] =
                gc_xor(share_q(sig, delta_g), share_q(out, delta_g));
            e_storage[ai] = s[g.b].mac_eval;
            e_storage[c->ands + ai] = s[g.a].mac_eval;
            e_storage[2U * c->ands + ai] =
                gc_xor(sig.mac_eval, out.mac_eval);
            ai++;
        }
    }
    if (ai != c->ands) {
        free(s);
        return -1;
    }

    out_base = c->wires - c->outputs;
    memcpy(out_shares, s + out_base, (size_t)c->outputs * sizeof(*s));
    free(s);
    return 0;
}

int tdec_dealer_split_key(lat_paramset_t ps, const uint8_t *ek,
                          const uint8_t *dk, uint64_t seed,
                          tdec_party_key_t *k0, tdec_party_key_t *k1)
{
    lat_params_t p;
    uint16_t s_hat[LAT_MAX_K * LAT_N];
    uint16_t s0[LAT_MAX_K * LAT_N];
    uint16_t s1[LAT_MAX_K * LAT_N];
    size_t k_coeffs;
    const uint8_t *dk_ek;
    const uint8_t *dk_h;
    const uint8_t *dk_z;
    dealer_rng_t rng;

    if (ek == NULL || dk == NULL || k0 == NULL || k1 == NULL ||
        lat_params_get(ps, &p) != 0) {
        return -1;
    }
    memset(k0, 0, sizeof(*k0));
    memset(k1, 0, sizeof(*k1));

    dk_ek = dk + p.dk_pke_bytes;
    dk_h = dk_ek + p.ek_bytes;
    dk_z = dk_h + TDEC_ONLINE_HASH_BYTES;
    if (memcmp(ek, dk_ek, p.ek_bytes) != 0) {
        return -1;
    }

    if (lat_dk_pke_decode(ps, dk, s_hat) != 0) {
        return -1;
    }

    rng_init(&rng, seed ^ UINT64_C(0x517cc1b727220a95));
    k_coeffs = (size_t)p.k * LAT_N;
    for (size_t i = 0U; i < k_coeffs; i++) {
        s0[i] = rng_mod_q(&rng);
        s1[i] = (uint16_t)((s_hat[i] + LAT_Q - s0[i]) % LAT_Q);
    }

    k0->ps = ps;
    k0->party = 0U;
    k0->ek_bytes = p.ek_bytes;
    memcpy(k0->ek, ek, p.ek_bytes);
    memcpy(k0->h, dk_h, TDEC_ONLINE_HASH_BYTES);

    k1->ps = ps;
    k1->party = 1U;
    k1->ek_bytes = p.ek_bytes;
    memcpy(k1->ek, ek, p.ek_bytes);
    memcpy(k1->h, dk_h, TDEC_ONLINE_HASH_BYTES);

    for (size_t i = 0U; i < TDEC_ONLINE_KEY_BYTES; i++) {
        uint8_t rbyte = (uint8_t)(rng_u64(&rng) & 0xFFU);
        k0->z_share[i] = rbyte;
        k1->z_share[i] = (uint8_t)(dk_z[i] ^ rbyte);
    }
    /* Commitment C_z = SHA3-256(z || omega) to z with fresh randomness
     * omega, XOR-shared like z. */
    {
        uint8_t zw[2U * TDEC_ONLINE_KEY_BYTES];
        memcpy(zw, dk_z, TDEC_ONLINE_KEY_BYTES);
        for (size_t i = 0U; i < TDEC_ONLINE_KEY_BYTES; i++) {
            uint8_t w = (uint8_t)(rng_u64(&rng) & 0xFFU);
            uint8_t rbyte = (uint8_t)(rng_u64(&rng) & 0xFFU);
            zw[TDEC_ONLINE_KEY_BYTES + i] = w;
            k0->omega_share[i] = rbyte;
            k1->omega_share[i] = (uint8_t)(w ^ rbyte);
        }
        mlk_sha3_256(k0->c_z, zw, sizeof(zw));
        memcpy(k1->c_z, k0->c_z, TDEC_ONLINE_HASH_BYTES);
    }

    memcpy(k0->s_hat, s0, k_coeffs * sizeof(uint16_t));
    memcpy(k1->s_hat, s1, k_coeffs * sizeof(uint16_t));
    if (lat_sk_share_init_ntt(&k0->s_share, ps, s0) != 0 ||
        lat_sk_share_init_ntt(&k1->s_share, ps, s1) != 0 ||
        lat_reenc_key_init(&k0->reenc_key, ps, ek) != 0 ||
        lat_reenc_key_init(&k1->reenc_key, ps, ek) != 0) {
        return -1;
    }

    return 0;
}

int tdec_dealer_split_key_mode(lat_paramset_t ps, const uint8_t *ek,
                               const uint8_t *dk, uint64_t seed,
                               tdec_mode_t mode, tdec_party_key_t *k0,
                               tdec_party_key_t *k1)
{
    if ((mode != TDEC_MODE_E && mode != TDEC_MODE_A) ||
        tdec_dealer_split_key(ps, ek, dk, seed, k0, k1))
        return -1;
    k0->mode = k1->mode = mode;
    if (mode == TDEC_MODE_A)
        for (size_t i = 0; i < 32; i++) {
            k1->z_share[i] ^= k0->z_share[i];
            k1->omega_share[i] ^= k0->omega_share[i];
            k0->z_share[i] = k0->omega_share[i] = 0;
        }
    return 0;
}

void tdec_slot_p0_free(tdec_slot_p0_t *slot)
{
    if (slot == NULL) {
        return;
    }
    tdec_rejection_seeds_release(slot->zk_seeds);
    free(slot->alpha_pub_in_zero);
    free(slot->alpha_out_zero);
    free(slot->alpha_yhat_mask_p0);
    gc_ctx_free(&slot->beta_j_ctx);
    free(slot->beta_j_mat_storage);
    rows_free(&slot->beta_j_rows);
    gc_ctx_free(&slot->beta_tail_ctx);
    free(slot->beta_tail_mat_storage);
    rows_free(&slot->beta_tail_rows);
    free(slot->beta_tail_rhop_active);
#ifdef TDEC_HAVE_ZK
    if (slot->zk_fresh)
        OPENSSL_cleanse(slot->zk_fresh,
                        slot->zk_fresh_count * sizeof(prep_bit));
    OPENSSL_cleanse(slot->zk_z, sizeof(slot->zk_z));
#endif
    free(slot->zk_fresh);
    free(slot->alpha_wit);
    free(slot->yhat_key);
    free(slot->beta_j_wit);
    gc_wrk_ctx_free(&slot->beta_tail_wrk);
    free(slot->beta_tail_wrk_storage);
    free(slot->beta_tail_wrk_bits);
    free(slot->beta_tail_wrk_rows.g0);
    free(slot->beta_tail_wrk_rows.g1);
    free(slot->beta_tail_wrk_rows.t0);
    free(slot->beta_tail_wrk_rows.t1);
    free(slot->beta_tail_wrk_rows.t2);
    memset(slot, 0, sizeof(*slot));
}

void tdec_slot_p1_free(tdec_slot_p1_t *slot)
{
    if (slot == NULL) {
        return;
    }
    tdec_rejection_seeds_release(slot->zk_seeds);
    gc_ctx_free(&slot->alpha_ctx);
    free(slot->alpha_mat_storage);
    rows_free(&slot->alpha_rows);
    free(slot->alpha_rho_active);
    free(slot->alpha_r_active);
    free(slot->alpha_yhat_mask_p0);
    free(slot->alpha_yhat_mask_p1);
    free(slot->beta_j_c_zero);
    free(slot->beta_tail_bounds_zero);
#ifdef TDEC_HAVE_ZK
    if (slot->zk_fresh)
        OPENSSL_cleanse(slot->zk_fresh,
                        slot->zk_fresh_count * sizeof(prep_bit));
    OPENSSL_cleanse(slot->zk_z, sizeof(slot->zk_z));
#endif
    free(slot->zk_fresh);
    free(slot->alpha_wit);
    free(slot->yhat_mac);
    free(slot->beta_j_wit);
    memset(slot, 0, sizeof(*slot));
}

int tdec_dealer_gen_slot(const tdec_online_circuits_t *circs,
                         tdec_party_exec_ctx_t *dealer_cc,
                         const tdec_party_key_t *k0,
                         const tdec_party_key_t *k1, uint64_t inst_id,
                         uint32_t slot_id, uint64_t seed,
                         gc_backend backend, tdec_slot_p0_t *slot0,
                         tdec_slot_p1_t *slot1)
{
    if (circs && circs->mode != TDEC_MODE_E)
        return -1;

    dealer_rng_t rng;
    tdec_party_exec_ctx_t local_cc;
    int own_cc = 0;
    const lat_params_t *p;
    size_t n_u, n_v, n_tot, n_r;
    size_t yhat_bits, rhop_bits, c_bits, alpha_pub_bits, beta_pub_bits;

    uint16_t mu[LAT_N];
    uint16_t *r_masks = NULL;
    uint16_t *mup = NULL;
    uint16_t *lr = NULL;

    gc_block delta0, delta1;
    gc_block seed_a, seed_bj, seed_bt;
    gc_ctx ctx_a = {0}, ctx_bj = {0}, ctx_bt = {0};

    dealer_share_t *in_s = NULL;
    dealer_share_t *out_s = NULL;
    gc_block *in_zero = NULL;
    gc_block *g_storage = NULL;
    gc_material g_mat;

    uint8_t kprime_bit_p0[256];
    uint8_t kprime_bit_p1[256];
    uint8_t kbar_bit_p0[256];
    uint8_t kbar_bit_p1[256];
    gc_block kbar_out_zero[256];
    gc_block bt_out_zero[TDEC_ONLINE_OUT_BITS];

    int rc = -1;

    if (circs == NULL || k0 == NULL || k1 == NULL || slot0 == NULL ||
        slot1 == NULL || k0->ps != circs->ps || k1->ps != circs->ps) {
        return -1;
    }

    memset(slot0, 0, sizeof(*slot0));
    memset(slot1, 0, sizeof(*slot1));
    memset(&local_cc, 0, sizeof(local_cc));

    if (dealer_cc == NULL) {
        if (tdec_party_exec_ctx_init(&local_cc, circs, 0U) != 0) {
            return -1;
        }
        dealer_cc = &local_cc;
        own_cc = 1;
    }

    p = &circs->params;
    n_u = (size_t)p->k * LAT_N;
    n_v = LAT_N;
    n_tot = n_u + n_v;
    n_r = p->reenc_in_polys * LAT_N;
    yhat_bits = n_r * 12U;
    rhop_bits = n_tot * 12U;
    c_bits = p->ct_bytes * 8U;
    alpha_pub_bits = LAT_N * 25U;
    beta_pub_bits = n_tot * 25U;

    rng_init(&rng, seed ^ (inst_id * UINT64_C(0x9e3779b97f4a7c15)) ^
                       ((uint64_t)slot_id * UINT64_C(0xbf58476d1ce4e5b9)));

    /* Pin Delta_0 = ...011 (alpha mask_bit=1) and Delta_1 = ...101 (beta
     * mask_bit=2). */
    delta0 = rng_block(&rng);
    delta0.lo = (delta0.lo & ~UINT64_C(7)) | UINT64_C(3);
    delta1 = rng_block(&rng);
    delta1.lo = (delta1.lo & ~UINT64_C(7)) | UINT64_C(5);
    seed_a = rng_block(&rng);
    seed_bj = rng_block(&rng);
    seed_bt = rng_block(&rng);

    slot0->ps = circs->ps;
    slot0->inst_id = inst_id;
    slot0->slot_id = slot_id;
    slot0->delta0 = delta0;

    slot1->ps = circs->ps;
    slot1->inst_id = inst_id;
    slot1->slot_id = slot_id;
    slot1->delta1 = delta1;

    /* Sample arithmetic masks mu = mu^0 + mu^1, r, mu', and compute
     * phi = L_ek(r) - mu' mod q. */
    r_masks = calloc(n_r, sizeof(uint16_t));
    mup = calloc(n_tot, sizeof(uint16_t));
    lr = calloc(n_tot, sizeof(uint16_t));
    if (r_masks == NULL || mup == NULL || lr == NULL) {
        goto fail;
    }

    for (size_t i = 0U; i < LAT_N; i++) {
        slot0->mu0[i] = rng_mod_q(&rng);
        slot1->mu1[i] = rng_mod_q(&rng);
        mu[i] = (uint16_t)((slot0->mu0[i] + slot1->mu1[i]) % LAT_Q);
    }
    for (size_t i = 0U; i < n_r; i++) {
        r_masks[i] = rng_mod_q(&rng);
    }
    for (size_t i = 0U; i < n_tot; i++) {
        mup[i] = rng_mod_q(&rng);
    }
    if (lat_reenc_eval_flat(&k0->reenc_key, r_masks, lr) != 0) {
        goto fail;
    }
    for (size_t i = 0U; i < n_tot; i++) {
        uint16_t ph = (uint16_t)((lr[i] + LAT_Q - mup[i]) % LAT_Q);
        slot0->phi[i] = ph;
        slot1->phi[i] = ph;
    }

    /* ---------------- Circuit alpha_online (P0 garbles, P1 evaluates) ---
     */
    {
        const gc_circuit *ca = &circs->alpha.circuit;
        slot0->alpha_pub_in_zero =
            calloc(alpha_pub_bits, sizeof(gc_block));
        slot0->alpha_out_zero = calloc(ca->outputs, sizeof(gc_block));
        slot0->alpha_yhat_mask_p0 = calloc(yhat_bits, 1U);
        slot1->alpha_mat_storage = calloc(3U * ca->ands, sizeof(gc_block));
        slot1->alpha_rho_active = calloc(LAT_N * 12U, sizeof(gc_block));
        slot1->alpha_r_active = calloc(yhat_bits, sizeof(gc_block));
        slot1->alpha_yhat_mask_p0 = calloc(yhat_bits, 1U);
        slot1->alpha_yhat_mask_p1 = calloc(yhat_bits, 1U);
        in_s = calloc(ca->inputs, sizeof(*in_s));
        out_s = calloc(ca->outputs, sizeof(*out_s));
        in_zero = calloc(ca->inputs, sizeof(gc_block));
        g_storage = calloc(3U * ca->ands, sizeof(gc_block));
        if (!slot0->alpha_pub_in_zero || !slot0->alpha_out_zero ||
            !slot0->alpha_yhat_mask_p0 || !slot1->alpha_mat_storage ||
            !slot1->alpha_rho_active || !slot1->alpha_r_active ||
            !slot1->alpha_yhat_mask_p0 || !slot1->alpha_yhat_mask_p1 ||
            !in_s || !out_s || !in_zero || !g_storage ||
            rows_alloc(&slot1->alpha_rows, ca->ands) != 0) {
            goto fail;
        }

        for (uint32_t i = 0U; i < ca->inputs; i++) {
            in_zero[i] = rng_block(&rng);
        }

        /* Public inputs: w_L, w_R, w_wrap (zero masks). */
        for (uint32_t i = 0U; i < LAT_N * 12U; i++) {
            in_s[circs->a_w_l + i] = share_zero();
            in_s[circs->a_w_r + i] = share_zero();
            slot0->alpha_pub_in_zero[i] = in_zero[circs->a_w_l + i];
            slot0->alpha_pub_in_zero[LAT_N * 12U + i] =
                in_zero[circs->a_w_r + i];
        }
        for (uint32_t i = 0U; i < LAT_N; i++) {
            in_s[circs->a_w_wrap + i] = share_zero();
            slot0->alpha_pub_in_zero[2U * LAT_N * 12U + i] =
                in_zero[circs->a_w_wrap + i];
        }

        /* Public constant h = H(ek) (zero mask; active label fixed
         * offline). */
        for (uint32_t i = 0U; i < 256U; i++) {
            uint8_t hb = (uint8_t)((k0->h[i >> 3] >> (i & 7U)) & 1U);
            in_s[circs->a_h + i] = share_zero();
            slot1->alpha_h_active[i] =
                gc_xor(in_zero[circs->a_h + i], gc_select(delta0, hb));
        }

        /* Authenticated-share inputs: rho and r (lambda = value, L = 0).
         */
        for (size_t j = 0U; j < LAT_N; j++) {
            for (unsigned b = 0U; b < 12U; b++) {
                size_t idx = j * 12U + b;
                uint8_t v = (uint8_t)((mu[j] >> b) & 1U);
                in_s[circs->a_rho + idx] =
                    share_rand_lambda(&rng, v, delta0);
                slot1->alpha_rho_active[idx] = in_zero[circs->a_rho + idx];
            }
        }
        for (size_t j = 0U; j < n_r; j++) {
            for (unsigned b = 0U; b < 12U; b++) {
                size_t idx = j * 12U + b;
                uint8_t v = (uint8_t)((r_masks[j] >> b) & 1U);
                in_s[circs->a_r + idx] =
                    share_rand_lambda(&rng, v, delta0);
                slot1->alpha_r_active[idx] = in_zero[circs->a_r + idx];
            }
        }

        if (build_krrw_material(&rng, ca, delta0, in_s, g_storage, &g_mat,
                                slot1->alpha_mat_storage,
                                &slot1->alpha_eval_mat, out_s) != 0) {
            goto fail;
        }
        if (gc_ctx_init_mask_bit(&ctx_a, seed_a, delta0, ca->ands, backend,
                                 1U) != 0) {
            goto fail;
        }
        if (gc_compiled_garble(&ctx_a, dealer_cc->alpha_cc, g_mat,
                               slot1->alpha_rows, in_zero,
                               slot0->alpha_out_zero) != 0) {
            goto fail;
        }
        gc_ctx_free(&ctx_a);

        /* Evaluator P1 initializes alpha_ctx with dummy Delta (no delta0).
         */
        if (gc_ctx_init_mask_bit(&slot1->alpha_ctx, seed_a,
                                 (gc_block){3U, 0U}, ca->ands, backend,
                                 1U) != 0) {
            goto fail;
        }

        /* Public output y_hat: P0's mask shares opened to P1 offline. */
        for (size_t i = 0U; i < yhat_bits; i++) {
            dealer_share_t os = out_s[circs->a_out_yhat + i];
            slot0->alpha_yhat_mask_p0[i] = os.bit_garb;
            slot1->alpha_yhat_mask_p0[i] = os.bit_garb;
            slot1->alpha_yhat_mask_p1[i] = os.bit_eval;
        }
        /* Cross output K_prime: preserve exact (bit_p0, bit_p1) for beta.
         */
        for (size_t i = 0U; i < 256U; i++) {
            dealer_share_t os = out_s[circs->a_out_kprime + i];
            kprime_bit_p0[i] = os.bit_garb;
            kprime_bit_p1[i] = os.bit_eval;
        }

        free(in_s);
        free(out_s);
        free(in_zero);
        free(g_storage);
        in_s = NULL;
        out_s = NULL;
        in_zero = NULL;
        g_storage = NULL;
    }

    /* ---------------- Circuit beta_j (P1 garbles, P0 evaluates) ---------
     */
    {
        const gc_circuit *cbj = &circs->beta_j.circuit;
        slot1->beta_j_c_zero = calloc(c_bits, sizeof(gc_block));
        slot0->beta_j_mat_storage =
            calloc(3U * cbj->ands, sizeof(gc_block));
        in_s = calloc(cbj->inputs, sizeof(*in_s));
        out_s = calloc(cbj->outputs, sizeof(*out_s));
        in_zero = calloc(cbj->inputs, sizeof(gc_block));
        g_storage = calloc(3U * cbj->ands, sizeof(gc_block));
        if (!slot1->beta_j_c_zero || !slot0->beta_j_mat_storage || !in_s ||
            !out_s || !in_zero || !g_storage ||
            rows_alloc(&slot0->beta_j_rows, cbj->ands) != 0) {
            goto fail;
        }

        for (uint32_t i = 0U; i < cbj->inputs; i++) {
            in_zero[i] = rng_block(&rng);
        }

        /* Public input c (zero mask). */
        for (size_t i = 0U; i < c_bits; i++) {
            in_s[circs->bj_c + i] = share_zero();
            slot1->beta_j_c_zero[i] = in_zero[circs->bj_c + i];
        }

        /* Bound inputs z_0, z_1: opened offline with masks. */
        for (size_t i = 0U; i < 256U; i++) {
            uint8_t z0b =
                (uint8_t)((k0->z_share[i >> 3] >> (i & 7U)) & 1U);
            uint8_t z1b =
                (uint8_t)((k1->z_share[i >> 3] >> (i & 7U)) & 1U);
            uint8_t lam0 = (uint8_t)(rng_u64(&rng) & 1U);
            uint8_t lam1 = (uint8_t)(rng_u64(&rng) & 1U);
            uint8_t m0 = (uint8_t)(z0b ^ lam0);
            uint8_t m1 = (uint8_t)(z1b ^ lam1);
            in_s[circs->bj_z0 + i] = share_rand_lambda(&rng, lam0, delta1);
            in_s[circs->bj_z1 + i] = share_rand_lambda(&rng, lam1, delta1);
            slot0->beta_j_z0_masked[i] = m0;
            slot0->beta_j_z0_active[i] =
                gc_xor(in_zero[circs->bj_z0 + i], gc_select(delta1, m0));
            slot0->beta_j_z1_masked[i] = m1;
            slot0->beta_j_z1_active[i] =
                gc_xor(in_zero[circs->bj_z1 + i], gc_select(delta1, m1));
        }

        if (build_krrw_material(&rng, cbj, delta1, in_s, g_storage, &g_mat,
                                slot0->beta_j_mat_storage,
                                &slot0->beta_j_eval_mat, out_s) != 0) {
            goto fail;
        }
        if (gc_ctx_init_mask_bit(&ctx_bj, seed_bj, delta1, cbj->ands,
                                 backend, 2U) != 0) {
            goto fail;
        }
        if (gc_compiled_garble(&ctx_bj, dealer_cc->beta_j_cc, g_mat,
                               slot0->beta_j_rows, in_zero,
                               kbar_out_zero) != 0) {
            goto fail;
        }
        gc_ctx_free(&ctx_bj);

        /* Evaluator P0 initializes beta_j_ctx with dummy Delta (no
         * delta1).
         */
        if (gc_ctx_init_mask_bit(&slot0->beta_j_ctx, seed_bj,
                                 (gc_block){5U, 0U}, cbj->ands, backend,
                                 2U) != 0) {
            goto fail;
        }

        for (size_t i = 0U; i < 256U; i++) {
            dealer_share_t os = out_s[circs->bj_out_kbar + i];
            kbar_bit_p0[i] = os.bit_eval;
            kbar_bit_p1[i] = os.bit_garb;
        }

        free(in_s);
        free(out_s);
        free(in_zero);
        free(g_storage);
        in_s = NULL;
        out_s = NULL;
        in_zero = NULL;
        g_storage = NULL;
    }

    /* ---------------- Circuit beta_tail (P1 garbles, P0 evaluates) ------
     */
    {
        const gc_circuit *cbt = &circs->beta_tail.circuit;
        size_t pos;
        slot0->beta_tail_mat_storage =
            calloc(3U * cbt->ands, sizeof(gc_block));
        slot0->beta_tail_rhop_active = calloc(rhop_bits, sizeof(gc_block));
        slot1->beta_tail_bounds_zero =
            calloc(beta_pub_bits, sizeof(gc_block));
        in_s = calloc(cbt->inputs, sizeof(*in_s));
        out_s = calloc(cbt->outputs, sizeof(*out_s));
        in_zero = calloc(cbt->inputs, sizeof(gc_block));
        g_storage = calloc(3U * cbt->ands, sizeof(gc_block));
        if (!slot0->beta_tail_mat_storage ||
            !slot0->beta_tail_rhop_active ||
            !slot1->beta_tail_bounds_zero || !in_s || !out_s || !in_zero ||
            !g_storage ||
            rows_alloc(&slot0->beta_tail_rows, cbt->ands) != 0) {
            goto fail;
        }

        for (uint32_t i = 0U; i < cbt->inputs; i++) {
            in_zero[i] = rng_block(&rng);
        }

        /* Public inputs: u_L, u_R, u_wrap, v_L, v_R, v_wrap (zero masks).
         */
        pos = 0U;
        for (size_t i = 0U; i < n_u * 12U; i++) {
            in_s[circs->bt_u_l + i] = share_zero();
            slot1->beta_tail_bounds_zero[pos++] =
                in_zero[circs->bt_u_l + i];
        }
        for (size_t i = 0U; i < n_u * 12U; i++) {
            in_s[circs->bt_u_r + i] = share_zero();
            slot1->beta_tail_bounds_zero[pos++] =
                in_zero[circs->bt_u_r + i];
        }
        for (size_t i = 0U; i < n_u; i++) {
            in_s[circs->bt_u_wrap + i] = share_zero();
            slot1->beta_tail_bounds_zero[pos++] =
                in_zero[circs->bt_u_wrap + i];
        }
        for (size_t i = 0U; i < n_v * 12U; i++) {
            in_s[circs->bt_v_l + i] = share_zero();
            slot1->beta_tail_bounds_zero[pos++] =
                in_zero[circs->bt_v_l + i];
        }
        for (size_t i = 0U; i < n_v * 12U; i++) {
            in_s[circs->bt_v_r + i] = share_zero();
            slot1->beta_tail_bounds_zero[pos++] =
                in_zero[circs->bt_v_r + i];
        }
        for (size_t i = 0U; i < n_v; i++) {
            in_s[circs->bt_v_wrap + i] = share_zero();
            slot1->beta_tail_bounds_zero[pos++] =
                in_zero[circs->bt_v_wrap + i];
        }

        /* Authenticated-share input rho_p = mu' (lambda = value, L = 0).
         */
        for (size_t j = 0U; j < n_tot; j++) {
            for (unsigned b = 0U; b < 12U; b++) {
                size_t idx = j * 12U + b;
                uint8_t v = (uint8_t)((mup[j] >> b) & 1U);
                in_s[circs->bt_rhop + idx] =
                    share_rand_lambda(&rng, v, delta1);
                slot0->beta_tail_rhop_active[idx] =
                    in_zero[circs->bt_rhop + idx];
            }
        }

        /* Cross wire K_bar from beta_j: reuse exact shares and zero
         * labels.
         */
        for (size_t i = 0U; i < 256U; i++) {
            in_s[circs->bt_kbar + i] =
                share_make(&rng, kbar_bit_p0[i], kbar_bit_p1[i], delta1);
            in_zero[circs->bt_kbar + i] = kbar_out_zero[i];
        }

        /* Cross wire K_prime from alpha: reuse exact (bit_p0, bit_p1). */
        for (size_t i = 0U; i < 256U; i++) {
            in_s[circs->bt_kprime + i] = share_make(
                &rng, kprime_bit_p0[i], kprime_bit_p1[i], delta1);
            slot1->beta_tail_kprime_zero[i] =
                in_zero[circs->bt_kprime + i];
        }

        /* Private online inputs k_R_0, k_p_R_0 (owner P0 learns lambda).
         */
        for (size_t i = 0U; i < 128U; i++) {
            uint8_t lam_k = (uint8_t)(rng_u64(&rng) & 1U);
            uint8_t lam_kp = (uint8_t)(rng_u64(&rng) & 1U);
            in_s[circs->bt_kr0 + i] =
                share_rand_lambda(&rng, lam_k, delta1);
            in_s[circs->bt_kpr0 + i] =
                share_rand_lambda(&rng, lam_kp, delta1);
            slot0->beta_tail_kr0_mask[i] = lam_k;
            slot0->beta_tail_kpr0_mask[i] = lam_kp;
            slot1->beta_tail_kr0_zero[i] = in_zero[circs->bt_kr0 + i];
            slot1->beta_tail_kpr0_zero[i] = in_zero[circs->bt_kpr0 + i];
        }

        /* Private online inputs k_R_1, k_p_R_1 (owner P1 learns lambda).
         */
        for (size_t i = 0U; i < 128U; i++) {
            uint8_t lam_k = (uint8_t)(rng_u64(&rng) & 1U);
            uint8_t lam_kp = (uint8_t)(rng_u64(&rng) & 1U);
            in_s[circs->bt_kr1 + i] =
                share_rand_lambda(&rng, lam_k, delta1);
            in_s[circs->bt_kpr1 + i] =
                share_rand_lambda(&rng, lam_kp, delta1);
            slot1->beta_tail_kr1_mask[i] = lam_k;
            slot1->beta_tail_kpr1_mask[i] = lam_kp;
            slot1->beta_tail_kr1_zero[i] = in_zero[circs->bt_kr1 + i];
            slot1->beta_tail_kpr1_zero[i] = in_zero[circs->bt_kpr1 + i];
        }

        if (build_krrw_material(&rng, cbt, delta1, in_s, g_storage, &g_mat,
                                slot0->beta_tail_mat_storage,
                                &slot0->beta_tail_eval_mat, out_s) != 0) {
            goto fail;
        }
        if (gc_ctx_init_mask_bit(&ctx_bt, seed_bt, delta1, cbt->ands,
                                 backend, 2U) != 0) {
            goto fail;
        }
        if (gc_compiled_garble(&ctx_bt, dealer_cc->beta_tail_cc, g_mat,
                               slot0->beta_tail_rows, in_zero,
                               bt_out_zero) != 0) {
            goto fail;
        }
        gc_ctx_free(&ctx_bt);

        /* Evaluator P0 initializes beta_tail_ctx with dummy Delta (no
         * delta1). */
        if (gc_ctx_init_mask_bit(&slot0->beta_tail_ctx, seed_bt,
                                 (gc_block){5U, 0U}, cbt->ands, backend,
                                 2U) != 0) {
            goto fail;
        }

        /* Private outputs (K, tau, nu): split mask shares between P0 and
         * P1.
         */
        for (size_t i = 0U; i < 256U; i++) {
            dealer_share_t os = out_s[circs->bt_out_k + i];
            slot0->beta_tail_out_mask_p0[i] = os.bit_eval;
            slot1->beta_tail_out_mask_p1[i] = os.bit_garb;
        }
        for (size_t i = 0U; i < 128U; i++) {
            dealer_share_t os_t = out_s[circs->bt_out_tau + i];
            dealer_share_t os_n = out_s[circs->bt_out_nu + i];
            slot0->beta_tail_out_mask_p0[256U + i] = os_t.bit_eval;
            slot1->beta_tail_out_mask_p1[256U + i] = os_t.bit_garb;
            slot0->beta_tail_out_mask_p0[384U + i] = os_n.bit_eval;
            slot1->beta_tail_out_mask_p1[384U + i] = os_n.bit_garb;
        }

        free(in_s);
        free(out_s);
        free(in_zero);
        free(g_storage);
        in_s = NULL;
        out_s = NULL;
        in_zero = NULL;
        g_storage = NULL;
    }

    rc = 0;
    goto cleanup;

fail:
    gc_ctx_free(&ctx_a);
    gc_ctx_free(&ctx_bj);
    gc_ctx_free(&ctx_bt);
    tdec_slot_p0_free(slot0);
    tdec_slot_p1_free(slot1);
    free(in_s);
    free(out_s);
    free(in_zero);
    free(g_storage);

cleanup:
    free(r_masks);
    free(mup);
    free(lr);
    if (own_cc) {
        tdec_party_exec_ctx_free(&local_cc);
    }
    return rc;
}
