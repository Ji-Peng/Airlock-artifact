/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Two-party online decapsulation protocol (three server-to-server flights
 * plus requester inputs/outputs) and constant-time requester verification.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include "online.h"
#include "rejection.h"
#ifdef TDEC_HAVE_ZK
#    include <openssl/crypto.h>
#endif

#define MLK_CONFIG_PARAMETER_SET 512
#include "src/fips202/fips202.h"
#include "src/fips202/fips202x4.h"
#undef MLK_CONFIG_PARAMETER_SET

#define TDEC_M_PRIME_LO 833U
#define TDEC_M_PRIME_HI 2497U
#define TDEC_SEAL_TAG_BYTES 32U

static uint64_t thread_cpu_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec;
}

static void store_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void store_le64(uint8_t out[8], uint64_t v)
{
    for (unsigned i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

static uint64_t load_le64(const uint8_t in[8])
{
    uint64_t v = 0ULL;
    for (unsigned i = 0U; i < 8U; i++) {
        v |= ((uint64_t)in[i]) << (8U * i);
    }
    return v;
}

static void store_block_le(uint8_t out[16], gc_block b)
{
    store_le64(out, b.lo);
    store_le64(out + 8U, b.hi);
}

static gc_block load_block_le(const uint8_t in[16])
{
    gc_block b;
    b.lo = load_le64(in);
    b.hi = load_le64(in + 8U);
    return b;
}

static int ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static void flip_buf_bit(uint8_t *buf, size_t len_bytes, size_t bit_index)
{
    if (len_bytes == 0U) {
        return;
    }
    size_t idx = bit_index % (len_bytes * 8U);
    buf[idx >> 3] ^= (uint8_t)(1U << (idx & 7U));
}

static void pack_bits(const uint8_t *bits, size_t n_bits, uint8_t *out)
{
    gc_pack_bits_at(GC_AUTO, bits, n_bits, out, 0U);
}

static void unpack_bits(const uint8_t *in, size_t n_bits, uint8_t *bits)
{
    gc_unpack_bits_at(GC_AUTO, in, 0U, n_bits, bits);
}

static void poly_encode_12(uint8_t out[LAT_POLY_BYTES],
                           const uint16_t in[LAT_N])
{
    for (size_t i = 0U; i < LAT_N / 2U; i++) {
        uint16_t t0 = in[2U * i];
        uint16_t t1 = in[2U * i + 1U];
        out[3U * i + 0U] = (uint8_t)(t0 & 0xFFU);
        out[3U * i + 1U] = (uint8_t)((t0 >> 8) | ((t1 << 4) & 0xF0U));
        out[3U * i + 2U] = (uint8_t)(t1 >> 4);
    }
}

static int poly_decode_12_checked(uint16_t out[LAT_N],
                                  const uint8_t in[LAT_POLY_BYTES])
{
    uint16_t max_v = 0U;
    for (size_t i = 0U; i < LAT_N / 2U; i++) {
        uint16_t t0 =
            (uint16_t)((uint16_t)in[3U * i + 0U] |
                       (((uint16_t)in[3U * i + 1U] << 8) & 0x0FFFU));
        uint16_t t1 = (uint16_t)(((uint16_t)in[3U * i + 1U] >> 4) |
                                 ((uint16_t)in[3U * i + 2U] << 4));
        out[2U * i + 0U] = t0;
        out[2U * i + 1U] = t1;
        if (t0 > max_v) {
            max_v = t0;
        }
        if (t1 > max_v) {
            max_v = t1;
        }
    }
    return (max_v < LAT_Q) ? 0 : -1;
}

static inline int host_is_le_block(void)
{
    uint16_t one = 1U;
    uint8_t b;
    memcpy(&b, &one, 1U);
    return b == 1U && sizeof(gc_block) == 16U &&
           offsetof(gc_block, lo) == 0U && offsetof(gc_block, hi) == 8U;
}

static void bits_to_block_array(gc_backend backend, const uint8_t *bits,
                                size_t n_bits, const gc_block *zero_labels,
                                gc_block delta, uint8_t *out_bytes)
{
    gc_select_labels_bytes(backend, n_bits, zero_labels, bits, delta,
                           out_bytes);
}

static void unpack_block_array(const uint8_t *in_bytes, size_t n,
                               gc_block *out)
{
    if (host_is_le_block()) {
        memcpy(out, in_bytes, n * 16U);
        return;
    }
    for (size_t i = 0U; i < n; i++) {
        out[i] = load_block_le(in_bytes + 16U * i);
    }
}

static void coeffs_from_12bit_bits(const uint8_t *bits, size_t n_coeffs,
                                   uint16_t *out)
{
    for (size_t i = 0U; i < n_coeffs; i++) {
        uint16_t v = 0U;
        for (unsigned b = 0U; b < 12U; b++) {
            v |= (uint16_t)((uint16_t)(bits[12U * i + b] & 1U) << b);
        }
        out[i] = v;
    }
}

static void write_interval_bits(const lat_interval_t *ivs, size_t n,
                                uint8_t *l_bits, uint8_t *r_bits,
                                uint8_t *wrap_bits)
{
    for (size_t i = 0U; i < n; i++) {
        for (unsigned b = 0U; b < 12U; b++) {
            l_bits[12U * i + b] = (uint8_t)((ivs[i].lo >> b) & 1U);
            r_bits[12U * i + b] = (uint8_t)((ivs[i].hi >> b) & 1U);
        }
        wrap_bits[i] = (uint8_t)(ivs[i].wrap & 1U);
    }
}

/* Domain-separated SHA3-256 helper: H_ctx(tag || header || payload). */
static int hash_ctx_parts_scratch(const char *tag, const uint8_t *hdr,
                                  size_t hdr_len, const uint8_t *body,
                                  size_t body_len, uint8_t *scratch,
                                  size_t scratch_cap, uint8_t out[32])
{
    size_t tag_len = strlen(tag) + 1U;
    size_t total = tag_len + hdr_len + body_len;
    uint8_t stack_buf[512];
    uint8_t *buf;
    int heap = 0;

    if (total <= sizeof(stack_buf)) {
        buf = stack_buf;
    } else if (scratch != NULL && total <= scratch_cap) {
        buf = scratch;
    } else {
        buf = malloc(total);
        if (buf == NULL) {
            return -1;
        }
        heap = 1;
    }
    memcpy(buf, tag, tag_len);
    if (hdr_len > 0U) {
        memcpy(buf + tag_len, hdr, hdr_len);
    }
    if (body_len > 0U) {
        memcpy(buf + tag_len + hdr_len, body, body_len);
    }
    mlk_sha3_256(out, buf, total);
    if (heap) {
        free(buf);
    }
    return 0;
}

static int hash_ctx_parts(const char *tag, const uint8_t *hdr,
                          size_t hdr_len, const uint8_t *body,
                          size_t body_len, uint8_t out[32])
{
    return hash_ctx_parts_scratch(tag, hdr, hdr_len, body, body_len, NULL,
                                  0U, out);
}

static int compute_h_f1(uint64_t qid, uint64_t inst_id, uint32_t slot_id,
                        uint32_t req_id, tdec_requester_role_t requester,
                        const uint8_t *ct, size_t ct_bytes,
                        uint8_t *scratch, size_t scratch_cap,
                        uint8_t out[32])
{
    uint8_t hdr[28];
    store_le64(hdr, qid);
    store_le64(hdr + 8U, inst_id);
    store_le32(hdr + 16U, slot_id);
    store_le32(hdr + 20U, req_id);
    store_le32(hdr + 24U, (uint32_t)requester);
    return hash_ctx_parts_scratch("TDEC-F1", hdr, sizeof(hdr), ct,
                                  ct_bytes, scratch, scratch_cap, out);
}

static int compute_witness_hash(const char *tag, uint64_t inst_id,
                                uint32_t slot_id, const uint8_t *data,
                                size_t len, uint8_t *scratch,
                                size_t scratch_cap, uint8_t out[32])
{
    uint8_t hdr[12];
    store_le64(hdr, inst_id);
    store_le32(hdr + 8U, slot_id);
    return hash_ctx_parts_scratch(tag, hdr, sizeof(hdr), data, len,
                                  scratch, scratch_cap, out);
}

static int hash_ctx_bulk(const char *tag, const uint8_t *hdr,
                         size_t hdr_len, const uint8_t *body,
                         size_t body_len, uint8_t out[32])
{
#if !defined(MLK_CONFIG_SERIAL_FIPS202_ONLY)
    if (body_len >= 512U) {
        size_t chunk = body_len / 4U;
        size_t rem = body_len - 4U * chunk;
        uint8_t leaves[128 + 3];
        mlk_shake256x4(leaves, leaves + 32U, leaves + 64U, leaves + 96U,
                       32U, body, body + chunk, body + 2U * chunk,
                       body + 3U * chunk, chunk);
        if (rem > 0U) {
            memcpy(leaves + 128U, body + 4U * chunk, rem);
        }
        return hash_ctx_parts(tag, hdr, hdr_len, leaves, 128U + rem, out);
    }
#endif
    return hash_ctx_parts(tag, hdr, hdr_len, body, body_len, out);
}

static int compute_label_proof(uint64_t qid, uint64_t inst_id,
                               uint32_t slot_id, const gc_block *labels,
                               size_t n_labels, uint8_t out[32])
{
    uint8_t hdr[20];
    size_t body_len = n_labels * 16U;
    store_le64(hdr, qid);
    store_le64(hdr + 8U, inst_id);
    store_le32(hdr + 16U, slot_id);
    if (host_is_le_block()) {
        return hash_ctx_bulk("TDEC-F3-LBL", hdr, sizeof(hdr),
                             (const uint8_t *)labels, body_len, out);
    }
    uint8_t *body = malloc(body_len ? body_len : 1U);
    int rc;
    if (body == NULL) {
        return -1;
    }
    for (size_t i = 0U; i < n_labels; i++) {
        store_block_le(body + 16U * i, labels[i]);
    }
    rc = hash_ctx_bulk("TDEC-F3-LBL", hdr, sizeof(hdr), body, body_len,
                       out);
    free(body);
    return rc;
}

static int seal_encrypt(const uint8_t key[32], const uint8_t *plain,
                        size_t plain_len, uint8_t *ct_out,
                        uint8_t tag_out[TDEC_SEAL_TAG_BYTES])
{
    gc_block aes_key = load_block_le(key);
    gc_block aes_nonce = load_block_le(key + 16U);
    gc_aes_ctr_xor(aes_key, aes_nonce, ct_out, plain, plain_len);
    return hash_ctx_bulk("seal-tag", key, 32U, ct_out, plain_len, tag_out);
}

static int seal_decrypt(const uint8_t key[32], const uint8_t *ct,
                        size_t plain_len,
                        const uint8_t tag[TDEC_SEAL_TAG_BYTES],
                        uint8_t *plain_out)
{
    uint8_t exp_tag[TDEC_SEAL_TAG_BYTES];
    gc_block aes_key;
    gc_block aes_nonce;

    if (hash_ctx_bulk("seal-tag", key, 32U, ct, plain_len, exp_tag) != 0) {
        return -1;
    }
    if (!ct_memeq(exp_tag, tag, TDEC_SEAL_TAG_BYTES)) {
        return -1;
    }
    aes_key = load_block_le(key);
    aes_nonce = load_block_le(key + 16U);
    gc_aes_ctr_xor(aes_key, aes_nonce, plain_out, ct, plain_len);
    return 0;
}

static void rel_xor_pad(const uint8_t rel_key[32],
                        const uint8_t in[TDEC_ONLINE_OUT_BYTES],
                        uint8_t out[TDEC_ONLINE_OUT_BYTES])
{
    uint8_t kdf_in[7 + 32];
    uint8_t pad[TDEC_ONLINE_OUT_BYTES];
    memcpy(kdf_in, "rel-enc", 7U);
    memcpy(kdf_in + 7U, rel_key, 32U);
    mlk_shake256(pad, sizeof(pad), kdf_in, sizeof(kdf_in));
    for (size_t i = 0U; i < TDEC_ONLINE_OUT_BYTES; i++) {
        out[i] = (uint8_t)(in[i] ^ pad[i]);
    }
}

gc_block tdec_gf128_mul(gc_block a, gc_block b)
{
    gc_block res = {0ULL, 0ULL};
    gc_block cur = a;
    for (unsigned i = 0U; i < 128U; i++) {
        uint64_t bit = (i < 64U) ? ((b.lo >> i) & 1ULL)
                                 : ((b.hi >> (i - 64U)) & 1ULL);
        uint64_t mask = 0ULL - bit;
        uint64_t carry;
        uint64_t red_mask;
        res.lo ^= cur.lo & mask;
        res.hi ^= cur.hi & mask;
        carry = cur.hi >> 63;
        red_mask = 0ULL - carry;
        cur.hi = (cur.hi << 1) | (cur.lo >> 63);
        cur.lo = (cur.lo << 1) ^ (UINT64_C(0x87) & red_mask);
    }
    return res;
}

int tdec_requester_init_query(tdec_req_query_t *q, lat_paramset_t ps,
                              uint64_t qid, uint32_t requester_id,
                              const uint8_t *ct, size_t ct_bytes,
                              uint64_t seed)
{
    lat_params_t p;
    uint8_t keys[64];
    if (q == NULL || ct == NULL || lat_params_get(ps, &p) != 0 ||
        ct_bytes != p.ct_bytes) {
        return -1;
    }
    /* The four tag key shares must be independent: each server sees
     * one pair, and a server that could derive the other pair could
     * forge the requester's output check. Seed 0 draws them from the
     * operating system; a nonzero seed expands (seed, qid) with SHAKE256
     * for reproducible tests only. */
    if (seed == 0ULL) {
        if (getentropy(keys, sizeof(keys)) != 0)
            return -1;
    } else {
        uint8_t in[24];
        memcpy(in, "tdec-req", 8);
        for (unsigned i = 0; i < 8; i++) {
            in[8 + i] = (uint8_t)(seed >> (8 * i));
            in[16 + i] = (uint8_t)(qid >> (8 * i));
        }
        mlk_shake256(keys, sizeof(keys), in, sizeof(in));
    }
    memset(q, 0, sizeof(*q));
    q->qid = qid;
    q->requester_id = requester_id;
    q->ps = ps;
    q->ct_bytes = ct_bytes;
    memcpy(q->ct, ct, ct_bytes);
    q->k_r0 = load_block_le(keys);
    q->kp_r0 = load_block_le(keys + 16);
    q->k_r1 = load_block_le(keys + 32);
    q->kp_r1 = load_block_le(keys + 48);
    memset(keys, 0, sizeof(keys));
    q->k_r = gc_xor(q->k_r0, q->k_r1);
    q->kp_r = gc_xor(q->kp_r0, q->kp_r1);
    return 0;
}

static void derive_w_bounds_bits(const uint16_t delta[LAT_N],
                                 uint8_t *out_bits)
{
    const lat_interval_t base_iv = {TDEC_M_PRIME_LO, TDEC_M_PRIME_HI, 0U};
    lat_interval_t shifted[LAT_N];
    for (size_t j = 0U; j < LAT_N; j++) {
        (void)lat_interval_shift(&base_iv, delta[j], &shifted[j]);
    }
    write_interval_bits(shifted, LAT_N, out_bits, out_bits + LAT_N * 12U,
                        out_bits + 2U * LAT_N * 12U);
}

static void derive_beta_bounds_bits(lat_paramset_t ps, const uint8_t *ct,
                                    const uint16_t *delta_p, size_t n_u,
                                    size_t n_v, uint8_t *out_bits)
{
    lat_interval_t ivs[(LAT_MAX_K + 1U) * LAT_N];
    (void)lat_reenc_compare_bounds_all(ps, ct, delta_p, ivs);
    write_interval_bits(ivs, n_u, out_bits, out_bits + n_u * 12U,
                        out_bits + 2U * n_u * 12U);
    write_interval_bits(ivs + n_u, n_v, out_bits + n_u * 25U,
                        out_bits + n_u * 25U + n_v * 12U,
                        out_bits + n_u * 25U + 2U * n_v * 12U);
}

static void block_to_bits(gc_block b, uint8_t bits[128])
{
    for (unsigned i = 0U; i < 64U; i++) {
        bits[i] = (uint8_t)((b.lo >> i) & 1ULL);
        bits[64U + i] = (uint8_t)((b.hi >> i) & 1ULL);
    }
}

/* Hash of 256 F_{q^6} MACs (owner's opened delta share), domain-separated
 * by instance, slot and owner. */
static int fe_mac_hash(unsigned owner, uint64_t inst_id, uint32_t slot_id,
                       uint16_t m[TDEC_FE_DEG][LAT_N], uint8_t out[32])
{
    uint8_t hdr[13];
    uint8_t body[TDEC_FE_DEG * LAT_N * 2U];
    store_le64(hdr, inst_id);
    store_le32(hdr + 8U, slot_id);
    hdr[12] = (uint8_t)owner;
    for (size_t j = 0U; j < LAT_N; j++) {
        for (size_t t = 0U; t < TDEC_FE_DEG; t++) {
            uint16_t v = m[t][j];
            body[2U * (TDEC_FE_DEG * j + t)] = (uint8_t)(v & 0xFFU);
            body[2U * (TDEC_FE_DEG * j + t) + 1U] = (uint8_t)(v >> 8);
        }
    }
    return hash_ctx_parts("TDEC-DELTA-MAC", hdr, sizeof(hdr), body,
                          sizeof(body), out);
}

/* Owner side: MACs of delta^i = w^i + rho^i under the peer's key. The
 * public term v of w^0 carries no MAC (the verifier adjusts its key). */
static int delta_macs_own(const tdec_party_key_t *key,
                          uint16_t rho_mac[TDEC_FE_DEG][LAT_N],
                          const uint8_t *ct,
                          uint16_t out[TDEC_FE_DEG][LAT_N])
{
    for (size_t t = 0U; t < TDEC_FE_DEG; t++) {
        if (lat_w_share(1U, &key->s_mac[t], ct, out[t]) != 0) {
            return -1;
        }
        for (size_t j = 0U; j < LAT_N; j++) {
            out[t][j] = (uint16_t)((out[t][j] + rho_mac[t][j]) % LAT_Q);
        }
    }
    return 0;
}

/* Verifier side: expected MACs K[delta^owner] + delta^owner * Lambda. */
static int delta_macs_expected(unsigned owner, const tdec_party_key_t *key,
                               const tdec_party_exec_ctx_t *exec_ctx,
                               uint16_t rho_key[TDEC_FE_DEG][LAT_N],
                               const uint8_t *ct,
                               const uint16_t delta_peer[LAT_N],
                               uint16_t out[TDEC_FE_DEG][LAT_N])
{
    uint16_t v[LAT_N];
    if (owner == 0U) {
        if (lat_w_share(0U, &exec_ctx->zero_share, ct, v) != 0) {
            return -1;
        }
    } else {
        memset(v, 0, sizeof(v));
    }
    for (size_t t = 0U; t < TDEC_FE_DEG; t++) {
        uint32_t lam = key->lambda[t];
        if (lat_w_share(1U, &key->s_key[t], ct, out[t]) != 0) {
            return -1;
        }
        for (size_t j = 0U; j < LAT_N; j++) {
            uint32_t x = (uint32_t)out[t][j] + rho_key[t][j] +
                         (uint32_t)(LAT_Q - v[j]) * lam +
                         (uint32_t)delta_peer[j] * lam;
            out[t][j] = (uint16_t)(x % LAT_Q);
        }
    }
    return 0;
}

/* Seed of the fold coefficients of a deferred region: a hash of the
 * published masked values of its AND gates. */
static int fold_seed(const char *tag, uint64_t inst_id, uint32_t slot_id,
                     const uint8_t *packed, size_t len, uint8_t *scratch,
                     size_t scratch_cap, uint8_t out[32])
{
    return compute_witness_hash(tag, inst_id, slot_id, packed, len,
                                scratch, scratch_cap, out);
}

static void block_bytes(gc_block b, uint8_t out[16])
{
    store_block_le(out, b);
}

/* Hash of the MACs of P1's y_hat output-mask shares under Delta_0. */
static int yhat_mac_hash(uint64_t inst_id, uint32_t slot_id,
                         const gc_block *macs, size_t n, uint8_t out[32])
{
    uint8_t hdr[12];
    uint8_t *body = malloc(n ? 16U * n : 1U);
    int rc;
    if (body == NULL) {
        return -1;
    }
    store_le64(hdr, inst_id);
    store_le32(hdr + 8U, slot_id);
    for (size_t i = 0U; i < n; i++) {
        store_block_le(body + 16U * i, macs[i]);
    }
    rc = hash_ctx_bulk("TDEC-YHAT-MAC", hdr, sizeof(hdr), body, 16U * n,
                       out);
    free(body);
    return rc;
}

static int server_mask_hash(const tdec_online_circuits_t *circs,
                            uint64_t inst, uint32_t slot,
                            const gc_block macs[256], uint8_t out[32])
{
    uint8_t hdr[16], body[256 * 16];
    store_le64(hdr, inst);
    store_le32(hdr + 8, slot);
    store_le32(hdr + 12, (uint32_t)circs->requester);
    for (size_t i = 0; i < 256; i++)
        store_block_le(body + 16 * i, macs[i]);
    return hash_ctx_bulk("TDEC-SERVER-OUTPUT", hdr, sizeof(hdr), body,
                         sizeof(body), out);
}

int tdec_server_finish(const tdec_online_circuits_t *circs,
                       const tdec_slot_p0_t *slot,
                       const tdec_p0_to_r_t *evaluated,
                       const tdec_p1_to_r_t *release, uint8_t k_out[32])
{
    uint8_t clear[64], expected[32], bits[256];
    gc_block macs[256];
    if (!circs || !circs->requester || !slot || !slot->real ||
        !slot->consumed || !slot->output_verified ||
        slot->requester != circs->requester || slot->ps != circs->ps ||
        !evaluated || !release || !k_out)
        return -1;
    memset(k_out, 0, 32);
    rel_xor_pad(evaluated->rel_key, release->enc_mask_p1, clear);
    unpack_bits(clear, 256, bits);
    for (size_t i = 0; i < 256; i++)
        macs[i] =
            gc_xor(slot->output_key[i], gc_select(slot->delta0, bits[i]));
    if (server_mask_hash(circs, slot->inst_id, slot->slot_id, macs,
                         expected) ||
        !ct_memeq(clear + 32, expected, 32))
        return -1;
    for (size_t i = 0; i < 32; i++)
        k_out[i] = evaluated->masked_xor_p0[i] ^ clear[i];
    return 0;
}

static int fault_is(const tdec_tamper_cfg_t *t, tdec_tamper_kind_t k)
{
    return t && t->kind == k;
}

static void fault_mark(tdec_online_stats_t *stats)
{
    if (stats && !stats->deviation_ns)
        stats->deviation_ns = tdec_net_now_ns();
}

static void fault_flip(const tdec_tamper_cfg_t *t, tdec_tamper_kind_t k,
                       uint8_t *buf, size_t n, tdec_online_stats_t *stats)
{
    if (fault_is(t, k)) {
        fault_mark(stats);
        flip_buf_bit(buf, n, t->bit_index);
    }
}

#ifdef TDEC_HAVE_ZK
/* The circuit plan fixes public c, zero z^0 and the committed P1 z.
 * Each slot has disjoint fresh bits under this instance's Delta_0. */
static zk_inputs rejection_inputs(const tdec_online_circuits_t *cs,
                                  const uint8_t *ct_bits,
                                  const prep_bit z[256],
                                  const prep_bit *fresh, uint32_t slot,
                                  zk_segment seg[3])
{
    seg[0] = (zk_segment){cs->bj_c, (uint32_t)cs->params.ct_bytes * 8,
                          ZK_PUBLIC, ct_bits, NULL};
    seg[1] = (zk_segment){cs->bj_z0, 256, ZK_ZERO, NULL, NULL};
    seg[2] = (zk_segment){cs->bj_z1, 256, ZK_COMMITTED, NULL, z};
    return (zk_inputs){seg, 3, fresh, cs->zk_fresh_count,
                       UINT64_C(0x4b42415200000000) | slot};
}

/* Coin-free opening of the proof output XOR P1's tail input mask.
 * The hash binds all MACs to this query and slot. */
static int kbar_open_hash(uint64_t inst, uint32_t slot, uint64_t qid,
                          const prep_bit out[256],
                          const prep_bit mask[256], gc_block delta,
                          const uint8_t *opened, uint8_t digest[32])
{
    uint8_t hdr[20], body[256 * 16];
    store_le64(hdr, inst);
    store_le32(hdr + 8, slot);
    store_le64(hdr + 12, qid);
    for (size_t i = 0; i < 256; i++) {
        gc_block m =
            opened
                ? gc_xor(gc_xor(out[i].key, mask[i].key),
                         gc_select(delta, (opened[i / 8] >> (i % 8)) & 1))
                : gc_xor(out[i].mac, mask[i].mac);
        store_block_le(body + 16 * i, m);
    }
    return hash_ctx_bulk("TDEC-A-KBAR-OPEN", hdr, sizeof(hdr), body,
                         sizeof(body), digest);
}
#endif

int tdec_online_p1_exec(
    const tdec_online_circuits_t *circs, tdec_party_exec_ctx_t *exec_ctx,
    const tdec_party_key_t *key1, tdec_slot_p1_t *slot1,
    const tdec_req_query_t *query, tdec_net_t *s2s_net,
    tdec_net_t *p1_to_r_net, const tdec_tamper_cfg_t *tamper,
    tdec_p1_to_r_t *out_p1_r, tdec_online_stats_t *stats)
{
    const lat_params_t *p;
    const gc_circuit *ca, *cbj;
    size_t n_u, n_v, n_tot, n_r;
    size_t c_bits, alpha_pub_bits, beta_pub_bits, yhat_bits;
    size_t yhat_bytes, alpha_and_bytes, j_and_bytes;
    size_t f1_len, f2a_len, f2b_len, f3_clear_len, f3_plain_len;
    size_t f3_sealed_len, zk_req_len;

    uint8_t *f1_buf = NULL;
    uint8_t *f2a_buf = NULL;
    uint8_t *f2b_buf = NULL;
    uint8_t *f3_plain = NULL;
    uint8_t *f3_buf = NULL;
    uint8_t *zk_req_buf = NULL;

    gc_block *a_in_lbl = NULL;
    uint8_t *a_in_mask = NULL;
    gc_block *a_out_lbl = NULL;
    uint8_t *a_out_mask = NULL;
    uint8_t *yhat_bits_dec = NULL;
    uint16_t *yhat_coeffs = NULL;
    uint8_t *beta_bounds_bits = NULL;
    uint8_t *c_bit_arr = NULL;

    uint16_t w1[LAT_N], delta1[LAT_N], delta0[LAT_N], delta[LAT_N];
    uint16_t l_yhat[(LAT_MAX_K + 1U) * LAT_N];
    uint16_t delta_p[(LAT_MAX_K + 1U) * LAT_N];
    uint8_t w_bounds_bits[LAT_N * 25U];
    uint8_t kr0_masked[256];
    uint8_t kr1_bits[128], kpr1_bits[128];
    uint8_t kr1_masked[256];
    uint8_t j_wit[32], j_exp_p0[32], j_ans_p1[32];
    uint8_t alpha_wit[32], seal_key[32], rel_key[32], label_proof[32];
    uint8_t out_mask_p1_packed[TDEC_ONLINE_OUT_BYTES];
    uint16_t dmac[TDEC_FE_DEG][LAT_N];
    uint8_t fseed[32];
    size_t wit_len = 32U;
    int real, mode_a, reversed;
    size_t rm;

#ifdef TDEC_HAVE_ZK
    zk_prover *proof = NULL;
    gc_block zk_expected = {0, 0};
#endif
    uint64_t cpu_start, t0, t1, t2, t3;
    int rc = -1;
    int inst_abort = 1;
    int stage = TDEC_ONLINE_STAGE_TRANSPORT;

    if (!circs || !exec_ctx || !exec_ctx->alpha_cc || !key1 || !slot1 ||
        !query || !s2s_net || !out_p1_r) {
        return -1;
    }
    mode_a = circs->mode == TDEC_MODE_A;
    reversed = circs->requester == TDEC_REQUESTER_P1;
    real = slot1->real != 0;
    if (slot1->mode != circs->mode || key1->mode != circs->mode ||
        (mode_a &&
         (!real || !slot1->store || (reversed && !slot1->zk_seeds))))
        return -1;
    rm = real ? 32U : 0U;
    if (real && (!key1->auth || (!mode_a && !exec_ctx->beta_j_cc))) {
        return -1;
    }
    if (slot1->consumed ||
        key1->party != (circs->requester == TDEC_REQUESTER_P1 ? 0U : 1U) ||
        slot1->requester != circs->requester || key1->ps != circs->ps ||
        slot1->ps != circs->ps || query->ps != circs->ps ||
        query->ct_bytes != circs->params.ct_bytes) {
        return -1;
    }
    if (slot1->store != NULL &&
        tdec_store_slot_usable(slot1->store, slot1->inst_id,
                               slot1->slot_id) != TDEC_STORE_OK) {
        return -1;
    }
    /* Consume slot before sending F1. */
    slot1->consumed = 1;

    cpu_start = thread_cpu_ns();
    t0 = cpu_start;
    if (stats != NULL) {
        stats->ts_p1_enter = tdec_net_now_ns();
    }

    p = &circs->params;
    ca = &circs->alpha.circuit;
    cbj = &circs->beta_j.circuit;
    n_u = (size_t)p->k * LAT_N;
    n_v = LAT_N;
    n_tot = n_u + n_v;
    n_r = p->reenc_in_polys * LAT_N;

    c_bits = p->ct_bytes * 8U;
    alpha_pub_bits = LAT_N * 25U;
    beta_pub_bits = n_tot * 25U;
    yhat_bits = n_r * 12U;
    yhat_bytes = yhat_bits / 8U;
    alpha_and_bytes = (ca->ands + 7U) / 8U;
    j_and_bytes = (cbj->ands + 7U) / 8U;

    zk_req_len =
        (mode_a && reversed) ? circs->zk_correction_size + 64U : 0U;
    f1_len =
        32U + LAT_POLY_BYTES + rm +
        (mode_a ? (reversed ? 16U + 256U * 16U
                            : circs->zk_correction_size + 64U + 256U * 16U)
                : c_bits * 16U);
    f2a_len = LAT_POLY_BYTES + rm + alpha_pub_bits * 16U +
              (circs->requester ? 0U : 32U);
    f2b_len =
        mode_a ? (reversed ? ZK_RESPONSE_BYTES : 16U) : j_and_bytes + 32U;
    f3_clear_len = alpha_and_bytes + ((mode_a && reversed) ? 0U : 32U);
    f3_plain_len =
        yhat_bytes + rm + 32U + 32U + beta_pub_bits * 16U + 256U * 16U +
        (circs->requester ? 0U : (32U + 256U * 16U + 256U * 16U));
    f3_sealed_len = f3_plain_len + TDEC_SEAL_TAG_BYTES;

    f1_buf = exec_ctx->f1_buf;
    f2a_buf = exec_ctx->f2a_buf;
    f2b_buf = exec_ctx->f2b_buf;
    f3_plain = exec_ctx->f3_plain;
    f3_buf = exec_ctx->f3_buf;
    zk_req_buf = exec_ctx->zk_req_buf;
    a_in_lbl = exec_ctx->a_in_lbl;
    a_in_mask = exec_ctx->a_in_mask;
    a_out_lbl = exec_ctx->a_out_lbl;
    a_out_mask = exec_ctx->a_out_mask;
    yhat_bits_dec = exec_ctx->yhat_bits_dec;
    yhat_coeffs = exec_ctx->yhat_coeffs;
    beta_bounds_bits = exec_ctx->beta_bounds_bits;
    c_bit_arr = exec_ctx->c_bit_arr;
    if (!f1_buf || !f2a_buf || !f2b_buf || !f3_plain || !f3_buf ||
        (zk_req_len && !zk_req_buf) || !a_in_lbl || !a_in_mask ||
        !a_out_lbl || !a_out_mask || !yhat_bits_dec || !yhat_coeffs ||
        !beta_bounds_bits || !c_bit_arr) {
        goto cleanup;
    }
    if (stats != NULL) {
        stats->ts_p1_alloc = tdec_net_now_ns();
    }

    if (mode_a) {
        uint64_t ts0 = tdec_net_now_ns();
        if (tdec_store_consume_slot(slot1->store, slot1->inst_id,
                                    slot1->slot_id) != TDEC_STORE_OK)
            goto cleanup;
        if (stats) {
            stats->p1_store_ns = tdec_net_now_ns() - ts0;
            if (!reversed)
                stats->zk_commit_durable = 1;
        }
    }

    unpack_bits(query->ct, c_bits, c_bit_arr);
    if (mode_a && reversed) {
#ifdef TDEC_HAVE_ZK
        /* Physical P0 (verifier, beta_tail garbler) receives P1's proof
         * commitment and Kbar opening attached to the request, checks the
         * opening under a fresh seed, and puts seed + Kbar labels in F1.
         */
        zk_segment seg[3];
        prep_bit out[256];
        uint8_t exp_hash[32];
        uint8_t kbar_masked[256];
        uint8_t *corr = zk_req_buf;
        uint8_t *opening = corr + circs->zk_correction_size;
        uint8_t *seed_dst = f1_buf + 32U + LAT_POLY_BYTES + rm;
        uint8_t *kbar_lbl_dst = seed_dst + 16U;
        stage = TDEC_ONLINE_STAGE_TRANSPORT;
        if (tdec_net_flight_begin(s2s_net, "F0ZK") != 0 ||
            tdec_net_recv(s2s_net, zk_req_buf, zk_req_len) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        tdec_net_flight_end(s2s_net, NULL);
        stage = TDEC_ONLINE_STAGE_ZK_SEED;
        {
            int reuse = fault_is(tamper, TDEC_TAMPER_ZK_SEED_REUSE);
            if (reuse)
                fault_mark(stats);
            if (tdec_rejection_seed_next(slot1->zk_seeds, seed_dst, reuse))
                goto cleanup;
            if (stats)
                stats->zk_challenges++;
        }
        {
            zk_inputs in =
                rejection_inputs(circs, c_bit_arr, slot1->zk_z,
                                 slot1->zk_fresh, slot1->slot_id, seg);
            stage = TDEC_ONLINE_STAGE_ZK;
            if (zk_verify_pass(circs->rejection_plan, &in, slot1->delta1,
                               corr, seed_dst, out, &zk_expected))
                goto cleanup;
        }
        stage = TDEC_ONLINE_STAGE_KBAR;
        if (kbar_open_hash(slot1->inst_id, slot1->slot_id, query->qid, out,
                           slot1->kbar_mask, slot1->delta1, opening,
                           exp_hash) ||
            !ct_memeq(exp_hash, opening + 32, 32))
            goto cleanup;
        unpack_bits(opening, 256, kbar_masked);
        for (size_t i = 0; i < 256; i++)
            kbar_masked[i] ^= slot1->kbar_mask0[i];
        bits_to_block_array(slot1->alpha_ctx.backend, kbar_masked, 256,
                            slot1->beta_tail_kbar_zero, slot1->delta1,
                            kbar_lbl_dst);
        fault_flip(tamper, TDEC_TAMPER_KBAR_LABEL, kbar_lbl_dst, 256 * 16,
                   stats);
        stage = TDEC_ONLINE_STAGE_TRANSPORT;
#else
        goto cleanup;
#endif
    }

    /* ---- Flight 1: P1 -> P0 ---- */
    if (compute_h_f1(query->qid, slot1->inst_id, slot1->slot_id,
                     query->requester_id, circs->requester, query->ct,
                     query->ct_bytes, exec_ctx->hash_scratch,
                     exec_ctx->hash_scratch_cap, f1_buf) != 0) {
        goto cleanup;
    }
    if (lat_w_share(1U, &key1->s_share, query->ct, w1) != 0) {
        goto cleanup;
    }
    for (size_t j = 0U; j < LAT_N; j++) {
        delta1[j] = (uint16_t)((w1[j] + slot1->mu1[j]) % LAT_Q);
    }
    poly_encode_12(f1_buf + 32U, delta1);
    if (real) {
        if (delta_macs_own(key1, slot1->rho_mac, query->ct, dmac) != 0 ||
            fe_mac_hash(1U, slot1->inst_id, slot1->slot_id, dmac,
                        f1_buf + 32U + LAT_POLY_BYTES) != 0) {
            goto cleanup;
        }
    }
    if (mode_a && !reversed) {
#ifdef TDEC_HAVE_ZK
        zk_segment seg[3];
        zk_inputs in =
            rejection_inputs(circs, c_bit_arr, slot1->zk_z,
                             slot1->zk_fresh, slot1->slot_id, seg);
        prep_bit out[256];
        uint8_t local_in[32 + TDEC_ONLINE_MAX_CT_BYTES], kbar[32];
        uint8_t masked[256], opened[256];
        uint8_t *corr = f1_buf + 32U + LAT_POLY_BYTES + rm;
        uint8_t *opening = corr + circs->zk_correction_size;
        stage = TDEC_ONLINE_STAGE_ZK;
        proof = zk_prove_commit(circs->rejection_plan, &in, corr, out);
        if (!proof)
            goto cleanup;
        if (stats)
            stats->zk_commits++;
        memcpy(local_in, key1->z_share, 32);
        memcpy(local_in + 32, query->ct, query->ct_bytes);
        mlk_shake256(kbar, 32, local_in, 32 + query->ct_bytes);
        for (size_t i = 0; i < 256; i++) {
            uint8_t b = (kbar[i / 8] >> (i % 8)) & 1;
            if (out[i].bit != b)
                goto cleanup;
            opened[i] = b ^ slot1->kbar_mask[i].bit;
            masked[i] = opened[i] ^ slot1->kbar_mask0[i];
        }
        pack_bits(opened, 256, opening);
        if (kbar_open_hash(slot1->inst_id, slot1->slot_id, query->qid, out,
                           slot1->kbar_mask, (gc_block){0, 0}, NULL,
                           opening + 32))
            goto cleanup;
        bits_to_block_array(slot1->alpha_ctx.backend, masked, 256,
                            slot1->beta_tail_kbar_zero, slot1->delta1,
                            opening + 64);
        fault_flip(tamper, TDEC_TAMPER_ZK_CORRECTION, corr,
                   circs->zk_correction_size, stats);
        fault_flip(tamper, TDEC_TAMPER_KBAR_OPENING, opening, 64, stats);
        fault_flip(tamper, TDEC_TAMPER_KBAR_LABEL, opening + 64, 256 * 16,
                   stats);
        memset(local_in, 0, sizeof(local_in));
        memset(kbar, 0, sizeof(kbar));
#else
        goto cleanup;
#endif
    } else if (!mode_a) {
        bits_to_block_array(slot1->alpha_ctx.backend, c_bit_arr, c_bits,
                            slot1->beta_j_c_zero, slot1->delta1,
                            f1_buf + 32U + LAT_POLY_BYTES + rm);
    }
    if (tamper != NULL && tamper->kind == TDEC_TAMPER_F1_BIT) {
        fault_mark(stats);
        flip_buf_bit(f1_buf, f1_len, tamper->bit_index);
    }

    fault_flip(tamper, TDEC_TAMPER_H_AGREEMENT, f1_buf, 32, stats);
    fault_flip(tamper, TDEC_TAMPER_DELTA1_MAC,
               f1_buf + 32U + LAT_POLY_BYTES, rm, stats);
    if (fault_is(tamper, TDEC_TAMPER_DELTA1_RANGE)) {
        fault_mark(stats);
        delta1[0] = LAT_Q;
        poly_encode_12(f1_buf + 32U, delta1);
    }
    if (!mode_a)
        fault_flip(tamper, TDEC_TAMPER_J_PUBLIC_LABEL,
                   f1_buf + 32U + LAT_POLY_BYTES + rm, c_bits * 16U,
                   stats);
    t1 = thread_cpu_ns();
    if (stats != NULL) {
        stats->ts_p1_f1_ready = tdec_net_now_ns();
    }
    /* Durable consume-before-send (fdatasync) strictly before F1. */
    if (slot1->store != NULL && !mode_a) {
        uint64_t ts0 = tdec_net_now_ns();
        int src = tdec_store_consume_slot(slot1->store, slot1->inst_id,
                                          slot1->slot_id);
        if (stats != NULL) {
            stats->p1_store_ns = tdec_net_now_ns() - ts0;
        }
        if (src != TDEC_STORE_OK) {
            goto cleanup;
        }
    }
    if (fault_is(tamper, TDEC_TAMPER_SERVER_TIMEOUT)) {
        uint8_t never_sent;
        fault_mark(stats);
        /* Keep the connection open while deliberately withholding F1. */
        (void)tdec_net_recv(s2s_net, &never_sent, 1);
        goto cleanup;
    }
    if (mode_a && !reversed &&
        fault_is(tamper, TDEC_TAMPER_ZK_F1_TRUNCATE)) {
        fault_mark(stats);
        (void)tdec_net_send(
            s2s_net, f1_buf,
            32U + LAT_POLY_BYTES + rm + circs->zk_correction_size - 1);
        goto cleanup;
    }
    if (tdec_net_flight_begin(s2s_net, "F1") != 0 ||
        tdec_net_send(s2s_net, f1_buf, f1_len) != 0) {
        goto cleanup;
    }
    tdec_net_flight_end(s2s_net, NULL);
    if (stats != NULL) {
        stats->ts_p1_f1_sent = tdec_net_now_ns();
    }

    stage = TDEC_ONLINE_STAGE_TRANSPORT;
    /* ---- Flight 2a: receive delta^0, alpha public labels, k_R^0 mask ---
     */
    if (tdec_net_flight_begin(s2s_net, "F2") != 0 ||
        tdec_net_recv(s2s_net, f2a_buf, f2a_len) != 0) {
        goto cleanup;
    }
    t2 = thread_cpu_ns();
    if (stats != NULL) {
        stats->ts_p1_f2a_recv = tdec_net_now_ns();
    }

    stage = TDEC_ONLINE_STAGE_DELTA_RANGE;
    if (poly_decode_12_checked(delta0, f2a_buf) != 0) {
        inst_abort = 1;
        tdec_net_flight_end(s2s_net, NULL);
        goto cleanup;
    }
    if (real) {
        stage = TDEC_ONLINE_STAGE_DELTA_MAC;
        /* Coin-free check of P0's opened delta^0 against its MACs. */
        uint8_t exp_hash[32];
        if (delta_macs_expected(0U, key1, exec_ctx, slot1->rho_key,
                                query->ct, delta0, dmac) != 0 ||
            fe_mac_hash(0U, slot1->inst_id, slot1->slot_id, dmac,
                        exp_hash) != 0 ||
            !ct_memeq(exp_hash, f2a_buf + LAT_POLY_BYTES, 32U)) {
            inst_abort = 1;
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
    }
    for (size_t j = 0U; j < LAT_N; j++) {
        delta[j] = (uint16_t)((delta0[j] + delta1[j]) % LAT_Q);
    }
    derive_w_bounds_bits(delta, w_bounds_bits);
    if (!circs->requester) {
        unpack_bits(f2a_buf + LAT_POLY_BYTES + rm + alpha_pub_bits * 16U,
                    256U, kr0_masked);
    }

    /* Assemble alpha_online inputs: evaluator derives public masked bits.
     */
    unpack_block_array(f2a_buf + LAT_POLY_BYTES + rm, LAT_N * 12U,
                       a_in_lbl + circs->a_w_l);
    unpack_block_array(f2a_buf + LAT_POLY_BYTES + rm + LAT_N * 12U * 16U,
                       LAT_N * 12U, a_in_lbl + circs->a_w_r);
    unpack_block_array(
        f2a_buf + LAT_POLY_BYTES + rm + 2U * LAT_N * 12U * 16U, LAT_N,
        a_in_lbl + circs->a_w_wrap);
    memcpy(a_in_mask + circs->a_w_l, w_bounds_bits, LAT_N * 12U);
    memcpy(a_in_mask + circs->a_w_r, w_bounds_bits + LAT_N * 12U,
           LAT_N * 12U);
    memcpy(a_in_mask + circs->a_w_wrap, w_bounds_bits + 2U * LAT_N * 12U,
           LAT_N);

    memcpy(a_in_lbl + circs->a_h, slot1->alpha_h_active,
           256U * sizeof(gc_block));
    unpack_bits(key1->h, 256U, a_in_mask + circs->a_h);

    memcpy(a_in_lbl + circs->a_rho, slot1->alpha_rho_active,
           LAT_N * 12U * sizeof(gc_block));
    memset(a_in_mask + circs->a_rho, 0, LAT_N * 12U);

    memcpy(a_in_lbl + circs->a_r, slot1->alpha_r_active,
           yhat_bits * sizeof(gc_block));
    memset(a_in_mask + circs->a_r, 0, yhat_bits);
    if (stats != NULL) {
        stats->ts_p1_alpha_prep = tdec_net_now_ns();
    }

    if (real ? gc_compiled_evaluate_inputs(
                   &slot1->alpha_ctx, exec_ctx->alpha_cc,
                   slot1->alpha_eval_mat, slot1->alpha_rows, a_in_lbl,
                   a_in_mask, a_out_lbl, a_out_mask, f3_buf,
                   exec_ctx->a_la, exec_ctx->a_lb) != 0
             : gc_compiled_evaluate_packed(
                   &slot1->alpha_ctx, exec_ctx->alpha_cc,
                   slot1->alpha_eval_mat, slot1->alpha_rows, a_in_lbl,
                   a_in_mask, a_out_lbl, a_out_mask, f3_buf) != 0) {
        tdec_net_flight_end(s2s_net, NULL);
        goto cleanup;
    }

    t3 = thread_cpu_ns();
    if (stats != NULL) {
        stats->ts_p1_alpha_eval = tdec_net_now_ns();
    }

    /* ---- Flight 2b: receive J masked AND values and witness hash ---- */
    if (tdec_net_recv(s2s_net, f2b_buf, f2b_len) != 0) {
        tdec_net_flight_end(s2s_net, NULL);
        goto cleanup;
    }
    tdec_net_flight_end(s2s_net, NULL);
    if (stats != NULL) {
        stats->ts_p1_f2b_recv = tdec_net_now_ns();
    }

    {
        uint64_t t_f3_start = thread_cpu_ns();
        uint8_t *p_clear = f3_buf;
        uint8_t *p_plain = f3_plain;
        uint8_t *p_beta_lbls;

        if (mode_a && reversed) {
#ifdef TDEC_HAVE_ZK
            /* Physical P0 verifies P1's proof response from F2 before
             * sending F3 or the release packet. */
            stage = TDEC_ONLINE_STAGE_ZK;
            if (!zk_verify_check(zk_expected, slot1->delta1, f2b_buf)) {
                inst_abort = 1;
                goto cleanup;
            }
#else
            goto cleanup;
#endif
        } else if (mode_a) {
#ifdef TDEC_HAVE_ZK
            stage = TDEC_ONLINE_STAGE_ZK;
            if (zk_prove_respond(proof, f2b_buf, j_ans_p1))
                goto cleanup;
            fault_flip(tamper, TDEC_TAMPER_ZK_RESPONSE, j_ans_p1,
                       ZK_RESPONSE_BYTES, stats);
#else
            goto cleanup;
#endif
        } else {
            /* Verify P0's J witness hash and compute P1's J check answer.
             */
            if (real) {
                /* Garbler's folded witness of J from P0's published
                 * values. */
                gc_block m1;
                const gc_circuit *cj = &circs->beta_j.circuit;
                uint8_t *jin = calloc(cj->inputs ? cj->inputs : 1U, 1U);
                if (jin == NULL) {
                    goto cleanup;
                }
                memcpy(jin + circs->bj_c, c_bit_arr, c_bits);
                memcpy(jin + circs->bj_z0, slot1->beta_j_z0_masked, 256U);
                memcpy(jin + circs->bj_z1, slot1->beta_j_z1_masked, 256U);
                if (gc_compiled_eval_masks_inputs(
                        slot1->alpha_ctx.backend, exec_ctx->beta_j_cc, jin,
                        f2b_buf, exec_ctx->j_out_mask, exec_ctx->j_la,
                        exec_ctx->j_lb) != 0 ||
                    fold_seed("TDEC-J-CHI", slot1->inst_id, slot1->slot_id,
                              f2b_buf, j_and_bytes, exec_ctx->hash_scratch,
                              exec_ctx->hash_scratch_cap, fseed) != 0 ||
                    tdec_krrw_fold(slot1->delta1, slot1->beta_j_wit,
                                   cj->ands, exec_ctx->j_la,
                                   exec_ctx->j_lb, f2b_buf, fseed,
                                   &m1) != 0) {
                    free(jin);
                    goto cleanup;
                }
                free(jin);
                block_bytes(m1, j_wit);
                wit_len = 16U;
            } else if (compute_witness_hash(
                           "TDEC-J-WIT", slot1->inst_id, slot1->slot_id,
                           f2b_buf, j_and_bytes, exec_ctx->hash_scratch,
                           exec_ctx->hash_scratch_cap, j_wit) != 0) {
                goto cleanup;
            }
            if (compute_witness_hash(
                    "TDEC-J-P0", slot1->inst_id, slot1->slot_id, j_wit,
                    wit_len, exec_ctx->hash_scratch,
                    exec_ctx->hash_scratch_cap, j_exp_p0) != 0 ||
                compute_witness_hash(
                    "TDEC-J-P1", slot1->inst_id, slot1->slot_id, j_wit,
                    wit_len, exec_ctx->hash_scratch,
                    exec_ctx->hash_scratch_cap, j_ans_p1) != 0) {
                goto cleanup;
            }
            stage = TDEC_ONLINE_STAGE_J;
            if (!ct_memeq(f2b_buf + j_and_bytes, j_exp_p0, 32U)) {
                inst_abort = 1;
                goto cleanup;
            }
        }
        if (stats != NULL) {
            stats->ts_p1_j_chk = tdec_net_now_ns();
        }

        /* Pipeline F3 clear prefix (alpha AND masked bits + J answer)
         * immediately so P0 can evaluate alpha masks and expected labels
         * while P1 prepares and encrypts the sealed payload. */
        if (!(mode_a && reversed)) {
            memcpy(p_clear + alpha_and_bytes, j_ans_p1, 32U);
            fault_flip(tamper, TDEC_TAMPER_J_ANSWER,
                       p_clear + alpha_and_bytes, 32, stats);
        }
        if (tamper != NULL && tamper->kind == TDEC_TAMPER_F3_CLEAR_BIT) {
            fault_mark(stats);
            flip_buf_bit(f3_buf, f3_clear_len, tamper->bit_index);
        }
        stage = TDEC_ONLINE_STAGE_TRANSPORT;
        if (tdec_net_flight_begin(s2s_net, "F3") != 0 ||
            tdec_net_send(s2s_net, f3_buf, f3_clear_len) != 0) {
            goto cleanup;
        }
        if (tamper != NULL && tamper->kind == TDEC_TAMPER_F3_CLEAR_BIT) {
            fault_mark(stats);
            flip_buf_bit(f3_buf, f3_clear_len, tamper->bit_index);
        }

        /* Decode y_hat only to derive beta labels (no range abort on P1).
         */
        for (size_t i = 0U; i < yhat_bits; i++) {
            yhat_bits_dec[i] =
                (uint8_t)(a_out_mask[circs->a_out_yhat + i] ^
                          slot1->alpha_yhat_mask_p0[i] ^
                          slot1->alpha_yhat_mask_p1[i]);
        }
        coeffs_from_12bit_bits(yhat_bits_dec, n_r, yhat_coeffs);
        for (size_t i = 0U; i < n_r; i++) {
            if (yhat_coeffs[i] >= LAT_Q) {
                yhat_coeffs[i] %= LAT_Q;
            }
        }
        if (lat_reenc_eval_flat(&key1->reenc_key, yhat_coeffs, l_yhat) !=
            0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        for (size_t i = 0U; i < n_tot; i++) {
            delta_p[i] =
                (uint16_t)((l_yhat[i] + LAT_Q - slot1->phi[i]) % LAT_Q);
        }
        derive_beta_bounds_bits(circs->ps, query->ct, delta_p, n_u, n_v,
                                beta_bounds_bits);
        if (stats != NULL) {
            stats->ts_p1_reenc = tdec_net_now_ns();
        }

        /* Derive seal and release keys from the alpha witness. */
        if (real) {
            gc_block m1;
            if (fold_seed("TDEC-A-CHI", slot1->inst_id, slot1->slot_id,
                          p_clear, alpha_and_bytes, exec_ctx->hash_scratch,
                          exec_ctx->hash_scratch_cap, fseed) != 0 ||
                tdec_krrw_fold(slot1->delta1, slot1->alpha_wit, ca->ands,
                               exec_ctx->a_la, exec_ctx->a_lb, p_clear,
                               fseed, &m1) != 0) {
                tdec_net_flight_end(s2s_net, NULL);
                goto cleanup;
            }
            block_bytes(m1, alpha_wit);
            wit_len = 16U;
        } else if (compute_witness_hash(
                       "TDEC-A-WIT", slot1->inst_id, slot1->slot_id,
                       p_clear, alpha_and_bytes, exec_ctx->hash_scratch,
                       exec_ctx->hash_scratch_cap, alpha_wit) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        if (compute_witness_hash(
                "TDEC-SEAL", slot1->inst_id, slot1->slot_id, alpha_wit,
                wit_len, exec_ctx->hash_scratch,
                exec_ctx->hash_scratch_cap, seal_key) != 0 ||
            compute_witness_hash(
                "TDEC-REL", slot1->inst_id, slot1->slot_id, alpha_wit,
                wit_len, exec_ctx->hash_scratch,
                exec_ctx->hash_scratch_cap, rel_key) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }

        if (compute_label_proof(query->qid, slot1->inst_id, slot1->slot_id,
                                a_out_lbl, ca->outputs,
                                label_proof) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        if (stats != NULL) {
            stats->ts_p1_wit_lbl = tdec_net_now_ns();
        }

        /* Masked bits of P1's requester key shares k_R^1, k'_R^1. */
        if (!circs->requester) {
            block_to_bits(query->k_r1, kr1_bits);
            block_to_bits(query->kp_r1, kpr1_bits);
            for (size_t i = 0U; i < 128U; i++) {
                kr1_masked[i] =
                    (uint8_t)(kr1_bits[i] ^ slot1->beta_tail_kr1_mask[i]);
                kr1_masked[128U + i] =
                    (uint8_t)(kpr1_bits[i] ^
                              slot1->beta_tail_kpr1_mask[i]);
            }
        }

        /* Assemble sealed payload of F3. */
        pack_bits(slot1->alpha_yhat_mask_p1, yhat_bits, p_plain);
        p_plain += yhat_bytes;
        if (real) {
            if (yhat_mac_hash(slot1->inst_id, slot1->slot_id,
                              slot1->yhat_mac, yhat_bits, p_plain) != 0) {
                tdec_net_flight_end(s2s_net, NULL);
                goto cleanup;
            }
            p_plain += 32U;
        }
        pack_bits(a_out_mask + circs->a_out_kprime, 256U, p_plain);
        p_plain += 32U;
        memcpy(p_plain, label_proof, 32U);
        p_plain += 32U;

        p_beta_lbls = p_plain;
        bits_to_block_array(slot1->alpha_ctx.backend, beta_bounds_bits,
                            beta_pub_bits, slot1->beta_tail_bounds_zero,
                            slot1->delta1, p_plain);
        p_plain += beta_pub_bits * 16U;

        bits_to_block_array(
            slot1->alpha_ctx.backend, a_out_mask + circs->a_out_kprime,
            256U, slot1->beta_tail_kprime_zero, slot1->delta1, p_plain);
        p_plain += 256U * 16U;

        if (!circs->requester) {
            pack_bits(kr1_masked, 256U, p_plain);
            p_plain += 32U;

            bits_to_block_array(slot1->alpha_ctx.backend, kr1_masked, 128U,
                                slot1->beta_tail_kr1_zero, slot1->delta1,
                                p_plain);
            p_plain += 128U * 16U;
            bits_to_block_array(
                slot1->alpha_ctx.backend, kr1_masked + 128U, 128U,
                slot1->beta_tail_kpr1_zero, slot1->delta1, p_plain);
            p_plain += 128U * 16U;

            bits_to_block_array(slot1->alpha_ctx.backend, kr0_masked, 128U,
                                slot1->beta_tail_kr0_zero, slot1->delta1,
                                p_plain);
            p_plain += 128U * 16U;
            bits_to_block_array(
                slot1->alpha_ctx.backend, kr0_masked + 128U, 128U,
                slot1->beta_tail_kpr0_zero, slot1->delta1, p_plain);
        }

        if (tamper != NULL &&
            tamper->kind == TDEC_TAMPER_F3_BETA_LABEL_BIT) {
            fault_mark(stats);
            flip_buf_bit(p_beta_lbls, beta_pub_bits * 16U,
                         tamper->bit_index);
        }

        fault_flip(tamper, TDEC_TAMPER_YHAT_MAC, f3_plain + yhat_bytes, rm,
                   stats);
        fault_flip(tamper, TDEC_TAMPER_LABEL_PROOF,
                   f3_plain + yhat_bytes + rm + 32U, 32, stats);
        fault_flip(tamper, TDEC_TAMPER_KPRIME_PROOF,
                   f3_plain + yhat_bytes + rm, 32, stats);
        fault_flip(tamper, TDEC_TAMPER_BETA_PUBLIC_LABEL, p_beta_lbls,
                   beta_pub_bits * 16U, stats);
        if (seal_encrypt(seal_key, f3_plain, f3_plain_len,
                         f3_buf + f3_clear_len,
                         f3_buf + f3_clear_len + f3_plain_len) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }

        if (tamper != NULL && tamper->kind == TDEC_TAMPER_F3_SEALED_BIT) {
            fault_mark(stats);
            flip_buf_bit(f3_buf + f3_clear_len, f3_sealed_len,
                         tamper->bit_index);
        }

        /* Prepare P1 -> R release ciphertext sent alongside F3. */
        if (circs->requester) {
            pack_bits(slot1->beta_tail_out_mask_p1, 256,
                      out_mask_p1_packed);
            if (!real || server_mask_hash(
                             circs, slot1->inst_id, slot1->slot_id,
                             slot1->output_mac, out_mask_p1_packed + 32)) {
                tdec_net_flight_end(s2s_net, NULL);
                goto cleanup;
            }
        } else
            pack_bits(slot1->beta_tail_out_mask_p1, TDEC_ONLINE_OUT_BITS,
                      out_mask_p1_packed);
        fault_flip(tamper, TDEC_TAMPER_SERVER_MASK_MAC,
                   out_mask_p1_packed + 32, 32, stats);
        rel_xor_pad(rel_key, out_mask_p1_packed, out_p1_r->enc_mask_p1);
        if (tamper != NULL && tamper->kind == TDEC_TAMPER_P1_TO_R_BIT) {
            fault_mark(stats);
            flip_buf_bit(out_p1_r->enc_mask_p1, TDEC_ONLINE_OUT_BYTES,
                         tamper->bit_index);
        }

        if (stats != NULL) {
            uint64_t t_f3_end = thread_cpu_ns();
            stats->ts_p1_seal = tdec_net_now_ns();
            stats->p1_f1_ns = t1 - t0;
            stats->p1_alpha_ns = t3 - t2;
            stats->p1_f3_ns = t_f3_end - t_f3_start;
            stats->p1_cpu_ns = t_f3_end - cpu_start;
            stats->p1_to_r_bytes = TDEC_ONLINE_OUT_BYTES;
        }
    }

    if (tdec_net_send(s2s_net, f3_buf + f3_clear_len, f3_sealed_len) !=
        0) {
        tdec_net_flight_end(s2s_net, NULL);
        goto cleanup;
    }
    tdec_net_flight_end(s2s_net, NULL);

    if (p1_to_r_net != NULL) {
        if (tdec_net_send(p1_to_r_net, out_p1_r->enc_mask_p1,
                          TDEC_ONLINE_OUT_BYTES) != 0) {
            goto cleanup;
        }
    }
    if (stats != NULL) {
        stats->ts_p1_f3_sent = tdec_net_now_ns();
    }

    rc = 0;

cleanup:
#ifdef TDEC_HAVE_ZK
    if (mode_a) {
        if (slot1->zk_fresh) {
            OPENSSL_cleanse(slot1->zk_fresh,
                            slot1->zk_fresh_count * sizeof(prep_bit));
            free(slot1->zk_fresh);
            slot1->zk_fresh = NULL;
        }
        OPENSSL_cleanse(slot1->zk_z, sizeof(slot1->zk_z));
        if (stats)
            stats->zk_masks_erased = 1;
    }
#endif
#ifdef TDEC_HAVE_ZK
    zk_prover_free(proof);
#endif
    /* A deviating H sender knows it requested a slot-only rejection. */
    if (fault_is(tamper, TDEC_TAMPER_H_AGREEMENT))
        inst_abort = 0;
    if (stats) {
        stats->fail_stage = rc ? stage : TDEC_ONLINE_STAGE_NONE;
        stats->slot_failure = rc && !inst_abort;
        stats->abort_ns = rc ? tdec_net_now_ns() : 0;
        stats->sent_before_abort = s2s_net->total_bytes_sent;
    }
    if (rc != 0 && inst_abort && slot1->store != NULL) {
        (void)tdec_store_abort_instance(slot1->store, slot1->inst_id);
    }
    return rc;
}

int tdec_online_p0_exec(const tdec_online_circuits_t *circs,
                        tdec_party_exec_ctx_t *exec_ctx,
                        const tdec_party_key_t *key0,
                        tdec_slot_p0_t *slot0,
                        const tdec_req_query_t *query, tdec_net_t *s2s_net,
                        const tdec_tamper_cfg_t *tamper,
                        tdec_p0_to_r_t *out_p0_r,
                        tdec_online_stats_t *stats)
{
    const lat_params_t *p;
    const gc_circuit *ca, *cbj;
    size_t n_u, n_v, n_tot, n_r;
    size_t c_bits, alpha_pub_bits, beta_pub_bits, yhat_bits, rhop_bits;
    size_t yhat_bytes, alpha_and_bytes, j_and_bytes;
    size_t f1_len, f2a_len, f2b_len, f3_clear_len, f3_plain_len;
    size_t f3_sealed_len, f3_len, zk_req_len;

    uint8_t *f1_buf = NULL;
    uint8_t *f2a_buf = NULL;
    uint8_t *f2b_buf = NULL;
    uint8_t *f3_buf = NULL;
    uint8_t *f3_plain = NULL;
    uint8_t *zk_req_buf = NULL;

    gc_block *bj_in_lbl = NULL;
    uint8_t *bj_in_mask = NULL;
    gc_block kbar_out_lbl[256];
    uint8_t kbar_out_mask[256];

    uint8_t *alpha_in_mask = NULL;
    uint8_t *alpha_out_mask = NULL;
    gc_block *alpha_exp_lbl = NULL;
    uint8_t *yhat_mask_p1 = NULL;
    uint8_t *yhat_bits_dec = NULL;
    uint16_t *yhat_coeffs = NULL;

    uint8_t *beta_bounds_bits = NULL;
    gc_block *bt_in_lbl = NULL;
    uint8_t *bt_in_mask = NULL;
    gc_block bt_out_lbl[TDEC_ONLINE_OUT_BITS];
    uint8_t bt_out_mask[TDEC_ONLINE_OUT_BITS];
    uint8_t bt_out_xor_p0[TDEC_ONLINE_OUT_BITS];

    uint16_t w0[LAT_N], delta0[LAT_N], delta1[LAT_N], delta[LAT_N];
    uint16_t l_yhat[(LAT_MAX_K + 1U) * LAT_N];
    uint16_t delta_p[(LAT_MAX_K + 1U) * LAT_N];
    uint8_t h_f1_exp[32];
    uint8_t w_bounds_bits[LAT_N * 25U];
    uint8_t kr0_bits[128], kpr0_bits[128];
    uint8_t kr0_masked[256], kr1_masked[256];
    uint8_t kprime_masked_f3[256];
    uint8_t j_wit[32], j_hash_p0[32], j_exp_p1[32];
    uint8_t alpha_wit[32], seal_key[32], rel_key[32], exp_lbl_proof[32];
    uint16_t dmac[TDEC_FE_DEG][LAT_N];
    uint8_t fseed[32];
    size_t wit_len = 32U;
    int real, mode_a, reversed;
    size_t rm;

    int kbar_open_ok = 1;
#ifdef TDEC_HAVE_ZK
    zk_prover *proof = NULL;
    gc_block zk_expected = {0, 0};
#endif
    uint64_t cpu_start, t_w0, t_w1, t_j0, t_j1, t_f3_0, t_f3_1, t_bt0,
        t_bt1;
    int rc = -1;
    int inst_abort = 1;
    int stage = TDEC_ONLINE_STAGE_TRANSPORT;

    if (!circs || !exec_ctx || !exec_ctx->alpha_cc ||
        (circs->mode == TDEC_MODE_E && !exec_ctx->beta_j_cc) ||
        !exec_ctx->beta_tail_cc || !key0 || !slot0 || !query || !s2s_net ||
        !out_p0_r) {
        return -1;
    }
    if (slot0->consumed ||
        key0->party != (circs->requester == TDEC_REQUESTER_P1 ? 1U : 0U) ||
        slot0->requester != circs->requester || key0->ps != circs->ps ||
        slot0->ps != circs->ps || query->ps != circs->ps ||
        query->ct_bytes != circs->params.ct_bytes) {
        return -1;
    }
    mode_a = circs->mode == TDEC_MODE_A;
    reversed = circs->requester == TDEC_REQUESTER_P1;
    real = slot0->real != 0;
    if (slot0->mode != circs->mode || key0->mode != circs->mode ||
        (mode_a &&
         (!real || !slot0->store || (!reversed && !slot0->zk_seeds))))
        return -1;
    rm = real ? 32U : 0U;
    if (real && !key0->auth) {
        return -1;
    }
    if (slot0->store != NULL &&
        tdec_store_slot_usable(slot0->store, slot0->inst_id,
                               slot0->slot_id) != TDEC_STORE_OK) {
        return -1;
    }
    slot0->consumed = 1;
    /* Durable consume-before-send (fdatasync) strictly before F2 (and
     * strictly before the proof commitment in reversed mode A); running
     * here overlaps with F1 and covers H-mismatch failures. */
    if (slot0->store != NULL) {
        uint64_t ts0 = tdec_net_now_ns();
        int src = tdec_store_consume_slot(slot0->store, slot0->inst_id,
                                          slot0->slot_id);
        if (stats != NULL) {
            stats->p0_store_ns = tdec_net_now_ns() - ts0;
            if (mode_a && reversed && src == TDEC_STORE_OK)
                stats->zk_commit_durable = 1;
        }
        if (src != TDEC_STORE_OK) {
            return -1;
        }
    }

    cpu_start = thread_cpu_ns();
    if (stats != NULL) {
        stats->ts_p0_enter = tdec_net_now_ns();
    }

    p = &circs->params;
    ca = &circs->alpha.circuit;
    cbj = &circs->beta_j.circuit;
    n_u = (size_t)p->k * LAT_N;
    n_v = LAT_N;
    n_tot = n_u + n_v;
    n_r = p->reenc_in_polys * LAT_N;

    c_bits = p->ct_bytes * 8U;
    alpha_pub_bits = LAT_N * 25U;
    beta_pub_bits = n_tot * 25U;
    yhat_bits = n_r * 12U;
    rhop_bits = n_tot * 12U;
    yhat_bytes = yhat_bits / 8U;
    alpha_and_bytes = (ca->ands + 7U) / 8U;
    j_and_bytes = (cbj->ands + 7U) / 8U;

    zk_req_len =
        (mode_a && reversed) ? circs->zk_correction_size + 64U : 0U;
    f1_len =
        32U + LAT_POLY_BYTES + rm +
        (mode_a ? (reversed ? 16U + 256U * 16U
                            : circs->zk_correction_size + 64U + 256U * 16U)
                : c_bits * 16U);
    f2a_len = LAT_POLY_BYTES + rm + alpha_pub_bits * 16U +
              (circs->requester ? 0U : 32U);
    f2b_len =
        mode_a ? (reversed ? ZK_RESPONSE_BYTES : 16U) : j_and_bytes + 32U;
    f3_clear_len = alpha_and_bytes + ((mode_a && reversed) ? 0U : 32U);
    f3_plain_len =
        yhat_bytes + rm + 32U + 32U + beta_pub_bits * 16U + 256U * 16U +
        (circs->requester ? 0U : (32U + 256U * 16U + 256U * 16U));
    f3_sealed_len = f3_plain_len + TDEC_SEAL_TAG_BYTES;
    f3_len = f3_clear_len + f3_sealed_len;

    f1_buf = exec_ctx->f1_buf;
    f2a_buf = exec_ctx->f2a_buf;
    f2b_buf = exec_ctx->f2b_buf;
    f3_buf = exec_ctx->f3_buf;
    f3_plain = exec_ctx->f3_plain;
    zk_req_buf = exec_ctx->zk_req_buf;
    bj_in_lbl = exec_ctx->bj_in_lbl;
    bj_in_mask = exec_ctx->bj_in_mask;
    alpha_in_mask = exec_ctx->alpha_in_mask;
    alpha_out_mask = exec_ctx->alpha_out_mask;
    alpha_exp_lbl = exec_ctx->alpha_exp_lbl;
    yhat_mask_p1 = exec_ctx->yhat_mask_p1;
    yhat_bits_dec = exec_ctx->yhat_bits_dec;
    yhat_coeffs = exec_ctx->yhat_coeffs;
    beta_bounds_bits = exec_ctx->beta_bounds_bits;
    bt_in_lbl = exec_ctx->bt_in_lbl;
    bt_in_mask = exec_ctx->bt_in_mask;
    if (!f1_buf || !f2a_buf || !f2b_buf || !f3_buf || !f3_plain ||
        (zk_req_len && !zk_req_buf) || !bj_in_lbl || !bj_in_mask ||
        !alpha_in_mask || !alpha_out_mask || !alpha_exp_lbl ||
        !yhat_mask_p1 || !yhat_bits_dec || !yhat_coeffs ||
        !beta_bounds_bits || !bt_in_lbl || !bt_in_mask) {
        goto cleanup;
    }
    if (stats != NULL) {
        stats->ts_p0_alloc = tdec_net_now_ns();
    }

    if (mode_a && reversed) {
#ifdef TDEC_HAVE_ZK
        /* Physical P1 (requester, prover, beta_tail evaluator) sends the
         * proof commitment and Kbar opening with its request after durable
         * consumption of the proof masks. */
        zk_segment seg[3];
        uint8_t *ct_bits = bj_in_mask + circs->bj_c;
        prep_bit out[256];
        uint8_t local_in[32 + TDEC_ONLINE_MAX_CT_BYTES], kbar[32];
        uint8_t opened[256];
        uint8_t *corr = zk_req_buf;
        uint8_t *opening = corr + circs->zk_correction_size;
        unpack_bits(query->ct, c_bits, ct_bits);
        {
            zk_inputs in =
                rejection_inputs(circs, ct_bits, slot0->zk_z,
                                 slot0->zk_fresh, slot0->slot_id, seg);
            stage = TDEC_ONLINE_STAGE_ZK;
            proof = zk_prove_commit(circs->rejection_plan, &in, corr, out);
            if (!proof)
                goto cleanup;
            if (stats)
                stats->zk_commits++;
        }
        memcpy(local_in, key0->z_share, 32);
        memcpy(local_in + 32, query->ct, query->ct_bytes);
        mlk_shake256(kbar, 32, local_in, 32 + query->ct_bytes);
        for (size_t i = 0; i < 256; i++) {
            uint8_t b = (kbar[i / 8] >> (i % 8)) & 1;
            if (out[i].bit != b)
                goto cleanup;
            opened[i] = b ^ slot0->kbar_mask[i].bit;
            kbar_out_mask[i] = opened[i] ^ slot0->kbar_mask0[i];
        }
        pack_bits(opened, 256, opening);
        if (kbar_open_hash(slot0->inst_id, slot0->slot_id, query->qid, out,
                           slot0->kbar_mask, (gc_block){0, 0}, NULL,
                           opening + 32))
            goto cleanup;
        fault_flip(tamper, TDEC_TAMPER_ZK_CORRECTION, corr,
                   circs->zk_correction_size, stats);
        fault_flip(tamper, TDEC_TAMPER_KBAR_OPENING, opening, 64, stats);
        memset(local_in, 0, sizeof(local_in));
        memset(kbar, 0, sizeof(kbar));
        stage = TDEC_ONLINE_STAGE_TRANSPORT;
        if (fault_is(tamper, TDEC_TAMPER_ZK_F1_TRUNCATE)) {
            fault_mark(stats);
            (void)tdec_net_send(s2s_net, zk_req_buf,
                                circs->zk_correction_size - 1);
            goto cleanup;
        }
        if (tdec_net_flight_begin(s2s_net, "F0ZK") != 0 ||
            tdec_net_send(s2s_net, zk_req_buf, zk_req_len) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        tdec_net_flight_end(s2s_net, NULL);
#else
        goto cleanup;
#endif
    }

    /* ---- Receive Flight 1 (P1 -> P0) ---- */
    if (tdec_net_flight_begin(s2s_net, "F1") != 0 ||
        tdec_net_recv(s2s_net, f1_buf, f1_len) != 0) {
        goto cleanup;
    }
    tdec_net_flight_end(s2s_net, NULL);

    t_w0 = thread_cpu_ns();
    if (stats != NULL) {
        stats->ts_p0_f1_recv = tdec_net_now_ns();
    }
    if (compute_h_f1(query->qid, slot0->inst_id, slot0->slot_id,
                     query->requester_id, circs->requester, query->ct,
                     query->ct_bytes, exec_ctx->hash_scratch,
                     exec_ctx->hash_scratch_cap, h_f1_exp) != 0) {
        goto cleanup;
    }
    if (!ct_memeq(f1_buf, h_f1_exp, 32U)) {
        stage = TDEC_ONLINE_STAGE_H;
        inst_abort = 0;
        goto cleanup;
    }
    stage = TDEC_ONLINE_STAGE_DELTA_RANGE;
    if (poly_decode_12_checked(delta1, f1_buf + 32U) != 0) {
        inst_abort = 1;
        goto cleanup;
    }
    if (real) {
        stage = TDEC_ONLINE_STAGE_DELTA_MAC;
        /* Coin-free check of P1's opened delta^1 against its MACs. */
        uint8_t exp_hash[32];
        if (delta_macs_expected(1U, key0, exec_ctx, slot0->rho_key,
                                query->ct, delta1, dmac) != 0 ||
            fe_mac_hash(1U, slot0->inst_id, slot0->slot_id, dmac,
                        exp_hash) != 0 ||
            !ct_memeq(exp_hash, f1_buf + 32U + LAT_POLY_BYTES, 32U)) {
            inst_abort = 1;
            goto cleanup;
        }
    }

    /* Compute delta^0, delta, w-test bounds, and send Flight 2a right
     * away.
     */
    if (lat_w_share(0U, &key0->s_share, query->ct, w0) != 0) {
        goto cleanup;
    }
    for (size_t j = 0U; j < LAT_N; j++) {
        delta0[j] = (uint16_t)((w0[j] + slot0->mu0[j]) % LAT_Q);
        delta[j] = (uint16_t)((delta0[j] + delta1[j]) % LAT_Q);
    }
    derive_w_bounds_bits(delta, w_bounds_bits);

    if (!circs->requester) {
        block_to_bits(query->k_r0, kr0_bits);
        block_to_bits(query->kp_r0, kpr0_bits);
        for (size_t i = 0U; i < 128U; i++) {
            kr0_masked[i] =
                (uint8_t)(kr0_bits[i] ^ slot0->beta_tail_kr0_mask[i]);
            kr0_masked[128U + i] =
                (uint8_t)(kpr0_bits[i] ^ slot0->beta_tail_kpr0_mask[i]);
        }
    }

    poly_encode_12(f2a_buf, delta0);
    if (real) {
        if (delta_macs_own(key0, slot0->rho_mac, query->ct, dmac) != 0 ||
            fe_mac_hash(0U, slot0->inst_id, slot0->slot_id, dmac,
                        f2a_buf + LAT_POLY_BYTES) != 0) {
            goto cleanup;
        }
    }
    bits_to_block_array((mode_a ? slot0->beta_tail_wrk.hash.backend
                                : slot0->beta_j_ctx.backend),
                        w_bounds_bits, alpha_pub_bits,
                        slot0->alpha_pub_in_zero, slot0->delta0,
                        f2a_buf + LAT_POLY_BYTES + rm);
    if (!circs->requester) {
        pack_bits(kr0_masked, 256U,
                  f2a_buf + LAT_POLY_BYTES + rm + alpha_pub_bits * 16U);
    }
    if (tamper != NULL && tamper->kind == TDEC_TAMPER_F2A_BIT) {
        fault_mark(stats);
        flip_buf_bit(f2a_buf, f2a_len, tamper->bit_index);
    }

    fault_flip(tamper, TDEC_TAMPER_DELTA0_MAC, f2a_buf + LAT_POLY_BYTES,
               rm, stats);
    if (fault_is(tamper, TDEC_TAMPER_DELTA0_RANGE)) {
        fault_mark(stats);
        delta0[0] = LAT_Q;
        poly_encode_12(f2a_buf, delta0);
    }
    fault_flip(tamper, TDEC_TAMPER_ALPHA_PUBLIC_LABEL,
               f2a_buf + LAT_POLY_BYTES + rm, alpha_pub_bits * 16U, stats);
    t_w1 = thread_cpu_ns();
    if (stats != NULL) {
        stats->ts_p0_f2a_ready = tdec_net_now_ns();
    }

    if (tdec_net_flight_begin(s2s_net, "F2") != 0 ||
        tdec_net_send(s2s_net, f2a_buf, f2a_len) != 0) {
        goto cleanup;
    }
    if (stats != NULL) {
        stats->ts_p0_f2a_sent = tdec_net_now_ns();
    }

    /* ---- Evaluate beta_J overlapped with F2a propagation and alpha ----
     */
    t_j0 = thread_cpu_ns();
    if (mode_a && reversed) {
#ifdef TDEC_HAVE_ZK
        const uint8_t *seed = f1_buf + 32U + LAT_POLY_BYTES + rm;
        unpack_block_array(seed + 16U, 256U, kbar_out_lbl);
        stage = TDEC_ONLINE_STAGE_ZK;
        if (zk_prove_respond(proof, seed, f2b_buf)) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        fault_flip(tamper, TDEC_TAMPER_ZK_RESPONSE, f2b_buf,
                   ZK_RESPONSE_BYTES, stats);
#else
        tdec_net_flight_end(s2s_net, NULL);
        goto cleanup;
#endif
    } else if (mode_a) {
        stage = TDEC_ONLINE_STAGE_ZK_SEED;
        int reuse = fault_is(tamper, TDEC_TAMPER_ZK_SEED_REUSE);
        if (reuse)
            fault_mark(stats);
        if (tdec_rejection_seed_next(slot0->zk_seeds, f2b_buf, reuse)) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        if (stats)
            stats->zk_challenges++;
    } else {
        unpack_block_array(f1_buf + 32U + LAT_POLY_BYTES + rm, c_bits,
                           bj_in_lbl + circs->bj_c);
        unpack_bits(query->ct, c_bits, bj_in_mask + circs->bj_c);
        memcpy(bj_in_lbl + circs->bj_z0, slot0->beta_j_z0_active,
               256U * sizeof(gc_block));
        memcpy(bj_in_mask + circs->bj_z0, slot0->beta_j_z0_masked, 256U);
        memcpy(bj_in_lbl + circs->bj_z1, slot0->beta_j_z1_active,
               256U * sizeof(gc_block));
        memcpy(bj_in_mask + circs->bj_z1, slot0->beta_j_z1_masked, 256U);

        if (real ? gc_compiled_evaluate_inputs(
                       &slot0->beta_j_ctx, exec_ctx->beta_j_cc,
                       slot0->beta_j_eval_mat, slot0->beta_j_rows,
                       bj_in_lbl, bj_in_mask, kbar_out_lbl, kbar_out_mask,
                       f2b_buf, exec_ctx->j_la, exec_ctx->j_lb) != 0
                 : gc_compiled_evaluate_packed(
                       &slot0->beta_j_ctx, exec_ctx->beta_j_cc,
                       slot0->beta_j_eval_mat, slot0->beta_j_rows,
                       bj_in_lbl, bj_in_mask, kbar_out_lbl, kbar_out_mask,
                       f2b_buf) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        if (stats != NULL) {
            stats->ts_p0_j_eval = tdec_net_now_ns();
        }

        if (real) {
            gc_block m0;
            if (fold_seed("TDEC-J-CHI", slot0->inst_id, slot0->slot_id,
                          f2b_buf, j_and_bytes, exec_ctx->hash_scratch,
                          exec_ctx->hash_scratch_cap, fseed) != 0 ||
                tdec_krrw_fold(slot0->delta0, slot0->beta_j_wit, cbj->ands,
                               exec_ctx->j_la, exec_ctx->j_lb, f2b_buf,
                               fseed, &m0) != 0) {
                tdec_net_flight_end(s2s_net, NULL);
                goto cleanup;
            }
            block_bytes(m0, j_wit);
            wit_len = 16U;
        } else if (compute_witness_hash(
                       "TDEC-J-WIT", slot0->inst_id, slot0->slot_id,
                       f2b_buf, j_and_bytes, exec_ctx->hash_scratch,
                       exec_ctx->hash_scratch_cap, j_wit) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        if (compute_witness_hash(
                "TDEC-J-P0", slot0->inst_id, slot0->slot_id, j_wit,
                wit_len, exec_ctx->hash_scratch,
                exec_ctx->hash_scratch_cap, j_hash_p0) != 0 ||
            compute_witness_hash(
                "TDEC-J-P1", slot0->inst_id, slot0->slot_id, j_wit,
                wit_len, exec_ctx->hash_scratch,
                exec_ctx->hash_scratch_cap, j_exp_p1) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        memcpy(f2b_buf + j_and_bytes, j_hash_p0, 32U);
        if (tamper != NULL && tamper->kind == TDEC_TAMPER_F2B_BIT) {
            fault_mark(stats);
            flip_buf_bit(f2b_buf, f2b_len, tamper->bit_index);
        }
        fault_flip(tamper, TDEC_TAMPER_J_CLAIM, f2b_buf + j_and_bytes, 32,
                   stats);
    }
    t_j1 = thread_cpu_ns();
    if (stats != NULL) {
        stats->ts_p0_j_pack = tdec_net_now_ns();
    }

    if (tdec_net_send(s2s_net, f2b_buf, f2b_len) != 0) {
        tdec_net_flight_end(s2s_net, NULL);
        goto cleanup;
    }
    tdec_net_flight_end(s2s_net, NULL);
    if (stats != NULL) {
        stats->ts_p0_f2b_sent = tdec_net_now_ns();
    }

    if (mode_a && !reversed) {
#ifdef TDEC_HAVE_ZK
        zk_segment seg[3];
        prep_bit out[256];
        uint8_t exp_hash[32];
        const uint8_t *corr = f1_buf + 32U + LAT_POLY_BYTES + rm;
        const uint8_t *opening = corr + circs->zk_correction_size;
        uint8_t *ct_bits = bj_in_mask + circs->bj_c;
        unpack_bits(query->ct, c_bits, ct_bits);
        zk_inputs in =
            rejection_inputs(circs, ct_bits, slot0->zk_z, slot0->zk_fresh,
                             slot0->slot_id, seg);
        stage = TDEC_ONLINE_STAGE_ZK;
        if (zk_verify_pass(circs->rejection_plan, &in, slot0->delta0, corr,
                           f2b_buf, out, &zk_expected))
            goto cleanup;
        stage = TDEC_ONLINE_STAGE_KBAR;
        if (kbar_open_hash(slot0->inst_id, slot0->slot_id, query->qid, out,
                           slot0->kbar_mask, slot0->delta0, opening,
                           exp_hash))
            goto cleanup;
        kbar_open_ok = ct_memeq(exp_hash, opening + 32, 32);
        unpack_bits(opening, 256, kbar_out_mask);
        for (size_t i = 0; i < 256; i++)
            kbar_out_mask[i] ^= slot0->kbar_mask0[i];
        unpack_block_array(opening + 64, 256, kbar_out_lbl);
        t_j1 = thread_cpu_ns();
#else
        goto cleanup;
#endif
    }

    stage = TDEC_ONLINE_STAGE_TRANSPORT;
    /* ---- Receive Flight 3 (P1 -> P0): clear prefix first, then sealed
     * ---
     */
    if (tdec_net_flight_begin(s2s_net, "F3") != 0 ||
        tdec_net_recv(s2s_net, f3_buf, f3_clear_len) != 0) {
        tdec_net_flight_end(s2s_net, NULL);
        goto cleanup;
    }

    t_f3_0 = thread_cpu_ns();
    if (stats != NULL) {
        stats->ts_p0_f3c_recv = tdec_net_now_ns();
    }

    /* Check J answer from P1 (defer abort until F3_sealed is drained so
     * P1 cannot block on a full socket buffer). */
    {
        int j_ans_ok;
        if (mode_a && reversed) {
            j_ans_ok = 1;
        } else if (mode_a) {
#ifdef TDEC_HAVE_ZK
            j_ans_ok = zk_verify_check(zk_expected, slot0->delta0,
                                       f3_buf + alpha_and_bytes);
#else
            j_ans_ok = 0;
#endif
        } else
            j_ans_ok = ct_memeq(f3_buf + alpha_and_bytes, j_exp_p1, 32U);

        /* Derive seal and release keys and evaluate alpha masks + expected
         * output label proof while F3_sealed is prepared and in transit.
         */
        memcpy(alpha_in_mask + circs->a_w_l, w_bounds_bits, LAT_N * 12U);
        memcpy(alpha_in_mask + circs->a_w_r, w_bounds_bits + LAT_N * 12U,
               LAT_N * 12U);
        memcpy(alpha_in_mask + circs->a_w_wrap,
               w_bounds_bits + 2U * LAT_N * 12U, LAT_N);
        unpack_bits(key0->h, 256U, alpha_in_mask + circs->a_h);
        memset(alpha_in_mask + circs->a_rho, 0, LAT_N * 12U);
        memset(alpha_in_mask + circs->a_r, 0, yhat_bits);
        if (real) {
            gc_block m0;
            if (gc_compiled_eval_masks_inputs(
                    (mode_a ? slot0->beta_tail_wrk.hash.backend
                            : slot0->beta_j_ctx.backend),
                    exec_ctx->alpha_cc, alpha_in_mask, f3_buf,
                    alpha_out_mask, exec_ctx->a_la, exec_ctx->a_lb) != 0 ||
                fold_seed("TDEC-A-CHI", slot0->inst_id, slot0->slot_id,
                          f3_buf, alpha_and_bytes, exec_ctx->hash_scratch,
                          exec_ctx->hash_scratch_cap, fseed) != 0 ||
                tdec_krrw_fold(slot0->delta0, slot0->alpha_wit, ca->ands,
                               exec_ctx->a_la, exec_ctx->a_lb, f3_buf,
                               fseed, &m0) != 0) {
                tdec_net_flight_end(s2s_net, NULL);
                goto cleanup;
            }
            block_bytes(m0, alpha_wit);
            wit_len = 16U;
        } else {
            if (compute_witness_hash(
                    "TDEC-A-WIT", slot0->inst_id, slot0->slot_id, f3_buf,
                    alpha_and_bytes, exec_ctx->hash_scratch,
                    exec_ctx->hash_scratch_cap, alpha_wit) != 0 ||
                gc_compiled_eval_masks_packed(
                    (mode_a ? slot0->beta_tail_wrk.hash.backend
                            : slot0->beta_j_ctx.backend),
                    exec_ctx->alpha_cc, alpha_in_mask, f3_buf,
                    alpha_out_mask) != 0) {
                tdec_net_flight_end(s2s_net, NULL);
                goto cleanup;
            }
        }
        if (compute_witness_hash(
                "TDEC-SEAL", slot0->inst_id, slot0->slot_id, alpha_wit,
                wit_len, exec_ctx->hash_scratch,
                exec_ctx->hash_scratch_cap, seal_key) != 0 ||
            compute_witness_hash(
                "TDEC-REL", slot0->inst_id, slot0->slot_id, alpha_wit,
                wit_len, exec_ctx->hash_scratch,
                exec_ctx->hash_scratch_cap, rel_key) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        if (stats != NULL) {
            stats->ts_p0_eval_masks = tdec_net_now_ns();
        }

        gc_select_labels((mode_a ? slot0->beta_tail_wrk.hash.backend
                                 : slot0->beta_j_ctx.backend),
                         ca->outputs, slot0->alpha_out_zero,
                         alpha_out_mask, slot0->delta0, alpha_exp_lbl);
        if (compute_label_proof(query->qid, slot0->inst_id, slot0->slot_id,
                                alpha_exp_lbl, ca->outputs,
                                exp_lbl_proof) != 0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        if (stats != NULL) {
            stats->ts_p0_lbl_proof = tdec_net_now_ns();
        }

        /* Receive sealed payload of F3. */
        if (tdec_net_recv(s2s_net, f3_buf + f3_clear_len, f3_sealed_len) !=
            0) {
            tdec_net_flight_end(s2s_net, NULL);
            goto cleanup;
        }
        tdec_net_flight_end(s2s_net, NULL);
        if (stats != NULL) {
            stats->ts_p0_f3s_recv = tdec_net_now_ns();
        }

        stage = mode_a ? TDEC_ONLINE_STAGE_ZK : TDEC_ONLINE_STAGE_J;
        if (!j_ans_ok) {
            inst_abort = 1;
            goto cleanup;
        }

        stage = TDEC_ONLINE_STAGE_KBAR;
        if (!kbar_open_ok)
            goto cleanup;

        /* Open sealed payload of F3 (fails on any tamper in clear or
         * sealed). */
        stage = TDEC_ONLINE_STAGE_SEAL;
        if (seal_decrypt(seal_key, f3_buf + f3_clear_len, f3_plain_len,
                         f3_buf + f3_clear_len + f3_plain_len,
                         f3_plain) != 0) {
            inst_abort = 1;
            goto cleanup;
        }
        if (stats != NULL) {
            stats->ts_p0_seal_open = tdec_net_now_ns();
        }
    }

    /* Parse sealed payload and verify K' masked bits and label proof. */
    {
        const uint8_t *cur = f3_plain;
        const uint8_t *lbl_proof_rcvd;
        const uint8_t *beta_bounds_lbl_bytes;
        const uint8_t *kprime_lbl_bytes;
        const uint8_t *kr1_masked_bytes;
        const uint8_t *kr1_lbl_bytes;
        const uint8_t *kr0_lbl_bytes;

        unpack_bits(cur, yhat_bits, yhat_mask_p1);
        cur += yhat_bytes;
        if (real) {
            stage = TDEC_ONLINE_STAGE_YHAT_MAC;
            /* Coin-free MAC check of P1's y_hat output-mask shares. */
            gc_block *exp_mac = alpha_exp_lbl;
            uint8_t exp_hash[32];
            for (size_t i = 0U; i < yhat_bits; i++) {
                exp_mac[i] =
                    gc_xor(slot0->yhat_key[i],
                           gc_select(slot0->delta0, yhat_mask_p1[i]));
            }
            if (yhat_mac_hash(slot0->inst_id, slot0->slot_id, exp_mac,
                              yhat_bits, exp_hash) != 0 ||
                !ct_memeq(exp_hash, cur, 32U)) {
                inst_abort = 1;
                goto cleanup;
            }
            cur += 32U;
        }
        unpack_bits(cur, 256U, kprime_masked_f3);
        cur += 32U;
        lbl_proof_rcvd = cur;
        cur += 32U;
        beta_bounds_lbl_bytes = cur;
        cur += beta_pub_bits * 16U;
        kprime_lbl_bytes = cur;
        cur += 256U * 16U;
        kr1_masked_bytes = kr1_lbl_bytes = kr0_lbl_bytes = NULL;
        if (!circs->requester) {
            kr1_masked_bytes = cur;
            cur += 32U;
            kr1_lbl_bytes = cur;
            cur += 256U * 16U;
            kr0_lbl_bytes = cur;
        }

        stage = TDEC_ONLINE_STAGE_LABEL;
        if (!ct_memeq(kprime_masked_f3,
                      alpha_out_mask + circs->a_out_kprime, 256U)) {
            inst_abort = 1;
            goto cleanup;
        }
        if (!ct_memeq(exp_lbl_proof, lbl_proof_rcvd, 32U)) {
            inst_abort = 1;
            goto cleanup;
        }

        stage = TDEC_ONLINE_STAGE_YHAT_RANGE;
        /* Decode y_hat and enforce canonical range y_hat < q. */
        for (size_t i = 0U; i < yhat_bits; i++) {
            yhat_bits_dec[i] =
                (uint8_t)(alpha_out_mask[circs->a_out_yhat + i] ^
                          slot0->alpha_yhat_mask_p0[i] ^ yhat_mask_p1[i]);
        }
        coeffs_from_12bit_bits(yhat_bits_dec, n_r, yhat_coeffs);
        for (size_t i = 0U; i < n_r; i++) {
            if (yhat_coeffs[i] >= LAT_Q) {
                inst_abort = 1;
                goto cleanup;
            }
        }

        if (lat_reenc_eval_flat(&key0->reenc_key, yhat_coeffs, l_yhat) !=
            0) {
            goto cleanup;
        }
        for (size_t i = 0U; i < n_tot; i++) {
            delta_p[i] =
                (uint16_t)((l_yhat[i] + LAT_Q - slot0->phi[i]) % LAT_Q);
        }
        derive_beta_bounds_bits(circs->ps, query->ct, delta_p, n_u, n_v,
                                beta_bounds_bits);

        t_f3_1 = thread_cpu_ns();
        t_bt0 = t_f3_1;
        if (stats != NULL) {
            stats->ts_p0_reenc = tdec_net_now_ns();
        }

        /* Assemble beta_tail inputs: public bounds masked bits derived by
         * P0. */
        unpack_block_array(beta_bounds_lbl_bytes, n_u * 12U,
                           bt_in_lbl + circs->bt_u_l);
        unpack_block_array(beta_bounds_lbl_bytes + n_u * 12U * 16U,
                           n_u * 12U, bt_in_lbl + circs->bt_u_r);
        unpack_block_array(beta_bounds_lbl_bytes + 2U * n_u * 12U * 16U,
                           n_u, bt_in_lbl + circs->bt_u_wrap);
        unpack_block_array(beta_bounds_lbl_bytes + n_u * 25U * 16U,
                           n_v * 12U, bt_in_lbl + circs->bt_v_l);
        unpack_block_array(
            beta_bounds_lbl_bytes + (n_u * 25U + n_v * 12U) * 16U,
            n_v * 12U, bt_in_lbl + circs->bt_v_r);
        unpack_block_array(
            beta_bounds_lbl_bytes + (n_u * 25U + 2U * n_v * 12U) * 16U,
            n_v, bt_in_lbl + circs->bt_v_wrap);

        memcpy(bt_in_mask + circs->bt_u_l, beta_bounds_bits, n_u * 12U);
        memcpy(bt_in_mask + circs->bt_u_r, beta_bounds_bits + n_u * 12U,
               n_u * 12U);
        memcpy(bt_in_mask + circs->bt_u_wrap,
               beta_bounds_bits + 2U * n_u * 12U, n_u);
        memcpy(bt_in_mask + circs->bt_v_l, beta_bounds_bits + n_u * 25U,
               n_v * 12U);
        memcpy(bt_in_mask + circs->bt_v_r,
               beta_bounds_bits + n_u * 25U + n_v * 12U, n_v * 12U);
        memcpy(bt_in_mask + circs->bt_v_wrap,
               beta_bounds_bits + n_u * 25U + 2U * n_v * 12U, n_v);

        memcpy(bt_in_lbl + circs->bt_rhop, slot0->beta_tail_rhop_active,
               rhop_bits * sizeof(gc_block));
        memset(bt_in_mask + circs->bt_rhop, 0, rhop_bits);

        memcpy(bt_in_lbl + circs->bt_kbar, kbar_out_lbl,
               256U * sizeof(gc_block));
        memcpy(bt_in_mask + circs->bt_kbar, kbar_out_mask, 256U);

        unpack_block_array(kprime_lbl_bytes, 256U,
                           bt_in_lbl + circs->bt_kprime);
        memcpy(bt_in_mask + circs->bt_kprime,
               alpha_out_mask + circs->a_out_kprime, 256U);

        if (!circs->requester) {
            unpack_block_array(kr0_lbl_bytes, 128U,
                               bt_in_lbl + circs->bt_kr0);
            unpack_block_array(kr0_lbl_bytes + 128U * 16U, 128U,
                               bt_in_lbl + circs->bt_kpr0);
            memcpy(bt_in_mask + circs->bt_kr0, kr0_masked, 128U);
            memcpy(bt_in_mask + circs->bt_kpr0, kr0_masked + 128U, 128U);

            unpack_bits(kr1_masked_bytes, 256U, kr1_masked);
            unpack_block_array(kr1_lbl_bytes, 128U,
                               bt_in_lbl + circs->bt_kr1);
            unpack_block_array(kr1_lbl_bytes + 128U * 16U, 128U,
                               bt_in_lbl + circs->bt_kpr1);
            memcpy(bt_in_mask + circs->bt_kr1, kr1_masked, 128U);
            memcpy(bt_in_mask + circs->bt_kpr1, kr1_masked + 128U, 128U);
        }
    }

    if (real) {
        stage = TDEC_ONLINE_STAGE_TAIL;
        /* beta_tail under per-gate checks; any failed row ends the run. */
        const gc_circuit *cbt = &circs->beta_tail.circuit;
        size_t n = cbt->ands, bad = SIZE_MAX;
        gc_material mm = {slot0->beta_tail_wrk_storage,
                          slot0->beta_tail_wrk_storage + n,
                          slot0->beta_tail_wrk_storage + 2U * n};
        gc_wrk_auth au = {{slot0->beta_tail_wrk_storage + 3U * n,
                           slot0->beta_tail_wrk_storage + 4U * n,
                           slot0->beta_tail_wrk_storage + 5U * n},
                          slot0->beta_tail_wrk_bits};
        uint32_t ob = cbt->wires - cbt->outputs;
        memcpy(exec_ctx->bt_wires, bt_in_lbl,
               (size_t)cbt->inputs * sizeof(gc_block));
        memcpy(exec_ctx->bt_wmask, bt_in_mask, cbt->inputs);
        if (tdec_wrk_circuit_evaluate(
                &slot0->beta_tail_wrk, slot0->delta0, cbt, mm, au,
                slot0->beta_tail_wrk_rows, exec_ctx->bt_wires,
                exec_ctx->bt_wmask, &bad) != 0) {
            inst_abort = 1;
            goto cleanup;
        }
        memcpy(bt_out_lbl, exec_ctx->bt_wires + ob,
               (size_t)cbt->outputs * sizeof(gc_block));
        memcpy(bt_out_mask, exec_ctx->bt_wmask + ob, cbt->outputs);
    } else if (gc_compiled_evaluate(
                   &slot0->beta_tail_ctx, exec_ctx->beta_tail_cc,
                   slot0->beta_tail_eval_mat, slot0->beta_tail_rows,
                   bt_in_lbl, bt_in_mask, bt_out_lbl, bt_out_mask) != 0) {
        goto cleanup;
    }

    /* Pack masked (K, tau, nu) XOR P0's mask shares + release key for R.
     */
    for (size_t i = 0U; i < 256U; i++) {
        bt_out_xor_p0[i] = (uint8_t)(bt_out_mask[circs->bt_out_k + i] ^
                                     slot0->beta_tail_out_mask_p0[i]);
    }
    memset(bt_out_xor_p0 + 256, 0, 256);
    if (!circs->requester)
        for (size_t i = 0U; i < 128U; i++) {
            bt_out_xor_p0[256U + i] =
                (uint8_t)(bt_out_mask[circs->bt_out_tau + i] ^
                          slot0->beta_tail_out_mask_p0[256U + i]);
            bt_out_xor_p0[384U + i] =
                (uint8_t)(bt_out_mask[circs->bt_out_nu + i] ^
                          slot0->beta_tail_out_mask_p0[384U + i]);
        }
    pack_bits(bt_out_xor_p0, TDEC_ONLINE_OUT_BITS,
              out_p0_r->masked_xor_p0);
    memcpy(out_p0_r->rel_key, rel_key, 32U);

    if (tamper != NULL && tamper->kind == TDEC_TAMPER_P0_TO_R_BIT) {
        fault_mark(stats);
        flip_buf_bit(out_p0_r->masked_xor_p0, TDEC_ONLINE_OUT_BYTES,
                     tamper->bit_index);
    }

    fault_flip(tamper, TDEC_TAMPER_RELEASE_KEY, out_p0_r->rel_key, 32,
               stats);
    fault_flip(tamper, TDEC_TAMPER_RELEASE_TAG,
               out_p0_r->masked_xor_p0 + 32, 16, stats);
    fault_flip(tamper, TDEC_TAMPER_RELEASE_CHECK,
               out_p0_r->masked_xor_p0 + 48, 16, stats);
    t_bt1 = thread_cpu_ns();

    if (stats != NULL) {
        stats->ts_p0_tail_eval = tdec_net_now_ns();
        if (stats->record_transcript) {
            uint8_t parts[32 * 5 + TDEC_ONLINE_OUT_BYTES + 32];
            size_t off = 0U;
            if (zk_req_len > 0U) {
                mlk_sha3_256(parts, zk_req_buf, zk_req_len);
                off = 32U;
            }
            mlk_sha3_256(parts + off, f1_buf, f1_len);
            mlk_sha3_256(parts + off + 32U, f2a_buf, f2a_len);
            mlk_sha3_256(parts + off + 64U, f2b_buf, f2b_len);
            mlk_sha3_256(parts + off + 96U, f3_buf, f3_len);
            memcpy(parts + off + 128U, out_p0_r->masked_xor_p0,
                   TDEC_ONLINE_OUT_BYTES);
            memcpy(parts + off + 128U + TDEC_ONLINE_OUT_BYTES,
                   out_p0_r->rel_key, 32U);
            mlk_sha3_256(stats->transcript_hash, parts,
                         off + 128U + TDEC_ONLINE_OUT_BYTES + 32U);
        }
        stats->f0_r_to_p0_bytes = (uint64_t)query->ct_bytes + 32U;
        stats->f0_r_to_p1_bytes = (uint64_t)query->ct_bytes + 32U;
        stats->zk_req_bytes = (uint64_t)zk_req_len;
        stats->f1_bytes = (uint64_t)f1_len;
        stats->f2a_bytes = (uint64_t)f2a_len;
        stats->f2b_bytes = (uint64_t)f2b_len;
        stats->f2_bytes = (uint64_t)(f2a_len + f2b_len);
        stats->f3_clear_bytes = (uint64_t)f3_clear_len;
        stats->f3_sealed_bytes = (uint64_t)f3_sealed_len;
        stats->f3_bytes = (uint64_t)f3_len;
        stats->s2s_total_bytes =
            (uint64_t)(zk_req_len + f1_len + f2a_len + f2b_len + f3_len);
        stats->p0_to_r_bytes = TDEC_ONLINE_OUT_BYTES + 32U;
        stats->p0_w_ns = t_w1 - t_w0;
        stats->p0_j_ns = t_j1 - t_j0;
        stats->p0_f3_ns = t_f3_1 - t_f3_0;
        stats->p0_tail_ns = t_bt1 - t_bt0;
        stats->p0_cpu_ns = t_bt1 - cpu_start;
    }

    slot0->output_verified = 1;
    rc = 0;

cleanup:
#ifdef TDEC_HAVE_ZK
    if (mode_a) {
        if (slot0->zk_fresh) {
            OPENSSL_cleanse(slot0->zk_fresh,
                            slot0->zk_fresh_count * sizeof(prep_bit));
            free(slot0->zk_fresh);
            slot0->zk_fresh = NULL;
        }
        OPENSSL_cleanse(slot0->zk_z, sizeof(slot0->zk_z));
        if (stats)
            stats->zk_masks_erased = 1;
    }
    zk_prover_free(proof);
#endif
    if (stats) {
        stats->fail_stage = rc ? stage : TDEC_ONLINE_STAGE_NONE;
        stats->slot_failure = rc && !inst_abort;
        stats->abort_ns = rc ? tdec_net_now_ns() : 0;
        stats->sent_before_abort = s2s_net->total_bytes_sent;
    }
    if (rc != 0 && inst_abort && slot0->store != NULL) {
        (void)tdec_store_abort_instance(slot0->store, slot0->inst_id);
    }
    return rc;
}

int tdec_requester_finish(const tdec_req_query_t *query,
                          const tdec_p0_to_r_t *p0_msg,
                          const tdec_p1_to_r_t *p1_msg,
                          uint8_t k_out[TDEC_ONLINE_KEY_BYTES])
{
    uint8_t mask_p1[TDEC_ONLINE_OUT_BYTES];
    uint8_t clear_out[TDEC_ONLINE_OUT_BYTES];
    gc_block k1, k2, tau_got, nu_got;
    gc_block k_sq, tau_exp, nu_exp;
    uint64_t diff;

    if (query == NULL || p0_msg == NULL || p1_msg == NULL ||
        k_out == NULL) {
        return -1;
    }

    rel_xor_pad(p0_msg->rel_key, p1_msg->enc_mask_p1, mask_p1);
    for (size_t i = 0U; i < TDEC_ONLINE_OUT_BYTES; i++) {
        clear_out[i] = (uint8_t)(p0_msg->masked_xor_p0[i] ^ mask_p1[i]);
    }

    k1 = load_block_le(clear_out);
    k2 = load_block_le(clear_out + 16U);
    tau_got = load_block_le(clear_out + 32U);
    nu_got = load_block_le(clear_out + 48U);

    k_sq = tdec_gf128_mul(query->k_r, query->k_r);
    tau_exp =
        gc_xor(tdec_gf128_mul(k_sq, k1), tdec_gf128_mul(query->k_r, k2));
    nu_exp = tdec_gf128_mul(query->k_r, query->kp_r);

    diff = (tau_got.lo ^ tau_exp.lo) | (tau_got.hi ^ tau_exp.hi) |
           (nu_got.lo ^ nu_exp.lo) | (nu_got.hi ^ nu_exp.hi);
    if (diff != 0ULL) {
        memset(k_out, 0, TDEC_ONLINE_KEY_BYTES);
        return -1;
    }
    memcpy(k_out, clear_out, TDEC_ONLINE_KEY_BYTES);
    return 0;
}
