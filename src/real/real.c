/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Two-party preprocessing of one instance; see real.h for the material
 * sources and the checks.
 */

/* Key-generation attempts per key identifier: the session identifier
 * packs the attempt number into the low bits. */
#define KEYGEN_ATTEMPT_BITS 16
#define KEYGEN_MAX_ATTEMPTS ((1u << KEYGEN_ATTEMPT_BITS) - 1)
#define _POSIX_C_SOURCE 200809L

#include "real.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include "arith.h"
#include "conv.h"
#include "kpke.h"
#include "prep.h"
#include "rejection.h"

#define CONV_M 1024U
#define CONV_T 7U
#define QBITS 12U
#define ADD_ANDS 36U

/* Labels of the arithmetic openings (unique within the session). */
#define LABEL_CONV 0x434f4e5600000000ULL
#define LABEL_PHI 0x5048490000000000ULL
#define LABEL_E 0x45424e4400000000ULL

typedef struct {
    unsigned party;
    unsigned reversed;
    uint64_t open_domain;
    prep_session *ps;
    arith_session *as;
    arith_net *an;
    tdec_net_t net;
    int net_open;
    gc_block delta;
    gc_backend backend;
    tdec_real_tamper_t tamper;
    uint64_t inst;
    uint64_t table_bytes;
    int stage;
    uint64_t deviation_ns;
    tdec_real_stats_t *stats;
} rctx;

/* Circuit-role party: zero garbles alpha and evaluates beta. The identity
 * used by preprocessing and binding remains the physical server identity.
 */
static unsigned slot_party(const rctx *c)
{
    return c->party ^ c->reversed;
}

/* ---------------------------------------------------------------- utils
 */

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + 1e-9 * (double)ts.tv_nsec;
}

static void traffic(const rctx *c, uint64_t *sent, uint64_t *recv)
{
    uint64_t s = 0, r = 0;
    if (c->ps) {
        prep_stats st;
        prep_get_stats(c->ps, &st);
        s += st.sent;
        r += st.received;
    }
    if (c->an) {
        uint64_t as = 0, ar = 0;
        arith_net_counters(c->an, &as, &ar);
        s += as;
        r += ar;
    }
    if (c->net_open) {
        s += c->net.total_bytes_sent;
        r += c->net.total_bytes_recv;
    }
    *sent = s;
    *recv = r;
}

typedef struct {
    uint64_t s, r;
    double t;
} mark;

static mark mark_now(const rctx *c)
{
    mark m;
    traffic(c, &m.s, &m.r);
    m.t = now_s();
    return m;
}

static void phase_add(const rctx *c, mark m, tdec_real_phase_t *ph)
{
    mark e = mark_now(c);
    ph->sent += e.s - m.s;
    ph->received += e.r - m.r;
    ph->seconds += e.t - m.t;
}

static int send_all(rctx *c, const void *p, size_t n)
{
    return n == 0 || tdec_net_send(&c->net, p, n) == 0;
}

static int recv_all(rctx *c, void *p, size_t n)
{
    return n == 0 || tdec_net_recv(&c->net, p, n) == 0;
}

static int sha3(const char *tag, uint64_t inst, uint64_t aux,
                const void *body, size_t len, uint8_t out[32])
{
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    uint8_t hdr[16];
    unsigned int ol = 0;
    int ok;
    for (unsigned i = 0; i < 8; i++) {
        hdr[i] = (uint8_t)(inst >> (8 * i));
        hdr[8 + i] = (uint8_t)(aux >> (8 * i));
    }
    ok = m && EVP_DigestInit_ex(m, EVP_sha3_256(), NULL) &&
         EVP_DigestUpdate(m, tag, strlen(tag) + 1) &&
         EVP_DigestUpdate(m, hdr, sizeof(hdr)) &&
         (len == 0 || EVP_DigestUpdate(m, body, len)) &&
         EVP_DigestFinal_ex(m, out, &ol) && ol == 32;
    EVP_MD_CTX_free(m);
    return ok ? 0 : -1;
}

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++)
        d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

/* Uniform 128-bit labels from a fresh system-entropy key (AES-CTR). */
static int rand_blocks(gc_block *out, size_t n)
{
    uint8_t seed[32];
    gc_block key, nonce;
    uint8_t *z;
    if (n == 0)
        return 0;
    if (RAND_bytes(seed, sizeof(seed)) != 1)
        return -1;
    memcpy(&key, seed, 16);
    memcpy(&nonce, seed + 16, 16);
    z = calloc(n, 16);
    if (!z)
        return -1;
    gc_aes_ctr_xor(key, nonce, (uint8_t *)out, z, 16 * n);
    free(z);
    OPENSSL_cleanse(seed, sizeof(seed));
    return 0;
}

/* Uniform values mod q from fresh system entropy. */
static int rand_q(uint16_t *out, size_t n)
{
    uint8_t seed[16];
    if (RAND_bytes(seed, sizeof(seed)) != 1)
        return -1;
    int ok = arith_prg_q(seed, 0x6d61736b, out, n);
    OPENSSL_cleanse(seed, sizeof(seed));
    return ok == ARITH_OK ? 0 : -1;
}

static void pack_bits(const uint8_t *bits, size_t n, uint8_t *out)
{
    memset(out, 0, (n + 7) / 8);
    for (size_t i = 0; i < n; i++)
        out[i >> 3] |= (uint8_t)((bits[i] & 1U) << (i & 7));
}

static void unpack_bits(const uint8_t *in, size_t n, uint8_t *bits)
{
    for (size_t i = 0; i < n; i++)
        bits[i] = (uint8_t)((in[i >> 3] >> (i & 7)) & 1U);
}

/* S_i(x) = x^i Delta_i + M_i[x^i] + K_i[x^{1-i}]; S_0 + S_1 is the full
 * mask times Delta_0 + Delta_1. */
static gc_block spdz(gc_block delta, prep_bit x)
{
    return gc_xor(gc_xor(x.mac, x.key), gc_select(delta, x.bit));
}

/* This party's view of the owner's component of a single-owner bit (the
 * other component is the authenticated constant 0). */
static prep_bit own_view(prep_bit m, unsigned owner, unsigned party)
{
    prep_bit r;
    memset(&r, 0, sizeof(r));
    if (owner == party) {
        r.bit = m.bit;
        r.mac = m.mac;
        r.auxiliary = (uint8_t)(m.auxiliary & 3U);
    } else {
        r.key = m.key;
        r.auxiliary = (uint8_t)(m.auxiliary & 12U);
    }
    return r;
}

/* ------------------------------------------------- one-way MAC openings
 */

/*
 * The sender opens its own shares x of n authenticated bits to the
 * receiver: its bits and a hash of their MACs under the receiver's key.
 * The receiver recomputes K + x Delta for every bit (coin-free).
 */
static int open_send(rctx *c, const char *tag, const prep_bit *x, size_t n,
                     int flip)
{
    uint8_t *bits = malloc(n ? n : 1), *pk = malloc((n + 7) / 8 + 1);
    gc_block *macs = calloc(n ? n : 1, sizeof(gc_block));
    uint8_t h[32];
    int rc = -1;
    if (!bits || !pk || !macs)
        goto out;
    for (size_t i = 0; i < n; i++) {
        bits[i] = x[i].bit & 1U;
        macs[i] = x[i].mac;
    }
    if (flip && n)
        bits[n / 2] ^= 1U;
    pack_bits(bits, n, pk);
    if (sha3(tag, c->inst, n + (c->open_domain << 32), macs,
             n * sizeof(gc_block), h) != 0)
        goto out;
    if (send_all(c, pk, (n + 7) / 8) && send_all(c, h, 32))
        rc = 0;
out:
    free(bits);
    free(pk);
    free(macs);
    return rc;
}

static int open_recv(rctx *c, const char *tag, const prep_bit *x, size_t n,
                     uint8_t *peer_bits)
{
    uint8_t *pk = malloc((n + 7) / 8 + 1);
    gc_block *macs = malloc((n ? n : 1) * sizeof(gc_block));
    uint8_t h[32], e[32];
    int rc = -1;
    if (!pk || !macs || !recv_all(c, pk, (n + 7) / 8) ||
        !recv_all(c, h, 32))
        goto out;
    if ((n & 7) && (pk[n / 8] >> (n & 7)))
        goto out;
    unpack_bits(pk, n, peer_bits);
    for (size_t i = 0; i < n; i++)
        macs[i] = gc_xor(x[i].key, gc_select(c->delta, peer_bits[i]));
    if (sha3(tag, c->inst, n + (c->open_domain << 32), macs,
             n * sizeof(gc_block), e) != 0)
        goto out;
    rc = ct_eq(h, e, 32) ? 0 : -1;
out:
    free(pk);
    free(macs);
    return rc;
}

/* ------------------------------------------------ share addition mod q */

size_t tdec_real_adder_ands(void)
{
    return ADD_ANDS;
}

/* The preprocessing backend terminates the process on a bad MAC. Save
 * public diagnostics in caller-owned memory before that fatal check. */
static void snapshot_add_open(void *ctx)
{
    rctx *c = ctx;
    c->stats->fail_stage = TDEC_REAL_STAGE_ADD;
    c->stats->deviation_ns = c->deviation_ns;
    c->stats->abort_ns = tdec_net_now_ns();
    traffic(c, &c->stats->total.sent, &c->stats->total.received);
}

/*
 * (a + b) mod q on authenticated bits, for n values at once (bit i of
 * value v at 12 v + i). s = a + b (13 bits), t = s + (2^13 - q) whose
 * carry out is [s >= q], out = s + [s >= q] (s + t) on the low 12 bits.
 * 36 AND gates and 25 product rounds per batch.
 */
static int share_add(rctx *c, size_t n, const prep_bit *a,
                     const prep_bit *b, prep_bit *out)
{
    const unsigned K = (1U << 13) - LAT_Q;
    prep_bit *s = calloc(13 * n, sizeof(prep_bit));
    prep_bit *t = calloc(12 * n, sizeof(prep_bit));
    prep_bit *x = calloc(n, sizeof(prep_bit));
    prep_bit *y = calloc(n, sizeof(prep_bit));
    prep_bit *p = calloc(n, sizeof(prep_bit));
    prep_bit *cy = calloc(n, sizeof(prep_bit));
    prep_bit one = prep_public(c->ps, 1);
    int rc = -1;
    if (!s || !t || !x || !y || !p || !cy)
        goto out;
    /* Ripple-carry adder: c_{i+1} = c_i + (a_i + c_i)(b_i + c_i). */
    for (size_t v = 0; v < n; v++) {
        s[13 * v] = prep_xor(a[12 * v], b[12 * v]);
        x[v] = a[12 * v];
        y[v] = b[12 * v];
    }
    if (c->tamper == TDEC_REAL_TAMPER_ADD_OPEN && c->party == 0) {
        x[0].bit ^= 1U;
        c->deviation_ns = tdec_net_now_ns();
    }
    if (c->tamper == TDEC_REAL_TAMPER_ADD_OPEN)
        prep_observe_next_open(c->ps, snapshot_add_open, c);
    if (prep_multiply(c->ps, n, x, y, cy))
        goto out;
    for (unsigned i = 1; i < 12; i++) {
        for (size_t v = 0; v < n; v++) {
            prep_bit ai = a[12 * v + i], bi = b[12 * v + i];
            s[13 * v + i] = prep_xor(prep_xor(ai, bi), cy[v]);
            x[v] = prep_xor(ai, cy[v]);
            y[v] = prep_xor(bi, cy[v]);
        }
        if (prep_multiply(c->ps, n, x, y, p))
            goto out;
        for (size_t v = 0; v < n; v++)
            cy[v] = prep_xor(cy[v], p[v]);
    }
    for (size_t v = 0; v < n; v++)
        s[13 * v + 12] = cy[v];
    /* Constant adder t = s + K: bit 0 of K is 1 (t_0 = s_0 + 1, carry
     * s_0); then c_{i+1} = s_i c_i (+ s_i + c_i if K_i = 1). */
    for (size_t v = 0; v < n; v++) {
        t[12 * v] = prep_xor(s[13 * v], one);
        cy[v] = s[13 * v];
    }
    for (unsigned i = 1; i <= 12; i++) {
        unsigned ki = (K >> i) & 1U;
        for (size_t v = 0; v < n; v++) {
            prep_bit si = s[13 * v + i];
            if (i < 12) {
                prep_bit ti = prep_xor(si, cy[v]);
                t[12 * v + i] = ki ? prep_xor(ti, one) : ti;
            }
            x[v] = si;
            y[v] = cy[v];
        }
        if (prep_multiply(c->ps, n, x, y, p))
            goto out;
        for (size_t v = 0; v < n; v++) {
            prep_bit nc = p[v];
            if (ki)
                nc = prep_xor(nc, prep_xor(s[13 * v + i], cy[v]));
            cy[v] = nc;
        }
    }
    /* Select: out = s + ge (s + t), 6 star pairs per value sharing cy[v].
     */
    {
        size_t ns = 6 * n;
        prep_bit *a0 = calloc(ns, sizeof(prep_bit));
        prep_bit *a1 = calloc(ns, sizeof(prep_bit));
        prep_bit *b0 = calloc(ns, sizeof(prep_bit));
        prep_bit *b1 = calloc(ns, sizeof(prep_bit));
        prep_bit *p0 = calloc(ns, sizeof(prep_bit));
        prep_bit *p1 = calloc(ns, sizeof(prep_bit));
        if (!a0 || !a1 || !b0 || !b1 || !p0 || !p1) {
            free(a0);
            free(a1);
            free(b0);
            free(b1);
            free(p0);
            free(p1);
            goto out;
        }
        for (size_t v = 0; v < n; v++)
            for (unsigned j = 0; j < 6; j++) {
                size_t idx = 6 * v + j;
                unsigned i0 = 2 * j, i1 = 2 * j + 1;
                a0[idx] = cy[v];
                a1[idx] = cy[v];
                b0[idx] = prep_xor(s[13 * v + i0], t[12 * v + i0]);
                b1[idx] = prep_xor(s[13 * v + i1], t[12 * v + i1]);
            }
        if (prep_multiply_stars(c->ps, ns, a0, a1, b0, b1, p0, p1)) {
            free(a0);
            free(a1);
            free(b0);
            free(b1);
            free(p0);
            free(p1);
            goto out;
        }
        for (size_t v = 0; v < n; v++)
            for (unsigned j = 0; j < 6; j++) {
                size_t idx = 6 * v + j;
                unsigned i0 = 2 * j, i1 = 2 * j + 1;
                out[12 * v + i0] = prep_xor(s[13 * v + i0], p0[idx]);
                out[12 * v + i1] = prep_xor(s[13 * v + i1], p1[idx]);
            }
        free(a0);
        free(a1);
        free(b0);
        free(b1);
        free(p0);
        free(p1);
    }
    rc = 0;
out:
    free(s);
    free(t);
    free(x);
    free(y);
    free(p);
    free(cy);
    return rc;
}

/* ------------------------------------------------------ circuit masks */

typedef struct {
    const gc_circuit *c;
    /* Per wire. */
    prep_bit *w;
    /* Per AND, scheduled order. */
    prep_bit *a, *b, *p, *o;
} cmask;

static void cmask_free(cmask *m)
{
    free(m->w);
    free(m->a);
    free(m->b);
    free(m->p);
    free(m->o);
    memset(m, 0, sizeof(*m));
}

static int cmask_alloc(cmask *m, const gc_circuit *c)
{
    size_t n = c->ands ? c->ands : 1;
    memset(m, 0, sizeof(*m));
    m->c = c;
    m->w = calloc(c->wires, sizeof(prep_bit));
    m->a = calloc(n, sizeof(prep_bit));
    m->b = calloc(n, sizeof(prep_bit));
    m->p = calloc(n, sizeof(prep_bit));
    m->o = calloc(n, sizeof(prep_bit));
    if (!m->w || !m->a || !m->b || !m->p || !m->o) {
        cmask_free(m);
        return -1;
    }
    return 0;
}

/* Deterministic public star-pairing pass over a scheduled circuit.
 * Pairs AND gates whose canonical mask wires share an operand, placing
 * the shared canonical mask wire in the first position of both gates. */
typedef struct {
    uint32_t g0, g1;
    uint8_t swap0, swap1;
} star_pair_t;

typedef struct {
    size_t n_stars;
    size_t n_scalars;
    star_pair_t *stars;
    uint32_t *scalars;
} circuit_stars_t;

static void circuit_stars_free(circuit_stars_t *sp)
{
    free(sp->stars);
    free(sp->scalars);
    memset(sp, 0, sizeof(*sp));
}

static int circuit_stars_build(const gc_circuit *k, const uint8_t *zero_in,
                               circuit_stars_t *out)
{
    const uint32_t mask_zero = UINT32_MAX;
    uint32_t *mid = NULL, *and_ma = NULL, *and_mb = NULL, *waiting = NULL;
    uint8_t *used = NULL;
    size_t ai = 0, ns = 0, nc = 0;
    int rc = -1;

    memset(out, 0, sizeof(*out));
    if (!k->ands)
        return 0;
    mid = malloc((size_t)k->wires * sizeof(uint32_t));
    and_ma = malloc(k->ands * sizeof(uint32_t));
    and_mb = malloc(k->ands * sizeof(uint32_t));
    waiting = malloc((size_t)k->wires * sizeof(uint32_t));
    used = calloc(k->ands, 1);
    out->stars = malloc((k->ands / 2 + 1) * sizeof(star_pair_t));
    out->scalars = malloc(k->ands * sizeof(uint32_t));
    if (!mid || !and_ma || !and_mb || !waiting || !used || !out->stars ||
        !out->scalars)
        goto end;
    for (uint32_t w = 0; w < k->wires; w++) {
        mid[w] = mask_zero;
        waiting[w] = UINT32_MAX;
    }
    for (uint32_t w = 0; w < k->inputs; w++)
        mid[w] = (zero_in && zero_in[w]) ? mask_zero : w;
    for (size_t i = 0; i < k->count; i++) {
        gc_gate g = k->gates[i];
        switch (g.op) {
            case GC_XOR: {
                uint32_t ma = mid[g.a], mb = mid[g.b];
                if (ma == mask_zero)
                    mid[g.out] = mb;
                else if (mb == mask_zero)
                    mid[g.out] = ma;
                else if (ma == mb)
                    mid[g.out] = mask_zero;
                else
                    mid[g.out] = g.out;
                break;
            }
            case GC_NOT:
            case GC_EQW:
                mid[g.out] = mid[g.a];
                break;
            case GC_ZERO:
            case GC_ONE:
                mid[g.out] = mask_zero;
                break;
            case GC_AND:
                and_ma[ai] = mid[g.a];
                and_mb[ai] = mid[g.b];
                mid[g.out] = g.out;
                ai++;
                break;
        }
    }
    if (ai != k->ands)
        goto end;
    for (size_t idx = 0; idx < k->ands; idx++) {
        uint32_t ma = and_ma[idx], mb = and_mb[idx];
        uint32_t cands[2];
        size_t ncands = 0;
        int matched = 0;
        if (ma != mask_zero)
            cands[ncands++] = ma;
        if (mb != mask_zero && mb != ma)
            cands[ncands++] = mb;
        for (size_t ci = 0; ci < ncands; ci++) {
            uint32_t x = cands[ci];
            if (waiting[x] != UINT32_MAX) {
                uint32_t other = waiting[x];
                waiting[x] = UINT32_MAX;
                if (!used[other]) {
                    uint32_t oma = and_ma[other], omb = and_mb[other];
                    uint8_t sw0 = (uint8_t)(oma != x);
                    uint8_t sw1 = (uint8_t)(ma != x);
                    uint32_t w0 = sw0 ? omb : oma;
                    uint32_t w1 = sw1 ? mb : ma;
                    if (oma != mask_zero && waiting[oma] == other)
                        waiting[oma] = UINT32_MAX;
                    if (omb != mask_zero && waiting[omb] == other)
                        waiting[omb] = UINT32_MAX;
                    if (w0 != w1 || w0 == mask_zero)
                        abort();
                    used[other] = 1;
                    used[idx] = 1;
                    out->stars[ns++] =
                        (star_pair_t){other, (uint32_t)idx, sw0, sw1};
                    matched = 1;
                    break;
                }
            }
        }
        if (!matched) {
            for (size_t ci = 0; ci < ncands; ci++) {
                uint32_t x = cands[ci];
                if (waiting[x] == UINT32_MAX)
                    waiting[x] = (uint32_t)idx;
            }
        }
    }
    for (size_t idx = 0; idx < k->ands; idx++)
        if (!used[idx])
            out->scalars[nc++] = (uint32_t)idx;
    if (2 * ns + nc != k->ands)
        abort();
    out->n_stars = ns;
    out->n_scalars = nc;
    rc = 0;
end:
    free(mid);
    free(and_ma);
    free(and_mb);
    free(waiting);
    free(used);
    if (rc != 0)
        circuit_stars_free(out);
    return rc;
}

/* Propagate masks (inputs preset in m->w) with fresh AND-output masks,
 * then multiply paired star products and remaining scalar products. */
static int cmask_run(rctx *c, cmask *m, const prep_bit *fresh,
                     const circuit_stars_t *sp)
{
    const gc_circuit *k = m->c;
    prep_bit zero = prep_public(c->ps, 0);
    size_t ai = 0;
    for (size_t i = 0; i < k->count; i++) {
        gc_gate g = k->gates[i];
        switch (g.op) {
            case GC_XOR:
                m->w[g.out] = prep_xor(m->w[g.a], m->w[g.b]);
                break;
            case GC_NOT:
            case GC_EQW:
                m->w[g.out] = m->w[g.a];
                break;
            case GC_ZERO:
            case GC_ONE:
                m->w[g.out] = zero;
                break;
            case GC_AND:
                m->a[ai] = m->w[g.a];
                m->b[ai] = m->w[g.b];
                m->o[ai] = fresh[ai];
                m->w[g.out] = fresh[ai];
                ai++;
                break;
        }
    }
    if (ai != k->ands)
        return -1;
    if (!sp)
        return prep_multiply(c->ps, k->ands, m->a, m->b, m->p) ? -1 : 0;
    if (2 * sp->n_stars + sp->n_scalars != k->ands)
        abort();
    if (sp->n_stars) {
        size_t ns = sp->n_stars;
        prep_bit *a0 = malloc(ns * sizeof(prep_bit));
        prep_bit *a1 = malloc(ns * sizeof(prep_bit));
        prep_bit *b0 = malloc(ns * sizeof(prep_bit));
        prep_bit *b1 = malloc(ns * sizeof(prep_bit));
        prep_bit *p0 = malloc(ns * sizeof(prep_bit));
        prep_bit *p1 = malloc(ns * sizeof(prep_bit));
        int ok = a0 && a1 && b0 && b1 && p0 && p1;
        if (ok) {
            for (size_t s = 0; s < ns; s++) {
                uint32_t g0 = sp->stars[s].g0, g1 = sp->stars[s].g1;
                a0[s] = sp->stars[s].swap0 ? m->b[g0] : m->a[g0];
                b0[s] = sp->stars[s].swap0 ? m->a[g0] : m->b[g0];
                a1[s] = sp->stars[s].swap1 ? m->b[g1] : m->a[g1];
                b1[s] = sp->stars[s].swap1 ? m->a[g1] : m->b[g1];
            }
            ok = prep_multiply_stars(c->ps, ns, a0, a1, b0, b1, p0, p1) ==
                 0;
            if (ok)
                for (size_t s = 0; s < ns; s++) {
                    m->p[sp->stars[s].g0] = p0[s];
                    m->p[sp->stars[s].g1] = p1[s];
                }
        }
        free(a0);
        free(a1);
        free(b0);
        free(b1);
        free(p0);
        free(p1);
        if (!ok)
            return -1;
    }
    if (sp->n_scalars) {
        size_t nc = sp->n_scalars;
        prep_bit *ca = malloc(nc * sizeof(prep_bit));
        prep_bit *cb = malloc(nc * sizeof(prep_bit));
        prep_bit *cp = malloc(nc * sizeof(prep_bit));
        int ok = ca && cb && cp;
        if (ok) {
            for (size_t i = 0; i < nc; i++) {
                uint32_t g = sp->scalars[i];
                ca[i] = m->a[g];
                cb[i] = m->b[g];
            }
            ok = prep_multiply(c->ps, nc, ca, cb, cp) == 0;
            if (ok)
                for (size_t i = 0; i < nc; i++)
                    m->p[sp->scalars[i]] = cp[i];
        }
        free(ca);
        free(cb);
        free(cp);
        if (!ok)
            return -1;
    }
    return 0;
}

static const prep_bit *cmask_out(const cmask *m, size_t j)
{
    return &m->w[m->c->wires - m->c->outputs + j];
}

/* Deferred-check witness blocks: S(p) + S(o), S(b), S(a) per AND. */
static gc_block *cmask_witness(const rctx *c, const cmask *m)
{
    size_t n = m->c->ands;
    gc_block *w = malloc((n ? 3 * n : 1) * sizeof(gc_block));
    if (!w)
        return NULL;
    for (size_t i = 0; i < n; i++) {
        w[3 * i] = spdz(c->delta, prep_xor(m->p[i], m->o[i]));
        w[3 * i + 1] = spdz(c->delta, m->b[i]);
        w[3 * i + 2] = spdz(c->delta, m->a[i]);
    }
    return w;
}

static int rows_alloc(gc_rows *r, size_t n)
{
    size_t m = n ? n : 1;
    r->g0 = calloc(m, sizeof(gc_block));
    r->g1 = calloc(m, sizeof(gc_block));
    r->bit = calloc(m, 1);
    return (r->g0 && r->g1 && r->bit) ? 0 : -1;
}

static int wrk_rows_alloc(gc_wrk_rows *r, size_t n)
{
    size_t m = n ? n : 1;
    r->g0 = calloc(m, sizeof(gc_block));
    r->g1 = calloc(m, sizeof(gc_block));
    r->t0 = calloc(m, sizeof(gc_block));
    r->t1 = calloc(m, sizeof(gc_block));
    r->t2 = calloc(m, sizeof(gc_block));
    return (r->g0 && r->g1 && r->t0 && r->t1 && r->t2) ? 0 : -1;
}

static void wrk_rows_free(gc_wrk_rows *r)
{
    free(r->g0);
    free(r->g1);
    free(r->t0);
    free(r->t1);
    free(r->t2);
    memset(r, 0, sizeof(*r));
}

/* KRRW rows: G0, G1 and the packed designated bits. */
static int send_krrw_rows(rctx *c, const gc_rows *r, size_t n)
{
    uint8_t *pk = malloc(n / 8 + 1);
    int ok;
    if (!pk)
        return -1;
    pack_bits(r->bit, n, pk);
    ok = send_all(c, r->g0, 16 * n) && send_all(c, r->g1, 16 * n) &&
         send_all(c, pk, (n + 7) / 8);
    c->table_bytes += 32 * n + (n + 7) / 8;
    free(pk);
    return ok ? 0 : -1;
}

static int recv_krrw_rows(rctx *c, gc_rows *r, size_t n)
{
    uint8_t *pk = malloc(n / 8 + 1);
    int ok;
    if (!pk)
        return -1;
    ok = recv_all(c, r->g0, 16 * n) && recv_all(c, r->g1, 16 * n) &&
         recv_all(c, pk, (n + 7) / 8) &&
         (!(n & 7) || !(pk[n / 8] >> (n & 7)));
    if (ok)
        unpack_bits(pk, n, r->bit);
    free(pk);
    return ok ? 0 : -1;
}

static int send_blocks(rctx *c, const gc_block *b, size_t n)
{
    c->table_bytes += 16 * n;
    return send_all(c, b, 16 * n) ? 0 : -1;
}

static int recv_blocks(rctx *c, gc_block *b, size_t n)
{
    return recv_all(c, b, 16 * n) ? 0 : -1;
}

/* ---------------------------------------------------------- per slot */

typedef struct {
    /* Masks kept across the circuits of one slot. */
    /* Alpha outputs = beta_tail inputs. */
    prep_bit kprime[256];
    /* Beta_J outputs = beta_tail inputs. */
    prep_bit kbar[256];
    prep_bit z0[256], z1[256];
    /* k_R^0, k'_R^0, k_R^1, k'_R^1 (128 each) */
    prep_bit kin[512];
    /* P1: beta_J zero labels of z^0, z^1. */
    gc_block z_zero[512];
    /* P1: beta_J output zero labels. */
    gc_block kbar_zero[256];
    /* Owner's copy of the peer's mask shares of its z wire. */
    uint8_t zpeer[256];
    /* Own y_hat output-mask share bits. */
    uint8_t *yhat_bits;
    /* y_hat output masks (opening material) */
    prep_bit *yhat_mask;
} slot_tmp;

typedef struct {
    const tdec_online_circuits_t *circs;
    tdec_party_exec_ctx_t *exec;
    const tdec_party_key_t *key;
    size_t n_r, n_tot, yhat_bits, rhop_bits, c_bits;
    const circuit_stars_t *alpha_stars, *bj_stars, *bt_stars;
} env;

static int build_alpha(rctx *c, const env *e, size_t j,
                       const prep_bit *sum_rho, const prep_bit *sum_r,
                       const prep_bit *fresh, slot_tmp *tmp, void *slotp)
{
    const tdec_online_circuits_t *cs = e->circs;
    const gc_circuit *ca = &cs->alpha.circuit;
    const size_t n = ca->ands;
    cmask m;
    gc_block *storage = NULL;
    uint8_t *packed = NULL;
    prep_material mat;
    gc_block seed = prep_hash_seed(c->ps, 0 ^ c->reversed, 8 * j);
    prep_bit zero = prep_public(c->ps, 0);
    int rc = -1;

    if (cmask_alloc(&m, ca))
        return -1;
    for (uint32_t i = 0; i < ca->inputs; i++)
        m.w[i] = zero;
    memcpy(m.w + cs->a_rho, sum_rho, LAT_N * QBITS * sizeof(prep_bit));
    memcpy(m.w + cs->a_r, sum_r, e->yhat_bits * sizeof(prep_bit));
    if (cmask_run(c, &m, fresh, e->alpha_stars))
        goto out;
    storage = malloc((n ? 6 * n : 1) * sizeof(gc_block));
    packed = malloc(n ? n : 1);
    if (!storage || !packed ||
        prep_pack(c->ps, 0 ^ c->reversed, n, m.a, m.b, m.p, m.o, storage,
                  packed, &mat))
        goto out;
    for (size_t i = 0; i < 256; i++)
        tmp->kprime[i] = *cmask_out(&m, cs->a_out_kprime + i);
    tmp->yhat_mask = malloc(e->yhat_bits * sizeof(prep_bit));
    tmp->yhat_bits = malloc(e->yhat_bits);
    if (!tmp->yhat_mask || !tmp->yhat_bits)
        goto out;
    for (size_t i = 0; i < e->yhat_bits; i++) {
        tmp->yhat_mask[i] = *cmask_out(&m, cs->a_out_yhat + i);
        tmp->yhat_bits[i] = tmp->yhat_mask[i].bit;
    }

    if (slot_party(c) == 0) {
        tdec_slot_p0_t *s = slotp;
        gc_ctx gctx = {0};
        gc_rows rows = {0};
        gc_block *in_zero = calloc(ca->inputs, sizeof(gc_block));
        gc_block *lbl = NULL;
        size_t in_auth = LAT_N * QBITS + e->yhat_bits;
        s->alpha_wit = cmask_witness(c, &m);
        s->alpha_pub_in_zero = calloc(LAT_N * 25, sizeof(gc_block));
        s->alpha_out_zero = calloc(ca->outputs, sizeof(gc_block));
        s->alpha_yhat_mask_p0 = malloc(e->yhat_bits);
        s->yhat_key = malloc(e->yhat_bits * sizeof(gc_block));
        lbl = malloc((256 + in_auth) * sizeof(gc_block));
        if (!in_zero || !s->alpha_wit || !s->alpha_pub_in_zero ||
            !s->alpha_out_zero || !s->alpha_yhat_mask_p0 || !s->yhat_key ||
            !lbl || rows_alloc(&rows, n) ||
            rand_blocks(in_zero, ca->inputs) ||
            gc_ctx_init_mask_bit(&gctx, seed, c->delta, n, c->backend,
                                 1 + c->reversed)) {
            free(in_zero);
            free(lbl);
            free(rows.g0);
            free(rows.g1);
            free(rows.bit);
            gc_ctx_free(&gctx);
            goto out;
        }
        for (size_t i = 0; i < LAT_N * 12; i++) {
            s->alpha_pub_in_zero[i] = in_zero[cs->a_w_l + i];
            s->alpha_pub_in_zero[LAT_N * 12 + i] = in_zero[cs->a_w_r + i];
        }
        for (size_t i = 0; i < LAT_N; i++)
            s->alpha_pub_in_zero[2 * LAT_N * 12 + i] =
                in_zero[cs->a_w_wrap + i];
        for (size_t i = 0; i < e->yhat_bits; i++) {
            s->alpha_yhat_mask_p0[i] = tmp->yhat_mask[i].bit;
            s->yhat_key[i] = tmp->yhat_mask[i].key;
        }
        int grc = gc_compiled_garble(&gctx, e->exec->alpha_cc, mat.primary,
                                     rows, in_zero, s->alpha_out_zero);
        gc_ctx_free(&gctx);
        if (grc == 0 && c->tamper == TDEC_REAL_TAMPER_ALPHA_ROW && j == 0)
            rows.bit[n / 3] ^= 1U;
        /* Active labels: h (public constant), rho and r (masked value 0,
         * the value of the wire is its own mask). */
        for (size_t i = 0; i < 256; i++) {
            unsigned hb = (e->key->h[i >> 3] >> (i & 7)) & 1U;
            lbl[i] = gc_xor(in_zero[cs->a_h + i], gc_select(c->delta, hb));
        }
        memcpy(lbl + 256, in_zero + cs->a_rho,
               LAT_N * QBITS * sizeof(gc_block));
        memcpy(lbl + 256 + LAT_N * QBITS, in_zero + cs->a_r,
               e->yhat_bits * sizeof(gc_block));
        if (grc == 0 && send_krrw_rows(c, &rows, n) == 0 &&
            send_blocks(c, lbl, 256 + in_auth) == 0)
            rc = 0;
        free(in_zero);
        free(lbl);
        free(rows.g0);
        free(rows.g1);
        free(rows.bit);
    } else {
        tdec_slot_p1_t *s = slotp;
        s->alpha_wit = cmask_witness(c, &m);
        s->alpha_mat_storage = malloc((n ? 3 * n : 1) * sizeof(gc_block));
        s->alpha_rho_active = malloc(LAT_N * QBITS * sizeof(gc_block));
        s->alpha_r_active = malloc(e->yhat_bits * sizeof(gc_block));
        s->alpha_yhat_mask_p0 = calloc(e->yhat_bits, 1);
        s->alpha_yhat_mask_p1 = malloc(e->yhat_bits);
        s->yhat_mac = malloc(e->yhat_bits * sizeof(gc_block));
        if (!s->alpha_wit || !s->alpha_mat_storage ||
            !s->alpha_rho_active || !s->alpha_r_active ||
            !s->alpha_yhat_mask_p0 || !s->alpha_yhat_mask_p1 ||
            !s->yhat_mac || rows_alloc(&s->alpha_rows, n))
            goto out;
        memcpy(s->alpha_mat_storage, storage, 3 * n * sizeof(gc_block));
        s->alpha_eval_mat.a = s->alpha_mat_storage;
        s->alpha_eval_mat.b = s->alpha_mat_storage + n;
        s->alpha_eval_mat.c = s->alpha_mat_storage + 2 * n;
        for (size_t i = 0; i < e->yhat_bits; i++) {
            s->alpha_yhat_mask_p1[i] = tmp->yhat_mask[i].bit;
            s->yhat_mac[i] = tmp->yhat_mask[i].mac;
        }
        if (gc_ctx_init_mask_bit(&s->alpha_ctx, seed,
                                 (gc_block){c->reversed ? 5 : 3, 0}, n,
                                 c->backend, 1 + c->reversed) ||
            recv_krrw_rows(c, &s->alpha_rows, n) ||
            recv_blocks(c, s->alpha_h_active, 256) ||
            recv_blocks(c, s->alpha_rho_active, LAT_N * QBITS) ||
            recv_blocks(c, s->alpha_r_active, e->yhat_bits))
            goto out;
        rc = 0;
    }
out:
    free(storage);
    free(packed);
    cmask_free(&m);
    return rc;
}

static int build_beta_j(rctx *c, const env *e, size_t j,
                        const prep_bit *fresh, const prep_bit *zmask,
                        slot_tmp *tmp, void *slotp)
{
    const tdec_online_circuits_t *cs = e->circs;
    const gc_circuit *cj = &cs->beta_j.circuit;
    const size_t n = cj->ands;
    cmask m;
    gc_block *storage = NULL;
    uint8_t *packed = NULL;
    prep_material mat;
    gc_block seed = prep_hash_seed(c->ps, 1 ^ c->reversed, 8 * j + 1);
    prep_bit zero = prep_public(c->ps, 0);
    int rc = -1;

    if (cmask_alloc(&m, cj))
        return -1;
    for (uint32_t i = 0; i < cj->inputs; i++)
        m.w[i] = zero;
    for (size_t i = 0; i < 256; i++) {
        tmp->z0[i] = zmask[i];
        tmp->z1[i] = zmask[256 + i];
        m.w[cs->bj_z0 + i] = zmask[i];
        m.w[cs->bj_z1 + i] = zmask[256 + i];
    }
    if (cmask_run(c, &m, fresh, e->bj_stars))
        goto out;
    storage = malloc((n ? 6 * n : 1) * sizeof(gc_block));
    packed = malloc(n ? n : 1);
    if (!storage || !packed ||
        prep_pack(c->ps, 1 ^ c->reversed, n, m.a, m.b, m.p, m.o, storage,
                  packed, &mat))
        goto out;
    for (size_t i = 0; i < 256; i++)
        tmp->kbar[i] = *cmask_out(&m, cs->bj_out_kbar + i);

    if (slot_party(c) == 1) {
        tdec_slot_p1_t *s = slotp;
        gc_ctx gctx = {0};
        gc_rows rows = {0};
        gc_block *in_zero = calloc(cj->inputs, sizeof(gc_block));
        gc_block *out_zero = calloc(cj->outputs, sizeof(gc_block));
        s->beta_j_wit = cmask_witness(c, &m);
        s->beta_j_c_zero = malloc(e->c_bits * sizeof(gc_block));
        if (!in_zero || !out_zero || !s->beta_j_wit || !s->beta_j_c_zero ||
            rows_alloc(&rows, n) || rand_blocks(in_zero, cj->inputs) ||
            gc_ctx_init_mask_bit(&gctx, seed, c->delta, n, c->backend,
                                 2 - c->reversed)) {
            free(in_zero);
            free(out_zero);
            free(rows.g0);
            free(rows.g1);
            free(rows.bit);
            gc_ctx_free(&gctx);
            goto out;
        }
        memcpy(s->beta_j_c_zero, in_zero + cs->bj_c,
               e->c_bits * sizeof(gc_block));
        memcpy(tmp->z_zero, in_zero + cs->bj_z0, 256 * sizeof(gc_block));
        memcpy(tmp->z_zero + 256, in_zero + cs->bj_z1,
               256 * sizeof(gc_block));
        int grc = gc_compiled_garble(&gctx, e->exec->beta_j_cc,
                                     mat.primary, rows, in_zero, out_zero);
        gc_ctx_free(&gctx);
        memcpy(tmp->kbar_zero, out_zero + cs->bj_out_kbar,
               256 * sizeof(gc_block));
        if (grc == 0 && c->tamper == TDEC_REAL_TAMPER_BETA_J_ROW && j == 0)
            rows.bit[n / 2] ^= 1U;
        if (grc == 0 && send_krrw_rows(c, &rows, n) == 0)
            rc = 0;
        free(in_zero);
        free(out_zero);
        free(rows.g0);
        free(rows.g1);
        free(rows.bit);
    } else {
        tdec_slot_p0_t *s = slotp;
        s->beta_j_wit = cmask_witness(c, &m);
        s->beta_j_mat_storage = malloc((n ? 3 * n : 1) * sizeof(gc_block));
        if (!s->beta_j_wit || !s->beta_j_mat_storage ||
            rows_alloc(&s->beta_j_rows, n))
            goto out;
        memcpy(s->beta_j_mat_storage, storage, 3 * n * sizeof(gc_block));
        s->beta_j_eval_mat.a = s->beta_j_mat_storage;
        s->beta_j_eval_mat.b = s->beta_j_mat_storage + n;
        s->beta_j_eval_mat.c = s->beta_j_mat_storage + 2 * n;
        if (gc_ctx_init_mask_bit(&s->beta_j_ctx, seed,
                                 (gc_block){c->reversed ? 3 : 5, 0}, n,
                                 c->backend, 2 - c->reversed) ||
            recv_krrw_rows(c, &s->beta_j_rows, n))
            goto out;
        rc = 0;
    }
out:
    free(storage);
    free(packed);
    cmask_free(&m);
    return rc;
}

static int build_beta_tail(rctx *c, const env *e, size_t j,
                           const prep_bit *sum_rhop, const prep_bit *fresh,
                           const prep_bit *kmask, slot_tmp *tmp,
                           void *slotp)
{
    const tdec_online_circuits_t *cs = e->circs;
    const gc_circuit *ct = &cs->beta_tail.circuit;
    const size_t n = ct->ands;
    cmask m;
    gc_block *storage = NULL;
    uint8_t *packed = NULL;
    prep_material mat;
    gc_block seed = prep_hash_seed(c->ps, 1 ^ c->reversed, 8 * j + 2);
    prep_bit zero = prep_public(c->ps, 0);
    int rc = -1;

    if (cmask_alloc(&m, ct))
        return -1;
    for (uint32_t i = 0; i < ct->inputs; i++)
        m.w[i] = zero;
    memcpy(m.w + cs->bt_rhop, sum_rhop, e->rhop_bits * sizeof(prep_bit));
    memcpy(m.w + cs->bt_kbar, tmp->kbar, 256 * sizeof(prep_bit));
    memcpy(m.w + cs->bt_kprime, tmp->kprime, 256 * sizeof(prep_bit));
    if (!cs->requester) {
        memcpy(tmp->kin, kmask, 512 * sizeof(prep_bit));
        for (size_t i = 0; i < 128; i++) {
            m.w[cs->bt_kr0 + i] = kmask[i];
            m.w[cs->bt_kpr0 + i] = kmask[128 + i];
            m.w[cs->bt_kr1 + i] = kmask[256 + i];
            m.w[cs->bt_kpr1 + i] = kmask[384 + i];
        }
    }
    if (cmask_run(c, &m, fresh, e->bt_stars))
        goto out;
    storage = malloc((n ? 6 * n : 1) * sizeof(gc_block));
    packed = malloc(n ? n : 1);
    if (!storage || !packed ||
        prep_pack(c->ps, 1 ^ c->reversed, n, m.a, m.b, m.p, m.o, storage,
                  packed, &mat))
        goto out;

    if (slot_party(c) == 1) {
        tdec_slot_p1_t *s = slotp;
        gc_wrk_ctx wctx = {0};
        gc_wrk_rows rows = {0};
        gc_block *w = calloc(ct->wires, sizeof(gc_block));
        size_t pos = 0, plen = prep_wrk_payload_size(n);
        uint8_t *payload = malloc(plen ? plen : 1);
        if (!w || !payload || wrk_rows_alloc(&rows, n) ||
            rand_blocks(w, ct->inputs) ||
            gc_wrk_ctx_init(&wctx, seed, n, 64, c->backend)) {
            free(w);
            free(payload);
            wrk_rows_free(&rows);
            gc_wrk_ctx_free(&wctx);
            goto out;
        }
        memcpy(w + cs->bt_kbar, tmp->kbar_zero, 256 * sizeof(gc_block));
        s->beta_tail_bounds_zero =
            malloc(e->n_tot * 25 * sizeof(gc_block));
        if (!s->beta_tail_bounds_zero) {
            free(w);
            free(payload);
            wrk_rows_free(&rows);
            gc_wrk_ctx_free(&wctx);
            goto out;
        }
        {
            size_t nu = e->n_tot - LAT_N, nv = LAT_N;
            const uint32_t grp[6] = {cs->bt_u_l,    cs->bt_u_r,
                                     cs->bt_u_wrap, cs->bt_v_l,
                                     cs->bt_v_r,    cs->bt_v_wrap};
            const size_t len[6] = {nu * 12, nu * 12, nu,
                                   nv * 12, nv * 12, nv};
            for (unsigned g = 0; g < 6; g++)
                for (size_t i = 0; i < len[g]; i++)
                    s->beta_tail_bounds_zero[pos++] = w[grp[g] + i];
        }
        memcpy(s->beta_tail_kprime_zero, w + cs->bt_kprime,
               256 * sizeof(gc_block));
        if (!cs->requester) {
            memcpy(s->beta_tail_kr0_zero, w + cs->bt_kr0,
                   128 * sizeof(gc_block));
            memcpy(s->beta_tail_kpr0_zero, w + cs->bt_kpr0,
                   128 * sizeof(gc_block));
            memcpy(s->beta_tail_kr1_zero, w + cs->bt_kr1,
                   128 * sizeof(gc_block));
            memcpy(s->beta_tail_kpr1_zero, w + cs->bt_kpr1,
                   128 * sizeof(gc_block));
        }
        int grc = tdec_wrk_circuit_garble(&wctx, c->delta, ct, mat.primary,
                                          mat.check, rows, w);
        gc_wrk_ctx_free(&wctx);
        for (size_t i = 0; i < 256; i++)
            s->beta_tail_out_mask_p1[i] =
                cmask_out(&m, cs->bt_out_k + i)->bit;
        if (!cs->requester)
            for (size_t i = 0; i < 128; i++) {
                s->beta_tail_out_mask_p1[256 + i] =
                    cmask_out(&m, cs->bt_out_tau + i)->bit;
                s->beta_tail_out_mask_p1[384 + i] =
                    cmask_out(&m, cs->bt_out_nu + i)->bit;
            }
        if (cs->requester)
            for (size_t i = 0; i < 256; i++)
                s->output_mac[i] = cmask_out(&m, cs->bt_out_k + i)->mac;
        if (grc == 0 && c->tamper == TDEC_REAL_TAMPER_BETA_TAIL_ROW &&
            j == 0) {
            c->deviation_ns = tdec_net_now_ns();
            rows.t2[n / 2].lo ^= UINT64_C(8);
        }
        if (grc == 0 && prep_wrk_encode(payload, plen, rows, n) == 0 &&
            send_all(c, payload, plen) &&
            send_blocks(c, w + cs->bt_rhop, e->rhop_bits) == 0) {
            c->table_bytes += plen;
            rc = 0;
        }
        free(w);
        free(payload);
        wrk_rows_free(&rows);
    } else {
        tdec_slot_p0_t *s = slotp;
        size_t plen = prep_wrk_payload_size(n);
        uint8_t *payload = malloc(plen ? plen : 1);
        s->beta_tail_wrk_storage =
            malloc((n ? 6 * n : 1) * sizeof(gc_block));
        s->beta_tail_wrk_bits = malloc(n ? n : 1);
        s->beta_tail_rhop_active = malloc(e->rhop_bits * sizeof(gc_block));
        if (!payload || !s->beta_tail_wrk_storage ||
            !s->beta_tail_wrk_bits || !s->beta_tail_rhop_active ||
            wrk_rows_alloc(&s->beta_tail_wrk_rows, n) ||
            gc_wrk_ctx_init(&s->beta_tail_wrk, seed, n, 64, c->backend)) {
            free(payload);
            goto out;
        }
        memcpy(s->beta_tail_wrk_storage, storage,
               6 * n * sizeof(gc_block));
        memcpy(s->beta_tail_wrk_bits, packed, n);
        for (size_t i = 0; i < 256; i++)
            s->beta_tail_out_mask_p0[i] =
                cmask_out(&m, cs->bt_out_k + i)->bit;
        if (!cs->requester)
            for (size_t i = 0; i < 128; i++) {
                s->beta_tail_out_mask_p0[256 + i] =
                    cmask_out(&m, cs->bt_out_tau + i)->bit;
                s->beta_tail_out_mask_p0[384 + i] =
                    cmask_out(&m, cs->bt_out_nu + i)->bit;
            }
        if (cs->requester)
            for (size_t i = 0; i < 256; i++)
                s->output_key[i] = cmask_out(&m, cs->bt_out_k + i)->key;
        if (recv_all(c, payload, plen) &&
            prep_wrk_decode(s->beta_tail_wrk_rows, n, payload, plen) ==
                0 &&
            recv_blocks(c, s->beta_tail_rhop_active, e->rhop_bits) == 0)
            rc = 0;
        free(payload);
    }
out:
    free(storage);
    free(packed);
    cmask_free(&m);
    return rc;
}

/* --------------------------------------------------------- binding */

typedef struct {
    tdec_loaded_circuit_t lc;
    /* Input offsets. */
    uint32_t s_l, s_r, s_w, e_l, e_r, e_w, a, m, z0, z1, w0, w1, cz;
    size_t kn;
    /* Masks of the bound inputs z_0, z_1, omega_0, omega_1 (256 each). */
    prep_bit in_mask[1024];
    /* Own share of the mask of b_bind. */
    prep_bit out_mask;
    /* P1 (garbler): zero labels of all inputs and of the output. */
    gc_block *zero;
    gc_block out_zero;
    /* P0 (evaluator): per-gate check material, input labels and bits. */
    gc_wrk_ctx wrk;
    gc_block *storage;
    uint8_t *bits;
    gc_wrk_rows rows;
    gc_block *active;
    uint8_t *masked;
} bind_st;

static void bind_free(bind_st *b)
{
    tdec_loaded_circuit_free(&b->lc);
    free(b->zero);
    gc_wrk_ctx_free(&b->wrk);
    free(b->storage);
    free(b->bits);
    wrk_rows_free(&b->rows);
    free(b->active);
    free(b->masked);
    memset(b, 0, sizeof(*b));
}

static int bind_group(const tdec_circuit_layout_t *lay, const char *name,
                      uint32_t len, uint32_t *start)
{
    const tdec_wire_group_t *g = tdec_layout_find_input(lay, name);
    if (!g || g->length != len || g->start + g->length > lay->num_inputs)
        return -1;
    *start = g->start;
    return 0;
}

static int bind_load(bind_st *b, lat_paramset_t ps, const char *dir,
                     size_t kn)
{
    const tdec_circuit_layout_t *l = &b->lc.layout;
    uint32_t k12 = (uint32_t)(12 * kn), k1 = (uint32_t)kn;
    memset(b, 0, sizeof(*b));
    b->kn = kn;
    if (tdec_loaded_circuit_load(&b->lc, ps, dir, "binding") != 0)
        return -1;
    if (bind_group(l, "s_L", k12, &b->s_l) ||
        bind_group(l, "s_R", k12, &b->s_r) ||
        bind_group(l, "s_wrap", k1, &b->s_w) ||
        bind_group(l, "e_L", k12, &b->e_l) ||
        bind_group(l, "e_R", k12, &b->e_r) ||
        bind_group(l, "e_wrap", k1, &b->e_w) ||
        bind_group(l, "a", k12, &b->a) || bind_group(l, "m", k12, &b->m) ||
        bind_group(l, "z_0", 256, &b->z0) ||
        bind_group(l, "z_1", 256, &b->z1) ||
        bind_group(l, "omega_0", 256, &b->w0) ||
        bind_group(l, "omega_1", 256, &b->w1) ||
        bind_group(l, "c_z", 256, &b->cz) || b->lc.circuit.outputs != 1)
        return -1;
    return 0;
}

/*
 * Masks, products and per-gate checked garbling of the binding circuit
 * (garbled by P1). The pads a and m enter as authenticated-share inputs
 * (mask = the summed pad, masked value 0); the public C_z is sent with its
 * labels at once; bounds and bound inputs follow in step 4.
 */
static int build_binding(rctx *c, bind_st *b, const prep_bit *sum_a,
                         const prep_bit *sum_m, const prep_bit *fresh_in,
                         const prep_bit *fresh, uint64_t seed_id,
                         const uint8_t c_z[32],
                         const circuit_stars_t *bind_stars)
{
    const gc_circuit *ct = &b->lc.circuit;
    const size_t n = ct->ands, k12 = 12 * b->kn;
    cmask m;
    gc_block *storage = NULL;
    uint8_t *packed = NULL, czb[256];
    prep_material mat;
    gc_block seed = prep_hash_seed(c->ps, 1, seed_id);
    prep_bit zero = prep_public(c->ps, 0);
    int rc = -1;

    unpack_bits(c_z, 256, czb);
    if (cmask_alloc(&m, ct))
        return -1;
    for (uint32_t i = 0; i < ct->inputs; i++)
        m.w[i] = zero;
    memcpy(m.w + b->a, sum_a, k12 * sizeof(prep_bit));
    memcpy(m.w + b->m, sum_m, k12 * sizeof(prep_bit));
    memcpy(b->in_mask, fresh_in, 1024 * sizeof(prep_bit));
    memcpy(m.w + b->z0, fresh_in, 256 * sizeof(prep_bit));
    memcpy(m.w + b->z1, fresh_in + 256, 256 * sizeof(prep_bit));
    memcpy(m.w + b->w0, fresh_in + 512, 256 * sizeof(prep_bit));
    memcpy(m.w + b->w1, fresh_in + 768, 256 * sizeof(prep_bit));
    if (cmask_run(c, &m, fresh, bind_stars))
        goto out;
    b->out_mask = *cmask_out(&m, 0);
    storage = malloc((n ? 6 * n : 1) * sizeof(gc_block));
    packed = malloc(n ? n : 1);
    if (!storage || !packed ||
        prep_pack(c->ps, 1, n, m.a, m.b, m.p, m.o, storage, packed, &mat))
        goto out;

    if (c->party == 1) {
        gc_wrk_ctx wctx = {0};
        gc_wrk_rows rows = {0};
        gc_block *w = calloc(ct->wires, sizeof(gc_block));
        gc_block lbl[256];
        size_t plen = prep_wrk_payload_size(n);
        uint8_t *payload = malloc(plen ? plen : 1);
        b->zero = malloc(ct->inputs * sizeof(gc_block));
        if (!w || !payload || !b->zero || wrk_rows_alloc(&rows, n) ||
            rand_blocks(w, ct->inputs) ||
            gc_wrk_ctx_init(&wctx, seed, n, 64, c->backend)) {
            free(w);
            free(payload);
            wrk_rows_free(&rows);
            gc_wrk_ctx_free(&wctx);
            goto out;
        }
        memcpy(b->zero, w, ct->inputs * sizeof(gc_block));
        int grc = tdec_wrk_circuit_garble(&wctx, c->delta, ct, mat.primary,
                                          mat.check, rows, w);
        gc_wrk_ctx_free(&wctx);
        b->out_zero = w[ct->wires - 1];
        if (grc == 0 && c->tamper == TDEC_REAL_TAMPER_BIND_ROW)
            rows.t2[n / 3].lo ^= UINT64_C(8);
        for (size_t i = 0; i < 256; i++)
            lbl[i] = gc_xor(w[b->cz + i], gc_select(c->delta, czb[i]));
        if (grc == 0 && prep_wrk_encode(payload, plen, rows, n) == 0 &&
            send_all(c, payload, plen) &&
            send_blocks(c, w + b->a, k12) == 0 &&
            send_blocks(c, w + b->m, k12) == 0 &&
            send_blocks(c, lbl, 256) == 0) {
            c->table_bytes += plen;
            rc = 0;
        }
        free(w);
        free(payload);
        wrk_rows_free(&rows);
    } else {
        size_t plen = prep_wrk_payload_size(n);
        uint8_t *payload = malloc(plen ? plen : 1);
        b->storage = malloc((n ? 6 * n : 1) * sizeof(gc_block));
        b->bits = malloc(n ? n : 1);
        b->active = calloc(ct->inputs, sizeof(gc_block));
        b->masked = calloc(ct->inputs, 1);
        if (!payload || !b->storage || !b->bits || !b->active ||
            !b->masked || wrk_rows_alloc(&b->rows, n) ||
            gc_wrk_ctx_init(&b->wrk, seed, n, 64, c->backend)) {
            free(payload);
            goto out;
        }
        memcpy(b->storage, storage, 6 * n * sizeof(gc_block));
        memcpy(b->bits, packed, n);
        memcpy(b->masked + b->cz, czb, 256);
        if (recv_all(c, payload, plen) &&
            prep_wrk_decode(b->rows, n, payload, plen) == 0 &&
            recv_blocks(c, b->active + b->a, k12) == 0 &&
            recv_blocks(c, b->active + b->m, k12) == 0 &&
            recv_blocks(c, b->active + b->cz, 256) == 0)
            rc = 0;
        free(payload);
    }
out:
    free(storage);
    free(packed);
    cmask_free(&m);
    return rc;
}

/* Bits of the shifted bounds of x = pub + mask in [-eta, eta] mod q. */
static void bind_bounds(const uint16_t *pub, size_t n, unsigned eta,
                        uint8_t *lo, uint8_t *hi, uint8_t *wrap)
{
    for (size_t j = 0; j < n; j++) {
        unsigned L = (2 * LAT_Q - eta - pub[j]) % LAT_Q;
        unsigned R = (LAT_Q + eta + 1 - pub[j]) % LAT_Q;
        for (unsigned t = 0; t < 12; t++) {
            lo[12 * j + t] = (uint8_t)((L >> t) & 1U);
            hi[12 * j + t] = (uint8_t)((R >> t) & 1U);
        }
        wrap[j] = (uint8_t)(L > R);
    }
}

/* ------------------------------------------------ arithmetic helpers */

static uint16_t qsub(uint16_t a, uint16_t b)
{
    return (uint16_t)((a + LAT_Q - b) % LAT_Q);
}

/* L_ek applied to every coordinate (value, MAC, key) of n_r shares. */
static int share_reenc(const lat_reenc_key_t *k, const arith_share *in,
                       size_t n_in, arith_share *out, size_t n_out)
{
    uint16_t *x = malloc(n_in * sizeof(uint16_t));
    uint16_t *y = malloc(n_out * sizeof(uint16_t));
    int rc = -1;
    if (!x || !y)
        goto done;
    for (unsigned coord = 0; coord < 13; coord++) {
        for (size_t i = 0; i < n_in; i++)
            x[i] = coord == 0  ? in[i].value
                   : coord < 7 ? in[i].mac.c[coord - 1]
                               : in[i].key.c[coord - 7];
        if (lat_reenc_eval_flat(k, x, y) != 0)
            goto done;
        for (size_t i = 0; i < n_out; i++) {
            if (coord == 0)
                out[i].value = y[i];
            else if (coord < 7)
                out[i].mac.c[coord - 1] = y[i];
            else
                out[i].key.c[coord - 7] = y[i];
        }
    }
    rc = 0;
done:
    free(x);
    free(y);
    return rc;
}

static void share_sub(arith_share *a, const arith_share *b)
{
    a->value = qsub(a->value, b->value);
    for (unsigned t = 0; t < 6; t++) {
        a->mac.c[t] = qsub(a->mac.c[t], b->mac.c[t]);
        a->key.c[t] = qsub(a->key.c[t], b->key.c[t]);
    }
}

/* ------------------------------------------------- conv channel glue */

static int cv_send(void *ctx, const void *p, size_t n)
{
    return tdec_net_send(ctx, p, n) == 0;
}
static int cv_recv(void *ctx, void *p, size_t n)
{
    return tdec_net_recv(ctx, p, n) == 0;
}
static int cv_flush(void *ctx)
{
    (void)ctx;
    return 1;
}

typedef struct {
    tdec_store_t *store;
    uint64_t inst_id;
    int used;
} arith_consume_ctx_t;

static int consume_arith_cb(void *ctx, const uint8_t context[32])
{
    arith_consume_ctx_t *ac = (arith_consume_ctx_t *)ctx;
    if (!ac || ac->used)
        return 0;
    if (ac->store != NULL) {
        if (tdec_store_record_offline_arith(ac->store, ac->inst_id,
                                            context) != TDEC_STORE_OK)
            return 0;
    }
    ac->used = 1;
    return 1;
}

/* ------------------------------------------------------------- driver */

/* ------------------------------------------- share commitment, binding */

typedef struct {
    const env *e;
    void *slots;
    slot_tmp *tmp;
    size_t B, kN;
    /* Arithmetic pads a (of s) and m (of e). */
    const arith_share *pa, *pm;
    /* Boolean pads of z (first 256) and omega (last 256). */
    prep_bit *zc;
    /* Peer's mask shares of the owner's bound wires of the binding
     * circuit (z then omega). */
    const uint8_t *bpeer;
    bind_st *bs;
    tdec_party_key_t *key;
} bind_in;

/* out = lin(x) for every coordinate array of an arithmetic share vector:
 * which = 0 value, 1..6 MAC coordinates, 7..12 key coordinates. */
static void share_coord(const arith_share *x, size_t n, unsigned which,
                        uint16_t *out)
{
    for (size_t i = 0; i < n; i++)
        out[i] = which == 0  ? x[i].value
                 : which < 7 ? x[i].mac.c[which - 1]
                             : x[i].key.c[which - 7];
}

static void share_coord_set(arith_share *x, size_t n, unsigned which,
                            const uint16_t *in)
{
    for (size_t i = 0; i < n; i++) {
        if (which == 0)
            x[i].value = in[i];
        else if (which < 7)
            x[i].mac.c[which - 1] = in[i];
        else
            x[i].key.c[which - 7] = in[i];
    }
}

/* Step 3: commit s (normal domain) by d = s - a, z and omega by
 * derandomising their Boolean pads. On return ss holds this party's
 * committed s share and dsum the public D = d^0 + d^1. */
static int bind_commit(rctx *c, const bind_in *bi, const arith_fe *lam,
                       arith_share *ss, uint16_t *dsum)
{
    const size_t kN = bi->kN;
    tdec_party_key_t *key = bi->key;
    uint16_t *sn = malloc(kN * sizeof(uint16_t));
    uint16_t *dm = malloc(kN * sizeof(uint16_t));
    uint16_t *dp = malloc(kN * sizeof(uint16_t));
    uint8_t xb[512];
    int ok = sn && dm && dp;

    for (size_t p = 0; ok && p < kN / LAT_N; p++) {
        memcpy(sn + p * LAT_N, key->s_hat + p * LAT_N,
               LAT_N * sizeof(uint16_t));
        kp_invntt(sn + p * LAT_N);
    }
    if (ok && c->tamper == TDEC_REAL_TAMPER_BIND_S && c->party == 0)
        sn[5] = (uint16_t)((sn[5] + 1) % LAT_Q);
    for (size_t i = 0; ok && i < kN; i++)
        dm[i] = qsub(sn[i], bi->pa[i].value);
    if (ok)
        ok = c->party == 0
                 ? send_all(c, dm, 2 * kN) && recv_all(c, dp, 2 * kN)
                 : recv_all(c, dp, 2 * kN) && send_all(c, dm, 2 * kN);
    for (size_t i = 0; ok && i < kN; i++)
        ok = dp[i] < LAT_Q;
    for (size_t i = 0; ok && i < kN; i++) {
        ss[i].value = sn[i];
        ss[i].mac = bi->pa[i].mac;
        for (unsigned t = 0; t < TDEC_FE_DEG; t++)
            ss[i].key.c[t] =
                (uint16_t)((bi->pa[i].key.c[t] + LAT_Q -
                            (uint32_t)dp[i] * lam->c[t] % LAT_Q) %
                           LAT_Q);
        dsum[i] = (uint16_t)((dm[i] + dp[i]) % LAT_Q);
    }
    for (size_t i = 0; i < 256; i++) {
        xb[i] = (uint8_t)((key->z_share[i >> 3] >> (i & 7)) & 1U);
        xb[256 + i] =
            (uint8_t)((key->omega_share[i >> 3] >> (i & 7)) & 1U);
    }
    if (c->tamper == TDEC_REAL_TAMPER_BIND_Z &&
        c->party == (key->mode == TDEC_MODE_A ? 1U : 0U))
        xb[17] ^= 1U;
    if (c->tamper == TDEC_REAL_TAMPER_BIND_OMEGA && c->party == 1)
        xb[256 + 200] ^= 1U;
    if (ok) {
        conv_channel io = {&c->net, cv_send, cv_recv, cv_flush};
        for (unsigned d = key->mode == TDEC_MODE_A ? 1 : 0; ok && d < 2;
             d++)
            ok = c->party == d
                     ? conv_commit_bits_send(io, bi->zc, xb, 512)
                     : conv_commit_bits_recv(io, c->delta, bi->zc, 512);
    }
    if (sn)
        OPENSSL_cleanse(sn, kN * sizeof(uint16_t));
    OPENSSL_cleanse(xb, sizeof(xb));
    free(sn);
    free(dm);
    free(dp);
    return ok ? 0 : -1;
}

/* Masked bit of a bound input wire held by its owner: the committed own
 * bit, the own mask share and the peer's mask share opened to the owner.
 */
static uint8_t bound_masked_own(prep_bit commit, prep_bit mask,
                                uint8_t peer_share)
{
    return (uint8_t)((commit.bit ^ mask.bit ^ peer_share) & 1U);
}

/*
 * Step 4, bound inputs (G6): each owner opens its component of
 * [x] XOR [lambda] for every bound wire with MACs under the peer's Delta,
 * the beta_J z wires of every slot first, then z and omega of the binding
 * circuit. Fills the masked bits of all bound wires at both parties and
 * the masked bits of the binding circuit (bmask[1024], in the order of
 * bs->in_mask).
 */
static int bind_bound(rctx *c, const bind_in *bi, uint8_t *bmask)
{
    const size_t B = bi->key->mode == TDEC_MODE_A ? 0 : bi->B,
                 n = B * 256 + 512;
    const unsigned me = c->party;
    prep_bit *x0 = malloc(n * sizeof(prep_bit));
    prep_bit *x1 = malloc(n * sizeof(prep_bit));
    uint8_t *y = malloc(n);
    const prep_bit *im = bi->bs->in_mask;
    const prep_bit zero = {0};
    const prep_bit *zc0 = bi->key->mode == TDEC_MODE_A ? NULL : bi->zc;
    int ok = x0 && x1 && y;

    for (size_t j = 0; ok && j < B; j++)
        for (size_t t = 0; t < 256; t++) {
            x0[256 * j + t] =
                own_view(prep_xor(bi->zc[t], bi->tmp[j].z0[t]), 0, me);
            x1[256 * j + t] =
                own_view(prep_xor(bi->zc[t], bi->tmp[j].z1[t]), 1, me);
        }
    for (size_t t = 0; ok && t < 256; t++) {
        x0[B * 256 + t] =
            own_view(prep_xor(zc0 ? zc0[t] : zero, im[t]), 0, me);
        x0[B * 256 + 256 + t] = own_view(
            prep_xor(zc0 ? zc0[256 + t] : zero, im[512 + t]), 0, me);
        x1[B * 256 + t] =
            own_view(prep_xor(bi->zc[t], im[256 + t]), 1, me);
        x1[B * 256 + 256 + t] =
            own_view(prep_xor(bi->zc[256 + t], im[768 + t]), 1, me);
    }
    if (ok)
        ok = me == 0 ? open_send(c, "bound-0", x0, n,
                                 c->tamper ==
                                     TDEC_REAL_TAMPER_BOUND_OPEN) == 0 &&
                           open_recv(c, "bound-1", x1, n, y) == 0
                     : open_recv(c, "bound-0", x0, n, y) == 0 &&
                           open_send(c, "bound-1", x1, n, 0) == 0;
    /* y holds the peer's opened components; own wires use the committed
     * bit. Wire order of bmask: z_0, z_1, omega_0, omega_1. */
    for (size_t j = 0; ok && j < B; j++) {
        const slot_tmp *tm = &bi->tmp[j];
        for (size_t t = 0; t < 256; t++) {
            const uint8_t *yy = y + 256 * j;
            uint8_t m0, m1;
            if (me == 0) {
                m0 = bound_masked_own(bi->zc[t], tm->z0[t], tm->zpeer[t]);
                m1 = (uint8_t)(yy[t] ^ tm->z1[t].bit);

            } else {
                m0 = (uint8_t)(yy[t] ^ tm->z0[t].bit);
                m1 = bound_masked_own(bi->zc[t], tm->z1[t], tm->zpeer[t]);
            }
            if (slot_party(c) == 0) {
                ((tdec_slot_p0_t *)bi->slots)[j].beta_j_z0_masked[t] = m0;
                ((tdec_slot_p0_t *)bi->slots)[j].beta_j_z1_masked[t] = m1;
            } else {
                ((tdec_slot_p1_t *)bi->slots)[j].beta_j_z0_masked[t] = m0;
                ((tdec_slot_p1_t *)bi->slots)[j].beta_j_z1_masked[t] = m1;
            }
        }
    }
    for (size_t t = 0; ok && t < 256; t++) {
        const uint8_t *yy = y + B * 256;
        if (me == 0) {
            bmask[t] =
                bound_masked_own(zc0 ? zc0[t] : zero, im[t], bi->bpeer[t]);
            bmask[512 + t] =
                bound_masked_own(zc0 ? zc0[256 + t] : zero, im[512 + t],
                                 bi->bpeer[256 + t]);
            bmask[256 + t] = (uint8_t)(yy[t] ^ im[256 + t].bit);
            bmask[768 + t] = (uint8_t)(yy[256 + t] ^ im[768 + t].bit);
        } else {
            bmask[t] = (uint8_t)(yy[t] ^ im[t].bit);
            bmask[512 + t] = (uint8_t)(yy[256 + t] ^ im[512 + t].bit);
            bmask[256 + t] =
                bound_masked_own(bi->zc[t], im[256 + t], bi->bpeer[t]);
            bmask[768 + t] = bound_masked_own(bi->zc[256 + t], im[768 + t],
                                              bi->bpeer[256 + t]);
        }
    }
    free(x0);
    free(x1);
    free(y);
    return ok ? 0 : -1;
}

/* Labels of the beta_J z wires of every slot (sent by the garbler P1). */
static int bind_slot_labels(rctx *c, const bind_in *bi)
{
    if (bi->key->mode == TDEC_MODE_A)
        return 0;
    for (size_t j = 0; j < bi->B; j++) {
        if (slot_party(c) == 0) {
            tdec_slot_p0_t *s = (tdec_slot_p0_t *)bi->slots + j;
            if (recv_blocks(c, s->beta_j_z0_active, 256) ||
                recv_blocks(c, s->beta_j_z1_active, 256))
                return -1;
        } else {
            const tdec_slot_p1_t *s =
                (const tdec_slot_p1_t *)bi->slots + j;
            gc_block lb[512];
            for (size_t i = 0; i < 256; i++) {
                lb[i] =
                    gc_xor(bi->tmp[j].z_zero[i],
                           gc_select(c->delta, s->beta_j_z0_masked[i]));
                lb[256 + i] =
                    gc_xor(bi->tmp[j].z_zero[256 + i],
                           gc_select(c->delta, s->beta_j_z1_masked[i]));
            }
            if (send_blocks(c, lb, 512))
                return -1;
        }
    }
    return 0;
}

/* Step 4, E^i = e^i + m^i with e^0 = t - A s^0 and e^1 = -A s^1 (normal
 * domain), opened coin-free by its owner; Epub = E^0 + E^1. */
static int bind_open_e(rctx *c, const bind_in *bi, const kp_key *kk,
                       const arith_fe *lam, const arith_share *ss,
                       uint16_t *epub)
{
    const size_t kN = bi->kN;
    arith_share *es = calloc(kN, sizeof(arith_share));
    uint16_t *in = malloc(kN * sizeof(uint16_t));
    uint16_t *outv = malloc(kN * sizeof(uint16_t));
    uint16_t *e0 = malloc(kN * sizeof(uint16_t));
    uint16_t *e1 = malloc(kN * sizeof(uint16_t));
    const uint16_t *t = &kk->t[0][0];
    int ok = es && in && outv && e0 && e1;

    for (unsigned w = 0; ok && w < 13; w++) {
        share_coord(ss, kN, w, in);
        kp_lin_e(kk, in, outv);
        share_coord_set(es, kN, w, outv);
    }
    for (size_t i = 0; ok && i < kN; i++) {
        if (c->party == 0)
            es[i].value = (uint16_t)((es[i].value + t[i]) % LAT_Q);
        else
            for (unsigned u = 0; u < TDEC_FE_DEG; u++)
                es[i].key.c[u] =
                    (uint16_t)((es[i].key.c[u] + LAT_Q -
                                (uint32_t)t[i] * lam->c[u] % LAT_Q) %
                               LAT_Q);
        es[i].value = (uint16_t)((es[i].value + bi->pm[i].value) % LAT_Q);
        for (unsigned u = 0; u < TDEC_FE_DEG; u++) {
            es[i].mac.c[u] =
                (uint16_t)((es[i].mac.c[u] + bi->pm[i].mac.c[u]) % LAT_Q);
            es[i].key.c[u] =
                (uint16_t)((es[i].key.c[u] + bi->pm[i].key.c[u]) % LAT_Q);
        }
    }
    if (ok && c->tamper == TDEC_REAL_TAMPER_E_OPEN && c->party == 0)
        es[3].value = (uint16_t)((es[3].value + 1) % LAT_Q);
    if (ok)
        ok = arith_open_owned(c->as, LABEL_E, 0, es, kN, e0) == ARITH_OK &&
             arith_open_owned(c->as, LABEL_E + 1, 1, es, kN, e1) ==
                 ARITH_OK;
    for (size_t i = 0; ok && i < kN; i++)
        epub[i] = (uint16_t)((e0[i] + e1[i]) % LAT_Q);
    if (es)
        OPENSSL_cleanse(es, kN * sizeof(arith_share));
    free(es);
    free(in);
    free(outv);
    free(e0);
    free(e1);
    return ok ? 0 : -1;
}

/* Step 4, evaluation of the binding circuit by P0 under per-gate checks,
 * after P1 sent the labels of the bounds and of the bound inputs. On
 * success P0 holds the output label and masked bit. */
static int bind_eval(rctx *c, const bind_in *bi, const uint16_t *dsum,
                     const uint16_t *epub, const uint8_t *bmask,
                     gc_block *out_lbl, uint8_t *out_bit)
{
    bind_st *bs = bi->bs;
    const gc_circuit *ct = &bs->lc.circuit;
    const size_t kN = bi->kN, n = ct->ands, npub = 2 * (25 * kN);
    const unsigned eta = bi->e->circs->params.eta1;
    uint8_t *pub = malloc(npub);
    uint16_t *neg = malloc(kN * sizeof(uint16_t));
    gc_block *lb = malloc((npub + 1024) * sizeof(gc_block));
    const uint32_t gs[6] = {bs->s_l, bs->s_r, bs->s_w,
                            bs->e_l, bs->e_r, bs->e_w};
    const size_t gl[6] = {12 * kN, 12 * kN, kN, 12 * kN, 12 * kN, kN};
    const uint32_t gb[4] = {bs->z0, bs->z1, bs->w0, bs->w1};
    int ok = pub && neg && lb;
    size_t pos;

    if (ok) {
        uint8_t *p = pub;
        for (size_t i = 0; i < kN; i++)
            neg[i] = (uint16_t)((LAT_Q - epub[i]) % LAT_Q);
        /* s = D + a; e = Epub - m, tested as -e = m - Epub. */
        bind_bounds(dsum, kN, eta, p, p + 12 * kN, p + 24 * kN);
        p += 25 * kN;
        bind_bounds(neg, kN, eta, p, p + 12 * kN, p + 24 * kN);
    }
    if (ok && c->party == 1) {
        pos = 0;
        for (unsigned g = 0; g < 6; g++)
            for (size_t i = 0; i < gl[g]; i++, pos++)
                lb[pos] = gc_xor(bs->zero[gs[g] + i],
                                 gc_select(c->delta, pub[pos]));
        for (unsigned g = 0; g < 4; g++)
            for (size_t i = 0; i < 256; i++)
                lb[pos++] =
                    gc_xor(bs->zero[gb[g] + i],
                           gc_select(c->delta, bmask[256 * g + i]));
        ok = send_blocks(c, lb, npub + 1024) == 0;
    } else if (ok) {
        gc_block *wires = calloc(ct->wires, sizeof(gc_block));
        uint8_t *wm = calloc(ct->wires, 1);
        size_t bad = SIZE_MAX;
        ok = wires && wm && recv_blocks(c, lb, npub + 1024) == 0;
        if (ok) {
            memcpy(wires, bs->active, ct->inputs * sizeof(gc_block));
            memcpy(wm, bs->masked, ct->inputs);
            pos = 0;
            for (unsigned g = 0; g < 6; g++)
                for (size_t i = 0; i < gl[g]; i++, pos++) {
                    wires[gs[g] + i] = lb[pos];
                    wm[gs[g] + i] = pub[pos];
                }
            for (unsigned g = 0; g < 4; g++)
                for (size_t i = 0; i < 256; i++) {
                    wires[gb[g] + i] = lb[pos++];
                    wm[gb[g] + i] = bmask[256 * g + i];
                }
            c->stage = TDEC_REAL_STAGE_BIND_EVAL;
            gc_material mm = {bs->storage, bs->storage + n,
                              bs->storage + 2 * n};
            gc_wrk_auth au = {{bs->storage + 3 * n, bs->storage + 4 * n,
                               bs->storage + 5 * n},
                              bs->bits};
            ok = tdec_wrk_circuit_evaluate(&bs->wrk, c->delta, ct, mm, au,
                                           bs->rows, wires, wm, &bad) == 0;
            if (ok) {
                *out_lbl = wires[ct->wires - 1];
                *out_bit = wm[ct->wires - 1] & 1U;
            }
        }
        free(wires);
        free(wm);
    }
    free(pub);
    free(neg);
    free(lb);
    return ok ? 0 : -1;
}

/*
 * Step 4, opening of b_bind: the evaluator P0 announces its masked output
 * bit with a hash of its output label and opens its mask share; the
 * garbler P1 checks the label and opens its share after. *b is the opened
 * bit.
 */
static int bind_open_b(rctx *c, const bind_in *bi, gc_block lbl,
                       uint8_t bit, unsigned *b)
{
    bind_st *bs = bi->bs;
    uint8_t msg[33], h[32], l0, l1;
    if (c->party == 0) {
        uint8_t sent = bit;
        if (c->tamper == TDEC_REAL_TAMPER_BIND_LABEL)
            sent ^= 1U;
        msg[0] = sent;
        if (sha3("bind-out", c->inst, 0, &lbl, sizeof(lbl), msg + 1) !=
                0 ||
            !send_all(c, msg, 33) ||
            open_send(c, "bind-mask-0", &bs->out_mask, 1, 0) != 0 ||
            open_recv(c, "bind-mask-1", &bs->out_mask, 1, &l1) != 0)
            return -1;
        *b = (unsigned)(bit ^ bs->out_mask.bit ^ l1) & 1U;
        return 0;
    }
    if (!recv_all(c, msg, 33) || msg[0] > 1)
        return -1;
    lbl = gc_xor(bs->out_zero, gc_select(c->delta, msg[0]));
    if (sha3("bind-out", c->inst, 0, &lbl, sizeof(lbl), h) != 0 ||
        !ct_eq(h, msg + 1, 32) ||
        open_recv(c, "bind-mask-0", &bs->out_mask, 1, &l0) != 0 ||
        open_send(c, "bind-mask-1", &bs->out_mask, 1, 0) != 0)
        return -1;
    *b = (unsigned)(msg[0] ^ l0 ^ bs->out_mask.bit) & 1U;
    return 0;
}

/* Steps 3 and 4. The authenticated key share is installed only after
 * b_bind = 1. */
static int bind_run(rctx *c, const bind_in *bi)
{
    const size_t kN = bi->kN;
    tdec_party_key_t *key = bi->key;
    arith_fe lam;
    kp_key *kk = malloc(sizeof(kp_key));
    arith_share *ss = calloc(kN, sizeof(arith_share));
    uint16_t *dsum = malloc(kN * sizeof(uint16_t));
    uint16_t *epub = malloc(kN * sizeof(uint16_t));
    uint16_t *coords = malloc(kN * sizeof(uint16_t));
    uint8_t bmask[1024], obit = 0;
    gc_block olbl;
    unsigned b = 0;
    int rc = -1;

    memset(&olbl, 0, sizeof(olbl));
    if (!kk || !ss || !dsum || !epub || !coords ||
        arith_global_key(c->as, &lam) != ARITH_OK ||
        key->ek_bytes != 384 * kN / LAT_N + 32 ||
        kp_init(kk, (unsigned)(kN / LAT_N), key->ek) != 0)
        goto out;
    c->stage = TDEC_REAL_STAGE_SHARES;
    if (bind_commit(c, bi, &lam, ss, dsum))
        goto out;
    c->stage = TDEC_REAL_STAGE_BOUND;
    if (bind_bound(c, bi, bmask) || bind_slot_labels(c, bi))
        goto out;
    c->stage = TDEC_REAL_STAGE_E;
    if (bind_open_e(c, bi, kk, &lam, ss, epub))
        goto out;
    /* The garbler side fails here only on a transport error. */
    c->stage = TDEC_REAL_STAGE_BIND_EVAL;
    if (bind_eval(c, bi, dsum, epub, bmask, &olbl, &obit))
        goto out;
    c->stage = TDEC_REAL_STAGE_BIND_OPEN;
    if (bind_open_b(c, bi, olbl, obit, &b))
        goto out;
    if (b != 1) {
        c->stage = TDEC_REAL_STAGE_BIND_FALSE;
        goto out;
    }

    /* Online form of the committed s share: NTT of every coordinate. */
    for (unsigned t = 0; t < TDEC_FE_DEG; t++) {
        key->lambda[t] = lam.c[t];
        share_coord(ss, kN, 1 + t, coords);
        for (size_t p = 0; p < kN / LAT_N; p++)
            kp_ntt(coords + p * LAT_N);
        if (lat_sk_share_init_ntt(&key->s_mac[t], key->ps, coords) != 0)
            goto out;
        share_coord(ss, kN, 7 + t, coords);
        for (size_t p = 0; p < kN / LAT_N; p++)
            kp_ntt(coords + p * LAT_N);
        if (lat_sk_share_init_ntt(&key->s_key[t], key->ps, coords) != 0)
            goto out;
    }
    key->auth = 1;
    c->stage = TDEC_REAL_STAGE_NONE;
    rc = 0;
out:
    OPENSSL_cleanse(&lam, sizeof(lam));
    if (ss)
        OPENSSL_cleanse(ss, kN * sizeof(arith_share));
    OPENSSL_cleanse(bmask, sizeof(bmask));
    free(kk);
    free(ss);
    free(dsum);
    free(epub);
    free(coords);
    return rc;
}

int tdec_real_offline(const tdec_real_options_t *o,
                      const tdec_online_circuits_t *circs,
                      tdec_party_exec_ctx_t *exec, tdec_party_key_t *key,
                      void *slots, tdec_real_stats_t *st)
{
    rctx c;
    env e;
    tdec_real_stats_t local;
    const lat_params_t *pp;
    size_t B, per_slot, n_conv, n_arith, kN, fresh_n, masks, triples;
    size_t A_and, J_and, T_and, Bi_and, ia, im, cursor;
    size_t total_stars = 0, total_scalars = 0;
    uint16_t *values = NULL;
    bind_st bs;
    circuit_stars_t sp_alpha, sp_bj, sp_bt, sp_bind;
    prep_bit zc[512];
    uint8_t bpeer[512];
    uint8_t *xbits = NULL;
    prep_bit *vbits = NULL, *own0 = NULL, *own1 = NULL, *sums = NULL;
    arith_share *shares = NULL;
    slot_tmp *tmp = NULL;
    conv_params cp;
    mark m0, m;
    int rc = -1;
    int store_started = 0;

    if (!o || !circs || !exec || !key || !slots || o->party > 1 ||
        o->slots == 0 || o->slots > UINT32_MAX || key->party != o->party ||
        key->ps != circs->ps || key->mode != circs->mode)
        return -1;
    if (circs->mode == TDEC_MODE_A && o->party == 0)
        for (size_t i = 0; i < 32; i++)
            if (key->z_share[i] || key->omega_share[i])
                return -1;
    if (!st)
        st = &local;
    memset(st, 0, sizeof(*st));
    memset(&c, 0, sizeof(c));
    memset(&bs, 0, sizeof(bs));
    memset(&sp_alpha, 0, sizeof(sp_alpha));
    memset(&sp_bj, 0, sizeof(sp_bj));
    memset(&sp_bt, 0, sizeof(sp_bt));
    memset(&sp_bind, 0, sizeof(sp_bind));
    c.party = o->party;
    c.reversed = circs->requester == TDEC_REQUESTER_P1;
    c.backend = o->backend;
    c.tamper = o->tamper;
    c.stats = st;
    c.inst = o->inst_id;

    if (o->store != NULL && tdec_store_party(o->store) != o->party) {
        st->fail_stage = TDEC_REAL_STAGE_STORE;
        return -1;
    }

    pp = &circs->params;
    B = o->slots;
    kN = (size_t)pp->k * LAT_N;
    e.circs = circs;
    e.exec = exec;
    e.key = key;
    e.n_r = pp->reenc_in_polys * LAT_N;
    e.n_tot = kN + LAT_N;
    e.yhat_bits = e.n_r * QBITS;
    e.rhop_bits = e.n_tot * QBITS;
    e.c_bits = pp->ct_bytes * 8;
    per_slot = LAT_N + e.n_r + e.n_tot;
    /* Arithmetic values: B slots, then the pads a (of s) and m (of e),
     * then the conversion masks. */
    ia = B * per_slot;
    im = ia + kN;
    n_conv = im + kN;
    n_arith = n_conv + CONV_T;
    A_and = circs->alpha.circuit.ands;
    J_and = circs->mode == TDEC_MODE_A ? 0 : circs->beta_j.circuit.ands;
    T_and = circs->beta_tail.circuit.ands;
    if (bind_load(&bs, circs->ps, o->circuit_dir, kN) != 0) {
        bind_free(&bs);
        return -1;
    }
    Bi_and = bs.lc.circuit.ands;
    st->bind_ands = Bi_and;

    /* Deterministic public star pairing over all circuits of the instance.
     * Inputs left at public zero match
     * build_alpha/beta_j/beta_tail/binding.
     */
    {
        int pok = 1;
        {
            const gc_circuit *ca = &circs->alpha.circuit;
            uint8_t *z = malloc(ca->inputs ? ca->inputs : 1);
            if (!z)
                pok = 0;
            else {
                memset(z, 1, ca->inputs);
                memset(z + circs->a_rho, 0, LAT_N * QBITS);
                memset(z + circs->a_r, 0, e.yhat_bits);
                if (circuit_stars_build(ca, z, &sp_alpha))
                    pok = 0;
                free(z);
            }
        }
        if (pok && circs->mode == TDEC_MODE_E) {
            const gc_circuit *cj = &circs->beta_j.circuit;
            uint8_t *z = malloc(cj->inputs ? cj->inputs : 1);
            if (!z)
                pok = 0;
            else {
                memset(z, 1, cj->inputs);
                memset(z + circs->bj_z0, 0, 256);
                memset(z + circs->bj_z1, 0, 256);
                if (circuit_stars_build(cj, z, &sp_bj))
                    pok = 0;
                free(z);
            }
        }
        if (pok) {
            const gc_circuit *ct = &circs->beta_tail.circuit;
            uint8_t *z = malloc(ct->inputs ? ct->inputs : 1);
            if (!z)
                pok = 0;
            else {
                memset(z, 1, ct->inputs);
                memset(z + circs->bt_rhop, 0, e.rhop_bits);
                memset(z + circs->bt_kbar, 0, 256);
                memset(z + circs->bt_kprime, 0, 256);
                if (!circs->requester) {
                    memset(z + circs->bt_kr0, 0, 128);
                    memset(z + circs->bt_kpr0, 0, 128);
                    memset(z + circs->bt_kr1, 0, 128);
                    memset(z + circs->bt_kpr1, 0, 128);
                }
                if (circuit_stars_build(ct, z, &sp_bt))
                    pok = 0;
                free(z);
            }
        }
        if (pok) {
            const gc_circuit *bi = &bs.lc.circuit;
            uint8_t *z = malloc(bi->inputs ? bi->inputs : 1);
            if (!z)
                pok = 0;
            else {
                memset(z, 1, bi->inputs);
                memset(z + bs.a, 0, 12 * kN);
                memset(z + bs.m, 0, 12 * kN);
                memset(z + bs.z0, 0, 256);
                memset(z + bs.z1, 0, 256);
                memset(z + bs.w0, 0, 256);
                memset(z + bs.w1, 0, 256);
                if (circuit_stars_build(bi, z, &sp_bind))
                    pok = 0;
                free(z);
            }
        }
        if (!pok) {
            circuit_stars_free(&sp_alpha);
            circuit_stars_free(&sp_bj);
            circuit_stars_free(&sp_bt);
            circuit_stars_free(&sp_bind);
            bind_free(&bs);
            return -1;
        }
        e.alpha_stars = &sp_alpha;
        e.bj_stars = &sp_bj;
        e.bt_stars = &sp_bt;
    }

    memset(&cp, 0, sizeof(cp));
    cp.n = n_conv;
    cp.m = CONV_M;
    cp.t = CONV_T;
    if (!conv_params_valid(&cp)) {
        circuit_stars_free(&sp_alpha);
        circuit_stars_free(&sp_bj);
        circuit_stars_free(&sp_bt);
        circuit_stars_free(&sp_bind);
        bind_free(&bs);
        return -1;
    }
    if (o->store != NULL) {
        c.stage = TDEC_REAL_STAGE_STORE;
        if (tdec_store_begin_instance(o->store, o->inst_id, (uint32_t)B) !=
            TDEC_STORE_OK) {
            st->fail_stage = TDEC_REAL_STAGE_STORE;
            circuit_stars_free(&sp_alpha);
            circuit_stars_free(&sp_bj);
            circuit_stars_free(&sp_bt);
            circuit_stars_free(&sp_bind);
            bind_free(&bs);
            return -1;
        }
        store_started = 1;
    }
    fresh_n = (size_t)conv_fresh_bound(&cp);
    masks = QBITS * (n_conv + CONV_T) + fresh_n +
            B * (A_and + J_and +
                 (circs->mode == TDEC_MODE_A ? circs->zk_fresh_count + 256
                                             : 512) +
                 T_and + (circs->requester ? 0 : 512)) +
            1024 + Bi_and + 512;
    triples = n_conv * ADD_ANDS + B * (A_and + J_and + T_and) + Bi_and;
    total_stars = 6 * n_conv +
                  B * (sp_alpha.n_stars + sp_bj.n_stars + sp_bt.n_stars) +
                  sp_bind.n_stars;
    total_scalars =
        24 * n_conv +
        B * (sp_alpha.n_scalars + sp_bj.n_scalars + sp_bt.n_scalars) +
        sp_bind.n_scalars;
    if (2 * total_stars + total_scalars != triples)
        abort();
    st->masks = masks;
    st->triples = triples;
    st->stars = total_stars;
    st->adder_ands = ADD_ANDS;
    st->conv_values = n_conv;
    st->conv_fresh = fresh_n;

    for (size_t j = 0; j < B; j++) {
        if (slot_party(&c) == 0) {
            tdec_slot_p0_t *s = (tdec_slot_p0_t *)slots + j;
            memset(s, 0, sizeof(*s));
            s->ps = circs->ps;
            s->inst_id = o->inst_id;
            s->slot_id = (uint32_t)j;
            s->real = 1;
            s->mode = circs->mode;
            s->requester = circs->requester;
        } else {
            tdec_slot_p1_t *s = (tdec_slot_p1_t *)slots + j;
            memset(s, 0, sizeof(*s));
            s->ps = circs->ps;
            s->inst_id = o->inst_id;
            s->slot_id = (uint32_t)j;
            s->real = 1;
            s->mode = circs->mode;
            s->requester = circs->requester;
        }
    }

    if (circs->mode == TDEC_MODE_A && c.party == 0) {
        tdec_rejection_seeds *history = tdec_rejection_seeds_new(B);
        if (!history) {
            if (store_started && o->store != NULL)
                (void)tdec_store_abort_instance(o->store, o->inst_id);
            circuit_stars_free(&sp_alpha);
            circuit_stars_free(&sp_bj);
            circuit_stars_free(&sp_bt);
            circuit_stars_free(&sp_bind);
            bind_free(&bs);
            return -1;
        }
        for (size_t j = 0; j < B; j++) {
            if (slot_party(&c) == 0)
                ((tdec_slot_p0_t *)slots)[j].zk_seeds = history;
            else
                ((tdec_slot_p1_t *)slots)[j].zk_seeds = history;
        }
    }

    /* Step 1: authenticated bits and triples under both global keys. */
    m0 = mark_now(&c);
    m = m0;
    c.stage = TDEC_REAL_STAGE_PREP;
    {
        prep_options po;
        int plan_mismatch = 0;
        memset(&po, 0, sizeof(po));
        po.party = o->party;
        po.workers = o->workers ? o->workers : 4;
        po.port = o->port;
        po.peer_ipv4 = o->peer_ipv4;
        po.masks = masks;
        po.triples = total_scalars;
        po.stars = total_stars;
        po.force_stars = o->prep_force_stars;
        po.mode = PREP_BANK;
        po.batch = o->prep_batch;
        po.plan_tag = (uint32_t)circs->mode;
        po.plan_mismatch = &plan_mismatch;
        double t0 = now_s();
        c.ps = prep_create(&po);
        if (!c.ps) {
            if (plan_mismatch)
                c.stage = TDEC_REAL_STAGE_MODE;
            goto out;
        }
        prep_stats ps;
        prep_get_stats(c.ps, &ps);
        st->prep.sent = ps.sent;
        st->prep.received = ps.received;
        st->prep.seconds = now_s() - t0;
        st->prep_setup.sent = ps.setup.sent;
        st->prep_setup.received = ps.setup.received;
        st->prep_setup.seconds = ps.setup.seconds;
        st->prep_bank_width = ps.batch;
        st->prep_star_bank_width = ps.star_batch;
        c.delta = prep_delta(c.ps);
        {
            struct rusage ru;
            if (getrusage(RUSAGE_SELF, &ru) == 0)
                st->rss_prep_kb = ru.ru_maxrss;
        }
        for (size_t j = 0; j < B; j++) {
            if (slot_party(&c) == 0)
                ((tdec_slot_p0_t *)slots)[j].delta0 = c.delta;
            else
                ((tdec_slot_p1_t *)slots)[j].delta1 = c.delta;
        }
    }
    c.an = arith_net_connect(o->party, o->peer_ipv4, (int)o->port + 3);
    if (!c.an)
        goto out;
    if (o->party == 0
            ? tdec_net_tcp_server(&c.net, "0.0.0.0",
                                  (uint16_t)(o->port + 4), 0) != 0
            : tdec_net_tcp_connect(&c.net, o->peer_ipv4,
                                   (uint16_t)(o->port + 4), 1, 20000) != 0)
        goto out;
    c.net_open = 1;
    cursor = 0;

    /* Step 2a: arithmetic masks with their bits (single-owner shares of
     * prep masks set to the value bits by derandomisation), committed in
     * both forms. */
    m = mark_now(&c);
    c.stage = TDEC_REAL_STAGE_COMMIT;
    values = malloc(n_arith * sizeof(uint16_t));
    xbits = malloc(QBITS * (n_conv + CONV_T));
    vbits = malloc(QBITS * (n_conv + CONV_T) * sizeof(prep_bit));
    shares = malloc(n_arith * sizeof(arith_share));
    if (!values || !xbits || !vbits || !shares || rand_q(values, n_arith))
        goto out;
    memcpy(vbits, prep_masks(c.ps),
           QBITS * (n_conv + CONV_T) * sizeof(prep_bit));
    cursor += QBITS * (n_conv + CONV_T);
    for (size_t v = 0; v < n_conv + CONV_T; v++) {
        unsigned x = values[v];
        if (c.tamper == TDEC_REAL_TAMPER_CONV_BIT && o->party == 0 &&
            v == 1)
            x = (x + 1) & 4095U;
        for (unsigned b = 0; b < QBITS; b++)
            xbits[QBITS * v + b] = (uint8_t)((x >> b) & 1U);
    }
    {
        conv_channel io = {&c.net, cv_send, cv_recv, cv_flush};
        for (unsigned d = 0; d < 2; d++) {
            int ok =
                o->party == d
                    ? conv_commit_bits_send(io, vbits, xbits,
                                            QBITS * (n_conv + CONV_T))
                    : conv_commit_bits_recv(io, c.delta, vbits,
                                            QBITS * (n_conv + CONV_T));
            if (!ok)
                goto out;
        }
    }
    {
        arith_options ao;
        arith_consume_ctx_t ac;
        memset(&ao, 0, sizeof(ao));
        ao.party = o->party;
        ao.count = n_arith;
        for (unsigned i = 0; i < 8; i++)
            ao.instance[i] = (uint8_t)(o->inst_id >> (8 * i));
        ao.instance[8] = 0xa1;
        ac.store = o->store;
        ac.inst_id = o->inst_id;
        ac.used = 0;
        ao.consume = consume_arith_cb;
        ao.consume_ctx = &ac;
        c.as = arith_create(&ao, arith_net_channel(c.an));
        if (!c.as || arith_commit(c.as, values, shares) != ARITH_OK)
            goto out;
    }
    phase_add(&c, m, &st->commit);

    /* Step 2b: conversion proofs, one per direction for every value. */
    m = mark_now(&c);
    c.stage = TDEC_REAL_STAGE_CONV;
    {
        conv_channel io = {&c.net, cv_send, cv_recv, cv_flush};
        /* Both proofs draw on one array of fresh masks: the proof of P_d
         * uses only P_d's share of each mask, under the other party's
         * key, and the two shares of a mask are independent and used
         * nowhere else. */
        const prep_bit *fresh = prep_masks(c.ps) + cursor;
        cursor += fresh_n;
        for (unsigned d = 0; d < 2; d++) {
            conv_stats cs;
            cp.prover = d;
            cp.label = LABEL_CONV + d;
            memset(cp.context, 0, sizeof(cp.context));
            for (unsigned i = 0; i < 8; i++)
                cp.context[i] = (uint8_t)(o->inst_id >> (8 * i));
            cp.context[8] = 0xc0;
            int ok = o->party == d
                         ? conv_prove(&cp, io, c.as, vbits, shares, fresh,
                                      fresh_n, &cs)
                         : conv_verify(&cp, io, c.as, c.delta, vbits,
                                       shares, fresh, fresh_n, &cs);
            if (!ok)
                goto out;
        }
    }
    phase_add(&c, m, &st->conv);

    /* Step 2c: rho = rho^0 + rho^1, r, rho', a, m mod q on triples. */
    m = mark_now(&c);
    c.stage = TDEC_REAL_STAGE_ADD;
    own0 = malloc(QBITS * n_conv * sizeof(prep_bit));
    own1 = malloc(QBITS * n_conv * sizeof(prep_bit));
    sums = malloc(QBITS * n_conv * sizeof(prep_bit));
    if (!own0 || !own1 || !sums)
        goto out;
    for (size_t i = 0; i < QBITS * n_conv; i++) {
        own0[i] = own_view(vbits[i], 0, o->party);
        own1[i] = own_view(vbits[i], 1, o->party);
    }
    if (share_add(&c, n_conv, own0, own1, sums))
        goto out;
    free(own0);
    free(own1);
    own0 = own1 = NULL;
    phase_add(&c, m, &st->add);

    /* Step 2d: masks, products and garbled tables of every slot and of
     * the binding circuit. */
    m = mark_now(&c);
    c.stage = TDEC_REAL_STAGE_GARBLE;
    tmp = calloc(B, sizeof(slot_tmp));
    if (!tmp)
        goto out;
    for (size_t j = 0; j < B; j++) {
        void *sp = slot_party(&c) == 0
                       ? (void *)((tdec_slot_p0_t *)slots + j)
                       : (void *)((tdec_slot_p1_t *)slots + j);
        const prep_bit *base = sums + QBITS * j * per_slot;
        const prep_bit *pm = prep_masks(c.ps);
        size_t fa = cursor, fj = fa + A_and,
               fz =
                   fj + (circs->mode == TDEC_MODE_A ? circs->zk_fresh_count
                                                    : J_and),
               ft = fz + (circs->mode == TDEC_MODE_A ? 256 : 512),
               fk = ft + T_and;
        cursor = fk + (circs->requester ? 0 : 512);
        if (circs->mode == TDEC_MODE_A) {
            prep_bit **fresh_out = slot_party(&c) == 0
                                       ? &((tdec_slot_p0_t *)sp)->zk_fresh
                                       : &((tdec_slot_p1_t *)sp)->zk_fresh;
            if (slot_party(&c) == 0)
                ((tdec_slot_p0_t *)sp)->zk_fresh_count =
                    circs->zk_fresh_count;
            else
                ((tdec_slot_p1_t *)sp)->zk_fresh_count =
                    circs->zk_fresh_count;
            *fresh_out = malloc(circs->zk_fresh_count * sizeof(prep_bit));
            if (!*fresh_out)
                goto out;
            for (size_t i = 0; i < circs->zk_fresh_count; i++)
                (*fresh_out)[i] = own_view(pm[fj + i], 1, c.party);
            memcpy(tmp[j].kbar, pm + fz, 256 * sizeof(prep_bit));
            if (slot_party(&c) == 1 && rand_blocks(tmp[j].kbar_zero, 256))
                goto out;
            if (slot_party(&c) == 0) {
                tdec_slot_p0_t *s = sp;
                memcpy(s->kbar_mask, tmp[j].kbar, sizeof(s->kbar_mask));
                if (c.party == 0)
                    for (size_t i = 0; i < 256; i++)
                        s->kbar_mask0[i] = tmp[j].kbar[i].bit;
            } else {
                tdec_slot_p1_t *s = sp;
                memcpy(s->kbar_mask, tmp[j].kbar, sizeof(s->kbar_mask));
                if (c.party == 0)
                    for (size_t i = 0; i < 256; i++)
                        s->kbar_mask0[i] = tmp[j].kbar[i].bit;
                memcpy(s->beta_tail_kbar_zero, tmp[j].kbar_zero,
                       sizeof(s->beta_tail_kbar_zero));
            }
        }
        if (build_alpha(&c, &e, j, base, base + QBITS * LAT_N, pm + fa,
                        &tmp[j], sp) ||
            (circs->mode == TDEC_MODE_E &&
             build_beta_j(&c, &e, j, pm + fj, pm + fz, &tmp[j], sp)) ||
            build_beta_tail(&c, &e, j, base + QBITS * (LAT_N + e.n_r),
                            pm + ft, pm + fk, &tmp[j], sp))
            goto out;
    }
    {
        const prep_bit *pm = prep_masks(c.ps);
        size_t fin = cursor, fand = fin + 1024;
        cursor = fand + Bi_and;
        if (build_binding(&c, &bs, sums + QBITS * ia, sums + QBITS * im,
                          pm + fin, pm + fand, 8 * (uint64_t)B + 1,
                          key->c_z, &sp_bind))
            goto out;
        /* Pads of the Boolean share commitments of z and omega (step 3);
         * each mask carries one pad per owner. */
        memcpy(zc, pm + cursor, sizeof(zc));
        cursor += 512;
    }
    if (cursor != masks)
        goto out;
    phase_add(&c, m, &st->garble);
    {
        /* Triple banks run inside steps 2c and 2d, as products consume
         * them; all of them have finished here. */
        prep_stats ps;
        prep_get_stats(c.ps, &ps);
        st->prep_triples.sent = ps.triple_protocol.sent;
        st->prep_triples.received = ps.triple_protocol.received;
        st->prep_triples.seconds = ps.triple_protocol.seconds;
        st->prep_banks = ps.batches;
        st->prep_combine = ps.combine;
        st->prep_star_banks = ps.star_batches;
        st->prep_star_bank_width = ps.star_batch;
        st->prep_star_combine = ps.star_combine;
    }

    /* Step 2e: openings. phi_j = L(r_j) - rho'_j with arithmetic MACs. */
    m = mark_now(&c);
    c.stage = TDEC_REAL_STAGE_OPEN;
    for (size_t j = 0; j < B; j++) {
        arith_share *ph = malloc(e.n_tot * sizeof(arith_share));
        uint16_t *phi = NULL;
        size_t base = j * per_slot;
        int ok;
        if (!ph)
            goto out;
        if (share_reenc(&key->reenc_key, shares + base + LAT_N, e.n_r, ph,
                        e.n_tot)) {
            free(ph);
            goto out;
        }
        for (size_t i = 0; i < e.n_tot; i++)
            share_sub(&ph[i], &shares[base + LAT_N + e.n_r + i]);
        if (c.tamper == TDEC_REAL_TAMPER_PHI && o->party == 0 && j == 0)
            ph[3].value = (uint16_t)((ph[3].value + 1) % LAT_Q);
        phi = slot_party(&c) == 0 ? ((tdec_slot_p0_t *)slots)[j].phi
                                  : ((tdec_slot_p1_t *)slots)[j].phi;
        ok = arith_open(c.as, LABEL_PHI + j, ph, e.n_tot, phi) == ARITH_OK;
        free(ph);
        if (!ok)
            goto out;
        /* MAC material of the w-mask rho for the online delta openings. */
        for (size_t x = 0; x < LAT_N; x++)
            for (unsigned t = 0; t < 6; t++) {
                uint16_t mc = shares[base + x].mac.c[t];
                uint16_t kc = shares[base + x].key.c[t];
                if (slot_party(&c) == 0) {
                    ((tdec_slot_p0_t *)slots)[j].rho_mac[t][x] = mc;
                    ((tdec_slot_p0_t *)slots)[j].rho_key[t][x] = kc;
                    ((tdec_slot_p0_t *)slots)[j].mu0[x] = values[base + x];
                } else {
                    ((tdec_slot_p1_t *)slots)[j].rho_mac[t][x] = mc;
                    ((tdec_slot_p1_t *)slots)[j].rho_key[t][x] = kc;
                    ((tdec_slot_p1_t *)slots)[j].mu1[x] = values[base + x];
                }
            }
    }

    /* Circuit outputs are opened towards alpha's evaluator. Bound inputs
     * retain their physical owners when the garbling directions swap. */
    for (size_t j = 0; j < B; j++) {
        c.open_domain = j + 1;
        uint8_t *peer = malloc(e.yhat_bits);
        tdec_slot_p0_t *s0 =
            slot_party(&c) == 0 ? (tdec_slot_p0_t *)slots + j : NULL;
        tdec_slot_p1_t *s1 =
            slot_party(&c) == 1 ? (tdec_slot_p1_t *)slots + j : NULL;
        int ok = peer != NULL;
        if (ok && s0)
            ok = open_send(&c, "open-yhat", tmp[j].yhat_mask, e.yhat_bits,
                           c.tamper == TDEC_REAL_TAMPER_YHAT_MASK) == 0;
        else if (ok) {
            ok = open_recv(&c, "open-yhat", tmp[j].yhat_mask, e.yhat_bits,
                           peer) == 0;
            if (ok)
                memcpy(s1->alpha_yhat_mask_p0, peer, e.yhat_bits);
        }
        if (circs->mode == TDEC_MODE_A) {
            uint8_t *p1_kbar_mask0 = s0 ? s0->kbar_mask0 : s1->kbar_mask0;
            if (c.party == 0)
                ok = ok && open_send(&c, "open-kbar0", tmp[j].kbar, 256,
                                     c.tamper ==
                                         TDEC_REAL_TAMPER_INPUT_MASK) == 0;
            else
                ok = ok && open_recv(&c, "open-kbar0", tmp[j].kbar, 256,
                                     p1_kbar_mask0) == 0;
        }
        for (unsigned owner = 0;
             circs->mode == TDEC_MODE_E && ok && owner < 2; owner++) {
            const prep_bit *zmask = owner == 0 ? tmp[j].z0 : tmp[j].z1;
            if (c.party == owner)
                ok = open_recv(&c, owner ? "open-z1" : "open-z0", zmask,
                               256, tmp[j].zpeer) == 0;
            else
                ok = open_send(
                         &c, owner ? "open-z1" : "open-z0", zmask, 256,
                         c.tamper == TDEC_REAL_TAMPER_INPUT_MASK) == 0;
        }
        /* Only external requesters use the tag-key inputs. Their wire
         * owners are circuit roles zero and one. */
        for (unsigned owner = 0; !circs->requester && ok && owner < 2;
             owner++) {
            const prep_bit *kmask = tmp[j].kin + 256 * owner;
            if (slot_party(&c) == owner) {
                ok = open_recv(&c, owner ? "open-k1" : "open-k0", kmask,
                               256, peer) == 0;
                if (ok)
                    for (size_t i = 0; i < 128; i++) {
                        uint8_t x = kmask[i].bit ^ peer[i];
                        uint8_t y = kmask[128 + i].bit ^ peer[128 + i];
                        if (s0) {
                            s0->beta_tail_kr0_mask[i] = x;
                            s0->beta_tail_kpr0_mask[i] = y;
                        } else {
                            s1->beta_tail_kr1_mask[i] = x;
                            s1->beta_tail_kpr1_mask[i] = y;
                        }
                    }
            } else
                ok = open_send(&c, owner ? "open-k1" : "open-k0", kmask,
                               256, 0) == 0;
        }
        free(peer);
        if (!ok)
            goto out;
    }
    c.open_domain = 0;
    for (unsigned owner = 0; owner < 2; owner++) {
        prep_bit masks_to_owner[512];
        memcpy(masks_to_owner, bs.in_mask + 256 * owner,
               256 * sizeof(prep_bit));
        memcpy(masks_to_owner + 256, bs.in_mask + 512 + 256 * owner,
               256 * sizeof(prep_bit));
        int ok = c.party == owner
                     ? open_recv(&c, owner ? "open-bind1" : "open-bind0",
                                 masks_to_owner, 512, bpeer) == 0
                     : open_send(&c, owner ? "open-bind1" : "open-bind0",
                                 masks_to_owner, 512, 0) == 0;
        if (!ok)
            goto out;
    }

    phase_add(&c, m, &st->open);

    /* Steps 3 and 4: share commitments and binding. */
    m = mark_now(&c);
    {
        bind_in bi = {&e,          slots, tmp,   B,   kN, shares + ia,
                      shares + im, zc,    bpeer, &bs, key};
        if (bind_run(&c, &bi))
            goto out;
    }
    if (circs->mode == TDEC_MODE_A)
        for (size_t j = 0; j < B; j++) {
            prep_bit *dst = slot_party(&c) == 0
                                ? ((tdec_slot_p0_t *)slots)[j].zk_z
                                : ((tdec_slot_p1_t *)slots)[j].zk_z;
            for (size_t i = 0; i < 256; i++)
                dst[i] = own_view(zc[i], 1, c.party);
        }
    phase_add(&c, m, &st->bind);
    st->bind_bytes = st->bind.sent + st->bind.received;
    if (o->store != NULL) {
        c.stage = TDEC_REAL_STAGE_STORE;
        for (size_t j = 0; j < B; j++) {
            if (tdec_store_record_offline_slot(
                    o->store, o->inst_id, (uint32_t)j) != TDEC_STORE_OK)
                goto out;
        }
        if (tdec_store_finish_offline(o->store, o->inst_id, (uint32_t)B) !=
            TDEC_STORE_OK)
            goto out;
        for (size_t j = 0; j < B; j++) {
            if (slot_party(&c) == 0)
                ((tdec_slot_p0_t *)slots)[j].store = o->store;
            else
                ((tdec_slot_p1_t *)slots)[j].store = o->store;
        }
        c.stage = TDEC_REAL_STAGE_NONE;
    }
    rc = 0;

out:
    if (rc != 0 && store_started && o->store != NULL)
        (void)tdec_store_abort_instance(o->store, o->inst_id);
    st->deviation_ns = c.deviation_ns;
    st->abort_ns = rc ? tdec_net_now_ns() : 0;
    st->table_bytes = c.table_bytes;
    phase_add(&c, m0, &st->total);
    if (rc != 0) {
        st->fail_stage = c.stage;
        if (c.stage >= TDEC_REAL_STAGE_SHARES &&
            c.stage <= TDEC_REAL_STAGE_BIND_FALSE) {
            tdec_real_phase_t tail;
            memset(&tail, 0, sizeof(tail));
            phase_add(&c, m, &tail);
            st->bind_bytes = tail.sent + tail.received;
        }
    }
    circuit_stars_free(&sp_alpha);
    circuit_stars_free(&sp_bj);
    circuit_stars_free(&sp_bt);
    circuit_stars_free(&sp_bind);
    bind_free(&bs);
    OPENSSL_cleanse(zc, sizeof(zc));
    if (tmp) {
        for (size_t j = 0; j < B; j++) {
            free(tmp[j].yhat_bits);
            free(tmp[j].yhat_mask);
        }
        free(tmp);
    }
    if (shares)
        OPENSSL_cleanse(shares, n_arith * sizeof(arith_share));
    if (values)
        OPENSSL_cleanse(values, n_arith * sizeof(uint16_t));
    free(shares);
    free(values);
    free(xbits);
    free(vbits);
    free(own0);
    free(own1);
    free(sums);
    if (c.as) {
        if (rc != 0)
            arith_abort(c.as);
        arith_destroy(c.as);
    }
    if (c.net_open)
        tdec_net_close(&c.net);
    if (c.an)
        arith_net_close(c.an);
    if (c.ps)
        prep_destroy(c.ps);
    {
        struct rusage ru;
        if (getrusage(RUSAGE_SELF, &ru) == 0)
            st->peak_rss_kb = ru.ru_maxrss;
    }
    if (rc != 0) {
        for (size_t j = 0; j < B; j++) {
            if (slot_party(&c) == 0)
                tdec_slot_p0_free((tdec_slot_p0_t *)slots + j);
            else
                tdec_slot_p1_free((tdec_slot_p1_t *)slots + j);
        }
    }
    return rc;
}

/* Commit before revealing either contribution to the public matrix seed.
 */
static int keygen_coin(rctx *c, uint8_t rho[32])
{
    uint8_t x[32], peer[32], commit[32], other[32], expected[32];
    int ok = RAND_bytes(x, sizeof(x)) == 1 &&
             sha3("keygen-coin", c->inst, c->party, x, 32, commit) == 0;
    if (ok && c->party == 0)
        ok = send_all(c, commit, 32) && recv_all(c, other, 32) &&
             send_all(c, x, 32) && recv_all(c, peer, 32);
    else if (ok)
        ok = recv_all(c, other, 32) && send_all(c, commit, 32) &&
             recv_all(c, peer, 32) && send_all(c, x, 32);
    ok = ok &&
         sha3("keygen-coin", c->inst, 1 - c->party, peer, 32, expected) ==
             0 &&
         ct_eq(other, expected, 32);
    if (ok)
        for (unsigned i = 0; i < 32; i++)
            rho[i] = x[i] ^ peer[i];
    OPENSSL_cleanse(x, sizeof(x));
    return ok ? 0 : -1;
}

/* Open public circuit outputs only after evaluator-local gate checks.
 * The evaluator proves its output labels and opens its mask shares first.
 * The garbler verifies both before releasing its own shares. */
static int keygen_circuit(rctx *c, const gc_circuit *ct,
                          const prep_bit *inputs, const prep_bit *fresh,
                          const circuit_stars_t *sp, uint8_t *result)
{
    cmask m;
    gc_wrk_ctx ctx = {0};
    gc_wrk_rows rows = {0};
    prep_material mat;
    gc_block *storage = NULL, *w = NULL, *labels = NULL;
    prep_bit *outputs = NULL;
    uint8_t *packed = NULL, *payload = NULL, *wm = NULL, *peer = NULL;
    uint8_t *claimed = NULL;
    uint8_t proof[32], expected[32], ack = 1;
    size_t n = ct->ands, no = ct->outputs;
    size_t plen = prep_wrk_payload_size(n), bad = SIZE_MAX;
    int rc = -1;
    if (cmask_alloc(&m, ct))
        return -1;
    memcpy(m.w, inputs, ct->inputs * sizeof(prep_bit));
    if (cmask_run(c, &m, fresh, sp))
        goto out;
    storage = malloc(6 * n * sizeof(gc_block));
    w = calloc(ct->wires, sizeof(gc_block));
    labels = malloc(no * sizeof(gc_block));
    outputs = malloc(no * sizeof(prep_bit));
    packed = malloc(n);
    payload = malloc(plen);
    wm = calloc(ct->wires, 1);
    peer = malloc(no);
    claimed = malloc(no);
    if (!storage || !w || !labels || !outputs || !packed || !payload ||
        !wm || !peer || !claimed || wrk_rows_alloc(&rows, n) ||
        gc_wrk_ctx_init(&ctx, prep_hash_seed(c->ps, 0, 1), n, 64,
                        c->backend) ||
        prep_pack(c->ps, 0, n, m.a, m.b, m.p, m.o, storage, packed, &mat))
        goto out;
    for (size_t i = 0; i < no; i++)
        outputs[i] = *cmask_out(&m, i);
    if (c->party == 0) {
        if (rand_blocks(w, ct->inputs) ||
            tdec_wrk_circuit_garble(&ctx, c->delta, ct, mat.primary,
                                    mat.check, rows, w))
            goto out;
        if (c->tamper == TDEC_REAL_TAMPER_KEYGEN_ROW)
            rows.t2[n / 2].lo ^= UINT64_C(8);
        if (prep_wrk_encode(payload, plen, rows, n) ||
            !send_all(c, payload, plen) || send_blocks(c, w, ct->inputs))
            goto out;
        c->table_bytes += plen;
        if (!recv_all(c, claimed, no) || !recv_all(c, proof, 32))
            goto out;
        for (size_t i = 0; i < no; i++) {
            if (claimed[i] > 1)
                goto out;
            labels[i] = gc_xor(w[ct->wires - no + i],
                               gc_select(c->delta, claimed[i]));
        }
        if (sha3("keygen-labels", c->inst, no, labels,
                 no * sizeof(gc_block), expected) ||
            !ct_eq(proof, expected, 32) ||
            open_recv(c, "keygen-mask-1", outputs, no, peer) ||
            open_send(c, "keygen-mask-0", outputs, no, 0))
            goto out;
        if (!recv_all(c, &ack, 1) || ack != 1)
            goto out;
    } else {
        if (!recv_all(c, payload, plen) ||
            prep_wrk_decode(rows, n, payload, plen) ||
            recv_blocks(c, w, ct->inputs))
            goto out;
        gc_wrk_auth au = {mat.check, mat.packed};
        if (tdec_wrk_circuit_evaluate(&ctx, c->delta, ct, mat.primary, au,
                                      rows, w, wm, &bad))
            goto out;
        memcpy(claimed, wm + ct->wires - no, no);
        memcpy(labels, w + ct->wires - no, no * sizeof(gc_block));
        if (c->tamper == TDEC_REAL_TAMPER_KEYGEN_CZ)
            claimed[no - 256] ^= 1U;
        if (sha3("keygen-labels", c->inst, no, labels,
                 no * sizeof(gc_block), proof) ||
            !send_all(c, claimed, no) || !send_all(c, proof, 32) ||
            open_send(c, "keygen-mask-1", outputs, no, 0) ||
            open_recv(c, "keygen-mask-0", outputs, no, peer) ||
            !send_all(c, &ack, 1))
            goto out;
    }
    for (size_t i = 0; i < no; i++)
        result[i] = claimed[i] ^ outputs[i].bit ^ peer[i];
    rc = 0;
out:
    cmask_free(&m);
    gc_wrk_ctx_free(&ctx);
    wrk_rows_free(&rows);
    free(storage);
    free(w);
    free(labels);
    free(outputs);
    free(packed);
    free(payload);
    free(wm);
    free(peer);
    free(claimed);
    return rc;
}

int tdec_real_keygen(const tdec_real_options_t *o, lat_paramset_t ps,
                     tdec_party_key_t *key, tdec_real_stats_t *st)
{
    rctx c = {0};
    tdec_real_stats_t local;
    tdec_loaded_circuit_t lc = {0};
    circuit_stars_t sp_kg = {0};
    lat_params_t p;
    conv_params cp = {0};
    arith_share *shares = NULL, *ts = NULL;
    prep_bit *vb = NULL, *own0 = NULL, *own1 = NULL, *sum = NULL;
    prep_bit *in = NULL;
    uint16_t *values = NULL, *coords = NULL, *mapped = NULL, *th = NULL;
    uint8_t *xb = NULL, *outbits = NULL;
    kp_key *kk = NULL;
    mark start;
    size_t kn, nv, na, nb, nf, random_n, cursor, masks, triples;
    uint32_t coins_off, r_off, z_off, omega_off;
    int rc = -1;
    uint64_t attempt = 0;
    if (!o || !key || o->party > 1 ||
        (o->mode != TDEC_MODE_E && o->mode != TDEC_MODE_A) ||
        lat_params_get(ps, &p) || !o->circuit_dir || o->port > 65530 ||
        !o->keygen_guard || !o->keygen_guard->record ||
        !o->keygen_guard->limit || o->keygen_guard->done ||
        o->keygen_guard->attempts >= o->keygen_guard->limit ||
        o->keygen_guard->limit > KEYGEN_MAX_ATTEMPTS ||
        o->inst_id >> (64 - KEYGEN_ATTEMPT_BITS) ||
        tdec_loaded_circuit_load(&lc, ps, o->circuit_dir, "keygen"))
        return -1;
    if (!st)
        st = &local;
    memset(st, 0, sizeof(*st));
    memset(key, 0, sizeof(*key));
    kn = p.k * LAT_N;
    nv = 2 * kn;
    na = nv + CONV_T;
    nb = 12 * na;
    random_n = nv * 2 * p.eta1 + 512;
    if (bind_group(&lc.layout, "coins", nv * 2 * p.eta1, &coins_off) ||
        bind_group(&lc.layout, "r", 12 * nv, &r_off) ||
        bind_group(&lc.layout, "z", 256, &z_off) ||
        bind_group(&lc.layout, "omega", 256, &omega_off) ||
        lc.circuit.inputs != random_n + 12 * nv ||
        lc.circuit.outputs != 12 * nv + 256)
        goto early;
    attempt = ++o->keygen_guard->attempts;
    if (!o->keygen_guard->record(o->keygen_guard->ctx, o->inst_id, attempt,
                                 0))
        goto early;
    cp.n = nv;
    cp.m = CONV_M;
    cp.t = CONV_T;
    nf = (size_t)conv_fresh_bound(&cp);
    masks = nb + nf + random_n + lc.circuit.ands;
    triples = nv * ADD_ANDS + lc.circuit.ands;
    if (circuit_stars_build(&lc.circuit, NULL, &sp_kg))
        goto early;
    size_t kg_stars = 6 * nv + sp_kg.n_stars;
    size_t kg_scalars = 24 * nv + sp_kg.n_scalars;
    if (2 * kg_stars + kg_scalars != triples)
        abort();
    st->masks = masks;
    st->triples = triples;
    st->stars = kg_stars;
    st->conv_values = nv;
    st->conv_fresh = nf;
    st->adder_ands = ADD_ANDS;
    c.party = o->party;
    c.backend = o->backend;
    c.tamper = o->tamper;
    /* Session identifier of this attempt: the key identifier and the
     * attempt number, injectively. It separates every hash domain,
     * session tag and proof context of one attempt from all others. */
    c.inst = (o->inst_id << KEYGEN_ATTEMPT_BITS) | attempt;
    start = mark_now(&c);
    c.stage = TDEC_REAL_STAGE_PREP;
    {
        prep_options po = {0};
        int plan_mismatch = 0;
        po.party = c.party;
        po.workers = o->workers ? o->workers : 4;
        po.port = o->port;
        po.peer_ipv4 = o->peer_ipv4;
        po.masks = masks;
        po.triples = kg_scalars;
        po.stars = kg_stars;
        po.force_stars = o->prep_force_stars;
        po.batch = o->prep_batch;
        po.mode = PREP_BANK;
        po.plan_tag = (uint32_t)o->mode;
        po.plan_mismatch = &plan_mismatch;
        c.ps = prep_create(&po);
        if (!c.ps) {
            if (plan_mismatch)
                c.stage = TDEC_REAL_STAGE_MODE;
            goto out;
        }
        c.delta = prep_delta(c.ps);
    }
    c.an = arith_net_connect(c.party, o->peer_ipv4, (int)o->port + 3);
    if (!c.an ||
        (c.party == 0
             ? tdec_net_tcp_server(&c.net, "0.0.0.0",
                                   (uint16_t)(o->port + 4), 0)
             : tdec_net_tcp_connect(&c.net, o->peer_ipv4,
                                    (uint16_t)(o->port + 4), 1, 20000)))
        goto out;
    c.net_open = 1;
    if (keygen_coin(&c, key->ek + p.ek_bytes - 32))
        goto out;
    values = malloc(na * sizeof(uint16_t));
    shares = malloc(na * sizeof(arith_share));
    ts = calloc(kn, sizeof(arith_share));
    vb = malloc(nb * sizeof(prep_bit));
    own0 = malloc(12 * nv * sizeof(prep_bit));
    own1 = malloc(12 * nv * sizeof(prep_bit));
    sum = malloc(12 * nv * sizeof(prep_bit));
    in = malloc(lc.circuit.inputs * sizeof(prep_bit));
    xb = malloc(nb);
    outbits = malloc(lc.circuit.outputs);
    coords = malloc(nv * sizeof(uint16_t));
    mapped = malloc(kn * sizeof(uint16_t));
    th = malloc(kn * sizeof(uint16_t));
    kk = malloc(sizeof(kp_key));
    if (!values || !shares || !ts || !vb || !own0 || !own1 || !sum ||
        !in || !xb || !outbits || !coords || !mapped || !th || !kk ||
        rand_q(values, na))
        goto out;
    c.stage = TDEC_REAL_STAGE_COMMIT;
    memcpy(vb, prep_masks(c.ps), nb * sizeof(prep_bit));
    cursor = nb;
    for (size_t i = 0; i < na; i++)
        for (unsigned b = 0; b < 12; b++)
            xb[12 * i + b] = (uint8_t)((values[i] >> b) & 1U);
    conv_channel io = {&c.net, cv_send, cv_recv, cv_flush};
    for (unsigned d = 0; d < 2; d++)
        if (!(c.party == d ? conv_commit_bits_send(io, vb, xb, nb)
                           : conv_commit_bits_recv(io, c.delta, vb, nb)))
            goto out;
    {
        arith_options ao = {0};
        arith_consume_ctx_t kg_ac;
        ao.party = c.party;
        ao.count = na;
        for (unsigned i = 0; i < 8; i++)
            ao.instance[i] = (uint8_t)(c.inst >> (8 * i));
        ao.instance[8] = 0x6b;
        /* The attempt is recorded durably by the key-generation guard
         * before any traffic; this callback only enforces one commit. */
        kg_ac.store = NULL;
        kg_ac.inst_id = o->inst_id;
        kg_ac.used = 0;
        ao.consume = consume_arith_cb;
        ao.consume_ctx = &kg_ac;
        c.as = arith_create(&ao, arith_net_channel(c.an));
        if (!c.as || arith_commit(c.as, values, shares) != ARITH_OK)
            goto out;
    }
    c.stage = TDEC_REAL_STAGE_CONV;
    /* One array of fresh masks serves both proofs (see step 2b). */
    const prep_bit *fresh = prep_masks(c.ps) + cursor;
    cursor += nf;
    for (unsigned d = 0; d < 2; d++) {
        conv_stats cs;
        cp.prover = d;
        cp.label = LABEL_CONV + d;
        for (unsigned i = 0; i < 8; i++)
            cp.context[i] = (uint8_t)(c.inst >> (8 * i));
        cp.context[8] = 0x6b;
        if (!(c.party == d
                  ? conv_prove(&cp, io, c.as, vb, shares, fresh, nf, &cs)
                  : conv_verify(&cp, io, c.as, c.delta, vb, shares, fresh,
                                nf, &cs)))
            goto out;
    }
    c.stage = TDEC_REAL_STAGE_ADD;
    for (size_t i = 0; i < 12 * nv; i++) {
        own0[i] = own_view(vb[i], 0, c.party);
        own1[i] = own_view(vb[i], 1, c.party);
    }
    if (share_add(&c, nv, own0, own1, sum))
        goto out;
    const prep_bit *random = prep_masks(c.ps) + cursor;
    memcpy(in + coins_off, random, (random_n - 512) * sizeof(prep_bit));
    memcpy(in + z_off, random + random_n - 512, 256 * sizeof(prep_bit));
    memcpy(in + omega_off, random + random_n - 256,
           256 * sizeof(prep_bit));
    memcpy(in + r_off, sum, 12 * nv * sizeof(prep_bit));
    cursor += random_n;
    for (unsigned b = 0; b < 256; b++) {
        key->z_share[b / 8] |= in[z_off + b].bit << (b % 8);
        key->omega_share[b / 8] |= in[omega_off + b].bit << (b % 8);
    }
    c.stage = TDEC_REAL_STAGE_GARBLE;
    if (keygen_circuit(&c, &lc.circuit, in, prep_masks(c.ps) + cursor,
                       &sp_kg, outbits))
        goto out;
    cursor += lc.circuit.ands;
    if (cursor != masks)
        goto out;
    key->mode = o->mode;
    pack_bits(outbits + 12 * nv, 256, key->c_z);
    c.stage = TDEC_REAL_STAGE_OPEN;
    for (size_t i = 0; i < nv; i++) {
        uint16_t v = 0;
        for (unsigned b = 0; b < 12; b++)
            v |= (uint16_t)outbits[12 * i + b] << b;
        if (v >= LAT_Q ||
            arith_share_scale(&shares[i], &shares[i], LAT_Q - 1) !=
                ARITH_OK ||
            arith_share_public(c.as, &shares[i], &shares[i], v) !=
                ARITH_OK)
            goto out;
    }
    if (kp_init(kk, p.k, key->ek))
        goto out;
    /* Apply A*s+e and the forward NTT to every value/MAC/key coordinate.
     */
    for (unsigned t = 0; t < 13; t++) {
        share_coord(shares, nv, t, coords);
        kp_lin_e(kk, coords, mapped);
        for (size_t i = 0; i < kn; i++)
            mapped[i] = qsub(coords[kn + i], mapped[i]);
        for (unsigned j = 0; j < p.k; j++)
            kp_ntt(mapped + LAT_N * j);
        share_coord_set(ts, kn, t, mapped);
    }
    if (c.party == 0 && c.tamper == TDEC_REAL_TAMPER_KEYGEN_T)
        ts[0].value = (uint16_t)((ts[0].value + 1) % LAT_Q);
    if (arith_open(c.as, UINT64_C(0x6b657967656e7400), ts, kn, th) !=
        ARITH_OK)
        goto out;
    for (size_t i = 0; i < kn; i += 2) {
        key->ek[3 * i / 2] = (uint8_t)th[i];
        key->ek[3 * i / 2 + 1] =
            (uint8_t)((th[i] >> 8) | (th[i + 1] << 4));
        key->ek[3 * i / 2 + 2] = (uint8_t)(th[i + 1] >> 4);
    }
    key->ps = ps;
    key->party = c.party;
    key->ek_bytes = p.ek_bytes;
    share_coord(shares, kn, 0, key->s_hat);
    for (unsigned j = 0; j < p.k; j++)
        kp_ntt(key->s_hat + LAT_N * j);
    unsigned int hlen = 0;
    if (!EVP_Digest(key->ek, key->ek_bytes, key->h, &hlen, EVP_sha3_256(),
                    NULL) ||
        hlen != 32 ||
        lat_sk_share_init_ntt(&key->s_share, ps, key->s_hat) ||
        lat_reenc_key_init(&key->reenc_key, ps, key->ek))
        goto out;
    /* A fresh instance reauthenticates these long-term shares and enables
     * them only after its binding predicate has accepted. */
    key->auth = 0;
    if (o->mode == TDEC_MODE_A && c.party == 0) {
        /* Fix the public key and commit success before disclosing either
         * rejection secret. A later send failure never reopens the guard.
         */
        if (!o->keygen_guard->record(o->keygen_guard->ctx, o->inst_id,
                                     attempt, 1))
            goto out;
        o->keygen_guard->done = 1;
    }
    if (o->mode == TDEC_MODE_A) {
        prep_bit zw[512];
        uint8_t peer[512];
        memcpy(zw, in + z_off, 256 * sizeof(prep_bit));
        memcpy(zw + 256, in + omega_off, 256 * sizeof(prep_bit));
        if (c.party == 0) {
            if (open_send(&c, "keygen-rejection", zw, 512, 0))
                goto out;
            memset(key->z_share, 0, 32);
            memset(key->omega_share, 0, 32);
        } else {
            if (open_recv(&c, "keygen-rejection", zw, 512, peer))
                goto out;
            for (size_t i = 0; i < 256; i++) {
                key->z_share[i / 8] ^= peer[i] << (i % 8);
                key->omega_share[i / 8] ^= peer[256 + i] << (i % 8);
            }
        }
        OPENSSL_cleanse(zw, sizeof(zw));
        OPENSSL_cleanse(peer, sizeof(peer));
    }
    c.stage = TDEC_REAL_STAGE_NONE;
    rc = 0;
out:
    phase_add(&c, start, &st->total);
    st->table_bytes = c.table_bytes;
    st->fail_stage = c.stage;
    if (shares)
        OPENSSL_cleanse(shares, na * sizeof(arith_share));
    if (in)
        OPENSSL_cleanse(in, lc.circuit.inputs * sizeof(prep_bit));
    if (values)
        OPENSSL_cleanse(values, na * sizeof(uint16_t));
    free(shares);
    free(ts);
    free(values);
    free(vb);
    free(own0);
    free(own1);
    free(sum);
    free(in);
    free(xb);
    free(outbits);
    free(coords);
    free(mapped);
    free(th);
    free(kk);
    if (c.net_open)
        tdec_net_close(&c.net);
    if (c.as)
        arith_destroy(c.as);
    if (c.an)
        arith_net_close(c.an);
    if (c.ps)
        prep_destroy(c.ps);
    if (!o->keygen_guard->done &&
        !o->keygen_guard->record(o->keygen_guard->ctx, o->inst_id, attempt,
                                 rc == 0 ? 1 : -1))
        rc = -1;
    else if (rc == 0)
        o->keygen_guard->done = 1;
    if (rc)
        OPENSSL_cleanse(key, sizeof(*key));
early:
    circuit_stars_free(&sp_kg);
    tdec_loaded_circuit_free(&lc);
    return rc;
}
