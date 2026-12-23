/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Microbenchmark for local per-party online compute of maliciously secure
 * GF(2) Beaver triple evaluation with TinyOT/BDOZ-style 128-bit MACs and
 * keys (matching the authenticated share representation of src/prep).
 *
 * Measures:
 *   1. Core Beaver evaluation per AND gate: packed-bit masking and output
 *      update plus 128-bit BDOZ MAC/key masking and branchless output
 *      MAC/key reconstruction.
 *   2. Full Beaver evaluation per AND gate: (1) plus streaming batched
 *      SHA-256 MAC-check digest updates over both opened bits (d, e)
 *      (OpenSSL EVP SHA-256, matching the batched MAC hash check).
 *   3. Free-XOR local cost per XOR gate (packed bit + 128-bit MAC/key).
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gc.h"
#include "net.h"

#ifdef B3_HAVE_OPENSSL
#    include <openssl/evp.h>
#endif

static uint64_t splitmix64(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static gc_block rand_block(uint64_t *state)
{
    gc_block b;
    b.lo = splitmix64(state);
    b.hi = splitmix64(state);
    return b;
}

static inline gc_block blk_xor(gc_block a, gc_block b)
{
    gc_block r;
    r.lo = a.lo ^ b.lo;
    r.hi = a.hi ^ b.hi;
    return r;
}

static inline gc_block blk_mask(gc_block a, uint64_t mask)
{
    gc_block r;
    r.lo = a.lo & mask;
    r.hi = a.hi & mask;
    return r;
}

/*
 * Authenticated bit vector for one party (SoA layout):
 *   bits[w] holds 64 packed share bits;
 *   mac[k]  is own 128-bit MAC under the peer's Delta;
 *   key[k]  is own 128-bit key on the peer's bit under own Delta.
 * Invariant: M_0[k] = K_1[k] ^ (b_0[k] * Delta_1),
 *            M_1[k] = K_0[k] ^ (b_1[k] * Delta_0).
 */
typedef struct {
    size_t n;
    size_t words;
    uint64_t *bits;
    gc_block *mac;
    gc_block *key;
} auth_vec_t;

static int auth_vec_alloc(auth_vec_t *v, size_t n)
{
    size_t words = (n + 63U) / 64U;
    memset(v, 0, sizeof(*v));
    v->n = n;
    v->words = words;
    v->bits = calloc(words, sizeof(uint64_t));
    v->mac = calloc(n, sizeof(gc_block));
    v->key = calloc(n, sizeof(gc_block));
    if (v->bits == NULL || v->mac == NULL || v->key == NULL) {
        free(v->bits);
        free(v->mac);
        free(v->key);
        memset(v, 0, sizeof(*v));
        return -1;
    }
    return 0;
}

static void auth_vec_free(auth_vec_t *v)
{
    free(v->bits);
    free(v->mac);
    free(v->key);
    memset(v, 0, sizeof(*v));
}

static void auth_pair_init(auth_vec_t *p0, auth_vec_t *p1, gc_block delta0,
                           gc_block delta1, const uint64_t *plain_bits,
                           uint64_t *rng)
{
    size_t w;
    size_t k;
    for (w = 0U; w < p0->words; w++) {
        uint64_t b0 = splitmix64(rng);
        uint64_t b1 = b0 ^ plain_bits[w];
        p0->bits[w] = b0;
        p1->bits[w] = b1;
    }
    for (k = 0U; k < p0->n; k++) {
        uint64_t b0 = (p0->bits[k >> 6] >> (k & 63U)) & 1ULL;
        uint64_t b1 = (p1->bits[k >> 6] >> (k & 63U)) & 1ULL;
        uint64_t m0 = 0ULL - b0;
        uint64_t m1 = 0ULL - b1;
        gc_block k0 = rand_block(rng);
        gc_block k1 = rand_block(rng);
        p0->key[k] = k0;
        p1->key[k] = k1;
        p0->mac[k] = blk_xor(k1, blk_mask(delta1, m0));
        p1->mac[k] = blk_xor(k0, blk_mask(delta0, m1));
    }
}

/*
 * Phase 1 (before network exchange): compute [d] = [x] ^ [a] and
 * [e] = [y] ^ [b], writing packed wire share bits into tx_d / tx_e.
 */
static void beaver_mask_layer(const auth_vec_t *x, const auth_vec_t *y,
                              const auth_vec_t *a, const auth_vec_t *b,
                              auth_vec_t *d_auth, auth_vec_t *e_auth,
                              uint64_t *tx_d, uint64_t *tx_e)
{
    size_t w;
    size_t k;
    for (w = 0U; w < x->words; w++) {
        uint64_t ds = x->bits[w] ^ a->bits[w];
        uint64_t es = y->bits[w] ^ b->bits[w];
        d_auth->bits[w] = ds;
        e_auth->bits[w] = es;
        tx_d[w] = ds;
        tx_e[w] = es;
    }
    for (k = 0U; k < x->n; k++) {
        d_auth->mac[k] = blk_xor(x->mac[k], a->mac[k]);
        d_auth->key[k] = blk_xor(x->key[k], a->key[k]);
        e_auth->mac[k] = blk_xor(y->mac[k], b->mac[k]);
        e_auth->key[k] = blk_xor(y->key[k], b->key[k]);
    }
}

/*
 * Phase 2 core (after receiving peer's rx_d, rx_e): reconstruct opened
 * d, e and compute authenticated output share [z] = [c] ^ d[b] ^ e[a] ^
 * de. Public bit 1 convention (matching src/prep): P0 adds bit=1, mac=0,
 * key=0; P1 adds bit=0, mac=0, key=Delta_1.
 */
static void beaver_finish_core(
    unsigned party, gc_block delta, const auth_vec_t *a,
    const auth_vec_t *b, const auth_vec_t *c, const auth_vec_t *d_auth,
    const auth_vec_t *e_auth, const uint64_t *rx_d, const uint64_t *rx_e,
    auth_vec_t *z, gc_block *exp_d_out, gc_block *exp_e_out)
{
    size_t w;
    size_t k;
    uint64_t p0_mask = (party == 0U) ? ~UINT64_C(0) : UINT64_C(0);
    uint64_t p1_mask = (party == 1U) ? ~UINT64_C(0) : UINT64_C(0);

    for (w = 0U; w < z->words; w++) {
        uint64_t dw = d_auth->bits[w] ^ rx_d[w];
        uint64_t ew = e_auth->bits[w] ^ rx_e[w];
        uint64_t dew = dw & ew;
        z->bits[w] = c->bits[w] ^ (dw & b->bits[w]) ^ (ew & a->bits[w]) ^
                     (dew & p0_mask);
    }

    for (k = 0U; k < z->n; k++) {
        size_t wi = k >> 6;
        unsigned bi = (unsigned)(k & 63U);
        uint64_t d_peer = (rx_d[wi] >> bi) & 1ULL;
        uint64_t e_peer = (rx_e[wi] >> bi) & 1ULL;
        uint64_t d_open = ((d_auth->bits[wi] >> bi) & 1ULL) ^ d_peer;
        uint64_t e_open = ((e_auth->bits[wi] >> bi) & 1ULL) ^ e_peer;
        uint64_t md = 0ULL - d_open;
        uint64_t me = 0ULL - e_open;
        uint64_t mde = (md & me) & p1_mask;
        uint64_t mdp = 0ULL - d_peer;
        uint64_t mep = 0ULL - e_peer;

        z->mac[k] = blk_xor(c->mac[k], blk_xor(blk_mask(b->mac[k], md),
                                               blk_mask(a->mac[k], me)));
        z->key[k] =
            blk_xor(blk_xor(c->key[k], blk_xor(blk_mask(b->key[k], md),
                                               blk_mask(a->key[k], me))),
                    blk_mask(delta, mde));

        /* Expected peer MACs for the batched opening check. */
        exp_d_out[k] = blk_xor(d_auth->key[k], blk_mask(delta, mdp));
        exp_e_out[k] = blk_xor(e_auth->key[k], blk_mask(delta, mep));
    }
}

/* Fixed-key AES-128 Davies-Meyer / MMO compression over a block stream. */
static void mmo_absorb(const gc_block rk[11], gc_block *state,
                       const gc_block *blocks, size_t n)
{
    gc_block h = *state;
    size_t i;
    for (i = 0U; i < n; i++) {
        gc_block in = blk_xor(h, blocks[i]);
        gc_block enc = gc_aes_encrypt(in, rk);
        h = blk_xor(enc, in);
    }
    *state = h;
}

static void xor_layer_eval(const auth_vec_t *x, const auth_vec_t *y,
                           auth_vec_t *z)
{
    size_t w;
    size_t k;
    for (w = 0U; w < x->words; w++) {
        z->bits[w] = x->bits[w] ^ y->bits[w];
    }
    for (k = 0U; k < x->n; k++) {
        z->mac[k] = blk_xor(x->mac[k], y->mac[k]);
        z->key[k] = blk_xor(x->key[k], y->key[k]);
    }
}

static int run_self_test(void)
{
    const size_t n = 1024U;
    uint64_t rng = UINT64_C(0x123456789ABCDEF0);
    gc_block delta0 = rand_block(&rng);
    gc_block delta1 = rand_block(&rng);
    gc_block rk[11];
    gc_block mmo_seed = {UINT64_C(0x0123456789ABCDEF),
                         UINT64_C(0xFEDCBA9876543210)};
    uint64_t *px = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *py = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *pa = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *pb = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *pc = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *tx_d0 = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *tx_e0 = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *tx_d1 = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *tx_e1 = calloc(n / 64U, sizeof(uint64_t));
    gc_block *exp_d0 = calloc(n, sizeof(gc_block));
    gc_block *exp_e0 = calloc(n, sizeof(gc_block));
    gc_block *exp_d1 = calloc(n, sizeof(gc_block));
    gc_block *exp_e1 = calloc(n, sizeof(gc_block));
    auth_vec_t x0, x1, y0, y1, a0, a1, b0, b1, c0, c1;
    auth_vec_t d0, d1, e0, e1, z0, z1;
    size_t w;
    size_t k;
    int rc = 0;

    gc_aes_expand(mmo_seed, rk);
    auth_vec_alloc(&x0, n);
    auth_vec_alloc(&x1, n);
    auth_vec_alloc(&y0, n);
    auth_vec_alloc(&y1, n);
    auth_vec_alloc(&a0, n);
    auth_vec_alloc(&a1, n);
    auth_vec_alloc(&b0, n);
    auth_vec_alloc(&b1, n);
    auth_vec_alloc(&c0, n);
    auth_vec_alloc(&c1, n);
    auth_vec_alloc(&d0, n);
    auth_vec_alloc(&d1, n);
    auth_vec_alloc(&e0, n);
    auth_vec_alloc(&e1, n);
    auth_vec_alloc(&z0, n);
    auth_vec_alloc(&z1, n);

    for (w = 0U; w < n / 64U; w++) {
        px[w] = splitmix64(&rng);
        py[w] = splitmix64(&rng);
        pa[w] = splitmix64(&rng);
        pb[w] = splitmix64(&rng);
        pc[w] = pa[w] & pb[w];
    }

    auth_pair_init(&x0, &x1, delta0, delta1, px, &rng);
    auth_pair_init(&y0, &y1, delta0, delta1, py, &rng);
    auth_pair_init(&a0, &a1, delta0, delta1, pa, &rng);
    auth_pair_init(&b0, &b1, delta0, delta1, pb, &rng);
    auth_pair_init(&c0, &c1, delta0, delta1, pc, &rng);

    beaver_mask_layer(&x0, &y0, &a0, &b0, &d0, &e0, tx_d0, tx_e0);
    beaver_mask_layer(&x1, &y1, &a1, &b1, &d1, &e1, tx_d1, tx_e1);
    beaver_finish_core(0U, delta0, &a0, &b0, &c0, &d0, &e0, tx_d1, tx_e1,
                       &z0, exp_d0, exp_e0);
    beaver_finish_core(1U, delta1, &a1, &b1, &c1, &d1, &e1, tx_d0, tx_e0,
                       &z1, exp_d1, exp_e1);

    for (w = 0U; w < n / 64U; w++) {
        if ((z0.bits[w] ^ z1.bits[w]) != (px[w] & py[w])) {
            fprintf(stderr, "FAIL: share bit mismatch at word %zu\n", w);
            rc = -1;
            break;
        }
    }
    for (k = 0U; k < n && rc == 0; k++) {
        uint64_t b0_bit = (z0.bits[k >> 6] >> (k & 63U)) & 1ULL;
        uint64_t b1_bit = (z1.bits[k >> 6] >> (k & 63U)) & 1ULL;
        gc_block chk0 =
            blk_xor(z1.key[k], blk_mask(delta1, 0ULL - b0_bit));
        gc_block chk1 =
            blk_xor(z0.key[k], blk_mask(delta0, 0ULL - b1_bit));
        if (z0.mac[k].lo != chk0.lo || z0.mac[k].hi != chk0.hi ||
            z1.mac[k].lo != chk1.lo || z1.mac[k].hi != chk1.hi) {
            fprintf(stderr, "FAIL: output MAC invariant mismatch at %zu\n",
                    k);
            rc = -1;
            break;
        }
        if (d0.mac[k].lo != exp_d1[k].lo || d0.mac[k].hi != exp_d1[k].hi ||
            e0.mac[k].lo != exp_e1[k].lo || e0.mac[k].hi != exp_e1[k].hi ||
            d1.mac[k].lo != exp_d0[k].lo || d1.mac[k].hi != exp_d0[k].hi ||
            e1.mac[k].lo != exp_e0[k].lo || e1.mac[k].hi != exp_e0[k].hi) {
            fprintf(stderr, "FAIL: opening MAC check mismatch at %zu\n",
                    k);
            rc = -1;
            break;
        }
    }
    if (rc == 0) {
        gc_block h_send0 = {0ULL, 0ULL};
        gc_block h_exp1 = {0ULL, 0ULL};
        mmo_absorb(rk, &h_send0, d0.mac, n);
        mmo_absorb(rk, &h_send0, e0.mac, n);
        mmo_absorb(rk, &h_exp1, exp_d1, n);
        mmo_absorb(rk, &h_exp1, exp_e1, n);
        if (h_send0.lo != h_exp1.lo || h_send0.hi != h_exp1.hi) {
            fprintf(stderr, "FAIL: batched MMO hash mismatch\n");
            rc = -1;
        }
    }

    auth_vec_free(&x0);
    auth_vec_free(&x1);
    auth_vec_free(&y0);
    auth_vec_free(&y1);
    auth_vec_free(&a0);
    auth_vec_free(&a1);
    auth_vec_free(&b0);
    auth_vec_free(&b1);
    auth_vec_free(&c0);
    auth_vec_free(&c1);
    auth_vec_free(&d0);
    auth_vec_free(&d1);
    auth_vec_free(&e0);
    auth_vec_free(&e1);
    auth_vec_free(&z0);
    auth_vec_free(&z1);
    free(px);
    free(py);
    free(pa);
    free(pb);
    free(pc);
    free(tx_d0);
    free(tx_e0);
    free(tx_d1);
    free(tx_e1);
    free(exp_d0);
    free(exp_e0);
    free(exp_d1);
    free(exp_e1);
    return rc;
}

static int cmp_dbl(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

static void bench_width(size_t n, size_t reps, size_t samples)
{
    uint64_t rng = UINT64_C(0xCAFEBABE12345678) ^ (uint64_t)n;
    gc_block delta = rand_block(&rng);
    gc_block rk[11];
    gc_block mmo_seed = {UINT64_C(0x0123456789ABCDEF),
                         UINT64_C(0xFEDCBA9876543210)};
    auth_vec_t x, y, a, b, c, d_auth, e_auth, z;
    uint64_t *tx_d = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *tx_e = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *rx_d = calloc(n / 64U, sizeof(uint64_t));
    uint64_t *rx_e = calloc(n / 64U, sizeof(uint64_t));
    gc_block *exp_d = calloc(n, sizeof(gc_block));
    gc_block *exp_e = calloc(n, sizeof(gc_block));
    double *t_core = calloc(samples, sizeof(double));
    double *t_sha = calloc(samples, sizeof(double));
    double *t_xor = calloc(samples, sizeof(double));
    volatile uint64_t sink = 0ULL;
    size_t s;
    size_t r;
    size_t k;

    (void)rk;
    (void)mmo_seed;
    auth_vec_alloc(&x, n);
    auth_vec_alloc(&y, n);
    auth_vec_alloc(&a, n);
    auth_vec_alloc(&b, n);
    auth_vec_alloc(&c, n);
    auth_vec_alloc(&d_auth, n);
    auth_vec_alloc(&e_auth, n);
    auth_vec_alloc(&z, n);

    for (k = 0U; k < n / 64U; k++) {
        x.bits[k] = splitmix64(&rng);
        y.bits[k] = splitmix64(&rng);
        a.bits[k] = splitmix64(&rng);
        b.bits[k] = splitmix64(&rng);
        c.bits[k] = splitmix64(&rng);
        rx_d[k] = splitmix64(&rng);
        rx_e[k] = splitmix64(&rng);
    }
    for (k = 0U; k < n; k++) {
        x.mac[k] = rand_block(&rng);
        x.key[k] = rand_block(&rng);
        y.mac[k] = rand_block(&rng);
        y.key[k] = rand_block(&rng);
        a.mac[k] = rand_block(&rng);
        a.key[k] = rand_block(&rng);
        b.mac[k] = rand_block(&rng);
        b.key[k] = rand_block(&rng);
        c.mac[k] = rand_block(&rng);
        c.key[k] = rand_block(&rng);
    }

    /* Warmup */
    beaver_mask_layer(&x, &y, &a, &b, &d_auth, &e_auth, tx_d, tx_e);
    beaver_finish_core(1U, delta, &a, &b, &c, &d_auth, &e_auth, rx_d, rx_e,
                       &z, exp_d, exp_e);

    for (s = 0U; s < samples; s++) {
        uint64_t t0 = tdec_net_now_ns();
        for (r = 0U; r < reps; r++) {
            beaver_mask_layer(&x, &y, &a, &b, &d_auth, &e_auth, tx_d,
                              tx_e);
            beaver_finish_core(1U, delta, &a, &b, &c, &d_auth, &e_auth,
                               rx_d, rx_e, &z, exp_d, exp_e);
            sink ^= z.mac[r & (n - 1U)].lo ^ exp_d[r & (n - 1U)].hi;
        }
        uint64_t t1 = tdec_net_now_ns();
        t_core[s] = (double)(t1 - t0) / (double)(reps * n);
    }

#ifdef B3_HAVE_OPENSSL
    {
        EVP_MD_CTX *ctx_s = EVP_MD_CTX_new();
        EVP_MD_CTX *ctx_e = EVP_MD_CTX_new();
        for (s = 0U; s < samples; s++) {
            uint8_t dig_s[32];
            uint8_t dig_e[32];
            unsigned int dl = 0U;
            uint64_t t0 = tdec_net_now_ns();
            EVP_DigestInit_ex(ctx_s, EVP_sha256(), NULL);
            EVP_DigestInit_ex(ctx_e, EVP_sha256(), NULL);
            for (r = 0U; r < reps; r++) {
                beaver_mask_layer(&x, &y, &a, &b, &d_auth, &e_auth, tx_d,
                                  tx_e);
                beaver_finish_core(1U, delta, &a, &b, &c, &d_auth, &e_auth,
                                   rx_d, rx_e, &z, exp_d, exp_e);
                EVP_DigestUpdate(ctx_s, d_auth.mac, n * sizeof(gc_block));
                EVP_DigestUpdate(ctx_s, e_auth.mac, n * sizeof(gc_block));
                EVP_DigestUpdate(ctx_e, exp_d, n * sizeof(gc_block));
                EVP_DigestUpdate(ctx_e, exp_e, n * sizeof(gc_block));
                sink ^= z.mac[r & (n - 1U)].lo;
            }
            EVP_DigestFinal_ex(ctx_s, dig_s, &dl);
            EVP_DigestFinal_ex(ctx_e, dig_e, &dl);
            sink ^= (uint64_t)dig_s[0] ^ (uint64_t)dig_e[0];
            uint64_t t1 = tdec_net_now_ns();
            t_sha[s] = (double)(t1 - t0) / (double)(reps * n);
        }
        EVP_MD_CTX_free(ctx_s);
        EVP_MD_CTX_free(ctx_e);
    }
#endif

    for (s = 0U; s < samples; s++) {
        uint64_t t0 = tdec_net_now_ns();
        for (r = 0U; r < reps; r++) {
            xor_layer_eval(&x, &y, &z);
            sink ^= z.mac[r & (n - 1U)].lo;
        }
        uint64_t t1 = tdec_net_now_ns();
        t_xor[s] = (double)(t1 - t0) / (double)(reps * n);
    }

    qsort(t_core, samples, sizeof(double), cmp_dbl);
    qsort(t_sha, samples, sizeof(double), cmp_dbl);
    qsort(t_xor, samples, sizeof(double), cmp_dbl);

    printf("%zu,%.3f,%.3f,%.3f\n", n, t_core[samples / 2U],
           t_sha[samples / 2U], t_xor[samples / 2U]);
    (void)sink;

    auth_vec_free(&x);
    auth_vec_free(&y);
    auth_vec_free(&a);
    auth_vec_free(&b);
    auth_vec_free(&c);
    auth_vec_free(&d_auth);
    auth_vec_free(&e_auth);
    auth_vec_free(&z);
    free(tx_d);
    free(tx_e);
    free(rx_d);
    free(rx_e);
    free(exp_d);
    free(exp_e);
    free(t_core);
    free(t_sha);
    free(t_xor);
}

int main(int argc, char **argv)
{
    static const size_t widths[5] = {256U, 1024U, 4096U, 16384U, 65536U};
    size_t i;

    if (run_self_test() != 0) {
        return 1;
    }
    if (argc > 1 && strcmp(argv[1], "--self-test") == 0) {
        printf("PASS [b3_beaver_bench] bit + BDOZ MAC + MMO check\n");
        return 0;
    }
    printf(
        "layer_width,core_ns_per_and,sha256_ns_per_and,xor_ns_per_gate\n");
    for (i = 0U; i < 5U; i++) {
        size_t w = widths[i];
        size_t reps = (w <= 4096U) ? 2000U : (w <= 16384U ? 500U : 150U);
        bench_width(w, reps, 15U);
    }
    return 0;
}
