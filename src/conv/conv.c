/* Binned linear test: prover and verifier of the conversion proof. */
#define _POSIX_C_SOURCE 200809L
#ifndef CONV_NO_OPENSSL
#    include <openssl/crypto.h>
#    include <openssl/evp.h>
#    include <openssl/rand.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "internal.h"

#define DOMAIN_COEF 1u
#define DOMAIN_CHI 2u

#ifndef CONV_NO_OPENSSL
static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + 1e-9 * (double)ts.tv_nsec;
}
#endif

/* ---- PRG streams ---- */
#ifdef CONV_NO_OPENSSL
static gc_block get_block(const uint8_t *in)
{
    gc_block b = {0, 0};
    for (unsigned i = 0; i < 8; ++i) {
        b.lo |= (uint64_t)in[i] << (8 * i);
        b.hi |= (uint64_t)in[8 + i] << (8 * i);
    }
    return b;
}
struct chi_stream {
    gc_block rk[11];
    uint64_t domain;
    uint64_t ctr;
    gc_block buf[1024];
    size_t pos;
};
chi_stream *chi_new(const uint8_t seed[16], uint64_t domain)
{
    chi_stream *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    gc_aes_expand(get_block(seed), s->rk);
    s->domain = domain;
    s->ctr = 0;
    s->pos = 1024;
    return s;
}
gc_block chi_next(chi_stream *s)
{
    if (s->pos == 1024) {
        uint8_t iv[16];
        for (unsigned i = 0; i < 8; ++i)
            iv[i] = (uint8_t)(s->domain >> (56 - 8 * i));
        for (size_t k = 0; k < 1024; ++k) {
            uint64_t c = s->ctr++;
            for (unsigned i = 0; i < 8; ++i)
                iv[8 + i] = (uint8_t)(c >> (56 - 8 * i));
            s->buf[k] = gc_aes_encrypt(get_block(iv), s->rk);
        }
        s->pos = 0;
    }
    return s->buf[s->pos++];
}
void chi_free(chi_stream *s)
{
    free(s);
}
#else
struct chi_stream {
    EVP_CIPHER_CTX *ctx;
    gc_block buf[1024];
    size_t pos;
};
static EVP_CIPHER_CTX *ctr_new(const uint8_t seed[16], uint64_t domain)
{
    uint8_t iv[16] = {0};
    for (unsigned i = 0; i < 8; ++i)
        iv[i] = (uint8_t)(domain >> (56 - 8 * i));
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c && EVP_EncryptInit_ex(c, EVP_aes_128_ctr(), NULL, seed, iv) == 1)
        return c;
    EVP_CIPHER_CTX_free(c);
    return NULL;
}
static int ctr_fill(EVP_CIPHER_CTX *c, void *out, size_t n)
{
    memset(out, 0, n);
    while (n) {
        int chunk = n > (1u << 30) ? (1 << 30) : (int)n, len = 0;
        if (EVP_EncryptUpdate(c, out, &len, out, chunk) != 1 ||
            len != chunk)
            return 0;
        out = (uint8_t *)out + chunk;
        n -= (size_t)chunk;
    }
    return 1;
}
chi_stream *chi_new(const uint8_t seed[16], uint64_t domain)
{
    chi_stream *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->ctx = ctr_new(seed, domain);
    if (!s->ctx) {
        free(s);
        return NULL;
    }
    s->pos = 1024;
    return s;
}
gc_block chi_next(chi_stream *s)
{
    if (s->pos == 1024) {
        uint8_t raw[sizeof(s->buf)];
        if (!ctr_fill(s->ctx, raw, sizeof(raw)))
            abort();
        for (size_t i = 0; i < 1024; ++i) {
            uint64_t lo = 0, hi = 0;
            for (unsigned b = 0; b < 8; ++b) {
                lo |= (uint64_t)raw[16 * i + b] << (8 * b);
                hi |= (uint64_t)raw[16 * i + 8 + b] << (8 * b);
            }
            s->buf[i] = (gc_block){lo, hi};
        }
        s->pos = 0;
    }
    return s->buf[s->pos++];
}
void chi_free(chi_stream *s)
{
    if (!s)
        return;
    EVP_CIPHER_CTX_free(s->ctx);
    free(s);
}
int conv_coefficients(const uint8_t seed[16], unsigned m, uint16_t *out,
                      size_t count)
{
    if (!m || (m & (m - 1)) || m > 2048)
        return 0;
    EVP_CIPHER_CTX *c = ctr_new(seed, DOMAIN_COEF);
    uint8_t *raw = malloc(2 * count + 1);
    int ok = c && raw && ctr_fill(c, raw, 2 * count);
    for (size_t i = 0; ok && i < count; ++i)
        out[i] =
            (uint16_t)((raw[2 * i] | (raw[2 * i + 1] << 8)) & (m - 1));
    EVP_CIPHER_CTX_free(c);
    free(raw);
    return ok;
}

/* ---- parameters ---- */
int conv_params_valid(const conv_params *p)
{
    return p && p->n >= 1 && p->n <= CONV_MAX_VALUES && p->m >= 2 &&
           p->m <= 2048 && !(p->m & (p->m - 1)) && p->t >= 1 &&
           p->t <= CONV_MAX_T && p->prover <= 1;
}
uint64_t conv_and_bound(const conv_params *p)
{
    if (!conv_params_valid(p))
        return UINT64_MAX;
    uint64_t per = acc_and_bound(p->n, p->m);
    return per == UINT64_MAX ? per : per * p->t;
}
uint64_t conv_fresh_bound(const conv_params *p)
{
    uint64_t a = conv_and_bound(p);
    return a == UINT64_MAX ? a : a + CONV_VOLE_BITS;
}

/* ---- channel with byte counters ---- */
typedef struct {
    conv_channel io;
    conv_stats *st;
} link;
static int lsend(link *l, const void *p, size_t n)
{
    if (!l->io.send(l->io.ctx, p, n) || !l->io.flush(l->io.ctx))
        return 0;
    l->st->sent += n;
    return 1;
}
static int lrecv(link *l, void *p, size_t n)
{
    if (!l->io.recv(l->io.ctx, p, n))
        return 0;
    l->st->received += n;
    return 1;
}

int conv_commit_bits_send(conv_channel io, prep_bit *bits,
                          const uint8_t *x, size_t count)
{
    size_t bytes = (count + 7) / 8;
    uint8_t *d = calloc(bytes ? bytes : 1, 1);
    if (!d)
        return 0;
    for (size_t i = 0; i < count; ++i) {
        uint8_t v = x[i] & 1;
        d[i >> 3] |= (uint8_t)((v ^ bits[i].bit) << (i & 7));
        bits[i].bit = v;
    }
    int ok = io.send(io.ctx, d, bytes) && io.flush(io.ctx);
    free(d);
    return ok;
}
int conv_commit_bits_recv(conv_channel io, gc_block delta, prep_bit *bits,
                          size_t count)
{
    size_t bytes = (count + 7) / 8;
    uint8_t *d = malloc(bytes ? bytes : 1);
    if (!d || !io.recv(io.ctx, d, bytes)) {
        free(d);
        return 0;
    }
    int ok = !(count & 7) || !(d[bytes - 1] >> (count & 7));
    for (size_t i = 0; ok && i < count; ++i)
        bits[i].key = gf_xor(bits[i].key,
                             gf_select(delta, (d[i >> 3] >> (i & 7)) & 1));
    free(d);
    return ok;
}

/* ---- shared helpers ---- */
static void load_wires(int prover, const prep_bit *bits, size_t count,
                       cw *out)
{
    for (size_t i = 0; i < count; ++i) {
        out[i].t = prover ? bits[i].mac : bits[i].key;
        out[i].b = prover ? (uint8_t)(bits[i].bit & 1) : 0;
    }
}
/* Y_k shares: sum_v c_{k,v} [a_v] + [A_k]. */
static int linear(const conv_params *p, const uint16_t *coef,
                  const arith_share *values, arith_share *y)
{
    for (unsigned k = 0; k < p->t; ++k) {
        arith_share acc = values[p->n + k], term;
        const uint16_t *c = coef + (size_t)k * p->n;
        for (size_t v = 0; v < p->n; ++v) {
            if (!arith_share_scale(&term, &values[v], c[v]))
                return 0;
            arith_share_add(&acc, &acc, &term);
        }
        y[k] = acc;
    }
    return 1;
}
static EVP_MD_CTX *zero_hash(const conv_params *p)
{
    uint8_t meta[9];
    meta[0] = (uint8_t)p->prover;
    for (unsigned i = 0; i < 8; ++i)
        meta[1 + i] = (uint8_t)(p->n >> (8 * i));
    EVP_MD_CTX *h = EVP_MD_CTX_new();
    if (h && EVP_DigestInit_ex(h, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(h, "conv-zero", 10) == 1 &&
        EVP_DigestUpdate(h, p->context, 32) == 1 &&
        EVP_DigestUpdate(h, meta, sizeof(meta)) == 1)
        return h;
    EVP_MD_CTX_free(h);
    return NULL;
}
static int hash_block(EVP_MD_CTX *h, gc_block b)
{
    uint8_t raw[16];
    for (unsigned i = 0; i < 8; ++i) {
        raw[i] = (uint8_t)(b.lo >> (8 * i));
        raw[8 + i] = (uint8_t)(b.hi >> (8 * i));
    }
    return EVP_DigestUpdate(h, raw, 16) == 1;
}
static void put_block(uint8_t *out, gc_block b)
{
    for (unsigned i = 0; i < 8; ++i) {
        out[i] = (uint8_t)(b.lo >> (8 * i));
        out[8 + i] = (uint8_t)(b.hi >> (8 * i));
    }
}
static gc_block get_block(const uint8_t *in)
{
    gc_block b = {0, 0};
    for (unsigned i = 0; i < 8; ++i) {
        b.lo |= (uint64_t)in[i] << (8 * i);
        b.hi |= (uint64_t)in[8 + i] << (8 * i);
    }
    return b;
}
/* sum_i X^i t_i for 128 consecutive tags (gadget of a random field element
 * from 128 authenticated bits). */
static gc_block gadget(const prep_bit *f, int prover)
{
    gc_block acc = {0, 0};
    for (int i = 127; i >= 0; --i)
        acc = gf_xor(gf_mulx(acc), prover ? f[i].mac : f[i].key);
    return acc;
}
static gc_block gadget_value(const prep_bit *f)
{
    gc_block r = {0, 0};
    for (unsigned i = 0; i < 128; ++i) {
        uint64_t b = f[i].bit & 1;
        if (i < 64)
            r.lo |= b << i;
        else
            r.hi |= b << (i - 64);
    }
    return r;
}

#    ifdef CONV_TEST_HOOKS
/* Test-only adversarial prover controls. */
/* Force the final layer of every circuit to Y_k. */
int conv_test_forge;
/* Complement the output of this AND gate. */
uint64_t conv_test_flip = UINT64_MAX;
#    endif

typedef struct {
    const conv_params *p;
    int prover;
    gc_block delta;
    acc_ctx *acc;
    cw *x;
    uint16_t *coef;
    uint16_t *y;
} job;

/* Runs all t circuits in one engine mode; collects output wires. */
static int run_circuits(job *j, ce *e, cw *outs)
{
    const conv_params *p = j->p;
    for (unsigned k = 0; k < p->t; ++k) {
#    ifdef CONV_TEST_HOOKS
        e->forge = conv_test_forge && e->mode == CE_BITS;
        e->forge_y = j->y ? j->y[k] : 0;
#    endif
        if (!acc_build(j->acc, e, j->coef + (size_t)k * p->n, j->x,
                       j->x + (size_t)CONV_BITS * (p->n + k),
                       outs + (size_t)CONV_BITS * k) ||
            e->overflow)
            return 0;
    }
    return 1;
}

static int setup(job *j, const conv_params *p, int prover, gc_block delta,
                 const prep_bit *bits)
{
    memset(j, 0, sizeof(*j));
    j->p = p;
    j->prover = prover;
    j->delta = delta;
    size_t total = p->n + p->t;
    j->acc = acc_new(p->n, p->m);
    j->x = malloc(total * CONV_BITS * sizeof(*j->x));
    j->coef = malloc((size_t)p->t * p->n * sizeof(*j->coef));
    j->y = calloc(p->t, sizeof(*j->y));
    if (!j->acc || !j->x || !j->coef || !j->y)
        return 0;
    load_wires(prover, bits, total * CONV_BITS, j->x);
    return 1;
}
static void teardown(job *j)
{
    acc_free(j->acc);
    if (j->x)
        OPENSSL_cleanse(j->x,
                        (j->p->n + j->p->t) * CONV_BITS * sizeof(*j->x));
    free(j->x);
    free(j->coef);
    free(j->y);
}

int conv_prove(const conv_params *p, conv_channel io, arith_session *as,
               const prep_bit *bits, const arith_share *values,
               const prep_bit *fresh, size_t fresh_count, conv_stats *st)
{
    conv_stats local;
    if (!st)
        st = &local;
    memset(st, 0, sizeof(*st));
    double t0 = now();
    link l = {io, st};
    if (!conv_params_valid(p) || !bits || !values || !fresh) {
        st->fail = CONV_FAIL_PARAMS;
        return 0;
    }
    st->fresh_bound = conv_fresh_bound(p);
    if (fresh_count < CONV_VOLE_BITS) {
        st->fail = CONV_FAIL_PARAMS;
        return 0;
    }
    job j;
    int ok = setup(&j, p, 1, (gc_block){0, 0}, bits);
    uint8_t *corr = NULL, *msg = NULL;
    arith_share *ys = calloc(p->t, sizeof(*ys));
    chi_stream *chi = NULL;
    uint8_t seed[16], verdict = 0;
    uint64_t cap = 0;
    if (!ok || !ys) {
        st->fail = CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    /* Coefficients arrive only after every input is committed. */
    if (!lrecv(&l, seed, 16) ||
        !conv_coefficients(seed, p->m, j.coef, (size_t)p->t * p->n)) {
        st->fail = CONV_FAIL_TRANSPORT;
        ok = 0;
        goto done;
    }
    if (!linear(p, j.coef, values, ys) ||
        !arith_open_owned(as, p->label, p->prover, ys, p->t, j.y)) {
        st->fail = CONV_FAIL_OPENING;
        ok = 0;
        goto done;
    }
    /* Pass 1: bits only; fixes the correction of every AND output. */
    double t1 = now();
    const prep_bit *and_fresh = fresh + CONV_VOLE_BITS;
    cap = fresh_count - CONV_VOLE_BITS;
    uint64_t bound = conv_and_bound(p);
    if (bound < cap)
        cap = bound;
    corr = calloc((size_t)(cap / 8 + 1), 1);
    cw *outs = malloc((size_t)p->t * CONV_BITS * sizeof(*outs));
    if (!corr || !outs) {
        free(outs);
        st->fail = CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    ce e;
    ce_init(&e, CE_BITS, (gc_block){0, 0}, and_fresh, cap, corr, NULL);
#    ifdef CONV_TEST_HOOKS
    e.flip_gate = conv_test_flip;
#    endif
    if (!run_circuits(&j, &e, outs)) {
        free(outs);
        st->fail = e.overflow ? CONV_FAIL_FRESH : CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    uint64_t ands = e.ands;
    st->ands = ands;
    st->fresh_used = ands + CONV_VOLE_BITS;
    st->seconds_prover_pass1 = now() - t1;
    {
        uint8_t hdr[8];
        for (unsigned i = 0; i < 8; ++i)
            hdr[i] = (uint8_t)(ands >> (8 * i));
        if (!lsend(&l, hdr, 8) ||
            !lsend(&l, corr, (size_t)((ands + 7) / 8)) ||
            !lrecv(&l, seed, 16)) {
            free(outs);
            st->fail = CONV_FAIL_TRANSPORT;
            ok = 0;
            goto done;
        }
    }
    /* Pass 2: MACs, batched check accumulators and output MACs. */
    double t2 = now();
    chi = chi_new(seed, DOMAIN_CHI);
    if (!chi) {
        free(outs);
        st->fail = CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    gf_wide poly[CONV_DEGREE + 1];
    memset(poly, 0, sizeof(poly));
    size_t total = p->n + p->t;
    for (size_t v = 0; v < total; ++v) {
        gc_block f[CONV_DEGREE + 1], c = chi_next(chi);
        flag_poly(j.x + (size_t)CONV_BITS * v, f);
        for (unsigned i = 0; i <= CONV_DEGREE; ++i)
            gf_wide_xor(&poly[i], gf_clmul(c, f[i]));
    }
    ce_init(&e, CE_PROVE, (gc_block){0, 0}, and_fresh, ands, corr, chi);
    if (!run_circuits(&j, &e, outs) || e.ands != ands) {
        free(outs);
        st->fail = CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    gf_wide_xor(&poly[CONV_DEGREE - 2], e.acc0);
    gf_wide_xor(&poly[CONV_DEGREE - 1], e.acc1);
    /* Masks r_h (h = 1..11): U_i = P_i + m_{i+1} + r_i. */
    msg = calloc(1, 16 * CONV_DEGREE + 32);
    gc_block u[CONV_DEGREE];
    for (unsigned i = 0; i < CONV_DEGREE; ++i)
        u[i] = gf_reduce(poly[i]);
    for (unsigned h = 1; h < CONV_DEGREE; ++h) {
        const prep_bit *f = fresh + (size_t)(h - 1) * 128;
        u[h - 1] = gf_xor(u[h - 1], gadget(f, 1));
        u[h] = gf_xor(u[h], gadget_value(f));
    }
    EVP_MD_CTX *h = zero_hash(p);
    int hashed = h != NULL && msg != NULL;
    for (size_t i = 0; hashed && i < (size_t)p->t * CONV_BITS; ++i)
        hashed = hash_block(h, outs[i].t);
    free(outs);
    if (hashed) {
        for (unsigned i = 0; i < CONV_DEGREE; ++i)
            put_block(msg + 16 * i, u[i]);
        unsigned len = 0;
        hashed =
            EVP_DigestFinal_ex(h, msg + 16 * CONV_DEGREE, &len) == 1 &&
            len == 32;
    }
    EVP_MD_CTX_free(h);
    st->seconds_check = now() - t2;
    if (!hashed) {
        st->fail = CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    if (!lsend(&l, msg, 16 * CONV_DEGREE + 32) ||
        !lrecv(&l, &verdict, 1)) {
        st->fail = CONV_FAIL_TRANSPORT;
        ok = 0;
        goto done;
    }
    ok = verdict == 1;
    if (!ok)
        st->fail = CONV_FAIL_PEER;
done:
    if (corr)
        OPENSSL_cleanse(corr, (size_t)(cap / 8 + 1));
    free(corr);
    free(msg);
    free(ys);
    chi_free(chi);
    teardown(&j);
    st->seconds_total = now() - t0;
    return ok;
}

int conv_verify(const conv_params *p, conv_channel io, arith_session *as,
                gc_block delta, const prep_bit *bits,
                const arith_share *values, const prep_bit *fresh,
                size_t fresh_count, conv_stats *st)
{
    conv_stats local;
    if (!st)
        st = &local;
    memset(st, 0, sizeof(*st));
    double t0 = now();
    link l = {io, st};
    if (!conv_params_valid(p) || !bits || !values || !fresh) {
        st->fail = CONV_FAIL_PARAMS;
        return 0;
    }
    st->fresh_bound = conv_fresh_bound(p);
    if (fresh_count < CONV_VOLE_BITS) {
        st->fail = CONV_FAIL_PARAMS;
        return 0;
    }
    job j;
    int ok = setup(&j, p, 0, delta, bits);
    uint8_t *corr = NULL;
    arith_share *ys = calloc(p->t, sizeof(*ys));
    chi_stream *chi = NULL;
    cw *outs = NULL;
    uint8_t seed[16], verdict = 0;
    uint8_t msg[16 * CONV_DEGREE + 32];
    uint64_t cap = 0;
    if (!ok || !ys) {
        st->fail = CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    if (RAND_bytes(seed, 16) != 1 ||
        !conv_coefficients(seed, p->m, j.coef, (size_t)p->t * p->n) ||
        !lsend(&l, seed, 16)) {
        st->fail = CONV_FAIL_TRANSPORT;
        ok = 0;
        goto done;
    }
    if (!linear(p, j.coef, values, ys) ||
        !arith_open_owned(as, p->label, p->prover, ys, p->t, j.y)) {
        st->fail = CONV_FAIL_OPENING;
        ok = 0;
        goto done;
    }
    uint64_t ands = 0;
    {
        uint8_t hdr[8];
        if (!lrecv(&l, hdr, 8)) {
            st->fail = CONV_FAIL_TRANSPORT;
            ok = 0;
            goto done;
        }
        for (unsigned i = 0; i < 8; ++i)
            ands |= (uint64_t)hdr[i] << (8 * i);
    }
    cap = fresh_count - CONV_VOLE_BITS;
    if (conv_and_bound(p) < cap)
        cap = conv_and_bound(p);
    if (ands > cap) {
        st->fail = CONV_FAIL_FRESH;
        ok = 0;
        goto done;
    }
    corr = malloc((size_t)((ands + 7) / 8) + 1);
    outs = malloc((size_t)p->t * CONV_BITS * sizeof(*outs));
    if (!corr || !outs || !lrecv(&l, corr, (size_t)((ands + 7) / 8))) {
        st->fail = CONV_FAIL_TRANSPORT;
        ok = 0;
        goto done;
    }
    if ((ands & 7) && (corr[ands / 8] >> (ands & 7))) {
        st->fail = CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    if (RAND_bytes(seed, 16) != 1 || !lsend(&l, seed, 16)) {
        st->fail = CONV_FAIL_TRANSPORT;
        ok = 0;
        goto done;
    }
    double t2 = now();
    chi = chi_new(seed, DOMAIN_CHI);
    if (!chi) {
        st->fail = CONV_FAIL_PARAMS;
        ok = 0;
        goto done;
    }
    gc_block dpow[CONV_DEGREE + 1];
    dpow[0] = (gc_block){1, 0};
    for (unsigned i = 1; i <= CONV_DEGREE; ++i)
        dpow[i] = gf_mul(dpow[i - 1], delta);
    gf_wide wflag;
    memset(&wflag, 0, sizeof(wflag));
    size_t total = p->n + p->t;
    for (size_t v = 0; v < total; ++v) {
        gc_block c = chi_next(chi);
        gf_wide_xor(
            &wflag,
            gf_clmul(c, flag_eval(j.x + (size_t)CONV_BITS * v, dpow)));
    }
    ce e;
    ce_init(&e, CE_VERIFY, delta, fresh + CONV_VOLE_BITS, ands, corr, chi);
    int built = run_circuits(&j, &e, outs);
    st->ands = e.ands;
    st->fresh_used = e.ands + CONV_VOLE_BITS;
    /* A count mismatch means the prover sent a different number of
     * corrections than the public circuit has gates. */
    if (!built || e.ands != ands) {
        st->fail = e.overflow || e.ands != ands ? CONV_FAIL_FRESH
                                                : CONV_FAIL_PARAMS;
        ok = 0;
    }
    if (!lrecv(&l, msg, sizeof(msg))) {
        st->fail = CONV_FAIL_TRANSPORT;
        ok = 0;
        goto done;
    }
    if (ok) {
        /* Zero check: MAC of output bit t must be K xor y_t Delta. */
        EVP_MD_CTX *h = zero_hash(p);
        int hashed = h != NULL;
        for (unsigned k = 0; hashed && k < p->t; ++k)
            for (unsigned t = 0; hashed && t < CONV_BITS; ++t)
                hashed = hash_block(
                    h, gf_xor(outs[(size_t)CONV_BITS * k + t].t,
                              gf_select(delta, (j.y[k] >> t) & 1)));
        uint8_t digest[32];
        unsigned len = 0;
        hashed = hashed && EVP_DigestFinal_ex(h, digest, &len) == 1 &&
                 len == 32;
        EVP_MD_CTX_free(h);
        int zero_ok =
            hashed && !CRYPTO_memcmp(digest, msg + 16 * CONV_DEGREE, 32);
        /* Batched check: sum_i U_i Delta^i
         *   = W + sum_h k_h Delta^(h-1), with
         *   W = sum chi g(Delta) + Delta^10 sum chi K_a K_b
         *       + Delta^11 sum chi K_c. */
        gc_block w = gf_xor(
            gf_reduce(wflag),
            gf_xor(gf_mul(gf_reduce(e.acc0), dpow[CONV_DEGREE - 2]),
                   gf_mul(gf_reduce(e.acc1), dpow[CONV_DEGREE - 1])));
        for (unsigned hh = 1; hh < CONV_DEGREE; ++hh)
            w = gf_xor(w, gf_mul(gadget(fresh + (size_t)(hh - 1) * 128, 0),
                                 dpow[hh - 1]));
        gc_block lhs = {0, 0};
        for (unsigned i = 0; i < CONV_DEGREE; ++i)
            lhs = gf_xor(lhs, gf_mul(get_block(msg + 16 * i), dpow[i]));
        int check_ok = lhs.lo == w.lo && lhs.hi == w.hi;
        st->zero_ok = zero_ok;
        st->check_ok = check_ok;
        if (!zero_ok) {
            st->fail = CONV_FAIL_ZERO;
            ok = 0;
        } else if (!check_ok) {
            st->fail = CONV_FAIL_CHECK;
            ok = 0;
        }
    }
    st->seconds_check = now() - t2;
    verdict = (uint8_t)(ok ? 1 : 0);
    if (!lsend(&l, &verdict, 1)) {
        st->fail = CONV_FAIL_TRANSPORT;
        ok = 0;
    }
done:
    if (corr)
        OPENSSL_cleanse(corr, (size_t)((ands + 7) / 8) + 1);
    free(corr);
    free(outs);
    free(ys);
    chi_free(chi);
    teardown(&j);
    OPENSSL_cleanse(msg, sizeof(msg));
    st->seconds_total = now() - t0;
    return ok;
}
#endif

const char *conv_gf_backend(void)
{
    return CONV_GF_BACKEND;
}

int conv_selftest(void)
{
    /* Compare the selected multiplier with the portable one and check
     * X^128 = X^7 + X^2 + X + 1 and distributivity on fixed inputs. */
    gc_block a = {0x0123456789abcdefULL, 0xfedcba9876543210ULL};
    gc_block b = {0x0f1e2d3c4b5a6978ULL, 0x8796a5b4c3d2e1f0ULL};
    gc_block c = {0xdeadbeefcafef00dULL, 0x1234567812345678ULL};
    for (unsigned i = 0; i < 64; ++i) {
        gc_block x = gf_mul(a, b);
        gc_block y = gf_reduce(gf_clmul_portable(a, b));
        if (x.lo != y.lo || x.hi != y.hi)
            return 0;
        gc_block l = gf_mul(a, gf_xor(b, c));
        gc_block r = gf_xor(gf_mul(a, b), gf_mul(a, c));
        if (l.lo != r.lo || l.hi != r.hi)
            return 0;
        a = gf_xor(gf_mulx(a), c);
        b = gf_mul(b, c);
    }
    gc_block x = {2, 0}, p = {1, 0};
    for (unsigned i = 0; i < 128; ++i)
        p = gf_mul(p, x);
    if (p.lo != 0x87 || p.hi != 0)
        return 0;
    gc_block q = {1, 0};
    for (unsigned i = 0; i < 128; ++i)
        q = gf_mulx(q);
    return q.lo == 0x87 && q.hi == 0;
}
