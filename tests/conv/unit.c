/* Offline checks of the conversion circuit and the batched check algebra
 * on locally generated IT-MACs. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd(void)
{
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 2685821657736338717ULL;
}
static gc_block rblock(void)
{
    gc_block b = {rnd(), rnd()};
    return b;
}
static gc_block delta;
/* One array serves both roles: .bit/.mac for the prover, .key for the
 * verifier, with mac = key xor bit Delta. */
static void auth(prep_bit *b, unsigned bit)
{
    memset(b, 0, sizeof(*b));
    b->bit = (uint8_t)(bit & 1);
    b->key = rblock();
    b->mac = gf_xor(b->key, gf_select(delta, bit));
}
static void auth_value(prep_bit *b, unsigned value)
{
    for (unsigned t = 0; t < CONV_BITS; ++t)
        auth(&b[t], (value >> t) & 1);
}
static void wires(const prep_bit *b, size_t n, int prover, cw *out)
{
    for (size_t i = 0; i < n; ++i) {
        out[i].t = prover ? b[i].mac : b[i].key;
        out[i].b = prover ? b[i].bit : 0;
    }
}
static unsigned value_of(const cw *o)
{
    unsigned v = 0;
    for (unsigned t = 0; t < CONV_BITS; ++t)
        v |= (unsigned)(o[t].b & 1) << t;
    return v;
}

static void test_field(void)
{
    assert(conv_selftest());
    for (unsigned i = 0; i < 1000; ++i) {
        gc_block a = rblock(), b = rblock(), c = rblock();
        gc_block l = gf_mul(gf_mul(a, b), c), r = gf_mul(a, gf_mul(b, c));
        assert(l.lo == r.lo && l.hi == r.hi);
        gc_block x = gf_mul(a, b), y = gf_mul(b, a);
        assert(x.lo == y.lo && x.hi == y.hi);
    }
    printf("field ok (%s)\n", conv_gf_backend());
}

static void test_flag(void)
{
    gc_block dpow[CONV_DEGREE + 1];
    dpow[0] = (gc_block){1, 0};
    for (unsigned i = 1; i <= CONV_DEGREE; ++i)
        dpow[i] = gf_mul(dpow[i - 1], delta);
    prep_bit b[CONV_BITS];
    cw p[CONV_BITS], v[CONV_BITS];
    for (unsigned x = 0; x < 4096; ++x) {
        auth_value(b, x);
        wires(b, CONV_BITS, 1, p);
        wires(b, CONV_BITS, 0, v);
        gc_block coef[CONV_DEGREE + 1];
        flag_poly(p, coef);
        unsigned flag = x >= CONV_Q;
        assert(coef[CONV_DEGREE].lo == flag && coef[CONV_DEGREE].hi == 0);
        gc_block s = {0, 0};
        for (unsigned i = 0; i <= CONV_DEGREE; ++i)
            s = gf_xor(s, gf_mul(coef[i], dpow[i]));
        gc_block k = flag_eval(v, dpow);
        assert(s.lo == k.lo && s.hi == k.hi);
    }
    printf(
        "flag ok: degree-12 constraint equals x >= q on all 4096 "
        "inputs\n");
}

/* Circuit semantics on all-12-bit inputs and the gate bound. */
static void run_case(size_t n, unsigned m, int pattern, int verbose)
{
    prep_bit *bits = malloc((n + 1) * CONV_BITS * sizeof(*bits));
    cw *x = malloc((n + 1) * CONV_BITS * sizeof(*x));
    uint16_t *coef = malloc(n * sizeof(*coef));
    unsigned *val = malloc((n + 1) * sizeof(*val));
    assert(bits && x && coef && val);
    uint64_t sum = 0;
    for (size_t v = 0; v <= n; ++v) {
        val[v] = (unsigned)(rnd() & 4095);
        if (v < n) {
            switch (pattern) {
                case 0:
                    coef[v] = (uint16_t)(rnd() & (m - 1));
                    break;
                case 1:
                    coef[v] = (uint16_t)(m - 1);
                    break;
                case 2:
                    coef[v] = (uint16_t)(v & 1 ? 0 : m - 1);
                    break;
                case 3:
                    coef[v] =
                        (uint16_t)(rnd() % 3 ? m - 1 : rnd() & (m - 1));
                    break;
                default:
                    coef[v] = 0;
            }
            sum += (uint64_t)coef[v] * val[v];
        }
        auth_value(bits + (size_t)CONV_BITS * v, val[v]);
    }
    sum += val[n];
    wires(bits, (n + 1) * CONV_BITS, 1, x);
    acc_ctx *a = acc_new(n, m);
    assert(a);
    ce e;
    uint64_t bound = acc_and_bound(n, m);
    ce_init(&e, CE_COUNT, delta, NULL, 0, NULL, NULL);
    cw out[CONV_BITS];
    assert(acc_build(a, &e, coef, x, x + (size_t)CONV_BITS * n, out));
    uint64_t count = e.ands;
    assert(count <= bound);
    /* Bit evaluation with dummy fresh bits. */
    prep_bit *fresh = calloc(count + 1, sizeof(*fresh));
    uint8_t *corr = calloc(count / 8 + 1, 1);
    assert(fresh && corr);
    ce_init(&e, CE_BITS, delta, fresh, count, corr, NULL);
    assert(acc_build(a, &e, coef, x, x + (size_t)CONV_BITS * n, out));
    assert(e.ands == count && !e.overflow);
    assert(value_of(out) == sum % CONV_Q);
    if (verbose)
        printf(
            "n=%zu m=%u pattern=%d: %llu AND (%.2f per value), bound %llu "
            "(+%.1f%%)\n",
            n, m, pattern, (unsigned long long)count,
            (double)count / (double)n, (unsigned long long)bound,
            100.0 * ((double)bound / (double)count - 1));
    acc_free(a);
    free(fresh);
    free(corr);
    free(bits);
    free(x);
    free(coef);
    free(val);
}

/* Prover and verifier engines on local IT-MACs: the prover's polynomial at
 * Delta equals the verifier's value, and its top coefficient is zero
 * exactly when every gate holds. */
static int qs_case(size_t n, unsigned m, uint64_t flip, unsigned noncanon)
{
    size_t total = n + 1;
    prep_bit *bits = malloc(total * CONV_BITS * sizeof(*bits));
    cw *xp = malloc(total * CONV_BITS * sizeof(*xp));
    cw *xv = malloc(total * CONV_BITS * sizeof(*xv));
    uint16_t *coef = malloc(n * sizeof(*coef));
    for (size_t v = 0; v < total; ++v) {
        unsigned value = (unsigned)(rnd() % CONV_Q);
        if (v == 0 && noncanon)
            value = (unsigned)(rnd() % (4096 - CONV_Q)) + CONV_Q;
        auth_value(bits + (size_t)CONV_BITS * v, value);
    }
    for (size_t v = 0; v < n; ++v)
        coef[v] = (uint16_t)(rnd() & (m - 1));
    wires(bits, total * CONV_BITS, 1, xp);
    wires(bits, total * CONV_BITS, 0, xv);
    uint64_t bound = acc_and_bound(n, m);
    prep_bit *fresh = malloc(bound * sizeof(*fresh));
    for (uint64_t g = 0; g < bound; ++g)
        auth(&fresh[g], (unsigned)(rnd() & 1));
    uint8_t *corr = calloc(bound / 8 + 1, 1);
    acc_ctx *a = acc_new(n, m);
    cw out[CONV_BITS];
    ce e;
    ce_init(&e, CE_BITS, delta, fresh, bound, corr, NULL);
    assert(acc_build(a, &e, coef, xp, xp + (size_t)CONV_BITS * n, out));
    uint64_t ands = e.ands;
    /* A wrong committed AND output: flip its correction. */
    if (flip != UINT64_MAX)
        corr[(flip % ands) / 8] ^= (uint8_t)(1u << ((flip % ands) & 7));
    uint8_t seed[16] = {1, 2, 3};
    chi_stream *cp = chi_new(seed, 2), *cv = chi_new(seed, 2);
    gf_wide poly[CONV_DEGREE + 1];
    memset(poly, 0, sizeof(poly));
    for (size_t v = 0; v < total; ++v) {
        gc_block f[CONV_DEGREE + 1], c = chi_next(cp);
        flag_poly(xp + (size_t)CONV_BITS * v, f);
        for (unsigned i = 0; i <= CONV_DEGREE; ++i)
            gf_wide_xor(&poly[i], gf_clmul(c, f[i]));
    }
    ce_init(&e, CE_PROVE, delta, fresh, ands, corr, cp);
    assert(acc_build(a, &e, coef, xp, xp + (size_t)CONV_BITS * n, out));
    gf_wide_xor(&poly[CONV_DEGREE - 2], e.acc0);
    gf_wide_xor(&poly[CONV_DEGREE - 1], e.acc1);
    gc_block dpow[CONV_DEGREE + 1];
    dpow[0] = (gc_block){1, 0};
    for (unsigned i = 1; i <= CONV_DEGREE; ++i)
        dpow[i] = gf_mul(dpow[i - 1], delta);
    gc_block lhs = {0, 0};
    for (unsigned i = 0; i < CONV_DEGREE; ++i)
        lhs = gf_xor(lhs, gf_mul(gf_reduce(poly[i]), dpow[i]));
    gc_block top = gf_reduce(poly[CONV_DEGREE]);
    gf_wide w;
    memset(&w, 0, sizeof(w));
    for (size_t v = 0; v < total; ++v)
        gf_wide_xor(&w,
                    gf_clmul(chi_next(cv),
                             flag_eval(xv + (size_t)CONV_BITS * v, dpow)));
    ce ev;
    cw outv[CONV_BITS];
    ce_init(&ev, CE_VERIFY, delta, fresh, ands, corr, cv);
    assert(acc_build(a, &ev, coef, xv, xv + (size_t)CONV_BITS * n, outv));
    gc_block rhs =
        gf_xor(gf_reduce(w), gf_xor(gf_mul(gf_reduce(ev.acc0), dpow[10]),
                                    gf_mul(gf_reduce(ev.acc1), dpow[11])));
    /* Output MAC relation: M = K xor z Delta. */
    for (unsigned t = 0; t < CONV_BITS; ++t) {
        gc_block k = gf_xor(outv[t].t, gf_select(delta, out[t].b));
        assert(k.lo == out[t].t.lo && k.hi == out[t].t.hi);
    }
    /* The verifier's check uses the 12 lower coefficients only: it holds
     * for an honest prover (zero top coefficient) and fails otherwise. */
    int accepted = lhs.lo == rhs.lo && lhs.hi == rhs.hi;
    if (accepted)
        assert(top.lo == 0 && top.hi == 0);
    chi_free(cp);
    chi_free(cv);
    acc_free(a);
    free(bits);
    free(xp);
    free(xv);
    free(coef);
    free(fresh);
    free(corr);
    return accepted;
}

int main(void)
{
    delta = rblock();
    delta.lo = (delta.lo & ~(uint64_t)7) | 3;
    test_field();
    test_flag();
    static const size_t ns[] = {1, 2, 3, 5, 16, 100, 1000, 3328};
    static const unsigned ms[] = {2, 16, 1024, 2048};
    for (size_t i = 0; i < sizeof(ns) / sizeof(ns[0]); ++i)
        for (size_t j = 0; j < sizeof(ms) / sizeof(ms[0]); ++j)
            for (int pat = 0; pat < 5; ++pat)
                for (int rep = 0; rep < (ns[i] < 100 ? 20 : 2); ++rep)
                    run_case(ns[i], ms[j], pat, 0);
    printf("circuit ok on random 12-bit inputs (canonical or not)\n");
    run_case(16, 1024, 0, 1);
    run_case(3328, 1024, 0, 1);
    run_case(32768, 1024, 0, 1);
    run_case(32768, 1024, 1, 1);
    run_case(32768, 1024, 3, 1);
    run_case(32768, 256, 0, 1);
    for (int r = 0; r < 4; ++r)
        assert(qs_case(64, 1024, UINT64_MAX, 0));
    for (int r = 0; r < 8; ++r)
        assert(!qs_case(64, 1024, rnd(), 0));
    for (int r = 0; r < 4; ++r)
        assert(!qs_case(64, 1024, UINT64_MAX, 1));
    printf(
        "check algebra ok: honest top coefficient 0; flipped gate or "
        "non-canonical value gives nonzero top coefficient\n");
    return 0;
}
