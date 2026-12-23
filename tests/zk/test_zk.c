/* Zero-knowledge circuit proof: honest acceptance, committed outputs, and
 * rejection of a cheating prover, on a random circuit and optionally on a
 * Bristol file given on the command line (public input segment first,
 * then committed segments; see usage). Dealer-generated IT-MAC bits. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "internal.h"
#include "rejection.h"
#include "zk.h"

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd(void)
{
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static double now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

static gc_block delta;

/* Prover and verifier views of n random IT-MAC bits under delta. */
static void deal(size_t n, prep_bit **p, prep_bit **v)
{
    *p = calloc(n ? n : 1, sizeof(prep_bit));
    *v = calloc(n ? n : 1, sizeof(prep_bit));
    for (size_t i = 0; i < n; ++i) {
        (*p)[i].bit = rnd() & 1;
        (*p)[i].mac = (gc_block){rnd(), rnd()};
        (*v)[i].key = (*p)[i].mac;
        if ((*p)[i].bit) {
            (*v)[i].key.lo ^= delta.lo;
            (*v)[i].key.hi ^= delta.hi;
        }
    }
}

/* Plain evaluation of the circuit on input bits. */
static void plain(const gc_circuit *c, const uint8_t *in, uint8_t *out)
{
    uint8_t *w = calloc(c->wires, 1);
    memcpy(w, in, c->inputs);
    for (size_t i = 0; i < c->count; ++i) {
        const gc_gate *g = &c->gates[i];
        switch (g->op) {
            case GC_XOR:
                w[g->out] = w[g->a] ^ w[g->b];
                break;
            case GC_AND:
                w[g->out] = w[g->a] & w[g->b];
                break;
            case GC_NOT:
                w[g->out] = w[g->a] ^ 1;
                break;
            case GC_ZERO:
                w[g->out] = 0;
                break;
            case GC_ONE:
                w[g->out] = 1;
                break;
            case GC_EQW:
                w[g->out] = w[g->a];
                break;
        }
    }
    memcpy(out, w + c->wires - c->outputs, c->outputs);
    free(w);
}

static int failures = 0;
#define CHECK(x)                                                         \
    do {                                                                 \
        if (!(x)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); \
            ++failures;                                                  \
        }                                                                \
    } while (0)

/* Find a nonzero binary dependency among 129 known coefficients.
 * Flipping those committed AND outputs cancels the quadratic error when
 * the verifier incorrectly makes its challenge predictable. */
static uint8_t *known_seed_errors(const zk_plan *plan,
                                  const uint8_t seed[16], uint64_t domain,
                                  size_t window)
{
    typedef struct {
        gc_block value;
        uint64_t subset[3];
    } row;
    row basis[128] = {0};
    uint8_t present[128] = {0};
    size_t ands = zk_plan_ands(plan);
    if (window < 129 || window > ands)
        return NULL;
    uint8_t *errors = calloc(ands, 1);
    chi_stream *stream = chi_new(seed, domain);
    if (!errors || !stream) {
        free(errors);
        chi_free(stream);
        return NULL;
    }
    for (size_t i = 0; i < ands - window; i++)
        (void)chi_next(stream);
    for (size_t i = 0; i < 129; i++) {
        row r = {chi_next(stream), {0, 0, 0}};
        r.subset[i / 64] = UINT64_C(1) << (i % 64);
        for (int b = 127; b >= 0; b--) {
            uint64_t word = b >= 64 ? r.value.hi : r.value.lo;
            if (!((word >> (b % 64)) & 1))
                continue;
            if (!present[b]) {
                present[b] = 1;
                basis[b] = r;
                break;
            }
            r.value = gc_xor(r.value, basis[b].value);
            for (unsigned j = 0; j < 3; j++)
                r.subset[j] ^= basis[b].subset[j];
        }
        if (!(r.value.lo | r.value.hi)) {
            for (size_t j = 0; j < 129; j++)
                errors[ands - window + j] =
                    (r.subset[j / 64] >> (j % 64)) & 1;
            chi_free(stream);
            return errors;
        }
    }
    chi_free(stream);
    free(errors);
    return NULL;
}

/* Counterfactual attack/control worlds: each has one response to its
 * commitment. The attack uses a previous slot's public seed, a new
 * ciphertext, new masks and a new domain, with the same committed z. */
static void check_known_seed_forgery(const gc_circuit *c, zk_plan *plan,
                                     zk_inputs *P, zk_inputs *V,
                                     uint8_t *input, uint8_t *pub,
                                     uint32_t npub,
                                     tdec_rejection_seeds *history,
                                     const uint8_t old[16])
{
    const uint64_t domain = P->domain + 1;
    uint8_t *errors = known_seed_errors(plan, old, domain, c->outputs);
    CHECK(errors != NULL);
    if (!errors)
        return;
    prep_bit *fp, *fv;
    deal(zk_plan_fresh(plan), &fp, &fv);
    zk_inputs p = *P, v = *V;
    p.fresh = fp;
    v.fresh = fv;
    p.domain = v.domain = domain;
    for (uint32_t i = 0; i < npub; i++)
        input[i] = pub[i] = rnd() & 1;
    uint8_t *truth = malloc(c->outputs);
    uint8_t *corr = malloc(zk_correction_bytes(plan));
    prep_bit *out = calloc(c->outputs, sizeof(*out));
    prep_bit *keys = calloc(c->outputs, sizeof(*keys));
    uint8_t response[32], fresh_seed[16];
    gc_block expected;
    plain(c, input, truth);
    zk_test_flip_set = errors;
    zk_prover *attack = zk_prove_commit(plan, &p, corr, out);
    zk_test_flip_set = NULL;
    CHECK(attack && !zk_prove_respond(attack, old, response));
    CHECK(!zk_verify_pass(plan, &v, delta, corr, old, keys, &expected));
    CHECK(zk_verify_check(expected, delta, response));
    size_t wrong = 0;
    for (uint32_t i = 0; i < c->outputs; i++) {
        wrong += out[i].bit != truth[i];
        CHECK(gc_equal(keys[i].key,
                       gc_xor(out[i].mac, gf_select(delta, out[i].bit))));
    }
    CHECK(wrong > 0);
    zk_prover_free(attack);

    /* A fault that proposes the previous seed is rejected before send. */
    CHECK(tdec_rejection_seed_next(history, fresh_seed, 1) != 0);
    zk_test_flip_set = errors;
    attack = zk_prove_commit(plan, &p, corr, out);
    zk_test_flip_set = NULL;
    CHECK(!tdec_rejection_seed_next(history, fresh_seed, 0));
    CHECK(memcmp(fresh_seed, old, 16) != 0);
    CHECK(attack && !zk_prove_respond(attack, fresh_seed, response));
    CHECK(!zk_verify_pass(plan, &v, delta, corr, fresh_seed, keys,
                          &expected));
    CHECK(!zk_verify_check(expected, delta, response));
    CHECK(tdec_rejection_seed_next(history, fresh_seed, 0) != 0);
    printf(
        "known-seed attack: %zu wrong Kbar bits accepted by unsafe "
        "verifier; seed reuse refused; fresh-seed control rejected\n",
        wrong);
    zk_prover_free(attack);
    free(fp);
    free(fv);
    free(errors);
    free(truth);
    free(corr);
    free(out);
    free(keys);
}

/* Runs honest and cheating proofs for one circuit with a public segment
 * [0, npub), a zero segment [npub, npub + nzero) and a committed
 * segment covering the remaining inputs. */
static void run_case(const char *name, const gc_circuit *c, uint32_t npub,
                     uint32_t nzero)
{
    uint32_t ncom = c->inputs - npub - nzero;
    uint8_t *pub = malloc(npub ? npub : 1), *in = calloc(c->inputs, 1);
    for (uint32_t i = 0; i < npub; ++i)
        pub[i] = in[i] = rnd() & 1;
    prep_bit *cp, *cv;
    deal(ncom, &cp, &cv);
    for (uint32_t i = 0; i < ncom; ++i)
        in[npub + nzero + i] = cp[i].bit;
    zk_segment sp[3] = {{0, npub, ZK_PUBLIC, pub, NULL},
                        {npub, nzero, ZK_ZERO, NULL, NULL},
                        {npub + nzero, ncom, ZK_COMMITTED, NULL, cp}};
    zk_segment sv[3] = {sp[0], sp[1], sp[2]};
    sv[2].committed = cv;
    zk_plan *plan = zk_plan_new(c, sp, 3);
    CHECK(plan != NULL);
    if (!plan)
        return;
    size_t ands = zk_plan_ands(plan), fresh = zk_plan_fresh(plan);
    prep_bit *fp, *fv;
    deal(fresh, &fp, &fv);
    zk_inputs P = {sp, 3, fp, fresh, 0x5a4b},
              V = {sv, 3, fv, fresh, 0x5a4b};
    size_t cb = zk_correction_bytes(plan);
    uint8_t *corr = malloc(cb ? cb : 1), *expect = malloc(c->outputs);
    prep_bit *op = calloc(c->outputs, sizeof(prep_bit)),
             *ov = calloc(c->outputs, sizeof(prep_bit));
    uint8_t seed[16], resp[ZK_RESPONSE_BYTES];
    gc_block want_resp;
    tdec_rejection_seeds *history = tdec_rejection_seeds_new(2);
    CHECK(history != NULL);
    plain(c, in, expect);

    double t0 = now_ms();
    zk_prover *pv = zk_prove_commit(plan, &P, corr, op);
    CHECK(pv != NULL);
    double t1 = now_ms();
    CHECK(!tdec_rejection_seed_next(history, seed, 0));
    CHECK(zk_prove_respond(pv, seed, resp) == 0);
    double t2 = now_ms();
    {
        /* One commitment answers one seed only. */
        uint8_t seed2[16], resp2[ZK_RESPONSE_BYTES];
        memcpy(seed2, seed, 16);
        seed2[0] ^= 1;
        CHECK(zk_prove_respond(pv, seed2, resp2) != 0);
    }
    CHECK(zk_verify_pass(plan, &V, delta, corr, seed, ov, &want_resp) ==
          0);
    double t3 = now_ms();
    CHECK(zk_verify_check(want_resp, delta, resp) == 1);
    double t4 = t3;
    zk_prover_free(pv);
    for (uint32_t k = 0; k < c->outputs; ++k) {
        CHECK(op[k].bit == expect[k]);
        gc_block want = op[k].mac;
        if (op[k].bit) {
            want.lo ^= delta.lo;
            want.hi ^= delta.hi;
        }
        CHECK(ov[k].key.lo == want.lo && ov[k].key.hi == want.hi);
    }
    printf(
        "%s: %u inputs (%u public), %zu committed ANDs of %zu, proof "
        "%zu B; commit %.1f ms, respond %.1f ms, verify pass %.1f ms "
        "(%.1f)\n",
        name, c->inputs, npub, ands, c->ands, cb + ZK_RESPONSE_BYTES,
        t1 - t0, t2 - t1, t3 - t2, t4 - t3);

    /* Tampered response, tampered correction, wrong seed. */
    gc_block w2;
    resp[3] ^= 0x10;
    CHECK(zk_verify_check(want_resp, delta, resp) == 0);
    resp[3] ^= 0x10;
    if (ands) {
        corr[0] ^= 1;
        CHECK(zk_verify_pass(plan, &V, delta, corr, seed, ov, &w2) == 0);
        CHECK(zk_verify_check(w2, delta, resp) == 0);
        corr[0] ^= 1;
    }
    seed[0] ^= 1;
    CHECK(zk_verify_pass(plan, &V, delta, corr, seed, ov, &w2) == 0);
    CHECK(zk_verify_check(w2, delta, resp) == 0);
    seed[0] ^= 1;

#ifdef ZK_TEST_HOOKS
    /* A prover that commits a wrong AND output and follows the protocol
     * otherwise is rejected. */
    for (int trial = 0; trial < 3 && ands; ++trial) {
        zk_test_flip_and = (size_t)(rnd() % ands);
        pv = zk_prove_commit(plan, &P, corr, op);
        CHECK(pv && zk_prove_respond(pv, seed, resp) == 0);
        CHECK(zk_verify_pass(plan, &V, delta, corr, seed, ov, &w2) == 0);
        CHECK(zk_verify_check(w2, delta, resp) == 0);
        zk_prover_free(pv);
        zk_test_flip_and = SIZE_MAX;
    }
#endif
    if (strcmp(name, "file") == 0)
        check_known_seed_forgery(c, plan, &P, &V, in, pub, npub, history,
                                 seed);
    tdec_rejection_seeds_release(history);
    tdec_rejection_seeds_release(history);
    zk_plan_free(plan);
    free(pub);
    free(in);
    free(cp);
    free(cv);
    free(fp);
    free(fv);
    free(corr);
    free(expect);
    free(op);
    free(ov);
}

/* Random topological circuit over n inputs with some gates on public
 * wires, ending in nout output wires. */
static gc_circuit random_circuit(uint32_t n, uint32_t gates, uint32_t nout)
{
    gc_circuit c;
    memset(&c, 0, sizeof(c));
    c.inputs = n;
    c.outputs = nout;
    c.count = gates + nout;
    c.wires = n + gates + nout;
    c.gates = calloc(c.count, sizeof(gc_gate));
    uint32_t w = n;
    for (uint32_t i = 0; i < gates; ++i, ++w) {
        gc_gate *g = &c.gates[i];
        uint64_t r = rnd();
        g->a = (uint32_t)(rnd() % w);
        g->b = (uint32_t)(rnd() % w);
        g->out = w;
        g->op = r % 7 < 3 ? GC_AND : r % 7 < 6 ? GC_XOR : GC_NOT;
        if (g->op == GC_AND)
            ++c.ands;
    }
    for (uint32_t k = 0; k < nout; ++k, ++w) {
        gc_gate *g = &c.gates[gates + k];
        g->a = (uint32_t)(n + gates - 1 - (rnd() % (gates / 2)));
        g->out = w;
        g->op = GC_EQW;
    }
    return c;
}

int main(int argc, char **argv)
{
    delta = (gc_block){rnd() | 1, rnd()};
    for (int r = 0; r < 4; ++r) {
        gc_circuit c = random_circuit(64, 4000, 32);
        run_case("random", &c, 24, 8);
        free(c.gates);
    }
    if (argc >= 3) {
        /* argv[1]: Bristol file; argv[2]: public inputs; argv[3]: zero
         * inputs (the rest are committed). */
        FILE *f = fopen(argv[1], "r");
        gc_circuit c;
        memset(&c, 0, sizeof(c));
        if (!f || gc_bristol_read(f, &c)) {
            fprintf(stderr, "cannot read %s\n", argv[1]);
            return 1;
        }
        fclose(f);
        run_case("file", &c, (uint32_t)atoi(argv[2]),
                 argc >= 4 ? (uint32_t)atoi(argv[3]) : 0);
        gc_circuit_free(&c);
    }
    if (failures) {
        printf("%d failures\n", failures);
        return 1;
    }
    printf("zk: all checks passed\n");
    return 0;
}
