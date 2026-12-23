#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "gc.h"

#ifdef CLOCK_MONOTONIC_RAW
#    define E2E_CLOCK CLOCK_MONOTONIC_RAW
#else
#    define E2E_CLOCK CLOCK_MONOTONIC
#endif

#define CHECK(x)                                                         \
    do {                                                                 \
        if (!(x)) {                                                      \
            fprintf(stderr, "check failed: %s at %s:%d\n", #x, __FILE__, \
                    __LINE__);                                           \
            exit(1);                                                     \
        }                                                                \
    } while (0)

static volatile uint64_t bench_sink;

static uint64_t rng_state = UINT64_C(0x123456789abcdef0);

static void rng_seed(uint64_t seed)
{
    rng_state = seed ? seed : UINT64_C(0x9e3779b97f4a7c15);
}

static uint64_t random64(void)
{
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * UINT64_C(2685821657736338717);
}

static gc_block random_block(void)
{
    gc_block x = {random64(), random64()};
    return x;
}

static void *allocate(size_t n, size_t s)
{
    CHECK(!s || n <= SIZE_MAX / s);
    void *p = calloc(n ? n : 1, s);
    CHECK(p);
    return p;
}

static uint64_t now_ns(void)
{
    struct timespec t;
    CHECK(clock_gettime(E2E_CLOCK, &t) == 0);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median_of(double *vals, size_t n)
{
    qsort(vals, n, sizeof(*vals), cmp_double);
    return vals[n / 2];
}

static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* Dealer-mode KRRW authenticated share (test-only preprocessing). */
typedef struct {
    gc_block mac0;
    gc_block key1;
    uint8_t bit0;
    uint8_t bit1;
} dealer_share;

static dealer_share share_generate(unsigned lambda, gc_block d2)
{
    dealer_share w;
    w.bit1 = (uint8_t)(random64() & 1);
    w.bit0 = (uint8_t)((lambda & 1U) ^ w.bit1);
    w.key1 = random_block();
    w.key1.lo &= ~UINT64_C(1);
    w.mac0 = gc_xor(w.key1, gc_select(d2, w.bit0));
    return w;
}

static dealer_share share_xor(dealer_share a, dealer_share b)
{
    dealer_share w;
    w.bit0 = (uint8_t)(a.bit0 ^ b.bit0);
    w.bit1 = (uint8_t)(a.bit1 ^ b.bit1);
    w.mac0 = gc_xor(a.mac0, b.mac0);
    w.key1 = gc_xor(a.key1, b.key1);
    return w;
}

static gc_block share_q(dealer_share w, gc_block d2)
{
    return gc_xor(w.key1, gc_select(d2, w.bit1));
}

typedef struct {
    gc_material g;
    gc_material e;
    gc_block *storage;
} dealer_material;

static dealer_material dealer_material_new(size_t n)
{
    gc_block *p = allocate(n, 6 * sizeof(gc_block));
    dealer_material m;
    m.g = (gc_material){p, p + n, p + 2 * n};
    m.e = (gc_material){p + 3 * n, p + 4 * n, p + 5 * n};
    m.storage = p;
    return m;
}

static void dealer_material_free(dealer_material m)
{
    free(m.storage);
}

static gc_rows rows_new(size_t n)
{
    gc_rows r = {allocate(n, sizeof(gc_block)),
                 allocate(n, sizeof(gc_block)), allocate(n, 1)};
    return r;
}

static void rows_free(gc_rows r)
{
    free(r.g0);
    free(r.g1);
    free(r.bit);
}

/* Build insecure dealer-mode material in scheduled AND order and set
 * initial wire labels/masks for the circuit inputs. */
static void build_dealer_material(const gc_circuit *c, gc_block d2,
                                  const uint8_t *in_bits,
                                  dealer_material m, gc_block *zero_init,
                                  gc_block *active_init,
                                  uint8_t *masked_init,
                                  uint8_t *out_lambda)
{
    dealer_share *s = allocate(c->wires, sizeof(*s));
    for (uint32_t i = 0; i < c->inputs; i++) {
        unsigned lam = (unsigned)(random64() & 1);
        s[i] = share_generate(lam, d2);
        masked_init[i] = (uint8_t)((in_bits[i] & 1U) ^ lam);
        zero_init[i] = random_block();
        active_init[i] =
            gc_xor(zero_init[i], gc_select(d2, masked_init[i]));
    }
    size_t ai = 0;
    for (size_t i = 0; i < c->count; i++) {
        gc_gate g = c->gates[i];
        if (g.op == GC_XOR) {
            s[g.out] = share_xor(s[g.a], s[g.b]);
        } else if (g.op == GC_NOT || g.op == GC_EQW) {
            s[g.out] = s[g.a];
        } else if (g.op == GC_ZERO || g.op == GC_ONE) {
            memset(&s[g.out], 0, sizeof(s[g.out]));
        } else {
            unsigned ma = (unsigned)(s[g.a].bit0 ^ s[g.a].bit1);
            unsigned mb = (unsigned)(s[g.b].bit0 ^ s[g.b].bit1);
            dealer_share sig = share_generate(ma & mb, d2);
            dealer_share out =
                share_generate((unsigned)(random64() & 1), d2);
            s[g.out] = out;
            ((gc_block *)m.g.a)[ai] = share_q(s[g.a], d2);
            ((gc_block *)m.g.b)[ai] = share_q(s[g.b], d2);
            ((gc_block *)m.g.c)[ai] =
                gc_xor(share_q(sig, d2), share_q(out, d2));
            ((gc_block *)m.e.a)[ai] = s[g.b].mac0;
            ((gc_block *)m.e.b)[ai] = s[g.a].mac0;
            ((gc_block *)m.e.c)[ai] = gc_xor(sig.mac0, out.mac0);
            ai++;
        }
    }
    CHECK(ai == c->ands);
    if (out_lambda) {
        uint32_t out_base = c->wires - c->outputs;
        for (uint32_t j = 0; j < c->outputs; j++) {
            uint32_t w = out_base + j;
            out_lambda[j] = (uint8_t)(s[w].bit0 ^ s[w].bit1);
        }
    }
    free(s);
}

static void skip_ws_and_comments(FILE *f)
{
    for (;;) {
        int ch = fgetc(f);
        if (ch == EOF)
            return;
        if (isspace((unsigned char)ch))
            continue;
        if (ch == '#') {
            while ((ch = fgetc(f)) != EOF && ch != '\n') {
            }
            continue;
        }
        ungetc(ch, f);
        return;
    }
}

static int read_bit_section(FILE *f, const char *expected_tag,
                            uint32_t expected_len, uint8_t *dst)
{
    char tag[32];
    unsigned long long count = 0;
    skip_ws_and_comments(f);
    if (fscanf(f, "%31s %llu", tag, &count) != 2)
        return -1;
    if (strcmp(tag, expected_tag) != 0 || count != expected_len) {
        fprintf(
            stderr,
            "vector header mismatch: got '%s %llu', expected '%s %u'\n",
            tag, count, expected_tag, expected_len);
        return -1;
    }
    for (uint32_t i = 0; i < expected_len; i++) {
        int ch;
        do {
            ch = fgetc(f);
        } while (ch != EOF && isspace((unsigned char)ch));
        if (ch == '0')
            dst[i] = 0;
        else if (ch == '1')
            dst[i] = 1;
        else {
            fprintf(stderr,
                    "vector parse error in '%s' at bit %u (char=%d)\n",
                    expected_tag, i, ch);
            return -1;
        }
    }
    return 0;
}

static int read_vector_file(const char *path, uint32_t n_in,
                            uint8_t *in_bits, uint32_t n_out,
                            uint8_t *exp_bits)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "failed to open vector file: %s\n", path);
        return -1;
    }
    int rc = 0;
    if (read_bit_section(f, "inputs", n_in, in_bits) != 0 ||
        read_bit_section(f, "outputs", n_out, exp_bits) != 0) {
        rc = -1;
    } else {
        skip_ws_and_comments(f);
        if (fgetc(f) != EOF) {
            fprintf(stderr,
                    "unexpected trailing data in vector file: %s\n", path);
            rc = -1;
        }
    }
    fclose(f);
    return rc;
}

static int parse_backend(const char *name, gc_backend *out)
{
    if (strcmp(name, "auto") == 0)
        *out = GC_AUTO;
    else if (strcmp(name, "ref") == 0)
        *out = GC_REF;
    else if (strcmp(name, "aesni-avx2") == 0 || strcmp(name, "avx2") == 0)
        *out = GC_AVX2;
    else if (strcmp(name, "vaes-avx512") == 0 ||
             strcmp(name, "vaes512") == 0)
        *out = GC_VAES512;
    else if (strcmp(name, "neon") == 0)
        *out = GC_NEON;
    else
        return -1;
    return 0;
}

static int load_bristol(const char *path, gc_circuit *c)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "failed to open Bristol file: %s\n", path);
        return -1;
    }
    int rc = gc_bristol_read(f, c);
    fclose(f);
    if (rc != 0) {
        fprintf(stderr, "gc_bristol_read failed for: %s\n", path);
        return -1;
    }
    return 0;
}

static int run_verify(const char *bristol_path, gc_backend backend,
                      int use_compiled, int n_vecs, char **vec_paths)
{
    if (backend != GC_AUTO && !gc_backend_available(backend)) {
        fprintf(stderr, "backend not available on this CPU: %s\n",
                gc_backend_name(backend));
        return 1;
    }
    gc_circuit c = {0};
    if (load_bristol(bristol_path, &c) != 0)
        return 1;

    gc_compiled *cc = NULL;
    if (use_compiled) {
        cc = gc_circuit_compile(&c);
        CHECK(cc != NULL);
    }

    uint8_t *in_bits = allocate(c.inputs, 1);
    uint8_t *exp_bits = allocate(c.outputs, 1);
    uint8_t *out_lambda = allocate(c.outputs, 1);
    size_t wire_n = use_compiled ? c.inputs : c.wires;
    gc_block *zero = allocate(wire_n, sizeof(*zero));
    gc_block *active = allocate(wire_n, sizeof(*active));
    uint8_t *masked = allocate(wire_n, 1);
    gc_block *out_zero =
        use_compiled ? allocate(c.outputs, sizeof(*out_zero)) : NULL;
    gc_block *out_active =
        use_compiled ? allocate(c.outputs, sizeof(*out_active)) : NULL;
    uint8_t *out_masked = use_compiled ? allocate(c.outputs, 1) : NULL;
    dealer_material m = dealer_material_new(c.ands);
    gc_rows rows = rows_new(c.ands);

    int status = 0;
    for (int v = 0; v < n_vecs; v++) {
        if (read_vector_file(vec_paths[v], c.inputs, in_bits, c.outputs,
                             exp_bits) != 0) {
            status = 1;
            break;
        }
        rng_seed(UINT64_C(0x243f6a8885a308d3) ^
                 ((uint64_t)(v + 1) * UINT64_C(0x9e3779b97f4a7c15)));
        gc_block d2 = random_block();
        d2.lo |= UINT64_C(3);
        gc_block seed = random_block();

        build_dealer_material(&c, d2, in_bits, m, zero, active, masked,
                              out_lambda);

        gc_ctx ctx;
        CHECK(gc_ctx_init(&ctx, seed, d2, c.ands, backend) == 0);

        uint64_t t0 = now_ns();
        if (use_compiled) {
            CHECK(gc_compiled_garble(&ctx, cc, m.g, rows, zero,
                                     out_zero) == 0);
        } else {
            CHECK(gc_circuit_garble(&ctx, &c, m.g, rows, zero) == 0);
        }
        uint64_t t1 = now_ns();
        if (use_compiled) {
            CHECK(gc_compiled_evaluate(&ctx, cc, m.e, rows, active, masked,
                                       out_active, out_masked) == 0);
        } else {
            CHECK(gc_circuit_evaluate(&ctx, &c, m.e, rows, active,
                                      masked) == 0);
        }
        uint64_t t2 = now_ns();

        if (use_compiled) {
            for (uint32_t j = 0; j < c.outputs; j++) {
                if (!gc_label_check(out_zero[j], out_active[j],
                                    out_masked[j], d2)) {
                    fprintf(stderr,
                            "label invariant failed at output %u for %s "
                            "(%s)\n",
                            j, base_name(bristol_path),
                            base_name(vec_paths[v]));
                    status = 1;
                    break;
                }
            }
        } else {
            for (uint32_t w = 0; w < c.wires; w++) {
                if (!gc_label_check(zero[w], active[w], masked[w], d2)) {
                    fprintf(stderr,
                            "label invariant failed at wire %u for %s "
                            "(%s)\n",
                            w, base_name(bristol_path),
                            base_name(vec_paths[v]));
                    status = 1;
                    break;
                }
            }
        }
        if (status != 0) {
            gc_ctx_free(&ctx);
            break;
        }

        uint32_t out_base = c.wires - c.outputs;
        const uint8_t *eval_out_mask =
            use_compiled ? out_masked : (masked + out_base);
        size_t mismatches = 0;
        uint32_t first_bad = 0;
        for (uint32_t j = 0; j < c.outputs; j++) {
            uint8_t got = (uint8_t)(eval_out_mask[j] ^ out_lambda[j]);
            if (got != exp_bits[j]) {
                if (mismatches == 0)
                    first_bad = j;
                mismatches++;
            }
        }
        if (mismatches != 0) {
            uint32_t w = out_base + first_bad;
            uint8_t got = (uint8_t)(eval_out_mask[first_bad] ^
                                    out_lambda[first_bad]);
            fprintf(stderr,
                    "FAIL circuit=%s vector=%s mismatches=%zu/%u "
                    "first_out=%u (wire=%u exp=%u got=%u)\n",
                    base_name(bristol_path), base_name(vec_paths[v]),
                    mismatches, c.outputs, first_bad, w,
                    (unsigned)exp_bits[first_bad], (unsigned)got);
            gc_ctx_free(&ctx);
            status = 1;
            break;
        }

        double garble_ms = (double)(t1 - t0) / 1e6;
        double eval_ms = (double)(t2 - t1) / 1e6;
        printf(
            "PASS circuit=%s vector=%s backend=%s mode=%s inputs=%u "
            "outputs=%u ands=%zu layers=%zu garble_ms=%.3f eval_ms=%.3f\n",
            base_name(bristol_path), base_name(vec_paths[v]),
            gc_backend_name(ctx.backend),
            use_compiled ? "compiled" : "uncompiled", c.inputs, c.outputs,
            c.ands, c.layers, garble_ms, eval_ms);
        fflush(stdout);
        gc_ctx_free(&ctx);
    }

    rows_free(rows);
    dealer_material_free(m);
    free(out_masked);
    free(out_active);
    free(out_zero);
    free(masked);
    free(active);
    free(zero);
    free(out_lambda);
    free(exp_bits);
    free(in_bits);
    gc_compiled_free(cc);
    gc_circuit_free(&c);
    return status;
}

static int run_bench_circuit(const char *bristol_path, size_t samples,
                             int use_compiled, const gc_backend *backends,
                             size_t n_backends)
{
    gc_circuit c = {0};
    if (load_bristol(bristol_path, &c) != 0)
        return 1;

    gc_compiled *cc = NULL;
    double compile_ms = 0.0;
    if (use_compiled) {
        uint64_t tc0 = now_ns();
        cc = gc_circuit_compile(&c);
        uint64_t tc1 = now_ns();
        CHECK(cc != NULL);
        compile_ms = (double)(tc1 - tc0) / 1e6;
        fprintf(stderr,
                "compiled: circuit=%s slots=%u mem_mib=%.3f "
                "compile_ms=%.3f\n",
                base_name(bristol_path), gc_compiled_slots(cc),
                (double)gc_compiled_memory(cc) / (1024.0 * 1024.0),
                compile_ms);
    }

    uint8_t *in_bits = allocate(c.inputs, 1);
    gc_block *zero_init = allocate(c.inputs, sizeof(*zero_init));
    gc_block *active_init = allocate(c.inputs, sizeof(*active_init));
    uint8_t *masked_init = allocate(c.inputs, 1);
    gc_block *zero =
        use_compiled ? NULL : allocate(c.wires, sizeof(*zero));
    gc_block *active =
        use_compiled ? NULL : allocate(c.wires, sizeof(*active));
    uint8_t *masked = use_compiled ? NULL : allocate(c.wires, 1);
    gc_block *out_zero =
        use_compiled ? allocate(c.outputs, sizeof(*out_zero)) : NULL;
    gc_block *out_active =
        use_compiled ? allocate(c.outputs, sizeof(*out_active)) : NULL;
    uint8_t *out_masked = use_compiled ? allocate(c.outputs, 1) : NULL;
    dealer_material m = dealer_material_new(c.ands);
    gc_rows rows = rows_new(c.ands);
    double *g_ns = allocate(samples, sizeof(*g_ns));
    double *e_ns = allocate(samples, sizeof(*e_ns));

    rng_seed(UINT64_C(0x13198a2e03707344));
    for (uint32_t i = 0; i < c.inputs; i++)
        in_bits[i] = (uint8_t)(random64() & 1);
    gc_block d2 = random_block();
    d2.lo |= UINT64_C(3);
    gc_block seed = random_block();

    build_dealer_material(&c, d2, in_bits, m, zero_init, active_init,
                          masked_init, NULL);

    for (size_t bi = 0; bi < n_backends; bi++) {
        gc_backend b = backends[bi];
        if (!gc_backend_available(b))
            continue;
        gc_ctx ctx;
        uint64_t ts0 = now_ns();
        CHECK(gc_ctx_init(&ctx, seed, d2, c.ands, b) == 0);
        uint64_t ts1 = now_ns();
        double setup_ms = (double)(ts1 - ts0) / 1e6;

        /* Warm-up iteration and output label-invariant check. */
        if (use_compiled) {
            CHECK(gc_compiled_garble(&ctx, cc, m.g, rows, zero_init,
                                     out_zero) == 0);
            CHECK(gc_compiled_evaluate(&ctx, cc, m.e, rows, active_init,
                                       masked_init, out_active,
                                       out_masked) == 0);
            for (uint32_t j = 0; j < c.outputs; j++) {
                CHECK(gc_label_check(out_zero[j], out_active[j],
                                     out_masked[j], d2));
            }
        } else {
            memcpy(zero, zero_init, c.inputs * sizeof(*zero));
            memcpy(active, active_init, c.inputs * sizeof(*active));
            memcpy(masked, masked_init, c.inputs);
            CHECK(gc_circuit_garble(&ctx, &c, m.g, rows, zero) == 0);
            CHECK(gc_circuit_evaluate(&ctx, &c, m.e, rows, active,
                                      masked) == 0);
            uint32_t out_base = c.wires - c.outputs;
            for (uint32_t j = 0; j < c.outputs; j++) {
                uint32_t w = out_base + j;
                CHECK(gc_label_check(zero[w], active[w], masked[w], d2));
            }
        }

        for (size_t s = 0; s < samples; s++) {
            if (use_compiled) {
                uint64_t t0 = now_ns();
                CHECK(gc_compiled_garble(&ctx, cc, m.g, rows, zero_init,
                                         out_zero) == 0);
                uint64_t t1 = now_ns();
                g_ns[s] = (double)(t1 - t0);
                if (c.outputs)
                    bench_sink ^= out_zero[c.outputs - 1].lo;

                uint64_t t2 = now_ns();
                CHECK(gc_compiled_evaluate(&ctx, cc, m.e, rows,
                                           active_init, masked_init,
                                           out_active, out_masked) == 0);
                uint64_t t3 = now_ns();
                e_ns[s] = (double)(t3 - t2);
                if (c.outputs)
                    bench_sink ^= out_active[c.outputs - 1].hi ^
                                  out_masked[c.outputs - 1];
            } else {
                memcpy(zero, zero_init, c.inputs * sizeof(*zero));
                uint64_t t0 = now_ns();
                CHECK(gc_circuit_garble(&ctx, &c, m.g, rows, zero) == 0);
                uint64_t t1 = now_ns();
                g_ns[s] = (double)(t1 - t0);
                bench_sink ^= zero[c.wires - 1].lo;

                memcpy(active, active_init, c.inputs * sizeof(*active));
                memcpy(masked, masked_init, c.inputs);
                uint64_t t2 = now_ns();
                CHECK(gc_circuit_evaluate(&ctx, &c, m.e, rows, active,
                                          masked) == 0);
                uint64_t t3 = now_ns();
                e_ns[s] = (double)(t3 - t2);
                bench_sink ^= active[c.wires - 1].hi ^ masked[c.wires - 1];
            }
        }

        double med_g_ns = median_of(g_ns, samples);
        double med_e_ns = median_of(e_ns, samples);
        double ands = c.ands ? (double)c.ands : 1.0;
        printf("%s,%s,%u,%zu,%zu,%zu,%.3f,%.3f,%.3f,%.3f,%.3f\n",
               base_name(bristol_path), gc_backend_name(ctx.backend),
               c.wires, c.ands, c.layers, samples, setup_ms,
               med_g_ns / ands, med_g_ns / 1e6, med_e_ns / ands,
               med_e_ns / 1e6);
        fflush(stdout);
        gc_ctx_free(&ctx);
    }

    free(e_ns);
    free(g_ns);
    rows_free(rows);
    dealer_material_free(m);
    free(out_masked);
    free(out_active);
    free(out_zero);
    free(masked);
    free(active);
    free(zero);
    free(masked_init);
    free(active_init);
    free(zero_init);
    free(in_bits);
    gc_compiled_free(cc);
    gc_circuit_free(&c);
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s [--backend NAME] [--uncompiled] <circuit.bristol> "
            "<vector1.txt> [vector2.txt ...]\n"
            "  %s --bench N [--backend NAME] [--uncompiled] "
            "<circuit1.bristol> [circuit2.bristol ...]\n"
            "Backends: auto, ref, aesni-avx2, vaes-avx512, neon\n",
            prog, prog);
}

int main(int argc, char **argv)
{
    size_t bench_samples = 0;
    int have_backend = 0;
    int use_compiled = 1;
    gc_backend backend = GC_AUTO;
    int argi = 1;

    while (argi < argc && argv[argi][0] == '-') {
        if (strcmp(argv[argi], "--bench") == 0) {
            if (argi + 1 >= argc) {
                usage(argv[0]);
                return 2;
            }
            char *end = NULL;
            unsigned long n = strtoul(argv[argi + 1], &end, 10);
            if (!end || *end != '\0' || n == 0) {
                fprintf(stderr, "invalid --bench sample count: %s\n",
                        argv[argi + 1]);
                return 2;
            }
            bench_samples = (size_t)n;
            argi += 2;
        } else if (strcmp(argv[argi], "--backend") == 0) {
            if (argi + 1 >= argc ||
                parse_backend(argv[argi + 1], &backend) != 0) {
                fprintf(stderr, "invalid --backend: %s\n",
                        argi + 1 < argc ? argv[argi + 1] : "(missing)");
                return 2;
            }
            have_backend = 1;
            argi += 2;
        } else if (strcmp(argv[argi], "--uncompiled") == 0) {
            use_compiled = 0;
            argi += 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (bench_samples > 0) {
        if (argi >= argc) {
            usage(argv[0]);
            return 2;
        }
        gc_backend list[4];
        size_t n_backends = 0;
        if (have_backend && backend != GC_AUTO) {
            if (!gc_backend_available(backend)) {
                fprintf(stderr, "backend not available on this CPU: %s\n",
                        gc_backend_name(backend));
                return 1;
            }
            list[n_backends++] = backend;
        } else {
            if (gc_backend_available(GC_AVX2))
                list[n_backends++] = GC_AVX2;
            if (gc_backend_available(GC_VAES512))
                list[n_backends++] = GC_VAES512;
            if (n_backends == 0 && gc_backend_available(GC_NEON))
                list[n_backends++] = GC_NEON;
            if (n_backends == 0)
                list[n_backends++] = GC_REF;
        }
        puts(
            "circuit,backend,wires,ands,layers,samples,setup_ms,"
            "garble_ns_per_and,garble_ms,eval_ns_per_and,eval_ms");
        fflush(stdout);
        for (int i = argi; i < argc; i++) {
            if (run_bench_circuit(argv[i], bench_samples, use_compiled,
                                  list, n_backends) != 0)
                return 1;
        }
        fprintf(stderr, "bench_checksum: %llu\n",
                (unsigned long long)bench_sink);
        return 0;
    }

    if (argi + 2 > argc) {
        usage(argv[0]);
        return 2;
    }
    return run_verify(argv[argi], backend, use_compiled, argc - argi - 1,
                      argv + argi + 1);
}
