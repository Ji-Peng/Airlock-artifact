#define _POSIX_C_SOURCE 200809L
#include <stdlib.h>
#include <time.h>

#include "../../tests/gc/keccak_fixture.h"

/* Statistical parameter of the truncated per-gate rows; GC_RHO overrides
 * the default 64. */
static unsigned bench_rho(void)
{
    const char *v = getenv("GC_RHO");
    unsigned r = v ? (unsigned)strtoul(v, NULL, 10) : 64U;
    return (r >= 1 && r <= 125) ? r : 64U;
}
#if defined(__x86_64__)
#    include <x86intrin.h>
#endif
static volatile uint64_t checksum;
static uint64_t now(void)
{
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC_RAW, &t));
    return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}
static uint64_t ticks(void)
{
#if defined(__x86_64__)
    _mm_lfence();
    return __rdtsc();
#else
    return 0;
#endif
}
static int cmp(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static double median(double a[11])
{
    qsort(a, 11, sizeof(*a), cmp);
    return a[5];
}
static void run(gc_backend backend, size_t size, int whole, int wrk)
{
    size_t n = whole ? 1600 * size : size, ands = whole ? 24 * n : n;
    unsigned repeats = backend == GC_REF ? 1
                       : whole           ? (size == 1 ? 4 : 1)
                                         : (size == 1600 ? 128 : 16);
    gc_block d1 = {1, 17}, d2 = {3, 19}, seed = {23, 29};
    gc_block *a = allocate(n, sizeof(*a)), *b = allocate(n, sizeof(*b)),
             *out = allocate(n, sizeof(*out)),
             *active = allocate(n, sizeof(*active));
    gc_block *eva = allocate(n, sizeof(*eva)),
             *evb = allocate(n, sizeof(*evb));
    uint8_t *la = allocate(n, 1), *lb = allocate(n, 1),
            *lg = allocate(n, 1);
    test_material m = material_new(ands);
    test_share *shares = whole ? allocate(n, sizeof(*shares)) : NULL;
    for (size_t i = 0; i < n; i++) {
        a[i] = random_block();
        b[i] = random_block();
        la[i] = (uint8_t)(random64() & 1);
        lb[i] = (uint8_t)(random64() & 1);
        eva[i] = gc_xor(a[i], gc_select(d2, la[i]));
        evb[i] = gc_xor(b[i], gc_select(d2, lb[i]));
        if (whole)
            b[i] = gc_xor(a[i], gc_select(d2, la[i]));
        if (whole)
            shares[i] = share_generate(0, d1, d2);
        else {
            test_share aa = share_generate(0, d1, d2),
                       bb = share_generate(0, d1, d2),
                       sig = share_generate(0, d1, d2),
                       o = share_generate(0, d1, d2);
            material_put(m, i, aa, bb, sig, o, d2);
        }
    }
    if (whole)
        keccak_material(size, shares, m, d1, d2);
    gc_rows rows = rows_new(ands);
    gc_ctx ctx;
    gc_wrk_ctx wc;
    gc_wrk_rows wr = wrk ? wrk_rows_new(ands) : (gc_wrk_rows){0};
    double prep[11];
    for (unsigned r = 0; r < 11; r++) {
        uint64_t t = now();
        if (wrk)
            CHECK(!gc_wrk_ctx_init(&wc, seed, ands, bench_rho(), backend));
        else
            CHECK(!gc_ctx_init(&ctx, seed, d2, ands, backend));
        prep[r] = (double)(now() - t) / ands;
        if (r < 10) {
            if (wrk)
                gc_wrk_ctx_free(&wc);
            else
                gc_ctx_free(&ctx);
        }
    }
    double gn[11], en[11], gt[11], et[11];
    for (unsigned r = 0; r < 12; r++) {
        uint64_t t = now(), cy = ticks();
        for (unsigned j = 0; j < repeats; j++) {
            if (whole) {
                memcpy(out, a, n * sizeof(*a));
                if (wrk)
                    CHECK(!gc_keccak_wrk_garble(&wc, d2, size, m.g, m.macs,
                                                wr, out));
                else
                    CHECK(!gc_keccak_garble(&ctx, size, m.g, rows, out));
            } else if (wrk)
                gc_wrk_garble(&wc, d2, 0, n, a, b, m.g, m.macs, wr, out);
            else
                gc_garble(&ctx, 0, n, a, b, m.g, rows, out);
        }
        uint64_t dc = ticks() - cy, dn = now() - t;
        if (r) {
            gn[r - 1] = (double)dn / (ands * repeats);
            gt[r - 1] = (double)dc / (ands * repeats);
        }
        checksum ^= out[0].lo;
        t = now();
        cy = ticks();
        for (unsigned j = 0; j < repeats; j++) {
            if (whole) {
                memcpy(active, b, n * sizeof(*b));
                memcpy(lg, la, n);
                if (wrk) {
                    size_t failure;
                    CHECK(!gc_keccak_wrk_evaluate(&wc, d1, size, m.e,
                                                  m.auth, wr, active, lg,
                                                  &failure));
                } else
                    CHECK(!gc_keccak_evaluate(&ctx, size, m.e, rows,
                                              active, lg));
            } else if (wrk)
                CHECK(gc_wrk_evaluate(&wc, d1, 0, n, eva, evb, la, lb, m.e,
                                      m.auth, wr, active, lg) == SIZE_MAX);
            else
                gc_evaluate(&ctx, 0, n, eva, evb, la, lb, m.e, rows,
                            active, lg);
        }
        dc = ticks() - cy;
        dn = now() - t;
        if (r) {
            en[r - 1] = (double)dn / (ands * repeats);
            et[r - 1] = (double)dc / (ands * repeats);
        }
        checksum ^= active[0].hi;
    }
    size_t payload =
        32 * ands + (whole ? 24 : 1) *
                        ((n * (wrk ? 3 * (bench_rho() + 1) : 1) + 7) / 8);
    printf("%s,%zu,%zu,%s,%s,%zu,%.6f,%.3f,%.3f,%.3f,%.3f,%.3f\n",
           whole ? "keccak" : "and", size, ands,
           gc_backend_name(wrk ? wc.hash.backend : ctx.backend),
           wrk ? "WRK" : "KRRW", payload, (double)payload / ands,
           median(gn), median(en), median(gt), median(et), median(prep));
    fflush(stdout);
    if (wrk) {
        gc_wrk_ctx_free(&wc);
        wrk_rows_free(wr);
    } else
        gc_ctx_free(&ctx);
    rows_free(rows);
    free(m.storage);
    free(eva);
    free(evb);
    free(a);
    free(b);
    free(out);
    free(active);
    free(la);
    free(lb);
    free(lg);
    free(shares);
}
int main(int argc, char **argv)
{
    fprintf(stderr,
            "Compiler: %s\nSamples: 11 after warm-up; single thread; TSC "
            "ticks are reference cycles, not core cycles.\n",
            __VERSION__);
    FILE *f = fopen("/proc/cpuinfo", "r");
    if (f) {
        char line[4096];
        int model = 0, flags = 0;
        while (fgets(line, sizeof(line), f)) {
            if (!model && !strncmp(line, "model name", 10)) {
                fputs(line, stderr);
                model = 1;
            }
            if (!flags && !strncmp(line, "flags", 5)) {
                fputs(line, stderr);
                flags = 1;
            }
            if (model && flags)
                break;
        }
        fclose(f);
    }
    puts(
        "workload,batch,ands,backend,mode,payload_bytes,payload_bytes_per_"
        "and,garble_ns_per_and,evaluate_ns_per_"
        "and,garble_tsc_per_and,evaluate_tsc_per_and,public_setup_ns_per_"
        "and");
    for (gc_backend b = GC_REF; b <= GC_NEON; b++)
        if (gc_backend_available(b)) {
            if (argc > 1 && strcmp(argv[1], gc_backend_name(b)))
                continue;
            for (int wrk = 0; wrk < 2; wrk++) {
                run(b, 1600, 0, wrk);
                run(b, 27200, 0, wrk);
                if (argc < 3) {
                    run(b, 1, 1, wrk);
                    run(b, 17, 1, wrk);
                }
            }
        }
    fprintf(stderr, "checksum: %llu\n", (unsigned long long)checksum);
    return 0;
}
