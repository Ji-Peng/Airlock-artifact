#define _POSIX_C_SOURCE 200809L

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__x86_64__) || defined(_M_X64)
#    include <x86intrin.h>
#endif

#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define WARMUP_ITERS 100
#define BENCH_ITERS 1000

static volatile uint64_t bench_sink = 0;

static uint64_t rng_state = 0x6a09e667f3bcc908ULL;

static uint64_t splitmix64_next(void)
{
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

int randombytes(uint8_t *out, size_t outlen)
{
    size_t i = 0;
    while (i < outlen) {
        uint64_t r = splitmix64_next();
        size_t take = (outlen - i < sizeof(r)) ? (outlen - i) : sizeof(r);
        memcpy(out + i, &r, take);
        i += take;
    }
    return 0;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
#if defined(CLOCK_MONOTONIC_RAW)
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0)
        exit(EXIT_FAILURE);
#else
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        exit(EXIT_FAILURE);
#endif
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

#if defined(__x86_64__) || defined(_M_X64)
#    define CYCLE_SOURCE "rdtsc"
static uint64_t read_cycles(void)
{
    _mm_lfence();
    uint64_t t = __rdtsc();
    _mm_lfence();
    return t;
}
#elif defined(__aarch64__)
#    define CYCLE_SOURCE "cntvct_el0"
static uint64_t read_cycles(void)
{
    uint64_t t;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(t));
    return t;
}
#else
#    define CYCLE_SOURCE "clock_gettime_ns"
static uint64_t read_cycles(void)
{
    return now_ns();
}
#endif

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

typedef struct {
    double q1;
    double median;
    double q3;
} stats_t;

static stats_t compute_stats(uint64_t samples[BENCH_ITERS])
{
    stats_t st;
    qsort(samples, BENCH_ITERS, sizeof(samples[0]), cmp_u64);
    st.q1 = 0.5 * (double)(samples[BENCH_ITERS / 4 - 1] +
                           samples[BENCH_ITERS / 4]);
    st.median = 0.5 * (double)(samples[BENCH_ITERS / 2 - 1] +
                               samples[BENCH_ITERS / 2]);
    st.q3 = 0.5 * (double)(samples[(3 * BENCH_ITERS) / 4 - 1] +
                           samples[(3 * BENCH_ITERS) / 4]);
    return st;
}

typedef struct {
    const char *name;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
} mlkem_ops;

static const mlkem_ops schemes[3] = {
    {"ML-KEM-512", mlkem512_keypair, mlkem512_enc, mlkem512_dec},
    {"ML-KEM-768", mlkem768_keypair, mlkem768_enc, mlkem768_dec},
    {"ML-KEM-1024", mlkem1024_keypair, mlkem1024_enc, mlkem1024_dec},
};

static void check_rc(int rc, const char *scheme, const char *op)
{
    if (rc != 0) {
        fprintf(stderr, "ERROR: %s %s returned %d\n", scheme, op, rc);
        exit(EXIT_FAILURE);
    }
}

static void print_row(const char *scheme, const char *op, stats_t cyc,
                      stats_t ns)
{
    printf("%s,%s,%s,%s,%d,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f\n", scheme, op,
           TDEC_MLKEM_BACKEND_NAME, CYCLE_SOURCE, BENCH_ITERS, cyc.q1,
           cyc.median, cyc.q3, ns.q1, ns.median, ns.q3);
}

static void bench_scheme(const mlkem_ops *s)
{
    uint8_t pk[MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss_enc[MLKEM_BYTES];
    uint8_t ss_dec[MLKEM_BYTES];
    uint64_t cyc_samples[BENCH_ITERS];
    uint64_t ns_samples[BENCH_ITERS];
    int rc;

    /* KeyGen */
    for (unsigned i = 0; i < WARMUP_ITERS; i++) {
        rc = s->keypair(pk, sk);
        check_rc(rc, s->name, "keygen");
    }
    for (unsigned i = 0; i < BENCH_ITERS; i++) {
        uint64_t n0 = now_ns();
        uint64_t c0 = read_cycles();
        rc = s->keypair(pk, sk);
        uint64_t c1 = read_cycles();
        uint64_t n1 = now_ns();
        check_rc(rc, s->name, "keygen");
        cyc_samples[i] = c1 - c0;
        ns_samples[i] = n1 - n0;
        bench_sink ^= pk[0] ^ sk[0];
    }
    print_row(s->name, "keygen", compute_stats(cyc_samples),
              compute_stats(ns_samples));

    /* Encaps */
    for (unsigned i = 0; i < WARMUP_ITERS; i++) {
        rc = s->enc(ct, ss_enc, pk);
        check_rc(rc, s->name, "encaps");
    }
    for (unsigned i = 0; i < BENCH_ITERS; i++) {
        uint64_t n0 = now_ns();
        uint64_t c0 = read_cycles();
        rc = s->enc(ct, ss_enc, pk);
        uint64_t c1 = read_cycles();
        uint64_t n1 = now_ns();
        check_rc(rc, s->name, "encaps");
        cyc_samples[i] = c1 - c0;
        ns_samples[i] = n1 - n0;
        bench_sink ^= ct[0] ^ ss_enc[0];
    }
    print_row(s->name, "encaps", compute_stats(cyc_samples),
              compute_stats(ns_samples));

    /* Decaps */
    rc = s->dec(ss_dec, ct, sk);
    check_rc(rc, s->name, "decaps");
    if (memcmp(ss_enc, ss_dec, MLKEM_BYTES) != 0) {
        fprintf(stderr, "ERROR: %s decaps sanity mismatch\n", s->name);
        exit(EXIT_FAILURE);
    }
    for (unsigned i = 0; i < WARMUP_ITERS; i++) {
        rc = s->dec(ss_dec, ct, sk);
        check_rc(rc, s->name, "decaps");
    }
    for (unsigned i = 0; i < BENCH_ITERS; i++) {
        uint64_t n0 = now_ns();
        uint64_t c0 = read_cycles();
        rc = s->dec(ss_dec, ct, sk);
        uint64_t c1 = read_cycles();
        uint64_t n1 = now_ns();
        check_rc(rc, s->name, "decaps");
        cyc_samples[i] = c1 - c0;
        ns_samples[i] = n1 - n0;
        bench_sink ^= ss_dec[0];
    }
    print_row(s->name, "decaps", compute_stats(cyc_samples),
              compute_stats(ns_samples));
}

int main(void)
{
    printf(
        "scheme,op,backend,cycle_source,iters,"
        "cycles_q1,cycles_median,cycles_q3,"
        "ns_q1,ns_median,ns_q3\n");
    for (size_t i = 0; i < 3; i++) {
        bench_scheme(&schemes[i]);
    }
    return 0;
}
