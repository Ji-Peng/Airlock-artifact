/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Benchmark for src/lattice: measures single-core latency (cycles and ns,
 * median and IQR of 1000 runs) for lat_w_share (party 0 and party 1),
 * linear re-encryption map L (lat_reenc_eval), key expansion
 * (lat_reenc_key_init), and batch interval bound extraction
 * (lat_reenc_compare_bounds_all) across ML-KEM-512, 768, and 1024.
 */

#if defined(__linux__)
#    define _GNU_SOURCE
#else
#    define _POSIX_C_SOURCE 200809L
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lattice.h"

#if defined(__linux__)
#    include <sched.h>
#endif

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

#define WARMUP_ITERS 200U
#define BENCH_ITERS 1000U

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

static uint16_t rand_mod_q(void)
{
    return (uint16_t)(splitmix64_next() % LAT_Q);
}

static uint64_t now_ns(void)
{
    struct timespec ts;
#if defined(CLOCK_MONOTONIC_RAW)
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        exit(EXIT_FAILURE);
    }
#else
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        exit(EXIT_FAILURE);
    }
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

static void pin_to_cpu(int cpu_id)
{
#if defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET((unsigned)cpu_id, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        fprintf(stderr, "WARNING: failed to pin to cpu %d\n", cpu_id);
    }
#else
    (void)cpu_id;
#endif
}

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
    st.q1 = 0.5 * (double)(samples[BENCH_ITERS / 4U - 1U] +
                           samples[BENCH_ITERS / 4U]);
    st.median = 0.5 * (double)(samples[BENCH_ITERS / 2U - 1U] +
                               samples[BENCH_ITERS / 2U]);
    st.q3 = 0.5 * (double)(samples[(3U * BENCH_ITERS) / 4U - 1U] +
                           samples[(3U * BENCH_ITERS) / 4U]);
    return st;
}

typedef struct {
    const char *name;
    lat_paramset_t ps;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
} bench_scheme_t;

static const bench_scheme_t schemes[3] = {
    {"ML-KEM-512", LAT_MLKEM_512, mlkem512_keypair, mlkem512_enc},
    {"ML-KEM-768", LAT_MLKEM_768, mlkem768_keypair, mlkem768_enc},
    {"ML-KEM-1024", LAT_MLKEM_1024, mlkem1024_keypair, mlkem1024_enc},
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
    printf("%s,%s,%s,%s,%u,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f\n", scheme, op,
           lat_backend_name(), CYCLE_SOURCE, BENCH_ITERS, cyc.q1,
           cyc.median, cyc.q3, ns.q1, ns.median, ns.q3);
}

static void bench_one_scheme(const bench_scheme_t *s)
{
    lat_params_t p;
    check_rc(lat_params_get(s->ps, &p), s->name, "params_get");

    uint8_t ek[MLKEM1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss[MLKEM_BYTES];
    uint16_t s_hat[LAT_MAX_K * LAT_N];
    uint16_t s0[LAT_MAX_K * LAT_N];
    uint16_t s1[LAT_MAX_K * LAT_N];
    uint16_t w_out[LAT_N];
    uint16_t x_in[(2U * LAT_MAX_K + 2U) * LAT_N];
    uint16_t l_out[(LAT_MAX_K + 1U) * LAT_N];
    lat_interval_t bounds[(LAT_MAX_K + 1U) * LAT_N];
    lat_sk_share_t sh0;
    lat_sk_share_t sh1;
    lat_reenc_key_t key;
    uint64_t cyc_samples[BENCH_ITERS];
    uint64_t ns_samples[BENCH_ITERS];

    check_rc(s->keypair(ek, sk), s->name, "keypair");
    check_rc(s->enc(ct, ss, ek), s->name, "enc");
    check_rc(lat_dk_pke_decode(s->ps, sk, s_hat), s->name,
             "dk_pke_decode");

    size_t k_coeffs = (size_t)p.k * LAT_N;
    for (size_t j = 0; j < k_coeffs; j++) {
        s0[j] = rand_mod_q();
        s1[j] = (uint16_t)((s_hat[j] + LAT_Q - s0[j]) % LAT_Q);
    }
    check_rc(lat_sk_share_init_ntt(&sh0, s->ps, s0), s->name,
             "init_ntt_0");
    check_rc(lat_sk_share_init_ntt(&sh1, s->ps, s1), s->name,
             "init_ntt_1");
    check_rc(lat_reenc_key_init(&key, s->ps, ek), s->name,
             "reenc_key_init");

    size_t n_in = p.reenc_in_polys * LAT_N;
    for (size_t j = 0; j < n_in; j++) {
        x_in[j] = rand_mod_q();
    }

    /* 1. lat_w_share (party 0: v - (s^0)^T u) */
    for (unsigned i = 0; i < WARMUP_ITERS; i++) {
        check_rc(lat_w_share(0U, &sh0, ct, w_out), s->name, "w_share_p0");
    }
    for (unsigned i = 0; i < BENCH_ITERS; i++) {
        uint64_t n0 = now_ns();
        uint64_t c0 = read_cycles();
        int rc = lat_w_share(0U, &sh0, ct, w_out);
        uint64_t c1 = read_cycles();
        uint64_t n1 = now_ns();
        check_rc(rc, s->name, "w_share_p0");
        cyc_samples[i] = c1 - c0;
        ns_samples[i] = n1 - n0;
        bench_sink ^= w_out[i & 255U];
    }
    print_row(s->name, "lat_w_share_p0", compute_stats(cyc_samples),
              compute_stats(ns_samples));

    /* 2. lat_w_share (party 1: -(s^1)^T u) */
    for (unsigned i = 0; i < WARMUP_ITERS; i++) {
        check_rc(lat_w_share(1U, &sh1, ct, w_out), s->name, "w_share_p1");
    }
    for (unsigned i = 0; i < BENCH_ITERS; i++) {
        uint64_t n0 = now_ns();
        uint64_t c0 = read_cycles();
        int rc = lat_w_share(1U, &sh1, ct, w_out);
        uint64_t c1 = read_cycles();
        uint64_t n1 = now_ns();
        check_rc(rc, s->name, "w_share_p1");
        cyc_samples[i] = c1 - c0;
        ns_samples[i] = n1 - n0;
        bench_sink ^= w_out[i & 255U];
    }
    print_row(s->name, "lat_w_share_p1", compute_stats(cyc_samples),
              compute_stats(ns_samples));

    /* 3. Linear re-encryption map L(x) with cached (A^T, t_hat) */
    for (unsigned i = 0; i < WARMUP_ITERS; i++) {
        check_rc(lat_reenc_eval_flat(&key, x_in, l_out), s->name,
                 "reenc_eval");
    }
    for (unsigned i = 0; i < BENCH_ITERS; i++) {
        uint64_t n0 = now_ns();
        uint64_t c0 = read_cycles();
        int rc = lat_reenc_eval_flat(&key, x_in, l_out);
        uint64_t c1 = read_cycles();
        uint64_t n1 = now_ns();
        check_rc(rc, s->name, "reenc_eval");
        cyc_samples[i] = c1 - c0;
        ns_samples[i] = n1 - n0;
        bench_sink ^= l_out[i & 255U];
    }
    print_row(s->name, "lat_reenc_L", compute_stats(cyc_samples),
              compute_stats(ns_samples));

    /* 4. One-time key expansion (lat_reenc_key_init) */
    for (unsigned i = 0; i < WARMUP_ITERS; i++) {
        check_rc(lat_reenc_key_init(&key, s->ps, ek), s->name, "key_init");
    }
    for (unsigned i = 0; i < BENCH_ITERS; i++) {
        uint64_t n0 = now_ns();
        uint64_t c0 = read_cycles();
        int rc = lat_reenc_key_init(&key, s->ps, ek);
        uint64_t c1 = read_cycles();
        uint64_t n1 = now_ns();
        check_rc(rc, s->name, "key_init");
        cyc_samples[i] = c1 - c0;
        ns_samples[i] = n1 - n0;
        bench_sink ^= (uint64_t)(uint16_t)key.buf[key.pad_i16];
    }
    print_row(s->name, "lat_reenc_key_init", compute_stats(cyc_samples),
              compute_stats(ns_samples));

    /* 5. Batch cyclic interval bounds over all (k + 1) * 256 coeffs */
    for (unsigned i = 0; i < WARMUP_ITERS; i++) {
        check_rc(lat_reenc_compare_bounds_all(s->ps, ct, l_out, bounds),
                 s->name, "bounds_all");
    }
    for (unsigned i = 0; i < BENCH_ITERS; i++) {
        uint64_t n0 = now_ns();
        uint64_t c0 = read_cycles();
        int rc = lat_reenc_compare_bounds_all(s->ps, ct, l_out, bounds);
        uint64_t c1 = read_cycles();
        uint64_t n1 = now_ns();
        check_rc(rc, s->name, "bounds_all");
        cyc_samples[i] = c1 - c0;
        ns_samples[i] = n1 - n0;
        bench_sink ^= bounds[i & 255U].lo;
    }
    print_row(s->name, "lat_bounds_all_shifted",
              compute_stats(cyc_samples), compute_stats(ns_samples));

    lat_sk_share_clear(&sh0);
    lat_sk_share_clear(&sh1);
}

int main(int argc, char **argv)
{
    int cpu = 0;
    int do_pin = 1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-pin") == 0) {
            do_pin = 0;
        } else if (strcmp(argv[i], "--cpu") == 0 && i + 1 < argc) {
            cpu = atoi(argv[++i]);
        }
    }
    if (do_pin) {
        pin_to_cpu(cpu);
    }

    printf(
        "scheme,op,backend,cycle_source,iters,"
        "cycles_q1,cycles_median,cycles_q3,"
        "ns_q1,ns_median,ns_q3\n");
    for (size_t i = 0; i < 3U; i++) {
        bench_one_scheme(&schemes[i]);
    }
    return EXIT_SUCCESS;
}
