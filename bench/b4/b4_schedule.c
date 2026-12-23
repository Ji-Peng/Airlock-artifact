/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Online communication-schedule re-implementation of the semi-honest
 * baseline [schedule from the published protocol] over the tdec_net TCP
 * transport and receive-side WAN link emulator.
 *
 * NOTE: This program is a faithful schedule re-implementation of a
 * published semi-honest threshold ML-KEM protocol (two active parties,
 * t = 2, binary extension field GF(2^2), arithmetic field F_q with
 * q = 3329), NOT the upstream codebase. It transfers payloads of the
 * exact per-round byte sizes over blocking TCP using tdec_net_exchange()
 * with labelled flights and burns calibrated per-round local online
 * compute via a monotonic-clock busy wait.
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "net.h"

#define B4_MAX_ROUNDS 300U
#define B4_MAX_FLIGHTS 12U
#define B4_MAX_ROUND_BYTES 16384U
#define B4_KAPPA 2U
#define B4_FQ_BITS 12U

typedef struct {
    size_t bytes;
    uint64_t compute_ns;
    uint32_t flight_idx;
    uint64_t fq_elems;
    uint64_t bin_elems;
} b4_round_t;

typedef struct {
    int paramset;
    size_t n_rounds;
    size_t n_flights;
    const char *flight_labels[B4_MAX_FLIGHTS];
    size_t flight_start[B4_MAX_FLIGHTS];
    size_t flight_len[B4_MAX_FLIGHTS];
    b4_round_t rounds[B4_MAX_ROUNDS];
    uint64_t total_bytes_per_party;
    uint64_t total_compute_ns;
    uint64_t total_fq_elems;
    uint64_t total_bin_elems;
} b4_schedule_t;

typedef struct {
    int paramset;
    size_t k;
    size_t fb_blocks;
    size_t prf_s1_rounds;
    size_t prf_s1_sponges;
    size_t prf_s2_rounds;
    size_t prf_s2_sponges;
    uint64_t b2a_bits;
    uint64_t expected_rounds;
    uint64_t expected_fq_elems;
    uint64_t expected_bin_elems;
    uint64_t expected_bytes_per_party;
    /*
     * Per-party online local compute (nanoseconds), calibrated from the
     * published reference simulator on the local host (excluding dealer
     * triple/mask preprocessing).
     */
    uint64_t setup_ns;
    uint64_t fb_total_ns;
    uint64_t decode_total_ns;
    uint64_t g_total_ns;
    uint64_t prf_total_ns;
    uint64_t b2a_ns;
    uint64_t reenc_ns;
    uint64_t eq_total_ns;
    uint64_t mux_ns;
    uint64_t rec_ns;
    uint64_t target_online_ns;
} b4_param_spec_t;

static const b4_param_spec_t *b4_get_spec(int paramset)
{
    static const b4_param_spec_t specs[3] = {
        {
            512,        2U,         6U,          24U,        5U,
            24U,        2U,         6400ULL,     146ULL,     1024ULL,
            1176062ULL, 295553ULL,  26700ULL,    5262000ULL, 361000ULL,
            902000ULL,  6022000ULL, 223000ULL,   202000ULL,  827000ULL,
            5000ULL,    2000ULL,    13966000ULL,
        },
        {
            768,        3U,         9U,          24U,        7U,
            0U,         0U,         7424ULL,     218ULL,     1280ULL,
            1431038ULL, 359680ULL,  49400ULL,    7916000ULL, 375000ULL,
            890000ULL,  6005000ULL, 252000ULL,   330000ULL,  1157000ULL,
            5300ULL,    2400ULL,    17167000ULL,
        },
        {
            1024,       4U,         12U,         24U,         9U,
            0U,         0U,         9472ULL,     290ULL,      1536ULL,
            1840638ULL, 462465ULL,  78300ULL,    10580000ULL, 371000ULL,
            897000ULL,  7947000ULL, 309000ULL,   478000ULL,   1458000ULL,
            5400ULL,    1900ULL,    22330000ULL,
        },
    };
    size_t i;
    for (i = 0U; i < 3U; i++) {
        if (specs[i].paramset == paramset) {
            return &specs[i];
        }
    }
    return NULL;
}

static void add_flight(b4_schedule_t *sched, const char *label,
                       size_t start, size_t len)
{
    size_t idx = sched->n_flights;
    size_t r;
    sched->flight_labels[idx] = label;
    sched->flight_start[idx] = start;
    sched->flight_len[idx] = len;
    for (r = start; r < start + len; r++) {
        sched->rounds[r].flight_idx = (uint32_t)idx;
    }
    sched->n_flights++;
}

static int b4_build_schedule(int paramset, double compute_scale,
                             b4_schedule_t *sched)
{
    const b4_param_spec_t *sp = b4_get_spec(paramset);
    size_t fb_rounds;
    size_t total_rounds;
    size_t r;
    size_t eq_start;
    size_t eq_and_start;
    size_t main_end;
    size_t m_coeff;
    size_t cur;
    uint64_t raw_sum = 0ULL;
    uint64_t target_ns;
    static const uint64_t decode_ands[5] = {6144ULL, 3072ULL, 1024ULL,
                                            1024ULL, 256ULL};
    static const uint64_t eq_mults[5] = {24ULL, 12ULL, 4ULL, 4ULL, 1ULL};

    if (sp == NULL || sched == NULL || compute_scale < 0.0) {
        return -1;
    }

    memset(sched, 0, sizeof(*sched));
    sched->paramset = paramset;
    fb_rounds = 24U * sp->fb_blocks;
    total_rounds = fb_rounds + 2U;
    if (total_rounds > B4_MAX_ROUNDS) {
        return -1;
    }
    sched->n_rounds = total_rounds;

    /*
     * Fallback branch: SHAKE256(z || c, 32) runs concurrently with the
     * main re-encryption branch from round 0 through fb_rounds - 1.
     */
    for (r = 0U; r < fb_rounds; r++) {
        sched->rounds[r].bin_elems += 2ULL * 1600ULL;
        sched->rounds[r].compute_ns += sp->fb_total_ns / fb_rounds;
    }

    /* Main branch stage 1: decode (6 rounds, concurrent with fallback). */
    r = 0U;
    sched->rounds[r].fq_elems += 256ULL;
    sched->rounds[r].compute_ns +=
        sp->setup_ns + sp->decode_total_ns / 16U;
    r++;
    {
        size_t i;
        uint64_t rem_ns = sp->decode_total_ns - sp->decode_total_ns / 16U;
        uint64_t tot_ands = 11520ULL;
        for (i = 0U; i < 5U; i++) {
            sched->rounds[r].bin_elems += 2ULL * decode_ands[i];
            sched->rounds[r].compute_ns +=
                (rem_ns * decode_ands[i]) / tot_ands;
            r++;
        }
    }
    add_flight(sched, "decode+fallback", 0U, 6U);

    /* Main branch stage 2: G(m' || h) = SHA3-512 (24 rounds). */
    {
        size_t start = r;
        size_t i;
        for (i = 0U; i < 24U; i++) {
            sched->rounds[r].bin_elems += 2ULL * 1600ULL;
            sched->rounds[r].compute_ns += sp->g_total_ns / 24U;
            r++;
        }
        add_flight(sched, "g_hash+fallback", start, 24U);
    }

    /* Main branch stage 3: parallel SHAKE256 PRF sponges. */
    {
        size_t start = r;
        size_t i;
        uint64_t total_sponges =
            (uint64_t)sp->prf_s1_rounds * (uint64_t)sp->prf_s1_sponges +
            (uint64_t)sp->prf_s2_rounds * (uint64_t)sp->prf_s2_sponges;
        for (i = 0U; i < sp->prf_s1_rounds; i++) {
            sched->rounds[r].bin_elems +=
                2ULL * 1600ULL * (uint64_t)sp->prf_s1_sponges;
            sched->rounds[r].compute_ns +=
                (sp->prf_total_ns * (uint64_t)sp->prf_s1_sponges) /
                total_sponges;
            r++;
        }
        for (i = 0U; i < sp->prf_s2_rounds; i++) {
            sched->rounds[r].bin_elems +=
                2ULL * 1600ULL * (uint64_t)sp->prf_s2_sponges;
            sched->rounds[r].compute_ns +=
                (sp->prf_total_ns * (uint64_t)sp->prf_s2_sponges) /
                total_sponges;
            r++;
        }
        add_flight(sched, "prf+fallback", start, r - start);
    }

    /* Main branch stage 4: CBD + Boolean-to-arithmetic conversion (1 r).
     */
    {
        size_t start = r;
        sched->rounds[r].bin_elems += sp->b2a_bits;
        sched->rounds[r].compute_ns += sp->b2a_ns;
        r++;
        add_flight(sched, "b2a+fallback", start, 1U);
    }

    /*
     * Main branch stage 5 (0 rounds): local F_q re-encryption runs after
     * B2A finishes and before compressed-equality opens its masks.
     */
    eq_start = r;
    m_coeff = (sp->k + 1U) * 256U;
    sched->rounds[r].fq_elems += (uint64_t)m_coeff;
    sched->rounds[r].compute_ns += sp->reenc_ns + sp->eq_total_ns / 16U;
    r++;
    {
        size_t i;
        uint64_t rem_ns = sp->eq_total_ns - sp->eq_total_ns / 16U;
        uint64_t tot_ands = 46ULL * (uint64_t)m_coeff - 1ULL;
        for (i = 0U; i < 5U; i++) {
            uint64_t ands = eq_mults[i] * (uint64_t)m_coeff;
            sched->rounds[r].bin_elems += 2ULL * ands;
            sched->rounds[r].compute_ns += (rem_ns * ands) / tot_ands;
            r++;
        }
        add_flight(sched, "eq_cmp+fallback", eq_start, 6U);

        /* Main branch stage 6b: binary AND reduction tree. */
        eq_and_start = r;
        cur = m_coeff;
        while (cur > 1U) {
            size_t half = cur / 2U;
            sched->rounds[r].bin_elems += 2ULL * (uint64_t)half;
            sched->rounds[r].compute_ns +=
                (rem_ns * (uint64_t)half) / tot_ands;
            r++;
            cur = half + (cur % 2U);
        }
        add_flight(sched, "eq_and+fallback", eq_and_start,
                   r - eq_and_start);
    }

    main_end = r;
    if (main_end > fb_rounds) {
        return -1;
    }
    if (main_end < fb_rounds) {
        add_flight(sched, "fallback_tail", main_end, fb_rounds - main_end);
    }

    /* Final MUX (1 round after branch join). */
    sched->rounds[fb_rounds].bin_elems = 2ULL * 256ULL;
    sched->rounds[fb_rounds].compute_ns = sp->mux_ns;
    add_flight(sched, "mux", fb_rounds, 1U);

    /* Final shared-key reconstruction (1 round). */
    sched->rounds[fb_rounds + 1U].bin_elems = 256ULL;
    sched->rounds[fb_rounds + 1U].compute_ns = sp->rec_ns;
    add_flight(sched, "reconstruct", fb_rounds + 1U, 1U);

    /* Pack per-round bits into whole wire bytes and calibrate compute. */
    for (r = 0U; r < total_rounds; r++) {
        uint64_t bits = B4_FQ_BITS * sched->rounds[r].fq_elems +
                        B4_KAPPA * sched->rounds[r].bin_elems;
        size_t bytes = (size_t)((bits + 7ULL) / 8ULL);
        if (bytes == 0U || bytes > B4_MAX_ROUND_BYTES) {
            return -1;
        }
        sched->rounds[r].bytes = bytes;
        sched->total_bytes_per_party += (uint64_t)bytes;
        sched->total_fq_elems += sched->rounds[r].fq_elems;
        sched->total_bin_elems += sched->rounds[r].bin_elems;
        raw_sum += sched->rounds[r].compute_ns;
    }

    target_ns =
        (uint64_t)((double)sp->target_online_ns * compute_scale + 0.5);
    if (raw_sum > 0ULL && target_ns > 0ULL) {
        uint64_t scaled_sum = 0ULL;
        for (r = 0U; r < total_rounds; r++) {
            uint64_t ns =
                (uint64_t)((double)sched->rounds[r].compute_ns *
                               ((double)target_ns / (double)raw_sum) +
                           0.5);
            sched->rounds[r].compute_ns = ns;
            scaled_sum += ns;
        }
        if (scaled_sum < target_ns) {
            sched->rounds[0].compute_ns += (target_ns - scaled_sum);
            scaled_sum = target_ns;
        }
        sched->total_compute_ns = scaled_sum;
    } else {
        for (r = 0U; r < total_rounds; r++) {
            sched->rounds[r].compute_ns = 0ULL;
        }
        sched->total_compute_ns = 0ULL;
    }

    if (sched->n_rounds != sp->expected_rounds ||
        sched->total_fq_elems != sp->expected_fq_elems ||
        sched->total_bin_elems != sp->expected_bin_elems ||
        sched->total_bytes_per_party != sp->expected_bytes_per_party) {
        return -1;
    }
    return 0;
}

static void busy_wait_ns(uint64_t duration_ns)
{
    uint64_t target;
    if (duration_ns == 0ULL) {
        return;
    }
    target = tdec_net_now_ns() + duration_ns;
    while (tdec_net_now_ns() < target) {
#if defined(__GNUC__) || defined(__clang__)
        __asm__ __volatile__("" : : : "memory");
#endif
    }
}

static int run_party_schedule(const b4_schedule_t *sched, tdec_net_t *net,
                              uint8_t *tx_buf, uint8_t *rx_buf)
{
    size_t f;
    for (f = 0U; f < sched->n_flights; f++) {
        size_t r;
        size_t end = sched->flight_start[f] + sched->flight_len[f];
        if (tdec_net_flight_begin(net, sched->flight_labels[f]) != 0) {
            return -1;
        }
        for (r = sched->flight_start[f]; r < end; r++) {
            size_t len = sched->rounds[r].bytes;
            busy_wait_ns(sched->rounds[r].compute_ns);
            if (tdec_net_exchange(net, tx_buf, len, rx_buf, len) != 0) {
                tdec_net_flight_end(net, NULL);
                return -1;
            }
        }
        tdec_net_flight_end(net, NULL);
    }
    return 0;
}

typedef struct {
    int listen_fd;
    tdec_net_t *net_out;
    int rc;
} tcp_accept_arg_t;

static void *tcp_accept_worker(void *arg)
{
    tcp_accept_arg_t *a = (tcp_accept_arg_t *)arg;
    a->rc = tdec_net_tcp_accept(a->net_out, a->listen_fd, 0U);
    return NULL;
}

static int open_tcp_pair(tdec_net_t *p0, tdec_net_t *p1)
{
    int listen_fd = -1;
    uint16_t port = 0U;
    tcp_accept_arg_t aarg;
    pthread_t tid;
    int crc;

    if (tdec_net_tcp_listen("127.0.0.1", 0U, &listen_fd, &port) != 0) {
        return -1;
    }
    aarg.listen_fd = listen_fd;
    aarg.net_out = p0;
    aarg.rc = -1;
    if (pthread_create(&tid, NULL, tcp_accept_worker, &aarg) != 0) {
        close(listen_fd);
        return -1;
    }
    crc = tdec_net_tcp_connect(p1, "127.0.0.1", port, 1U, 5000U);
    pthread_join(tid, NULL);
    close(listen_fd);
    if (crc != 0 || aarg.rc != 0) {
        tdec_net_close(p0);
        tdec_net_close(p1);
        return -1;
    }
    return 0;
}

typedef struct {
    const b4_schedule_t *sched;
    const tdec_net_profile_t *prof;
    tdec_net_t *net;
    size_t total_runs;
    pthread_barrier_t *start_bar;
    pthread_barrier_t *end_bar;
    uint64_t *elapsed_ns;
    int *p0_err;
    int rc;
} party_worker_arg_t;

static int verify_party_accounting(const b4_schedule_t *sched,
                                   const tdec_net_t *net)
{
    uint64_t flight_sent = 0ULL;
    uint64_t flight_recv = 0ULL;
    size_t i;

    if (net->round_count != sched->n_rounds ||
        net->exchanges != sched->n_rounds) {
        return -1;
    }
    if (net->total_bytes_sent != sched->total_bytes_per_party ||
        net->total_bytes_recv != sched->total_bytes_per_party) {
        return -1;
    }
    if (net->flights_recorded != sched->n_flights) {
        return -1;
    }
    for (i = 0U; i < net->flights_recorded; i++) {
        flight_sent += net->flights[i].bytes_sent;
        flight_recv += net->flights[i].bytes_recv;
    }
    if (flight_sent != sched->total_bytes_per_party ||
        flight_recv != sched->total_bytes_per_party) {
        return -1;
    }
    return 0;
}

static void *p1_loop_worker(void *arg)
{
    party_worker_arg_t *a = (party_worker_arg_t *)arg;
    uint8_t tx_buf[B4_MAX_ROUND_BYTES];
    uint8_t rx_buf[B4_MAX_ROUND_BYTES];
    size_t i;

    memset(tx_buf, 0xA5, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));
    a->rc = 0;

    for (i = 0U; i < a->total_runs; i++) {
        uint64_t t0;
        uint64_t t1;
        tdec_net_reset_stats(a->net);
        if (tdec_net_set_profile(a->net, a->prof) != 0) {
            a->rc = -1;
        }
        pthread_barrier_wait(a->start_bar);
        t0 = tdec_net_now_ns();
        if (a->rc == 0 && *(a->p0_err) == 0) {
            if (run_party_schedule(a->sched, a->net, tx_buf, rx_buf) !=
                0) {
                a->rc = -1;
            }
        }
        t1 = tdec_net_now_ns();
        a->elapsed_ns[i] = t1 - t0;
        if (a->rc == 0 && *(a->p0_err) == 0 &&
            verify_party_accounting(a->sched, a->net) != 0) {
            a->rc = -1;
        }
        pthread_barrier_wait(a->end_bar);
        if (a->rc != 0 || *(a->p0_err) != 0) {
            break;
        }
    }
    return NULL;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static uint64_t median_u64(uint64_t *vals, size_t n)
{
    qsort(vals, n, sizeof(*vals), cmp_u64);
    if (n % 2U == 1U) {
        return vals[n / 2U];
    }
    return (vals[n / 2U - 1U] + vals[n / 2U]) / 2ULL;
}

static uint64_t pct_u64(uint64_t *vals, size_t n, unsigned pct)
{
    size_t idx;
    qsort(vals, n, sizeof(*vals), cmp_u64);
    idx = (n * pct) / 100U;
    if (idx >= n) {
        idx = n - 1U;
    }
    return vals[idx];
}

typedef struct {
    double median_ms;
    double p95_ms;
    double min_ms;
    double max_ms;
    uint64_t rounds;
    uint64_t bytes_per_party;
    uint64_t total_s2s_bytes;
} b4_bench_result_t;

static int run_point(const b4_schedule_t *sched, double rtt_ms,
                     double bw_mbps, size_t warmup, size_t iters,
                     b4_bench_result_t *out)
{
    tdec_net_t p0;
    tdec_net_t p1;
    tdec_net_profile_t prof;
    pthread_barrier_t start_bar;
    pthread_barrier_t end_bar;
    party_worker_arg_t w1;
    pthread_t tid1;
    uint8_t tx_buf[B4_MAX_ROUND_BYTES];
    uint8_t rx_buf[B4_MAX_ROUND_BYTES];
    size_t total_runs = warmup + iters;
    uint64_t *p1_ns = NULL;
    uint64_t *lat_ns = NULL;
    size_t i;
    int p0_err = 0;
    int rc = 0;

    memset(&prof, 0, sizeof(prof));
    if (rtt_ms > 0.0 || bw_mbps > 0.0) {
        uint64_t one_way_ns = (uint64_t)(rtt_ms * 0.5 * 1e6 + 0.5);
        uint64_t bps = (uint64_t)(bw_mbps * 1e6 + 0.5);
        prof.p0_to_p1.delay_ns = one_way_ns;
        prof.p0_to_p1.bandwidth_bps = bps;
        prof.p1_to_p0.delay_ns = one_way_ns;
        prof.p1_to_p0.bandwidth_bps = bps;
    }

    if (open_tcp_pair(&p0, &p1) != 0) {
        fprintf(stderr, "FAIL: open_tcp_pair failed\n");
        return -1;
    }

    p1_ns = calloc(total_runs, sizeof(uint64_t));
    lat_ns = calloc(iters, sizeof(uint64_t));
    if (p1_ns == NULL || lat_ns == NULL) {
        free(p1_ns);
        free(lat_ns);
        tdec_net_close(&p0);
        tdec_net_close(&p1);
        return -1;
    }

    pthread_barrier_init(&start_bar, NULL, 2U);
    pthread_barrier_init(&end_bar, NULL, 2U);

    w1.sched = sched;
    w1.prof = &prof;
    w1.net = &p1;
    w1.total_runs = total_runs;
    w1.start_bar = &start_bar;
    w1.end_bar = &end_bar;
    w1.elapsed_ns = p1_ns;
    w1.p0_err = &p0_err;
    w1.rc = 0;

    if (pthread_create(&tid1, NULL, p1_loop_worker, &w1) != 0) {
        pthread_barrier_destroy(&start_bar);
        pthread_barrier_destroy(&end_bar);
        free(p1_ns);
        free(lat_ns);
        tdec_net_close(&p0);
        tdec_net_close(&p1);
        return -1;
    }

    memset(tx_buf, 0x5A, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    for (i = 0U; i < total_runs; i++) {
        uint64_t t0;
        uint64_t t1;
        uint64_t d0;
        uint64_t d1;
        tdec_net_reset_stats(&p0);
        if (tdec_net_set_profile(&p0, &prof) != 0) {
            p0_err = -1;
        }
        pthread_barrier_wait(&start_bar);
        t0 = tdec_net_now_ns();
        if (p0_err == 0 && w1.rc == 0) {
            if (run_party_schedule(sched, &p0, tx_buf, rx_buf) != 0) {
                p0_err = -1;
            }
        }
        t1 = tdec_net_now_ns();
        if (p0_err == 0 && w1.rc == 0 &&
            verify_party_accounting(sched, &p0) != 0) {
            fprintf(stderr, "FAIL: P0 byte/round accounting mismatch\n");
            p0_err = -1;
        }
        pthread_barrier_wait(&end_bar);

        if (p0_err != 0 || w1.rc != 0) {
            if (w1.rc != 0) {
                fprintf(stderr, "FAIL: P1 execution/accounting error\n");
            }
            rc = -1;
            break;
        }
        d0 = t1 - t0;
        d1 = p1_ns[i];
        if (i >= warmup) {
            lat_ns[i - warmup] = (d0 > d1) ? d0 : d1;
        }
    }

    pthread_join(tid1, NULL);
    pthread_barrier_destroy(&start_bar);
    pthread_barrier_destroy(&end_bar);

    if (rc == 0 && out != NULL) {
        uint64_t med = median_u64(lat_ns, iters);
        uint64_t p95 = pct_u64(lat_ns, iters, 95U);
        out->median_ms = (double)med / 1e6;
        out->p95_ms = (double)p95 / 1e6;
        out->min_ms = (double)lat_ns[0] / 1e6;
        out->max_ms = (double)lat_ns[iters - 1U] / 1e6;
        out->rounds = sched->n_rounds;
        out->bytes_per_party = sched->total_bytes_per_party;
        out->total_s2s_bytes = 2ULL * sched->total_bytes_per_party;
    }

    free(p1_ns);
    free(lat_ns);
    tdec_net_close(&p0);
    tdec_net_close(&p1);
    return rc;
}

static void dump_schedule(const b4_schedule_t *sched)
{
    size_t f;
    printf(
        "Semi-honest baseline [schedule from the published protocol] "
        "ML-KEM-%d (t=2, kappa=2)\n",
        sched->paramset);
    printf(
        "  total_rounds=%zu, fq_elems/party=%llu, bin_elems/party=%llu, "
        "wire_bytes/party=%llu, total_s2s_bytes=%llu, "
        "local_compute/party=%.3f ms\n",
        sched->n_rounds, (unsigned long long)sched->total_fq_elems,
        (unsigned long long)sched->total_bin_elems,
        (unsigned long long)sched->total_bytes_per_party,
        (unsigned long long)(2ULL * sched->total_bytes_per_party),
        (double)sched->total_compute_ns / 1e6);
    printf("  flights (%zu):\n", sched->n_flights);
    for (f = 0U; f < sched->n_flights; f++) {
        size_t r;
        size_t end = sched->flight_start[f] + sched->flight_len[f];
        uint64_t bytes = 0ULL;
        uint64_t cns = 0ULL;
        for (r = sched->flight_start[f]; r < end; r++) {
            bytes += (uint64_t)sched->rounds[r].bytes;
            cns += sched->rounds[r].compute_ns;
        }
        printf(
            "    %-18s rounds %3zu..%-3zu (%3zu r)  %7llu B/party  "
            "%7.3f ms\n",
            sched->flight_labels[f], sched->flight_start[f] + 1U, end,
            sched->flight_len[f], (unsigned long long)bytes,
            (double)cns / 1e6);
    }
}

static int run_self_test(void)
{
    static const int paramsets[3] = {512, 768, 1024};
    size_t i;
    for (i = 0U; i < 3U; i++) {
        b4_schedule_t sched;
        b4_bench_result_t res;
        if (b4_build_schedule(paramsets[i], 1.0, &sched) != 0) {
            fprintf(stderr, "FAIL: build_schedule(%d)\n", paramsets[i]);
            return 1;
        }
        if (run_point(&sched, 0.0, 1000.0, 0U, 1U, &res) != 0) {
            fprintf(stderr, "FAIL: run_point(%d)\n", paramsets[i]);
            return 1;
        }
        printf(
            "PASS [ML-KEM-%d] rounds=%llu bytes/party=%llu s2s=%llu B "
            "compute=%.3f ms rtt0_lat=%.3f ms\n",
            paramsets[i], (unsigned long long)res.rounds,
            (unsigned long long)res.bytes_per_party,
            (unsigned long long)res.total_s2s_bytes,
            (double)sched.total_compute_ns / 1e6, res.median_ms);
    }
    return 0;
}

static void print_usage(const char *argv0)
{
    fprintf(stderr,
            "Usage: %s [--paramset 512|768|1024] [--rtt MS] [--bw MBPS]\n"
            "          [--iters N] [--warmup N] [--compute-scale F]\n"
            "          [--sweep] [--dump-schedule] [--self-test]\n",
            argv0);
}

int main(int argc, char **argv)
{
    int paramset = 768;
    double rtt_ms = 0.0;
    double bw_mbps = 1000.0;
    size_t iters = 15U;
    size_t warmup = 1U;
    double compute_scale = 1.0;
    int do_sweep = 0;
    int do_dump = 0;
    int do_self_test = 0;
    int i;
    b4_schedule_t sched;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--paramset") == 0 && i + 1 < argc) {
            paramset = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rtt") == 0 && i + 1 < argc) {
            rtt_ms = atof(argv[++i]);
        } else if (strcmp(argv[i], "--bw") == 0 && i + 1 < argc) {
            bw_mbps = atof(argv[++i]);
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
            warmup = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--compute-scale") == 0 &&
                   i + 1 < argc) {
            compute_scale = atof(argv[++i]);
        } else if (strcmp(argv[i], "--sweep") == 0) {
            do_sweep = 1;
        } else if (strcmp(argv[i], "--dump-schedule") == 0) {
            do_dump = 1;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            do_self_test = 1;
        } else {
            print_usage(argv[0]);
            return 2;
        }
    }

    if (do_self_test) {
        return run_self_test();
    }

    if (iters == 0U ||
        b4_build_schedule(paramset, compute_scale, &sched) != 0) {
        fprintf(stderr, "FAIL: invalid parameters\n");
        return 1;
    }

    if (do_dump) {
        dump_schedule(&sched);
        return 0;
    }

    if (do_sweep) {
        static const double rtts[6] = {0.0,  10.0,  35.0,
                                       70.0, 100.0, 150.0};
        size_t ri;
        printf(
            "paramset,rtt_ms,bw_mbps,queries,rounds,bytes_per_party,"
            "total_s2s_bytes,local_compute_ms,median_ms,p95_ms,min_ms,"
            "max_ms\n");
        fflush(stdout);
        for (ri = 0U; ri < 6U; ri++) {
            b4_bench_result_t res;
            if (run_point(&sched, rtts[ri], bw_mbps, warmup, iters,
                          &res) != 0) {
                return 1;
            }
            printf(
                "%d,%.0f,%.0f,%zu,%llu,%llu,%llu,%.3f,%.3f,%.3f,%.3f,"
                "%.3f\n",
                paramset, rtts[ri], bw_mbps, iters,
                (unsigned long long)res.rounds,
                (unsigned long long)res.bytes_per_party,
                (unsigned long long)res.total_s2s_bytes,
                (double)sched.total_compute_ns / 1e6, res.median_ms,
                res.p95_ms, res.min_ms, res.max_ms);
            fflush(stdout);
        }
        return 0;
    }

    {
        b4_bench_result_t res;
        if (run_point(&sched, rtt_ms, bw_mbps, warmup, iters, &res) != 0) {
            return 1;
        }
        printf(
            "paramset,rtt_ms,bw_mbps,queries,rounds,bytes_per_party,"
            "total_s2s_bytes,local_compute_ms,median_ms,p95_ms,min_ms,"
            "max_ms\n");
        printf(
            "%d,%.1f,%.0f,%zu,%llu,%llu,%llu,%.3f,%.3f,%.3f,%.3f,%.3f\n",
            paramset, rtt_ms, bw_mbps, iters,
            (unsigned long long)res.rounds,
            (unsigned long long)res.bytes_per_party,
            (unsigned long long)res.total_s2s_bytes,
            (double)sched.total_compute_ns / 1e6, res.median_ms,
            res.p95_ms, res.min_ms, res.max_ms);
    }
    return 0;
}
