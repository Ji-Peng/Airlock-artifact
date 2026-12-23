/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Generic two-process online communication-schedule replayer over the
 * tdec_net TCP transport and receive-side WAN link emulator.
 *
 * Reads a CSV schedule file with columns:
 *   round,flight,ands,bytes_per_party,compute_ns
 * (lines starting with '#' and an optional header line are ignored).
 *
 * Spawns two OS processes via fork() (P0 parent, P1 child) communicating
 * over loopback TCP (127.0.0.1) via tdec_net_exchange() with the
 * configured WAN link emulator profile, burning calibrated per-round local
 * online compute via a monotonic-clock busy wait.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "net.h"

#define B3_MAX_FLIGHTS TDEC_NET_MAX_FLIGHTS
#define B3_LABEL_MAX TDEC_NET_FLIGHT_LABEL_MAX

typedef struct {
    uint32_t round_idx;
    size_t bytes;
    uint64_t ands;
    uint64_t compute_ns;
    uint32_t flight_idx;
} b3_round_t;

typedef struct {
    char label[B3_LABEL_MAX];
    size_t start;
    size_t len;
} b3_flight_t;

typedef struct {
    char name[128];
    int paramset;
    size_t n_rounds;
    size_t cap_rounds;
    b3_round_t *rounds;
    size_t n_flights;
    b3_flight_t flights[B3_MAX_FLIGHTS];
    size_t max_round_bytes;
    uint64_t total_ands;
    uint64_t total_bytes_per_party;
    uint64_t total_compute_ns;
} b3_schedule_t;

static void b3_schedule_free(b3_schedule_t *sched)
{
    if (sched == NULL) {
        return;
    }
    free(sched->rounds);
    memset(sched, 0, sizeof(*sched));
}

static int b3_schedule_push_round(b3_schedule_t *sched, uint32_t round_idx,
                                  const char *flight_label, uint64_t ands,
                                  size_t bytes, uint64_t compute_ns)
{
    uint32_t fidx;
    if (bytes == 0U || bytes > TDEC_NET_MAX_FRAME_BYTES) {
        return -1;
    }
    if (sched->n_rounds == sched->cap_rounds) {
        size_t ncap =
            (sched->cap_rounds == 0U) ? 256U : sched->cap_rounds * 2U;
        b3_round_t *nr = realloc(sched->rounds, ncap * sizeof(*nr));
        if (nr == NULL) {
            return -1;
        }
        sched->rounds = nr;
        sched->cap_rounds = ncap;
    }
    if (sched->n_flights == 0U ||
        strcmp(sched->flights[sched->n_flights - 1U].label,
               flight_label) != 0) {
        if (sched->n_flights >= B3_MAX_FLIGHTS) {
            fprintf(stderr, "FAIL: schedule exceeds max flights (%u)\n",
                    (unsigned)B3_MAX_FLIGHTS);
            return -1;
        }
        fidx = (uint32_t)sched->n_flights;
        snprintf(sched->flights[fidx].label, B3_LABEL_MAX, "%s",
                 flight_label);
        sched->flights[fidx].start = sched->n_rounds;
        sched->flights[fidx].len = 0U;
        sched->n_flights++;
    } else {
        fidx = (uint32_t)(sched->n_flights - 1U);
    }

    sched->rounds[sched->n_rounds].round_idx = round_idx;
    sched->rounds[sched->n_rounds].bytes = bytes;
    sched->rounds[sched->n_rounds].ands = ands;
    sched->rounds[sched->n_rounds].compute_ns = compute_ns;
    sched->rounds[sched->n_rounds].flight_idx = fidx;
    sched->flights[fidx].len++;
    sched->n_rounds++;
    if (bytes > sched->max_round_bytes) {
        sched->max_round_bytes = bytes;
    }
    sched->total_ands += ands;
    sched->total_bytes_per_party += (uint64_t)bytes;
    sched->total_compute_ns += compute_ns;
    return 0;
}

static void trim_crlf(char *s)
{
    size_t len = strlen(s);
    while (len > 0U && (s[len - 1U] == '\n' || s[len - 1U] == '\r' ||
                        s[len - 1U] == ' ' || s[len - 1U] == '\t')) {
        s[--len] = '\0';
    }
}

static int b3_load_schedule(const char *path, double compute_scale,
                            double override_ns_per_and,
                            b3_schedule_t *sched)
{
    FILE *fp;
    char line[512];
    size_t lineno = 0U;

    if (path == NULL || sched == NULL || compute_scale < 0.0) {
        return -1;
    }
    memset(sched, 0, sizeof(*sched));
    snprintf(sched->name, sizeof(sched->name), "%s", path);

    fp = fopen(path, "r");
    if (fp == NULL) {
        fprintf(stderr, "FAIL: cannot open schedule '%s': %s\n", path,
                strerror(errno));
        return -1;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p;
        char *tok_round;
        char *tok_flight;
        char *tok_ands;
        char *tok_bytes;
        char *tok_cns;
        unsigned long long r_idx;
        unsigned long long ands;
        unsigned long long bytes;
        unsigned long long cns;
        uint64_t scaled_cns;

        lineno++;
        trim_crlf(line);
        p = line;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0') {
            continue;
        }
        if (*p == '#') {
            if (strncmp(p, "# name:", 7U) == 0) {
                char *v = p + 7;
                while (*v == ' ' || *v == '\t') {
                    v++;
                }
                snprintf(sched->name, sizeof(sched->name), "%s", v);
            } else if (strncmp(p, "# paramset:", 11U) == 0) {
                sched->paramset = atoi(p + 11);
            }
            continue;
        }
        if (strncmp(p, "round,", 6U) == 0) {
            continue;
        }

        tok_round = strtok(p, ",");
        tok_flight = strtok(NULL, ",");
        tok_ands = strtok(NULL, ",");
        tok_bytes = strtok(NULL, ",");
        tok_cns = strtok(NULL, ",");
        if (tok_round == NULL || tok_flight == NULL || tok_ands == NULL ||
            tok_bytes == NULL || tok_cns == NULL) {
            fprintf(stderr, "FAIL: malformed CSV at %s:%zu\n", path,
                    lineno);
            fclose(fp);
            b3_schedule_free(sched);
            return -1;
        }

        r_idx = strtoull(tok_round, NULL, 10);
        ands = strtoull(tok_ands, NULL, 10);
        bytes = strtoull(tok_bytes, NULL, 10);
        cns = strtoull(tok_cns, NULL, 10);

        if (override_ns_per_and >= 0.0) {
            scaled_cns = (uint64_t)((double)ands * override_ns_per_and *
                                        compute_scale +
                                    0.5);
        } else {
            scaled_cns = (uint64_t)((double)cns * compute_scale + 0.5);
        }

        if (b3_schedule_push_round(sched, (uint32_t)r_idx, tok_flight,
                                   (uint64_t)ands, (size_t)bytes,
                                   scaled_cns) != 0) {
            fprintf(stderr, "FAIL: invalid round entry at %s:%zu\n", path,
                    lineno);
            fclose(fp);
            b3_schedule_free(sched);
            return -1;
        }
    }

    fclose(fp);
    if (sched->n_rounds == 0U) {
        fprintf(stderr, "FAIL: empty schedule '%s'\n", path);
        b3_schedule_free(sched);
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

static int run_party_schedule(const b3_schedule_t *sched, tdec_net_t *net,
                              uint8_t *tx_buf, uint8_t *rx_buf)
{
    size_t f;
    for (f = 0U; f < sched->n_flights; f++) {
        size_t r;
        size_t end = sched->flights[f].start + sched->flights[f].len;
        if (tdec_net_flight_begin(net, sched->flights[f].label) != 0) {
            return -1;
        }
        for (r = sched->flights[f].start; r < end; r++) {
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

static int verify_party_accounting(const b3_schedule_t *sched,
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

static int write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

typedef struct {
    int32_t rc;
    uint64_t elapsed_ns;
} p1_iter_msg_t;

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
    uint64_t ands;
    uint64_t bytes_per_party;
    uint64_t total_s2s_bytes;
} b3_bench_result_t;

/*
 * Replay `sched` between two separate OS processes (P0 parent, P1 child)
 * over blocking loopback TCP (127.0.0.1) using tdec_net and the WAN link
 * emulator profile. Control pipes synchronize iteration boundaries outside
 * the timed section.
 */
static int run_point_two_proc(const b3_schedule_t *sched, double rtt_ms,
                              double bw_mbps, size_t warmup, size_t iters,
                              b3_bench_result_t *out)
{
    int listen_fd = -1;
    uint16_t port = 0U;
    int ctl_p0_to_p1[2] = {-1, -1};
    int ctl_p1_to_p0[2] = {-1, -1};
    tdec_net_profile_t prof;
    pid_t pid;
    size_t total_runs = warmup + iters;
    int status = 0;

    memset(&prof, 0, sizeof(prof));
    if (rtt_ms > 0.0 || bw_mbps > 0.0) {
        uint64_t one_way_ns = (uint64_t)(rtt_ms * 0.5 * 1e6 + 0.5);
        uint64_t bps = (uint64_t)(bw_mbps * 1e6 + 0.5);
        prof.p0_to_p1.delay_ns = one_way_ns;
        prof.p0_to_p1.bandwidth_bps = bps;
        prof.p1_to_p0.delay_ns = one_way_ns;
        prof.p1_to_p0.bandwidth_bps = bps;
    }

    if (pipe(ctl_p0_to_p1) != 0 || pipe(ctl_p1_to_p0) != 0) {
        fprintf(stderr, "FAIL: pipe() failed\n");
        return -1;
    }
    if (tdec_net_tcp_listen("127.0.0.1", 0U, &listen_fd, &port) != 0) {
        fprintf(stderr, "FAIL: tdec_net_tcp_listen failed\n");
        close(ctl_p0_to_p1[0]);
        close(ctl_p0_to_p1[1]);
        close(ctl_p1_to_p0[0]);
        close(ctl_p1_to_p0[1]);
        return -1;
    }

    fflush(stdout);
    fflush(stderr);
    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "FAIL: fork() failed\n");
        close(listen_fd);
        close(ctl_p0_to_p1[0]);
        close(ctl_p0_to_p1[1]);
        close(ctl_p1_to_p0[0]);
        close(ctl_p1_to_p0[1]);
        return -1;
    }

    if (pid == 0) {
        /* Child process: P1 */
        tdec_net_t p1;
        uint8_t *tx_buf = NULL;
        uint8_t *rx_buf = NULL;
        size_t i;
        int exit_code = 0;

        close(listen_fd);
        close(ctl_p0_to_p1[1]);
        close(ctl_p1_to_p0[0]);

        memset(&p1, 0, sizeof(p1));
        if (tdec_net_tcp_connect(&p1, "127.0.0.1", port, 1U, 10000U) !=
            0) {
            _exit(2);
        }
        tx_buf = malloc(sched->max_round_bytes);
        rx_buf = malloc(sched->max_round_bytes);
        if (tx_buf == NULL || rx_buf == NULL) {
            free(tx_buf);
            free(rx_buf);
            tdec_net_close(&p1);
            _exit(3);
        }
        memset(tx_buf, 0xA5, sched->max_round_bytes);
        memset(rx_buf, 0, sched->max_round_bytes);

        for (i = 0U; i < total_runs; i++) {
            uint8_t go = 0U;
            uint8_t ready = 1U;
            p1_iter_msg_t msg;
            uint64_t t0;
            uint64_t t1;

            tdec_net_reset_stats(&p1);
            msg.rc = (tdec_net_set_profile(&p1, &prof) == 0) ? 0 : -1;
            msg.elapsed_ns = 0ULL;

            if (write_all(ctl_p1_to_p0[1], &ready, 1U) != 0 ||
                read_all(ctl_p0_to_p1[0], &go, 1U) != 0) {
                exit_code = 4;
                break;
            }
            if (go == 0U) {
                break;
            }

            t0 = tdec_net_now_ns();
            if (msg.rc == 0) {
                if (run_party_schedule(sched, &p1, tx_buf, rx_buf) != 0) {
                    msg.rc = -1;
                }
            }
            t1 = tdec_net_now_ns();
            msg.elapsed_ns = t1 - t0;

            if (msg.rc == 0 && verify_party_accounting(sched, &p1) != 0) {
                msg.rc = -2;
            }
            if (write_all(ctl_p1_to_p0[1], &msg, sizeof(msg)) != 0) {
                exit_code = 5;
                break;
            }
            if (msg.rc != 0) {
                exit_code = 6;
                break;
            }
        }

        free(tx_buf);
        free(rx_buf);
        tdec_net_close(&p1);
        close(ctl_p0_to_p1[0]);
        close(ctl_p1_to_p0[1]);
        _exit(exit_code);
    }

    /* Parent process: P0 */
    {
        tdec_net_t p0;
        uint8_t *tx_buf = NULL;
        uint8_t *rx_buf = NULL;
        uint64_t *lat_ns = NULL;
        size_t i;
        int rc = 0;

        close(ctl_p0_to_p1[0]);
        close(ctl_p1_to_p0[1]);

        memset(&p0, 0, sizeof(p0));
        if (tdec_net_tcp_accept(&p0, listen_fd, 0U) != 0) {
            fprintf(stderr, "FAIL: tdec_net_tcp_accept failed\n");
            rc = -1;
        }
        close(listen_fd);

        if (rc == 0) {
            tx_buf = malloc(sched->max_round_bytes);
            rx_buf = malloc(sched->max_round_bytes);
            lat_ns = calloc(iters, sizeof(uint64_t));
            if (tx_buf == NULL || rx_buf == NULL || lat_ns == NULL) {
                rc = -1;
            } else {
                memset(tx_buf, 0x5A, sched->max_round_bytes);
                memset(rx_buf, 0, sched->max_round_bytes);
            }
        }

        for (i = 0U; rc == 0 && i < total_runs; i++) {
            uint8_t ready = 0U;
            uint8_t go = 1U;
            p1_iter_msg_t p1_msg;
            uint64_t t0;
            uint64_t t1;
            uint64_t d0;
            uint64_t d1;

            tdec_net_reset_stats(&p0);
            if (tdec_net_set_profile(&p0, &prof) != 0) {
                rc = -1;
                go = 0U;
            }
            if (read_all(ctl_p1_to_p0[0], &ready, 1U) != 0) {
                fprintf(stderr, "FAIL: P1 ready barrier failed\n");
                rc = -1;
                break;
            }
            if (write_all(ctl_p0_to_p1[1], &go, 1U) != 0) {
                fprintf(stderr, "FAIL: P0 go barrier failed\n");
                rc = -1;
                break;
            }
            if (go == 0U) {
                break;
            }

            t0 = tdec_net_now_ns();
            if (run_party_schedule(sched, &p0, tx_buf, rx_buf) != 0) {
                fprintf(stderr, "FAIL: P0 schedule exchange failed\n");
                rc = -1;
            }
            t1 = tdec_net_now_ns();

            if (rc == 0 && verify_party_accounting(sched, &p0) != 0) {
                fprintf(stderr, "FAIL: P0 accounting mismatch\n");
                rc = -1;
            }
            if (read_all(ctl_p1_to_p0[0], &p1_msg, sizeof(p1_msg)) != 0) {
                fprintf(stderr, "FAIL: reading P1 result failed\n");
                rc = -1;
                break;
            }
            if (p1_msg.rc != 0) {
                fprintf(stderr, "FAIL: P1 reported rc=%d\n", p1_msg.rc);
                rc = -1;
                break;
            }

            d0 = t1 - t0;
            d1 = p1_msg.elapsed_ns;
            if (i >= warmup) {
                lat_ns[i - warmup] = (d0 > d1) ? d0 : d1;
            }
        }

        if (rc == 0 && out != NULL) {
            uint64_t med = median_u64(lat_ns, iters);
            uint64_t p95 = pct_u64(lat_ns, iters, 95U);
            out->median_ms = (double)med / 1e6;
            out->p95_ms = (double)p95 / 1e6;
            out->min_ms = (double)lat_ns[0] / 1e6;
            out->max_ms = (double)lat_ns[iters - 1U] / 1e6;
            out->rounds = sched->n_rounds;
            out->ands = sched->total_ands;
            out->bytes_per_party = sched->total_bytes_per_party;
            out->total_s2s_bytes = 2ULL * sched->total_bytes_per_party;
        }

        free(tx_buf);
        free(rx_buf);
        free(lat_ns);
        tdec_net_close(&p0);
        close(ctl_p0_to_p1[1]);
        close(ctl_p1_to_p0[0]);
        if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 0) {
            if (rc == 0) {
                fprintf(stderr, "FAIL: P1 child exited abnormally\n");
                rc = -1;
            }
        }
        return rc;
    }
}

static void dump_schedule(const b3_schedule_t *sched)
{
    size_t f;
    printf("Schedule %s (paramset=%d)\n", sched->name, sched->paramset);
    printf(
        "  rounds=%zu, total_ands=%llu, bytes/party=%llu, "
        "total_s2s_bytes=%llu, max_round_bytes=%zu, "
        "local_compute/party=%.3f ms\n",
        sched->n_rounds, (unsigned long long)sched->total_ands,
        (unsigned long long)sched->total_bytes_per_party,
        (unsigned long long)(2ULL * sched->total_bytes_per_party),
        sched->max_round_bytes, (double)sched->total_compute_ns / 1e6);
    printf("  flights (%zu):\n", sched->n_flights);
    for (f = 0U; f < sched->n_flights; f++) {
        size_t r;
        size_t end = sched->flights[f].start + sched->flights[f].len;
        uint64_t bytes = 0ULL;
        uint64_t ands = 0ULL;
        uint64_t cns = 0ULL;
        for (r = sched->flights[f].start; r < end; r++) {
            bytes += (uint64_t)sched->rounds[r].bytes;
            ands += sched->rounds[r].ands;
            cns += sched->rounds[r].compute_ns;
        }
        printf(
            "    %-20s rounds %4zu..%-4zu (%4zu r)  %9llu ANDs  "
            "%9llu B/party  %7.3f ms\n",
            sched->flights[f].label, sched->flights[f].start + 1U, end,
            sched->flights[f].len, (unsigned long long)ands,
            (unsigned long long)bytes, (double)cns / 1e6);
    }
}

static int run_self_test(void)
{
    b3_schedule_t sched;
    b3_bench_result_t res;
    size_t r;

    memset(&sched, 0, sizeof(sched));
    snprintf(sched.name, sizeof(sched.name), "selftest");
    sched.paramset = 768;
    for (r = 0U; r < 10U; r++) {
        if (b3_schedule_push_round(&sched, (uint32_t)(r + 1U), "layers",
                                   1600ULL, 400U, 50000ULL) != 0) {
            b3_schedule_free(&sched);
            return 1;
        }
    }
    if (b3_schedule_push_round(&sched, 11U, "mac_check", 0ULL, 16U,
                               0ULL) != 0 ||
        b3_schedule_push_round(&sched, 12U, "output_open", 0ULL, 32U,
                               0ULL) != 0) {
        b3_schedule_free(&sched);
        return 1;
    }

    if (run_point_two_proc(&sched, 0.0, 1000.0, 1U, 3U, &res) != 0) {
        b3_schedule_free(&sched);
        return 1;
    }
    printf(
        "PASS [selftest rtt=0] rounds=%llu bytes/party=%llu s2s=%llu B "
        "median=%.3f ms\n",
        (unsigned long long)res.rounds,
        (unsigned long long)res.bytes_per_party,
        (unsigned long long)res.total_s2s_bytes, res.median_ms);

    if (run_point_two_proc(&sched, 10.0, 1000.0, 0U, 1U, &res) != 0) {
        b3_schedule_free(&sched);
        return 1;
    }
    if (res.median_ms < 55.0) {
        fprintf(
            stderr,
            "FAIL: emulated RTT=10 ms x 12 rounds too fast (%.3f ms)\n",
            res.median_ms);
        b3_schedule_free(&sched);
        return 1;
    }
    printf(
        "PASS [selftest rtt=10] rounds=%llu bytes/party=%llu "
        "median=%.3f ms\n",
        (unsigned long long)res.rounds,
        (unsigned long long)res.bytes_per_party, res.median_ms);
    b3_schedule_free(&sched);
    return 0;
}

static void print_usage(const char *argv0)
{
    fprintf(
        stderr,
        "Usage: %s --schedule FILE [--rtt MS] [--bw MBPS] [--iters N]\n"
        "          [--warmup N] [--compute-scale F] [--ns-per-and F]\n"
        "          [--sweep] [--max-run-sec S] [--dump-schedule] "
        "[--self-test]\n",
        argv0);
}

int main(int argc, char **argv)
{
    const char *sched_path = NULL;
    double rtt_ms = 0.0;
    double bw_mbps = 1000.0;
    size_t iters = 15U;
    size_t warmup = 1U;
    double compute_scale = 1.0;
    double override_ns_per_and = -1.0;
    double max_run_sec = 30.0;
    int do_sweep = 0;
    int do_dump = 0;
    int do_self_test = 0;
    int i;
    b3_schedule_t sched;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--schedule") == 0 && i + 1 < argc) {
            sched_path = argv[++i];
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
        } else if (strcmp(argv[i], "--ns-per-and") == 0 && i + 1 < argc) {
            override_ns_per_and = atof(argv[++i]);
        } else if (strcmp(argv[i], "--max-run-sec") == 0 && i + 1 < argc) {
            max_run_sec = atof(argv[++i]);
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

    if (sched_path == NULL || iters == 0U ||
        b3_load_schedule(sched_path, compute_scale, override_ns_per_and,
                         &sched) != 0) {
        print_usage(argv[0]);
        return 1;
    }

    if (do_dump) {
        dump_schedule(&sched);
        b3_schedule_free(&sched);
        return 0;
    }

    if (do_sweep) {
        static const double rtts[6] = {0.0,  10.0,  35.0,
                                       70.0, 100.0, 150.0};
        size_t ri;
        double base_rtt0_ms = 0.0;
        double anchor_rtt_ms = 0.0;
        double anchor_med_ms = 0.0;
        int have_anchor = 0;

        printf(
            "schedule,paramset,rtt_ms,bw_mbps,queries,method,rounds,ands,"
            "bytes_per_party,total_s2s_bytes,local_compute_ms,median_ms,"
            "p95_ms,min_ms,max_ms\n");
        fflush(stdout);

        for (ri = 0U; ri < 6U; ri++) {
            double rtt = rtts[ri];
            b3_bench_result_t res;
            double est_one_s;
            double est_full_s;

            if (ri == 0U) {
                if (run_point_two_proc(&sched, rtt, bw_mbps, warmup, iters,
                                       &res) != 0) {
                    b3_schedule_free(&sched);
                    return 1;
                }
                base_rtt0_ms = res.median_ms;
                anchor_rtt_ms = rtt;
                anchor_med_ms = res.median_ms;
                have_anchor = 1;
                printf(
                    "%s,%d,%.1f,%.0f,%zu,measured,%llu,%llu,%llu,%llu,"
                    "%.3f,%.3f,%.3f,%.3f,%.3f\n",
                    sched.name, sched.paramset, rtt, bw_mbps, iters,
                    (unsigned long long)res.rounds,
                    (unsigned long long)res.ands,
                    (unsigned long long)res.bytes_per_party,
                    (unsigned long long)res.total_s2s_bytes,
                    (double)sched.total_compute_ns / 1e6, res.median_ms,
                    res.p95_ms, res.min_ms, res.max_ms);
                fflush(stdout);
                continue;
            }

            /*
             * Estimated wall time for one iteration and for full (warmup +
             * iters): each simultaneous bidirectional round adds RTT / 2.
             */
            est_one_s =
                (base_rtt0_ms + (double)sched.n_rounds * 0.5 * rtt) / 1e3;
            est_full_s = est_one_s * (double)(warmup + iters);

            if (max_run_sec <= 0.0 || est_full_s <= max_run_sec) {
                if (run_point_two_proc(&sched, rtt, bw_mbps, warmup, iters,
                                       &res) != 0) {
                    b3_schedule_free(&sched);
                    return 1;
                }
                anchor_rtt_ms = rtt;
                anchor_med_ms = res.median_ms;
                have_anchor = 1;
                printf(
                    "%s,%d,%.1f,%.0f,%zu,measured,%llu,%llu,%llu,%llu,"
                    "%.3f,%.3f,%.3f,%.3f,%.3f\n",
                    sched.name, sched.paramset, rtt, bw_mbps, iters,
                    (unsigned long long)res.rounds,
                    (unsigned long long)res.ands,
                    (unsigned long long)res.bytes_per_party,
                    (unsigned long long)res.total_s2s_bytes,
                    (double)sched.total_compute_ns / 1e6, res.median_ms,
                    res.p95_ms, res.min_ms, res.max_ms);
                fflush(stdout);
            } else if (est_one_s <= max_run_sec) {
                /*
                 * Full 15-iteration run exceeds max_run_sec, but one
                 * single measured replay fits under the cap: run once to
                 * measure directly and update the anchor.
                 */
                if (run_point_two_proc(&sched, rtt, bw_mbps, 0U, 1U,
                                       &res) != 0) {
                    b3_schedule_free(&sched);
                    return 1;
                }
                anchor_rtt_ms = rtt;
                anchor_med_ms = res.median_ms;
                have_anchor = 1;
                printf(
                    "%s,%d,%.1f,%.0f,1,measured_1,%llu,%llu,%llu,%llu,"
                    "%.3f,%.3f,%.3f,%.3f,%.3f\n",
                    sched.name, sched.paramset, rtt, bw_mbps,
                    (unsigned long long)res.rounds,
                    (unsigned long long)res.ands,
                    (unsigned long long)res.bytes_per_party,
                    (unsigned long long)res.total_s2s_bytes,
                    (double)sched.total_compute_ns / 1e6, res.median_ms,
                    res.p95_ms, res.min_ms, res.max_ms);
                fflush(stdout);
            } else if (have_anchor) {
                /*
                 * Even a single run exceeds max_run_sec: extrapolate from
                 * the highest measured RTT anchor using the exact
                 * analytical propagation slope (rounds * 0.5 * dRTT).
                 */
                double pred_ms = anchor_med_ms + (double)sched.n_rounds *
                                                     0.5 *
                                                     (rtt - anchor_rtt_ms);
                printf(
                    "%s,%d,%.1f,%.0f,0,analytical_slope,%llu,%llu,%llu,"
                    "%llu,%.3f,%.3f,%.3f,%.3f,%.3f\n",
                    sched.name, sched.paramset, rtt, bw_mbps,
                    (unsigned long long)sched.n_rounds,
                    (unsigned long long)sched.total_ands,
                    (unsigned long long)sched.total_bytes_per_party,
                    (unsigned long long)(2ULL *
                                         sched.total_bytes_per_party),
                    (double)sched.total_compute_ns / 1e6, pred_ms, pred_ms,
                    pred_ms, pred_ms);
                fflush(stdout);
            } else {
                b3_schedule_free(&sched);
                return 1;
            }
        }
        b3_schedule_free(&sched);
        return 0;
    }

    {
        b3_bench_result_t res;
        if (run_point_two_proc(&sched, rtt_ms, bw_mbps, warmup, iters,
                               &res) != 0) {
            b3_schedule_free(&sched);
            return 1;
        }
        printf(
            "schedule,paramset,rtt_ms,bw_mbps,queries,method,rounds,ands,"
            "bytes_per_party,total_s2s_bytes,local_compute_ms,median_ms,"
            "p95_ms,min_ms,max_ms\n");
        printf(
            "%s,%d,%.1f,%.0f,%zu,measured,%llu,%llu,%llu,%llu,%.3f,%.3f,"
            "%.3f,%.3f,%.3f\n",
            sched.name, sched.paramset, rtt_ms, bw_mbps, iters,
            (unsigned long long)res.rounds, (unsigned long long)res.ands,
            (unsigned long long)res.bytes_per_party,
            (unsigned long long)res.total_s2s_bytes,
            (double)sched.total_compute_ns / 1e6, res.median_ms,
            res.p95_ms, res.min_ms, res.max_ms);
    }
    b3_schedule_free(&sched);
    return 0;
}
