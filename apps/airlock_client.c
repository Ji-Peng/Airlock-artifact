/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Requester client for two-party threshold ML-KEM decapsulation.
 *
 * Encapsulates locally against the public key (--ek), prepares Flight 0
 * queries with tdec_requester_init_query, exchanges each server's share
 * and output concurrently over TCP, finishes with tdec_requester_finish,
 * checks the reconstructed key, and prints per-query and summary JSON.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "deploy.h"
#include "lattice.h"
#include "net.h"
#include "online.h"
#include "requester.h"

#define DEFAULT_TIMEOUT_MS 300000U
#define REQUESTER_ID 1U

static int g_use_det_rng = 0;
static uint64_t g_det_rng_state = 0;

static uint64_t det_rng_next(void)
{
    uint64_t z = (g_det_rng_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

/* Randomness hook for mlkem-native and per-query requester seeds. */
int randombytes(uint8_t *out, size_t outlen)
{
    if (!g_use_det_rng) {
        if (outlen > (size_t)INT_MAX)
            return -1;
        return RAND_bytes(out, (int)outlen) == 1 ? 0 : -1;
    }
    size_t i = 0;
    while (i < outlen) {
        uint64_t r = det_rng_next();
        size_t take = (outlen - i < sizeof(r)) ? (outlen - i) : sizeof(r);
        memcpy(out + i, &r, take);
        i += take;
    }
    return 0;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db)
        return -1;
    if (da > db)
        return 1;
    return 0;
}

static int parse_u64(const char *s, uint64_t *out)
{
    char *end = NULL;
    unsigned long long v;
    if (!s || !*s || s[0] == '-')
        return -1;
    errno = 0;
    v = strtoull(s, &end, 0);
    if (errno != 0 || !end || *end != '\0')
        return -1;
    *out = (uint64_t)v;
    return 0;
}

static void sleep_ms(uint64_t ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s --p0 IP:PORT --p1 IP:PORT --paramset 512|768|1024 "
            "--ek FILE [--queries N] [--invalid-fraction F] "
            "[--test-dk FILE] [--interval-ms MS] [--timeout-ms MS] "
            "[--seed S]\n",
            prog);
}

int main(int argc, char **argv)
{
    const char *p0_spec = NULL;
    const char *p1_spec = NULL;
    lat_paramset_t ps = LAT_MLKEM_768;
    int have_ps = 0;
    const char *ek_path = NULL;
    const char *dk_path = NULL;
    uint64_t queries = 1U;
    double invalid_frac = 0.0;
    uint64_t interval_ms = 0U;
    uint64_t timeout_ms_u64 = DEFAULT_TIMEOUT_MS;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--p0") && i + 1 < argc) {
            p0_spec = argv[++i];
        } else if (!strcmp(argv[i], "--p1") && i + 1 < argc) {
            p1_spec = argv[++i];
        } else if (!strcmp(argv[i], "--paramset") && i + 1 < argc) {
            if (tdec_deploy_parse_paramset(argv[++i], &ps) != 0) {
                fprintf(stderr, "airlock_client: invalid --paramset\n");
                return 2;
            }
            have_ps = 1;
        } else if (!strcmp(argv[i], "--ek") && i + 1 < argc) {
            ek_path = argv[++i];
        } else if (!strcmp(argv[i], "--test-dk") && i + 1 < argc) {
            dk_path = argv[++i];
        } else if (!strcmp(argv[i], "--queries") && i + 1 < argc) {
            if (parse_u64(argv[++i], &queries) != 0 || queries == 0U ||
                queries > 1000000U) {
                fprintf(stderr, "airlock_client: invalid --queries\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--invalid-fraction") &&
                   i + 1 < argc) {
            char *end = NULL;
            invalid_frac = strtod(argv[++i], &end);
            if (!end || *end != '\0' || !(invalid_frac >= 0.0) ||
                invalid_frac > 1.0) {
                fprintf(stderr,
                        "airlock_client: invalid --invalid-fraction\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--interval-ms") && i + 1 < argc) {
            if (parse_u64(argv[++i], &interval_ms) != 0) {
                fprintf(stderr, "airlock_client: invalid --interval-ms\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--timeout-ms") && i + 1 < argc) {
            if (parse_u64(argv[++i], &timeout_ms_u64) != 0 ||
                timeout_ms_u64 == 0U || timeout_ms_u64 > UINT32_MAX) {
                fprintf(stderr, "airlock_client: invalid --timeout-ms\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--seed") && i + 1 < argc) {
            if (parse_u64(argv[++i], &g_det_rng_state) != 0) {
                fprintf(stderr, "airlock_client: invalid --seed\n");
                return 2;
            }
            g_use_det_rng = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (!p0_spec || !p1_spec || !have_ps || !ek_path) {
        usage(argv[0]);
        return 2;
    }

    tdec_req_endpoints_t ep;
    memset(&ep, 0, sizeof(ep));
    if (tdec_deploy_parse_hostport(p0_spec, ep.p0_host, sizeof(ep.p0_host),
                                   &ep.p0_port) != 0 ||
        tdec_deploy_parse_hostport(p1_spec, ep.p1_host, sizeof(ep.p1_host),
                                   &ep.p1_port) != 0) {
        fprintf(stderr, "airlock_client: invalid --p0 or --p1 address\n");
        return 2;
    }
    ep.connect_timeout_ms = (uint32_t)timeout_ms_u64;
    ep.recv_timeout_ms = (uint32_t)timeout_ms_u64;

    signal(SIGPIPE, SIG_IGN);

    lat_params_t params;
    if (lat_params_get(ps, &params) != 0)
        return 1;

    uint8_t ek[TDEC_ONLINE_MAX_EK_BYTES];
    size_t ek_bytes = 0;
    if (tdec_real_ek_load(ek_path, ps, ek, &ek_bytes) != 0) {
        fprintf(stderr, "airlock_client: failed to load --ek %s\n",
                ek_path);
        return 1;
    }

    uint8_t dk[TDEC_REQ_MAX_DK_BYTES];
    int have_dk = 0;
    if (dk_path) {
        size_t dk_bytes = 0;
        if (tdec_real_dk_load(dk_path, ps, dk, &dk_bytes) != 0 ||
            memcmp(dk + params.dk_pke_bytes, ek, params.ek_bytes) != 0) {
            fprintf(stderr,
                    "airlock_client: invalid or mismatched --test-dk %s\n",
                    dk_path);
            OPENSSL_cleanse(dk, sizeof(dk));
            return 1;
        }
        have_dk = 1;
    }

    double *latencies = calloc((size_t)queries, sizeof(double));
    if (!latencies) {
        OPENSSL_cleanse(dk, sizeof(dk));
        return 1;
    }

    uint64_t succeeded = 0, failed = 0, total_bytes = 0;
    size_t lat_count = 0;

    for (uint64_t i = 0; i < queries; i++) {
        uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES];
        uint8_t ss[32], expect_ss[32], k_out[32];
        tdec_req_stats_t qst;
        uint64_t qid = i + 1U;
        int is_invalid = 0;

        if (invalid_frac >= 1.0) {
            is_invalid = 1;
        } else if (invalid_frac > 0.0) {
            double prev = floor((double)i * invalid_frac + 1e-9);
            double curr = floor((double)(i + 1U) * invalid_frac + 1e-9);
            is_invalid = (curr > prev);
        }

        if (tdec_requester_encap(ps, ct, ss, ek) != 0) {
            fprintf(stderr,
                    "airlock_client: local encapsulation failed\n");
            failed++;
            continue;
        }
        if (is_invalid)
            ct[17] ^= 0x04U;

        if (have_dk) {
            if (tdec_requester_dec_local(ps, expect_ss, ct, dk) != 0) {
                failed++;
                continue;
            }
        } else {
            memcpy(expect_ss, ss, 32U);
        }

        int finish_rc = tdec_requester_decap(
            &ep, ps, qid, REQUESTER_ID, ct, params.ct_bytes, k_out, &qst);

        double latency_ms = (double)qst.latency_ns / 1e6;
        uint64_t tx_bytes = qst.tx_bytes;
        uint64_t rx_bytes = qst.rx_bytes;
        uint64_t q_bytes = tx_bytes + rx_bytes;

        int key_ok = 0;
        int dk_checked = 0;
        if (finish_rc == 0) {
            if (!is_invalid) {
                key_ok = (memcmp(k_out, ss, 32U) == 0);
            } else if (have_dk) {
                dk_checked = 1;
                key_ok = (memcmp(k_out, expect_ss, 32U) == 0);
            } else {
                key_ok = (memcmp(k_out, ss, 32U) != 0);
            }
        }
        int ok = (finish_rc == 0 && key_ok);

        if (ok) {
            succeeded++;
            latencies[lat_count++] = latency_ms;
            total_bytes += q_bytes;
        } else {
            failed++;
        }

        printf(
            "{\"event\":\"query\",\"qid\":%llu,\"valid\":%s,\"ok\":%s,"
            "\"key_ok\":%s,\"dk_checked\":%s,\"latency_ms\":%.3f,"
            "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"bytes\":%llu}\n",
            (unsigned long long)qid, is_invalid ? "false" : "true",
            ok ? "true" : "false", key_ok ? "true" : "false",
            dk_checked ? "true" : "false", latency_ms,
            (unsigned long long)tx_bytes, (unsigned long long)rx_bytes,
            (unsigned long long)q_bytes);
        fflush(stdout);

        if (interval_ms > 0U && i + 1U < queries)
            sleep_ms(interval_ms);
    }

    double median_ms = 0.0, p95_ms = 0.0, min_ms = 0.0, max_ms = 0.0;
    if (lat_count > 0) {
        qsort(latencies, lat_count, sizeof(double), cmp_double);
        min_ms = latencies[0];
        max_ms = latencies[lat_count - 1U];
        if (lat_count % 2U == 1U) {
            median_ms = latencies[lat_count / 2U];
        } else {
            median_ms = 0.5 * (latencies[lat_count / 2U - 1U] +
                               latencies[lat_count / 2U]);
        }
        size_t idx95 = (size_t)ceil(0.95 * (double)lat_count);
        if (idx95 == 0U)
            idx95 = 1U;
        if (idx95 > lat_count)
            idx95 = lat_count;
        p95_ms = latencies[idx95 - 1U];
    }

    printf(
        "{\"event\":\"summary\",\"paramset\":%d,\"queries\":%llu,"
        "\"succeeded\":%llu,\"failed\":%llu,\"median_ms\":%.3f,"
        "\"p95_ms\":%.3f,\"min_ms\":%.3f,\"max_ms\":%.3f,"
        "\"bytes_per_query\":%llu}\n",
        (int)ps, (unsigned long long)queries,
        (unsigned long long)succeeded, (unsigned long long)failed,
        median_ms, p95_ms, min_ms, max_ms,
        (unsigned long long)(succeeded ? (total_bytes / succeeded) : 0U));
    fflush(stdout);

    free(latencies);
    OPENSSL_cleanse(dk, sizeof(dk));
    return failed == 0U ? 0 : 1;
}
