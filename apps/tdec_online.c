/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Two-party threshold ML-KEM online phase test and WAN latency benchmark
 * driver (dealer-mode test preprocessing).
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "gc.h"
#include "lattice.h"
#include "net.h"
#include "online.h"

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

static uint64_t app_rng_state = UINT64_C(0x243f6a8885a308d3);

static uint64_t app_rng_next(void)
{
    uint64_t z = (app_rng_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

int randombytes(uint8_t *out, size_t outlen)
{
    size_t i = 0U;
    while (i < outlen) {
        uint64_t r = app_rng_next();
        size_t take = (outlen - i < sizeof(r)) ? (outlen - i) : sizeof(r);
        memcpy(out + i, &r, take);
        i += take;
    }
    return 0;
}

static int mlkem_keygen_dispatch(lat_paramset_t ps, uint8_t *ek,
                                 uint8_t *dk)
{
    if (ps == LAT_MLKEM_512) {
        return mlkem512_keypair(ek, dk);
    }
    if (ps == LAT_MLKEM_768) {
        return mlkem768_keypair(ek, dk);
    }
    if (ps == LAT_MLKEM_1024) {
        return mlkem1024_keypair(ek, dk);
    }
    return -1;
}

static int mlkem_enc_dispatch(lat_paramset_t ps, uint8_t *ct, uint8_t *ss,
                              const uint8_t *ek)
{
    if (ps == LAT_MLKEM_512) {
        return mlkem512_enc(ct, ss, ek);
    }
    if (ps == LAT_MLKEM_768) {
        return mlkem768_enc(ct, ss, ek);
    }
    if (ps == LAT_MLKEM_1024) {
        return mlkem1024_enc(ct, ss, ek);
    }
    return -1;
}

static int mlkem_dec_dispatch(lat_paramset_t ps, uint8_t *ss,
                              const uint8_t *ct, const uint8_t *dk)
{
    if (ps == LAT_MLKEM_512) {
        return mlkem512_dec(ss, ct, dk);
    }
    if (ps == LAT_MLKEM_768) {
        return mlkem768_dec(ss, ct, dk);
    }
    if (ps == LAT_MLKEM_1024) {
        return mlkem1024_dec(ss, ct, dk);
    }
    return -1;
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
    return vals[n / 2U];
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

/* Wire format for F0 (R -> P1) over the requester control channel. */
typedef struct {
    uint64_t qid;
    uint32_t requester_id;
    uint32_t ct_bytes;
    gc_block k_r1;
    gc_block kp_r1;
    uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES];
} f0_wire_p1_t;

typedef struct {
    const tdec_online_circuits_t *circs;
    tdec_party_exec_ctx_t *exec1;
    const tdec_party_key_t *key1;
    tdec_slot_p1_t *slot1;
    tdec_net_t *s2s_p1;
    tdec_net_t *r_to_p1;
    tdec_net_t *p1_to_r;
    const tdec_tamper_cfg_t *tamper;
    tdec_p1_to_r_t out_p1_r;
    tdec_online_stats_t stats1;
    int rc;
} p1_thread_arg_t;

static void *p1_worker(void *arg)
{
    p1_thread_arg_t *a = (p1_thread_arg_t *)arg;
    f0_wire_p1_t f0;
    tdec_req_query_t q1;

    memset(&f0, 0, sizeof(f0));
    memset(&q1, 0, sizeof(q1));
    memset(&a->stats1, 0, sizeof(a->stats1));

    if (tdec_net_recv(a->r_to_p1, &f0, sizeof(f0)) != 0) {
        a->rc = -1;
        return NULL;
    }
    q1.qid = f0.qid;
    q1.requester_id = f0.requester_id;
    q1.ps = a->circs->ps;
    q1.ct_bytes = f0.ct_bytes;
    if (q1.ct_bytes > sizeof(q1.ct)) {
        a->rc = -1;
        return NULL;
    }
    memcpy(q1.ct, f0.ct, q1.ct_bytes);
    q1.k_r1 = f0.k_r1;
    q1.kp_r1 = f0.kp_r1;

    a->rc = tdec_online_p1_exec(a->circs, a->exec1, a->key1, a->slot1, &q1,
                                a->s2s_p1, a->p1_to_r, a->tamper,
                                &a->out_p1_r, &a->stats1);
    return NULL;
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

static int open_s2s_pair(int use_tcp, tdec_net_t *p0, tdec_net_t *p1)
{
    if (!use_tcp) {
        return tdec_net_loopback_pair(p0, p1);
    }
    int listen_fd = -1;
    uint16_t port = 0U;
    tcp_accept_arg_t aarg;
    pthread_t tid;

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
    int crc = tdec_net_tcp_connect(p1, "127.0.0.1", port, 1U, 5000U);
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
    int p0_rc;
    int p1_rc;
    int req_rc;
    uint8_t k_out[TDEC_ONLINE_KEY_BYTES];
    tdec_online_stats_t stats;
    uint64_t net_f1_bytes;
    uint64_t net_f2_bytes;
    uint64_t net_f3_bytes;
    uint64_t net_total_bytes;
} query_outcome_t;

/*
 * Run one complete two-party online query (P0+R on caller thread, P1 on
 * worker thread) over s2s_p0/s2s_p1 and separate R<->P1 control channels.
 */
static int run_single_query(
    const tdec_online_circuits_t *circs, tdec_party_exec_ctx_t *exec0,
    tdec_party_exec_ctx_t *exec1, const tdec_party_key_t *key0,
    const tdec_party_key_t *key1, tdec_slot_p0_t *slot0,
    tdec_slot_p1_t *slot1, const tdec_req_query_t *query,
    tdec_net_t *s2s_p0, tdec_net_t *s2s_p1, const tdec_net_profile_t *prof,
    const tdec_tamper_cfg_t *tamper, int record_transcript,
    query_outcome_t *out)
{
    tdec_net_t r_to_p1_tx, r_to_p1_rx;
    tdec_net_t p1_to_r_tx, p1_to_r_rx;
    p1_thread_arg_t p1_arg;
    pthread_t p1_tid;
    f0_wire_p1_t f0;
    tdec_p0_to_r_t p0_msg;
    tdec_p1_to_r_t p1_msg;
    uint64_t t_start, t_end;

    memset(out, 0, sizeof(*out));
    out->stats.record_transcript = record_transcript;
    memset(&p0_msg, 0, sizeof(p0_msg));
    memset(&p1_msg, 0, sizeof(p1_msg));

    tdec_net_reset_stats(s2s_p0);
    tdec_net_reset_stats(s2s_p1);
    if (prof != NULL) {
        if (tdec_net_set_profile(s2s_p0, prof) != 0 ||
            tdec_net_set_profile(s2s_p1, prof) != 0) {
            return -1;
        }
    }

    if (tdec_net_loopback_pair(&r_to_p1_tx, &r_to_p1_rx) != 0) {
        return -1;
    }
    if (tdec_net_loopback_pair(&p1_to_r_rx, &p1_to_r_tx) != 0) {
        tdec_net_close(&r_to_p1_tx);
        tdec_net_close(&r_to_p1_rx);
        return -1;
    }

    memset(&p1_arg, 0, sizeof(p1_arg));
    p1_arg.circs = circs;
    p1_arg.exec1 = exec1;
    p1_arg.key1 = key1;
    p1_arg.slot1 = slot1;
    p1_arg.s2s_p1 = s2s_p1;
    p1_arg.r_to_p1 = &r_to_p1_rx;
    p1_arg.p1_to_r = &p1_to_r_tx;
    p1_arg.tamper = tamper;
    p1_arg.rc = -1;

    if (pthread_create(&p1_tid, NULL, p1_worker, &p1_arg) != 0) {
        tdec_net_close(&r_to_p1_tx);
        tdec_net_close(&r_to_p1_rx);
        tdec_net_close(&p1_to_r_tx);
        tdec_net_close(&p1_to_r_rx);
        return -1;
    }

    memset(&f0, 0, sizeof(f0));
    f0.qid = query->qid;
    f0.requester_id = query->requester_id;
    f0.ct_bytes = (uint32_t)query->ct_bytes;
    f0.k_r1 = query->k_r1;
    f0.kp_r1 = query->kp_r1;
    memcpy(f0.ct, query->ct, query->ct_bytes);

    /* R's latency timer starts right as R dispatches F0 to P0 and P1. */
    t_start = tdec_net_now_ns();

    if (tdec_net_send(&r_to_p1_tx, &f0, sizeof(f0)) != 0) {
        pthread_join(p1_tid, NULL);
        tdec_net_close(&r_to_p1_tx);
        tdec_net_close(&r_to_p1_rx);
        tdec_net_close(&p1_to_r_tx);
        tdec_net_close(&p1_to_r_rx);
        return -1;
    }

    out->p0_rc = tdec_online_p0_exec(circs, exec0, key0, slot0, query,
                                     s2s_p0, tamper, &p0_msg, &out->stats);

    if (out->p0_rc == 0) {
        if (tdec_net_recv(&p1_to_r_rx, p1_msg.enc_mask_p1,
                          TDEC_ONLINE_OUT_BYTES) == 0) {
            out->req_rc =
                tdec_requester_finish(query, &p0_msg, &p1_msg, out->k_out);
        } else {
            out->req_rc = -1;
        }
    } else {
        out->req_rc = -1;
    }

    t_end = tdec_net_now_ns();

    pthread_join(p1_tid, NULL);
    out->p1_rc = p1_arg.rc;

    out->stats.r_latency_ns = t_end - t_start;
    out->stats.ts_r_start = t_start;
    out->stats.ts_r_end = t_end;
    out->stats.p1_cpu_ns = p1_arg.stats1.p1_cpu_ns;
    out->stats.p1_f1_ns = p1_arg.stats1.p1_f1_ns;
    out->stats.p1_alpha_ns = p1_arg.stats1.p1_alpha_ns;
    out->stats.p1_f3_ns = p1_arg.stats1.p1_f3_ns;
    out->stats.p1_to_r_bytes = p1_arg.stats1.p1_to_r_bytes;
    out->stats.ts_p1_enter = p1_arg.stats1.ts_p1_enter;
    out->stats.ts_p1_alloc = p1_arg.stats1.ts_p1_alloc;
    out->stats.ts_p1_f1_ready = p1_arg.stats1.ts_p1_f1_ready;
    out->stats.ts_p1_f1_sent = p1_arg.stats1.ts_p1_f1_sent;
    out->stats.ts_p1_f2a_recv = p1_arg.stats1.ts_p1_f2a_recv;
    out->stats.ts_p1_alpha_prep = p1_arg.stats1.ts_p1_alpha_prep;
    out->stats.ts_p1_alpha_eval = p1_arg.stats1.ts_p1_alpha_eval;
    out->stats.ts_p1_f2b_recv = p1_arg.stats1.ts_p1_f2b_recv;
    out->stats.ts_p1_j_chk = p1_arg.stats1.ts_p1_j_chk;
    out->stats.ts_p1_reenc = p1_arg.stats1.ts_p1_reenc;
    out->stats.ts_p1_wit_lbl = p1_arg.stats1.ts_p1_wit_lbl;
    out->stats.ts_p1_seal = p1_arg.stats1.ts_p1_seal;
    out->stats.ts_p1_f3_sent = p1_arg.stats1.ts_p1_f3_sent;

    /* Extract flight byte totals directly from tdec_net accounting. */
    for (size_t i = 0U; i < s2s_p0->flights_recorded; i++) {
        const tdec_net_flight_stats_t *f = &s2s_p0->flights[i];
        if (strcmp(f->label, "F1") == 0) {
            out->net_f1_bytes = f->bytes_recv;
        } else if (strcmp(f->label, "F2") == 0) {
            out->net_f2_bytes = f->bytes_sent;
        } else if (strcmp(f->label, "F3") == 0) {
            out->net_f3_bytes = f->bytes_recv;
        }
    }
    out->net_total_bytes =
        s2s_p0->total_bytes_sent + s2s_p0->total_bytes_recv;

    tdec_net_close(&r_to_p1_tx);
    tdec_net_close(&r_to_p1_rx);
    tdec_net_close(&p1_to_r_tx);
    tdec_net_close(&p1_to_r_rx);
    return 0;
}

static int run_correctness_suite(lat_paramset_t ps,
                                 const char *circuit_dir,
                                 gc_backend backend)
{
    tdec_online_circuits_t circs;
    tdec_party_exec_ctx_t exec0, exec1, dealer_cc;
    tdec_party_key_t key0, key1;
    uint8_t ek[TDEC_ONLINE_MAX_EK_BYTES];
    uint8_t dk[MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES];
    uint8_t ct_bad[TDEC_ONLINE_MAX_CT_BYTES];
    uint8_t ss_enc[32], ss_ref[32], ss_ref_bad[32];
    tdec_net_t s2s_p0, s2s_p1;
    uint32_t slot_id = 0U;

    printf("=== Online dealer correctness test: ML-KEM-%d ===\n", (int)ps);
    if (tdec_online_circuits_load(&circs, ps, circuit_dir) != 0) {
        fprintf(stderr,
                "FAIL: failed to load circuits for ML-KEM-%d from %s\n",
                (int)ps, circuit_dir);
        return 1;
    }
    if (tdec_party_exec_ctx_init(&exec0, &circs, 0U) != 0 ||
        tdec_party_exec_ctx_init(&exec1, &circs, 1U) != 0 ||
        tdec_party_exec_ctx_init(&dealer_cc, &circs, 0U) != 0) {
        fprintf(stderr, "FAIL: exec ctx init failed\n");
        tdec_online_circuits_free(&circs);
        return 1;
    }
    if (mlkem_keygen_dispatch(ps, ek, dk) != 0 ||
        tdec_dealer_split_key(ps, ek, dk,
                              UINT64_C(0x1122334455667788) ^ ps, &key0,
                              &key1) != 0) {
        fprintf(stderr, "FAIL: keygen/split failed\n");
        goto fail;
    }

    /* Test both loopback pair and ephemeral TCP (port 0) for valid and
     * invalid ciphertexts. */
    for (int use_tcp = 0; use_tcp <= 1; use_tcp++) {
        if (open_s2s_pair(use_tcp, &s2s_p0, &s2s_p1) != 0) {
            fprintf(stderr, "FAIL: open_s2s_pair(tcp=%d) failed\n",
                    use_tcp);
            goto fail;
        }
        for (int is_valid = 1; is_valid >= 0; is_valid--) {
            tdec_slot_p0_t slot0;
            tdec_slot_p1_t slot1;
            tdec_req_query_t q;
            query_outcome_t res;

            if (mlkem_enc_dispatch(ps, ct, ss_enc, ek) != 0 ||
                mlkem_dec_dispatch(ps, ss_ref, ct, dk) != 0 ||
                memcmp(ss_enc, ss_ref, 32U) != 0) {
                fprintf(stderr, "FAIL: reference mlkem-native mismatch\n");
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            const uint8_t *use_ct = ct;
            const uint8_t *exp_k = ss_ref;
            if (!is_valid) {
                memcpy(ct_bad, ct, circs.params.ct_bytes);
                ct_bad[17] ^= 0x04U;
                if (mlkem_dec_dispatch(ps, ss_ref_bad, ct_bad, dk) != 0 ||
                    memcmp(ss_ref_bad, ss_enc, 32U) == 0) {
                    fprintf(stderr,
                            "FAIL: reference implicit rejection\n");
                    tdec_net_close(&s2s_p0);
                    tdec_net_close(&s2s_p1);
                    goto fail;
                }
                use_ct = ct_bad;
                exp_k = ss_ref_bad;
            }

            if (tdec_dealer_gen_slot(&circs, &dealer_cc, &key0, &key1,
                                     100ULL, slot_id, 9001ULL + slot_id,
                                     backend, &slot0, &slot1) != 0) {
                fprintf(stderr, "FAIL: dealer_gen_slot failed\n");
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            if (tdec_requester_init_query(&q, ps, 1000ULL + slot_id, 7U,
                                          use_ct, circs.params.ct_bytes,
                                          5555ULL + slot_id) != 0) {
                fprintf(stderr, "FAIL: requester_init_query failed\n");
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            slot_id++;

            if (run_single_query(&circs, &exec0, &exec1, &key0, &key1,
                                 &slot0, &slot1, &q, &s2s_p0, &s2s_p1,
                                 NULL, NULL, 1, &res) != 0) {
                fprintf(stderr,
                        "FAIL: run_single_query transport error\n");
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            if (res.p0_rc != 0 || res.p1_rc != 0 || res.req_rc != 0) {
                fprintf(
                    stderr,
                    "FAIL: ML-KEM-%d tcp=%d valid=%d p0=%d p1=%d r=%d\n",
                    (int)ps, use_tcp, is_valid, res.p0_rc, res.p1_rc,
                    res.req_rc);
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            if (memcmp(res.k_out, exp_k, 32U) != 0) {
                fprintf(stderr,
                        "FAIL: ML-KEM-%d tcp=%d valid=%d key mismatch\n",
                        (int)ps, use_tcp, is_valid);
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            if (res.net_f1_bytes != res.stats.f1_bytes ||
                res.net_f2_bytes != res.stats.f2_bytes ||
                res.net_f3_bytes != res.stats.f3_bytes ||
                res.net_total_bytes != res.stats.s2s_total_bytes) {
                fprintf(stderr, "FAIL: flight byte accounting mismatch\n");
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }

            printf(
                "  PASS [ML-KEM-%d %s %s] F1=%llu F2=%llu (a=%llu b=%llu) "
                "F3=%llu (clr=%llu seal=%llu) s2s=%llu B "
                "R=(F0:%llu+%llu P1->R:%llu P0->R:%llu) lat=%.2f ms "
                "tx=%02x%02x%02x%02x%02x%02x%02x%02x\n",
                (int)ps, use_tcp ? "tcp" : "loopback",
                is_valid ? "valid" : "invalid_ct",
                (unsigned long long)res.stats.f1_bytes,
                (unsigned long long)res.stats.f2_bytes,
                (unsigned long long)res.stats.f2a_bytes,
                (unsigned long long)res.stats.f2b_bytes,
                (unsigned long long)res.stats.f3_bytes,
                (unsigned long long)res.stats.f3_clear_bytes,
                (unsigned long long)res.stats.f3_sealed_bytes,
                (unsigned long long)res.stats.s2s_total_bytes,
                (unsigned long long)res.stats.f0_r_to_p0_bytes,
                (unsigned long long)res.stats.f0_r_to_p1_bytes,
                (unsigned long long)res.stats.p1_to_r_bytes,
                (unsigned long long)res.stats.p0_to_r_bytes,
                (double)res.stats.r_latency_ns / 1e6,
                res.stats.transcript_hash[0], res.stats.transcript_hash[1],
                res.stats.transcript_hash[2], res.stats.transcript_hash[3],
                res.stats.transcript_hash[4], res.stats.transcript_hash[5],
                res.stats.transcript_hash[6],
                res.stats.transcript_hash[7]);

            /* Verify consumed slot cannot be reused. */
            {
                tdec_p0_to_r_t dummy0;
                if (tdec_online_p0_exec(&circs, &exec0, &key0, &slot0, &q,
                                        &s2s_p0, NULL, &dummy0,
                                        NULL) == 0) {
                    fprintf(stderr,
                            "FAIL: consumed slot0 allowed reuse\n");
                    tdec_slot_p0_free(&slot0);
                    tdec_slot_p1_free(&slot1);
                    tdec_net_close(&s2s_p0);
                    tdec_net_close(&s2s_p1);
                    goto fail;
                }
            }
            tdec_slot_p0_free(&slot0);
            tdec_slot_p1_free(&slot1);
        }
        tdec_net_close(&s2s_p0);
        tdec_net_close(&s2s_p1);
    }

    /* Negative tests: flipped bits in F3 (clear, sealed, inner beta label)
     * and in server-to-R messages must make P0 abort or R reject. */
    {
        static const struct {
            const char *name;
            tdec_tamper_kind_t kind;
            size_t bit_idx;
            int expect_p0_abort;
        } tamper_cases[] = {
            {"F3_clear_alpha_and", TDEC_TAMPER_F3_CLEAR_BIT, 137U, 1},
            {"F3_clear_j_answer", TDEC_TAMPER_F3_CLEAR_BIT, 327687U + 19U,
             1},
            {"F3_sealed_ct", TDEC_TAMPER_F3_SEALED_BIT, 4099U, 1},
            {"F3_inner_beta_label", TDEC_TAMPER_F3_BETA_LABEL_BIT, 25U, 0},
            {"P1_to_R_bit", TDEC_TAMPER_P1_TO_R_BIT, 11U, 0},
            {"P0_to_R_bit", TDEC_TAMPER_P0_TO_R_BIT, 73U, 0},
        };

        for (size_t ti = 0U;
             ti < sizeof(tamper_cases) / sizeof(tamper_cases[0]); ti++) {
            tdec_slot_p0_t slot0;
            tdec_slot_p1_t slot1;
            tdec_req_query_t q;
            query_outcome_t res;
            tdec_tamper_cfg_t tcfg;

            if (open_s2s_pair(0, &s2s_p0, &s2s_p1) != 0) {
                fprintf(stderr, "FAIL: tamper open_s2s_pair failed\n");
                goto fail;
            }
            if (mlkem_enc_dispatch(ps, ct, ss_enc, ek) != 0 ||
                tdec_dealer_gen_slot(&circs, &dealer_cc, &key0, &key1,
                                     200ULL, slot_id, 7777ULL + slot_id,
                                     backend, &slot0, &slot1) != 0 ||
                tdec_requester_init_query(&q, ps, 2000ULL + slot_id, 9U,
                                          ct, circs.params.ct_bytes,
                                          8888ULL + slot_id) != 0) {
                fprintf(stderr, "FAIL: tamper setup failed\n");
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            slot_id++;

            tcfg.kind = tamper_cases[ti].kind;
            tcfg.bit_index = tamper_cases[ti].bit_idx;
            if (run_single_query(&circs, &exec0, &exec1, &key0, &key1,
                                 &slot0, &slot1, &q, &s2s_p0, &s2s_p1,
                                 NULL, &tcfg, 0, &res) != 0) {
                fprintf(stderr, "FAIL: tamper %s transport error\n",
                        tamper_cases[ti].name);
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }

            if (res.p0_rc == 0 && res.req_rc == 0) {
                fprintf(stderr, "FAIL: tamper %s was NOT detected!\n",
                        tamper_cases[ti].name);
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            if (tamper_cases[ti].expect_p0_abort && res.p0_rc == 0) {
                fprintf(stderr, "FAIL: tamper %s expected P0 abort\n",
                        tamper_cases[ti].name);
                tdec_slot_p0_free(&slot0);
                tdec_slot_p1_free(&slot1);
                tdec_net_close(&s2s_p0);
                tdec_net_close(&s2s_p1);
                goto fail;
            }
            printf(
                "  PASS [ML-KEM-%d tamper %s] p0_abort=%d r_reject=%d\n",
                (int)ps, tamper_cases[ti].name, res.p0_rc != 0,
                res.req_rc != 0);

            tdec_slot_p0_free(&slot0);
            tdec_slot_p1_free(&slot1);
            tdec_net_close(&s2s_p0);
            tdec_net_close(&s2s_p1);
        }
    }

    tdec_party_exec_ctx_free(&dealer_cc);
    tdec_party_exec_ctx_free(&exec1);
    tdec_party_exec_ctx_free(&exec0);
    tdec_online_circuits_free(&circs);
    return 0;

fail:
    tdec_party_exec_ctx_free(&dealer_cc);
    tdec_party_exec_ctx_free(&exec1);
    tdec_party_exec_ctx_free(&exec0);
    tdec_online_circuits_free(&circs);
    return 1;
}

static int run_bench(lat_paramset_t ps, const char *circuit_dir,
                     size_t n_queries, double rtt_ms, double bw_mbps,
                     int use_tcp, gc_backend backend)
{
    tdec_online_circuits_t circs;
    tdec_party_exec_ctx_t exec0, exec1, dealer_cc;
    tdec_party_key_t key0, key1;
    uint8_t ek[TDEC_ONLINE_MAX_EK_BYTES];
    uint8_t dk[MLKEM1024_SECRETKEYBYTES];
    uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES];
    uint8_t ss_enc[32], ss_ref[32];
    tdec_net_t s2s_p0, s2s_p1;
    tdec_net_profile_t prof;
    const size_t warmup = 2U;

    uint64_t *lat_ns = NULL;
    uint64_t *p0_cpu = NULL;
    uint64_t *p1_cpu = NULL;
    uint64_t *p0_w = NULL;
    uint64_t *p0_j = NULL;
    uint64_t *p0_f3 = NULL;
    uint64_t *p0_tail = NULL;
    uint64_t *p1_f1 = NULL;
    uint64_t *p1_alpha = NULL;
    uint64_t *p1_f3 = NULL;
    tdec_online_stats_t last_stats;
    int rc = 1;

    memset(&prof, 0, sizeof(prof));
    if (rtt_ms > 0.0 || bw_mbps > 0.0) {
        uint64_t one_way_ns = (uint64_t)(rtt_ms * 0.5 * 1e6 + 0.5);
        uint64_t bps = (uint64_t)(bw_mbps * 1e6 + 0.5);
        prof.p0_to_p1.delay_ns = one_way_ns;
        prof.p0_to_p1.bandwidth_bps = bps;
        prof.p1_to_p0.delay_ns = one_way_ns;
        prof.p1_to_p0.bandwidth_bps = bps;
    }

    if (tdec_online_circuits_load(&circs, ps, circuit_dir) != 0) {
        fprintf(stderr, "FAIL: load circuits ML-KEM-%d from %s\n", (int)ps,
                circuit_dir);
        return 1;
    }
    if (tdec_party_exec_ctx_init(&exec0, &circs, 0U) != 0 ||
        tdec_party_exec_ctx_init(&exec1, &circs, 1U) != 0 ||
        tdec_party_exec_ctx_init(&dealer_cc, &circs, 0U) != 0) {
        fprintf(stderr, "FAIL: exec ctx init\n");
        tdec_online_circuits_free(&circs);
        return 1;
    }
    if (mlkem_keygen_dispatch(ps, ek, dk) != 0 ||
        tdec_dealer_split_key(ps, ek, dk,
                              UINT64_C(0xabcdef0123456789) ^ ps, &key0,
                              &key1) != 0) {
        fprintf(stderr, "FAIL: keygen/split\n");
        goto cleanup;
    }
    if (open_s2s_pair(use_tcp, &s2s_p0, &s2s_p1) != 0) {
        fprintf(stderr, "FAIL: open_s2s_pair\n");
        goto cleanup;
    }

    lat_ns = calloc(n_queries, sizeof(uint64_t));
    p0_cpu = calloc(n_queries, sizeof(uint64_t));
    p1_cpu = calloc(n_queries, sizeof(uint64_t));
    p0_w = calloc(n_queries, sizeof(uint64_t));
    p0_j = calloc(n_queries, sizeof(uint64_t));
    p0_f3 = calloc(n_queries, sizeof(uint64_t));
    p0_tail = calloc(n_queries, sizeof(uint64_t));
    p1_f1 = calloc(n_queries, sizeof(uint64_t));
    p1_alpha = calloc(n_queries, sizeof(uint64_t));
    p1_f3 = calloc(n_queries, sizeof(uint64_t));
    if (!lat_ns || !p0_cpu || !p1_cpu || !p0_w || !p0_j || !p0_f3 ||
        !p0_tail || !p1_f1 || !p1_alpha || !p1_f3) {
        goto cleanup_net;
    }

    memset(&last_stats, 0, sizeof(last_stats));
    for (size_t iter = 0U; iter < warmup + n_queries; iter++) {
        tdec_slot_p0_t slot0;
        tdec_slot_p1_t slot1;
        tdec_req_query_t q;
        query_outcome_t res;

        if (mlkem_enc_dispatch(ps, ct, ss_enc, ek) != 0 ||
            mlkem_dec_dispatch(ps, ss_ref, ct, dk) != 0) {
            fprintf(stderr, "FAIL: enc/dec at iter %zu\n", iter);
            goto cleanup_net;
        }
        if (tdec_dealer_gen_slot(&circs, &dealer_cc, &key0, &key1, 500ULL,
                                 (uint32_t)iter, 100000ULL + iter, backend,
                                 &slot0, &slot1) != 0 ||
            tdec_requester_init_query(&q, ps, 50000ULL + iter, 1U, ct,
                                      circs.params.ct_bytes,
                                      200000ULL + iter) != 0) {
            fprintf(stderr, "FAIL: slot/query init at iter %zu\n", iter);
            tdec_slot_p0_free(&slot0);
            tdec_slot_p1_free(&slot1);
            goto cleanup_net;
        }

        if (run_single_query(&circs, &exec0, &exec1, &key0, &key1, &slot0,
                             &slot1, &q, &s2s_p0, &s2s_p1, &prof, NULL, 0,
                             &res) != 0 ||
            res.p0_rc != 0 || res.p1_rc != 0 || res.req_rc != 0 ||
            memcmp(res.k_out, ss_ref, 32U) != 0) {
            fprintf(stderr, "FAIL: query %zu failed (p0=%d p1=%d r=%d)\n",
                    iter, res.p0_rc, res.p1_rc, res.req_rc);
            tdec_slot_p0_free(&slot0);
            tdec_slot_p1_free(&slot1);
            goto cleanup_net;
        }

        tdec_slot_p0_free(&slot0);
        tdec_slot_p1_free(&slot1);

        if (iter >= warmup) {
            size_t idx = iter - warmup;
            lat_ns[idx] = res.stats.r_latency_ns;
            p0_cpu[idx] = res.stats.p0_cpu_ns;
            p1_cpu[idx] = res.stats.p1_cpu_ns;
            p0_w[idx] = res.stats.p0_w_ns;
            p0_j[idx] = res.stats.p0_j_ns;
            p0_f3[idx] = res.stats.p0_f3_ns;
            p0_tail[idx] = res.stats.p0_tail_ns;
            p1_f1[idx] = res.stats.p1_f1_ns;
            p1_alpha[idx] = res.stats.p1_alpha_ns;
            p1_f3[idx] = res.stats.p1_f3_ns;
            last_stats = res.stats;
        }
    }

    printf(
        "BENCH ML-KEM-%d transport=%s rtt_ms=%.1f bw_mbps=%.0f "
        "queries=%zu "
        "gc=%s lat=%s\n",
        (int)ps, use_tcp ? "tcp" : "loopback", rtt_ms, bw_mbps, n_queries,
        gc_backend_name(
            backend == GC_AUTO
                ? (gc_backend_available(GC_VAES512)
                       ? GC_VAES512
                       : (gc_backend_available(GC_AVX2)
                              ? GC_AVX2
                              : (gc_backend_available(GC_NEON) ? GC_NEON
                                                               : GC_REF)))
                : backend),
        lat_backend_name());
    printf(
        "  bytes: F1=%llu F2=%llu (F2a=%llu F2b=%llu) F3=%llu (clear=%llu "
        "sealed=%llu) s2s_total=%llu B (%.2f KB)\n",
        (unsigned long long)last_stats.f1_bytes,
        (unsigned long long)last_stats.f2_bytes,
        (unsigned long long)last_stats.f2a_bytes,
        (unsigned long long)last_stats.f2b_bytes,
        (unsigned long long)last_stats.f3_bytes,
        (unsigned long long)last_stats.f3_clear_bytes,
        (unsigned long long)last_stats.f3_sealed_bytes,
        (unsigned long long)last_stats.s2s_total_bytes,
        (double)last_stats.s2s_total_bytes / 1000.0);
    printf(
        "  requester_bytes: F0_to_P0=%llu F0_to_P1=%llu P1_to_R=%llu "
        "P0_to_R=%llu\n",
        (unsigned long long)last_stats.f0_r_to_p0_bytes,
        (unsigned long long)last_stats.f0_r_to_p1_bytes,
        (unsigned long long)last_stats.p1_to_r_bytes,
        (unsigned long long)last_stats.p0_to_r_bytes);
    printf("  r_latency_ms: median=%.3f p95=%.3f\n",
           (double)median_u64(lat_ns, n_queries) / 1e6,
           (double)pct_u64(lat_ns, n_queries, 95U) / 1e6);
    printf(
        "  p0_cpu_ms: median=%.3f (w=%.3f j=%.3f f3_verify=%.3f "
        "beta_tail=%.3f)\n",
        (double)median_u64(p0_cpu, n_queries) / 1e6,
        (double)median_u64(p0_w, n_queries) / 1e6,
        (double)median_u64(p0_j, n_queries) / 1e6,
        (double)median_u64(p0_f3, n_queries) / 1e6,
        (double)median_u64(p0_tail, n_queries) / 1e6);
    printf("  p1_cpu_ms: median=%.3f (f1=%.3f alpha=%.3f f3_seal=%.3f)\n",
           (double)median_u64(p1_cpu, n_queries) / 1e6,
           (double)median_u64(p1_f1, n_queries) / 1e6,
           (double)median_u64(p1_alpha, n_queries) / 1e6,
           (double)median_u64(p1_f3, n_queries) / 1e6);
    {
        uint64_t t0 = last_stats.ts_r_start;
        printf(
            "  timeline_p1_ms (last): enter=%.3f alloc=+%.3f "
            "f1_prep=+%.3f "
            "f1_send=+%.3f f2a_wait=+%.3f a_prep=+%.3f a_eval=+%.3f "
            "f2b_wait=+%.3f j_chk=+%.3f reenc=+%.3f wit_lbl=+%.3f "
            "seal=+%.3f f3_send=+%.3f (end=%.3f)\n",
            (double)(last_stats.ts_p1_enter - t0) / 1e6,
            (double)(last_stats.ts_p1_alloc - last_stats.ts_p1_enter) /
                1e6,
            (double)(last_stats.ts_p1_f1_ready - last_stats.ts_p1_alloc) /
                1e6,
            (double)(last_stats.ts_p1_f1_sent -
                     last_stats.ts_p1_f1_ready) /
                1e6,
            (double)(last_stats.ts_p1_f2a_recv -
                     last_stats.ts_p1_f1_sent) /
                1e6,
            (double)(last_stats.ts_p1_alpha_prep -
                     last_stats.ts_p1_f2a_recv) /
                1e6,
            (double)(last_stats.ts_p1_alpha_eval -
                     last_stats.ts_p1_alpha_prep) /
                1e6,
            (double)(last_stats.ts_p1_f2b_recv -
                     last_stats.ts_p1_alpha_eval) /
                1e6,
            (double)(last_stats.ts_p1_j_chk - last_stats.ts_p1_f2b_recv) /
                1e6,
            (double)(last_stats.ts_p1_reenc - last_stats.ts_p1_j_chk) /
                1e6,
            (double)(last_stats.ts_p1_wit_lbl - last_stats.ts_p1_reenc) /
                1e6,
            (double)(last_stats.ts_p1_seal - last_stats.ts_p1_wit_lbl) /
                1e6,
            (double)(last_stats.ts_p1_f3_sent - last_stats.ts_p1_seal) /
                1e6,
            (double)(last_stats.ts_p1_f3_sent - t0) / 1e6);
        printf(
            "  timeline_p0_ms (last): enter=%.3f alloc=+%.3f "
            "f1_wait=+%.3f "
            "f2a_prep=+%.3f f2a_send=+%.3f j_eval=+%.3f j_pack=+%.3f "
            "f2b_send=+%.3f f3c_wait=+%.3f eval_masks=+%.3f "
            "lbl_proof=+%.3f f3s_wait=+%.3f seal_open=+%.3f "
            "reenc=+%.3f tail=+%.3f "
            "r_fin=+%.3f (end=%.3f)\n",
            (double)(last_stats.ts_p0_enter - t0) / 1e6,
            (double)(last_stats.ts_p0_alloc - last_stats.ts_p0_enter) /
                1e6,
            (double)(last_stats.ts_p0_f1_recv - last_stats.ts_p0_alloc) /
                1e6,
            (double)(last_stats.ts_p0_f2a_ready -
                     last_stats.ts_p0_f1_recv) /
                1e6,
            (double)(last_stats.ts_p0_f2a_sent -
                     last_stats.ts_p0_f2a_ready) /
                1e6,
            (double)(last_stats.ts_p0_j_eval - last_stats.ts_p0_f2a_sent) /
                1e6,
            (double)(last_stats.ts_p0_j_pack - last_stats.ts_p0_j_eval) /
                1e6,
            (double)(last_stats.ts_p0_f2b_sent - last_stats.ts_p0_j_pack) /
                1e6,
            (double)(last_stats.ts_p0_f3c_recv -
                     last_stats.ts_p0_f2b_sent) /
                1e6,
            (double)(last_stats.ts_p0_eval_masks -
                     last_stats.ts_p0_f3c_recv) /
                1e6,
            (double)(last_stats.ts_p0_lbl_proof -
                     last_stats.ts_p0_eval_masks) /
                1e6,
            (double)(last_stats.ts_p0_f3s_recv -
                     last_stats.ts_p0_lbl_proof) /
                1e6,
            (double)(last_stats.ts_p0_seal_open -
                     last_stats.ts_p0_f3s_recv) /
                1e6,
            (double)(last_stats.ts_p0_reenc - last_stats.ts_p0_seal_open) /
                1e6,
            (double)(last_stats.ts_p0_tail_eval - last_stats.ts_p0_reenc) /
                1e6,
            (double)(last_stats.ts_r_end - last_stats.ts_p0_tail_eval) /
                1e6,
            (double)(last_stats.ts_r_end - t0) / 1e6);
    }
    fflush(stdout);
    rc = 0;

cleanup_net:
    free(p1_f3);
    free(p1_alpha);
    free(p1_f1);
    free(p0_tail);
    free(p0_f3);
    free(p0_j);
    free(p0_w);
    free(p1_cpu);
    free(p0_cpu);
    free(lat_ns);
    tdec_net_close(&s2s_p0);
    tdec_net_close(&s2s_p1);

cleanup:
    tdec_party_exec_ctx_free(&dealer_cc);
    tdec_party_exec_ctx_free(&exec1);
    tdec_party_exec_ctx_free(&exec0);
    tdec_online_circuits_free(&circs);
    return rc;
}

static int parse_backend_arg(const char *s, gc_backend *out)
{
    if (strcmp(s, "auto") == 0) {
        *out = GC_AUTO;
    } else if (strcmp(s, "ref") == 0) {
        *out = GC_REF;
    } else if (strcmp(s, "avx2") == 0 || strcmp(s, "aesni-avx2") == 0) {
        *out = GC_AVX2;
    } else if (strcmp(s, "vaes512") == 0 ||
               strcmp(s, "vaes-avx512") == 0) {
        *out = GC_VAES512;
    } else if (strcmp(s, "neon") == 0 || strcmp(s, "neon-aes") == 0) {
        *out = GC_NEON;
    } else {
        return -1;
    }
    return 0;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s --test --circuit-dir DIR [--paramset 512|768|all] "
            "[--backend NAME]\n"
            "  %s --bench --circuit-dir DIR --paramset 512|768|1024 "
            "[--queries N]\n"
            "     [--rtt-ms MS] [--bw-mbps MBPS] "
            "[--transport loopback|tcp] [--backend NAME]\n",
            prog, prog);
}

int main(int argc, char **argv)
{
    int mode_test = 0;
    int mode_bench = 0;
    const char *circuit_dir = NULL;
    const char *ps_str = "all";
    size_t n_queries = 50U;
    double rtt_ms = 0.0;
    double bw_mbps = 0.0;
    int use_tcp = 0;
    gc_backend backend = GC_AUTO;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--test") == 0) {
            mode_test = 1;
        } else if (strcmp(argv[i], "--bench") == 0) {
            mode_bench = 1;
        } else if (strcmp(argv[i], "--circuit-dir") == 0 && i + 1 < argc) {
            circuit_dir = argv[++i];
        } else if (strcmp(argv[i], "--paramset") == 0 && i + 1 < argc) {
            ps_str = argv[++i];
        } else if (strcmp(argv[i], "--queries") == 0 && i + 1 < argc) {
            n_queries = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--rtt-ms") == 0 && i + 1 < argc) {
            rtt_ms = strtod(argv[++i], NULL);
        } else if (strcmp(argv[i], "--bw-mbps") == 0 && i + 1 < argc) {
            bw_mbps = strtod(argv[++i], NULL);
        } else if (strcmp(argv[i], "--transport") == 0 && i + 1 < argc) {
            const char *t = argv[++i];
            if (strcmp(t, "tcp") == 0) {
                use_tcp = 1;
            } else if (strcmp(t, "loopback") == 0) {
                use_tcp = 0;
            } else {
                usage(argv[0]);
                return 2;
            }
        } else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
            if (parse_backend_arg(argv[++i], &backend) != 0) {
                usage(argv[0]);
                return 2;
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (!circuit_dir || (mode_test == mode_bench)) {
        usage(argv[0]);
        return 2;
    }

    if (mode_test) {
        if (strcmp(ps_str, "all") == 0) {
            if (run_correctness_suite(LAT_MLKEM_512, circuit_dir,
                                      backend) != 0 ||
                run_correctness_suite(LAT_MLKEM_768, circuit_dir,
                                      backend) != 0) {
                return 1;
            }
            return 0;
        }
        int ps_val = atoi(ps_str);
        if (ps_val != 512 && ps_val != 768 && ps_val != 1024) {
            usage(argv[0]);
            return 2;
        }
        return run_correctness_suite((lat_paramset_t)ps_val, circuit_dir,
                                     backend);
    }

    int ps_val = atoi(ps_str);
    if ((ps_val != 512 && ps_val != 768 && ps_val != 1024) ||
        n_queries == 0U) {
        usage(argv[0]);
        return 2;
    }
    return run_bench((lat_paramset_t)ps_val, circuit_dir, n_queries,
                     rtt_ms, bw_mbps, use_tcp, backend);
}
