/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Crash-between-record-and-send tests for P1 (before F1) and P0 (before
 * F2): a forked child attaches a test hook that terminates the process
 * with SIGKILL immediately after tdec_store_consume_slot completes its
 * fdatasync and strictly before the first key-dependent message is sent.
 * The parent verifies:
 *   1. The child died via SIGKILL and transmitted 0 bytes of F1 / F2.
 *   2. After restarting (reopening the counter and log), the slot and
 *      instance are refused by both the store API and the online protocol
 *      entry points, while a fresh instance (> HWM) is accepted.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gc.h"
#include "lattice.h"
#include "net.h"
#include "online.h"
#include "store.h"

#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define CHECK(cond)                                                 \
    do {                                                            \
        if (!(cond)) {                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                    #cond);                                         \
            _exit(1);                                               \
        }                                                           \
    } while (0)

static uint64_t rng_state = UINT64_C(0x243f6a8885a308d3);

static uint64_t rng_next(void)
{
    uint64_t z = (rng_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

int randombytes(uint8_t *out, size_t outlen)
{
    size_t i = 0U;
    while (i < outlen) {
        uint64_t r = rng_next();
        size_t take = (outlen - i < sizeof(r)) ? (outlen - i) : sizeof(r);
        memcpy(out + i, &r, take);
        i += take;
    }
    return 0;
}

static void crash_hook(void *ctx, unsigned party, uint64_t inst_id,
                       uint32_t slot_id)
{
    (void)ctx;
    (void)party;
    (void)inst_id;
    (void)slot_id;
    raise(SIGKILL);
}

static void make_temp_dirs(char *root, size_t rcap, char *log_dir,
                           size_t lcap, char *ctr_dir, size_t ccap)
{
    const char *base = getenv("TMPDIR");
    if (!base || !*base) {
        base = "/tmp";
    }
    snprintf(root, rcap, "%s/tdec_store_crash_XXXXXX", base);
    CHECK(mkdtemp(root) != NULL);
    snprintf(log_dir, lcap, "%s/log", root);
    snprintf(ctr_dir, ccap, "%s/ctr", root);
    CHECK(mkdir(log_dir, 0700) == 0);
    CHECK(mkdir(ctr_dir, 0700) == 0);
}

static void cleanup_temp_dirs(const char *root, const char *log_dir,
                              const char *ctr_dir)
{
    char p[512];
    for (unsigned party = 0U; party < 2U; party++) {
        snprintf(p, sizeof(p), "%s/party_%u.log", log_dir, party);
        (void)unlink(p);
        snprintf(p, sizeof(p), "%s/party_%u.hwm", ctr_dir, party);
        (void)unlink(p);
        snprintf(p, sizeof(p), "%s/party_%u.hwm.tmp", ctr_dir, party);
        (void)unlink(p);
    }
    (void)rmdir(log_dir);
    (void)rmdir(ctr_dir);
    (void)rmdir(root);
}

static size_t drain_fd_bytes(int fd)
{
    uint8_t buf[256];
    size_t total = 0U;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            total += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    return total;
}

static void test_crash_p1_before_f1(const tdec_online_circuits_t *circs,
                                    const tdec_party_key_t *k0,
                                    const tdec_party_key_t *k1,
                                    const tdec_req_query_t *q)
{
    char root[256], log_dir[300], ctr_dir[300];
    int lfd = -1;
    uint16_t port = 0U;
    pid_t pid;
    int status = 0;
    size_t received = 0U;
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t opt;
    tdec_store_replay_info_t info;

    make_temp_dirs(root, sizeof(root), log_dir, sizeof(log_dir), ctr_dir,
                   sizeof(ctr_dir));
    CHECK(tdec_net_tcp_listen("127.0.0.1", 0U, &lfd, &port) == 0);

    fflush(stdout);
    fflush(stderr);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        tdec_party_exec_ctx_t exec1;
        tdec_slot_p0_t slot0;
        tdec_slot_p1_t slot1;
        tdec_net_t s2s;
        tdec_p1_to_r_t out_p1;
        tdec_file_counter_t *cfc = NULL;
        tdec_store_t *cs = NULL;
        tdec_store_options_t copt;

        close(lfd);
        CHECK(tdec_party_exec_ctx_init(&exec1, circs, 1U) == 0);
        CHECK(tdec_dealer_gen_slot(circs, NULL, k0, k1, 1U, 0U, 1001U,
                                   GC_AUTO, &slot0, &slot1) == 0);
        tdec_slot_p0_free(&slot0);

        CHECK(tdec_file_counter_open(&cfc, ctr_dir, 1U) == 0);
        memset(&copt, 0, sizeof(copt));
        copt.party = 1U;
        copt.log_dir = log_dir;
        copt.counter = tdec_file_counter_iface(cfc);
        copt.after_consume_hook = crash_hook;
        CHECK(tdec_store_open(&cs, &copt, NULL) == TDEC_STORE_OK);
        CHECK(tdec_store_begin_instance(cs, 1U, 2U) == TDEC_STORE_OK);
        CHECK(tdec_store_finish_offline(cs, 1U, 2U) == TDEC_STORE_OK);
        slot1.store = cs;

        CHECK(tdec_net_tcp_connect(&s2s, "127.0.0.1", port, 1U, 10000) ==
              0);
        /* Must crash inside crash_hook after fdatasync and before F1. */
        (void)tdec_online_p1_exec(circs, &exec1, k1, &slot1, q, &s2s, NULL,
                                  NULL, &out_p1, NULL);
        _exit(42);
    }

    {
        int cfd = accept(lfd, NULL, NULL);
        CHECK(cfd >= 0);
        received = drain_fd_bytes(cfd);
        close(cfd);
        close(lfd);
    }
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    CHECK(received == 0U);

    /* Restart P1 and verify slot (1, 0) and instance 1 are refused. */
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 1U) == 0);
    memset(&opt, 0, sizeof(opt));
    opt.party = 1U;
    opt.log_dir = log_dir;
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);
    CHECK(info.counter_hwm == 1U && info.log_max_inst == 1U);
    CHECK(info.consumed_slots == 1U && info.torn_tail_bytes == 0U);
    CHECK(tdec_store_is_slot_consumed(s, 1U, 0U) == 1);
    CHECK(tdec_store_consume_slot(s, 1U, 0U) == TDEC_STORE_ERR_REUSED);
    CHECK(tdec_store_consume_slot(s, 1U, 1U) == TDEC_STORE_ERR_BELOW_HWM);
    CHECK(tdec_store_begin_instance(s, 1U, 2U) ==
          TDEC_STORE_ERR_BELOW_HWM);

    /* Attempting to execute slot (1, 0) via tdec_online_p1_exec refuses
     * before sending any bytes. */
    {
        tdec_party_exec_ctx_t exec1;
        tdec_slot_p0_t slot0;
        tdec_slot_p1_t slot1;
        tdec_net_t n0, n1;
        tdec_p1_to_r_t out_p1;
        CHECK(tdec_party_exec_ctx_init(&exec1, circs, 1U) == 0);
        CHECK(tdec_dealer_gen_slot(circs, NULL, k0, k1, 1U, 0U, 1002U,
                                   GC_AUTO, &slot0, &slot1) == 0);
        tdec_slot_p0_free(&slot0);
        slot1.store = s;
        CHECK(tdec_net_loopback_pair(&n0, &n1) == 0);
        CHECK(tdec_online_p1_exec(circs, &exec1, k1, &slot1, q, &n1, NULL,
                                  NULL, &out_p1, NULL) != 0);
        CHECK(n1.total_bytes_sent == 0U);
        tdec_net_close(&n0);
        tdec_net_close(&n1);
        tdec_slot_p1_free(&slot1);
        tdec_party_exec_ctx_free(&exec1);
    }

    /* Fresh instance 2 (> HWM) is accepted. */
    CHECK(tdec_store_begin_instance(s, 2U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 2U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 2U, 0U) == TDEC_STORE_OK);

    tdec_store_close(s);
    tdec_file_counter_close(fc);
    cleanup_temp_dirs(root, log_dir, ctr_dir);
    printf(
        "  PASS [P1 crash between record and F1 -> restarted slot "
        "refused]\n");
}

static void test_crash_p0_before_f2(const tdec_online_circuits_t *circs,
                                    const tdec_party_key_t *k0,
                                    const tdec_party_key_t *k1,
                                    const tdec_req_query_t *q)
{
    char root[256], log_dir[300], ctr_dir[300];
    int lfd = -1;
    uint16_t port = 0U;
    pid_t pid;
    int status = 0;
    size_t received = 0U;
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t opt;
    tdec_store_replay_info_t info;

    make_temp_dirs(root, sizeof(root), log_dir, sizeof(log_dir), ctr_dir,
                   sizeof(ctr_dir));
    CHECK(tdec_net_tcp_listen("127.0.0.1", 0U, &lfd, &port) == 0);

    fflush(stdout);
    fflush(stderr);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        tdec_party_exec_ctx_t exec0;
        tdec_slot_p0_t slot0;
        tdec_slot_p1_t slot1;
        tdec_net_t s2s;
        tdec_p0_to_r_t out_p0;
        tdec_file_counter_t *cfc = NULL;
        tdec_store_t *cs = NULL;
        tdec_store_options_t copt;

        close(lfd);
        CHECK(tdec_party_exec_ctx_init(&exec0, circs, 0U) == 0);
        CHECK(tdec_dealer_gen_slot(circs, NULL, k0, k1, 1U, 0U, 2001U,
                                   GC_AUTO, &slot0, &slot1) == 0);
        tdec_slot_p1_free(&slot1);

        CHECK(tdec_file_counter_open(&cfc, ctr_dir, 0U) == 0);
        memset(&copt, 0, sizeof(copt));
        copt.party = 0U;
        copt.log_dir = log_dir;
        copt.counter = tdec_file_counter_iface(cfc);
        copt.after_consume_hook = crash_hook;
        CHECK(tdec_store_open(&cs, &copt, NULL) == TDEC_STORE_OK);
        CHECK(tdec_store_begin_instance(cs, 1U, 2U) == TDEC_STORE_OK);
        CHECK(tdec_store_finish_offline(cs, 1U, 2U) == TDEC_STORE_OK);
        slot0.store = cs;

        CHECK(tdec_net_tcp_connect(&s2s, "127.0.0.1", port, 0U, 10000) ==
              0);
        /* Must crash inside crash_hook after fdatasync and before F2. */
        (void)tdec_online_p0_exec(circs, &exec0, k0, &slot0, q, &s2s, NULL,
                                  &out_p0, NULL);
        _exit(42);
    }

    {
        int cfd = accept(lfd, NULL, NULL);
        CHECK(cfd >= 0);
        received = drain_fd_bytes(cfd);
        close(cfd);
        close(lfd);
    }
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    CHECK(received == 0U);

    /* Restart P0 and verify slot (1, 0) and instance 1 are refused. */
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    memset(&opt, 0, sizeof(opt));
    opt.party = 0U;
    opt.log_dir = log_dir;
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);
    CHECK(info.counter_hwm == 1U && info.log_max_inst == 1U);
    CHECK(info.consumed_slots == 1U && info.torn_tail_bytes == 0U);
    CHECK(tdec_store_is_slot_consumed(s, 1U, 0U) == 1);
    CHECK(tdec_store_consume_slot(s, 1U, 0U) == TDEC_STORE_ERR_REUSED);
    CHECK(tdec_store_begin_instance(s, 1U, 2U) ==
          TDEC_STORE_ERR_BELOW_HWM);

    {
        tdec_party_exec_ctx_t exec0;
        tdec_slot_p0_t slot0;
        tdec_slot_p1_t slot1;
        tdec_net_t n0, n1;
        tdec_p0_to_r_t out_p0;
        CHECK(tdec_party_exec_ctx_init(&exec0, circs, 0U) == 0);
        CHECK(tdec_dealer_gen_slot(circs, NULL, k0, k1, 1U, 0U, 2002U,
                                   GC_AUTO, &slot0, &slot1) == 0);
        tdec_slot_p1_free(&slot1);
        slot0.store = s;
        CHECK(tdec_net_loopback_pair(&n0, &n1) == 0);
        CHECK(tdec_online_p0_exec(circs, &exec0, k0, &slot0, q, &n0, NULL,
                                  &out_p0, NULL) != 0);
        CHECK(n0.total_bytes_sent == 0U);
        tdec_net_close(&n0);
        tdec_net_close(&n1);
        tdec_slot_p0_free(&slot0);
        tdec_party_exec_ctx_free(&exec0);
    }

    CHECK(tdec_store_begin_instance(s, 2U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 2U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 2U, 0U) == TDEC_STORE_OK);

    tdec_store_close(s);
    tdec_file_counter_close(fc);
    cleanup_temp_dirs(root, log_dir, ctr_dir);
    printf(
        "  PASS [P0 crash between record and F2 -> restarted slot "
        "refused]\n");
}

int main(int argc, char **argv)
{
    const char *circuit_dir = NULL;
    tdec_online_circuits_t circs;
    tdec_party_key_t k0, k1;
    tdec_req_query_t q;
    uint8_t ek[MLKEM512_PUBLICKEYBYTES];
    uint8_t dk[MLKEM512_SECRETKEYBYTES];
    uint8_t ct[MLKEM512_CIPHERTEXTBYTES];
    uint8_t ss[32];

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--circuit-dir") && i + 1 < argc) {
            circuit_dir = argv[++i];
        } else {
            fprintf(stderr, "usage: %s --circuit-dir DIR\n", argv[0]);
            return 2;
        }
    }
    if (!circuit_dir) {
        fprintf(stderr, "usage: %s --circuit-dir DIR\n", argv[0]);
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);
    printf("=== Durable store crash-between-record-and-send tests ===\n");
    CHECK(tdec_online_circuits_load(&circs, LAT_MLKEM_512, circuit_dir) ==
          0);
    CHECK(mlkem512_keypair(ek, dk) == 0);
    CHECK(mlkem512_enc(ct, ss, ek) == 0);
    CHECK(tdec_dealer_split_key(LAT_MLKEM_512, ek, dk, 0x12345678ULL, &k0,
                                &k1) == 0);
    CHECK(tdec_requester_init_query(&q, LAT_MLKEM_512, 100U, 7U, ct,
                                    sizeof(ct), 9999U) == 0);

    test_crash_p1_before_f1(&circs, &k0, &k1, &q);
    test_crash_p0_before_f2(&circs, &k0, &k1, &q);

    tdec_online_circuits_free(&circs);
    printf("ALL PASSED\n");
    return 0;
}
