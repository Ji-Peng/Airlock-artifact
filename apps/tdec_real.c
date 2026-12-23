/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Two-party threshold ML-KEM with two-party preprocessing: test and
 * benchmark driver. P0 (with the requester R) runs in the parent process,
 * P1 in a forked child; all channels are local TCP connections.
 */

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "deploy.h"
#include "gc.h"
#include "kpke.h"
#include "lattice.h"
#include "net.h"
#include "online.h"
#include "real.h"
#include "store.h"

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

#define MAX_SLOTS 32U

static tdec_mode_t app_mode = TDEC_MODE_E;

static uint64_t app_rng_state = UINT64_C(0x6a09e667f3bcc908);

static uint64_t app_rng_next(void)
{
    uint64_t z = (app_rng_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

/* Deterministic randomness for key generation and encapsulation only; the
 * preprocessing draws its secrets from system entropy. */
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

static int mlkem_keygen(lat_paramset_t ps, uint8_t *ek, uint8_t *dk)
{
    switch (ps) {
        case LAT_MLKEM_512:
            return mlkem512_keypair(ek, dk);
        case LAT_MLKEM_768:
            return mlkem768_keypair(ek, dk);
        case LAT_MLKEM_1024:
            return mlkem1024_keypair(ek, dk);
    }
    return -1;
}

static int mlkem_enc(lat_paramset_t ps, uint8_t *ct, uint8_t *ss,
                     const uint8_t *ek)
{
    switch (ps) {
        case LAT_MLKEM_512:
            return mlkem512_enc(ct, ss, ek);
        case LAT_MLKEM_768:
            return mlkem768_enc(ct, ss, ek);
        case LAT_MLKEM_1024:
            return mlkem1024_enc(ct, ss, ek);
    }
    return -1;
}

static int mlkem_dec(lat_paramset_t ps, uint8_t *ss, const uint8_t *ct,
                     const uint8_t *dk)
{
    switch (ps) {
        case LAT_MLKEM_512:
            return mlkem512_dec(ss, ct, dk);
        case LAT_MLKEM_768:
            return mlkem768_dec(ss, ct, dk);
        case LAT_MLKEM_1024:
            return mlkem1024_dec(ss, ct, dk);
    }
    return -1;
}

/* One instance run: inputs shared by both processes (set before fork). */
typedef struct {
    lat_paramset_t ps;
    tdec_requester_role_t requester;
    const char *circuit_dir;
    gc_backend backend;
    size_t slots;
    tdec_real_tamper_t real_tamper;
    tdec_tamper_cfg_t online_tamper[MAX_SLOTS];
    double rtt_ms[MAX_SLOTS];
    tdec_req_query_t query[MAX_SLOTS];
    uint8_t expect[MAX_SLOTS][32];
    tdec_party_key_t key[2];
    unsigned port;
    unsigned workers;
    size_t prep_batch;
    uint8_t prep_force_stars;
    uint64_t inst_id;
    int use_store;
    int abort_profile;
    unsigned fixture_index;
    const char *log_dir;
    const char *counter_dir;
} instance_t;

/* Result of one party. */
typedef struct {
    int offline_rc;
    /* Party exec rc; -2 = not run. */
    int slot_rc[MAX_SLOTS];
    /* P0 process only. */
    int req_rc[MAX_SLOTS];
    int key_ok[MAX_SLOTS];
    uint64_t lat_ns[MAX_SLOTS];
    uint64_t s2s_bytes[MAX_SLOTS];
    uint64_t f_bytes[MAX_SLOTS][3];
    /* P0: cpu, J, F3 verify, beta_tail; P1: cpu, F1, alpha, F3 seal. */
    uint64_t cpu_ns[MAX_SLOTS][4];
    /* Durable store consume + fdatasync time per slot (ns). */
    uint64_t store_ns[MAX_SLOTS];
    tdec_real_stats_t st;
    tdec_online_stats_t abort_stats[MAX_SLOTS];
    uint64_t requester_abort_ns[MAX_SLOTS];
    uint64_t requester_sent[MAX_SLOTS];
    int consumed[MAX_SLOTS];
    int replay_blocked[MAX_SLOTS];
    int remaining_blocked;
    int instance_refused;
} party_result_t;

/* CTest can branch independent test worlds from two already checked
 * preprocessing fixtures. No branch observes another branch's messages.
 * The measured profile always generates material separately for each case.
 */
typedef struct {
    tdec_online_circuits_t circs;
    tdec_party_exec_ctx_t exec;
    tdec_party_key_t key;
    void *slots;
    tdec_real_stats_t stats;
} abort_fixture_t;
static abort_fixture_t *active_fixture;
static int fixture_fd[2] = {-1, -1};
static pid_t fixture_pid[2];
static int fixture_dispatch(instance_t *, party_result_t *,
                            party_result_t *);

typedef struct {
    int enabled;
    int owned_tmp;
    char tmp_root[256];
    char log_dir[300];
    char counter_dir[300];
} store_dirs_t;

static int mkdir_ok(const char *path)
{
    if (mkdir(path, 0700) == 0 || errno == EEXIST)
        return 0;
    return -1;
}

static int store_dirs_init(store_dirs_t *sd, int use_store,
                           const char *store_dir, const char *counter_dir)
{
    memset(sd, 0, sizeof(*sd));
    sd->enabled = use_store != 0;
    if (!sd->enabled)
        return 0;
    if (store_dir && *store_dir) {
        if (mkdir_ok(store_dir) != 0)
            return -1;
        snprintf(sd->log_dir, sizeof(sd->log_dir), "%s/log", store_dir);
        if (counter_dir && *counter_dir) {
            snprintf(sd->counter_dir, sizeof(sd->counter_dir), "%s",
                     counter_dir);
        } else {
            snprintf(sd->counter_dir, sizeof(sd->counter_dir),
                     "%s/counter", store_dir);
        }
    } else {
        const char *base = getenv("TMPDIR");
        if (!base || !*base)
            base = "/tmp";
        snprintf(sd->tmp_root, sizeof(sd->tmp_root),
                 "%s/tdec_real_store_XXXXXX", base);
        if (!mkdtemp(sd->tmp_root))
            return -1;
        sd->owned_tmp = 1;
        snprintf(sd->log_dir, sizeof(sd->log_dir), "%s/log", sd->tmp_root);
        if (counter_dir && *counter_dir) {
            snprintf(sd->counter_dir, sizeof(sd->counter_dir), "%s",
                     counter_dir);
        } else {
            snprintf(sd->counter_dir, sizeof(sd->counter_dir),
                     "%s/counter", sd->tmp_root);
        }
    }
    if (mkdir_ok(sd->log_dir) != 0 || mkdir_ok(sd->counter_dir) != 0)
        return -1;
    if (tdec_store_check_separate_dirs(sd->log_dir, sd->counter_dir) != 0)
        return -1;
    return 0;
}

static void store_dirs_cleanup(const store_dirs_t *sd)
{
    char path[384];
    if (!sd || !sd->owned_tmp || !sd->tmp_root[0])
        return;
    for (unsigned p = 0; p < 2; p++) {
        snprintf(path, sizeof(path), "%s/party_%u.log", sd->log_dir, p);
        (void)unlink(path);
        snprintf(path, sizeof(path), "%s/party_%u.hwm", sd->counter_dir,
                 p);
        (void)unlink(path);
        snprintf(path, sizeof(path), "%s/party_%u.hwm.tmp",
                 sd->counter_dir, p);
        (void)unlink(path);
    }
    (void)rmdir(sd->log_dir);
    (void)rmdir(sd->counter_dir);
    (void)rmdir(sd->tmp_root);
}

/* Reserve the whole port block together, probing the wildcard address used
 * by the emp listener. A loopback-only probe misses wildcard conflicts. */
static unsigned pick_ports(void)
{
    for (unsigned tries = 0; tries < 128; tries++) {
        int sockets[7];
        unsigned count = 0, base = 0;
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_ANY);
        for (unsigned i = 0; i < 7; i++) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0)
                break;
            a.sin_port = htons((uint16_t)(i ? base + i : 0));
            if (bind(fd, (struct sockaddr *)&a, sizeof(a))) {
                close(fd);
                break;
            }
            sockets[count++] = fd;
            if (i == 0) {
                socklen_t len = sizeof(a);
                if (getsockname(fd, (struct sockaddr *)&a, &len))
                    break;
                base = ntohs(a.sin_port);
                if (base > 65528)
                    break;
            }
        }
        for (unsigned i = 0; i < count; i++)
            close(sockets[i]);
        if (count == 7)
            return base;
    }
    return 0;
}

static int control_io(int fd, void *data, size_t bytes, int writing)
{
    uint8_t *p = data;
    while (bytes) {
        ssize_t n = writing ? send(fd, p, bytes, MSG_NOSIGNAL)
                            : recv(fd, p, bytes, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        bytes -= (size_t)n;
    }
    return 0;
}

/* The caller coordinates instance disposal using failure-class reports.
 * The test control socket carries no protocol data or failure details. */
static int exchange_status(int fd, uint8_t mine, uint8_t *peer)
{
    return send(fd, &mine, 1, MSG_NOSIGNAL) == 1 &&
                   recv(fd, peer, 1, MSG_WAITALL) == 1
               ? 0
               : -1;
}

static void run_party(const instance_t *in, unsigned party,
                      party_result_t *res, int control)
{
    tdec_online_circuits_t circs;
    tdec_party_exec_ctx_t exec;
    tdec_party_key_t key = in->key[party];
    tdec_slot_p0_t *s0 = NULL;
    tdec_slot_p1_t *s1 = NULL;
    tdec_net_t s2s, rch;
    int s2s_open = 0, r_open = 0;
    unsigned role = party ^ (in->requester == TDEC_REQUESTER_P1);
    tdec_real_options_t o;
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *store = NULL;

    memset(res, 0, sizeof(*res));
    res->offline_rc = -1;
    for (size_t j = 0; j < MAX_SLOTS; j++) {
        res->slot_rc[j] = -2;
        res->req_rc[j] = -2;
    }
    if (active_fixture) {
        circs = active_fixture->circs;
        exec = active_fixture->exec;
        key = active_fixture->key;
        if (role == 0)
            s0 = active_fixture->slots;
        else
            s1 = active_fixture->slots;
        goto open_store;
    }
    if (tdec_online_circuits_load_mode(&circs, in->ps, in->circuit_dir,
                                       in->requester, key.mode) != 0)
        return;
    if (tdec_party_exec_ctx_init(&exec, &circs, role) != 0) {
        tdec_online_circuits_free(&circs);
        return;
    }
    if (role == 0)
        s0 = calloc(in->slots, sizeof(*s0));
    else
        s1 = calloc(in->slots, sizeof(*s1));
    if (!s0 && !s1)
        goto done;

open_store:
    if (in->use_store) {
        if (tdec_real_store_open_party(in->log_dir, in->counter_dir, party,
                                       &fc, &store, NULL) != 0)
            goto done;
    }

    if (active_fixture) {
        res->offline_rc = 0;
        res->st = active_fixture->stats;
        if (!store || tdec_store_begin_instance(store, in->inst_id,
                                                (uint32_t)in->slots))
            goto done;
        for (size_t j = 0; j < in->slots; j++) {
            if (tdec_store_record_offline_slot(store, in->inst_id,
                                               (uint32_t)j))
                goto done;
            if (s0)
                s0[j].store = store;
            else
                s1[j].store = store;
        }
        if (tdec_store_finish_offline(store, in->inst_id,
                                      (uint32_t)in->slots))
            goto done;
        goto online_start;
    }
    memset(&o, 0, sizeof(o));
    o.party = party;
    o.peer_ipv4 = "127.0.0.1";
    o.port = in->port;
    o.workers = in->workers;
    o.slots = in->slots;
    o.inst_id = in->inst_id ? in->inst_id : 77U;
    o.backend = in->backend;
    o.tamper = in->real_tamper;
    o.circuit_dir = in->circuit_dir;
    o.prep_batch = in->prep_batch;
    o.prep_force_stars = in->prep_force_stars;
    o.store = store;
    res->offline_rc =
        tdec_real_offline(&o, &circs, &exec, &key,
                          role == 0 ? (void *)s0 : (void *)s1, &res->st);
    if (res->offline_rc != 0)
        goto done;

online_start:
    /* Online channels: P0-P1 at port+5, R-P1 at port+6 (R lives at P0). */
    if (party == 0) {
        if (tdec_net_tcp_server(&s2s, "127.0.0.1",
                                (uint16_t)(in->port + 5), 0) != 0)
            goto done;
        s2s_open = 1;
        if (tdec_net_tcp_server(&rch, "127.0.0.1",
                                (uint16_t)(in->port + 6), 0) != 0)
            goto done;
        r_open = 1;
    } else {
        if (tdec_net_tcp_connect(&s2s, "127.0.0.1",
                                 (uint16_t)(in->port + 5), 1, 20000) != 0)
            goto done;
        s2s_open = 1;
        if (tdec_net_tcp_connect(&rch, "127.0.0.1",
                                 (uint16_t)(in->port + 6), 1, 20000) != 0)
            goto done;
        r_open = 1;
    }

    if (in->abort_profile) {
        tdec_net_set_recv_timeout(&s2s, 2000);
        tdec_net_set_recv_timeout(&rch, 2000);
    }
    for (size_t j = 0; j < in->slots; j++) {
        tdec_net_profile_t prof;
        tdec_online_stats_t st;
        memset(&prof, 0, sizeof(prof));
        memset(&st, 0, sizeof(st));
        if (in->rtt_ms[j] > 0) {
            uint64_t ow = (uint64_t)(in->rtt_ms[j] * 0.5e6 + 0.5);
            prof.p0_to_p1.delay_ns = ow;
            prof.p1_to_p0.delay_ns = ow;
        }
        tdec_net_reset_stats(&s2s);
        if (tdec_net_set_profile(&s2s, &prof) != 0)
            break;
        if (in->abort_profile &&
            in->online_tamper[j].kind == TDEC_TAMPER_SERVER_TIMEOUT)
            tdec_net_set_recv_timeout(&s2s, party ? 2000 : 150);
        if (role == 1) {
            tdec_req_query_t q;
            tdec_p1_to_r_t out;
            if (tdec_deploy_recv_f0(&rch, in->ps, 1U, &q) != 0)
                break;
            res->slot_rc[j] = tdec_online_p1_exec(
                &circs, &exec, &key, &s1[j], &q, &s2s, &rch,
                &in->online_tamper[j], &out, &st);
            res->cpu_ns[j][0] = st.p1_cpu_ns;
            res->cpu_ns[j][1] = st.p1_f1_ns;
            res->cpu_ns[j][2] = st.p1_alpha_ns;
            res->cpu_ns[j][3] = st.p1_f3_ns;
            res->store_ns[j] = st.p1_store_ns;
            if (res->slot_rc[j] != 0 && !in->abort_profile)
                break;
        } else {
            const tdec_req_query_t *q = &in->query[j];
            tdec_p0_to_r_t m0;
            tdec_p1_to_r_t m1;
            uint8_t k[32];
            uint64_t t0 = tdec_net_now_ns();
            if (tdec_deploy_send_f0(&rch, q, 1U) != 0)
                break;
            res->slot_rc[j] =
                tdec_online_p0_exec(&circs, &exec, &key, &s0[j], q, &s2s,
                                    &in->online_tamper[j], &m0, &st);
            if (res->slot_rc[j] != 0 && !in->abort_profile)
                break;
            if (res->slot_rc[j] == 0)
                res->req_rc[j] =
                    tdec_deploy_recv_p1_out(&rch, &m1) == 0
                        ? (in->requester
                               ? tdec_server_finish(&circs, &s0[j], &m0,
                                                    &m1, k)
                               : tdec_requester_finish(q, &m0, &m1, k))
                        : -1;
            /* A server requester whose release-packet check fails ends
             * the instance, as every other failed server check does. */
            if (in->requester && res->slot_rc[j] == 0 && res->req_rc[j]) {
                st.fail_stage = TDEC_ONLINE_STAGE_OUTPUT_MASK;
                st.abort_ns = tdec_net_now_ns();
                res->slot_rc[j] = -1;
                if (!in->abort_profile) {
                    if (store)
                        (void)tdec_store_abort_instance(store,
                                                        in->inst_id);
                    break;
                }
            }
            res->requester_abort_ns[j] =
                res->req_rc[j] ? tdec_net_now_ns() : 0;
            res->lat_ns[j] = tdec_net_now_ns() - t0;
            res->key_ok[j] =
                res->req_rc[j] == 0 && memcmp(k, in->expect[j], 32) == 0;
            res->s2s_bytes[j] = st.s2s_total_bytes;
            res->f_bytes[j][0] = st.f1_bytes;
            res->f_bytes[j][1] = st.f2_bytes;
            res->f_bytes[j][2] = st.f3_bytes;
            res->cpu_ns[j][0] = st.p0_cpu_ns;
            res->cpu_ns[j][1] = st.p0_j_ns;
            res->cpu_ns[j][2] = st.p0_f3_ns;
            res->cpu_ns[j][3] = st.p0_tail_ns;
            res->store_ns[j] = st.p0_store_ns;
        }
        if (in->abort_profile) {
            uint8_t mine = res->slot_rc[j] ? (st.slot_failure ? 1 : 2) : 0;
            uint8_t peer;
            res->abort_stats[j] = st;
            if (role == 1 && !res->slot_rc[j])
                res->requester_sent[j] = TDEC_ONLINE_OUT_BYTES;
            res->consumed[j] =
                store && tdec_store_is_slot_consumed(store, in->inst_id,
                                                     (uint32_t)j);
            if (mine) {
                shutdown(s2s.rx_fd, SHUT_RDWR);
            }
            if (exchange_status(control, mine, &peer))
                break;
            uint8_t failure = mine > peer ? mine : peer;
            if (failure == 2 && store)
                (void)tdec_store_abort_instance(store, in->inst_id);
            /* A consumed slot must reject replay before any network I/O.
             */
            uint64_t before = s2s.total_bytes_sent;
            tdec_p0_to_r_t replay0;
            tdec_p1_to_r_t replay1;
            tdec_online_stats_t replay_stats = {0};
            int replay_rc =
                role == 0
                    ? tdec_online_p0_exec(&circs, &exec, &key, &s0[j],
                                          &in->query[j], &s2s, NULL,
                                          &replay0, &replay_stats)
                    : tdec_online_p1_exec(&circs, &exec, &key, &s1[j],
                                          &in->query[j], &s2s, NULL, NULL,
                                          &replay1, &replay_stats);
            res->replay_blocked[j] =
                replay_rc != 0 && s2s.total_bytes_sent == before;
            if (failure == 2) {
                res->instance_refused =
                    store &&
                    tdec_store_is_instance_refused(store, in->inst_id);
                if (j + 1 < in->slots) {
                    int next_rc =
                        role == 0 ? tdec_online_p0_exec(
                                        &circs, &exec, &key, &s0[j + 1],
                                        &in->query[j + 1], &s2s, NULL,
                                        &replay0, &replay_stats)
                                  : tdec_online_p1_exec(
                                        &circs, &exec, &key, &s1[j + 1],
                                        &in->query[j + 1], &s2s, NULL,
                                        NULL, &replay1, &replay_stats);
                    res->remaining_blocked =
                        next_rc != 0 && s2s.total_bytes_sent == before &&
                        !(role == 0 ? s0[j + 1].consumed
                                    : s1[j + 1].consumed);
                }
                break;
            }
            if (failure == 1) {
                tdec_net_close(&s2s);
                int conn_rc =
                    party == 0
                        ? tdec_net_tcp_server(&s2s, "127.0.0.1",
                                              (uint16_t)(in->port + 5), 0)
                        : tdec_net_tcp_connect(&s2s, "127.0.0.1",
                                               (uint16_t)(in->port + 5), 1,
                                               2000);
                if (conn_rc)
                    break;
                tdec_net_set_recv_timeout(&s2s, 2000);
            }
        }
    }

done:
    if (s2s_open)
        tdec_net_close(&s2s);
    if (r_open)
        tdec_net_close(&rch);
    for (size_t j = 0; j < in->slots; j++) {
        if (s0 && res->offline_rc == 0)
            tdec_slot_p0_free(&s0[j]);
        if (s1 && res->offline_rc == 0)
            tdec_slot_p1_free(&s1[j]);
    }
    free(s0);
    free(s1);
    tdec_store_close(store);
    tdec_file_counter_close(fc);
    tdec_party_exec_ctx_free(&exec);
    tdec_online_circuits_free(&circs);
}

static int refused_after_restart(const instance_t *in, unsigned party)
{
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *store = NULL;
    tdec_store_options_t options = {0};
    int ok = 0;
    if (tdec_file_counter_open(&fc, in->counter_dir, party))
        return 0;
    options.party = party;
    options.log_dir = in->log_dir;
    options.counter = tdec_file_counter_iface(fc);
    if (tdec_store_open(&store, &options, NULL) == TDEC_STORE_OK) {
        ok = tdec_store_is_instance_refused(store, in->inst_id);
        for (size_t j = 0; j < in->slots; j++)
            ok &= tdec_store_slot_usable(store, in->inst_id,
                                         (uint32_t)j) != TDEC_STORE_OK;
    }
    tdec_store_close(store);
    tdec_file_counter_close(fc);
    return ok;
}

/* Fatal preprocessing checks must terminate workers without terminating
 * the test supervisor. Shared result pages retain the last diagnostics. */
static int run_observed_instance(instance_t *in, party_result_t *r0,
                                 party_result_t *r1)
{
    party_result_t *r = mmap(NULL, 2 * sizeof(*r), PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int control[2], status[2];
    pid_t pid[2];
    if (r == MAP_FAILED)
        return -1;
    in->port = pick_ports();
    if (!in->port || socketpair(AF_UNIX, SOCK_STREAM, 0, control)) {
        munmap(r, 2 * sizeof(*r));
        return -1;
    }
    fflush(NULL);
    for (unsigned p = 0; p < 2; p++) {
        pid[p] = fork();
        if (pid[p] < 0) {
            if (p) {
                kill(pid[0], SIGKILL);
                waitpid(pid[0], NULL, 0);
            }
            close(control[0]);
            close(control[1]);
            munmap(r, 2 * sizeof(*r));
            return -1;
        }
        if (!pid[p]) {
            close(control[1 - p]);
            alarm(60);
            run_party(in, p, &r[p], control[p]);
            _exit(0);
        }
    }
    close(control[0]);
    close(control[1]);
    for (unsigned p = 0; p < 2; p++) {
        if (waitpid(pid[p], &status[p], 0) != pid[p])
            status[p] = -1;
    }
    *r0 = r[0];
    *r1 = r[1];
    munmap(r, 2 * sizeof(*r));
    /* Only the deliberately fatal authenticated-opening test may exit
     * without returning a complete result. */
    for (unsigned p = 0; p < 2; p++)
        if ((!WIFEXITED(status[p]) || WEXITSTATUS(status[p])) &&
            !(in->real_tamper == TDEC_REAL_TAMPER_ADD_OPEN &&
              WIFEXITED(status[p]) && WEXITSTATUS(status[p]) == 1 &&
              (p ? r1 : r0)->st.fail_stage == TDEC_REAL_STAGE_ADD))
            return -1;
    return 0;
}

typedef struct {
    instance_t in;
    char log_dir[300], counter_dir[300];
    int stop;
} fixture_command_t;

static int fixture_load(abort_fixture_t *f, const instance_t *in,
                        unsigned party, unsigned index)
{
    size_t slots = index ? 1 : 2;
    unsigned role = party ^ (in->requester == TDEC_REQUESTER_P1);
    memset(f, 0, sizeof(*f));
    f->key = in->key[party];
    if (tdec_online_circuits_load_mode(&f->circs, in->ps, in->circuit_dir,
                                       in->requester, f->key.mode) ||
        tdec_party_exec_ctx_init(&f->exec, &f->circs, role))
        return -1;
    f->slots = calloc(
        slots, role ? sizeof(tdec_slot_p1_t) : sizeof(tdec_slot_p0_t));
    tdec_real_options_t o = {0};
    o.party = party;
    o.peer_ipv4 = "127.0.0.1";
    o.port = in->port;
    o.workers = in->workers;
    o.slots = slots;
    o.inst_id = index + 1;
    o.backend = in->backend;
    o.circuit_dir = in->circuit_dir;
    return !f->slots ? -1
                     : tdec_real_offline(&o, &f->circs, &f->exec, &f->key,
                                         f->slots, &f->stats);
}

static void fixture_worker(const instance_t *in, unsigned party,
                           int command, int control)
{
    abort_fixture_t fixtures[2];
    uint8_t ready = 0;
    if (fixture_load(&fixtures[0], in, party, 0) ||
        fixture_load(&fixtures[1], in, party, 1))
        _exit(2);
    if (control_io(command, &ready, 1, 1))
        _exit(2);
    for (;;) {
        fixture_command_t cmd;
        if (control_io(command, &cmd, sizeof(cmd), 0) || cmd.stop)
            _exit(0);
        cmd.in.log_dir = cmd.log_dir;
        cmd.in.counter_dir = cmd.counter_dir;
        party_result_t *r = mmap(NULL, sizeof(*r), PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (r == MAP_FAILED)
            _exit(2);
        active_fixture = &fixtures[cmd.in.fixture_index];
        pid_t child = fork();
        if (child < 0)
            _exit(2);
        if (!child) {
            alarm(30);
            run_party(&cmd.in, party, r, control);
            _exit(0);
        }
        int status;
        waitpid(child, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status))
            r->offline_rc = -1;
        if (control_io(command, r, sizeof(*r), 1))
            _exit(2);
        munmap(r, sizeof(*r));
    }
}

static int fixture_start(instance_t *in)
{
    int commands[2][2], control[2];
    in->port = pick_ports();
    if (!in->port || socketpair(AF_UNIX, SOCK_STREAM, 0, control))
        return -1;
    for (unsigned p = 0; p < 2; p++)
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, commands[p]))
            return -1;
    fflush(NULL);
    for (unsigned p = 0; p < 2; p++) {
        fixture_pid[p] = fork();
        if (fixture_pid[p] < 0)
            return -1;
        if (!fixture_pid[p]) {
            close(control[1 - p]);
            for (unsigned q = 0; q < 2; q++) {
                close(commands[q][0]);
                if (q != p)
                    close(commands[q][1]);
            }
            fixture_worker(in, p, commands[p][1], control[p]);
            _exit(2);
        }
    }
    close(control[0]);
    close(control[1]);
    for (unsigned p = 0; p < 2; p++) {
        close(commands[p][1]);
        fixture_fd[p] = commands[p][0];
    }
    uint8_t ready;
    for (unsigned p = 0; p < 2; p++)
        if (control_io(fixture_fd[p], &ready, 1, 0))
            return -1;
    return 0;
}

static int fixture_dispatch(instance_t *in, party_result_t *r0,
                            party_result_t *r1)
{
    fixture_command_t cmd = {0};
    in->port = pick_ports();
    if (!in->port)
        return -1;
    cmd.in = *in;
    cmd.in.inst_id = in->fixture_index + 1;
    snprintf(cmd.log_dir, sizeof(cmd.log_dir), "%s", in->log_dir);
    snprintf(cmd.counter_dir, sizeof(cmd.counter_dir), "%s",
             in->counter_dir);
    for (unsigned p = 0; p < 2; p++)
        if (control_io(fixture_fd[p], &cmd, sizeof(cmd), 1))
            return -1;
    return control_io(fixture_fd[0], r0, sizeof(*r0), 0) ||
                   control_io(fixture_fd[1], r1, sizeof(*r1), 0)
               ? -1
               : 0;
}

static void fixture_stop(void)
{
    fixture_command_t cmd = {.stop = 1};
    for (unsigned p = 0; p < 2; p++) {
        (void)control_io(fixture_fd[p], &cmd, sizeof(cmd), 1);
        close(fixture_fd[p]);
        waitpid(fixture_pid[p], NULL, 0);
        fixture_fd[p] = -1;
    }
}

/* Runs both parties; returns 0 if both results were collected. A party
 * killed by the timeout or a failed check counts as an abort. */
static int run_instance(instance_t *in, party_result_t *r0,
                        party_result_t *r1)
{
    if (in->abort_profile == 2)
        return fixture_dispatch(in, r0, r1);
    if (in->abort_profile)
        return run_observed_instance(in, r0, r1);
    int fds[2], control[2];
    pid_t pid;
    int status = 0;
    in->port = pick_ports();
    if (in->port == 0 || pipe(fds) != 0 ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, control) != 0)
        return -1;
    fflush(stdout);
    fflush(stderr);
    pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        party_result_t r;
        close(fds[0]);
        alarm(900);
        close(control[0]);
        run_party(in, 1, &r, control[1]);
        close(control[1]);
        if (write(fds[1], &r, sizeof(r)) != (ssize_t)sizeof(r))
            _exit(3);
        close(fds[1]);
        _exit(0);
    }
    close(fds[1]);
    close(control[1]);
    run_party(in, 0, r0, control[0]);
    close(control[0]);
    {
        size_t got = 0;
        uint8_t *p = (uint8_t *)r1;
        while (got < sizeof(*r1)) {
            ssize_t k = read(fds[0], p + got, sizeof(*r1) - got);
            if (k <= 0)
                break;
            got += (size_t)k;
        }
        close(fds[0]);
        waitpid(pid, &status, 0);
        if (got != sizeof(*r1)) {
            memset(r1, 0, sizeof(*r1));
            r1->offline_rc = -1;
            for (size_t j = 0; j < MAX_SLOTS; j++)
                r1->slot_rc[j] = -1;
        }
    }
    return 0;
}

typedef struct {
    lat_paramset_t ps;
    uint8_t ek[TDEC_ONLINE_MAX_EK_BYTES];
    uint8_t dk[MLKEM1024_SECRETKEYBYTES];
    size_t ct_bytes;
    tdec_party_key_t key0, key1;
} keyset_t;

/* The parent reconstructs a native reference key only in this test driver.
 * Each protocol process creates and holds only its own local view. */
typedef struct {
    tdec_party_key_t key;
    tdec_real_stats_t stats;
    int rc;
} keygen_result_t;

/* Ephemeral test runs use a local budget and a process log. A deployment
 * must persist both outside its snapshot/rollback domain. */
static int keygen_record(void *ctx, uint64_t id, uint64_t attempt,
                         int status)
{
    unsigned *counts = ctx;
    counts[status == 0 ? 0 : 1]++;
    return fprintf(stderr, "KeyGen log id=%llu attempt=%llu status=%d\n",
                   (unsigned long long)id, (unsigned long long)attempt,
                   status) > 0 &&
           fflush(stderr) == 0;
}

static void keygen_party(const tdec_real_options_t *options,
                         lat_paramset_t ps, keygen_result_t *result)
{
    tdec_real_options_t guarded = *options;
    unsigned counts[2] = {0};
    tdec_keygen_guard_t guard = {0, 1, counts, keygen_record, 0};
    guarded.keygen_guard = &guard;
    memset(result, 0, sizeof(*result));
    result->rc =
        tdec_real_keygen(&guarded, ps, &result->key, &result->stats);
    if (result->rc == 0) {
        tdec_party_key_t rejected;
        tdec_real_stats_t unused;
        if (guard.attempts != 1 || counts[0] != 1 || counts[1] != 1 ||
            tdec_real_keygen(&guarded, ps, &rejected, &unused) != -1)
            result->rc = -1;
    }
}

static int keyset_generate(keyset_t *k, lat_paramset_t ps, const char *dir,
                           tdec_real_tamper_t tamper)
{
    tdec_real_options_t o = {0};
    static keygen_result_t result[2];
    lat_params_t p;
    int fds[2], status;
    size_t got = 0;
    memset(k, 0, sizeof(*k));
    memset(result, 0, sizeof(result));
    result[0].rc = result[1].rc = -1;
    if (lat_params_get(ps, &p) || pipe(fds))
        return -1;
    o.port = pick_ports();
    o.peer_ipv4 = "127.0.0.1";
    o.workers = 4;
    static uint64_t sequence;
    o.inst_id =
        (UINT64_C(0x6b6579) << 24) + ((uint64_t)ps << 16) + ++sequence;
    o.backend = GC_AUTO;
    o.circuit_dir = dir;
    o.tamper = tamper;
    o.mode = app_mode;
    if (!o.port)
        return -1;
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        close(fds[0]);
        alarm(900);
        o.party = 1;
        keygen_party(&o, ps, &result[1]);
        size_t sent = 0;
        while (sent < sizeof(result[1])) {
            ssize_t n = write(fds[1], (uint8_t *)&result[1] + sent,
                              sizeof(result[1]) - sent);
            if (n <= 0)
                _exit(3);
            sent += (size_t)n;
        }
        close(fds[1]);
        _exit(0);
    }
    close(fds[1]);
    o.party = 0;
    keygen_party(&o, ps, &result[0]);
    while (got < sizeof(result[1])) {
        ssize_t n = read(fds[0], (uint8_t *)&result[1] + got,
                         sizeof(result[1]) - got);
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    close(fds[0]);
    waitpid(pid, &status, 0);
    printf(
        "KeyGen %d tamper=%d rc=%d/%d stage=%d/%d bytes=%llu "
        "time=%.6f/%.6f s\n",
        (int)ps, (int)tamper, result[0].rc, result[1].rc,
        result[0].stats.fail_stage, result[1].stats.fail_stage,
        (unsigned long long)(result[0].stats.total.sent +
                             result[1].stats.total.sent),
        result[0].stats.total.seconds, result[1].stats.total.seconds);
    fflush(stdout);
    if (got != sizeof(result[1]) || !WIFEXITED(status) ||
        WEXITSTATUS(status) || result[0].rc || result[1].rc)
        return -1;
    k->key0 = result[0].key;
    k->key1 = result[1].key;
    k->ps = ps;
    k->ct_bytes = p.ct_bytes;
    memcpy(k->ek, k->key0.ek, p.ek_bytes);
    if (memcmp(k->key0.ek, k->key1.ek, p.ek_bytes) ||
        memcmp(k->key0.h, k->key1.h, 32) ||
        memcmp(k->key0.c_z, k->key1.c_z, 32) || k->key0.auth ||
        k->key1.auth)
        return -1;
    for (size_t i = 0; i < p.k * LAT_N; i += 2) {
        unsigned a = (k->key0.s_hat[i] + k->key1.s_hat[i]) % LAT_Q;
        unsigned b = (k->key0.s_hat[i + 1] + k->key1.s_hat[i + 1]) % LAT_Q;
        k->dk[3 * i / 2] = (uint8_t)a;
        k->dk[3 * i / 2 + 1] = (uint8_t)((a >> 8) | (b << 4));
        k->dk[3 * i / 2 + 2] = (uint8_t)(b >> 4);
    }
    memcpy(k->dk + p.dk_pke_bytes, k->ek, p.ek_bytes);
    memcpy(k->dk + p.dk_pke_bytes + p.ek_bytes, k->key0.h, 32);
    for (unsigned i = 0; i < 32; i++)
        k->dk[p.sk_bytes - 32 + i] =
            k->key0.z_share[i] ^ k->key1.z_share[i];
    return 0;
}

static int keyset_init(keyset_t *k, lat_paramset_t ps)
{
    lat_params_t p;
    memset(k, 0, sizeof(*k));
    k->ps = ps;
    if (lat_params_get(ps, &p) != 0 || mlkem_keygen(ps, k->ek, k->dk) != 0)
        return -1;
    k->ct_bytes = p.ct_bytes;
    return tdec_dealer_split_key_mode(ps, k->ek, k->dk,
                                      UINT64_C(0x1122334455667788) ^ ps,
                                      app_mode, &k->key0, &k->key1);
}

/* Exercise explicit-mode raw import and persisted local key shares. */
static int check_mode_a_keys(const keyset_t *k)
{
    char path[] = "/tmp/tdec-mode-a-key-XXXXXX";
    tdec_party_key_t loaded;
    int fd = mkstemp(path), ok = fd >= 0;
    if (!ok)
        return -1;
    for (size_t i = 0; i < 32; i++)
        ok &= !k->key0.z_share[i] && !k->key0.omega_share[i];
    ok &= k->key0.mode == TDEC_MODE_A && k->key1.mode == TDEC_MODE_A;
    for (unsigned p = 0; p < 2 && ok; p++) {
        const tdec_party_key_t *key = p ? &k->key1 : &k->key0;
        ok = !tdec_real_key_save(path, key) &&
             !tdec_real_key_load_mode(path, k->ps, p, TDEC_MODE_A,
                                      &loaded) &&
             loaded.mode == TDEC_MODE_A &&
             !memcmp(loaded.z_share, key->z_share, 32) &&
             !memcmp(loaded.omega_share, key->omega_share, 32) &&
             !memcmp(loaded.c_z, key->c_z, 32) &&
             !memcmp(loaded.s_hat, key->s_hat, sizeof(key->s_hat)) &&
             tdec_real_key_load(path, k->ps, p, &loaded) != 0;
    }
    lat_params_t params;
    ok &= !lat_params_get(k->ps, &params);
    close(fd);
    fd = open(path, O_WRONLY | O_TRUNC);
    if (ok)
        ok = fd >= 0 &&
             write(fd, k->dk, params.sk_bytes) == (ssize_t)params.sk_bytes;
    for (unsigned p = 0; p < 2 && ok; p++) {
        ok = !tdec_real_key_load_mode(path, k->ps, p, TDEC_MODE_A,
                                      &loaded) &&
             loaded.mode == TDEC_MODE_A;
        for (size_t i = 0; i < 32 && ok; i++)
            ok &= p ? loaded.z_share[i] == k->dk[params.sk_bytes - 32 + i]
                    : !loaded.z_share[i] && !loaded.omega_share[i];
    }
    close(fd);
    unlink(path);
    printf(
        "%s mode A key ownership, persistence, raw import, mode "
        "mismatch\n",
        ok ? "PASS" : "FAIL");
    return ok ? 0 : -1;
}

/* Fill query j with a fresh valid (or tampered, invalid) ciphertext. */
static int make_query(const keyset_t *k, instance_t *in, size_t j,
                      int valid)
{
    uint8_t ct[TDEC_ONLINE_MAX_CT_BYTES], ss[32];
    if (mlkem_enc(k->ps, ct, ss, k->ek) != 0)
        return -1;
    if (!valid)
        ct[17] ^= 0x04U;
    if (mlkem_dec(k->ps, in->expect[j], ct, k->dk) != 0)
        return -1;
    if (valid != (memcmp(ss, in->expect[j], 32) == 0))
        return -1;
    return tdec_requester_init_query(&in->query[j], k->ps, 1000 + j, 7U,
                                     ct, k->ct_bytes,
                                     5555 + j + MAX_SLOTS * in->inst_id);
}

static void instance_init(instance_t *in, const keyset_t *k,
                          const char *dir, gc_backend be, size_t slots,
                          const store_dirs_t *sd, uint64_t inst_id)
{
    memset(in, 0, sizeof(*in));
    in->ps = k->ps;
    in->circuit_dir = dir;
    in->backend = be;
    in->slots = slots;
    in->key[0] = k->key0;
    in->key[1] = k->key1;
    in->workers = 4;
    in->inst_id = inst_id;
    if (sd && sd->enabled) {
        in->use_store = 1;
        in->log_dir = sd->log_dir;
        in->counter_dir = sd->counter_dir;
    }
}

static int detected(const party_result_t *r0, const party_result_t *r1,
                    size_t j)
{
    return r0->offline_rc != 0 || r1->offline_rc != 0 ||
           r0->slot_rc[j] != 0 || r1->slot_rc[j] != 0 ||
           r0->req_rc[j] != 0 || !r0->key_ok[j];
}

/* ------------------------------------------------------------------ test
 */

typedef struct {
    const char *name;
    tdec_real_tamper_t real;
    tdec_tamper_kind_t online;
    size_t bit;
} scenario_t;

typedef struct {
    const char *name;
    tdec_real_tamper_t real;
    /* Party expected to detect the fault (2: both, on b_bind = 0). */
    unsigned detector;
    tdec_real_stage_t stage;
} bind_scenario_t;

/*
 * Instance setup and binding. Every fault must end the instance before
 * any slot is used; a failed binding predicate must look like the honest
 * run up to the single opened bit (same bytes on the wire).
 */
static int run_binding_tests(const keyset_t *k, instance_t *in,
                             party_result_t *r0, party_result_t *r1,
                             const char *dir, gc_backend be,
                             const store_dirs_t *sd, uint64_t *next_inst)
{
    static const bind_scenario_t sc[] = {
        {"committed s' != s", TDEC_REAL_TAMPER_BIND_S, 2,
         TDEC_REAL_STAGE_BIND_FALSE},
        {"committed z bit", TDEC_REAL_TAMPER_BIND_Z, 2,
         TDEC_REAL_STAGE_BIND_FALSE},
        {"committed omega bit", TDEC_REAL_TAMPER_BIND_OMEGA, 2,
         TDEC_REAL_STAGE_BIND_FALSE},
        {"bound-input opening", TDEC_REAL_TAMPER_BOUND_OPEN, 1,
         TDEC_REAL_STAGE_BOUND},
        {"E opening", TDEC_REAL_TAMPER_E_OPEN, 1, TDEC_REAL_STAGE_E},
        {"binding check row", TDEC_REAL_TAMPER_BIND_ROW, 0,
         TDEC_REAL_STAGE_BIND_EVAL},
        {"b_bind output label", TDEC_REAL_TAMPER_BIND_LABEL, 1,
         TDEC_REAL_STAGE_BIND_OPEN},
    };
    uint64_t ref[2];
    int fails = 0;

    instance_init(in, k, dir, be, 1, sd, ++(*next_inst));
    if (make_query(k, in, 0, 1) || run_instance(in, r0, r1) != 0) {
        fprintf(stderr, "FAIL: setup of the binding reference\n");
        return 1;
    }
    {
        int ok = !detected(r0, r1, 0) && r0->st.fail_stage == 0 &&
                 r1->st.fail_stage == 0;
        printf(
            "  %s [ML-KEM-%d honest binding] offline=%d/%d key=%s "
            "binding ANDs=%zu, steps 3-4: %llu bytes, %.2f s\n",
            ok ? "PASS" : "FAIL", (int)k->ps, r0->offline_rc,
            r1->offline_rc, r0->key_ok[0] ? "FIPS203" : "mismatch",
            r0->st.bind_ands, (unsigned long long)r0->st.bind_bytes,
            r0->st.bind.seconds);
        fails += !ok;
    }
    ref[0] = r0->st.bind_bytes;
    ref[1] = r1->st.bind_bytes;
    for (size_t i = 0; i < sizeof(sc) / sizeof(sc[0]); i++) {
        int ok;
        instance_init(in, k, dir, be, 1, sd, ++(*next_inst));
        in->real_tamper = sc[i].real;
        if (make_query(k, in, 0, 1) || run_instance(in, r0, r1) != 0) {
            fprintf(stderr, "FAIL: setup of %s\n", sc[i].name);
            return 1;
        }
        /* No slot ran at either party. */
        ok = r0->offline_rc != 0 && r1->offline_rc != 0 &&
             r0->slot_rc[0] == -2 && r1->slot_rc[0] == -2;
        if (sc[i].detector == 2)
            ok = ok && r0->st.fail_stage == (int)sc[i].stage &&
                 r1->st.fail_stage == (int)sc[i].stage &&
                 r0->st.bind_bytes == ref[0] &&
                 r1->st.bind_bytes == ref[1];
        else
            ok = ok && (sc[i].detector == 0 ? r0 : r1)->st.fail_stage ==
                           (int)sc[i].stage;
        printf(
            "  %s [ML-KEM-%d binding %s] offline=%d/%d stage=%d/%d "
            "bytes=%llu/%llu (honest %llu/%llu)\n",
            ok ? "PASS" : "FAIL", (int)k->ps, sc[i].name, r0->offline_rc,
            r1->offline_rc, r0->st.fail_stage, r1->st.fail_stage,
            (unsigned long long)r0->st.bind_bytes,
            (unsigned long long)r1->st.bind_bytes,
            (unsigned long long)ref[0], (unsigned long long)ref[1]);
        fflush(stdout);
        fails += !ok;
    }
    return fails;
}

static int run_tests(lat_paramset_t ps, const char *dir, gc_backend be,
                     int full, const store_dirs_t *sd)
{
    static keyset_t k;
    static instance_t in;
    static party_result_t r0, r1;
    uint64_t next_inst = 0;
    int fails = 0;

    if (keyset_init(&k, ps) != 0) {
        fprintf(stderr, "FAIL: key generation\n");
        return 1;
    }
    printf("=== Two-party preprocessing test: ML-KEM-%d (store=%s) ===\n",
           (int)ps, sd && sd->enabled ? "on" : "off");

    /* Honest instance with B = 2: one valid and one invalid ciphertext. */
    instance_init(&in, &k, dir, be, 2, sd, ++next_inst);
    if (make_query(&k, &in, 0, 1) || make_query(&k, &in, 1, 0) ||
        run_instance(&in, &r0, &r1) != 0) {
        fprintf(stderr, "FAIL: setup of the honest instance\n");
        return 1;
    }
    for (size_t j = 0; j < 2; j++) {
        int ok = r0.offline_rc == 0 && r1.offline_rc == 0 &&
                 r0.slot_rc[j] == 0 && r1.slot_rc[j] == 0 &&
                 r0.req_rc[j] == 0 && r0.key_ok[j];
        printf(
            "  %s [ML-KEM-%d honest %s ct] offline=%d/%d p0=%d p1=%d "
            "r=%d key=%s\n",
            ok ? "PASS" : "FAIL", (int)ps, j == 0 ? "valid" : "invalid",
            r0.offline_rc, r1.offline_rc, r0.slot_rc[j], r1.slot_rc[j],
            r0.req_rc[j], r0.key_ok[j] ? "FIPS203" : "mismatch");
        fails += !ok;
    }
    printf(
        "  offline per party: P0 sent %.2f MB, P1 sent %.2f MB, "
        "%.1f s\n",
        r0.st.total.sent / 1e6, r1.st.total.sent / 1e6,
        r0.st.total.seconds);

    {
        static const scenario_t sc[] = {
            {"alpha table row", TDEC_REAL_TAMPER_ALPHA_ROW,
             TDEC_TAMPER_NONE, 1234},
            {"beta_J table row", TDEC_REAL_TAMPER_BETA_J_ROW,
             TDEC_TAMPER_NONE, 1234},
            {"beta_tail check row", TDEC_REAL_TAMPER_BETA_TAIL_ROW,
             TDEC_TAMPER_NONE, 1234},
            {"y_hat mask opening", TDEC_REAL_TAMPER_YHAT_MASK,
             TDEC_TAMPER_NONE, 1234},
            {"input mask opening", TDEC_REAL_TAMPER_INPUT_MASK,
             TDEC_TAMPER_NONE, 1234},
            {"conversion bit", TDEC_REAL_TAMPER_CONV_BIT, TDEC_TAMPER_NONE,
             1234},
            {"phi share", TDEC_REAL_TAMPER_PHI, TDEC_TAMPER_NONE, 1234},
            {"F1 bit", TDEC_REAL_TAMPER_NONE, TDEC_TAMPER_F1_BIT, 1234},
            {"F2a bit", TDEC_REAL_TAMPER_NONE, TDEC_TAMPER_F2A_BIT, 1234},
            /* Bits inside the MAC digests of the opened delta shares. */
            {"F1 delta MAC digest", TDEC_REAL_TAMPER_NONE,
             TDEC_TAMPER_F1_BIT, 8 * (32 + LAT_POLY_BYTES) + 2},
            {"F2a delta MAC digest", TDEC_REAL_TAMPER_NONE,
             TDEC_TAMPER_F2A_BIT, 8 * LAT_POLY_BYTES + 3},
            {"F2b bit", TDEC_REAL_TAMPER_NONE, TDEC_TAMPER_F2B_BIT, 1234},
            {"F3 clear bit", TDEC_REAL_TAMPER_NONE,
             TDEC_TAMPER_F3_CLEAR_BIT, 1234},
            {"F3 sealed bit", TDEC_REAL_TAMPER_NONE,
             TDEC_TAMPER_F3_SEALED_BIT, 1234},
            {"F3 beta label bit", TDEC_REAL_TAMPER_NONE,
             TDEC_TAMPER_F3_BETA_LABEL_BIT, 1234},
            {"P1 to R bit", TDEC_REAL_TAMPER_NONE, TDEC_TAMPER_P1_TO_R_BIT,
             1234},
            {"P0 to R bit", TDEC_REAL_TAMPER_NONE, TDEC_TAMPER_P0_TO_R_BIT,
             1234},
        };
        const size_t ns = sizeof(sc) / sizeof(sc[0]);
        size_t i = 0;
        while (i < ns) {
            /* Offline faults get their own instance (B = 1). Online faults
             * share an instance, one per slot; a detected fault ends the
             * instance, so each online-fault instance has one slot. */
            if (!full && sc[i].real == TDEC_REAL_TAMPER_NONE &&
                sc[i].online != TDEC_TAMPER_F2A_BIT &&
                sc[i].online != TDEC_TAMPER_F3_SEALED_BIT) {
                i++;
                continue;
            }
            instance_init(&in, &k, dir, be, 1, sd, ++next_inst);
            in.real_tamper = sc[i].real;
            in.online_tamper[0].kind = sc[i].online;
            in.online_tamper[0].bit_index = sc[i].bit;
            if (make_query(&k, &in, 0, 1) ||
                run_instance(&in, &r0, &r1) != 0) {
                fprintf(stderr, "FAIL: setup of %s\n", sc[i].name);
                return 1;
            }
            int ok = detected(&r0, &r1, 0);
            printf(
                "  %s [ML-KEM-%d tamper %s] offline=%d/%d p0=%d p1=%d "
                "r=%d\n",
                ok ? "PASS" : "FAIL", (int)ps, sc[i].name, r0.offline_rc,
                r1.offline_rc, r0.slot_rc[0], r1.slot_rc[0], r0.req_rc[0]);
            fflush(stdout);
            fails += !ok;
            i++;
        }
    }
    fails += run_binding_tests(&k, &in, &r0, &r1, dir, be, sd, &next_inst);
    printf("%s\n", fails ? "FAILED" : "ALL PASSED");
    return fails ? 1 : 0;
}

/* Each case uses fresh authenticated material. Two slots allow the test
 * to distinguish instance disposal from a consumed query slot. */
typedef struct {
    const char *name;
    tdec_real_tamper_t offline;
    tdec_tamper_kind_t online;
    unsigned detector;
    int stage;
    /* 0: instance failure, 1: slot failure, 2: requester rejection. */
    unsigned outcome;
    tdec_requester_role_t requester;
} abort_case_t;

static const char *abort_stage_name(int stage, int offline,
                                    unsigned detector)
{
    static const char *names[] = {
        "none",        "transport",  "H_agreement", "delta_range",
        "delta_MAC",   "J_deferred", "F3_seal",     "yhat_MAC",
        "label_proof", "yhat_range", "beta_tail",   "output_mask_MAC",
        "ZK",          "Kbar_open"};
    if (offline)
        return "O2_Beaver_open";
    if (detector == 2)
        return "requester_check";
    return stage >= 0 && (size_t)stage < sizeof(names) / sizeof(names[0])
               ? names[stage]
               : "unknown";
}

static int run_abort_profile(lat_paramset_t ps, const char *dir,
                             const store_dirs_t *sd, const char *only,
                             int quick)
{
    static const abort_case_t cases[] = {
        {"o2_open", TDEC_REAL_TAMPER_ADD_OPEN, 0, 1, TDEC_REAL_STAGE_ADD,
         0, 0},
        {"h_agreement", 0, TDEC_TAMPER_H_AGREEMENT, 0, TDEC_ONLINE_STAGE_H,
         1, 0},
        {"delta1_mac", 0, TDEC_TAMPER_DELTA1_MAC, 0,
         TDEC_ONLINE_STAGE_DELTA_MAC, 0, 0},
        {"delta0_mac", 0, TDEC_TAMPER_DELTA0_MAC, 1,
         TDEC_ONLINE_STAGE_DELTA_MAC, 0, 0},
        {"delta1_range", 0, TDEC_TAMPER_DELTA1_RANGE, 0,
         TDEC_ONLINE_STAGE_DELTA_RANGE, 0, 0},
        {"delta0_range", 0, TDEC_TAMPER_DELTA0_RANGE, 1,
         TDEC_ONLINE_STAGE_DELTA_RANGE, 0, 0},
        {"alpha_public_label", 0, TDEC_TAMPER_ALPHA_PUBLIC_LABEL, 0,
         TDEC_ONLINE_STAGE_SEAL, 0, 0},
        {"j_public_label", 0, TDEC_TAMPER_J_PUBLIC_LABEL, 1,
         TDEC_ONLINE_STAGE_J, 0, 0},
        {"beta_public_label", 0, TDEC_TAMPER_BETA_PUBLIC_LABEL, 0,
         TDEC_ONLINE_STAGE_TAIL, 0, 0},
        {"j_claim", 0, TDEC_TAMPER_J_CLAIM, 1, TDEC_ONLINE_STAGE_J, 0, 0},
        {"j_answer", 0, TDEC_TAMPER_J_ANSWER, 0, TDEC_ONLINE_STAGE_J, 0,
         0},
        {"f3_seal", 0, TDEC_TAMPER_F3_SEALED_BIT, 0,
         TDEC_ONLINE_STAGE_SEAL, 0, 0},
        {"yhat_mac", 0, TDEC_TAMPER_YHAT_MAC, 0,
         TDEC_ONLINE_STAGE_YHAT_MAC, 0, 0},
        {"beta_tail", TDEC_REAL_TAMPER_BETA_TAIL_ROW, 0, 0,
         TDEC_ONLINE_STAGE_TAIL, 0, 0},
        {"label_proof", 0, TDEC_TAMPER_LABEL_PROOF, 0,
         TDEC_ONLINE_STAGE_LABEL, 0, 0},
        {"kprime_proof", 0, TDEC_TAMPER_KPRIME_PROOF, 0,
         TDEC_ONLINE_STAGE_LABEL, 0, 0},
        {"release_decryption", 0, TDEC_TAMPER_RELEASE_KEY, 2, 0, 2, 0},
        {"release_ciphertext", 0, TDEC_TAMPER_P1_TO_R_BIT, 2, 0, 2, 0},
        {"release_tag", 0, TDEC_TAMPER_RELEASE_TAG, 2, 0, 2, 0},
        {"release_check", 0, TDEC_TAMPER_RELEASE_CHECK, 2, 0, 2, 0},
        {"server_mask_mac", 0, TDEC_TAMPER_SERVER_MASK_MAC, 0,
         TDEC_ONLINE_STAGE_OUTPUT_MASK, 0, TDEC_REQUESTER_P0},
        {"server_timeout", 0, TDEC_TAMPER_SERVER_TIMEOUT, 0,
         TDEC_ONLINE_STAGE_TRANSPORT, 0, 0},
    };
    static keyset_t key;
    static instance_t in;
    static party_result_t r[2], recovery[2];
    unsigned failures = 0, count = 0;
    uint64_t inst = 0;
    if (!sd->enabled || keyset_init(&key, ps))
        return 1;
    if (quick) {
        instance_init(&in, &key, dir, GC_AUTO, 2, NULL, 1);
        if (fixture_start(&in))
            return 1;
    }
    printf(
        "{\"paramset\":%d,\"transport\":\"loopback\","
        "\"fixture_branches\":%s,\"cases\":[\n",
        (int)ps, quick ? "true" : "false");
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const abort_case_t *c = &cases[i];
        if (only && strcmp(only, c->name))
            continue;
        int use_fixture = quick && !c->offline && !c->requester;
        store_dirs_t branch_sd;
        const store_dirs_t *case_sd = sd;
        if (use_fixture) {
            if (store_dirs_init(&branch_sd, 1, NULL, NULL))
                return 1;
            case_sd = &branch_sd;
        }
        instance_init(&in, &key, dir, GC_AUTO, 2, case_sd,
                      use_fixture ? 1 : ++inst);
        in.abort_profile = use_fixture ? 2 : 1;
        in.requester = c->requester;
        in.real_tamper = c->offline;
        in.online_tamper[0].kind = c->online;
        int ok = !make_query(&key, &in, 0, 1) &&
                 !make_query(&key, &in, 1, 0) &&
                 !run_instance(&in, &r[0], &r[1]);
        const party_result_t *det = &r[c->detector < 2 ? c->detector : 0];
        int stage = c->offline == TDEC_REAL_TAMPER_ADD_OPEN
                        ? det->st.fail_stage
                        : det->abort_stats[0].fail_stage;
        ok &= stage == c->stage;
        ok &= !gc_equal(in.query[0].k_r, in.query[1].k_r) &&
              !gc_equal(in.query[0].kp_r, in.query[1].kp_r);
        gc_block prior_k = in.query[0].k_r, prior_kp = in.query[0].kp_r;
        if (c->offline == TDEC_REAL_TAMPER_ADD_OPEN) {
            ok &= r[0].offline_rc != 0 && r[1].offline_rc != 0 &&
                  r[0].slot_rc[0] == -2 && r[1].slot_rc[0] == -2 &&
                  refused_after_restart(&in, 0) &&
                  refused_after_restart(&in, 1);
        } else {
            ok &= !r[0].offline_rc && !r[1].offline_rc &&
                  r[0].consumed[0] && r[1].consumed[0] &&
                  r[0].replay_blocked[0] && r[1].replay_blocked[0];
            if (!c->outcome) {
                ok &= r[0].instance_refused && r[1].instance_refused &&
                      r[0].remaining_blocked && r[1].remaining_blocked &&
                      r[0].slot_rc[1] == -2 && r[1].slot_rc[1] == -2;
            } else {
                ok &= !detected(&r[0], &r[1], 1);
                if (c->outcome == 1)
                    ok &= r[0].slot_rc[0] != 0 &&
                          r[0].abort_stats[0].sent_before_abort == 0;
                else
                    ok &= !r[0].slot_rc[0] && !r[1].slot_rc[0] &&
                          r[0].req_rc[0] == -1 && !r[0].key_ok[0];
            }
        }
        uint64_t deviation = r[0].st.deviation_ns | r[1].st.deviation_ns;
        if (!deviation)
            deviation = r[0].abort_stats[0].deviation_ns |
                        r[1].abort_stats[0].deviation_ns;
        uint64_t aborted =
            c->offline == TDEC_REAL_TAMPER_ADD_OPEN
                ? det->st.abort_ns
                : (c->detector == 2 ? r[0].requester_abort_ns[0]
                                    : det->abort_stats[0].abort_ns);
        uint64_t duration = aborted > deviation ? aborted - deviation : 0;
        ok &= deviation && aborted >= deviation;
        if (c->online == TDEC_TAMPER_SERVER_TIMEOUT)
            ok &= duration >= UINT64_C(100000000) &&
                  duration < UINT64_C(1500000000);
        uint64_t bytes[2];
        for (unsigned p = 0; p < 2; p++)
            bytes[p] = r[p].st.total.sent +
                       r[p].abort_stats[0].sent_before_abort +
                       r[p].requester_sent[0];
        /* A new instance always reuses the original long-term shares. */
        instance_init(&in, &key, dir, GC_AUTO, 1, case_sd,
                      use_fixture ? 2 : ++inst);
        in.abort_profile = use_fixture ? 2 : 1;
        in.fixture_index = 1;
        in.requester = c->requester;
        int recovered = !make_query(&key, &in, 0, 1) &&
                        !run_instance(&in, &recovery[0], &recovery[1]) &&
                        !detected(&recovery[0], &recovery[1], 0);
        ok &= recovered && !gc_equal(prior_k, in.query[0].k_r) &&
              !gc_equal(prior_kp, in.query[0].kp_r);
        const char *observed =
            r[0].offline_rc || r[1].offline_rc || r[0].instance_refused ||
                    r[1].instance_refused
                ? "instance"
                : (r[0].slot_rc[0] || r[1].slot_rc[0]
                       ? "slot"
                       : (r[0].req_rc[0] ? "requester_reject"
                                         : "accepted"));
        printf(
            "%s{\"case\":\"%s\",\"stage\":%d,\"stage_name\":\"%s\","
            "\"detector\":\"%s\","
            "\"outcome\":\"%s\",\"observed_outcome\":\"%s\",\"deviation_"
            "to_abort_ns\":%llu,"
            "\"p0_sent\":%llu,\"p1_sent\":%llu,\"recovered\":%s,\"ok\":%"
            "s}",
            count++ ? ",\n" : "", c->name, stage,
            abort_stage_name(stage,
                             c->offline == TDEC_REAL_TAMPER_ADD_OPEN,
                             c->detector),
            c->detector == 2 ? "R" : (c->detector ? "P1" : "P0"),
            c->outcome == 2 ? "requester_reject"
                            : (c->outcome ? "slot" : "instance"),
            observed, (unsigned long long)duration,
            (unsigned long long)bytes[0], (unsigned long long)bytes[1],
            recovered ? "true" : "false", ok ? "true" : "false");
        fflush(stdout);
        fprintf(stderr,
                "%s abort %s stage=%d/%d rc=%d/%d req=%d consumed=%d/%d "
                "replay=%d/%d refused=%d/%d remaining=%d/%d next=%d/%d "
                "key=%d recovery=%d\n",
                ok ? "PASS" : "FAIL", c->name, stage, c->stage,
                r[0].slot_rc[0], r[1].slot_rc[0], r[0].req_rc[0],
                r[0].consumed[0], r[1].consumed[0], r[0].replay_blocked[0],
                r[1].replay_blocked[0], r[0].instance_refused,
                r[1].instance_refused, r[0].remaining_blocked,
                r[1].remaining_blocked, r[0].slot_rc[1], r[1].slot_rc[1],
                r[0].key_ok[1], recovered);
        failures += !ok;
        if (use_fixture)
            store_dirs_cleanup(&branch_sd);
    }
    if (quick)
        fixture_stop();
    printf("\n],\"failures\":%u}\n", failures);
    return failures || !count;
}

/* ----------------------------------------------------------------- bench
 */

static void print_phase(const char *name, const tdec_real_phase_t *a,
                        const tdec_real_phase_t *b)
{
    printf(
        "    \"%s\": {\"p0_sent\": %llu, \"p1_sent\": %llu, "
        "\"seconds\": %.3f},\n",
        name, (unsigned long long)a->sent, (unsigned long long)b->sent,
        a->seconds > b->seconds ? a->seconds : b->seconds);
}

static int run_bench(lat_paramset_t ps, const char *dir, gc_backend be,
                     size_t slots, unsigned workers, size_t prep_batch,
                     uint8_t force_stars, const store_dirs_t *sd,
                     int have_rtt, double rtt_ms)
{
    static keyset_t k;
    static instance_t in;
    static party_result_t r0, r1;
    if (slots == 0 || slots > MAX_SLOTS || keyset_init(&k, ps) != 0)
        return 1;
    instance_init(&in, &k, dir, be, slots, sd, 1U);
    in.workers = workers;
    in.prep_batch = prep_batch;
    in.prep_force_stars = force_stars;
    for (size_t j = 0; j < slots; j++) {
        if (make_query(&k, &in, j, 1))
            return 1;
        in.rtt_ms[j] = have_rtt ? rtt_ms : ((j % 2) ? 35.0 : 0.0);
    }
    if (run_instance(&in, &r0, &r1) != 0)
        return 1;
    printf(
        "{\n  \"paramset\": %d, \"slots\": %zu, \"workers\": %u, "
        "\"store\": %s,\n",
        (int)ps, slots, workers, sd && sd->enabled ? "true" : "false");
    printf("  \"mode\": \"%s\",\n", app_mode == TDEC_MODE_A ? "A" : "E");
    printf("  \"offline_rc\": [%d, %d],\n", r0.offline_rc, r1.offline_rc);
    printf("  \"fail_stage\": [%d, %d],\n", r0.st.fail_stage,
           r1.st.fail_stage);
    printf(
        "  \"masks\": %zu, \"triples\": %zu, \"stars\": %zu, "
        "\"conv_values\": %zu, \"conv_fresh\": %zu,\n",
        r0.st.masks, r0.st.triples, r0.st.stars, r0.st.conv_values,
        r0.st.conv_fresh);
    printf(
        "  \"prep_banks\": %zu, \"prep_bank_width\": %zu, "
        "\"prep_combine\": %u, \"prep_star_banks\": %zu, "
        "\"prep_star_bank_width\": %zu, \"prep_star_combine\": %u,\n",
        r0.st.prep_banks, r0.st.prep_bank_width, r0.st.prep_combine,
        r0.st.prep_star_banks, r0.st.prep_star_bank_width,
        r0.st.prep_star_combine);
    printf("  \"phases\": {\n");
    print_phase("prep", &r0.st.prep, &r1.st.prep);
    print_phase("prep_setup", &r0.st.prep_setup, &r1.st.prep_setup);
    print_phase("prep_triples", &r0.st.prep_triples, &r1.st.prep_triples);
    print_phase("commit", &r0.st.commit, &r1.st.commit);
    print_phase("conv", &r0.st.conv, &r1.st.conv);
    print_phase("add", &r0.st.add, &r1.st.add);
    print_phase("garble", &r0.st.garble, &r1.st.garble);
    print_phase("open", &r0.st.open, &r1.st.open);
    print_phase("bind", &r0.st.bind, &r1.st.bind);
    printf(
        "    \"total\": {\"p0_sent\": %llu, \"p1_sent\": %llu, "
        "\"seconds\": %.3f}\n  },\n",
        (unsigned long long)r0.st.total.sent,
        (unsigned long long)r1.st.total.sent,
        r0.st.total.seconds > r1.st.total.seconds ? r0.st.total.seconds
                                                  : r1.st.total.seconds);
    printf("  \"bind_ands\": %zu,\n", r0.st.bind_ands);
    printf("  \"table_bytes\": [%llu, %llu],\n",
           (unsigned long long)r0.st.table_bytes,
           (unsigned long long)r1.st.table_bytes);
    printf("  \"peak_rss_kb\": [%ld, %ld],\n", r0.st.peak_rss_kb,
           r1.st.peak_rss_kb);
    printf("  \"rss_prep_kb\": [%ld, %ld],\n", r0.st.rss_prep_kb,
           r1.st.rss_prep_kb);
    printf("  \"online\": [\n");
    for (size_t j = 0; j < slots; j++)
        printf(
            "    {\"rtt_ms\": %.0f, \"ok\": %d, \"latency_ms\": %.2f, "
            "\"s2s_bytes\": %llu, \"f1\": %llu, \"f2\": %llu, "
            "\"f3\": %llu, \"p0_ms\": [%.2f, %.2f, %.2f, %.2f], "
            "\"p1_ms\": [%.2f, %.2f, %.2f, %.2f], "
            "\"store_ms\": [%.2f, %.2f]}%s\n",
            in.rtt_ms[j], !detected(&r0, &r1, j), r0.lat_ns[j] / 1e6,
            (unsigned long long)r0.s2s_bytes[j],
            (unsigned long long)r0.f_bytes[j][0],
            (unsigned long long)r0.f_bytes[j][1],
            (unsigned long long)r0.f_bytes[j][2], r0.cpu_ns[j][0] / 1e6,
            r0.cpu_ns[j][1] / 1e6, r0.cpu_ns[j][2] / 1e6,
            r0.cpu_ns[j][3] / 1e6, r1.cpu_ns[j][0] / 1e6,
            r1.cpu_ns[j][1] / 1e6, r1.cpu_ns[j][2] / 1e6,
            r1.cpu_ns[j][3] / 1e6, r0.store_ns[j] / 1e6,
            r1.store_ns[j] / 1e6, j + 1 < slots ? "," : "");
    printf("  ]\n}\n");
    for (size_t j = 0; j < slots; j++)
        if (detected(&r0, &r1, j))
            return 1;
    return 0;
}

static int run_keygen_tests(lat_paramset_t ps, const char *dir, int full)
{
    static keyset_t k;
    static instance_t in;
    static party_result_t r0, r1;
    int fails = 0;
    if (keyset_generate(&k, ps, dir, TDEC_REAL_TAMPER_NONE) ||
        (app_mode == TDEC_MODE_A && check_mode_a_keys(&k)))
        return 1;
    /* Mode A slots consume their proof masks durably, so they need a
     * store; mode E runs without one here. */
    store_dirs_t sd;
    memset(&sd, 0, sizeof(sd));
    if (app_mode == TDEC_MODE_A && store_dirs_init(&sd, 1, NULL, NULL))
        return 1;
    instance_init(&in, &k, dir, GC_AUTO, 2, &sd, 1U);
    int run_rc = make_query(&k, &in, 0, 1) || make_query(&k, &in, 1, 0) ||
                 run_instance(&in, &r0, &r1);
    if (app_mode == TDEC_MODE_A)
        store_dirs_cleanup(&sd);
    if (run_rc)
        return 1;
    for (size_t j = 0; j < 2; j++) {
        int ok = !detected(&r0, &r1, j);
        printf(
            "%s KeyGen ML-KEM-%d %s ciphertext: binding=%d/%d, "
            "FIPS203=%d\n",
            ok ? "PASS" : "FAIL", (int)ps, j ? "invalid" : "valid",
            r0.offline_rc, r1.offline_rc, r0.key_ok[j]);
        fails += !ok;
    }
    if (full) {
        const tdec_real_tamper_t faults[] = {TDEC_REAL_TAMPER_KEYGEN_ROW,
                                             TDEC_REAL_TAMPER_KEYGEN_T,
                                             TDEC_REAL_TAMPER_KEYGEN_CZ};
        for (size_t i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
            int ok = keyset_generate(&k, ps, dir, faults[i]) != 0;
            printf("%s KeyGen ML-KEM-%d tamper=%d abort\n",
                   ok ? "PASS" : "FAIL", (int)ps, (int)faults[i]);
            fails += !ok;
        }
    }
    return fails != 0;
}

static int run_mode_a_tests(lat_paramset_t ps, const char *dir)
{
    static keyset_t key;
    static instance_t in;
    static party_result_t r[2];
    static const struct {
        const char *name;
        tdec_tamper_kind_t fault;
        int stage;
        size_t bit;
    } cases[] = {{"zk_correction", TDEC_TAMPER_ZK_CORRECTION,
                  TDEC_ONLINE_STAGE_ZK, 0},
                 {"zk_response", TDEC_TAMPER_ZK_RESPONSE,
                  TDEC_ONLINE_STAGE_ZK, 133},
                 {"kbar_open_bit", TDEC_TAMPER_KBAR_OPENING,
                  TDEC_ONLINE_STAGE_KBAR, 17},
                 {"kbar_open_mac", TDEC_TAMPER_KBAR_OPENING,
                  TDEC_ONLINE_STAGE_KBAR, 267},
                 {"kbar_label", TDEC_TAMPER_KBAR_LABEL,
                  TDEC_ONLINE_STAGE_TAIL, 33}};
    unsigned fails = 0;
    if (keyset_init(&key, ps) || check_mode_a_keys(&key))
        return 1;
    instance_init(&in, &key, dir, GC_AUTO, 2, NULL, 1);
    if (fixture_start(&in))
        return 1;
    for (size_t i = 0; i <= sizeof(cases) / sizeof(cases[0]); i++) {
        store_dirs_t sd;
        if (store_dirs_init(&sd, 1, NULL, NULL)) {
            fails++;
            break;
        }
        instance_init(&in, &key, dir, GC_AUTO, 2, &sd, 1);
        in.abort_profile = 2;
        if (i) {
            in.online_tamper[0].kind = cases[i - 1].fault;
            in.online_tamper[0].bit_index = cases[i - 1].bit;
        }
        int ok = !make_query(&key, &in, 0, 1) &&
                 !make_query(&key, &in, 1, 0) &&
                 !run_instance(&in, &r[0], &r[1]) && !r[0].offline_rc &&
                 !r[1].offline_rc;
        if (!i) {
            ok &= !detected(&r[0], &r[1], 0) && !detected(&r[0], &r[1], 1);
        } else {
            ok &= r[0].slot_rc[0] != 0 && r[0].req_rc[0] != 0 &&
                  r[0].abort_stats[0].fail_stage == cases[i - 1].stage &&
                  !r[0].abort_stats[0].slot_failure;
            for (unsigned p = 0; p < 2; p++)
                ok &= r[p].consumed[0] && r[p].replay_blocked[0] &&
                      r[p].instance_refused && r[p].remaining_blocked &&
                      r[p].slot_rc[1] == -2 &&
                      refused_after_restart(&in, p);
        }
        printf("%s mode A ML-KEM-%d %s (stage=%d", ok ? "PASS" : "FAIL",
               (int)ps,
               i ? cases[i - 1].name : "valid and invalid FIPS203",
               r[0].abort_stats[0].fail_stage);
        if (!i)
            printf(", s2s=%llu B", (unsigned long long)r[0].s2s_bytes[0]);
        printf(")\n");
        fflush(stdout);
        fails += !ok;
        store_dirs_cleanup(&sd);
    }
    fixture_stop();
    const tdec_real_tamper_t binding_faults[] = {
        TDEC_REAL_TAMPER_BIND_Z, TDEC_REAL_TAMPER_BIND_OMEGA,
        TDEC_REAL_TAMPER_INPUT_MASK};
    for (size_t i = 0;
         i < sizeof(binding_faults) / sizeof(binding_faults[0]); i++) {
        instance_init(&in, &key, dir, GC_AUTO, 1, NULL, i + 10);
        in.real_tamper = binding_faults[i];
        int ok = !make_query(&key, &in, 0, 1) &&
                 !run_instance(&in, &r[0], &r[1]) &&
                 r[0].offline_rc != 0 && r[1].offline_rc != 0 &&
                 r[0].slot_rc[0] == -2 && r[1].slot_rc[0] == -2;
        printf("%s mode A binding fault %d (stage=%d/%d)\n",
               ok ? "PASS" : "FAIL", (int)binding_faults[i],
               r[0].st.fail_stage, r[1].st.fail_stage);
        fails += !ok;
    }
    return fails != 0;
}

static int run_server_tests_mode_a(lat_paramset_t ps, const char *dir)
{
    static keyset_t k;
    static instance_t in;
    static party_result_t r[2];
    static const struct {
        const char *name;
        tdec_tamper_kind_t fault;
        size_t bit;
        size_t slot;
    } cases[] = {
        {"release_mac", TDEC_TAMPER_P1_TO_R_BIT, 17, 0},
        {"zk_correction", TDEC_TAMPER_ZK_CORRECTION, 0, 0},
        {"zk_response", TDEC_TAMPER_ZK_RESPONSE, 133, 0},
        {"kbar_wrong_bit", TDEC_TAMPER_KBAR_OPENING, 17, 0},
        {"kbar_open_mac", TDEC_TAMPER_KBAR_OPENING, 267, 0},
        {"kbar_label", TDEC_TAMPER_KBAR_LABEL, 33, 0},
        {"zk_seed_reuse", TDEC_TAMPER_ZK_SEED_REUSE, 0, 1},
    };
    int fails = 0;
    if (keyset_generate(&k, ps, dir, TDEC_REAL_TAMPER_NONE) ||
        check_mode_a_keys(&k))
        return 1;
    for (unsigned requester = TDEC_REQUESTER_P0;
         requester <= TDEC_REQUESTER_P1; requester++) {
        instance_init(&in, &k, dir, GC_AUTO, 2, NULL, 1);
        in.requester = (tdec_requester_role_t)requester;
        if (fixture_start(&in))
            return 1;
        for (size_t i = 0; i <= sizeof(cases) / sizeof(cases[0]); i++) {
            store_dirs_t sd;
            if (store_dirs_init(&sd, 1, NULL, NULL)) {
                fails++;
                break;
            }
            instance_init(&in, &k, dir, GC_AUTO, 2, &sd, 1);
            in.requester = (tdec_requester_role_t)requester;
            in.abort_profile = 2;
            if (i) {
                in.online_tamper[cases[i - 1].slot].kind =
                    cases[i - 1].fault;
                in.online_tamper[cases[i - 1].slot].bit_index =
                    cases[i - 1].bit;
            }
            int ok = !make_query(&k, &in, 0, 1) &&
                     !make_query(&k, &in, 1, 0) &&
                     !run_instance(&in, &r[0], &r[1]) &&
                     !r[0].offline_rc && !r[1].offline_rc;
            const party_result_t *req =
                requester == TDEC_REQUESTER_P0 ? &r[0] : &r[1];
            if (!i) {
                ok &= !r[0].slot_rc[0] && !r[1].slot_rc[0] &&
                      !r[0].slot_rc[1] && !r[1].slot_rc[1] &&
                      req->req_rc[0] == 0 && req->key_ok[0] &&
                      req->req_rc[1] == 0 && req->key_ok[1];
                for (size_t j = 0; j < 2; j++)
                    ok &= r[1].abort_stats[j].zk_commit_durable &&
                          r[1].abort_stats[j].zk_commits == 1 &&
                          r[1].abort_stats[j].zk_masks_erased &&
                          r[0].abort_stats[j].zk_challenges == 1 &&
                          r[0].abort_stats[j].zk_masks_erased;
                printf(
                    "%s mode A ML-KEM-%d R=P%u valid and invalid FIPS203 "
                    "(s2s=%llu B, zk_req=%llu f1=%llu f2=%llu f3=%llu)\n",
                    ok ? "PASS" : "FAIL", (int)ps, requester - 1,
                    (unsigned long long)req->s2s_bytes[0],
                    (unsigned long long)req->abort_stats[0].zk_req_bytes,
                    (unsigned long long)req->f_bytes[0][0],
                    (unsigned long long)req->f_bytes[0][1],
                    (unsigned long long)req->f_bytes[0][2]);
            } else {
                const size_t tslot = cases[i - 1].slot;
                const tdec_tamper_kind_t f = cases[i - 1].fault;
                unsigned det_party = 0;
                int exp_stage = TDEC_ONLINE_STAGE_NONE;
                if (f == TDEC_TAMPER_P1_TO_R_BIT) {
                    det_party = requester == TDEC_REQUESTER_P0 ? 0 : 1;
                    exp_stage = TDEC_ONLINE_STAGE_OUTPUT_MASK;
                } else if (f == TDEC_TAMPER_KBAR_LABEL) {
                    det_party = requester == TDEC_REQUESTER_P0 ? 0 : 1;
                    exp_stage = TDEC_ONLINE_STAGE_TAIL;
                } else if (f == TDEC_TAMPER_ZK_CORRECTION) {
                    det_party = 0;
                    exp_stage = requester == TDEC_REQUESTER_P0
                                    ? TDEC_ONLINE_STAGE_ZK
                                    : TDEC_ONLINE_STAGE_KBAR;
                } else if (f == TDEC_TAMPER_ZK_RESPONSE) {
                    det_party = 0;
                    exp_stage = TDEC_ONLINE_STAGE_ZK;
                } else if (f == TDEC_TAMPER_KBAR_OPENING) {
                    det_party = 0;
                    exp_stage = TDEC_ONLINE_STAGE_KBAR;
                } else if (f == TDEC_TAMPER_ZK_SEED_REUSE) {
                    det_party = 0;
                    exp_stage = TDEC_ONLINE_STAGE_ZK_SEED;
                }
                const party_result_t *det = &r[det_party];
                if (tslot == 1)
                    ok &= !r[0].slot_rc[0] && !r[1].slot_rc[0] &&
                          req->req_rc[0] == 0 && req->key_ok[0];
                ok &= det->slot_rc[tslot] != 0 &&
                      det->abort_stats[tslot].fail_stage == exp_stage &&
                      !det->abort_stats[tslot].slot_failure &&
                      req->req_rc[tslot] != 0 && !req->key_ok[tslot];
                if (requester == TDEC_REQUESTER_P1 && det_party == 0) {
                    ok &= r[0].requester_sent[tslot] == 0 &&
                          r[1].req_rc[tslot] == -2;
                    if (f == TDEC_TAMPER_KBAR_OPENING)
                        ok &=
                            r[0].abort_stats[tslot].sent_before_abort == 0;
                }
                for (unsigned p = 0; p < 2; p++) {
                    ok &= r[p].consumed[tslot] &&
                          r[p].replay_blocked[tslot] &&
                          r[p].instance_refused &&
                          refused_after_restart(&in, p);
                    if (tslot == 0)
                        ok &= r[p].remaining_blocked &&
                              r[p].slot_rc[1] == -2;
                }
                printf(
                    "%s mode A ML-KEM-%d R=P%u %s (det=P%u stage=%d/%d "
                    "key=%d)\n",
                    ok ? "PASS" : "FAIL", (int)ps, requester - 1,
                    cases[i - 1].name, det_party,
                    det->abort_stats[tslot].fail_stage, exp_stage,
                    req->key_ok[tslot]);
            }
            fflush(stdout);
            fails += !ok;
            store_dirs_cleanup(&sd);
        }
        fixture_stop();
    }
    return fails != 0;
}

static int run_server_tests(lat_paramset_t ps, const char *dir)
{
    if (app_mode == TDEC_MODE_A)
        return run_server_tests_mode_a(ps, dir);
    static keyset_t k;
    static instance_t in;
    static party_result_t r0, r1;
    int fails = 0;
    if (keyset_generate(&k, ps, dir, TDEC_REAL_TAMPER_NONE))
        return 1;
    for (unsigned requester = TDEC_REQUESTER_P0;
         requester <= TDEC_REQUESTER_P1; requester++) {
        store_dirs_t nosd;
        memset(&nosd, 0, sizeof(nosd));
        instance_init(&in, &k, dir, GC_AUTO, 3, &nosd,
                      (uint64_t)requester + 1U);
        in.requester = (tdec_requester_role_t)requester;
        for (size_t j = 0; j < 3; j++)
            if (make_query(&k, &in, j, j != 1))
                return 1;
        in.online_tamper[2].kind = TDEC_TAMPER_P1_TO_R_BIT;
        in.online_tamper[2].bit_index = 17;
        if (run_instance(&in, &r0, &r1))
            return 1;
        const party_result_t *r =
            requester == TDEC_REQUESTER_P0 ? &r0 : &r1;
        for (size_t j = 0; j < 3; j++) {
            /* A tampered release packet fails the requester's slot (and
             * ends the instance); the other server completes its part. */
            int ok = !r0.offline_rc && !r1.offline_rc &&
                     (j == 2 ? r->req_rc[j] != 0 && r->slot_rc[j] != 0
                             : !r0.slot_rc[j] && !r1.slot_rc[j] &&
                                   r->key_ok[j]);
            printf(
                "%s ML-KEM-%d R=P%u %s: offline=%d/%d slot=%d/%d req=%d "
                "key=%d\n",
                ok ? "PASS" : "FAIL", (int)ps, requester - 1,
                j == 2 ? "release MAC tamper"
                       : (j ? "invalid ciphertext" : "valid ciphertext"),
                r0.offline_rc, r1.offline_rc, r0.slot_rc[j], r1.slot_rc[j],
                r->req_rc[j], r->key_ok[j]);
            fails += !ok;
        }
        fflush(stdout);
    }
    return fails != 0;
}

static int run_distribution(lat_paramset_t ps, const char *dir,
                            unsigned count)
{
    static keyset_t k;
    static kp_key public;
    lat_params_t p;
    unsigned long hist[2][7] = {{0}};
    uint16_t s[LAT_MAX_K * LAT_N], ae[LAT_MAX_K * LAT_N];
    if (!count || count > 10000 || lat_params_get(ps, &p))
        return 1;
    for (unsigned trial = 0; trial < count; trial++) {
        if (keyset_generate(&k, ps, dir, TDEC_REAL_TAMPER_NONE) ||
            kp_init(&public, p.k, k.ek))
            return 1;
        for (size_t j = 0; j < p.k * LAT_N; j++)
            s[j] = (uint16_t)((k.key0.s_hat[j] + k.key1.s_hat[j]) % LAT_Q);
        for (unsigned j = 0; j < p.k; j++)
            kp_invntt(s + j * LAT_N);
        kp_lin_e(&public, s, ae);
        for (size_t j = 0; j < p.k * LAT_N; j++) {
            unsigned e = (public.t[j / LAT_N][j % LAT_N] + ae[j]) % LAT_Q;
            int centered[2] = {
                s[j] > LAT_Q / 2 ? (int)s[j] - (int)LAT_Q : (int)s[j],
                e > LAT_Q / 2 ? (int)e - (int)LAT_Q : (int)e};
            for (unsigned v = 0; v < 2; v++) {
                if (centered[v] < -(int)p.eta1 ||
                    centered[v] > (int)p.eta1)
                    return 1;
                hist[v][centered[v] + p.eta1]++;
            }
        }
    }
    for (unsigned v = 0; v < 2; v++) {
        double chi = 0;
        unsigned comb = 1, eta = p.eta1;
        printf(
            "ML-KEM-%d %s: network_keys=%u, coefficients=%u, histogram=",
            (int)ps, v ? "e" : "s", count, count * p.k * LAT_N);
        for (unsigned j = 0; j <= 2 * eta; j++) {
            double expected =
                (double)count * p.k * LAT_N * comb / (1U << (2 * eta));
            double diff = hist[v][j] - expected;
            chi += diff * diff / expected;
            printf("%s%d:%lu", j ? "," : "", (int)j - (int)eta,
                   hist[v][j]);
            comb = comb * (2 * eta - j) / (j + 1);
        }
        printf(" chi_square=%.6f df=%u\n", chi, 2 * eta);
    }
    return 0;
}

static void usage(const char *p)
{
    fprintf(
        stderr,
        "usage: %s --circuit-dir DIR --paramset 512|768|1024 "
        "[--mode E|A] [--store-dir DIR] [--counter-dir DIR] [--no-store] "
        "[--abort-profile [--abort-case NAME]] "
        "[--test [--quick] "
        "[--keygen|--server-requester|--distribution N]] "
        "[--bench --slots B --workers W [--prep-batch N] "
        "[--rtt MS]]\n",
        p);
}

int main(int argc, char **argv)
{
    const char *dir = NULL;
    const char *store_dir = NULL;
    const char *counter_dir = NULL;
    int ps = 512, test = 0, bench = 0, full = 1, use_store = 1;
    int keygen = 0, server = 0, abort_profile = 0;
    const char *abort_case = NULL;
    int have_rtt = 0;
    double rtt_ms = 0.0;
    size_t slots = 2;
    unsigned workers = 4;
    size_t prep_batch = 0;
    uint8_t force_stars = 0;
    unsigned distribution = 0;
    store_dirs_t sd;
    int rc;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--circuit-dir") && i + 1 < argc)
            dir = argv[++i];
        else if (!strcmp(argv[i], "--store-dir") && i + 1 < argc)
            store_dir = argv[++i];
        else if (!strcmp(argv[i], "--counter-dir") && i + 1 < argc)
            counter_dir = argv[++i];
        else if (!strcmp(argv[i], "--no-store"))
            use_store = 0;
        else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
            const char *mode = argv[++i];
            if (!strcmp(mode, "A"))
                app_mode = TDEC_MODE_A;
            else if (!strcmp(mode, "E"))
                app_mode = TDEC_MODE_E;
            else {
                usage(argv[0]);
                return 2;
            }
        } else if (!strcmp(argv[i], "--paramset") && i + 1 < argc)
            ps = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--abort-profile")) {
            abort_profile = 1;
            test = 1;
        } else if (!strcmp(argv[i], "--abort-case") && i + 1 < argc)
            abort_case = argv[++i];
        else if (!strcmp(argv[i], "--test"))
            test = 1;
        else if (!strcmp(argv[i], "--distribution") && i + 1 < argc)
            distribution = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--server-requester"))
            server = 1;
        else if (!strcmp(argv[i], "--keygen"))
            keygen = 1;
        else if (!strcmp(argv[i], "--quick"))
            full = 0;
        else if (!strcmp(argv[i], "--bench"))
            bench = 1;
        else if (!strcmp(argv[i], "--slots") && i + 1 < argc)
            slots = (size_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--workers") && i + 1 < argc)
            workers = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--prep-batch") && i + 1 < argc)
            prep_batch = (size_t)strtoull(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--force-stars"))
            force_stars = 1;
        else if (!strcmp(argv[i], "--rtt") && i + 1 < argc) {
            rtt_ms = atof(argv[++i]);
            have_rtt = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (!dir || (ps != 512 && ps != 768 && ps != 1024) || test == bench) {
        usage(argv[0]);
        return 2;
    }
    if (store_dirs_init(&sd, use_store, store_dir, counter_dir) != 0) {
        fprintf(stderr, "FAIL: store directory setup\n");
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    if (app_mode == TDEC_MODE_A && (abort_profile || distribution)) {
        fprintf(stderr,
                "mode A does not support abort-profile or distribution\n");
        store_dirs_cleanup(&sd);
        return 2;
    }
    if (abort_profile) {
        rc = run_abort_profile((lat_paramset_t)ps, dir, &sd, abort_case,
                               !full);
        store_dirs_cleanup(&sd);
        return rc;
    }
    if (test && distribution) {
        rc = run_distribution((lat_paramset_t)ps, dir, distribution);
        store_dirs_cleanup(&sd);
        return rc;
    }
    if (test && server) {
        rc = run_server_tests((lat_paramset_t)ps, dir);
        store_dirs_cleanup(&sd);
        return rc;
    }
    if (test && app_mode == TDEC_MODE_A && !keygen) {
        rc = run_mode_a_tests((lat_paramset_t)ps, dir);
        store_dirs_cleanup(&sd);
        return rc;
    }
    if (test && keygen) {
        rc = run_keygen_tests((lat_paramset_t)ps, dir, full);
        store_dirs_cleanup(&sd);
        return rc;
    }
    if (test)
        rc = run_tests((lat_paramset_t)ps, dir, GC_AUTO, full, &sd);
    else
        rc = run_bench((lat_paramset_t)ps, dir, GC_AUTO, slots, workers,
                       prep_batch, force_stars, &sd, have_rtt, rtt_ms);
    store_dirs_cleanup(&sd);
    return rc;
}
