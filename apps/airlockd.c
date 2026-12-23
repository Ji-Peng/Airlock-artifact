/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Single-host server daemon for two-party threshold ML-KEM decapsulation.
 *
 * Each host runs one airlockd process (--party 0 or --party 1). At startup
 * it loads its long-term key share from --key (or runs dealer-free KeyGen
 * with its peer when absent and persists its own share), then serves
 * requester queries sequentially on --listen-requester while pipelining
 * the next instance's offline preprocessing in a background thread on an
 * alternating peer port bank when <= --refill-at unused slots remain.
 * Instance failures abort only the active instance and start a fresh one
 * without retiring the long-term key.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

#include "deploy.h"
#include "gc.h"
#include "lattice.h"
#include "net.h"
#include "online.h"
#include "real.h"
#include "store.h"

#define DEFAULT_WORKERS 4U
#define KEYGEN_ATTEMPT_LIMIT 16U
#define S2S_CONNECT_TIMEOUT_MS 60000U
#define RETRY_SLEEP_MS 100U
#define BANK_PORT_STRIDE 6U
#define MAX_BASE_PORT 65524U

static volatile sig_atomic_t g_stop = 0;

/* System entropy hook required by mlkem-native symbols linked
 * transitively.
 */
int randombytes(uint8_t *out, size_t outlen)
{
    if (outlen > (size_t)INT_MAX)
        return -1;
    return RAND_bytes(out, (int)outlen) == 1 ? 0 : -1;
}

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void install_signals(void)
{
    struct sigaction sa;
    signal(SIGPIPE, SIG_IGN);
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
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

typedef struct {
    uint64_t inst_id;
    unsigned bank;
    size_t slots;
    tdec_party_key_t key;
    tdec_slot_p0_t *s0;
    tdec_slot_p1_t *s1;
    tdec_net_t s2s;
    int s2s_open;
} prepared_inst_t;

static void prepared_inst_free(prepared_inst_t *inst, int free_slots)
{
    if (!inst)
        return;
    if (inst->s2s_open) {
        tdec_net_close(&inst->s2s);
        inst->s2s_open = 0;
    }
    if (free_slots) {
        for (size_t j = 0; j < inst->slots; j++) {
            if (inst->s0)
                tdec_slot_p0_free(&inst->s0[j]);
            if (inst->s1)
                tdec_slot_p1_free(&inst->s1[j]);
        }
    }
    free(inst->s0);
    free(inst->s1);
    OPENSSL_cleanse(&inst->key, sizeof(inst->key));
    free(inst);
}

/*
 * Single-slot handoff queue between the background offline preprocessing
 * thread and the online query thread. At most one instance is prepared at
 * a time on the alternating port bank not used by the active instance.
 */
typedef struct {
    unsigned party;
    const char *peer_ipv4;
    unsigned base_port;
    lat_paramset_t ps;
    size_t slots;
    unsigned workers;
    size_t prep_batch;
    const char *circuit_dir;
    const tdec_online_circuits_t *circs;
    const tdec_party_key_t *base_key;
    tdec_store_t *store;
    int have_instances;
    uint64_t max_instances;

    pthread_mutex_t mu;
    pthread_cond_t work_cond;
    pthread_cond_t ready_cond;
    int stop;
    int req_pending;
    unsigned req_bank;
    int offline_busy;
    int offline_fatal;
    uint64_t scheduled_count;
    prepared_inst_t *ready;
} pipeline_t;

static int pipeline_init(pipeline_t *p)
{
    if (pthread_mutex_init(&p->mu, NULL) != 0)
        return -1;
    if (pthread_cond_init(&p->work_cond, NULL) != 0) {
        pthread_mutex_destroy(&p->mu);
        return -1;
    }
    if (pthread_cond_init(&p->ready_cond, NULL) != 0) {
        pthread_cond_destroy(&p->work_cond);
        pthread_mutex_destroy(&p->mu);
        return -1;
    }
    return 0;
}

static void pipeline_destroy(pipeline_t *p)
{
    pthread_cond_destroy(&p->ready_cond);
    pthread_cond_destroy(&p->work_cond);
    pthread_mutex_destroy(&p->mu);
}

static void pipeline_trigger(pipeline_t *p, unsigned bank)
{
    pthread_mutex_lock(&p->mu);
    if (!p->stop && !p->req_pending && !p->offline_busy &&
        p->ready == NULL &&
        (!p->have_instances || p->scheduled_count < p->max_instances)) {
        p->req_bank = bank;
        p->req_pending = 1;
        p->scheduled_count++;
        pthread_cond_signal(&p->work_cond);
    }
    pthread_mutex_unlock(&p->mu);
}

static prepared_inst_t *pipeline_take(pipeline_t *p)
{
    prepared_inst_t *inst = NULL;
    pthread_mutex_lock(&p->mu);
    while (!g_stop && !p->stop && p->ready == NULL && !p->offline_fatal) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 200000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        (void)pthread_cond_timedwait(&p->ready_cond, &p->mu, &ts);
    }
    if (!g_stop && !p->stop && p->ready != NULL) {
        inst = p->ready;
        p->ready = NULL;
    }
    pthread_mutex_unlock(&p->mu);
    return inst;
}

static void *offline_worker_thread(void *arg)
{
    pipeline_t *p = (pipeline_t *)arg;
    tdec_party_exec_ctx_t exec_off;

#ifdef __linux__
    /* Lower offline thread priority so online queries keep CPU priority.
     */
    (void)setpriority(PRIO_PROCESS, 0, 10);
#endif

    if (tdec_party_exec_ctx_init(&exec_off, p->circs, p->party) != 0) {
        fprintf(stderr,
                "airlockd: failed to init offline execution context\n");
        pthread_mutex_lock(&p->mu);
        p->offline_fatal = 1;
        pthread_cond_broadcast(&p->ready_cond);
        pthread_mutex_unlock(&p->mu);
        return NULL;
    }

    for (;;) {
        unsigned bank = 0;

        pthread_mutex_lock(&p->mu);
        while (!g_stop && !p->stop && !p->req_pending) {
            pthread_cond_wait(&p->work_cond, &p->mu);
        }
        if (g_stop || p->stop) {
            pthread_mutex_unlock(&p->mu);
            break;
        }
        bank = p->req_bank;
        p->req_pending = 0;
        p->offline_busy = 1;
        pthread_mutex_unlock(&p->mu);

        prepared_inst_t *done = NULL;
        while (!g_stop && !p->stop) {
            prepared_inst_t *inst = calloc(1U, sizeof(*inst));
            if (!inst) {
                fprintf(stderr,
                        "airlockd: out of memory allocating instance\n");
                break;
            }
            inst->slots = p->slots;
            inst->bank = bank;
            if (p->party == 0U)
                inst->s0 = calloc(p->slots, sizeof(*inst->s0));
            else
                inst->s1 = calloc(p->slots, sizeof(*inst->s1));
            if (!inst->s0 && !inst->s1) {
                prepared_inst_free(inst, 0);
                fprintf(stderr,
                        "airlockd: out of memory allocating slots\n");
                break;
            }

            /* Each instance gets its own copy of the long-term key so
             * re-binding never mutates the active online instance's key.
             */
            inst->key = *p->base_key;
            inst->key.auth = 0;
            inst->inst_id = tdec_store_hwm(p->store) + 1U;

            unsigned bank_port = p->base_port + bank * BANK_PORT_STRIDE;
            tdec_real_options_t o;
            tdec_real_stats_t off_st;
            memset(&o, 0, sizeof(o));
            o.party = p->party;
            o.peer_ipv4 = p->peer_ipv4;
            o.port = bank_port;
            o.workers = p->workers;
            o.slots = p->slots;
            o.inst_id = inst->inst_id;
            o.backend = GC_AUTO;
            o.circuit_dir = p->circuit_dir;
            o.prep_batch = p->prep_batch;
            o.store = p->store;

            int off_rc = tdec_real_offline(
                &o, p->circs, &exec_off, &inst->key,
                p->party == 0U ? (void *)inst->s0 : (void *)inst->s1,
                &off_st);

            printf(
                "{\"event\":\"instance\",\"party\":%u,\"inst_id\":%llu,"
                "\"bank\":%u,\"paramset\":%d,\"mode\":\"%s\","
                "\"slots\":%zu,\"ok\":%s,\"fail_stage\":%d,"
                "\"offline_bytes\":%llu,\"offline_sent_bytes\":%llu,"
                "\"offline_recv_bytes\":%llu,\"seconds\":%.3f}\n",
                p->party, (unsigned long long)inst->inst_id, bank,
                (int)p->ps, p->circs->mode == TDEC_MODE_A ? "A" : "E",
                p->slots, off_rc == 0 ? "true" : "false",
                off_st.fail_stage,
                (unsigned long long)(off_st.total.sent +
                                     off_st.total.received),
                (unsigned long long)off_st.total.sent,
                (unsigned long long)off_st.total.received,
                off_st.total.seconds);
            fflush(stdout);

            if (off_rc != 0) {
                /* tdec_real_offline already freed per-slot inner arrays.
                 */
                prepared_inst_free(inst, 0);
                if (off_st.fail_stage == TDEC_REAL_STAGE_MODE) {
                    fprintf(stderr,
                            "airlockd: peer mode mismatch during instance "
                            "setup\n");
                    break;
                }
                if (!g_stop && !p->stop)
                    sleep_ms(RETRY_SLEEP_MS);
                continue;
            }

            /* Pre-connect this instance's online s2s channel on its bank.
             */
            int s2s_rc;
            if (p->party == 0U) {
                s2s_rc = tdec_net_tcp_server(
                    &inst->s2s, "0.0.0.0", (uint16_t)(bank_port + 5U), 0U);
            } else {
                s2s_rc = tdec_net_tcp_connect(&inst->s2s, p->peer_ipv4,
                                              (uint16_t)(bank_port + 5U),
                                              1U, S2S_CONNECT_TIMEOUT_MS);
            }
            if (s2s_rc != 0) {
                fprintf(stderr,
                        "airlockd: failed to connect s2s on port %u\n",
                        bank_port + 5U);
                if (!tdec_store_is_instance_refused(p->store,
                                                    inst->inst_id))
                    (void)tdec_store_abort_instance(p->store,
                                                    inst->inst_id);
                prepared_inst_free(inst, 1);
                if (!g_stop && !p->stop)
                    sleep_ms(RETRY_SLEEP_MS);
                continue;
            }
            inst->s2s_open = 1;
            done = inst;
            break;
        }

        pthread_mutex_lock(&p->mu);
        if (done) {
            if (p->stop || g_stop) {
                prepared_inst_free(done, 1);
            } else {
                p->ready = done;
            }
        } else if (!g_stop && !p->stop) {
            p->offline_fatal = 1;
        }
        int fatal = p->offline_fatal;
        p->offline_busy = 0;
        pthread_cond_broadcast(&p->ready_cond);
        pthread_mutex_unlock(&p->mu);
        if (fatal)
            break;
    }

    tdec_party_exec_ctx_free(&exec_off);
    return NULL;
}

static void usage(const char *prog)
{
    fprintf(
        stderr,
        "usage: %s --party 0|1 --peer IPV4 --port BASE "
        "--paramset 512|768|1024 --slots B --workers W "
        "--circuit-dir DIR --store-dir DIR --counter-dir DIR "
        "--listen-requester PORT [--bind-requester IP] [--mode E|A] "
        "[--prep-batch N] [--refill-at N] [--key FILE] [--ek-out FILE] "
        "[--instances K]\n",
        prog);
}

int main(int argc, char **argv)
{
    int have_party = 0;
    unsigned party = 0;
    const char *peer_ipv4 = NULL;
    uint64_t port_u64 = 0;
    int have_port = 0;
    lat_paramset_t ps = LAT_MLKEM_768;
    int have_ps = 0;
    uint64_t slots_u64 = 0;
    int have_slots = 0;
    uint64_t workers_u64 = DEFAULT_WORKERS;
    const char *circuit_dir = NULL;
    const char *store_dir = NULL;
    const char *counter_dir = NULL;
    uint64_t req_port_u64 = 0;
    int have_req_port = 0;
    const char *bind_requester = "0.0.0.0";
    tdec_mode_t mode = TDEC_MODE_E;
    uint64_t prep_batch_u64 = 0;
    uint64_t refill_at_u64 = 0;
    int have_refill_at = 0;
    const char *key_arg = NULL;
    const char *ek_out = NULL;
    uint64_t instances = 0;
    int have_instances = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--party") && i + 1 < argc) {
            uint64_t v = 0;
            if (parse_u64(argv[++i], &v) != 0 || v > 1U) {
                fprintf(stderr, "airlockd: invalid --party\n");
                return 2;
            }
            party = (unsigned)v;
            have_party = 1;
        } else if (!strcmp(argv[i], "--peer") && i + 1 < argc) {
            peer_ipv4 = argv[++i];
        } else if (!strcmp(argv[i], "--port") && i + 1 < argc) {
            if (parse_u64(argv[++i], &port_u64) != 0 || port_u64 == 0U ||
                port_u64 > MAX_BASE_PORT) {
                fprintf(stderr, "airlockd: invalid --port (1..%u)\n",
                        MAX_BASE_PORT);
                return 2;
            }
            have_port = 1;
        } else if (!strcmp(argv[i], "--paramset") && i + 1 < argc) {
            if (tdec_deploy_parse_paramset(argv[++i], &ps) != 0) {
                fprintf(stderr, "airlockd: invalid --paramset\n");
                return 2;
            }
            have_ps = 1;
        } else if (!strcmp(argv[i], "--slots") && i + 1 < argc) {
            if (parse_u64(argv[++i], &slots_u64) != 0 || slots_u64 == 0U ||
                slots_u64 > UINT32_MAX) {
                fprintf(stderr, "airlockd: invalid --slots\n");
                return 2;
            }
            have_slots = 1;
        } else if (!strcmp(argv[i], "--workers") && i + 1 < argc) {
            if (parse_u64(argv[++i], &workers_u64) != 0 ||
                workers_u64 < 2U || workers_u64 > 256U) {
                fprintf(stderr, "airlockd: invalid --workers (2..256)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--circuit-dir") && i + 1 < argc) {
            circuit_dir = argv[++i];
        } else if (!strcmp(argv[i], "--store-dir") && i + 1 < argc) {
            store_dir = argv[++i];
        } else if (!strcmp(argv[i], "--counter-dir") && i + 1 < argc) {
            counter_dir = argv[++i];
        } else if (!strcmp(argv[i], "--listen-requester") &&
                   i + 1 < argc) {
            if (parse_u64(argv[++i], &req_port_u64) != 0 ||
                req_port_u64 == 0U || req_port_u64 > 65535U) {
                fprintf(stderr, "airlockd: invalid --listen-requester\n");
                return 2;
            }
            have_req_port = 1;
        } else if (!strcmp(argv[i], "--bind-requester") && i + 1 < argc) {
            bind_requester = argv[++i];
        } else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
            const char *m = argv[++i];
            if (!strcmp(m, "E")) {
                mode = TDEC_MODE_E;
            } else if (!strcmp(m, "A")) {
                mode = TDEC_MODE_A;
            } else {
                fprintf(stderr, "airlockd: invalid --mode (E or A)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--prep-batch") && i + 1 < argc) {
            if (parse_u64(argv[++i], &prep_batch_u64) != 0) {
                fprintf(stderr, "airlockd: invalid --prep-batch\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--refill-at") && i + 1 < argc) {
            if (parse_u64(argv[++i], &refill_at_u64) != 0) {
                fprintf(stderr, "airlockd: invalid --refill-at\n");
                return 2;
            }
            have_refill_at = 1;
        } else if (!strcmp(argv[i], "--key") && i + 1 < argc) {
            key_arg = argv[++i];
        } else if (!strcmp(argv[i], "--ek-out") && i + 1 < argc) {
            ek_out = argv[++i];
        } else if (!strcmp(argv[i], "--instances") && i + 1 < argc) {
            if (parse_u64(argv[++i], &instances) != 0 || instances == 0U) {
                fprintf(stderr, "airlockd: invalid --instances\n");
                return 2;
            }
            have_instances = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (!have_party || !peer_ipv4 || !*peer_ipv4 || !have_port ||
        !have_ps || !have_slots || !circuit_dir || !store_dir ||
        !counter_dir || !have_req_port) {
        usage(argv[0]);
        return 2;
    }

    size_t slots = (size_t)slots_u64;
    size_t refill_at;
    if (have_refill_at) {
        if (refill_at_u64 > slots_u64) {
            fprintf(stderr, "airlockd: --refill-at must be <= --slots\n");
            return 2;
        }
        refill_at = (size_t)refill_at_u64;
    } else {
        refill_at = (slots >= 2U) ? (slots / 2U) : 1U;
    }

    install_signals();

    char default_key_path[512];
    const char *key_path = key_arg;
    if (!key_path) {
        int n = snprintf(default_key_path, sizeof(default_key_path),
                         "%s/party_%u.key", store_dir, party);
        if (n <= 0 || (size_t)n >= sizeof(default_key_path)) {
            fprintf(stderr, "airlockd: store-dir path too long\n");
            return 1;
        }
        key_path = default_key_path;
    }

    tdec_file_counter_t *fc = NULL;
    tdec_store_t *store = NULL;
    tdec_store_replay_info_t replay;
    memset(&replay, 0, sizeof(replay));
    if (tdec_real_store_open_party(store_dir, counter_dir, party, &fc,
                                   &store, &replay) != 0) {
        fprintf(stderr,
                "airlockd: failed to open durable store/counter\n");
        return 1;
    }

    tdec_online_circuits_t circs;
    tdec_party_exec_ctx_t exec_online;
    int circs_loaded = 0, exec_init = 0;
    tdec_party_key_t base_key;
    memset(&base_key, 0, sizeof(base_key));
    int req_listen_fd = -1;
    int exit_rc = 1;
    pipeline_t pipe;
    int pipe_init = 0, thread_started = 0;
    pthread_t offline_th;

    if (tdec_online_circuits_load_mode(
            &circs, ps, circuit_dir, TDEC_REQUESTER_EXTERNAL, mode) != 0) {
        fprintf(stderr, "airlockd: failed to load circuits from %s\n",
                circuit_dir);
        goto cleanup;
    }
    circs_loaded = 1;

    if (tdec_party_exec_ctx_init(&exec_online, &circs, party) != 0) {
        fprintf(stderr, "airlockd: failed to init execution context\n");
        goto cleanup;
    }
    exec_init = 1;

    if (access(key_path, F_OK) == 0) {
        if (tdec_real_key_load_mode(key_path, ps, party, mode,
                                    &base_key) != 0) {
            fprintf(stderr, "airlockd: failed to load key file %s\n",
                    key_path);
            goto cleanup;
        }
    } else {
        tdec_keygen_log_t kg_log;
        tdec_keygen_guard_t kg_guard;
        tdec_real_options_t ko;
        tdec_real_stats_t kg_st;
        if (tdec_real_keygen_guard_init(&kg_log, &kg_guard, counter_dir,
                                        party,
                                        KEYGEN_ATTEMPT_LIMIT) != 0) {
            fprintf(stderr,
                    "airlockd: failed to init keygen attempt guard\n");
            goto cleanup;
        }
        memset(&ko, 0, sizeof(ko));
        ko.party = party;
        ko.mode = mode;
        ko.peer_ipv4 = peer_ipv4;
        ko.port = (unsigned)port_u64;
        ko.workers = (unsigned)workers_u64;
        /* One key identifier per parameter set; the attempt number is
         * added to the session identifier by the key generation. */
        ko.inst_id = (UINT64_C(0x6b6579) << 16) + (uint64_t)ps;
        ko.backend = GC_AUTO;
        ko.circuit_dir = circuit_dir;
        ko.prep_batch = (size_t)prep_batch_u64;
        ko.keygen_guard = &kg_guard;

        int kg_rc = tdec_real_keygen(&ko, ps, &base_key, &kg_st);
        printf(
            "{\"event\":\"keygen\",\"party\":%u,\"paramset\":%d,"
            "\"mode\":\"%s\",\"ok\":%s,\"fail_stage\":%d,\"bytes\":%llu,"
            "\"seconds\":%.3f}\n",
            party, (int)ps, mode == TDEC_MODE_A ? "A" : "E",
            kg_rc == 0 ? "true" : "false", kg_st.fail_stage,
            (unsigned long long)(kg_st.total.sent + kg_st.total.received),
            kg_st.total.seconds);
        fflush(stdout);
        if (kg_rc != 0) {
            fprintf(stderr,
                    kg_st.fail_stage == TDEC_REAL_STAGE_MODE
                        ? "airlockd: peer mode mismatch during KeyGen\n"
                        : "airlockd: dealer-free KeyGen failed\n");
            goto cleanup;
        }
        if (tdec_real_key_save(key_path, &base_key) != 0) {
            fprintf(stderr, "airlockd: failed to save key to %s\n",
                    key_path);
            goto cleanup;
        }
    }

    if (ek_out &&
        tdec_real_ek_save(ek_out, base_key.ek, base_key.ek_bytes) != 0) {
        fprintf(stderr, "airlockd: failed to write public key to %s\n",
                ek_out);
        goto cleanup;
    }

    memset(&pipe, 0, sizeof(pipe));
    pipe.party = party;
    pipe.peer_ipv4 = peer_ipv4;
    pipe.base_port = (unsigned)port_u64;
    pipe.ps = ps;
    pipe.slots = slots;
    pipe.workers = (unsigned)workers_u64;
    pipe.prep_batch = (size_t)prep_batch_u64;
    pipe.circuit_dir = circuit_dir;
    pipe.circs = &circs;
    pipe.base_key = &base_key;
    pipe.store = store;
    pipe.have_instances = have_instances;
    pipe.max_instances = instances;
    if (pipeline_init(&pipe) != 0) {
        fprintf(stderr, "airlockd: failed to initialize offline queue\n");
        goto cleanup;
    }
    pipe_init = 1;

    if (pthread_create(&offline_th, NULL, offline_worker_thread, &pipe) !=
        0) {
        fprintf(stderr, "airlockd: failed to spawn offline thread\n");
        goto cleanup;
    }
    thread_started = 1;

    /* Trigger initial instance on port bank 0. */
    pipeline_trigger(&pipe, 0U);

    exit_rc = 0;
    for (uint64_t served = 0;
         !g_stop && (!have_instances || served < instances);) {
        prepared_inst_t *cur = pipeline_take(&pipe);
        if (!cur) {
            if (pipe.offline_fatal)
                exit_rc = 1;
            break;
        }
        served++;

        /* Open requester listener once the first instance is ready. */
        if (req_listen_fd < 0) {
            if (tdec_net_tcp_listen(bind_requester, (uint16_t)req_port_u64,
                                    &req_listen_fd, NULL) != 0) {
                fprintf(stderr, "airlockd: failed to listen on %s:%u\n",
                        bind_requester, (unsigned)req_port_u64);
                prepared_inst_free(cur, 1);
                exit_rc = 1;
                g_stop = 1;
                break;
            }
        }

        unsigned next_bank = cur->bank ^ 1U;
        if (cur->slots <= refill_at)
            pipeline_trigger(&pipe, next_bank);

        for (size_t j = 0; j < cur->slots && !g_stop;) {
            struct pollfd pfd;
            pfd.fd = req_listen_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, 200);
            if (prc < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (prc == 0)
                continue;

            tdec_net_t req_net;
            if (tdec_net_tcp_accept(&req_net, req_listen_fd,
                                    (uint8_t)party) != 0)
                continue;

            uint64_t q_t0 = tdec_net_now_ns();
            tdec_req_query_t q;
            if (tdec_deploy_recv_f0(&req_net, ps, party, &q) != 0) {
                tdec_net_close(&req_net);
                continue;
            }

            tdec_online_stats_t ost;
            memset(&ost, 0, sizeof(ost));
            tdec_net_reset_stats(&cur->s2s);
            int qrc = -1;
            if (party == 0U) {
                tdec_p0_to_r_t m0;
                qrc = tdec_online_p0_exec(&circs, &exec_online, &cur->key,
                                          &cur->s0[j], &q, &cur->s2s, NULL,
                                          &m0, &ost);
                if (qrc == 0 &&
                    tdec_deploy_send_p0_out(&req_net, &m0) != 0)
                    qrc = -1;
            } else {
                tdec_p1_to_r_t m1;
                qrc = tdec_online_p1_exec(&circs, &exec_online, &cur->key,
                                          &cur->s1[j], &q, &cur->s2s,
                                          &req_net, NULL, &m1, &ost);
            }
            double server_ms = (double)(tdec_net_now_ns() - q_t0) / 1e6;
            uint64_t bytes_to_peer = cur->s2s.total_bytes_sent;
            uint64_t s2s_bytes =
                cur->s2s.total_bytes_sent + cur->s2s.total_bytes_recv;
            tdec_net_close(&req_net);

            printf(
                "{\"event\":\"query\",\"party\":%u,\"inst_id\":%llu,"
                "\"qid\":%llu,\"slot\":%zu,\"ok\":%s,"
                "\"server_ms\":%.3f,\"bytes_to_peer\":%llu,"
                "\"s2s_bytes\":%llu}\n",
                party, (unsigned long long)cur->inst_id,
                (unsigned long long)q.qid, j, qrc == 0 ? "true" : "false",
                server_ms, (unsigned long long)bytes_to_peer,
                (unsigned long long)s2s_bytes);
            fflush(stdout);

            if (qrc != 0) {
                if (!tdec_store_is_instance_refused(store, cur->inst_id))
                    (void)tdec_store_abort_instance(store, cur->inst_id);
                break;
            }
            j++;

            size_t remaining = cur->slots - j;
            if (remaining > 0U && remaining <= refill_at)
                pipeline_trigger(&pipe, next_bank);
        }

        /* Release cur's s2s socket and port bank before moving on. */
        prepared_inst_free(cur, 1);

        if (!g_stop && (!have_instances || served < instances))
            pipeline_trigger(&pipe, next_bank);
    }

cleanup:
    if (req_listen_fd >= 0) {
        close(req_listen_fd);
        req_listen_fd = -1;
    }
    if (thread_started) {
        prepared_inst_t *leftover = NULL;
        int busy = 0;
        pthread_mutex_lock(&pipe.mu);
        pipe.stop = 1;
        leftover = pipe.ready;
        pipe.ready = NULL;
        busy = pipe.offline_busy;
        pthread_cond_broadcast(&pipe.work_cond);
        pthread_cond_broadcast(&pipe.ready_cond);
        pthread_mutex_unlock(&pipe.mu);
        prepared_inst_free(leftover, 1);
        fflush(NULL);
        if (busy) {
            /* Offline thread is inside blocking peer I/O; exit immediately
             * now that stdout is flushed and completed queries are synced.
             */
            _exit(exit_rc);
        }
        pthread_join(offline_th, NULL);
    }
    if (pipe_init)
        pipeline_destroy(&pipe);
    OPENSSL_cleanse(&base_key, sizeof(base_key));
    tdec_store_close(store);
    tdec_file_counter_close(fc);
    if (exec_init)
        tdec_party_exec_ctx_free(&exec_online);
    if (circs_loaded)
        tdec_online_circuits_free(&circs);
    return exit_rc;
}
