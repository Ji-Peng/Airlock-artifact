/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Real-mode store integration check: verifies that tdec_real_offline
 * refuses an instance at or below the external monotonic counter HWM at
 * TDEC_REAL_STAGE_STORE before starting preprocessing or network I/O, and
 * refuses mismatched store party IDs.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gc.h"
#include "lattice.h"
#include "online.h"
#include "real.h"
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
            exit(1);                                                \
        }                                                           \
    } while (0)

static uint64_t rng_state = UINT64_C(0x13198a2e03707344);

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

int main(int argc, char **argv)
{
    const char *circuit_dir = NULL;
    const char *base = getenv("TMPDIR");
    char root[256], log_dir[300], ctr_dir[300], p[360];
    tdec_online_circuits_t circs;
    tdec_party_exec_ctx_t exec0;
    tdec_party_key_t k0, k1;
    tdec_slot_p0_t slot0;
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t sopt;
    tdec_real_options_t ro;
    tdec_real_stats_t st;
    uint8_t ek[MLKEM512_PUBLICKEYBYTES];
    uint8_t dk[MLKEM512_SECRETKEYBYTES];

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--circuit-dir") && i + 1 < argc) {
            circuit_dir = argv[++i];
        } else {
            fprintf(stderr, "usage: %s --circuit-dir DIR\n", argv[0]);
            return 2;
        }
    }
    if (!circuit_dir) {
        return 2;
    }

    if (!base || !*base) {
        base = "/tmp";
    }
    snprintf(root, sizeof(root), "%s/tdec_store_real_XXXXXX", base);
    CHECK(mkdtemp(root) != NULL);
    snprintf(log_dir, sizeof(log_dir), "%s/log", root);
    snprintf(ctr_dir, sizeof(ctr_dir), "%s/ctr", root);
    CHECK(mkdir(log_dir, 0700) == 0);
    CHECK(mkdir(ctr_dir, 0700) == 0);

    /* Advance HWM to instance 5, close, and reopen (startup_hwm == 5). */
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    memset(&sopt, 0, sizeof(sopt));
    sopt.party = 0U;
    sopt.log_dir = log_dir;
    sopt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &sopt, NULL) == TDEC_STORE_OK);
    CHECK(tdec_store_begin_instance(s, 5U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 5U, 2U) == TDEC_STORE_OK);
    tdec_store_close(s);
    tdec_file_counter_close(fc);

    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    sopt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &sopt, NULL) == TDEC_STORE_OK);

    CHECK(tdec_online_circuits_load(&circs, LAT_MLKEM_512, circuit_dir) ==
          0);
    CHECK(tdec_party_exec_ctx_init(&exec0, &circs, 0U) == 0);
    CHECK(mlkem512_keypair(ek, dk) == 0);
    CHECK(tdec_dealer_split_key(LAT_MLKEM_512, ek, dk, 0xabcdef01ULL, &k0,
                                &k1) == 0);

    /* Replay of inst_id 5 (<= HWM) fails at TDEC_REAL_STAGE_STORE. */
    memset(&ro, 0, sizeof(ro));
    ro.party = 0U;
    ro.peer_ipv4 = "127.0.0.1";
    ro.port = 1;
    ro.workers = 1;
    ro.slots = 1;
    ro.inst_id = 5U;
    ro.backend = GC_AUTO;
    ro.circuit_dir = circuit_dir;
    ro.store = s;
    CHECK(tdec_real_offline(&ro, &circs, &exec0, &k0, &slot0, &st) != 0);
    CHECK(st.fail_stage == TDEC_REAL_STAGE_STORE);

    /* Mismatched party on store fails at TDEC_REAL_STAGE_STORE. */
    ro.party = 1U;
    ro.inst_id = 6U;
    CHECK(tdec_real_offline(&ro, &circs, &exec0, &k1, &slot0, &st) != 0);
    CHECK(st.fail_stage == TDEC_REAL_STAGE_STORE);

    tdec_party_exec_ctx_free(&exec0);
    tdec_online_circuits_free(&circs);
    tdec_store_close(s);
    tdec_file_counter_close(fc);

    snprintf(p, sizeof(p), "%s/party_0.log", log_dir);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/party_0.hwm", ctr_dir);
    (void)unlink(p);
    (void)rmdir(log_dir);
    (void)rmdir(ctr_dir);
    (void)rmdir(root);

    printf(
        "  PASS [tdec_real_offline rejects inst <= HWM and party "
        "mismatch]\n");
    return 0;
}
