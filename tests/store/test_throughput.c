/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Throughput microbenchmark and CTest for durable consume records with
 * fdatasync, plus batched offline record flush throughput.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "store.h"

#define CHECK(cond)                                                 \
    do {                                                            \
        if (!(cond)) {                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                    #cond);                                         \
            exit(1);                                                \
        }                                                           \
    } while (0)

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv)
{
    uint32_t records = 200U;
    const char *base = getenv("TMPDIR");
    char root[256], log_dir[300], ctr_dir[300], p[360];
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t opt;
    uint64_t *lat_ns;
    uint64_t t0, t1, off_ns, on_ns;
    uint64_t fs_before, fs_after;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--records") && i + 1 < argc) {
            records = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "usage: %s [--records N]\n", argv[0]);
            return 2;
        }
    }
    if (records == 0U) {
        return 2;
    }

    if (!base || !*base) {
        base = "/tmp";
    }
    snprintf(root, sizeof(root), "%s/tdec_store_tput_XXXXXX", base);
    CHECK(mkdtemp(root) != NULL);
    snprintf(log_dir, sizeof(log_dir), "%s/log", root);
    snprintf(ctr_dir, sizeof(ctr_dir), "%s/ctr", root);
    CHECK(mkdir(log_dir, 0700) == 0);
    CHECK(mkdir(ctr_dir, 0700) == 0);

    lat_ns = calloc(records, sizeof(*lat_ns));
    CHECK(lat_ns != NULL);

    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    memset(&opt, 0, sizeof(opt));
    opt.party = 0U;
    opt.log_dir = log_dir;
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_OK);

    /* Measure batched offline flush of `records` slots in one fdatasync.
     */
    t0 = now_ns();
    fs_before = tdec_store_fsync_count(s);
    CHECK(tdec_store_begin_instance(s, 1U, records) == TDEC_STORE_OK);
    for (uint32_t j = 0U; j < records; j++) {
        CHECK(tdec_store_record_offline_slot(s, 1U, j) == TDEC_STORE_OK);
    }
    CHECK(tdec_store_finish_offline(s, 1U, records) == TDEC_STORE_OK);
    t1 = now_ns();
    fs_after = tdec_store_fsync_count(s);
    CHECK(fs_after == fs_before + 1U);
    off_ns = t1 - t0;

    /* Measure per-slot online consume + fdatasync throughput. */
    t0 = now_ns();
    for (uint32_t j = 0U; j < records; j++) {
        uint64_t a = now_ns();
        CHECK(tdec_store_consume_slot(s, 1U, j) == TDEC_STORE_OK);
        lat_ns[j] = now_ns() - a;
    }
    t1 = now_ns();
    on_ns = t1 - t0;
    CHECK(tdec_store_fsync_count(s) == fs_after + records);

    qsort(lat_ns, records, sizeof(*lat_ns), cmp_u64);
    {
        double on_sec = (double)on_ns / 1e9;
        double rec_per_s = (double)records / on_sec;
        double med_ms = (double)lat_ns[records / 2U] / 1e6;
        double p95_ms = (double)lat_ns[(records * 95U) / 100U] / 1e6;
        double mean_ms = ((double)on_ns / (double)records) / 1e6;
        double off_ms = (double)off_ns / 1e6;
        printf(
            "{\"records\": %u, \"consume_records_per_s\": %.1f, "
            "\"consume_mean_ms\": %.3f, \"consume_median_ms\": %.3f, "
            "\"consume_p95_ms\": %.3f, \"offline_batch_ms\": %.3f, "
            "\"offline_fsyncs\": 1}\n",
            records, rec_per_s, mean_ms, med_ms, p95_ms, off_ms);
    }

    tdec_store_close(s);
    tdec_file_counter_close(fc);
    free(lat_ns);

    snprintf(p, sizeof(p), "%s/party_0.log", log_dir);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/party_0.hwm", ctr_dir);
    (void)unlink(p);
    (void)rmdir(log_dir);
    (void)rmdir(ctr_dir);
    (void)rmdir(root);
    return 0;
}
