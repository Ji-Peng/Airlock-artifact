/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Unit and fault-injection tests for src/store:
 *   1. Batched offline fdatasync and startup replay.
 *   2. Duplicate slot refusal, slot bounds, instance abort, HWM refusal.
 *   3. Snapshot-restore of the log file alone (cross-instance, deleted
 * log, and intra-instance before consume) detected via the separate-dir
 *      file-based monotonic counter.
 *   4. Torn last record tolerance (partial tail bytes and corrupted final
 *      record) versus mid-log and header corruption rejection.
 *   5. Peer-acknowledged monotonic counter stub (default mock and custom
 *      callback).
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

static void make_temp_root(char *buf, size_t cap)
{
    const char *base = getenv("TMPDIR");
    if (!base || !*base) {
        base = "/tmp";
    }
    snprintf(buf, cap, "%s/tdec_store_unit_XXXXXX", base);
    CHECK(mkdtemp(buf) != NULL);
}

static void copy_file(const char *src, const char *dst)
{
    int sfd = open(src, O_RDONLY);
    int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    uint8_t buf[4096];
    ssize_t n;
    CHECK(sfd >= 0 && dfd >= 0);
    while ((n = read(sfd, buf, sizeof(buf))) > 0) {
        ssize_t w = write(dfd, buf, (size_t)n);
        CHECK(w == n);
    }
    CHECK(n == 0);
    CHECK(fdatasync(dfd) == 0);
    close(sfd);
    close(dfd);
}

static void cleanup_tree(const char *root)
{
    char p[512];
    const char *files[] = {"log/party_0.log",     "log/party_1.log",
                           "log/party_0.log.bak", "ctr/party_0.hwm",
                           "ctr/party_0.hwm.tmp", "ctr/party_1.hwm",
                           "ctr/party_1.hwm.tmp"};
    for (size_t i = 0U; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", root, files[i]);
        (void)unlink(p);
    }
    snprintf(p, sizeof(p), "%s/log", root);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/ctr", root);
    (void)rmdir(p);
    (void)rmdir(root);
}

static void test_batched_offline_and_consume(void)
{
    char root[256], log_dir[300], ctr_dir[300];
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t opt;
    tdec_store_replay_info_t info;
    uint8_t ctx[32];
    uint64_t fs0, fs1, fs2;

    make_temp_root(root, sizeof(root));
    snprintf(log_dir, sizeof(log_dir), "%s/log", root);
    snprintf(ctr_dir, sizeof(ctr_dir), "%s/ctr", root);
    CHECK(mkdir(log_dir, 0700) == 0);
    CHECK(mkdir(ctr_dir, 0700) == 0);

    /* Separate-dir check rejects identical directories. */
    CHECK(tdec_store_check_separate_dirs(log_dir, log_dir) != 0);
    CHECK(tdec_store_check_separate_dirs(log_dir, ctr_dir) == 0);

    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    memset(&opt, 0, sizeof(opt));
    opt.party = 0U;
    opt.log_dir = log_dir;
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);
    CHECK(info.counter_hwm == 0U && info.log_max_inst == 0U);
    CHECK(tdec_store_hwm(s) == 0U);

    /* Begin instance 10 with 16 slots; no log fdatasync until barrier. */
    fs0 = tdec_store_fsync_count(s);
    CHECK(tdec_store_begin_instance(s, 10U, 16U) == TDEC_STORE_OK);
    CHECK(tdec_store_fsync_count(s) == fs0);

    /* Offline arith checkpoint flushes INST_OPEN + OFFLINE_ARITH in 1
     * sync. */
    memset(ctx, 0x5a, sizeof(ctx));
    CHECK(tdec_store_record_offline_arith(s, 10U, ctx) == TDEC_STORE_OK);
    CHECK(tdec_store_record_offline_arith(s, 10U, ctx) ==
          TDEC_STORE_ERR_REUSED);
    fs1 = tdec_store_fsync_count(s);
    CHECK(fs1 == fs0 + 1U);

    /* Buffer 16 offline slot records + INST_READY: exactly 1 batched sync.
     */
    for (uint32_t j = 0U; j < 16U; j++) {
        CHECK(tdec_store_record_offline_slot(s, 10U, j) == TDEC_STORE_OK);
    }
    CHECK(tdec_store_fsync_count(s) == fs1);
    CHECK(tdec_store_finish_offline(s, 10U, 16U) == TDEC_STORE_OK);
    fs2 = tdec_store_fsync_count(s);
    CHECK(fs2 == fs1 + 1U);

    /* Online consume: 1 fdatasync per slot; duplicates and OOB refused. */
    CHECK(tdec_store_consume_slot(s, 10U, 0U) == TDEC_STORE_OK);
    CHECK(tdec_store_fsync_count(s) == fs2 + 1U);
    CHECK(tdec_store_consume_slot(s, 10U, 0U) == TDEC_STORE_ERR_REUSED);
    CHECK(tdec_store_consume_slot(s, 10U, 16U) ==
          TDEC_STORE_ERR_SLOT_RANGE);
    CHECK(tdec_store_consume_slot(s, 10U, 5U) == TDEC_STORE_OK);
    CHECK(tdec_store_fsync_count(s) == fs2 + 2U);

    /* Instance abort blocks remaining slots of instance 10. */
    CHECK(tdec_store_abort_instance(s, 10U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 10U, 1U) == TDEC_STORE_ERR_ABORTED);
    CHECK(tdec_store_is_instance_refused(s, 10U) == 1);

    tdec_store_close(s);
    tdec_file_counter_close(fc);

    /* Reopen: replays 19 offline + 2 consume + 1 abort = 22 records. */
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);
    CHECK(info.counter_hwm == 10U);
    CHECK(info.log_max_inst == 10U);
    CHECK(info.replayed_records == 22U);
    CHECK(info.consumed_slots == 2U);
    CHECK(info.torn_tail_bytes == 0U);
    CHECK(tdec_store_startup_hwm(s) == 10U);

    /* Every instance and slot at or below startup_hwm is refused. */
    CHECK(tdec_store_begin_instance(s, 10U, 4U) ==
          TDEC_STORE_ERR_BELOW_HWM);
    CHECK(tdec_store_begin_instance(s, 9U, 4U) ==
          TDEC_STORE_ERR_BELOW_HWM);
    CHECK(tdec_store_consume_slot(s, 10U, 0U) == TDEC_STORE_ERR_REUSED);
    CHECK(tdec_store_consume_slot(s, 10U, 2U) == TDEC_STORE_ERR_BELOW_HWM);
    CHECK(tdec_store_is_slot_consumed(s, 10U, 0U) == 1);
    CHECK(tdec_store_is_slot_consumed(s, 10U, 2U) == 1);

    /* Fresh instance > 10 is accepted. */
    CHECK(tdec_store_begin_instance(s, 11U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 11U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 11U, 0U) == TDEC_STORE_OK);

    tdec_store_close(s);
    tdec_file_counter_close(fc);
    cleanup_tree(root);
    printf("  PASS [batched offline, consume, replay, HWM refusal]\n");
}

static void test_snapshot_restore(void)
{
    char root[256], log_dir[300], ctr_dir[300], log_path[360],
        bak_path[360];
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t opt;
    tdec_store_replay_info_t info;

    make_temp_root(root, sizeof(root));
    snprintf(log_dir, sizeof(log_dir), "%s/log", root);
    snprintf(ctr_dir, sizeof(ctr_dir), "%s/ctr", root);
    snprintf(log_path, sizeof(log_path), "%s/party_0.log", log_dir);
    snprintf(bak_path, sizeof(bak_path), "%s/party_0.log.bak", log_dir);
    CHECK(mkdir(log_dir, 0700) == 0);
    CHECK(mkdir(ctr_dir, 0700) == 0);

    /* Run instance 1 and take a snapshot of the log file alone. */
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    memset(&opt, 0, sizeof(opt));
    opt.party = 0U;
    opt.log_dir = log_dir;
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_OK);
    CHECK(tdec_store_begin_instance(s, 1U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 1U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 1U, 0U) == TDEC_STORE_OK);
    tdec_store_close(s);
    tdec_file_counter_close(fc);

    copy_file(log_path, bak_path);

    /* Advance to instance 2 (counter moves to 2). */
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_OK);
    CHECK(tdec_store_begin_instance(s, 2U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 2U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 2U, 0U) == TDEC_STORE_OK);
    tdec_store_close(s);
    tdec_file_counter_close(fc);

    /* Subcase A: restore older log from instance 1 while counter is 2. */
    copy_file(bak_path, log_path);
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_ERR_ROLLBACK);
    CHECK(s == NULL);
    CHECK(info.counter_hwm == 2U && info.log_max_inst == 1U);
    tdec_file_counter_close(fc);

    /* Subcase B: delete log file completely while counter is 2. */
    CHECK(unlink(log_path) == 0);
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_ERR_ROLLBACK);
    CHECK(s == NULL);
    CHECK(info.counter_hwm == 2U && info.log_max_inst == 0U);
    tdec_file_counter_close(fc);

    /* Subcase C: intra-instance snapshot (before slot consume) on a fresh
     * store: after copying back the pre-consume log, restart refuses both
     * the slot and the instance via startup_hwm from the counter. */
    cleanup_tree(root);
    make_temp_root(root, sizeof(root));
    snprintf(log_dir, sizeof(log_dir), "%s/log", root);
    snprintf(ctr_dir, sizeof(ctr_dir), "%s/ctr", root);
    snprintf(log_path, sizeof(log_path), "%s/party_0.log", log_dir);
    snprintf(bak_path, sizeof(bak_path), "%s/party_0.log.bak", log_dir);
    CHECK(mkdir(log_dir, 0700) == 0);
    CHECK(mkdir(ctr_dir, 0700) == 0);

    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    opt.log_dir = log_dir;
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_OK);
    CHECK(tdec_store_begin_instance(s, 3U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 3U, 2U) == TDEC_STORE_OK);
    /* Snapshot AFTER offline ready and BEFORE slot 0 is consumed. */
    copy_file(log_path, bak_path);
    CHECK(tdec_store_consume_slot(s, 3U, 0U) == TDEC_STORE_OK);
    tdec_store_close(s);
    tdec_file_counter_close(fc);

    /* Restore pre-consume log alone; counter still holds 3. */
    copy_file(bak_path, log_path);
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);
    CHECK(info.counter_hwm == 3U && info.consumed_slots == 0U);
    /* Slot (3, 0) and instance 3 are unconditionally refused via HWM. */
    CHECK(tdec_store_consume_slot(s, 3U, 0U) == TDEC_STORE_ERR_BELOW_HWM);
    CHECK(tdec_store_begin_instance(s, 3U, 2U) ==
          TDEC_STORE_ERR_BELOW_HWM);
    CHECK(tdec_store_begin_instance(s, 4U, 2U) == TDEC_STORE_OK);

    tdec_store_close(s);
    tdec_file_counter_close(fc);
    cleanup_tree(root);
    printf("  PASS [snapshot-restore detected via external counter]\n");
}

static void test_torn_last_record(void)
{
    char root[256], log_dir[300], ctr_dir[300], log_path[360];
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t opt;
    tdec_store_replay_info_t info;
    struct stat st;
    off_t good_size;

    make_temp_root(root, sizeof(root));
    snprintf(log_dir, sizeof(log_dir), "%s/log", root);
    snprintf(ctr_dir, sizeof(ctr_dir), "%s/ctr", root);
    snprintf(log_path, sizeof(log_path), "%s/party_1.log", log_dir);
    CHECK(mkdir(log_dir, 0700) == 0);
    CHECK(mkdir(ctr_dir, 0700) == 0);

    CHECK(tdec_file_counter_open(&fc, ctr_dir, 1U) == 0);
    memset(&opt, 0, sizeof(opt));
    opt.party = 1U;
    opt.log_dir = log_dir;
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_OK);
    CHECK(tdec_store_begin_instance(s, 1U, 4U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 1U, 4U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 1U, 0U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 1U, 1U) == TDEC_STORE_OK);
    tdec_store_close(s);
    tdec_file_counter_close(fc);

    CHECK(stat(log_path, &st) == 0);
    good_size = st.st_size;

    /* Subcase A: partial trailing record (1, 17, 47 bytes). */
    const size_t lens[] = {1U, 17U, 47U};
    for (size_t i = 0U; i < sizeof(lens) / sizeof(lens[0]); i++) {
        uint8_t junk[48];
        memset(junk, 0xaa, sizeof(junk));
        int fd = open(log_path, O_WRONLY | O_APPEND);
        CHECK(fd >= 0);
        CHECK(write(fd, junk, lens[i]) == (ssize_t)lens[i]);
        close(fd);

        CHECK(tdec_file_counter_open(&fc, ctr_dir, 1U) == 0);
        opt.counter = tdec_file_counter_iface(fc);
        CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);
        CHECK(info.torn_tail_bytes == lens[i]);
        CHECK(info.replayed_records == 4U);
        CHECK(info.consumed_slots == 2U);
        CHECK(tdec_store_is_slot_consumed(s, 1U, 0U) == 1);
        CHECK(tdec_store_is_slot_consumed(s, 1U, 1U) == 1);
        CHECK(stat(log_path, &st) == 0 && st.st_size == good_size);
        tdec_store_close(s);
        tdec_file_counter_close(fc);
    }

    /* Subcase B: full 48-byte corrupted final record is tolerated and
     * truncated, preserving prior records and allowing new appends. */
    {
        uint8_t bad_rec[TDEC_STORE_RECORD_BYTES];
        memset(bad_rec, 0x33, sizeof(bad_rec));
        int fd = open(log_path, O_WRONLY | O_APPEND);
        CHECK(fd >= 0);
        CHECK(write(fd, bad_rec, sizeof(bad_rec)) ==
              (ssize_t)sizeof(bad_rec));
        close(fd);

        CHECK(tdec_file_counter_open(&fc, ctr_dir, 1U) == 0);
        opt.counter = tdec_file_counter_iface(fc);
        CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);
        CHECK(info.torn_tail_bytes == TDEC_STORE_RECORD_BYTES);
        CHECK(info.replayed_records == 4U);
        CHECK(stat(log_path, &st) == 0 && st.st_size == good_size);

        /* Appending a new instance after repair succeeds cleanly. */
        CHECK(tdec_store_begin_instance(s, 2U, 2U) == TDEC_STORE_OK);
        CHECK(tdec_store_finish_offline(s, 2U, 2U) == TDEC_STORE_OK);
        CHECK(tdec_store_consume_slot(s, 2U, 0U) == TDEC_STORE_OK);
        tdec_store_close(s);
        tdec_file_counter_close(fc);
    }

    /* Subcase C: mid-log corruption (non-final record) is rejected. */
    {
        int fd = open(log_path, O_RDWR);
        uint8_t b = 0;
        CHECK(fd >= 0);
        CHECK(lseek(fd, (off_t)(TDEC_STORE_HEADER_BYTES + 20U),
                    SEEK_SET) >= 0);
        CHECK(read(fd, &b, 1U) == 1);
        b ^= 0xffU;
        CHECK(lseek(fd, (off_t)(TDEC_STORE_HEADER_BYTES + 20U),
                    SEEK_SET) >= 0);
        CHECK(write(fd, &b, 1U) == 1);
        close(fd);

        CHECK(tdec_file_counter_open(&fc, ctr_dir, 1U) == 0);
        opt.counter = tdec_file_counter_iface(fc);
        CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_ERR_CORRUPT);
        CHECK(s == NULL);
        tdec_file_counter_close(fc);
    }

    /* Subcase D: corrupted header is rejected. */
    {
        int fd = open(log_path, O_RDWR);
        uint8_t b = 0x00U;
        CHECK(fd >= 0);
        CHECK(lseek(fd, 0, SEEK_SET) == 0);
        CHECK(write(fd, &b, 1U) == 1);
        close(fd);

        CHECK(tdec_file_counter_open(&fc, ctr_dir, 1U) == 0);
        opt.counter = tdec_file_counter_iface(fc);
        CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_ERR_CORRUPT);
        CHECK(s == NULL);
        tdec_file_counter_close(fc);
    }

    cleanup_tree(root);
    printf(
        "  PASS [torn last record tolerated; mid-log/header rejected]\n");
}

typedef struct {
    uint64_t peer_hwm;
    int reject_next;
} mock_remote_peer_t;

static int custom_peer_ack(void *ctx, unsigned party,
                           uint64_t requested_hwm, uint64_t *acked_hwm)
{
    mock_remote_peer_t *p = (mock_remote_peer_t *)ctx;
    (void)party;
    if (requested_hwm == 0U) {
        *acked_hwm = p->peer_hwm;
        return 0;
    }
    if (p->reject_next || requested_hwm <= p->peer_hwm) {
        return -1;
    }
    p->peer_hwm = requested_hwm;
    *acked_hwm = p->peer_hwm;
    return 0;
}

static void test_peer_counter_stub(void)
{
    char root[256], log_dir[300], log_path[360], bak_path[360];
    tdec_peer_counter_t *pc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t opt;
    mock_remote_peer_t remote;

    make_temp_root(root, sizeof(root));
    snprintf(log_dir, sizeof(log_dir), "%s/log", root);
    snprintf(log_path, sizeof(log_path), "%s/party_0.log", log_dir);
    snprintf(bak_path, sizeof(bak_path), "%s/party_0.log.bak", log_dir);
    CHECK(mkdir(log_dir, 0700) == 0);

    /* Custom peer callback: simulates honest peer maintaining HWM. */
    memset(&remote, 0, sizeof(remote));
    CHECK(tdec_peer_counter_init(&pc, 0U, custom_peer_ack, &remote) == 0);
    memset(&opt, 0, sizeof(opt));
    opt.party = 0U;
    opt.log_dir = log_dir;
    opt.counter = tdec_peer_counter_iface(pc);

    CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_OK);
    CHECK(tdec_store_begin_instance(s, 5U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_peer_counter_acked(pc) == 5U);
    CHECK(tdec_store_finish_offline(s, 5U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 5U, 0U) == TDEC_STORE_OK);

    /* Peer rejection prevents starting instance 6. */
    remote.reject_next = 1;
    CHECK(tdec_store_begin_instance(s, 6U, 2U) == TDEC_STORE_ERR_IO);
    CHECK(tdec_store_hwm(s) == 5U);
    remote.reject_next = 0;

    tdec_store_close(s);
    copy_file(log_path, bak_path);

    /* Advance to instance 6 with peer ack. */
    CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_OK);
    CHECK(tdec_store_begin_instance(s, 6U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 6U, 2U) == TDEC_STORE_OK);
    tdec_store_close(s);
    tdec_peer_counter_destroy(pc);

    /* Restore log snapshot from instance 5 while remote peer holds 6. */
    copy_file(bak_path, log_path);
    CHECK(tdec_peer_counter_init(&pc, 0U, custom_peer_ack, &remote) == 0);
    opt.counter = tdec_peer_counter_iface(pc);
    CHECK(tdec_store_open(&s, &opt, NULL) == TDEC_STORE_ERR_ROLLBACK);
    CHECK(s == NULL);
    tdec_peer_counter_destroy(pc);

    /* Default built-in mock peer enforces strict monotonicity. */
    CHECK(tdec_peer_counter_init(&pc, 1U, NULL, NULL) == 0);
    {
        tdec_counter_t c = tdec_peer_counter_iface(pc);
        uint64_t v = 99U;
        CHECK(c.ops->read(c.ctx, &v) == 0 && v == 0U);
        CHECK(c.ops->advance(c.ctx, 3U) == 0);
        CHECK(c.ops->read(c.ctx, &v) == 0 && v == 3U);
        CHECK(c.ops->advance(c.ctx, 3U) != 0);
        CHECK(c.ops->advance(c.ctx, 2U) != 0);
        CHECK(c.ops->advance(c.ctx, 4U) == 0);
        CHECK(tdec_peer_counter_acked(pc) == 4U);
    }
    tdec_peer_counter_destroy(pc);

    cleanup_tree(root);
    printf("  PASS [peer-acknowledged counter stub]\n");
}

static void test_pipelined_instances(void)
{
    char root[256], log_dir[300], ctr_dir[300];
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *s = NULL;
    tdec_store_options_t opt;
    tdec_store_replay_info_t info;
    uint8_t ctx[32];

    make_temp_root(root, sizeof(root));
    snprintf(log_dir, sizeof(log_dir), "%s/log", root);
    snprintf(ctr_dir, sizeof(ctr_dir), "%s/ctr", root);
    CHECK(mkdir(log_dir, 0700) == 0);
    CHECK(mkdir(ctr_dir, 0700) == 0);

    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    memset(&opt, 0, sizeof(opt));
    opt.party = 0U;
    opt.log_dir = log_dir;
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);

    /* Instance 1 is unusable until finish_offline completes. */
    CHECK(tdec_store_begin_instance(s, 1U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_slot_usable(s, 1U, 0U) == TDEC_STORE_ERR_NO_INSTANCE);
    CHECK(tdec_store_consume_slot(s, 1U, 0U) ==
          TDEC_STORE_ERR_NO_INSTANCE);
    memset(ctx, 0x11, sizeof(ctx));
    CHECK(tdec_store_record_offline_arith(s, 1U, ctx) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 1U, 2U) == TDEC_STORE_OK);

    /* Consume slot 0 of instance 1, then start instance 2 offline. */
    CHECK(tdec_store_consume_slot(s, 1U, 0U) == TDEC_STORE_OK);
    CHECK(tdec_store_begin_instance(s, 2U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_slot_usable(s, 2U, 0U) == TDEC_STORE_ERR_NO_INSTANCE);

    /* Instance 1 slot 1 remains usable while instance 2 is preparing. */
    CHECK(tdec_store_slot_usable(s, 1U, 1U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 1U, 1U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 1U, 1U) == TDEC_STORE_ERR_REUSED);

    /* Finish instance 2 offline; now instance 2 becomes usable. */
    memset(ctx, 0x22, sizeof(ctx));
    CHECK(tdec_store_record_offline_arith(s, 2U, ctx) == TDEC_STORE_OK);
    CHECK(tdec_store_finish_offline(s, 2U, 2U) == TDEC_STORE_OK);
    CHECK(tdec_store_consume_slot(s, 2U, 0U) == TDEC_STORE_OK);

    tdec_store_close(s);
    tdec_file_counter_close(fc);

    /* Reopen and verify strict replay ordering and HWM = 2. */
    CHECK(tdec_file_counter_open(&fc, ctr_dir, 0U) == 0);
    opt.counter = tdec_file_counter_iface(fc);
    CHECK(tdec_store_open(&s, &opt, &info) == TDEC_STORE_OK);
    CHECK(info.counter_hwm == 2U && info.log_max_inst == 2U);
    CHECK(info.consumed_slots == 3U);
    CHECK(tdec_store_consume_slot(s, 2U, 1U) == TDEC_STORE_ERR_BELOW_HWM);
    tdec_store_close(s);
    tdec_file_counter_close(fc);

    cleanup_tree(root);
    printf("  PASS [pipelined live instances and ready gating]\n");
}

int main(void)
{
    printf("=== Durable store unit tests ===\n");
    test_batched_offline_and_consume();
    test_snapshot_restore();
    test_torn_last_record();
    test_peer_counter_stub();
    test_pipelined_instances();
    printf("ALL PASSED\n");
    return 0;
}
