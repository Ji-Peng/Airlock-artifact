/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Append-only consume-before-send log for two-party threshold ML-KEM.
 *
 * On-disk layout (little-endian):
 *   Header (32 bytes):
 *     [0..7]   magic "TDECLOG1"
 *     [8..11]  version (1)
 *     [12..15] party (0 or 1)
 *     [16..27] reserved (0)
 *     [28..31] IEEE CRC-32 over [0..27]
 *   Record (48 bytes):
 *     [0..3]   record magic 0x52454331
 *     [4]      kind (tdec_store_rec_kind_t)
 *     [5]      state (tdec_store_state_t)
 *     [6..7]   flags (0)
 *     [8..15]  seq (strictly increasing starting at 1)
 *     [16..23] inst_id
 *     [24..27] slot_id (or slot_count / UINT32_MAX)
 *     [28..31] party (0 or 1)
 *     [32..39] aux (e.g., 8-byte prefix of arith context)
 *     [40..43] reserved (0)
 *     [44..47] IEEE CRC-32 over [0..43]
 */

#define _POSIX_C_SOURCE 200809L

#include "store.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "store_internal.h"

static const uint8_t LOG_MAGIC[8] = {'T', 'D', 'E', 'C',
                                     'L', 'O', 'G', '1'};
#define LOG_VERSION 1U
#define REC_MAGIC UINT32_C(0x52454331)

/* ----------------------------------------------------- shared utilities
 */

uint32_t tdec_store_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = UINT32_C(0xffffffff);
    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (unsigned b = 0U; b < 8U; b++) {
            uint32_t mask = (uint32_t) - (int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (UINT32_C(0xedb88320) & mask);
        }
    }
    return ~crc;
}

void tdec_store_put_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

void tdec_store_put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

void tdec_store_put_u64_le(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0U; i < 8U; i++) {
        p[i] = (uint8_t)((v >> (8U * i)) & 0xffU);
    }
}

uint16_t tdec_store_get_u16_le(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t tdec_store_get_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint64_t tdec_store_get_u64_le(const uint8_t *p)
{
    uint64_t v = 0U;
    for (unsigned i = 0U; i < 8U; i++) {
        v |= ((uint64_t)p[i]) << (8U * i);
    }
    return v;
}

int tdec_store_write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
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

int tdec_store_read_all(int fd, uint8_t *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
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

int tdec_store_fsync_dir(const char *dir)
{
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int rc;
    if (dfd < 0) {
        return -1;
    }
    do {
        rc = fsync(dfd);
    } while (rc < 0 && errno == EINTR);
    close(dfd);
    return rc == 0 ? 0 : -1;
}

int tdec_store_ensure_dir(const char *dir)
{
    struct stat st;
    if (!dir || !*dir) {
        return -1;
    }
    if (stat(dir, &st) == 0) {
        return S_ISDIR(st.st_mode) ? 0 : -1;
    }
    if (mkdir(dir, 0700) == 0) {
        return 0;
    }
    if (errno == EEXIST && stat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        return 0;
    }
    return -1;
}

int tdec_store_check_separate_dirs(const char *log_dir,
                                   const char *counter_dir)
{
    struct stat st_log, st_ctr;
    if (!log_dir || !counter_dir || !*log_dir || !*counter_dir) {
        return -1;
    }
    if (stat(log_dir, &st_log) != 0 || stat(counter_dir, &st_ctr) != 0) {
        return -1;
    }
    if (!S_ISDIR(st_log.st_mode) || !S_ISDIR(st_ctr.st_mode)) {
        return -1;
    }
    if (st_log.st_dev == st_ctr.st_dev && st_log.st_ino == st_ctr.st_ino) {
        return -1;
    }
    return 0;
}

/* ------------------------------------------------- hash sets for replay
 */

typedef struct {
    uint64_t inst_id;
    uint32_t slot_id;
    uint8_t used;
} slot_entry_t;

typedef struct {
    slot_entry_t *entries;
    size_t cap;
    size_t len;
} slot_set_t;

static uint64_t mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static size_t slot_hash(uint64_t inst_id, uint32_t slot_id, size_t mask)
{
    uint64_t h = mix64(inst_id ^
                       ((uint64_t)slot_id * UINT64_C(0x9e3779b97f4a7c15)));
    return (size_t)(h & (uint64_t)mask);
}

static void slot_set_free(slot_set_t *set)
{
    free(set->entries);
    set->entries = NULL;
    set->cap = 0U;
    set->len = 0U;
}

static int slot_set_grow(slot_set_t *set, size_t new_cap)
{
    slot_entry_t *ne = calloc(new_cap, sizeof(*ne));
    if (!ne) {
        return -1;
    }
    size_t mask = new_cap - 1U;
    for (size_t i = 0U; i < set->cap; i++) {
        if (!set->entries[i].used) {
            continue;
        }
        size_t idx = slot_hash(set->entries[i].inst_id,
                               set->entries[i].slot_id, mask);
        while (ne[idx].used) {
            idx = (idx + 1U) & mask;
        }
        ne[idx] = set->entries[i];
    }
    free(set->entries);
    set->entries = ne;
    set->cap = new_cap;
    return 0;
}

static int slot_set_contains(const slot_set_t *set, uint64_t inst_id,
                             uint32_t slot_id)
{
    if (set->cap == 0U) {
        return 0;
    }
    size_t mask = set->cap - 1U;
    size_t idx = slot_hash(inst_id, slot_id, mask);
    while (set->entries[idx].used) {
        if (set->entries[idx].inst_id == inst_id &&
            set->entries[idx].slot_id == slot_id) {
            return 1;
        }
        idx = (idx + 1U) & mask;
    }
    return 0;
}

static int slot_set_insert(slot_set_t *set, uint64_t inst_id,
                           uint32_t slot_id)
{
    if (set->cap == 0U) {
        if (slot_set_grow(set, 64U) != 0) {
            return -1;
        }
    } else if ((set->len + 1U) * 2U > set->cap) {
        if (slot_set_grow(set, set->cap * 2U) != 0) {
            return -1;
        }
    }
    size_t mask = set->cap - 1U;
    size_t idx = slot_hash(inst_id, slot_id, mask);
    while (set->entries[idx].used) {
        if (set->entries[idx].inst_id == inst_id &&
            set->entries[idx].slot_id == slot_id) {
            return 0;
        }
        idx = (idx + 1U) & mask;
    }
    set->entries[idx].inst_id = inst_id;
    set->entries[idx].slot_id = slot_id;
    set->entries[idx].used = 1U;
    set->len++;
    return 0;
}

typedef struct {
    uint64_t *ids;
    size_t cap;
    size_t len;
} inst_list_t;

static void inst_list_free(inst_list_t *l)
{
    free(l->ids);
    l->ids = NULL;
    l->cap = 0U;
    l->len = 0U;
}

static int inst_list_contains(const inst_list_t *l, uint64_t inst_id)
{
    for (size_t i = 0U; i < l->len; i++) {
        if (l->ids[i] == inst_id) {
            return 1;
        }
    }
    return 0;
}

static int inst_list_add(inst_list_t *l, uint64_t inst_id)
{
    if (inst_list_contains(l, inst_id)) {
        return 0;
    }
    if (l->len == l->cap) {
        size_t nc = l->cap ? l->cap * 2U : 16U;
        uint64_t *nids = realloc(l->ids, nc * sizeof(*nids));
        if (!nids) {
            return -1;
        }
        l->ids = nids;
        l->cap = nc;
    }
    l->ids[l->len++] = inst_id;
    return 0;
}

/* ----------------------------------------------------- store definition
 */

typedef struct {
    uint64_t inst_id;
    uint32_t slot_count;
    uint32_t consumed_count;
    int ready;
    int aborted;
    int arith_consumed;
    uint8_t *consumed;
} live_inst_t;

struct tdec_store {
    unsigned party;
    int fd;
    char *log_path;
    tdec_counter_t counter;
    pthread_mutex_t mu;
    int mu_init;

    /* High-water mark read on startup; any inst_id <= startup_hwm is
     * unconditionally refused. */
    uint64_t startup_hwm;
    /* Current high-water mark (max of startup_hwm and started instances).
     */
    uint64_t current_hwm;
    /* Sequence number of the next record to append (starts at 1). */
    uint64_t next_seq;
    /* Number of fdatasync calls completed on this handle. */
    uint64_t fsync_count;

    /* Live instances in this process (supports pipelined serving +
     * preparing). */
    live_inst_t *live_insts;
    size_t live_len;
    size_t live_cap;

    /* Replayed + live sets. */
    slot_set_t consumed_set;
    inst_list_t aborted_insts;

    /* Batched offline write buffer. */
    uint8_t *batch_buf;
    size_t batch_len;
    size_t batch_cap;

    /* Optional post-fdatasync / pre-send test hook. */
    tdec_store_hook_fn after_consume_hook;
    void *hook_ctx;
};

static live_inst_t *live_inst_find(const tdec_store_t *s, uint64_t inst_id)
{
    for (size_t i = 0U; i < s->live_len; i++) {
        if (s->live_insts[i].inst_id == inst_id) {
            return &s->live_insts[i];
        }
    }
    return NULL;
}

static void live_inst_prune(tdec_store_t *s)
{
    size_t out = 0U;
    for (size_t i = 0U; i < s->live_len; i++) {
        live_inst_t *e = &s->live_insts[i];
        if (e->aborted || e->consumed_count >= e->slot_count) {
            free(e->consumed);
            e->consumed = NULL;
            continue;
        }
        if (out != i) {
            s->live_insts[out] = *e;
        }
        out++;
    }
    s->live_len = out;
}

static void live_inst_free_all(tdec_store_t *s)
{
    for (size_t i = 0U; i < s->live_len; i++) {
        free(s->live_insts[i].consumed);
    }
    free(s->live_insts);
    s->live_insts = NULL;
    s->live_len = 0U;
    s->live_cap = 0U;
}

typedef struct {
    uint8_t kind;
    uint8_t state;
    uint16_t flags;
    uint64_t seq;
    uint64_t inst_id;
    uint32_t slot_id;
    uint32_t party;
    uint64_t aux;
} log_rec_t;

static void encode_header(uint8_t out[TDEC_STORE_HEADER_BYTES],
                          unsigned party)
{
    memset(out, 0, TDEC_STORE_HEADER_BYTES);
    memcpy(out, LOG_MAGIC, sizeof(LOG_MAGIC));
    tdec_store_put_u32_le(out + 8U, LOG_VERSION);
    tdec_store_put_u32_le(out + 12U, (uint32_t)party);
    uint32_t crc = tdec_store_crc32(out, 28U);
    tdec_store_put_u32_le(out + 28U, crc);
}

static int decode_header(const uint8_t in[TDEC_STORE_HEADER_BYTES],
                         unsigned expected_party)
{
    if (memcmp(in, LOG_MAGIC, sizeof(LOG_MAGIC)) != 0) {
        return -1;
    }
    if (tdec_store_get_u32_le(in + 8U) != LOG_VERSION) {
        return -1;
    }
    if (tdec_store_get_u32_le(in + 12U) != (uint32_t)expected_party) {
        return -1;
    }
    for (size_t i = 16U; i < 28U; i++) {
        if (in[i] != 0U) {
            return -1;
        }
    }
    uint32_t exp = tdec_store_crc32(in, 28U);
    if (tdec_store_get_u32_le(in + 28U) != exp) {
        return -1;
    }
    return 0;
}

static void encode_record(uint8_t out[TDEC_STORE_RECORD_BYTES],
                          const log_rec_t *r)
{
    memset(out, 0, TDEC_STORE_RECORD_BYTES);
    tdec_store_put_u32_le(out + 0U, REC_MAGIC);
    out[4] = r->kind;
    out[5] = r->state;
    tdec_store_put_u16_le(out + 6U, r->flags);
    tdec_store_put_u64_le(out + 8U, r->seq);
    tdec_store_put_u64_le(out + 16U, r->inst_id);
    tdec_store_put_u32_le(out + 24U, r->slot_id);
    tdec_store_put_u32_le(out + 28U, r->party);
    tdec_store_put_u64_le(out + 32U, r->aux);
    uint32_t crc = tdec_store_crc32(out, 44U);
    tdec_store_put_u32_le(out + 44U, crc);
}

static int decode_record(const uint8_t in[TDEC_STORE_RECORD_BYTES],
                         unsigned expected_party, uint64_t expected_seq,
                         log_rec_t *r)
{
    if (tdec_store_get_u32_le(in + 0U) != REC_MAGIC) {
        return -1;
    }
    uint32_t exp = tdec_store_crc32(in, 44U);
    if (tdec_store_get_u32_le(in + 44U) != exp) {
        return -1;
    }
    if (tdec_store_get_u32_le(in + 40U) != 0U) {
        return -1;
    }
    r->kind = in[4];
    r->state = in[5];
    r->flags = tdec_store_get_u16_le(in + 6U);
    r->seq = tdec_store_get_u64_le(in + 8U);
    r->inst_id = tdec_store_get_u64_le(in + 16U);
    r->slot_id = tdec_store_get_u32_le(in + 24U);
    r->party = tdec_store_get_u32_le(in + 28U);
    r->aux = tdec_store_get_u64_le(in + 32U);
    if (r->party != (uint32_t)expected_party || r->seq != expected_seq ||
        r->inst_id == 0U) {
        return -1;
    }
    if (r->kind < TDEC_STORE_REC_INST_OPEN ||
        r->kind > TDEC_STORE_REC_OFFLINE_SLOT) {
        return -1;
    }
    if (r->state > TDEC_STORE_STATE_ABORTED) {
        return -1;
    }
    return 0;
}

static int do_fdatasync(int fd)
{
    int rc;
    do {
        rc = fdatasync(fd);
    } while (rc < 0 && errno == EINTR);
    return rc == 0 ? 0 : -1;
}

static int batch_append(tdec_store_t *s, uint8_t kind, uint8_t state,
                        uint64_t inst_id, uint32_t slot_id, uint64_t aux)
{
    if (s->batch_len + TDEC_STORE_RECORD_BYTES > s->batch_cap) {
        size_t nc = s->batch_cap ? s->batch_cap * 2U : 4096U;
        while (nc < s->batch_len + TDEC_STORE_RECORD_BYTES) {
            nc *= 2U;
        }
        uint8_t *nb = realloc(s->batch_buf, nc);
        if (!nb) {
            return TDEC_STORE_ERR_IO;
        }
        s->batch_buf = nb;
        s->batch_cap = nc;
    }
    log_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.kind = kind;
    rec.state = state;
    rec.flags = 0U;
    rec.seq = s->next_seq++;
    rec.inst_id = inst_id;
    rec.slot_id = slot_id;
    rec.party = (uint32_t)s->party;
    rec.aux = aux;
    encode_record(s->batch_buf + s->batch_len, &rec);
    s->batch_len += TDEC_STORE_RECORD_BYTES;
    return TDEC_STORE_OK;
}

static int flush_locked(tdec_store_t *s)
{
    if (!s || s->fd < 0) {
        return TDEC_STORE_ERR_ARG;
    }
    if (s->batch_len == 0U) {
        return TDEC_STORE_OK;
    }
    if (tdec_store_write_all(s->fd, s->batch_buf, s->batch_len) != 0) {
        return TDEC_STORE_ERR_IO;
    }
    if (do_fdatasync(s->fd) != 0) {
        return TDEC_STORE_ERR_IO;
    }
    s->batch_len = 0U;
    s->fsync_count++;
    return TDEC_STORE_OK;
}

int tdec_store_flush(tdec_store_t *s)
{
    int rc;
    if (!s) {
        return TDEC_STORE_ERR_ARG;
    }
    pthread_mutex_lock(&s->mu);
    rc = flush_locked(s);
    pthread_mutex_unlock(&s->mu);
    return rc;
}

/* ------------------------------------------------------- open and close
 */

int tdec_store_open(tdec_store_t **out, const tdec_store_options_t *opt,
                    tdec_store_replay_info_t *info)
{
    tdec_store_replay_info_t local_info;
    tdec_store_t *s = NULL;
    struct stat st;
    uint64_t counter_hwm = 0U;
    uint64_t log_max_inst = 0U;
    uint64_t next_seq = 1U;
    int rc = TDEC_STORE_ERR_IO;
    int created = 0;

    memset(&local_info, 0, sizeof(local_info));
    if (info) {
        memset(info, 0, sizeof(*info));
    }
    if (!out || !opt || opt->party > 1U || !opt->log_dir ||
        !*opt->log_dir || !opt->counter.ops || !opt->counter.ops->read ||
        !opt->counter.ops->advance) {
        return TDEC_STORE_ERR_ARG;
    }
    *out = NULL;

    if (tdec_store_ensure_dir(opt->log_dir) != 0) {
        return TDEC_STORE_ERR_IO;
    }
    if (opt->counter.ops->read(opt->counter.ctx, &counter_hwm) != 0) {
        return TDEC_STORE_ERR_IO;
    }
    local_info.counter_hwm = counter_hwm;

    s = calloc(1U, sizeof(*s));
    if (!s) {
        return TDEC_STORE_ERR_IO;
    }
    if (pthread_mutex_init(&s->mu, NULL) != 0) {
        free(s);
        return TDEC_STORE_ERR_IO;
    }
    s->mu_init = 1;
    s->party = opt->party;
    s->fd = -1;
    s->counter = opt->counter;
    s->after_consume_hook = opt->after_consume_hook;
    s->hook_ctx = opt->hook_ctx;

    {
        size_t plen = strlen(opt->log_dir) + 32U;
        s->log_path = malloc(plen);
        if (!s->log_path) {
            rc = TDEC_STORE_ERR_IO;
            goto fail;
        }
        snprintf(s->log_path, plen, "%s/party_%u.log", opt->log_dir,
                 opt->party);
    }

    /* Check whether the log already exists before creating it so that a
     * missing log with counter_hwm > 0 is detected as rollback. */
    if (stat(s->log_path, &st) != 0) {
        if (errno != ENOENT) {
            rc = TDEC_STORE_ERR_IO;
            goto fail;
        }
        if (counter_hwm > 0U) {
            rc = TDEC_STORE_ERR_ROLLBACK;
            goto fail;
        }
        created = 1;
    }

    s->fd =
        open(s->log_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (s->fd < 0) {
        rc = TDEC_STORE_ERR_IO;
        goto fail;
    }
    if (fstat(s->fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        rc = TDEC_STORE_ERR_IO;
        goto fail;
    }

    if (st.st_size == 0) {
        if (counter_hwm > 0U) {
            rc = TDEC_STORE_ERR_ROLLBACK;
            goto fail;
        }
        uint8_t hdr[TDEC_STORE_HEADER_BYTES];
        encode_header(hdr, opt->party);
        if (tdec_store_write_all(s->fd, hdr, sizeof(hdr)) != 0 ||
            do_fdatasync(s->fd) != 0) {
            rc = TDEC_STORE_ERR_IO;
            goto fail;
        }
        s->fsync_count++;
        if (created && tdec_store_fsync_dir(opt->log_dir) != 0) {
            rc = TDEC_STORE_ERR_IO;
            goto fail;
        }
        s->startup_hwm = 0U;
        s->current_hwm = 0U;
        s->next_seq = 1U;
        if (info) {
            *info = local_info;
        }
        *out = s;
        return TDEC_STORE_OK;
    }

    if (st.st_size < (off_t)TDEC_STORE_HEADER_BYTES) {
        rc = TDEC_STORE_ERR_CORRUPT;
        goto fail;
    }

    {
        uint8_t hdr[TDEC_STORE_HEADER_BYTES];
        if (lseek(s->fd, 0, SEEK_SET) != 0 ||
            tdec_store_read_all(s->fd, hdr, sizeof(hdr)) != 0) {
            rc = TDEC_STORE_ERR_IO;
            goto fail;
        }
        if (decode_header(hdr, opt->party) != 0) {
            rc = TDEC_STORE_ERR_CORRUPT;
            goto fail;
        }
    }

    /* Replay records from offset 32, tolerating a torn last record. */
    {
        off_t fsize = st.st_size;
        off_t off = (off_t)TDEC_STORE_HEADER_BYTES;
        while (off < fsize) {
            off_t rem = fsize - off;
            if (rem < (off_t)TDEC_STORE_RECORD_BYTES) {
                /* Partial tail write: truncate back to last valid record.
                 */
                local_info.torn_tail_bytes = (size_t)rem;
                if (ftruncate(s->fd, off) != 0 ||
                    do_fdatasync(s->fd) != 0) {
                    rc = TDEC_STORE_ERR_IO;
                    goto fail;
                }
                s->fsync_count++;
                break;
            }
            uint8_t raw[TDEC_STORE_RECORD_BYTES];
            log_rec_t rec;
            if (tdec_store_read_all(s->fd, raw, sizeof(raw)) != 0) {
                rc = TDEC_STORE_ERR_IO;
                goto fail;
            }
            if (decode_record(raw, opt->party, next_seq, &rec) != 0) {
                if (off + (off_t)TDEC_STORE_RECORD_BYTES == fsize) {
                    /* Torn full-sized last record: tolerate and truncate.
                     */
                    local_info.torn_tail_bytes = TDEC_STORE_RECORD_BYTES;
                    if (ftruncate(s->fd, off) != 0 ||
                        do_fdatasync(s->fd) != 0) {
                        rc = TDEC_STORE_ERR_IO;
                        goto fail;
                    }
                    s->fsync_count++;
                    break;
                }
                rc = TDEC_STORE_ERR_CORRUPT;
                goto fail;
            }
            if (rec.inst_id > log_max_inst) {
                log_max_inst = rec.inst_id;
            }
            if (rec.kind == TDEC_STORE_REC_SLOT_CONSUME &&
                rec.state == TDEC_STORE_STATE_CONSUMED) {
                if (slot_set_insert(&s->consumed_set, rec.inst_id,
                                    rec.slot_id) != 0) {
                    rc = TDEC_STORE_ERR_IO;
                    goto fail;
                }
                local_info.consumed_slots++;
            } else if (rec.kind == TDEC_STORE_REC_INST_ABORT) {
                if (inst_list_add(&s->aborted_insts, rec.inst_id) != 0) {
                    rc = TDEC_STORE_ERR_IO;
                    goto fail;
                }
            }
            local_info.replayed_records++;
            next_seq++;
            off += (off_t)TDEC_STORE_RECORD_BYTES;
        }
        if (lseek(s->fd, off, SEEK_SET) != off) {
            rc = TDEC_STORE_ERR_IO;
            goto fail;
        }
    }

    local_info.log_max_inst = log_max_inst;
    /* Anchor check: if the log file is behind (snapshot restore of an
     * older log) or ahead of the external monotonic counter, fail closed.
     */
    if (log_max_inst != counter_hwm) {
        rc = TDEC_STORE_ERR_ROLLBACK;
        goto fail;
    }

    s->startup_hwm = counter_hwm;
    s->current_hwm = counter_hwm;
    s->next_seq = next_seq;
    if (info) {
        *info = local_info;
    }
    *out = s;
    return TDEC_STORE_OK;

fail:
    if (info) {
        *info = local_info;
    }
    tdec_store_close(s);
    return rc;
}

void tdec_store_close(tdec_store_t *s)
{
    if (!s) {
        return;
    }
    if (s->fd >= 0) {
        if (s->batch_len > 0U) {
            (void)tdec_store_flush(s);
        }
        close(s->fd);
        s->fd = -1;
    }
    free(s->log_path);
    live_inst_free_all(s);
    free(s->batch_buf);
    slot_set_free(&s->consumed_set);
    inst_list_free(&s->aborted_insts);
    if (s->mu_init) {
        pthread_mutex_destroy(&s->mu);
        s->mu_init = 0;
    }
    free(s);
}

/* ------------------------------------------------------------ accessors
 */

unsigned tdec_store_party(const tdec_store_t *s)
{
    return s ? s->party : 0U;
}

uint64_t tdec_store_hwm(const tdec_store_t *s)
{
    uint64_t v;
    if (!s) {
        return 0U;
    }
    pthread_mutex_lock((pthread_mutex_t *)&s->mu);
    v = s->current_hwm;
    pthread_mutex_unlock((pthread_mutex_t *)&s->mu);
    return v;
}

uint64_t tdec_store_startup_hwm(const tdec_store_t *s)
{
    return s ? s->startup_hwm : 0U;
}

const char *tdec_store_log_path(const tdec_store_t *s)
{
    return s ? s->log_path : NULL;
}

uint64_t tdec_store_fsync_count(const tdec_store_t *s)
{
    uint64_t v;
    if (!s) {
        return 0U;
    }
    pthread_mutex_lock((pthread_mutex_t *)&s->mu);
    v = s->fsync_count;
    pthread_mutex_unlock((pthread_mutex_t *)&s->mu);
    return v;
}

void tdec_store_set_after_consume_hook(tdec_store_t *s,
                                       tdec_store_hook_fn fn, void *ctx)
{
    if (!s) {
        return;
    }
    pthread_mutex_lock(&s->mu);
    s->after_consume_hook = fn;
    s->hook_ctx = ctx;
    pthread_mutex_unlock(&s->mu);
}

/* ---------------------------------------------------- offline lifecycle
 */

int tdec_store_begin_instance(tdec_store_t *s, uint64_t inst_id,
                              uint32_t slot_count)
{
    uint8_t *cm = NULL;
    int rc;

    if (!s || inst_id == 0U || slot_count == 0U) {
        return TDEC_STORE_ERR_ARG;
    }
    pthread_mutex_lock(&s->mu);
    if (inst_id <= s->startup_hwm || inst_id <= s->current_hwm) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_BELOW_HWM;
    }
    if (inst_list_contains(&s->aborted_insts, inst_id)) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_ABORTED;
    }
    /* Flush any pending offline records from a previous instance first. */
    if (s->batch_len > 0U) {
        rc = flush_locked(s);
        if (rc != TDEC_STORE_OK) {
            pthread_mutex_unlock(&s->mu);
            return rc;
        }
    }
    /* Advance the external monotonic counter BEFORE recording or using the
     * instance so the high-water mark is anchored outside the log domain.
     */
    if (s->counter.ops->advance(s->counter.ctx, inst_id) != 0) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_IO;
    }
    cm = calloc(slot_count, sizeof(*cm));
    if (!cm) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_IO;
    }
    live_inst_prune(s);
    if (s->live_len == s->live_cap) {
        size_t nc = s->live_cap ? s->live_cap * 2U : 4U;
        live_inst_t *nl = realloc(s->live_insts, nc * sizeof(*nl));
        if (!nl) {
            free(cm);
            pthread_mutex_unlock(&s->mu);
            return TDEC_STORE_ERR_IO;
        }
        s->live_insts = nl;
        s->live_cap = nc;
    }
    rc = batch_append(s, TDEC_STORE_REC_INST_OPEN, TDEC_STORE_STATE_OPEN,
                      inst_id, slot_count, 0U);
    if (rc != TDEC_STORE_OK) {
        free(cm);
        pthread_mutex_unlock(&s->mu);
        return rc;
    }
    {
        live_inst_t *e = &s->live_insts[s->live_len++];
        memset(e, 0, sizeof(*e));
        e->inst_id = inst_id;
        e->slot_count = slot_count;
        e->consumed = cm;
    }
    s->current_hwm = inst_id;
    pthread_mutex_unlock(&s->mu);
    return TDEC_STORE_OK;
}

int tdec_store_record_offline_arith(tdec_store_t *s, uint64_t inst_id,
                                    const uint8_t context[32])
{
    uint64_t aux = 0U;
    live_inst_t *inst;
    int rc;

    if (!s || !context || inst_id == 0U) {
        return TDEC_STORE_ERR_ARG;
    }
    pthread_mutex_lock(&s->mu);
    if (inst_id <= s->startup_hwm) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_BELOW_HWM;
    }
    inst = live_inst_find(s, inst_id);
    if (!inst) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_NO_INSTANCE;
    }
    if (inst->aborted) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_ABORTED;
    }
    if (inst->arith_consumed) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_REUSED;
    }
    aux = tdec_store_get_u64_le(context);
    rc = batch_append(s, TDEC_STORE_REC_OFFLINE_ARITH,
                      TDEC_STORE_STATE_CONSUMED, inst_id, UINT32_MAX, aux);
    if (rc != TDEC_STORE_OK) {
        pthread_mutex_unlock(&s->mu);
        return rc;
    }
    /* Batched fdatasync of INST_OPEN + OFFLINE_ARITH before arith_commit
     * transmits its first key-dependent message. */
    rc = flush_locked(s);
    if (rc == TDEC_STORE_OK) {
        inst->arith_consumed = 1;
    }
    pthread_mutex_unlock(&s->mu);
    return rc;
}

int tdec_store_record_offline_slot(tdec_store_t *s, uint64_t inst_id,
                                   uint32_t slot_id)
{
    live_inst_t *inst;
    int rc;
    if (!s || inst_id == 0U) {
        return TDEC_STORE_ERR_ARG;
    }
    pthread_mutex_lock(&s->mu);
    if (inst_id <= s->startup_hwm) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_BELOW_HWM;
    }
    inst = live_inst_find(s, inst_id);
    if (!inst) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_NO_INSTANCE;
    }
    if (inst->aborted) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_ABORTED;
    }
    if (slot_id >= inst->slot_count) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_SLOT_RANGE;
    }
    /* Buffered without fdatasync; flushed as one batch by finish_offline.
     */
    rc = batch_append(s, TDEC_STORE_REC_OFFLINE_SLOT,
                      TDEC_STORE_STATE_OPEN, inst_id, slot_id, 0U);
    pthread_mutex_unlock(&s->mu);
    return rc;
}

int tdec_store_finish_offline(tdec_store_t *s, uint64_t inst_id,
                              uint32_t slot_count)
{
    live_inst_t *inst;
    int rc;
    if (!s || inst_id == 0U) {
        return TDEC_STORE_ERR_ARG;
    }
    pthread_mutex_lock(&s->mu);
    if (inst_id <= s->startup_hwm) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_BELOW_HWM;
    }
    inst = live_inst_find(s, inst_id);
    if (!inst) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_NO_INSTANCE;
    }
    if (inst->aborted) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_ABORTED;
    }
    if (slot_count != inst->slot_count) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_ARG;
    }
    rc = batch_append(s, TDEC_STORE_REC_INST_READY, TDEC_STORE_STATE_READY,
                      inst_id, slot_count, 0U);
    if (rc != TDEC_STORE_OK) {
        pthread_mutex_unlock(&s->mu);
        return rc;
    }
    rc = flush_locked(s);
    if (rc == TDEC_STORE_OK) {
        inst->ready = 1;
    }
    pthread_mutex_unlock(&s->mu);
    return rc;
}

/* ------------------------------------------- online consume and abort */

static int slot_usable_locked(const tdec_store_t *s, uint64_t inst_id,
                              uint32_t slot_id)
{
    const live_inst_t *inst;
    if (slot_set_contains(&s->consumed_set, inst_id, slot_id)) {
        return TDEC_STORE_ERR_REUSED;
    }
    if (inst_id <= s->startup_hwm) {
        return TDEC_STORE_ERR_BELOW_HWM;
    }
    if (inst_list_contains(&s->aborted_insts, inst_id)) {
        return TDEC_STORE_ERR_ABORTED;
    }
    inst = live_inst_find(s, inst_id);
    if (!inst) {
        return TDEC_STORE_ERR_NO_INSTANCE;
    }
    if (inst->aborted) {
        return TDEC_STORE_ERR_ABORTED;
    }
    if (!inst->ready) {
        return TDEC_STORE_ERR_NO_INSTANCE;
    }
    if (slot_id >= inst->slot_count) {
        return TDEC_STORE_ERR_SLOT_RANGE;
    }
    if (inst->consumed[slot_id]) {
        return TDEC_STORE_ERR_REUSED;
    }
    return TDEC_STORE_OK;
}

int tdec_store_slot_usable(const tdec_store_t *s, uint64_t inst_id,
                           uint32_t slot_id)
{
    int rc;
    if (!s || inst_id == 0U) {
        return TDEC_STORE_ERR_ARG;
    }
    pthread_mutex_lock((pthread_mutex_t *)&s->mu);
    rc = slot_usable_locked(s, inst_id, slot_id);
    pthread_mutex_unlock((pthread_mutex_t *)&s->mu);
    return rc;
}

int tdec_store_consume_slot(tdec_store_t *s, uint64_t inst_id,
                            uint32_t slot_id)
{
    tdec_store_hook_fn hook = NULL;
    void *hctx = NULL;
    unsigned party = 0U;
    live_inst_t *inst;
    int rc;
    if (!s || inst_id == 0U) {
        return TDEC_STORE_ERR_ARG;
    }
    pthread_mutex_lock(&s->mu);
    rc = slot_usable_locked(s, inst_id, slot_id);
    if (rc != TDEC_STORE_OK) {
        pthread_mutex_unlock(&s->mu);
        return rc;
    }
    rc = batch_append(s, TDEC_STORE_REC_SLOT_CONSUME,
                      TDEC_STORE_STATE_CONSUMED, inst_id, slot_id, 0U);
    if (rc != TDEC_STORE_OK) {
        pthread_mutex_unlock(&s->mu);
        return rc;
    }
    /* Write and fdatasync strictly BEFORE returning (and before sending).
     */
    rc = flush_locked(s);
    if (rc != TDEC_STORE_OK) {
        pthread_mutex_unlock(&s->mu);
        return rc;
    }
    inst = live_inst_find(s, inst_id);
    if (inst) {
        inst->consumed[slot_id] = 1U;
        inst->consumed_count++;
    }
    if (slot_set_insert(&s->consumed_set, inst_id, slot_id) != 0) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_IO;
    }
    live_inst_prune(s);
    hook = s->after_consume_hook;
    hctx = s->hook_ctx;
    party = s->party;
    pthread_mutex_unlock(&s->mu);
    if (hook != NULL) {
        hook(hctx, party, inst_id, slot_id);
    }
    return TDEC_STORE_OK;
}

int tdec_store_abort_instance(tdec_store_t *s, uint64_t inst_id)
{
    live_inst_t *inst;
    int rc;
    if (!s || inst_id == 0U) {
        return TDEC_STORE_ERR_ARG;
    }
    pthread_mutex_lock(&s->mu);
    inst = live_inst_find(s, inst_id);
    if (inst) {
        inst->aborted = 1;
    }
    if (inst_list_add(&s->aborted_insts, inst_id) != 0) {
        pthread_mutex_unlock(&s->mu);
        return TDEC_STORE_ERR_IO;
    }
    rc = batch_append(s, TDEC_STORE_REC_INST_ABORT,
                      TDEC_STORE_STATE_ABORTED, inst_id, UINT32_MAX, 0U);
    if (rc != TDEC_STORE_OK) {
        pthread_mutex_unlock(&s->mu);
        return rc;
    }
    rc = flush_locked(s);
    live_inst_prune(s);
    pthread_mutex_unlock(&s->mu);
    return rc;
}

int tdec_store_is_slot_consumed(const tdec_store_t *s, uint64_t inst_id,
                                uint32_t slot_id)
{
    const live_inst_t *inst;
    int res = 0;
    if (!s || inst_id == 0U) {
        return 1;
    }
    pthread_mutex_lock((pthread_mutex_t *)&s->mu);
    if (inst_id <= s->startup_hwm ||
        slot_set_contains(&s->consumed_set, inst_id, slot_id)) {
        res = 1;
    } else {
        inst = live_inst_find(s, inst_id);
        if (inst && slot_id < inst->slot_count &&
            inst->consumed[slot_id]) {
            res = 1;
        }
    }
    pthread_mutex_unlock((pthread_mutex_t *)&s->mu);
    return res;
}

int tdec_store_is_instance_refused(const tdec_store_t *s, uint64_t inst_id)
{
    const live_inst_t *inst;
    int res = 0;
    if (!s || inst_id == 0U) {
        return 1;
    }
    pthread_mutex_lock((pthread_mutex_t *)&s->mu);
    if (inst_id <= s->startup_hwm ||
        inst_list_contains(&s->aborted_insts, inst_id)) {
        res = 1;
    } else {
        inst = live_inst_find(s, inst_id);
        if (inst && inst->aborted) {
            res = 1;
        }
    }
    pthread_mutex_unlock((pthread_mutex_t *)&s->mu);
    return res;
}
