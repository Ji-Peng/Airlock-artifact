/* SPDX-License-Identifier: Apache-2.0 */
/*
 * File-based reference monotonic counter storing the instance high-water
 * mark in a separate directory from the append-only log.
 *
 * Update durability: write 32-byte checksummed record to <path>.tmp,
 * fdatasync the temp file, atomically rename onto <path>, then fsync the
 * parent directory.
 *
 * Trust assumption: rollback resistance relies on this counter directory
 * residing outside the snapshot/rollback domain of the log directory.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "store.h"
#include "store_internal.h"

static const uint8_t HWM_MAGIC[8] = {'T', 'D', 'E', 'C',
                                     'H', 'W', 'M', '1'};
#define HWM_VERSION 1U
#define HWM_BYTES 32U

struct tdec_file_counter {
    unsigned party;
    char *dir;
    char *path;
    char *tmp_path;
    uint64_t current;
};

static void encode_hwm(uint8_t out[HWM_BYTES], unsigned party,
                       uint64_t hwm)
{
    memset(out, 0, HWM_BYTES);
    memcpy(out, HWM_MAGIC, sizeof(HWM_MAGIC));
    tdec_store_put_u32_le(out + 8U, HWM_VERSION);
    tdec_store_put_u32_le(out + 12U, (uint32_t)party);
    tdec_store_put_u64_le(out + 16U, hwm);
    uint32_t crc = tdec_store_crc32(out, 28U);
    tdec_store_put_u32_le(out + 28U, crc);
}

static int decode_hwm(const uint8_t in[HWM_BYTES], unsigned expected_party,
                      uint64_t *hwm)
{
    if (memcmp(in, HWM_MAGIC, sizeof(HWM_MAGIC)) != 0) {
        return -1;
    }
    if (tdec_store_get_u32_le(in + 8U) != HWM_VERSION) {
        return -1;
    }
    if (tdec_store_get_u32_le(in + 12U) != (uint32_t)expected_party) {
        return -1;
    }
    if (tdec_store_get_u32_le(in + 24U) != 0U) {
        return -1;
    }
    uint32_t exp = tdec_store_crc32(in, 28U);
    if (tdec_store_get_u32_le(in + 28U) != exp) {
        return -1;
    }
    *hwm = tdec_store_get_u64_le(in + 16U);
    return 0;
}

static int read_disk_hwm(const tdec_file_counter_t *fc, uint64_t *out)
{
    int fd = open(fc->path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            *out = 0U;
            return 0;
        }
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size != (off_t)HWM_BYTES) {
        close(fd);
        return -1;
    }
    uint8_t raw[HWM_BYTES];
    int ok = tdec_store_read_all(fd, raw, sizeof(raw)) == 0 &&
             decode_hwm(raw, fc->party, out) == 0;
    close(fd);
    return ok ? 0 : -1;
}

static int file_counter_read(void *ctx, uint64_t *value)
{
    tdec_file_counter_t *fc = (tdec_file_counter_t *)ctx;
    uint64_t disk = 0U;
    if (!fc || !value) {
        return -1;
    }
    if (read_disk_hwm(fc, &disk) != 0) {
        return -1;
    }
    if (disk < fc->current) {
        return -1;
    }
    fc->current = disk;
    *value = disk;
    return 0;
}

static int file_counter_advance(void *ctx, uint64_t new_value)
{
    tdec_file_counter_t *fc = (tdec_file_counter_t *)ctx;
    uint64_t disk = 0U;
    uint8_t raw[HWM_BYTES];
    int fd;
    int rc;

    if (!fc || new_value == 0U) {
        return -1;
    }
    if (read_disk_hwm(fc, &disk) != 0) {
        return -1;
    }
    if (disk < fc->current) {
        return -1;
    }
    fc->current = disk;
    if (new_value <= fc->current) {
        return -1;
    }
    encode_hwm(raw, fc->party, new_value);
    fd = open(fc->tmp_path,
              O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -1;
    }
    if (tdec_store_write_all(fd, raw, sizeof(raw)) != 0) {
        close(fd);
        unlink(fc->tmp_path);
        return -1;
    }
    do {
        rc = fdatasync(fd);
    } while (rc < 0 && errno == EINTR);
    if (rc != 0 || close(fd) != 0) {
        unlink(fc->tmp_path);
        return -1;
    }
    if (rename(fc->tmp_path, fc->path) != 0) {
        unlink(fc->tmp_path);
        return -1;
    }
    if (tdec_store_fsync_dir(fc->dir) != 0) {
        return -1;
    }
    fc->current = new_value;
    return 0;
}

static const tdec_counter_ops_t FILE_COUNTER_OPS = {
    file_counter_read,
    file_counter_advance,
    NULL,
};

int tdec_file_counter_open(tdec_file_counter_t **out,
                           const char *counter_dir, unsigned party)
{
    tdec_file_counter_t *fc;
    size_t dlen;

    if (!out || !counter_dir || !*counter_dir || party > 1U) {
        return -1;
    }
    *out = NULL;
    if (tdec_store_ensure_dir(counter_dir) != 0) {
        return -1;
    }
    fc = calloc(1U, sizeof(*fc));
    if (!fc) {
        return -1;
    }
    fc->party = party;
    dlen = strlen(counter_dir);
    fc->dir = malloc(dlen + 1U);
    fc->path = malloc(dlen + 32U);
    fc->tmp_path = malloc(dlen + 40U);
    if (!fc->dir || !fc->path || !fc->tmp_path) {
        tdec_file_counter_close(fc);
        return -1;
    }
    memcpy(fc->dir, counter_dir, dlen + 1U);
    snprintf(fc->path, dlen + 32U, "%s/party_%u.hwm", counter_dir, party);
    snprintf(fc->tmp_path, dlen + 40U, "%s/party_%u.hwm.tmp", counter_dir,
             party);

    /* Discard any orphaned temp file left by a crash before rename. */
    (void)unlink(fc->tmp_path);

    if (read_disk_hwm(fc, &fc->current) != 0) {
        tdec_file_counter_close(fc);
        return -1;
    }
    *out = fc;
    return 0;
}

void tdec_file_counter_close(tdec_file_counter_t *fc)
{
    if (!fc) {
        return;
    }
    free(fc->dir);
    free(fc->path);
    free(fc->tmp_path);
    free(fc);
}

tdec_counter_t tdec_file_counter_iface(tdec_file_counter_t *fc)
{
    tdec_counter_t c;
    c.ops = &FILE_COUNTER_OPS;
    c.ctx = fc;
    return c;
}

const char *tdec_file_counter_path(const tdec_file_counter_t *fc)
{
    return fc ? fc->path : NULL;
}
