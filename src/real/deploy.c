/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Shared deployment helpers: portable wire serialization, party key file
 * I/O, dealt-key import, durable store startup, and keygen attempt logs.
 */

#define _POSIX_C_SOURCE 200809L

#include "deploy.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const uint8_t KEY_MAGIC[8] = {'A', 'L', 'K', 'E',
                                     'Y', '0', '1', '\0'};
#define KEY_HDR_BYTES 24U
#define KEY_MAX_FILE_BYTES 16384U

static void put_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void put_u64_le(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0; i < 8; i++)
        p[i] = (uint8_t)((v >> (8U * i)) & 0xffU);
}

static uint16_t get_u16_le(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get_u64_le(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++)
        v |= ((uint64_t)p[i]) << (8U * i);
    return v;
}

static void put_block_le(uint8_t *p, gc_block b)
{
    put_u64_le(p, b.lo);
    put_u64_le(p + 8, b.hi);
}

static gc_block get_block_le(const uint8_t *p)
{
    gc_block b;
    b.lo = get_u64_le(p);
    b.hi = get_u64_le(p + 8);
    return b;
}

static int sha3_256_buf(const uint8_t *data, size_t len, uint8_t out[32])
{
    unsigned int outlen = 0;
    if (!EVP_Digest(data, len, out, &outlen, EVP_sha3_256(), NULL) ||
        outlen != 32U)
        return -1;
    return 0;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

static int fsync_parent_dir(const char *path)
{
    char dir[512];
    const char *slash = strrchr(path, '/');
    if (!slash) {
        snprintf(dir, sizeof(dir), ".");
    } else if (slash == path) {
        snprintf(dir, sizeof(dir), "/");
    } else {
        size_t len = (size_t)(slash - path);
        if (len >= sizeof(dir))
            return -1;
        memcpy(dir, path, len);
        dir[len] = '\0';
    }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0)
        return -1;
    int rc;
    do {
        rc = fsync(dfd);
    } while (rc < 0 && errno == EINTR);
    close(dfd);
    return rc == 0 ? 0 : -1;
}

static int mkdir_p(const char *path)
{
    char tmp[512];
    size_t len;
    if (!path || !*path)
        return -1;
    len = strlen(path);
    if (len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
        return -1;
    struct stat st;
    if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode))
        return -1;
    return 0;
}

static int atomic_write_file(const char *path, const uint8_t *data,
                             size_t len, mode_t mode)
{
    char tmp_path[544];
    int fd;
    if (!path || !*path || strlen(path) + 16 >= sizeof(tmp_path))
        return -1;
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path,
             (long)getpid());
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return -1;
    if (write_all_fd(fd, data, len) != 0 || fchmod(fd, mode) != 0) {
        close(fd);
        (void)unlink(tmp_path);
        return -1;
    }
    int rc;
    do {
        rc = fdatasync(fd);
    } while (rc < 0 && errno == EINTR);
    if (close(fd) != 0 || rc != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    (void)fsync_parent_dir(path);
    return 0;
}

static int read_entire_file(const char *path, uint8_t *buf, size_t cap,
                            size_t *len_out)
{
    struct stat st;
    int fd;
    size_t off = 0;
    if (!path || !buf || !len_out)
        return -1;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (size_t)st.st_size > cap) {
        close(fd);
        return -1;
    }
    size_t want = (size_t)st.st_size;
    while (off < want) {
        ssize_t n = read(fd, buf + off, want - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0) {
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    *len_out = want;
    return 0;
}

int tdec_deploy_send_f0(tdec_net_t *net, const tdec_req_query_t *q,
                        unsigned party)
{
    uint8_t buf[TDEC_DEPLOY_F0_HDR_BYTES + TDEC_ONLINE_MAX_CT_BYTES];
    gc_block kr, kpr;
    if (!net || !q || party > 1U || q->ct_bytes == 0U ||
        q->ct_bytes > TDEC_ONLINE_MAX_CT_BYTES)
        return -1;
    kr = (party == 0U) ? q->k_r0 : q->k_r1;
    kpr = (party == 0U) ? q->kp_r0 : q->kp_r1;
    put_u64_le(buf + 0, q->qid);
    put_u32_le(buf + 8, q->requester_id);
    put_u32_le(buf + 12, (uint32_t)q->ct_bytes);
    put_block_le(buf + 16, kr);
    put_block_le(buf + 32, kpr);
    memcpy(buf + TDEC_DEPLOY_F0_HDR_BYTES, q->ct, q->ct_bytes);
    return tdec_net_send(net, buf, TDEC_DEPLOY_F0_HDR_BYTES + q->ct_bytes);
}

int tdec_deploy_recv_f0(tdec_net_t *net, lat_paramset_t ps, unsigned party,
                        tdec_req_query_t *q)
{
    lat_params_t p;
    uint8_t hdr[TDEC_DEPLOY_F0_HDR_BYTES];
    uint32_t ct_bytes;
    gc_block kr, kpr;
    if (!net || !q || party > 1U || lat_params_get(ps, &p) != 0)
        return -1;
    memset(q, 0, sizeof(*q));
    if (tdec_net_recv(net, hdr, sizeof(hdr)) != 0)
        return -1;
    ct_bytes = get_u32_le(hdr + 12);
    if (ct_bytes != p.ct_bytes || ct_bytes > sizeof(q->ct))
        return -1;
    if (tdec_net_recv(net, q->ct, ct_bytes) != 0)
        return -1;
    q->qid = get_u64_le(hdr + 0);
    q->requester_id = get_u32_le(hdr + 8);
    q->ps = ps;
    q->ct_bytes = ct_bytes;
    kr = get_block_le(hdr + 16);
    kpr = get_block_le(hdr + 32);
    if (party == 0U) {
        q->k_r0 = kr;
        q->kp_r0 = kpr;
    } else {
        q->k_r1 = kr;
        q->kp_r1 = kpr;
    }
    return 0;
}

int tdec_deploy_send_p0_out(tdec_net_t *net, const tdec_p0_to_r_t *m0)
{
    uint8_t buf[TDEC_DEPLOY_P0_OUT_BYTES];
    if (!net || !m0)
        return -1;
    memcpy(buf, m0->masked_xor_p0, TDEC_ONLINE_OUT_BYTES);
    memcpy(buf + TDEC_ONLINE_OUT_BYTES, m0->rel_key,
           TDEC_ONLINE_HASH_BYTES);
    return tdec_net_send(net, buf, sizeof(buf));
}

int tdec_deploy_recv_p0_out(tdec_net_t *net, tdec_p0_to_r_t *m0)
{
    uint8_t buf[TDEC_DEPLOY_P0_OUT_BYTES];
    if (!net || !m0)
        return -1;
    if (tdec_net_recv(net, buf, sizeof(buf)) != 0)
        return -1;
    memcpy(m0->masked_xor_p0, buf, TDEC_ONLINE_OUT_BYTES);
    memcpy(m0->rel_key, buf + TDEC_ONLINE_OUT_BYTES,
           TDEC_ONLINE_HASH_BYTES);
    return 0;
}

int tdec_deploy_recv_p1_out(tdec_net_t *net, tdec_p1_to_r_t *m1)
{
    if (!net || !m1)
        return -1;
    return tdec_net_recv(net, m1->enc_mask_p1, TDEC_ONLINE_OUT_BYTES);
}

static size_t key_file_size(const lat_params_t *p)
{
    return KEY_HDR_BYTES + p->ek_bytes + 4U * 32U +
           2U * (size_t)p->k * LAT_N + 32U;
}

int tdec_real_key_save(const char *path, const tdec_party_key_t *key)
{
    lat_params_t p;
    uint8_t buf[KEY_MAX_FILE_BYTES];
    size_t k_coeffs, off, total;
    if (!path || !key || key->party > 1U ||
        lat_params_get(key->ps, &p) != 0 || key->ek_bytes != p.ek_bytes ||
        (key->mode != TDEC_MODE_E && key->mode != TDEC_MODE_A))
        return -1;
    if (key->mode == TDEC_MODE_A && key->party == 0)
        for (size_t i = 0; i < 32; i++)
            if (key->z_share[i] || key->omega_share[i])
                return -1;
    k_coeffs = (size_t)p.k * LAT_N;
    total = key_file_size(&p);
    if (total > sizeof(buf))
        return -1;
    memset(buf, 0, total);
    memcpy(buf, KEY_MAGIC, 8U);
    put_u32_le(buf + 8, (uint32_t)key->ps);
    /* Upper party-field byte records the mode; E retains its encoding. */
    put_u32_le(buf + 12,
               (uint32_t)key->party | ((uint32_t)key->mode << 8));
    put_u32_le(buf + 16, (uint32_t)key->ek_bytes);
    put_u32_le(buf + 20, (uint32_t)k_coeffs);
    off = KEY_HDR_BYTES;
    memcpy(buf + off, key->ek, key->ek_bytes);
    off += key->ek_bytes;
    memcpy(buf + off, key->h, 32U);
    off += 32U;
    memcpy(buf + off, key->c_z, 32U);
    off += 32U;
    memcpy(buf + off, key->z_share, 32U);
    off += 32U;
    memcpy(buf + off, key->omega_share, 32U);
    off += 32U;
    for (size_t i = 0; i < k_coeffs; i++) {
        put_u16_le(buf + off, key->s_hat[i]);
        off += 2U;
    }
    if (sha3_256_buf(buf, off, buf + off) != 0) {
        OPENSSL_cleanse(buf, total);
        return -1;
    }
    int rc = atomic_write_file(path, buf, total, 0600);
    OPENSSL_cleanse(buf, total);
    return rc;
}

static int parse_alkey(const uint8_t *buf, size_t len, lat_paramset_t ps,
                       unsigned party, int check_party,
                       tdec_party_key_t *key)
{
    lat_params_t p;
    uint8_t digest[32], ek_hash[32];
    size_t k_coeffs, off, expected;
    if (lat_params_get(ps, &p) != 0)
        return -1;
    expected = key_file_size(&p);
    if (len != expected || memcmp(buf, KEY_MAGIC, 8U) != 0)
        return -1;
    if (sha3_256_buf(buf, len - 32U, digest) != 0 ||
        CRYPTO_memcmp(digest, buf + len - 32U, 32U) != 0)
        return -1;
    uint32_t f_ps = get_u32_le(buf + 8);
    uint32_t f_party_mode = get_u32_le(buf + 12);
    uint32_t f_party = f_party_mode & 0xffU;
    uint32_t f_mode = f_party_mode >> 8;
    uint32_t f_ek_bytes = get_u32_le(buf + 16);
    uint32_t f_k_coeffs = get_u32_le(buf + 20);
    k_coeffs = (size_t)p.k * LAT_N;
    if (f_ps != (uint32_t)ps || f_party > 1U || f_mode > TDEC_MODE_A ||
        (check_party && f_party != party) || f_ek_bytes != p.ek_bytes ||
        f_k_coeffs != k_coeffs)
        return -1;
    memset(key, 0, sizeof(*key));
    key->ps = ps;
    key->party = f_party;
    key->mode = (tdec_mode_t)f_mode;
    key->ek_bytes = p.ek_bytes;
    off = KEY_HDR_BYTES;
    memcpy(key->ek, buf + off, p.ek_bytes);
    off += p.ek_bytes;
    memcpy(key->h, buf + off, 32U);
    off += 32U;
    memcpy(key->c_z, buf + off, 32U);
    off += 32U;
    memcpy(key->z_share, buf + off, 32U);
    off += 32U;
    memcpy(key->omega_share, buf + off, 32U);
    off += 32U;
    if (key->mode == TDEC_MODE_A && key->party == 0)
        for (size_t i = 0; i < 32; i++)
            if (key->z_share[i] || key->omega_share[i])
                return -1;
    if (sha3_256_buf(key->ek, key->ek_bytes, ek_hash) != 0 ||
        memcmp(ek_hash, key->h, 32U) != 0)
        return -1;
    for (size_t i = 0; i < k_coeffs; i++) {
        uint16_t v = get_u16_le(buf + off);
        off += 2U;
        if (v >= LAT_Q)
            return -1;
        key->s_hat[i] = v;
    }
    if (lat_sk_share_init_ntt(&key->s_share, ps, key->s_hat) != 0 ||
        lat_reenc_key_init(&key->reenc_key, ps, key->ek) != 0)
        return -1;
    key->auth = 0;
    return 0;
}

int tdec_real_key_load(const char *path, lat_paramset_t ps, unsigned party,
                       tdec_party_key_t *key)
{
    return tdec_real_key_load_mode(path, ps, party, TDEC_MODE_E, key);
}

int tdec_real_key_load_mode(const char *path, lat_paramset_t ps,
                            unsigned party, tdec_mode_t mode,
                            tdec_party_key_t *key)
{
    lat_params_t p;
    uint8_t buf[KEY_MAX_FILE_BYTES];
    size_t len = 0;
    int rc = -1;
    if (!path || !key || party > 1U ||
        (mode != TDEC_MODE_E && mode != TDEC_MODE_A) ||
        lat_params_get(ps, &p) != 0)
        return -1;
    if (read_entire_file(path, buf, sizeof(buf), &len) != 0)
        return -1;
    if (len >= 8U && memcmp(buf, KEY_MAGIC, 8U) == 0) {
        rc = parse_alkey(buf, len, ps, party, 1, key);
        if (!rc && key->mode != mode)
            rc = -1;
    } else if (len == p.sk_bytes) {
        /* Raw FIPS 203 dk file imported as a dealt test key. */
        const uint8_t *ek = buf + p.dk_pke_bytes;
        const uint8_t *h = ek + p.ek_bytes;
        uint8_t ek_hash[32];
        tdec_party_key_t k0, k1;
        if (sha3_256_buf(ek, p.ek_bytes, ek_hash) == 0 &&
            memcmp(ek_hash, h, 32U) == 0) {
            uint64_t seed = get_u64_le(h) ^ UINT64_C(0x1122334455667788) ^
                            (uint64_t)ps;
            if (tdec_dealer_split_key_mode(ps, ek, buf, seed, mode, &k0,
                                           &k1) == 0) {
                *key = (party == 0U) ? k0 : k1;
                key->auth = 0;
                rc = 0;
            }
            OPENSSL_cleanse(&k0, sizeof(k0));
            OPENSSL_cleanse(&k1, sizeof(k1));
        }
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    if (rc != 0)
        OPENSSL_cleanse(key, sizeof(*key));
    return rc;
}

int tdec_real_ek_save(const char *path, const uint8_t *ek, size_t ek_bytes)
{
    if (!path || !ek || ek_bytes == 0U ||
        ek_bytes > TDEC_ONLINE_MAX_EK_BYTES)
        return -1;
    return atomic_write_file(path, ek, ek_bytes, 0644);
}

int tdec_real_ek_load(const char *path, lat_paramset_t ps, uint8_t *ek_out,
                      size_t *ek_bytes_out)
{
    lat_params_t p;
    uint8_t buf[KEY_MAX_FILE_BYTES];
    size_t len = 0;
    if (!path || !ek_out || lat_params_get(ps, &p) != 0)
        return -1;
    if (read_entire_file(path, buf, sizeof(buf), &len) != 0)
        return -1;
    if (len == p.ek_bytes) {
        memcpy(ek_out, buf, p.ek_bytes);
        if (ek_bytes_out)
            *ek_bytes_out = p.ek_bytes;
        return 0;
    }
    if (len >= 8U && memcmp(buf, KEY_MAGIC, 8U) == 0) {
        tdec_party_key_t tmp;
        int rc = parse_alkey(buf, len, ps, 0U, 0, &tmp);
        if (rc == 0) {
            memcpy(ek_out, tmp.ek, p.ek_bytes);
            if (ek_bytes_out)
                *ek_bytes_out = p.ek_bytes;
        }
        OPENSSL_cleanse(&tmp, sizeof(tmp));
        OPENSSL_cleanse(buf, sizeof(buf));
        return rc;
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    return -1;
}

int tdec_real_dk_load(const char *path, lat_paramset_t ps, uint8_t *dk_out,
                      size_t *dk_bytes_out)
{
    lat_params_t p;
    size_t len = 0;
    if (!path || !dk_out || lat_params_get(ps, &p) != 0)
        return -1;
    if (read_entire_file(path, dk_out, p.sk_bytes, &len) != 0 ||
        len != p.sk_bytes)
        return -1;
    if (dk_bytes_out)
        *dk_bytes_out = p.sk_bytes;
    return 0;
}

int tdec_real_store_open_party(const char *log_dir,
                               const char *counter_dir, unsigned party,
                               tdec_file_counter_t **fc_out,
                               tdec_store_t **store_out,
                               tdec_store_replay_info_t *info_out)
{
    tdec_file_counter_t *fc = NULL;
    tdec_store_t *store = NULL;
    tdec_store_options_t sopt;
    if (!log_dir || !counter_dir || party > 1U || !fc_out || !store_out)
        return -1;
    *fc_out = NULL;
    *store_out = NULL;
    if (mkdir_p(log_dir) != 0 || mkdir_p(counter_dir) != 0)
        return -1;
    if (tdec_store_check_separate_dirs(log_dir, counter_dir) != 0)
        return -1;
    if (tdec_file_counter_open(&fc, counter_dir, party) != 0)
        return -1;
    memset(&sopt, 0, sizeof(sopt));
    sopt.party = party;
    sopt.log_dir = log_dir;
    sopt.counter = tdec_file_counter_iface(fc);
    if (tdec_store_open(&store, &sopt, info_out) != TDEC_STORE_OK) {
        tdec_file_counter_close(fc);
        return -1;
    }
    *fc_out = fc;
    *store_out = store;
    return 0;
}

static int keygen_log_record(void *ctx, uint64_t key_id, uint64_t attempt,
                             int status)
{
    const tdec_keygen_log_t *log = (const tdec_keygen_log_t *)ctx;
    char line[128];
    int n, fd, rc;
    if (!log || !log->log_path[0])
        return 0;
    n = snprintf(line, sizeof(line), "%llu %llu %d\n",
                 (unsigned long long)key_id, (unsigned long long)attempt,
                 status);
    if (n <= 0 || (size_t)n >= sizeof(line))
        return 0;
    fd = open(log->log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
              0600);
    if (fd < 0)
        return 0;
    if (write_all_fd(fd, (const uint8_t *)line, (size_t)n) != 0) {
        close(fd);
        return 0;
    }
    do {
        rc = fdatasync(fd);
    } while (rc < 0 && errno == EINTR);
    if (close(fd) != 0 || rc != 0)
        return 0;
    (void)fsync_parent_dir(log->log_path);
    return 1;
}

int tdec_real_keygen_guard_init(tdec_keygen_log_t *log,
                                tdec_keygen_guard_t *guard,
                                const char *counter_dir, unsigned party,
                                uint64_t limit)
{
    FILE *fp;
    uint64_t max_attempt = 0;
    if (!log || !guard || !counter_dir || party > 1U || limit == 0U)
        return -1;
    memset(log, 0, sizeof(*log));
    memset(guard, 0, sizeof(*guard));
    if (mkdir_p(counter_dir) != 0)
        return -1;
    int n = snprintf(log->log_path, sizeof(log->log_path),
                     "%s/party_%u.keygen.log", counter_dir, party);
    if (n <= 0 || (size_t)n >= sizeof(log->log_path))
        return -1;
    fp = fopen(log->log_path, "r");
    if (fp) {
        unsigned long long kid = 0, att = 0;
        int st = 0;
        while (fscanf(fp, "%llu %llu %d", &kid, &att, &st) == 3) {
            if (att > max_attempt)
                max_attempt = att;
            if (st == 1)
                guard->done = 1;
        }
        fclose(fp);
    }
    guard->attempts = max_attempt;
    guard->limit = limit;
    guard->ctx = log;
    guard->record = keygen_log_record;
    return 0;
}

int tdec_deploy_parse_paramset(const char *str, lat_paramset_t *ps_out)
{
    if (!str || !ps_out)
        return -1;
    if (strcmp(str, "512") == 0) {
        *ps_out = LAT_MLKEM_512;
        return 0;
    }
    if (strcmp(str, "768") == 0) {
        *ps_out = LAT_MLKEM_768;
        return 0;
    }
    if (strcmp(str, "1024") == 0) {
        *ps_out = LAT_MLKEM_1024;
        return 0;
    }
    return -1;
}

int tdec_deploy_parse_hostport(const char *spec, char *host_out,
                               size_t host_cap, uint16_t *port_out)
{
    const char *colon = NULL;
    const char *host_start = NULL;
    size_t host_len = 0;
    char *end = NULL;
    unsigned long port;
    if (!spec || !*spec || !host_out || host_cap < 2U || !port_out)
        return -1;
    if (spec[0] == '[') {
        const char *rb = strchr(spec + 1, ']');
        if (!rb || rb[1] != ':')
            return -1;
        host_start = spec + 1;
        host_len = (size_t)(rb - host_start);
        colon = rb + 1;
    } else {
        colon = strrchr(spec, ':');
        if (!colon)
            return -1;
        host_start = spec;
        host_len = (size_t)(colon - host_start);
    }
    if (host_len == 0U || host_len >= host_cap || colon[1] == '\0')
        return -1;
    errno = 0;
    port = strtoul(colon + 1, &end, 10);
    if (errno != 0 || !end || *end != '\0' || port == 0UL ||
        port > 65535UL)
        return -1;
    memcpy(host_out, host_start, host_len);
    host_out[host_len] = '\0';
    *port_out = (uint16_t)port;
    return 0;
}
