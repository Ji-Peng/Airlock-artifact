/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Shared deployment helpers for two-party threshold ML-KEM: portable
 * requester-to-server wire serialization, key file persistence and
 * dealt-key import, durable store startup, and persistent keygen logging.
 */

#ifndef TDEC_REAL_DEPLOY_H
#define TDEC_REAL_DEPLOY_H

#include <stddef.h>
#include <stdint.h>

#include "net.h"
#include "online.h"
#include "real.h"
#include "store.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Fixed wire sizes for requester <-> server messages. */
#define TDEC_DEPLOY_F0_HDR_BYTES 48U
#define TDEC_DEPLOY_P0_OUT_BYTES \
    (TDEC_ONLINE_OUT_BYTES + TDEC_ONLINE_HASH_BYTES)
#define TDEC_DEPLOY_P1_OUT_BYTES TDEC_ONLINE_OUT_BYTES

/* Total F0 wire bytes sent from requester to one server. */
static inline size_t tdec_deploy_f0_bytes(size_t ct_bytes)
{
    return TDEC_DEPLOY_F0_HDR_BYTES + ct_bytes;
}

/*
 * Send one server's Flight 0 message (qid, requester_id, ct_bytes,
 * party-specific tag key shares, and ciphertext). party == 0 sends
 * (k_r0, kp_r0); party == 1 sends (k_r1, kp_r1).
 */
int tdec_deploy_send_f0(tdec_net_t *net, const tdec_req_query_t *q,
                        unsigned party);

/*
 * Receive one server's Flight 0 message for parameter set ps and populate
 * *q with that party's tag key shares and ciphertext.
 */
int tdec_deploy_recv_f0(tdec_net_t *net, lat_paramset_t ps, unsigned party,
                        tdec_req_query_t *q);

/* Send/receive P0 -> requester output (96 bytes). */
int tdec_deploy_send_p0_out(tdec_net_t *net, const tdec_p0_to_r_t *m0);
int tdec_deploy_recv_p0_out(tdec_net_t *net, tdec_p0_to_r_t *m0);

/* Receive P1 -> requester output (64 bytes; sent by tdec_online_p1_exec).
 */
int tdec_deploy_recv_p1_out(tdec_net_t *net, tdec_p1_to_r_t *m1);

/*
 * Atomically save one party's long-term key share to path (mode 0600,
 * with a trailing SHA3-256 integrity digest). Never stores peer shares or
 * the full decapsulation key.
 */
int tdec_real_key_save(const char *path, const tdec_party_key_t *key);

/*
 * Load one party's long-term key share for (ps, party) from path.
 * Accepts either a saved single-party key file (ALKEY01) or a raw FIPS
 * 203 decapsulation key file (size p.sk_bytes) for dealt-key tests, in
 * which case the key is deterministically split and only this party's
 * share is retained. Sets key->auth = 0.
 */
/* Explicit mode selection for raw import and persisted key shares. */
int tdec_real_key_load_mode(const char *path, lat_paramset_t ps,
                            unsigned party, tdec_mode_t mode,
                            tdec_party_key_t *key);
int tdec_real_key_load(const char *path, lat_paramset_t ps, unsigned party,
                       tdec_party_key_t *key);

/* Atomically write raw encapsulation key bytes to path. */
int tdec_real_ek_save(const char *path, const uint8_t *ek,
                      size_t ek_bytes);

/*
 * Load raw encapsulation key bytes for ps from path. Also accepts an
 * ALKEY01 party key file and extracts only its public ek.
 */
int tdec_real_ek_load(const char *path, lat_paramset_t ps, uint8_t *ek_out,
                      size_t *ek_bytes_out);

/* Load a raw FIPS 203 decapsulation key (size p.sk_bytes) for tests. */
int tdec_real_dk_load(const char *path, lat_paramset_t ps, uint8_t *dk_out,
                      size_t *dk_bytes_out);

/*
 * Create log_dir and counter_dir if needed, verify they are distinct
 * directories, open the file-backed monotonic counter and append-only
 * consume log for party.
 */
int tdec_real_store_open_party(const char *log_dir,
                               const char *counter_dir, unsigned party,
                               tdec_file_counter_t **fc_out,
                               tdec_store_t **store_out,
                               tdec_store_replay_info_t *info_out);

/* Persistent keygen attempt log stored inside counter_dir. */
typedef struct {
    char log_path[512];
} tdec_keygen_log_t;

int tdec_real_keygen_guard_init(tdec_keygen_log_t *log,
                                tdec_keygen_guard_t *guard,
                                const char *counter_dir, unsigned party,
                                uint64_t limit);

/* Parse "512", "768", or "1024". */
int tdec_deploy_parse_paramset(const char *str, lat_paramset_t *ps_out);

/* Parse "host:port" or "[ipv6]:port" with port in 1..65535. */
int tdec_deploy_parse_hostport(const char *spec, char *host_out,
                               size_t host_cap, uint16_t *port_out);

#ifdef __cplusplus
}
#endif

#endif /* TDEC_REAL_DEPLOY_H */
