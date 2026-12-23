/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Requester-side library for two-party threshold ML-KEM decapsulation:
 * local mlkem-native wrappers and concurrent two-server TCP queries.
 */

#ifndef TDEC_REAL_REQUESTER_H
#define TDEC_REAL_REQUESTER_H

#include <stddef.h>
#include <stdint.h>

#include "lattice.h"
#include "online.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TDEC_REQ_DEFAULT_CONNECT_TIMEOUT_MS 5000U
#define TDEC_REQ_DEFAULT_RECV_TIMEOUT_MS 30000U
#define TDEC_REQ_MAX_DK_BYTES 3168U

typedef struct {
    char p0_host[256];
    uint16_t p0_port;
    char p1_host[256];
    uint16_t p1_port;
    uint32_t connect_timeout_ms;
    uint32_t recv_timeout_ms;
} tdec_req_endpoints_t;

typedef struct {
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t latency_ns;
} tdec_req_stats_t;

/* Local FIPS 203 encapsulation using vendored mlkem-native. */
int tdec_requester_encap(lat_paramset_t ps, uint8_t *ct, uint8_t *ss,
                         const uint8_t *ek);

/* Local FIPS 203 decapsulation using vendored mlkem-native (tests). */
int tdec_requester_dec_local(lat_paramset_t ps, uint8_t *ss,
                             const uint8_t *ct, const uint8_t *dk);

/* Local FIPS 203 key generation using vendored mlkem-native (tests). */
int tdec_requester_keygen_local(lat_paramset_t ps, uint8_t *ek,
                                uint8_t *dk);

/*
 * Execute one threshold ML-KEM decapsulation query against P0 and P1.
 *
 * Prepares Flight 0 with fresh OS randomness (seed = 0), sends each
 * server its share of the query concurrently over TCP, receives both
 * server responses, and reconstructs the 32-byte shared secret with
 * constant-time tag verification.
 *
 * On any connection, timeout, protocol, or tag-verification failure,
 * zeroes k_out and returns -1.
 */
int tdec_requester_decap(const tdec_req_endpoints_t *ep, lat_paramset_t ps,
                         uint64_t qid, uint32_t requester_id,
                         const uint8_t *ct, size_t ct_bytes,
                         uint8_t k_out[TDEC_ONLINE_KEY_BYTES],
                         tdec_req_stats_t *stats_out);

#ifdef __cplusplus
}
#endif

#endif /* TDEC_REAL_REQUESTER_H */
