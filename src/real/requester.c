/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Requester-side implementation for two-party threshold ML-KEM:
 * local mlkem-native wrappers and concurrent two-server TCP queries.
 */

#define _POSIX_C_SOURCE 200809L

#include "requester.h"

#include <openssl/crypto.h>
#include <pthread.h>
#include <string.h>

#include "deploy.h"
#include "net.h"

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

_Static_assert(TDEC_REQ_MAX_DK_BYTES == MLKEM1024_SECRETKEYBYTES,
               "TDEC_REQ_MAX_DK_BYTES must match ML-KEM-1024 dk size");

int tdec_requester_encap(lat_paramset_t ps, uint8_t *ct, uint8_t *ss,
                         const uint8_t *ek)
{
    if (!ct || !ss || !ek)
        return -1;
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

int tdec_requester_dec_local(lat_paramset_t ps, uint8_t *ss,
                             const uint8_t *ct, const uint8_t *dk)
{
    if (!ss || !ct || !dk)
        return -1;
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

int tdec_requester_keygen_local(lat_paramset_t ps, uint8_t *ek,
                                uint8_t *dk)
{
    if (!ek || !dk)
        return -1;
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

typedef struct {
    const char *host;
    uint16_t port;
    uint32_t connect_timeout_ms;
    uint32_t recv_timeout_ms;
    const tdec_req_query_t *q;
    tdec_p1_to_r_t m1;
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    int rc;
} p1_rpc_t;

static void *p1_rpc_thread(void *arg)
{
    p1_rpc_t *r = (p1_rpc_t *)arg;
    tdec_net_t net;
    r->rc = -1;
    r->tx_bytes = 0;
    r->rx_bytes = 0;
    if (tdec_net_tcp_connect(&net, r->host, r->port, 0U,
                             r->connect_timeout_ms) != 0)
        return NULL;
    (void)tdec_net_set_recv_timeout(&net, r->recv_timeout_ms);
    if (tdec_deploy_send_f0(&net, r->q, 1U) == 0 &&
        tdec_deploy_recv_p1_out(&net, &r->m1) == 0) {
        r->rc = 0;
    }
    r->tx_bytes = net.total_bytes_sent;
    r->rx_bytes = net.total_bytes_recv;
    tdec_net_close(&net);
    return NULL;
}

int tdec_requester_decap(const tdec_req_endpoints_t *ep, lat_paramset_t ps,
                         uint64_t qid, uint32_t requester_id,
                         const uint8_t *ct, size_t ct_bytes,
                         uint8_t k_out[TDEC_ONLINE_KEY_BYTES],
                         tdec_req_stats_t *stats_out)
{
    lat_params_t params;
    tdec_req_query_t q;
    tdec_p0_to_r_t m0;
    p1_rpc_t p1;
    pthread_t th;
    tdec_net_t net0;
    uint32_t conn_ms, recv_ms;
    uint64_t t0;
    uint64_t p0_tx = 0, p0_rx = 0;
    int th_ok = 0;
    int p0_rc = -1;
    int finish_rc = -1;

    if (k_out)
        memset(k_out, 0, TDEC_ONLINE_KEY_BYTES);
    if (stats_out)
        memset(stats_out, 0, sizeof(*stats_out));

    if (!ep || !ct || !k_out || !ep->p0_host[0] || !ep->p1_host[0] ||
        ep->p0_port == 0U || ep->p1_port == 0U)
        return -1;
    if (lat_params_get(ps, &params) != 0 || ct_bytes != params.ct_bytes)
        return -1;

    conn_ms = ep->connect_timeout_ms ? ep->connect_timeout_ms
                                     : TDEC_REQ_DEFAULT_CONNECT_TIMEOUT_MS;
    recv_ms = ep->recv_timeout_ms ? ep->recv_timeout_ms
                                  : TDEC_REQ_DEFAULT_RECV_TIMEOUT_MS;

    if (tdec_requester_init_query(&q, ps, qid, requester_id, ct, ct_bytes,
                                  0) != 0)
        return -1;

    t0 = tdec_net_now_ns();

    memset(&p1, 0, sizeof(p1));
    p1.host = ep->p1_host;
    p1.port = ep->p1_port;
    p1.connect_timeout_ms = conn_ms;
    p1.recv_timeout_ms = recv_ms;
    p1.q = &q;
    p1.rc = -1;

    th_ok = (pthread_create(&th, NULL, p1_rpc_thread, &p1) == 0);

    memset(&m0, 0, sizeof(m0));
    if (tdec_net_tcp_connect(&net0, ep->p0_host, ep->p0_port, 0U,
                             conn_ms) == 0) {
        (void)tdec_net_set_recv_timeout(&net0, recv_ms);
        if (tdec_deploy_send_f0(&net0, &q, 0U) == 0 &&
            tdec_deploy_recv_p0_out(&net0, &m0) == 0) {
            p0_rc = 0;
        }
        p0_tx = net0.total_bytes_sent;
        p0_rx = net0.total_bytes_recv;
        tdec_net_close(&net0);
    }

    if (th_ok)
        pthread_join(th, NULL);

    if (th_ok && p0_rc == 0 && p1.rc == 0)
        finish_rc = tdec_requester_finish(&q, &m0, &p1.m1, k_out);

    if (stats_out) {
        stats_out->tx_bytes = p0_tx + p1.tx_bytes;
        stats_out->rx_bytes = p0_rx + p1.rx_bytes;
        stats_out->latency_ns = tdec_net_now_ns() - t0;
    }

    if (finish_rc != 0)
        memset(k_out, 0, TDEC_ONLINE_KEY_BYTES);

    OPENSSL_cleanse(&q, sizeof(q));
    OPENSSL_cleanse(&m0, sizeof(m0));
    OPENSSL_cleanse(&p1.m1, sizeof(p1.m1));
    return finish_rc == 0 ? 0 : -1;
}
