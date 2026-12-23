/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Unit tests for the two-party network transport library (src/net/).
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "net.h"

#define CHECK(cond)                                                 \
    do {                                                            \
        if (!(cond)) {                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, \
                    #cond);                                         \
            exit(1);                                                \
        }                                                           \
    } while (0)

static void fill_pattern(uint8_t *buf, size_t len, uint32_t seed)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        buf[i] = (uint8_t)((i * 131U + seed * 17U + 29U) & 0xFFU);
    }
}

typedef struct {
    tdec_net_t *net;
    const uint8_t *buf;
    size_t len;
    uint64_t t_send_start_ns;
    int rc;
} frame_sender_args_t;

static void *frame_sender_thread(void *arg)
{
    frame_sender_args_t *a = (frame_sender_args_t *)arg;
    a->t_send_start_ns = tdec_net_now_ns();
    a->rc = tdec_net_send_frame(a->net, a->buf, a->len);
    return NULL;
}

typedef struct {
    tdec_net_t *net;
    const uint8_t *tx;
    size_t tx_len;
    uint8_t *rx;
    size_t rx_len;
    int rc;
} exchange_args_t;

static void *exchange_thread(void *arg)
{
    exchange_args_t *a = (exchange_args_t *)arg;
    a->rc = tdec_net_exchange(a->net, a->tx, a->tx_len, a->rx, a->rx_len);
    return NULL;
}

typedef struct {
    tdec_net_t *net;
    int listen_fd;
    uint8_t party_id;
    int rc;
} accept_args_t;

static void *accept_thread(void *arg)
{
    accept_args_t *a = (accept_args_t *)arg;
    a->rc = tdec_net_tcp_accept(a->net, a->listen_fd, a->party_id);
    return NULL;
}

static void test_loopback_frames(void)
{
    static const size_t sizes[] = {0U, 1U, 4096U, 16U * 1024U * 1024U};
    tdec_net_t p0;
    tdec_net_t p1;
    size_t i;

    CHECK(tdec_net_loopback_pair(&p0, &p1) == 0);
    CHECK(p0.party_id == 0U);
    CHECK(p1.party_id == 1U);
    CHECK(tdec_net_set_rx_link(&p0, NULL) == 0);
    CHECK(tdec_net_set_rx_link(&p1, NULL) == 0);

    for (i = 0U; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t len = sizes[i];
        uint8_t *tx = (len > 0U) ? (uint8_t *)malloc(len) : NULL;
        uint8_t *rx = (len > 0U) ? (uint8_t *)malloc(len) : NULL;
        size_t got = (size_t)-1;
        pthread_t tid;
        frame_sender_args_t sa;

        if (len > 0U) {
            CHECK(tx != NULL && rx != NULL);
            fill_pattern(tx, len, (uint32_t)(i + 1U));
            memset(rx, 0, len);
        }

        sa.net = &p0;
        sa.buf = tx;
        sa.len = len;
        sa.t_send_start_ns = 0ULL;
        sa.rc = -1;
        CHECK(pthread_create(&tid, NULL, frame_sender_thread, &sa) == 0);

        CHECK(tdec_net_recv_frame(&p1, rx, len, &got) == 0);
        CHECK(pthread_join(tid, NULL) == 0);
        CHECK(sa.rc == 0);
        CHECK(got == len);
        if (len > 0U) {
            CHECK(memcmp(tx, rx, len) == 0);
        }

        free(tx);
        free(rx);
    }

    /* Verify reverse direction (p1 -> p0) and undersized buffer rejection.
     */
    {
        uint8_t tx[64];
        uint8_t rx[64];
        uint8_t small[8];
        size_t got = 0U;
        fill_pattern(tx, sizeof(tx), 99U);
        CHECK(tdec_net_send_frame(&p1, tx, sizeof(tx)) == 0);
        CHECK(tdec_net_recv_frame(&p0, rx, sizeof(rx), &got) == 0);
        CHECK(got == sizeof(tx));
        CHECK(memcmp(tx, rx, sizeof(tx)) == 0);

        CHECK(tdec_net_send_frame(&p0, tx, sizeof(tx)) == 0);
        CHECK(tdec_net_recv_frame(&p1, small, sizeof(small), &got) == -1);
    }

    tdec_net_close(&p0);
    tdec_net_close(&p1);
    tdec_net_close(&p0);
}

static void test_counters_and_flights(void)
{
    tdec_net_t p0;
    tdec_net_t p1;
    tdec_net_round_stats_t r0;
    tdec_net_round_stats_t r1;
    tdec_net_flight_stats_t f_end;
    uint8_t tx1[100];
    uint8_t rx1[100];
    uint8_t tx2[32];
    uint8_t tx3[64];
    uint8_t rx2[64];
    size_t got = 0U;

    CHECK(tdec_net_loopback_pair(&p0, &p1) == 0);
    CHECK(tdec_net_set_rx_link(&p0, NULL) == 0);
    CHECK(tdec_net_set_rx_link(&p1, NULL) == 0);

    fill_pattern(tx1, sizeof(tx1), 1U);
    fill_pattern(tx2, sizeof(tx2), 2U);
    fill_pattern(tx3, sizeof(tx3), 3U);

    /* Unlabelled round (legacy per-round accounting). */
    CHECK(tdec_net_send_frame(&p0, tx1, sizeof(tx1)) == 0);
    CHECK(tdec_net_recv_frame(&p1, rx1, sizeof(rx1), &got) == 0);
    CHECK(got == sizeof(tx1));
    CHECK(memcmp(tx1, rx1, sizeof(tx1)) == 0);

    tdec_net_end_round(&p0, &r0);
    tdec_net_end_round(&p1, &r1);
    CHECK(p0.round_count == 1ULL && p0.rounds_recorded == 1U);
    CHECK(p0.flight_count == 0ULL && p0.flights_recorded == 0U);
    CHECK(r0.payload_bytes_sent == 100ULL);
    CHECK(r0.wire_bytes_sent == 104ULL);
    CHECK(r0.bytes_sent == 104ULL);
    CHECK(r0.bytes_recv == 0ULL);
    CHECK(r0.label[0] == '\0');
    CHECK(r1.payload_bytes_recv == 100ULL);
    CHECK(r1.wire_bytes_recv == 104ULL);
    CHECK(r1.bytes_recv == 104ULL);
    CHECK(r1.label[0] == '\0');

    /* Labelled flight spanning two frames. */
    CHECK(tdec_net_flight_begin(&p0, "commit") == 0);
    CHECK(tdec_net_flight_begin(&p1, "commit") == 0);
    CHECK(tdec_net_send_frame(&p0, tx2, sizeof(tx2)) == 0);
    CHECK(tdec_net_send_frame(&p0, tx3, sizeof(tx3)) == 0);
    CHECK(tdec_net_recv_frame(&p1, rx2, sizeof(rx2), &got) == 0);
    CHECK(got == sizeof(tx2));
    CHECK(memcmp(tx2, rx2, sizeof(tx2)) == 0);
    CHECK(tdec_net_recv_frame(&p1, rx2, sizeof(rx2), &got) == 0);
    CHECK(got == sizeof(tx3));
    CHECK(memcmp(tx3, rx2, sizeof(tx3)) == 0);

    tdec_net_end_round(&p0, &r0);
    tdec_net_end_round(&p1, &r1);
    CHECK(strcmp(r0.label, "commit") == 0);
    CHECK(r0.payload_bytes_sent == 96ULL);
    CHECK(r0.wire_bytes_sent == 104ULL);
    CHECK(p0.flights_recorded == 1U && p0.flight_count == 1ULL);
    CHECK(strcmp(p0.flights[0].label, "commit") == 0);
    CHECK(p0.flights[0].payload_bytes_sent == 96ULL);
    CHECK(p0.flights[0].wire_bytes_sent == 104ULL);
    CHECK(p0.flights[0].bytes_sent == 104ULL);
    CHECK(p0.flights[0].bytes_recv == 0ULL);
    CHECK(p1.flights_recorded == 1U);
    CHECK(strcmp(p1.flights[0].label, "commit") == 0);
    CHECK(p1.flights[0].payload_bytes_recv == 96ULL);
    CHECK(p1.flights[0].wire_bytes_recv == 104ULL);

    /* Second labelled flight with simultaneous bidirectional exchange. */
    {
        uint8_t ex_tx0[512];
        uint8_t ex_rx0[256];
        uint8_t ex_tx1[256];
        uint8_t ex_rx1[512];
        pthread_t tid;
        exchange_args_t ea;

        fill_pattern(ex_tx0, sizeof(ex_tx0), 10U);
        fill_pattern(ex_tx1, sizeof(ex_tx1), 11U);
        memset(ex_rx0, 0, sizeof(ex_rx0));
        memset(ex_rx1, 0, sizeof(ex_rx1));

        CHECK(tdec_net_flight_begin(&p0, "open") == 0);
        CHECK(tdec_net_flight_begin(&p1, "open") == 0);

        ea.net = &p1;
        ea.tx = ex_tx1;
        ea.tx_len = sizeof(ex_tx1);
        ea.rx = ex_rx1;
        ea.rx_len = sizeof(ex_rx1);
        ea.rc = -1;
        CHECK(pthread_create(&tid, NULL, exchange_thread, &ea) == 0);
        CHECK(tdec_net_exchange(&p0, ex_tx0, sizeof(ex_tx0), ex_rx0,
                                sizeof(ex_rx0)) == 0);
        CHECK(pthread_join(tid, NULL) == 0);
        CHECK(ea.rc == 0);
        CHECK(memcmp(ex_rx0, ex_tx1, sizeof(ex_tx1)) == 0);
        CHECK(memcmp(ex_rx1, ex_tx0, sizeof(ex_tx0)) == 0);

        CHECK(p0.flights_recorded == 2U && p0.flight_count == 2ULL);
        CHECK(strcmp(p0.flights[0].label, "commit") == 0);
        CHECK(p0.flights[0].wire_bytes_sent == 104ULL);
        CHECK(strcmp(p0.flights[1].label, "open") == 0);
        CHECK(p0.flights[1].payload_bytes_sent == 512ULL);
        CHECK(p0.flights[1].payload_bytes_recv == 256ULL);
        CHECK(p0.flights[1].wire_bytes_sent == 512ULL);
        CHECK(p0.flights[1].wire_bytes_recv == 256ULL);
        CHECK(p0.round_count == 3ULL && p0.rounds_recorded == 3U);
        CHECK(strcmp(p0.rounds[2].label, "open") == 0);
        CHECK(p0.exchanges == 1ULL && p0.sync_rtts == 1ULL);

        tdec_net_flight_end(&p0, &f_end);
        CHECK(strcmp(f_end.label, "open") == 0);
        CHECK(f_end.bytes_sent == 512ULL && f_end.bytes_recv == 256ULL);
        tdec_net_flight_end(&p1, NULL);
    }

    /* Traffic after flight_end must not alter recorded flight entries. */
    {
        uint8_t raw_tx[16];
        uint8_t raw_rx[16];
        fill_pattern(raw_tx, sizeof(raw_tx), 20U);
        CHECK(tdec_net_send(&p0, raw_tx, sizeof(raw_tx)) == 0);
        CHECK(tdec_net_recv(&p1, raw_rx, sizeof(raw_rx)) == 0);
        CHECK(memcmp(raw_tx, raw_rx, sizeof(raw_tx)) == 0);
        CHECK(p0.flights[1].bytes_sent == 512ULL);
        CHECK(p0.total_payload_bytes_sent ==
              100ULL + 96ULL + 512ULL + 16ULL);
        CHECK(p0.total_wire_bytes_sent ==
              104ULL + 104ULL + 512ULL + 16ULL);
        CHECK(p0.total_bytes_sent == p0.total_wire_bytes_sent);
        CHECK(p0.total_bytes_recv == 256ULL);
    }

    tdec_net_reset_stats(&p0);
    CHECK(p0.total_bytes_sent == 0ULL);
    CHECK(p0.total_bytes_recv == 0ULL);
    CHECK(p0.round_count == 0ULL && p0.rounds_recorded == 0U);
    CHECK(p0.flight_count == 0ULL && p0.flights_recorded == 0U);
    CHECK(p0.flight_active == 0);

    tdec_net_close(&p0);
    tdec_net_close(&p1);
}

static void test_wan_emulator(void)
{
    const size_t payload_len = 1024U * 1024U;
    const uint64_t wire_bytes =
        (uint64_t)payload_len + (uint64_t)TDEC_NET_FRAME_HDR_BYTES;
    tdec_net_link_t link;
    tdec_net_link_state_t st;
    tdec_net_profile_t prof;
    tdec_net_t p0;
    tdec_net_t p1;
    uint8_t *tx;
    uint8_t *rx;
    uint64_t expected_ser_ns;
    uint64_t expected_ns;
    uint64_t deliver_ns;
    uint64_t t_done_ns;
    uint64_t elapsed_ns;
    uint64_t lo_ns;
    uint64_t hi_ns;
    size_t got = 0U;
    pthread_t tid;
    frame_sender_args_t sa;

    /* Check named profiles. */
    CHECK(tdec_net_profile_from_name("none", &prof) == 0);
    CHECK(tdec_net_profile_from_name("lan", &prof) == 0);
    CHECK(tdec_net_profile_from_name("wan50", &prof) == 0);
    CHECK(prof.p0_to_p1.delay_ns == 25ULL * 1000000ULL);
    CHECK(prof.p0_to_p1.bandwidth_bps == 400ULL * 1000000ULL);
    CHECK(tdec_net_profile_from_name("mobile", &prof) == 0);
    CHECK(prof.p0_to_p1.bandwidth_bps == 50ULL * 1000000ULL);
    CHECK(prof.p1_to_p0.bandwidth_bps == 200ULL * 1000000ULL);
    CHECK(tdec_net_profile_from_name("unknown", &prof) == -1);

    /* Configure 25 ms one-way delay and 100 Mbit/s bandwidth. */
    memset(&link, 0, sizeof(link));
    link.delay_ns = 25ULL * 1000000ULL;
    link.bandwidth_bps = 100ULL * 1000000ULL;
    link.jitter_ns = 0ULL;
    link.seed = 0ULL;

    expected_ser_ns = tdec_net_ser_ns(wire_bytes, link.bandwidth_bps);
    expected_ns = link.delay_ns + expected_ser_ns;
    CHECK(expected_ser_ns == 83886400ULL);
    CHECK(expected_ns == 108886400ULL);

    tdec_net_link_state_init(&st, 0ULL, 0U, 1U);
    deliver_ns =
        tdec_net_link_deliver_ns(&link, &st, 1000000000ULL, wire_bytes);
    CHECK(deliver_ns == 1000000000ULL + expected_ns);

    /* Measure real delivery time over loopback for one 1 MiB frame. */
    tx = (uint8_t *)malloc(payload_len);
    rx = (uint8_t *)malloc(payload_len);
    CHECK(tx != NULL && rx != NULL);
    fill_pattern(tx, payload_len, 42U);
    memset(rx, 0, payload_len);

    CHECK(tdec_net_loopback_pair(&p0, &p1) == 0);
    CHECK(tdec_net_set_rx_link(&p0, NULL) == 0);
    CHECK(tdec_net_set_rx_link(&p1, &link) == 0);

    sa.net = &p0;
    sa.buf = tx;
    sa.len = payload_len;
    sa.t_send_start_ns = 0ULL;
    sa.rc = -1;
    CHECK(pthread_create(&tid, NULL, frame_sender_thread, &sa) == 0);

    CHECK(tdec_net_recv_frame(&p1, rx, payload_len, &got) == 0);
    t_done_ns = tdec_net_now_ns();
    CHECK(pthread_join(tid, NULL) == 0);
    CHECK(sa.rc == 0);
    CHECK(got == payload_len);
    CHECK(memcmp(tx, rx, payload_len) == 0);

    CHECK(t_done_ns > sa.t_send_start_ns);
    elapsed_ns = t_done_ns - sa.t_send_start_ns;
    lo_ns = expected_ns - (expected_ns / 10ULL);
    hi_ns = expected_ns + (expected_ns / 10ULL);
    if (elapsed_ns < lo_ns || elapsed_ns > hi_ns) {
        fprintf(stderr,
                "WAN delivery time out of 10%% band: got %" PRIu64
                " ns, expected %" PRIu64 " ns [%" PRIu64 ", %" PRIu64
                "]\n",
                elapsed_ns, expected_ns, lo_ns, hi_ns);
        exit(1);
    }

    free(tx);
    free(rx);
    tdec_net_close(&p0);
    tdec_net_close(&p1);
}

static void test_tcp_ephemeral(void)
{
    const size_t msg_len = 65536U;
    int listen_fd = -1;
    uint16_t port = 0U;
    tdec_net_t srv;
    tdec_net_t cli;
    accept_args_t aa;
    exchange_args_t ea;
    pthread_t tid;
    uint8_t *tx_srv;
    uint8_t *rx_srv;
    uint8_t *tx_cli;
    uint8_t *rx_cli;

    CHECK(tdec_net_tcp_listen("127.0.0.1", 0U, &listen_fd, &port) == 0);
    CHECK(listen_fd >= 0);
    CHECK(port > 0U);

    aa.net = &srv;
    aa.listen_fd = listen_fd;
    aa.party_id = 0U;
    aa.rc = -1;
    CHECK(pthread_create(&tid, NULL, accept_thread, &aa) == 0);

    CHECK(tdec_net_tcp_connect(&cli, "127.0.0.1", port, 1U, 5000U) == 0);
    CHECK(pthread_join(tid, NULL) == 0);
    close(listen_fd);
    CHECK(aa.rc == 0);

    CHECK(tdec_net_set_rx_link(&srv, NULL) == 0);
    CHECK(tdec_net_set_rx_link(&cli, NULL) == 0);

    tx_srv = (uint8_t *)malloc(msg_len);
    rx_srv = (uint8_t *)malloc(msg_len);
    tx_cli = (uint8_t *)malloc(msg_len);
    rx_cli = (uint8_t *)malloc(msg_len);
    CHECK(tx_srv != NULL && rx_srv != NULL && tx_cli != NULL &&
          rx_cli != NULL);
    fill_pattern(tx_srv, msg_len, 7U);
    fill_pattern(tx_cli, msg_len, 8U);
    memset(rx_srv, 0, msg_len);
    memset(rx_cli, 0, msg_len);

    CHECK(tdec_net_flight_begin(&srv, "tcp_round") == 0);
    CHECK(tdec_net_flight_begin(&cli, "tcp_round") == 0);

    ea.net = &srv;
    ea.tx = tx_srv;
    ea.tx_len = msg_len;
    ea.rx = rx_srv;
    ea.rx_len = msg_len;
    ea.rc = -1;
    CHECK(pthread_create(&tid, NULL, exchange_thread, &ea) == 0);

    CHECK(tdec_net_exchange(&cli, tx_cli, msg_len, rx_cli, msg_len) == 0);
    CHECK(pthread_join(tid, NULL) == 0);
    CHECK(ea.rc == 0);

    CHECK(memcmp(rx_srv, tx_cli, msg_len) == 0);
    CHECK(memcmp(rx_cli, tx_srv, msg_len) == 0);
    CHECK(cli.total_bytes_sent == (uint64_t)msg_len);
    CHECK(cli.total_bytes_recv == (uint64_t)msg_len);
    CHECK(srv.flights_recorded == 1U);
    CHECK(strcmp(srv.flights[0].label, "tcp_round") == 0);
    CHECK(srv.flights[0].bytes_sent == (uint64_t)msg_len);
    CHECK(srv.flights[0].bytes_recv == (uint64_t)msg_len);

    free(tx_srv);
    free(rx_srv);
    free(tx_cli);
    free(rx_cli);
    tdec_net_close(&srv);
    tdec_net_close(&cli);
}

static void test_recv_timeout(void)
{
    tdec_net_t p0;
    tdec_net_t p1;
    uint8_t buf[32];
    size_t got = 0U;
    uint64_t t0;
    uint64_t t1;
    int rc;

    CHECK(tdec_net_loopback_pair(&p0, &p1) == 0);
    CHECK(tdec_net_set_rx_link(&p0, NULL) == 0);
    CHECK(tdec_net_set_rx_link(&p1, NULL) == 0);
    CHECK(tdec_net_set_recv_timeout(&p1, 50U) == 0);

    t0 = tdec_net_now_ns();
    errno = 0;
    rc = tdec_net_recv(&p1, buf, sizeof(buf));
    t1 = tdec_net_now_ns();
    CHECK(rc == -1);
    CHECK(errno == ETIMEDOUT);
    CHECK(t1 > t0);
    CHECK((t1 - t0) >= 40ULL * 1000000ULL);
    CHECK((t1 - t0) < 2000ULL * 1000000ULL);

    t0 = tdec_net_now_ns();
    errno = 0;
    rc = tdec_net_recv_frame(&p1, buf, sizeof(buf), &got);
    t1 = tdec_net_now_ns();
    CHECK(rc == -1);
    CHECK(errno == ETIMEDOUT);
    CHECK(t1 > t0);
    CHECK((t1 - t0) >= 40ULL * 1000000ULL);
    CHECK((t1 - t0) < 2000ULL * 1000000ULL);

    tdec_net_close(&p0);
    tdec_net_close(&p1);
}

int main(void)
{
    test_loopback_frames();
    test_counters_and_flights();
    test_wan_emulator();
    test_tcp_ephemeral();
    test_recv_timeout();
    printf("tdec_net: all tests passed\n");
    return 0;
}
