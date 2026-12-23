#define _POSIX_C_SOURCE 200809L
/* Two-process driver for the conversion proof: honest and adversarial
 * provers, and the benchmark (both proof directions on one preprocessing
 * session). Usage: conv_proto party port mode n trials [m t]. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "arith.h"
#include "conv.h"
#include "net.h"
#include "prep.h"

extern int conv_test_forge;
extern uint64_t conv_test_flip;

#define CHECK(x)                                                   \
    do {                                                           \
        if (!(x)) {                                                \
            fprintf(stderr, "check failed: %s:%d: %s\n", __FILE__, \
                    __LINE__, #x);                                 \
            exit(2);                                               \
        }                                                          \
    } while (0)

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + 1e-9 * (double)ts.tv_nsec;
}
static uint64_t rng = 0x243f6a8885a308d3ULL;
static uint64_t rnd(void)
{
    rng ^= rng >> 12;
    rng ^= rng << 25;
    rng ^= rng >> 27;
    return rng * 2685821657736338717ULL;
}
static int net_send(void *ctx, const void *p, size_t n)
{
    return tdec_net_send(ctx, p, n) == 0;
}
static int net_recv(void *ctx, void *p, size_t n)
{
    return tdec_net_recv(ctx, p, n) == 0;
}
static int net_flush(void *ctx)
{
    (void)ctx;
    return 1;
}
static int consumed;
static int consume(void *ctx, const uint8_t context[32])
{
    (void)ctx;
    (void)context;
    if (consumed)
        return 0;
    consumed = 1;
    return 1;
}

int main(int argc, char **argv)
{
    CHECK(argc >= 6);
    const unsigned party = (unsigned)atoi(argv[1]);
    const unsigned port = (unsigned)atoi(argv[2]);
    const char *mode = argv[3];
    const size_t n = (size_t)atol(argv[4]);
    const unsigned trials = (unsigned)atoi(argv[5]);
    const unsigned m = argc > 6 ? (unsigned)atoi(argv[6]) : 1024;
    const unsigned t = argc > 7 ? (unsigned)atoi(argv[7]) : 7;
    const int bench = !strcmp(mode, "bench");
    const int honest = bench || !strcmp(mode, "honest");
    CHECK(party <= 1 && trials >= 1);
    conv_params params;
    memset(&params, 0, sizeof(params));
    params.n = n;
    params.m = m;
    params.t = t;
    CHECK(conv_params_valid(&params));
    const size_t total = n + t;
    const uint64_t fresh_bound = conv_fresh_bound(&params);
    const size_t per_trial = CONV_BITS * total + (size_t)fresh_bound;
    /* Separate seeds per party for the prover's choices. */
    rng ^= (uint64_t)(party + 1) * 0x9e3779b97f4a7c15ULL ^
           (uint64_t)time(NULL);

    double tp = now();
    prep_options o;
    memset(&o, 0, sizeof(o));
    o.party = party;
    o.workers = 4;
    o.port = port;
    o.peer_ipv4 = "127.0.0.1";
    o.masks = per_trial * trials;
    o.triples = 0;
    o.mode = PREP_BANK;
    prep_session *s = prep_create(&o);
    CHECK(s);
    prep_stats ps;
    prep_get_stats(s, &ps);
    tp = now() - tp;
    const gc_block delta = prep_delta(s);
    arith_net *an = arith_net_connect(party, "127.0.0.1", (int)port + 3);
    CHECK(an);
    tdec_net_t net;
    memset(&net, 0, sizeof(net));
    CHECK(party == 0
              ? tdec_net_tcp_server(&net, "127.0.0.1",
                                    (uint16_t)(port + 4), 0) == 0
              : tdec_net_tcp_connect(&net, "127.0.0.1",
                                     (uint16_t)(port + 4), 1, 10000) == 0);
    conv_channel io = {&net, net_send, net_recv, net_flush};

    prep_bit *bits = malloc(CONV_BITS * total * sizeof(*bits));
    uint8_t *xbits = malloc(CONV_BITS * total);
    uint16_t *values = malloc(total * sizeof(*values));
    arith_share *shares = malloc(total * sizeof(*shares));
    CHECK(bits && xbits && values && shares);
    unsigned accepted = 0;
    printf(
        "{\"fresh_bound\": %llu, \"masks\": %zu, \"prep_seconds\": %.3f, "
        "\"prep_sent\": %llu, \"prep_received\": %llu}\n",
        (unsigned long long)fresh_bound, (size_t)o.masks, tp,
        (unsigned long long)ps.sent, (unsigned long long)ps.received);
    for (unsigned trial = 0; trial < trials; ++trial) {
        const prep_bit *region = prep_masks(s) + (size_t)trial * per_trial;
        memcpy(bits, region, CONV_BITS * total * sizeof(*bits));
        const prep_bit *fresh = region + CONV_BITS * total;
        /* Values below q; the arithmetic commitment always holds them. */
        for (size_t v = 0; v < total; ++v)
            values[v] = (uint16_t)(rnd() % 3329);
        const unsigned dirs = bench ? 2 : 1;
        size_t cheat = (size_t)(rnd() % total);
        if (!strcmp(mode, "plus_q"))
            values[cheat] = (uint16_t)(rnd() % (4096 - 3329));
        /* Bits: own share committed to the chosen pattern. */
        for (size_t v = 0; v < total; ++v) {
            unsigned x = values[v];
            if (v == cheat) {
                if (!strcmp(mode, "plus_one") || !strcmp(mode, "forge") ||
                    !strcmp(mode, "open_forge"))
                    x = (x + 1) & 4095;
                else if (!strcmp(mode, "minus_one"))
                    x = (x + 4095) & 4095;
                else if (!strcmp(mode, "plus_q"))
                    x = x + 3329;
                else if (!strcmp(mode, "bit_flip"))
                    x ^= 1u << (rnd() % 12);
            }
            for (unsigned j = 0; j < CONV_BITS; ++j)
                xbits[CONV_BITS * v + j] = (uint8_t)((x >> j) & 1);
        }
        uint64_t c0 = net.total_bytes_sent;
        for (unsigned d = 0; d < dirs; ++d) {
            if (party == d)
                CHECK(conv_commit_bits_send(io, bits, xbits,
                                            CONV_BITS * total));
            else
                CHECK(conv_commit_bits_recv(io, delta, bits,
                                            CONV_BITS * total));
        }
        uint64_t commit_bits_sent = net.total_bytes_sent - c0;
        uint64_t a0s, a0r, a1s, a1r;
        arith_net_counters(an, &a0s, &a0r);
        arith_options ao;
        memset(&ao, 0, sizeof(ao));
        ao.party = party;
        ao.count = total;
        ao.instance[0] = (uint8_t)trial;
        ao.instance[1] = 0xc0;
        ao.consume = consume;
        consumed = 0;
        double ta = now();
        arith_session *as = arith_create(&ao, arith_net_channel(an));
        CHECK(as);
        CHECK(arith_commit(as, values, shares));
        /* The prover claims value + 1 after committing value: only the
         * MAC check of the owned opening can detect it. */
        if (!strcmp(mode, "open_forge") && party == 0)
            shares[cheat].value =
                (uint16_t)((shares[cheat].value + 1) % 3329);
        ta = now() - ta;
        arith_net_counters(an, &a1s, &a1r);
        const uint64_t arith_commit_sent = a1s - a0s;
        for (unsigned d = 0; d < dirs; ++d) {
            params.prover = d;
            params.label = 0x636f6e76u + d;
            memset(params.context, 0, 32);
            params.context[0] = (uint8_t)trial;
            conv_stats st;
            conv_test_forge = !strcmp(mode, "forge") && party == d;
            conv_test_flip = !strcmp(mode, "flip_and") && party == d
                                 ? rnd() % (fresh_bound / 2)
                                 : UINT64_MAX;
            uint64_t b0s, b0r, b1s, b1r;
            arith_net_counters(an, &b0s, &b0r);
            int ok;
            if (party == d)
                ok = conv_prove(&params, io, as, bits, shares, fresh,
                                (size_t)fresh_bound, &st);
            else
                ok = conv_verify(&params, io, as, delta, bits, shares,
                                 fresh, (size_t)fresh_bound, &st);
            arith_net_counters(an, &b1s, &b1r);
            accepted += (unsigned)ok;
            printf(
                "{\"trial\": %u, \"direction\": %u, \"role\": \"%s\", "
                "\"accept\": %d, \"fail\": %d, \"zero_ok\": %d, "
                "\"check_ok\": %d, \"ands\": %llu, "
                "\"fresh_used\": %llu, \"conv_sent\": %llu, "
                "\"conv_received\": %llu, \"open_sent\": %llu, "
                "\"commit_bits_sent\": %llu, \"arith_commit_sent\": %llu, "
                "\"arith_commit_seconds\": %.3f, \"seconds\": %.4f, "
                "\"seconds_pass1\": %.4f, \"seconds_check\": %.4f}\n",
                trial, d, party == d ? "prover" : "verifier", ok, st.fail,
                st.zero_ok, st.check_ok, (unsigned long long)st.ands,
                (unsigned long long)st.fresh_used,
                (unsigned long long)st.sent,
                (unsigned long long)st.received,
                (unsigned long long)(b1s - b0s),
                (unsigned long long)(d == 0 ? commit_bits_sent : 0),
                (unsigned long long)(d == 0 ? arith_commit_sent : 0), ta,
                st.seconds_total, st.seconds_prover_pass1,
                st.seconds_check);
            fflush(stdout);
            if (!arith_alive(as))
                break;
        }
        arith_destroy(as);
    }
    const unsigned runs = trials * (bench ? 2 : 1);
    const int pass = honest ? accepted == runs : accepted == 0;
    /* The verdict line precedes teardown so that a supervisor can tell a
     * protocol result from a transport or teardown failure. */
    printf("%s: %u of %u accepted%s\n", pass ? "PASS" : "FAIL", accepted,
           runs, honest ? "" : " (cheating prover)");
    fflush(stdout);
    tdec_net_close(&net);
    arith_net_close(an);
    prep_destroy(s);
    free(bits);
    free(xbits);
    free(values);
    free(shares);
    return pass ? 0 : 1;
}
