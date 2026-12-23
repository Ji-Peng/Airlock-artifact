#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arith.h"

static const char *mode;
static unsigned owner, position, second_position, guess, party;
static int two;
static uint8_t choices[72];
static arith_channel original;
static int consumed, corrected;
static int checkpoint(void *ctx, const uint8_t context[32])
{
    (void)ctx;
    (void)context;
    assert(!consumed);
    consumed = 1;
    return 1;
}
static int wire_recv(void *ctx, void *data, size_t n)
{
    int ok = original.recv(ctx, data, n);
    if (n == 23 * 108)
        corrected = 1;
    return ok;
}
static int record_ot(void *ctx, const uint8_t sid[16],
                     const uint8_t bits[72], uint8_t seeds[72][16])
{
    corrected = 0;
    memcpy(choices, bits, 72);
    return original.ot_recv(ctx, sid, bits, seeds);
}
static int record_send_ot(void *ctx, const uint8_t sid[16],
                          const uint8_t seeds[72][2][16])
{
    corrected = 0;
    return original.ot_send(ctx, sid, seeds);
}
void arith_test_corrections(unsigned dir, uint16_t *u, size_t count)
{
    (void)count;
    if (dir != owner)
        return;
    if (!strcmp(mode, "inconsistent")) {
        u[position] = (uint16_t)((u[position] + 1) % ARITH_Q);
        if (two) {
            unsigned delta = position % 12 == 11 ? 1281 : 1664;
            u[second_position] =
                (uint16_t)((u[second_position] + delta) % ARITH_Q);
        }
    }
    if (!strcmp(mode, "outside"))
        for (unsigned p = 36; p < 72; ++p)
            u[p] = (uint16_t)((u[p] + 1) % ARITH_Q);
    if (!strcmp(mode, "correction_range"))
        u[0] = ARITH_Q;
}
void arith_test_tuple(unsigned dir, const uint16_t *chi, arith_fe *star,
                      arith_fe *tau)
{
    if (dir == owner && !strcmp(mode, "outside")) {
        arith_fe numerator = {{0, 0, 0, 3328, 0, 0}};
        arith_fe denominator = {{1, 0, 0, 3328, 0, 0}}, inverse, coin;
        assert(arith_fe_inverse(&inverse, denominator));
        memcpy(coin.c, chi, 12);
        *star = arith_fe_add(
            *star, arith_fe_mul(coin, arith_fe_mul(numerator, inverse)));
    }
    if (dir != owner || strcmp(mode, "inconsistent"))
        return;
    /* One candidate hash names exactly the guessed key-bit pattern. */
    arith_fe d;
    memcpy(d.c, chi, 12);
    tau[position] = arith_fe_add(tau[position],
                                 arith_fe_scale(d, (uint16_t)(guess & 1)));
    if (two) {
        uint16_t delta = position % 12 == 11 ? 1281 : 1664;
        tau[second_position] = arith_fe_add(
            tau[second_position],
            arith_fe_scale(d, (uint16_t)(delta * ((guess >> 1) & 1))));
    }
}
static uint64_t sent_calls;
static int wire_send(void *ctx, const void *data, size_t n)
{
    /* Corrupt an actual received opening integer without reducing it. */
    if (!strcmp(mode, "range") && n == 2 * 17 + 32 && party == owner) {
        uint8_t buf[2 * 17 + 32];
        memcpy(buf, data, n);
        buf[0] = (uint8_t)ARITH_Q;
        buf[1] = (uint8_t)(ARITH_Q >> 8);
        return original.send(ctx, buf, n);
    }
    if (n == 23 * 108)
        corrected = 1;
    if (n == 16)
        assert(corrected && consumed);
    ++sent_calls;
    return original.send(ctx, data, n);
}
static arith_session *make_session(arith_channel channel, size_t n,
                                   unsigned id)
{
    consumed = 0;
    corrected = 0;
    arith_options o = {0};
    o.party = party;
    o.count = n;
    o.consume = checkpoint;
    o.instance[0] = (uint8_t)id;
    o.instance[1] = (uint8_t)(id >> 8);
    if (!strcmp(mode, "context") && party)
        o.instance[4] = 1;
    return arith_create(&o, channel);
}
int main(int argc, char **argv)
{
    if (argc != 4 && argc != 5)
        return 2;
    party = (unsigned)atoi(argv[1]);
    int port = atoi(argv[2]);
    mode = argv[3];
    arith_net *net = arith_net_connect(party, "127.0.0.1", port);
    assert(net);
    original = arith_net_channel(net);
    arith_channel channel = original;
    channel.ot_recv = record_ot;
    channel.ot_send = record_send_ot;
    channel.send = wire_send;
    channel.recv = wire_recv;
    unsigned first_owner = argc == 5 ? (unsigned)atoi(argv[4]) : 0;
    unsigned rounds = !strcmp(mode, "inconsistent") ? 384 : 1;
    unsigned accepted = 0, trials = 0;
    for (unsigned k = 0; k < rounds; ++k) {
        owner = (k + first_owner) % 2;
        position = (k / 2) % 72;
        second_position = (position / 12) * 12 + (position % 12 + 1) % 12;
        two = k >= 288;
        guess = (k / 144) % 4;
        arith_session *s = make_session(channel, 17, k);
        if (!strcmp(mode, "context")) {
            assert(!s);
            puts("context mismatch rejected");
            break;
        }
        assert(s);
        uint16_t values[17], opened[17];
        arith_share a[17];
        for (unsigned i = 0; i < 17; ++i)
            values[i] = (uint16_t)((i * 197 + party * 97) % ARITH_Q);
        int ok = arith_commit(s, values, a);
        if (!strcmp(mode, "inconsistent")) {
            if (party != owner) {
                int predicted = choices[position] == (guess & 1);
                if (two)
                    predicted &=
                        choices[second_position] == ((guess >> 1) & 1);
                assert(ok == predicted);
            }
            accepted += (unsigned)ok;
            ++trials;
            if (!ok)
                assert(!arith_alive(s));
            arith_destroy(s);
            continue;
        }
        if (!strcmp(mode, "outside")) {
            assert(!ok && !arith_alive(s));
            arith_destroy(s);
            break;
        }
        if (!strcmp(mode, "correction_range")) {
            assert(!ok);
            assert(!arith_alive(s));
            arith_destroy(s);
            break;
        }
        assert(ok && arith_alive(s));
        if (!strcmp(mode, "mask_reuse")) {
            uint64_t before = sent_calls;
            assert(!arith_commit(s, values, a));
            assert(!arith_alive(s));
            assert(sent_calls == before && consumed == 1);
            arith_destroy(s);
            puts("second batch refused before traffic");
            break;
        }
        if (!strcmp(mode, "forged") && party == owner)
            a[0].mac.c[3] ^= 1;
        ok = arith_open(s, 10, a, 17, opened);
        if (!strcmp(mode, "forged") || !strcmp(mode, "range")) {
            assert(!ok);
            assert(!arith_alive(s));
            assert(!arith_share_public(s, a, a, 1));
            arith_destroy(s);
            break;
        }
        assert(ok);
        for (unsigned i = 0; i < 17; ++i)
            assert(opened[i] == (2 * i * 197 + 97) % ARITH_Q);
        /* Alias-safe addition, public scaling, and party-0 public
         * constant. */
        arith_share sum[17];
        for (unsigned i = 0; i < 17; ++i) {
            arith_share_add(sum + i, a + i, a + (16 - i));
            assert(arith_share_scale(sum + i, sum + i, 3317));
            assert(arith_share_public(s, sum + i, sum + i, 1234));
        }
        assert(arith_open(s, 11, sum, 17, opened));
        for (unsigned i = 0; i < 17; ++i)
            assert(opened[i] ==
                   ((16 * 197 + 97) * 2u * 3317 + 1234) % ARITH_Q);
        assert(!arith_share_scale(sum, a, ARITH_Q));
        arith_destroy(s);
    }
    if (trials) {
        /* Includes canonical top bits: biased toward zero by design. */
        assert(accepted > 100 && accepted < 250);
        printf(
            "selective failure: %u/%u accepted, every decision equals the "
            "guessed bit pattern\n",
            accepted, trials);
    }
    arith_net_close(net);
    puts("PASS");
    return 0;
}
