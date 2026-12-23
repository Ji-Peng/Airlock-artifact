#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "arith.h"

static int consumed;
static int checkpoint(void *ctx, const uint8_t context[32])
{
    (void)ctx;
    (void)context;
    if (consumed)
        return 0;
    consumed = 1;
    return 1;
}
static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + 1e-9 * (double)t.tv_nsec;
}
int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    arith_options o = {0};
    o.consume = checkpoint;
    o.party = (unsigned)atoi(argv[1]);
    int port = atoi(argv[2]);
    o.count = (size_t)strtoull(argv[3], NULL, 10);
    if (!o.count || o.count > ARITH_MAX_VALUES)
        return 2;
    uint16_t *v = calloc(o.count, sizeof(*v));
    arith_share *a = calloc(o.count, sizeof(*a));
    if (!v || !a)
        return 2;
    for (size_t i = 0; i < o.count; ++i)
        v[i] = (uint16_t)(i % ARITH_Q);
    double start = now();
    arith_net *net = arith_net_connect(o.party, "127.0.0.1", port);
    if (!net)
        return 2;
    arith_session *s = arith_create(&o, arith_net_channel(net));
    if (!s || !arith_commit(s, v, a))
        return 1;
    double elapsed = now() - start;
    uint64_t sent, received;
    arith_net_counters(net, &sent, &received);
    printf(
        "{\"party\":%u,\"count\":%zu,\"sent\":%llu,\"received\":%llu,"
        "\"seconds\":%.9f}\n",
        o.party, o.count, (unsigned long long)sent,
        (unsigned long long)received, elapsed);
    arith_destroy(s);
    arith_net_close(net);
    free(v);
    free(a);
    return 0;
}
