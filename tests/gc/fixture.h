#ifndef GC_FIXTURE_H
#define GC_FIXTURE_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gc.h"
#define CHECK(x)                                                         \
    do {                                                                 \
        if (!(x)) {                                                      \
            fprintf(stderr, "check failed: %s at %s:%d\n", #x, __FILE__, \
                    __LINE__);                                           \
            exit(1);                                                     \
        }                                                                \
    } while (0)
/* Deterministic test-only material. It has no cryptographic entropy. */
static uint64_t rng_state = 0x123456789abcdef0ULL;
static uint64_t random64(void)
{
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 2685821657736338717ULL;
}
static gc_block random_block(void)
{
    gc_block x = {random64(), random64()};
    return x;
}
static void *allocate(size_t n, size_t s)
{
    CHECK(!s || n <= SIZE_MAX / s);
    void *p = calloc(n ? n : 1, s);
    CHECK(p);
    return p;
}
typedef struct {
    gc_block mac[2], key[2];
    uint8_t bit[2];
} test_share;
static test_share share_generate(unsigned lambda, gc_block d1, gc_block d2)
{
    test_share w;
    w.bit[1] = (uint8_t)(random64() & 1);
    w.bit[0] = (uint8_t)(lambda ^ w.bit[1]);
    w.key[0] = random_block();
    w.key[0].lo &= ~UINT64_C(1);
    w.key[1] = random_block();
    w.key[1].lo &= ~UINT64_C(1);
    w.mac[0] = gc_xor(w.key[1], gc_select(d2, w.bit[0]));
    w.mac[1] = gc_xor(w.key[0], gc_select(d1, w.bit[1]));
    return w;
}
static test_share share_xor(test_share a, test_share b)
{
    test_share w;
    for (unsigned p = 0; p < 2; p++) {
        w.bit[p] = a.bit[p] ^ b.bit[p];
        w.mac[p] = gc_xor(a.mac[p], b.mac[p]);
        w.key[p] = gc_xor(a.key[p], b.key[p]);
    }
    return w;
}
static gc_block share_q(test_share w, gc_block d2)
{
    return gc_xor(w.key[1], gc_select(d2, w.bit[1]));
}
static gc_block share_s(test_share w, gc_block d, unsigned p)
{
    return gc_xor(gc_select(d, w.bit[p]), gc_xor(w.mac[p], w.key[p]));
}
typedef struct {
    gc_material g, e, macs;
    gc_wrk_auth auth;
    gc_block *storage;
} test_material;
static test_material material_new(size_t n)
{
    gc_block *p = allocate(n, 12 * sizeof(gc_block) + 1);
    return (test_material){
        {p, p + n, p + 2 * n},
        {p + 3 * n, p + 4 * n, p + 5 * n},
        {p + 6 * n, p + 7 * n, p + 8 * n},
        {{p + 9 * n, p + 10 * n, p + 11 * n}, (uint8_t *)(p + 12 * n)},
        p};
}
static void material_put(test_material m, size_t i, test_share a,
                         test_share b, test_share sig, test_share out,
                         gc_block d2)
{
    ((gc_block *)m.g.a)[i] = share_q(a, d2);
    ((gc_block *)m.g.b)[i] = share_q(b, d2);
    ((gc_block *)m.g.c)[i] = gc_xor(share_q(sig, d2), share_q(out, d2));
    ((gc_block *)m.e.a)[i] = b.mac[0];
    ((gc_block *)m.e.b)[i] = a.mac[0];
    ((gc_block *)m.e.c)[i] = gc_xor(sig.mac[0], out.mac[0]);
    ((gc_block *)m.macs.a)[i] = b.mac[1];
    ((gc_block *)m.macs.b)[i] = a.mac[1];
    ((gc_block *)m.macs.c)[i] = gc_xor(sig.mac[1], out.mac[1]);
    ((gc_block *)m.auth.keys.a)[i] = b.key[0];
    ((gc_block *)m.auth.keys.b)[i] = a.key[0];
    ((gc_block *)m.auth.keys.c)[i] = gc_xor(sig.key[0], out.key[0]);
    ((uint8_t *)m.auth.bits)[i] =
        (uint8_t)(b.bit[0] | (a.bit[0] << 1) |
                  ((sig.bit[0] ^ out.bit[0]) << 2));
}
static gc_material material_offset(gc_material m, size_t off)
{
    return (gc_material){m.a + off, m.b + off, m.c + off};
}
static gc_rows rows_new(size_t n)
{
    gc_rows r = {allocate(n, sizeof(gc_block)),
                 allocate(n, sizeof(gc_block)), allocate(n, 1)};
    return r;
}
static void rows_free(gc_rows r)
{
    free(r.g0);
    free(r.g1);
    free(r.bit);
}
static gc_wrk_rows wrk_rows_new(size_t n)
{
    return (gc_wrk_rows){
        allocate(n, sizeof(gc_block)), allocate(n, sizeof(gc_block)),
        allocate(n, sizeof(gc_block)), allocate(n, sizeof(gc_block)),
        allocate(n, sizeof(gc_block))};
}
static void wrk_rows_free(gc_wrk_rows r)
{
    free(r.g0);
    free(r.g1);
    free(r.t0);
    free(r.t1);
    free(r.t2);
}
#endif
