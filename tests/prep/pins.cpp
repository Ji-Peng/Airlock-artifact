#include <cstdio>
#include <cstdlib>
#include <initializer_list>

#include "prep.h"

extern "C" gc_block prep_test_pin(gc_block, unsigned);
extern "C" prep_bit prep_test_convert(gc_block, gc_block, unsigned);
extern "C" gc_block prep_test_lift(gc_block, uint8_t, unsigned);
extern "C" prep_bit prep_test_public(gc_block, unsigned, unsigned);

#define CHECK(x)                                                      \
    do {                                                              \
        if (!(x)) {                                                   \
            std::fprintf(stderr, "failed: %s at %d\n", #x, __LINE__); \
            std::exit(1);                                             \
        }                                                             \
    } while (0)
static uint64_t random64()
{
    static uint64_t state = 0x76391037ac18bd91ULL;
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return state * 2685821657736338717ULL;
}
static gc_block block()
{
    return {random64(), random64()};
}
struct Pair {
    prep_bit p[2];
};
static void check_pair(Pair x, const gc_block mapped[2])
{
    for (unsigned p = 0; p < 2; ++p) {
        CHECK((x.p[p].key.lo & 7) == 0);
        CHECK((x.p[p].mac.lo & 7) == uint64_t(x.p[p].bit) * (p ? 3 : 5));
        CHECK(gc_equal(
            x.p[p].mac,
            gc_xor(x.p[1 - p].key, gc_select(mapped[1 - p], x.p[p].bit))));
    }
}
static Pair share(unsigned value, const gc_block native[2])
{
    gc_block keys[] = {block(), block()};
    keys[0].lo &= ~UINT64_C(1);
    keys[1].lo &= ~UINT64_C(1);
    unsigned bits[] = {unsigned(random64() & 1), 0};
    bits[1] = bits[0] ^ value;
    Pair x{};
    for (unsigned p = 0; p < 2; ++p) {
        gc_block mac =
            gc_xor(keys[1 - p], gc_select(native[1 - p], bits[p]));
        x.p[p] = prep_test_convert(mac, keys[p], p);
        CHECK(gc_equal(prep_test_lift(x.p[p].mac, x.p[p].auxiliary, 1 - p),
                       mac));
        CHECK(
            gc_equal(prep_test_lift(x.p[p].key, x.p[p].auxiliary >> 2, p),
                     keys[p]));
    }
    return x;
}
static Pair bxor(Pair a, Pair b)
{
    return {{prep_xor(a.p[0], b.p[0]), prep_xor(a.p[1], b.p[1])}};
}
static void gate(const gc_block native[2], unsigned g, gc_backend backend)
{
    const unsigned e = 1 - g;
    gc_block delta[] = {prep_test_pin(native[0], 0),
                        prep_test_pin(native[1], 1)};
    CHECK((delta[0].lo & 7) == 3 && (delta[1].lo & 7) == 5);
    unsigned ma = random64() & 1, mb = random64() & 1, mo = random64() & 1;
    Pair a = share(ma, native), b = share(mb, native),
         sigma = share(ma & mb, native), out = share(mo, native);
    Pair c = bxor(sigma, out);
    for (auto x : {a, b, sigma, out, c})
        check_pair(x, delta);
    Pair one{{prep_test_public(native[0], 0, 1),
              prep_test_public(native[1], 1, 1)}};
    check_pair(one, delta);
    CHECK((one.p[0].bit ^ one.p[1].bit) == 1);
    CHECK(gc_equal(prep_test_lift(one.p[1].mac, one.p[1].auxiliary, 0),
                   {1, 0}));
    CHECK(
        gc_equal(prep_test_lift(one.p[0].key, one.p[0].auxiliary >> 2, 0),
                 gc_xor(native[0], {1, 0})));
    Pair shifted = bxor(a, one);
    check_pair(shifted, delta);
    for (unsigned p = 0; p < 2; ++p) {
        CHECK(gc_equal(
            prep_test_lift(shifted.p[p].mac, shifted.p[p].auxiliary,
                           1 - p),
            gc_xor(
                prep_test_lift(a.p[p].mac, a.p[p].auxiliary, 1 - p),
                prep_test_lift(one.p[p].mac, one.p[p].auxiliary, 1 - p))));
    }
    auto q = [&](Pair x) {
        return gc_xor(x.p[g].key, gc_select(delta[g], x.p[g].bit));
    };
    gc_block qm[] = {q(a), q(b), q(c)};
    gc_block em[] = {b.p[e].mac, a.p[e].mac, c.p[e].mac};
    gc_block gm[] = {b.p[g].mac, a.p[g].mac, c.p[g].mac};
    gc_block ek[] = {b.p[e].key, a.p[e].key, c.p[e].key};
    gc_material m{qm, qm + 1, qm + 2}, ev{em, em + 1, em + 2},
        macs{gm, gm + 1, gm + 2};
    uint8_t packed = b.p[e].bit | (a.p[e].bit << 1) | (c.p[e].bit << 2);
    gc_wrk_auth auth{{ek, ek + 1, ek + 2}, &packed};
    gc_block az = block(), bz = block(), zero, active;
    uint8_t la = random64() & 1, lb = random64() & 1, lg = 0, rb = 0;
    gc_block aa = gc_xor(az, gc_select(delta[g], la)),
             bb = gc_xor(bz, gc_select(delta[g], lb));
    gc_block row[5]{};
    gc_rows r{row, row + 1, &rb};
    const unsigned expected = ((la ^ ma) & (lb ^ mb)) ^ mo;
    gc_ctx ctx{};
    CHECK(gc_ctx_init_mask_bit(&ctx, {37, 41}, delta[g], 1, backend,
                               g + 1) == 0);
    gc_garble(&ctx, 0, 1, &az, &bz, m, r, &zero);
    gc_evaluate(&ctx, 0, 1, &aa, &bb, &la, &lb, ev, r, &active, &lg);
    CHECK(lg == expected && gc_label_check(zero, active, lg, delta[g]));
    gc_ctx_free(&ctx);
    gc_wrk_ctx wrk{};
    CHECK(gc_wrk_ctx_init(&wrk, {43, 47}, 1, 64, backend) == 0);
    CHECK(gc_equal(wrk.window, prep_wrk_window()));
    gc_wrk_rows rr{row, row + 1, row + 2, row + 3, row + 4};
    gc_wrk_garble(&wrk, delta[g], 0, 1, &az, &bz, m, macs, rr, &zero);
    CHECK(gc_wrk_evaluate(&wrk, delta[e], 0, 1, &aa, &bb, &la, &lb, ev,
                          auth, rr, &active, &lg) == SIZE_MAX);
    CHECK(lg == expected && gc_label_check(zero, active, lg, delta[g]));
    gc_wrk_ctx_free(&wrk);
}
int main()
{
    // A corrupted native sender can choose either designated coordinate.
    // The production projection must force the effective key pins anyway.
    for (unsigned owner = 0; owner < 2; ++owner) {
        for (unsigned low = 1; low < 8; low += 2) {
            gc_block native = block();
            native.lo = (native.lo & ~UINT64_C(7)) | low;
            CHECK((prep_test_pin(native, owner).lo & 7) ==
                  (owner ? 5U : 3U));
            gc_block forged = native;
            forged.lo &= ~(UINT64_C(1) << (owner + 1));
            CHECK((prep_test_pin(forged, owner).lo & 7) ==
                  (owner ? 5U : 3U));
            if (((low >> 1) & 1) == (owner ? 0U : 1U)) {
                gc_block old = native;
                old.lo &= ~UINT64_C(4);
                if (owner)
                    old.lo |= 4;
                CHECK(gc_equal(prep_test_pin(native, owner), old));
            }
        }
        for (unsigned mac = 0; mac < 8; ++mac)
            for (unsigned key = 0; key < 8; key += 2) {
                gc_block m = block(), k = block();
                m.lo = (m.lo & ~UINT64_C(7)) | mac;
                k.lo = (k.lo & ~UINT64_C(7)) | key;
                prep_bit x = prep_test_convert(m, k, 1 - owner);
                CHECK(gc_equal(prep_test_lift(x.mac, x.auxiliary, owner),
                               m));
                CHECK(gc_equal(
                    prep_test_lift(x.key, x.auxiliary >> 2, 1 - owner),
                    k));
                CHECK(x.auxiliary < 16);
                for (unsigned bit = 0; bit < 4; ++bit) {
                    const uint8_t stale = x.auxiliary ^ (1U << bit);
                    CHECK(!gc_equal(
                        bit < 2
                            ? prep_test_lift(x.mac, stale, owner)
                            : prep_test_lift(x.key, stale >> 2, 1 - owner),
                        bit < 2 ? m : k));
                }
            }
    }
    for (unsigned i = 0; i < 128; ++i) {
        gc_block native[] = {block(), block()};
        native[0].lo = (native[0].lo & ~UINT64_C(7)) | 1 | ((i & 3) << 1);
        native[1].lo =
            (native[1].lo & ~UINT64_C(7)) | 1 | (((i >> 2) & 3) << 1);
        for (gc_backend backend = GC_REF; backend <= GC_NEON;
             backend = gc_backend(backend + 1)) {
            if (!gc_backend_available(backend))
                continue;
            for (unsigned g = 0; g < 2; ++g)
                gate(native, g, backend);
        }
    }
    std::puts(
        "pins: forged native designated bits, exact lift, constants, both "
        "garbling directions passed");
}
