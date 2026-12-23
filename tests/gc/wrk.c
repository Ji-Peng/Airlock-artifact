#include "fixture.h"

static void flip(gc_block *b, unsigned bit)
{
    if (bit < 64)
        b->lo ^= UINT64_C(1) << bit;
    else
        b->hi ^= UINT64_C(1) << (bit - 64);
}
static void batch(size_t n, size_t first, unsigned rho)
{
    gc_block d1 = random_block(), d2 = random_block(),
             seed = random_block();
    /* Keep one authentication coordinate set so a bit-0 flip cannot
     * equal the whole windowed Delta in this exhaustive fixture. */
    d1.lo = (d1.lo & ~UINT64_C(7)) | 13;
    d2.lo = (d2.lo & ~UINT64_C(7)) | 3;
    test_material m = material_new(n);
    gc_block *a = allocate(n, sizeof(*a)), *b = allocate(n, sizeof(*b)),
             *aa = allocate(n, sizeof(*aa)),
             *bb = allocate(n, sizeof(*bb)),
             *out = allocate(n, sizeof(*out)),
             *ev = allocate(n, sizeof(*ev)),
             *got = allocate(n, sizeof(*got));
    uint8_t *la = allocate(n, 1), *lb = allocate(n, 1),
            *lg = allocate(n, 1), *want = allocate(n, 1),
            *got_lg = allocate(n, 1);
    for (size_t i = 0; i < n; i++) {
        unsigned ma = random64() & 1, mb = random64() & 1,
                 mo = random64() & 1;
        material_put(m, i, share_generate(ma, d1, d2),
                     share_generate(mb, d1, d2),
                     share_generate(ma & mb, d1, d2),
                     share_generate(mo, d1, d2), d2);
        a[i] = random_block();
        b[i] = i % 3 == 0   ? a[i]
               : i % 3 == 1 ? gc_xor(a[i], d2)
                            : random_block();
        la[i] = i & 1;
        lb[i] = (i >> 1) & 1;
        aa[i] = gc_xor(a[i], gc_select(d2, la[i]));
        bb[i] = gc_xor(b[i], gc_select(d2, lb[i]));
        want[i] = ((la[i] ^ ma) & (lb[i] ^ mb)) ^ mo;
    }
    gc_wrk_ctx ref;
    CHECK(!gc_wrk_ctx_init(&ref, seed, first + n, rho, GC_REF));
    gc_wrk_rows rows = wrk_rows_new(n), other = wrk_rows_new(n);
    gc_wrk_garble(&ref, d2, first, n, a, b, m.g, m.macs, rows, out);
    CHECK(gc_wrk_evaluate(&ref, d1, first, n, aa, bb, la, lb, m.e, m.auth,
                          rows, ev, lg) == SIZE_MAX);
    CHECK(!memcmp(lg, want, n));
    for (size_t i = 0; i < n; i++) {
        CHECK(gc_label_check(out[i], ev[i], lg[i], d2));
        CHECK(!(rows.t0[i].lo & ~ref.window.lo) &&
              !(rows.t0[i].hi & ~ref.window.hi));
        CHECK(!(rows.t1[i].lo & ~ref.window.lo) &&
              !(rows.t1[i].hi & ~ref.window.hi));
        CHECK(!(rows.t2[i].lo & ~ref.window.lo) &&
              !(rows.t2[i].hi & ~ref.window.hi));
    }
    for (gc_backend backend = GC_REF; backend <= GC_NEON; backend++) {
        if (!gc_backend_available(backend))
            continue;
        gc_wrk_ctx ctx;
        CHECK(!gc_wrk_ctx_init(&ctx, seed, first + n, rho, backend));
        gc_wrk_garble(&ctx, d2, first, n, a, b, m.g, m.macs, other, got);
        CHECK(!memcmp(out, got, n * sizeof(*out)));
        gc_block *x[] = {rows.g0, rows.g1, rows.t0, rows.t1, rows.t2};
        gc_block *y[] = {other.g0, other.g1, other.t0, other.t1, other.t2};
        for (unsigned r = 0; r < 5; r++)
            CHECK(!memcmp(x[r], y[r], n * sizeof(gc_block)));
        CHECK(gc_wrk_evaluate(&ctx, d1, first, n, aa, bb, la, lb, m.e,
                              m.auth, rows, got, got_lg) == SIZE_MAX);
        CHECK(!memcmp(ev, got, n * sizeof(*ev)) && !memcmp(lg, got_lg, n));
        /* Exhaust every transmitted bit of each selected auth row, for
         * all four selector pairs. Reusing fixtures is test-only. */
        if (n >= 4 && n <= 17) {
            for (size_t i = 0; i < n; i++)
                for (unsigned r = 2; r < 5; r++) {
                    int used = r == 4 || (r == 2 ? la[i] : lb[i]);
                    for (unsigned bit = 0; bit < 128; bit++) {
                        unsigned selected =
                            bit < 64
                                ? (unsigned)((ctx.window.lo >> bit) & 1)
                                : (unsigned)((ctx.window.hi >>
                                              (bit - 64)) &
                                             1);
                        if (!selected)
                            continue;
                        flip(x[r] + i, bit);
                        memset(got, 0xa5, n * sizeof(*got));
                        memset(got_lg, 0xa5, n);
                        size_t failure = gc_wrk_evaluate(
                            &ctx, d1, first, n, aa, bb, la, lb, m.e,
                            m.auth, rows, got, got_lg);
                        CHECK(failure == (used ? first + i : SIZE_MAX));
                        if (used) {
                            CHECK(!memcmp(ev, got, i * sizeof(*ev)));
                            CHECK(!memcmp(lg, got_lg, i));
                            for (size_t j = i; j < n; j++) {
                                CHECK(got[j].lo ==
                                      UINT64_C(0xa5a5a5a5a5a5a5a5));
                                CHECK(got[j].hi ==
                                      UINT64_C(0xa5a5a5a5a5a5a5a5));
                                CHECK(got_lg[j] == 0xa5);
                            }
                        }
                        flip(x[r] + i, bit);
                    }
                }
            /* The upstream check does not authenticate this gate's G
             * rows. Verify the limitation for every selected bit. */
            for (unsigned r = 0; r < 2; r++)
                for (unsigned bit = 0; bit < 128; bit++) {
                    flip(x[r] + 3, bit);
                    CHECK(gc_wrk_evaluate(&ctx, d1, first, n, aa, bb, la,
                                          lb, m.e, m.auth, rows, got,
                                          got_lg) == SIZE_MAX);
                    CHECK(got_lg[3] == want[3]);
                    CHECK(!gc_label_check(out[3], got[3], got_lg[3], d2));
                    flip(x[r] + 3, bit);
                }
            /* Two bad gates still return the first absolute index. */
            rows.t2[1].lo ^= 8;
            rows.t2[n - 1].lo ^= 8;
            CHECK(gc_wrk_evaluate(&ctx, d1, first, n, aa, bb, la, lb, m.e,
                                  m.auth, rows, got, got_lg) == first + 1);
            rows.t2[1].lo ^= 8;
            rows.t2[n - 1].lo ^= 8;
        }
        gc_wrk_ctx_free(&ctx);
    }
    /* Splitting a batch preserves the gid namespace and output. */
    for (size_t i = 0; i < n; i++) {
        gc_wrk_rows rr = {other.g0 + i, other.g1 + i, other.t0 + i,
                          other.t1 + i, other.t2 + i};
        gc_wrk_garble(&ref, d2, first + i, 1, a + i, b + i,
                      material_offset(m.g, i), material_offset(m.macs, i),
                      rr, got + i);
    }
    CHECK(!memcmp(out, got, n * sizeof(*out)));
    gc_wrk_ctx_free(&ref);
    wrk_rows_free(rows);
    wrk_rows_free(other);
    free(m.storage);
    free(a);
    free(b);
    free(aa);
    free(bb);
    free(out);
    free(ev);
    free(got);
    free(la);
    free(lb);
    free(lg);
    free(want);
    free(got_lg);
}
/* At rho=1 this window occurs with probability 1/2. A selected bit-0
 * flip then equals windowed Delta and is accepted, illustrating why
 * the bound is probabilistic even for single-bit corruptions. */
static void exceptional_window(void)
{
    gc_block d1 = {5, 7}, d2 = {3, 11}, a = {13, 17}, b = {19, 23};
    for (gc_backend backend = GC_REF; backend <= GC_NEON; backend++) {
        if (!gc_backend_available(backend))
            continue;
        test_material m = material_new(1);
        material_put(m, 0, share_generate(0, d1, d2),
                     share_generate(0, d1, d2), share_generate(0, d1, d2),
                     share_generate(0, d1, d2), d2);
        gc_wrk_ctx ctx;
        CHECK(!gc_wrk_ctx_init(&ctx, (gc_block){29, 31}, 1, 1, backend));
        gc_wrk_rows rows = wrk_rows_new(1);
        gc_block zero, active;
        uint8_t la = 0, lb = 0, honest, changed;
        gc_wrk_garble(&ctx, d2, 0, 1, &a, &b, m.g, m.macs, rows, &zero);
        CHECK(gc_wrk_evaluate(&ctx, d1, 0, 1, &a, &b, &la, &lb, m.e,
                              m.auth, rows, &active, &honest) == SIZE_MAX);
        rows.t2[0].lo ^= 1;
        CHECK(gc_wrk_evaluate(&ctx, d1, 0, 1, &a, &b, &la, &lb, m.e,
                              m.auth, rows, &active,
                              &changed) == SIZE_MAX);
        CHECK(changed == (honest ^ 1));
        gc_wrk_ctx_free(&ctx);
        wrk_rows_free(rows);
        free(m.storage);
    }
}
static unsigned popcount(gc_block x)
{
    unsigned n = 0;
    for (; x.lo; x.lo &= x.lo - 1)
        ++n;
    for (; x.hi; x.hi &= x.hi - 1)
        ++n;
    return n;
}
static void window_contract(void)
{
    const gc_block pins = {7, 0};
    for (unsigned s = 1; s <= 125; ++s) {
        gc_wrk_ctx ctx;
        CHECK(gc_wrk_ctx_init(&ctx, (gc_block){41, 43}, 1, s, GC_REF) ==
              0);
        CHECK(ctx.rho == s);
        CHECK((ctx.window.lo & 7) == 1);
        CHECK(popcount(ctx.window) == s + 1);
        CHECK(popcount((gc_block){ctx.window.lo & ~pins.lo,
                                  ctx.window.hi}) == s);
        CHECK(gc_equal(ctx.window, gc_wrk_default_window(s)));
        for (unsigned owner = 0; owner < 2; ++owner) {
            gc_block delta = {owner ? 5 : 3, 0};
            CHECK((delta.lo & 7) == (owner ? 5U : 3U));
            CHECK((delta.lo & ctx.window.lo & 7) == 1);
        }
        gc_wrk_ctx_free(&ctx);
    }
    gc_wrk_ctx ctx;
    CHECK(gc_wrk_ctx_init(&ctx, (gc_block){41, 43}, 1, 64, GC_REF) == 0);
    gc_block safe = ctx.window, native = {UINT64_MAX, 3};
    CHECK(safe.lo == (UINT64_MAX ^ UINT64_C(6)) && safe.hi == 7);
    CHECK(gc_wrk_ctx_set_window(&ctx, native, 64, pins) == -1);
    CHECK(gc_equal(ctx.window, safe) && ctx.rho == 64);
    CHECK(gc_wrk_ctx_set_window(&ctx, (gc_block){safe.lo ^ 1, safe.hi}, 64,
                                pins) == -1);
    CHECK(gc_wrk_ctx_set_window(&ctx, safe, 64, (gc_block){6, 0}) == -1);
    CHECK(gc_wrk_ctx_set_window(&ctx, native, 64, (gc_block){3, 0}) == 0);
    CHECK(gc_wrk_ctx_set_window(&ctx, (gc_block){UINT64_MAX, UINT64_MAX},
                                126, pins) == -1);
    CHECK(gc_wrk_ctx_set_window(&ctx, (gc_block){UINT64_MAX, UINT64_MAX},
                                126, (gc_block){3, 0}) == 0);
    CHECK(gc_wrk_ctx_set_window(&ctx, safe, 64, pins) == 0);
    gc_wrk_ctx_free(&ctx);
    CHECK(gc_equal(gc_wrk_default_window(0), (gc_block){0, 0}));
    CHECK(gc_equal(gc_wrk_default_window(126), (gc_block){0, 0}));
}
int main(void)
{
    const size_t sizes[] = {0, 1,  2,  3,  4,    5,    7,
                            8, 15, 16, 17, 1600, 27200};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(*sizes); i++)
        for (size_t first = 0; first < 4; first++)
            batch(sizes[i], first, 40);
    const unsigned rho[] = {1, 6, 61, 62, 63, 64, 124, 125};
    for (size_t i = 0; i < sizeof(rho) / sizeof(*rho); i++)
        batch(5, 3, rho[i]);
    exceptional_window();
    window_contract();
    gc_wrk_ctx ctx;
    CHECK(gc_wrk_ctx_init(&ctx, (gc_block){0}, 1, 0, GC_REF) == -1);
    CHECK(gc_wrk_ctx_init(&ctx, (gc_block){0}, 1, 126, GC_REF) == -1);
    CHECK(gc_wrk_ctx_init(&ctx, (gc_block){0}, 1, 127, GC_REF) == -1);
    CHECK(gc_wrk_ctx_init(&ctx, (gc_block){0}, SIZE_MAX, 40, GC_REF) ==
          -1);
    puts(
        "WRK: all tiers, selectors, windows, split batches, first "
        "failure, auth-row bit flips and G-row limitation passed");
    return 0;
}
