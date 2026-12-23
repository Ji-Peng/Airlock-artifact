#include "fixture.h"
static void aes_kat(void)
{
    gc_block key = {UINT64_C(0x0706050403020100),
                    UINT64_C(0x0f0e0d0c0b0a0908)};
    gc_block pt = {UINT64_C(0x7766554433221100),
                   UINT64_C(0xffeeddccbbaa9988)};
    gc_block ct = {UINT64_C(0x30047b6ad8e0c469),
                   UINT64_C(0x5ac5b47080b7cdd8)},
             rk[11];
    gc_aes_expand(key, rk);
    CHECK(gc_equal(gc_aes_encrypt(pt, rk), ct));
}
static void batch(size_t n, size_t first)
{
    gc_block d1 = random_block(), d2 = random_block(),
             seed = random_block();
    d1.lo = (d1.lo & ~UINT64_C(3)) | 1;
    d2.lo |= 3;
    gc_ctx ref;
    CHECK(gc_ctx_init(&ref, seed, d2, n + first, GC_REF) == 0);
    test_material m = material_new(n);
    gc_block *a = allocate(n, sizeof(*a)), *b = allocate(n, sizeof(*b)),
             *c = allocate(n, sizeof(*c));
    gc_block *aa = allocate(n, sizeof(*a)), *bb = allocate(n, sizeof(*b)),
             *ee = allocate(n, sizeof(*c)), *cc = allocate(n, sizeof(*c));
    uint8_t *la = allocate(n, 1), *lb = allocate(n, 1),
            *lg = allocate(n, 1), *ll = allocate(n, 1),
            *want = allocate(n, 1);
    test_share *sa = allocate(n, sizeof(*sa)),
               *sb = allocate(n, sizeof(*sb)),
               *ss = allocate(n, sizeof(*ss)),
               *so = allocate(n, sizeof(*so));
    for (size_t i = 0; i < n; i++) {
        unsigned ma = (unsigned)(random64() & 1),
                 mb = (unsigned)(random64() & 1),
                 mo = (unsigned)(random64() & 1);
        sa[i] = share_generate(ma, d1, d2);
        sb[i] = share_generate(mb, d1, d2);
        ss[i] = share_generate(ma & mb, d1, d2);
        so[i] = share_generate(mo, d1, d2);
        a[i] = random_block();
        b[i] = random_block();
        if (i % 7 == 0)
            b[i] = a[i];
        if (i % 7 == 1)
            b[i] = gc_xor(a[i], d2);
        if (i % 7 == 2)
            a[i] = (gc_block){0, 0};
        la[i] = (uint8_t)(i & 1);
        lb[i] = (uint8_t)((i >> 1) & 1);
        aa[i] = gc_xor(a[i], gc_select(d2, la[i]));
        bb[i] = gc_xor(b[i], gc_select(d2, lb[i]));
        want[i] = (uint8_t)(((la[i] ^ ma) & (lb[i] ^ mb)) ^ mo);
        material_put(m, i, sa[i], sb[i], ss[i], so[i], d2);
    }
    gc_rows r = rows_new(n), r2 = rows_new(n);
    gc_garble(&ref, first, n, a, b, m.g, r, c);
    gc_evaluate(&ref, first, n, aa, bb, la, lb, m.e, r, ee, lg);
    for (size_t i = 0; i < n; i++) {
        CHECK(lg[i] == want[i]);
        CHECK(gc_label_check(c[i], ee[i], lg[i], d2));
        gc_block mu[2];
        for (unsigned p = 0; p < 2; p++)
            mu[p] = gc_witness(p ? d2 : d1,
                               gc_xor(share_s(ss[i], p ? d2 : d1, p),
                                      share_s(so[i], p ? d2 : d1, p)),
                               share_s(sb[i], p ? d2 : d1, p),
                               share_s(sa[i], p ? d2 : d1, p), la[i],
                               lb[i], lg[i]);
        CHECK(gc_equal(mu[0], mu[1]));
        CHECK(!gc_equal(mu[0], gc_xor(mu[1], gc_xor(d1, d2))));
    }
    for (gc_backend k = GC_AVX2; k <= GC_NEON; k++)
        if (gc_backend_available(k)) {
            gc_ctx ctx;
            CHECK(gc_ctx_init(&ctx, seed, d2, n + first, k) == 0);
            CHECK(memcmp(ref.keys, ctx.keys,
                         11 * ((n + first + 3) / 4) * sizeof(gc_block)) ==
                  0);
            gc_garble(&ctx, first, n, a, b, m.g, r2, cc);
            CHECK(!memcmp(c, cc, n * sizeof(*c)));
            CHECK(!memcmp(r.g0, r2.g0, n * sizeof(*c)));
            CHECK(!memcmp(r.g1, r2.g1, n * sizeof(*c)));
            CHECK(!memcmp(r.bit, r2.bit, n));
            gc_evaluate(&ctx, first, n, aa, bb, la, lb, m.e, r, cc, ll);
            CHECK(!memcmp(ee, cc, n * sizeof(*c)));
            CHECK(!memcmp(lg, ll, n));
            gc_xor_layer(k, n, cc, a, b);
            for (size_t i = 0; i < n; i++)
                CHECK(gc_equal(cc[i], gc_xor(a[i], b[i])));
            gc_xor_layer(k, n, cc, cc, b);
            CHECK(!memcmp(cc, a, n * sizeof(*a)));
            gc_ctx_free(&ctx);
        }
    if (n > 1) {
        /* Row 0 is selected at gate 1. Flip its designated bit. */
        r.g0[1].lo ^= 2;
        gc_evaluate(&ref, first, n, aa, bb, la, lb, m.e, r, ee, lg);
        CHECK(lg[1] != want[1]);
        CHECK(!gc_label_check(c[1], ee[1], want[1], d2));
        gc_block mu[2];
        for (unsigned p = 0; p < 2; p++)
            mu[p] = gc_witness(p ? d2 : d1,
                               gc_xor(share_s(ss[1], p ? d2 : d1, p),
                                      share_s(so[1], p ? d2 : d1, p)),
                               share_s(sb[1], p ? d2 : d1, p),
                               share_s(sa[1], p ? d2 : d1, p), la[1],
                               lb[1], lg[1]);
        CHECK(!gc_equal(mu[0], mu[1]));
        r.g0[1].lo ^= 2;
        /* A high-bit change at a final gate preserves its authenticated
         * mask. Full label membership is a separate trusted test oracle.
         */
        r.g0[1].hi ^= 1;
        gc_evaluate(&ref, first, n, aa, bb, la, lb, m.e, r, ee, lg);
        CHECK(lg[1] == want[1]);
        CHECK(!gc_label_check(c[1], ee[1], lg[1], d2));
        r.g0[1].hi ^= 1;
    }
    gc_evaluate(&ref, first, n, aa, bb, la, lb, m.e, r, ee, lg);
    for (unsigned bit = 0; bit < 128; bit++) {
        gc_block bad = ee[0];
        if (bit < 64)
            bad.lo ^= UINT64_C(1) << bit;
        else
            bad.hi ^= UINT64_C(1) << (bit - 64);
        CHECK(!gc_label_check(c[0], bad, lg[0], d2));
    }
    free(a);
    free(b);
    free(c);
    free(aa);
    free(bb);
    free(ee);
    free(cc);
    free(la);
    free(lb);
    free(lg);
    free(ll);
    free(want);
    free(sa);
    free(sb);
    free(ss);
    free(so);
    free(m.storage);
    rows_free(r);
    rows_free(r2);
    gc_ctx_free(&ref);
}
int main(void)
{
    aes_kat();
    size_t sizes[] = {1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 1600, 27200};
    for (size_t j = 0; j < sizeof(sizes) / sizeof(*sizes); j++)
        for (size_t first = 0; first < 4; first++)
            batch(sizes[j], first);
    for (gc_backend b = GC_REF; b <= GC_NEON; b++)
        printf("%s: %s\n", gc_backend_name(b),
               gc_backend_available(b) ? "tested" : "unavailable");
    puts(
        "AES known answer, all selectors, correlated labels, tails, XOR "
        "aliasing and corruption checks passed");
    return 0;
}
