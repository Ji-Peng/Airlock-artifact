#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "arith.h"

int main(void)
{
    assert(arith_field_selftest());
    /* No degree-six binomial is irreducible over this base field. */
    for (unsigned a = 0; a < ARITH_Q; ++a) {
        uint16_t f[6] = {(uint16_t)a, 0, 0, 0, 0, 0};
        assert(!arith_modulus_irreducible(f));
    }
    uint8_t seed[16] = {0};
    uint16_t sample[60000], same[60000];
    const uint16_t aes_zero_prefix[7] = {2406, 1099, 2799, 2860,
                                         3208, 2554, 1226};
    assert(arith_prg_q(seed, 0, sample, 7));
    assert(!memcmp(sample, aes_zero_prefix, sizeof(aes_zero_prefix)));
    assert(arith_prg_q(seed, 3, sample, 60000));
    assert(arith_prg_q(seed, 3, same, 60000));
    assert(!memcmp(sample, same, sizeof(sample)));
    unsigned hist[ARITH_Q] = {0};
    for (unsigned i = 0; i < 60000; ++i) {
        assert(sample[i] < ARITH_Q);
        ++hist[sample[i]];
    }
    double chi = 0, expected = 60000.0 / ARITH_Q;
    for (unsigned i = 0; i < ARITH_Q; ++i) {
        double d = hist[i] - expected;
        chi += d * d / expected;
    }
    assert(chi > 2800 && chi < 3900);
    assert(arith_prg_q(seed, 4, same, 60000));
    assert(memcmp(sample, same, sizeof(sample)));
    arith_fe one = {{1, 0, 0, 0, 0, 0}}, zero = {{0}}, inv;
    assert(!arith_fe_inverse(&inv, zero));
    assert(arith_fe_equal(inv, zero));
    /* Independent schoolbook reduction oracle in signed 64-bit integers.
     */
    for (unsigned k = 0; k < 300; ++k) {
        arith_fe a, b, c;
        memcpy(a.c, sample + 18 * k, 12);
        memcpy(b.c, sample + 18 * k + 6, 12);
        memcpy(c.c, sample + 18 * k + 12, 12);
        int64_t t[11] = {0};
        for (unsigned i = 0; i < 6; ++i)
            for (unsigned j = 0; j < 6; ++j)
                t[i + j] += (int64_t)a.c[i] * b.c[j];
        for (int i = 10; i >= 6; --i) {
            t[i - 3] -= t[i];
            t[i - 6] -= 3 * t[i];
        }
        arith_fe reference;
        for (unsigned i = 0; i < 6; ++i)
            reference.c[i] =
                (uint16_t)((t[i] % (int64_t)ARITH_Q + ARITH_Q) % ARITH_Q);
        assert(arith_fe_equal(arith_fe_mul(a, b), reference));
        assert(arith_fe_equal(
            arith_fe_mul(a, arith_fe_add(b, c)),
            arith_fe_add(arith_fe_mul(a, b), arith_fe_mul(a, c))));
        assert(arith_fe_inverse(&inv, a));
        assert(arith_fe_equal(arith_fe_mul(a, inv), one));
    }
    printf(
        "Rabin: corrected modulus accepted, all 3329 binomials rejected; "
        "300 multiplication/inverse checks; sampling chi-square %.2f\n",
        chi);
    return 0;
}
