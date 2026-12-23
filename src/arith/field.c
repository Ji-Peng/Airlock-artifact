#include "internal.h"

arith_fe arith_fe_add(arith_fe a, arith_fe b)
{
    for (unsigned i = 0; i < 6; ++i)
        a.c[i] = aq_add(a.c[i], b.c[i]);
    return a;
}
arith_fe arith_fe_sub(arith_fe a, arith_fe b)
{
    for (unsigned i = 0; i < 6; ++i)
        a.c[i] = aq_sub(a.c[i], b.c[i]);
    return a;
}
arith_fe arith_fe_scale(arith_fe a, uint16_t b)
{
    for (unsigned i = 0; i < 6; ++i)
        a.c[i] = aq_mul(a.c[i], b);
    return a;
}
arith_fe arith_fe_mul(arith_fe a, arith_fe b)
{
    uint32_t t[11] = {0};
    arith_fe r;
    for (unsigned i = 0; i < 6; ++i)
        for (unsigned j = 0; j < 6; ++j)
            t[i + j] += (uint32_t)a.c[i] * b.c[j];
    for (unsigned i = 0; i < 11; ++i)
        t[i] %= ARITH_Q;
    /* X^6 = -X^3 - 3. Reduce from high degree to low degree. */
    for (unsigned i = 10; i >= 6; --i) {
        t[i - 3] = aq_sub((uint16_t)t[i - 3], (uint16_t)t[i]);
        t[i - 6] = aq_sub((uint16_t)t[i - 6], aq_mul(3, (uint16_t)t[i]));
    }
    for (unsigned i = 0; i < 6; ++i)
        r.c[i] = (uint16_t)t[i];
    return r;
}
int arith_fe_equal(arith_fe a, arith_fe b)
{
    uint32_t d = 0;
    for (unsigned i = 0; i < 6; ++i)
        d |= a.c[i] ^ b.c[i];
    return d == 0;
}
static arith_fe fpow(arith_fe a, uint32_t e)
{
    arith_fe r = {{1, 0, 0, 0, 0, 0}};
    /* Exponents are public and fixed by the caller. */
    while (e) {
        if (e & 1)
            r = arith_fe_mul(r, a);
        a = arith_fe_mul(a, a);
        e >>= 1;
    }
    return r;
}
int arith_fe_inverse(arith_fe *out, arith_fe a)
{
    if (!out)
        return 0;
    arith_fe r = {{1, 0, 0, 0, 0, 0}}, zero = {{0}};
    /* q^6 - 2 has base-q digits (q-1,...,q-1,q-2). */
    for (unsigned i = 0; i < 6; ++i) {
        r = fpow(r, ARITH_Q);
        r = arith_fe_mul(r, fpow(a, ARITH_Q - 1 - (i == 5)));
    }
    *out = r;
    return !arith_fe_equal(a, zero);
}

/* Polynomial Euclidean algorithm, used only on public startup constants.
 */
static int degree(const uint16_t *a, int n)
{
    while (n >= 0 && a[n] == 0)
        --n;
    return n;
}
static uint16_t qpow(uint16_t a, unsigned e)
{
    uint16_t r = 1;
    while (e) {
        if (e & 1)
            r = aq_mul(r, a);
        a = aq_mul(a, a);
        e >>= 1;
    }
    return r;
}
static int coprime(const uint16_t f[6], arith_fe a)
{
    uint16_t u[7], v[7] = {0};
    memcpy(u, f, 12);
    u[6] = 1;
    memcpy(v, a.c, 12);
    int du = 6, dv = degree(v, 5);
    while (dv >= 0) {
        uint16_t inv = qpow(v[dv], ARITH_Q - 2);
        while (du >= dv) {
            uint16_t k = aq_mul(u[du], inv);
            for (int j = 0; j <= dv; ++j)
                u[du - dv + j] = aq_sub(u[du - dv + j], aq_mul(k, v[j]));
            du = degree(u, du);
        }
        for (unsigned j = 0; j < 7; ++j) {
            uint16_t t = u[j];
            u[j] = v[j];
            v[j] = t;
        }
        int d = du;
        du = dv;
        dv = d;
    }
    return du == 0;
}
static arith_fe poly_mul(arith_fe a, arith_fe b, const uint16_t f[6])
{
    uint16_t t[11] = {0};
    for (unsigned i = 0; i < 6; ++i)
        for (unsigned j = 0; j < 6; ++j)
            t[i + j] = aq_add(t[i + j], aq_mul(a.c[i], b.c[j]));
    for (int i = 10; i >= 6; --i)
        for (unsigned j = 0; j < 6; ++j)
            t[i - 6 + j] = aq_sub(t[i - 6 + j], aq_mul(t[i], f[j]));
    arith_fe r;
    memcpy(r.c, t, 12);
    return r;
}
static arith_fe frobenius(arith_fe a, const uint16_t f[6])
{
    arith_fe r = {{1, 0, 0, 0, 0, 0}};
    unsigned e = ARITH_Q;
    while (e) {
        if (e & 1)
            r = poly_mul(r, a, f);
        a = poly_mul(a, a, f);
        e >>= 1;
    }
    return r;
}
int arith_modulus_irreducible(const uint16_t f[6])
{
    if (!f)
        return 0;
    for (unsigned i = 0; i < 6; ++i)
        if (f[i] >= ARITH_Q)
            return 0;
    arith_fe x = {{0, 1, 0, 0, 0, 0}}, h = x;
    /* Prime divisors of 6 are 2 and 3: gcd at q^3 and q^2. */
    for (unsigned i = 1; i <= 6; ++i) {
        h = frobenius(h, f);
        if ((i == 2 || i == 3) && !coprime(f, arith_fe_sub(h, x)))
            return 0;
    }
    return arith_fe_equal(h, x);
}
int arith_field_selftest(void)
{
    const uint16_t f[6] = {3, 0, 0, 1, 0, 0};
    return arith_modulus_irreducible(f);
}
