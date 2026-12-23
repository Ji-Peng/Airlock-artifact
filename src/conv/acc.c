/* Circuit Acc_k: Z = (sum_v c_v x_v + R) mod q from committed bits.
 *
 * Values with the same coefficient c are summed in a carry-save heap per
 * bin (one full adder per absorbed bit); the bin sum enters a global
 * column heap once per set bit of c (shift-and-add); the global sum is
 * folded with the constants 2^i mod q and finished by conditional
 * subtractions of 2^j q. A bin is added directly, bit by bit, when that
 * is cheaper. Every step is exact for all 12-bit inputs, canonical or
 * not, so the circuit never relies on the canonical flag.
 *
 * The same generator drives four engines: gate counting, the prover's
 * bit-only first pass (which fixes the AND corrections), the prover's
 * MAC pass and the verifier's key pass. The circuit depends only on
 * public coefficients, so both parties emit identical gate sequences. */
#include <stdlib.h>
#include <string.h>

#include "internal.h"

#define ACC_COLS 96

void ce_init(ce *e, int mode, gc_block delta, const prep_bit *fresh,
             uint64_t cap, uint8_t *corr, chi_stream *chi)
{
    memset(e, 0, sizeof(*e));
    e->mode = mode;
    e->delta = delta;
    e->fresh = fresh;
    e->cap = cap;
    e->corr = corr;
    e->chi = chi;
#ifdef CONV_TEST_HOOKS
    e->flip_gate = UINT64_MAX;
#endif
}

static inline cw ce_xor(cw a, cw b)
{
    cw r = {gf_xor(a.t, b.t), (uint8_t)(a.b ^ b.b)};
    return r;
}
static inline cw ce_not(const ce *e, cw a)
{
    if (e->mode == CE_VERIFY)
        a.t = gf_xor(a.t, e->delta);
    else
        a.b ^= 1;
    return a;
}
static cw ce_and(ce *e, cw a, cw b)
{
    uint64_t g = e->ands++;
    cw c = {{0, 0}, 0};
    if (e->mode == CE_COUNT)
        return c;
    if (g >= e->cap) {
        e->overflow = 1;
        return c;
    }
    const prep_bit *f = &e->fresh[g];
    if (e->mode == CE_BITS) {
        uint8_t v = (uint8_t)(a.b & b.b);
#ifdef CONV_TEST_HOOKS
        if (e->force) {
            v = e->force_bit;
            e->force = 0;
        }
        if (g == e->flip_gate)
            v ^= 1;
#endif
        e->corr[g >> 3] |= (uint8_t)(((v ^ f->bit) & 1) << (g & 7));
        c.b = v;
        return c;
    }
    uint8_t d = (uint8_t)((e->corr[g >> 3] >> (g & 7)) & 1);
    gc_block chi = chi_next(e->chi);
    if (e->mode == CE_PROVE) {
        /* (M_a + aY)(M_b + bY) + (M_c + cY) Y
         *   = M_a M_b + (a M_b + b M_a + M_c) Y + (ab + c) Y^2. */
        c.b = (uint8_t)((f->bit ^ d) & 1);
        c.t = f->mac;
        gc_block a1 =
            gf_xor(gf_xor(gf_select(b.t, a.b), gf_select(a.t, b.b)), c.t);
        gf_wide_xor(&e->acc0, gf_clmul(chi, gf_mul(a.t, b.t)));
        gf_wide_xor(&e->acc1, gf_clmul(chi, a1));
    } else {
        /* K_c = K_r xor d Delta commits the corrected bit. */
        c.t = gf_xor(f->key, gf_select(e->delta, d));
        gf_wide_xor(&e->acc0, gf_clmul(chi, gf_mul(a.t, b.t)));
        gf_wide_xor(&e->acc1, gf_clmul(chi, c.t));
    }
    return c;
}

static inline tv tw(cw w)
{
    tv r;
    r.w = w;
    r.kind = TV_WIRE;
    return r;
}
static inline tv tk(unsigned bit)
{
    tv r;
    memset(&r, 0, sizeof(r));
    r.kind = (uint8_t)(bit & 1);
    return r;
}
static tv txor(const ce *e, tv a, tv b)
{
    if (a.kind != TV_WIRE && b.kind != TV_WIRE)
        return tk((unsigned)(a.kind ^ b.kind));
    if (a.kind != TV_WIRE) {
        tv t = a;
        a = b;
        b = t;
    }
    if (b.kind == TV_ZERO)
        return a;
    if (b.kind == TV_ONE)
        return tw(ce_not(e, a.w));
    return tw(ce_xor(a.w, b.w));
}
static tv tand(ce *e, tv a, tv b)
{
    if (a.kind == TV_ZERO || b.kind == TV_ZERO)
        return tk(0);
    if (a.kind == TV_ONE)
        return b;
    if (b.kind == TV_ONE)
        return a;
    return tw(ce_and(e, a.w, b.w));
}
static cw tv_wire(const ce *e, tv a)
{
    if (a.kind == TV_WIRE)
        return a.w;
    cw r = {{0, 0}, 0};
    if (a.kind == TV_ONE) {
        if (e->mode == CE_VERIFY)
            r.t = e->delta;
        else
            r.b = 1;
    }
    return r;
}

typedef struct {
    cw *v;
    size_t n, cap;
} cvec;
typedef struct {
    cvec col[ACC_COLS];
    int bad;
} heap;

static void push(heap *h, size_t j, cw w)
{
    if (j >= ACC_COLS) {
        h->bad = 1;
        return;
    }
    cvec *c = &h->col[j];
    if (c->n == c->cap) {
        size_t cap = c->cap ? 2 * c->cap : 64;
        cw *v = realloc(c->v, cap * sizeof(*v));
        if (!v) {
            h->bad = 1;
            return;
        }
        c->v = v;
        c->cap = cap;
    }
    c->v[c->n++] = w;
}
static void heap_clear(heap *h)
{
    for (size_t j = 0; j < ACC_COLS; ++j)
        h->col[j].n = 0;
}
static void heap_free(heap *h)
{
    for (size_t j = 0; j < ACC_COLS; ++j)
        free(h->col[j].v);
}
static unsigned bitlen(uint64_t x)
{
    unsigned w = 0;
    while (x) {
        ++w;
        x >>= 1;
    }
    return w;
}

/* Reduces the heap to one bit per column with full adders (3 -> 2) and
 * one half adder per column of height 2. Writes up to `width` bits; bits
 * above the value bound are zero for every correct evaluation and are
 * dropped. The heap is left empty. */
static void reduce(ce *e, heap *h, tv *out, unsigned width)
{
    for (size_t j = 0; j < ACC_COLS; ++j) {
        cvec *c = &h->col[j];
        while (c->n >= 3) {
            cw z = c->v[--c->n], y = c->v[--c->n], x = c->v[--c->n];
            cw xz = ce_xor(x, z), yz = ce_xor(y, z);
            cw carry = ce_xor(ce_and(e, xz, yz), z);
            push(h, j, ce_xor(xz, y));
            push(h, j + 1, carry);
        }
        if (c->n == 2) {
            cw y = c->v[--c->n], x = c->v[--c->n];
            cw carry = ce_and(e, x, y);
            push(h, j, ce_xor(x, y));
            push(h, j + 1, carry);
        }
        if (j < width)
            out[j] = c->n ? tw(c->v[0]) : tk(0);
        c->n = 0;
    }
    for (size_t j = ACC_COLS; j < width; ++j)
        out[j] = tk(0);
}

/* Same gate count as reduce, from column heights alone. */
static uint64_t reduce_cost(uint64_t *height, size_t cols)
{
    uint64_t ands = 0;
    for (size_t j = 0; j < cols; ++j) {
        uint64_t h = height[j], carries = 0;
        if (h >= 3) {
            uint64_t fa = (h - 1) / 2;
            ands += fa;
            carries += fa;
            h -= 2 * fa;
        }
        if (h == 2) {
            ++ands;
            ++carries;
            h = 1;
        }
        if (carries) {
            if (j + 1 >= cols)
                return UINT64_MAX;
            height[j + 1] += carries;
        }
        height[j] = h;
    }
    return ands;
}

static uint64_t pow2_mod_q(unsigned i)
{
    uint64_t v = 1;
    for (unsigned k = 0; k < i; ++k)
        v = (2 * v) % CONV_Q;
    return v;
}

#ifdef CONV_TEST_HOOKS
static unsigned tv_bit(tv a)
{
    return a.kind == TV_WIRE ? a.w.b : a.kind;
}
static tv forced_and(ce *e, tv a, tv b, unsigned bit)
{
    if (e->forge && e->mode == CE_BITS && a.kind == TV_WIRE &&
        b.kind == TV_WIRE) {
        e->force = 1;
        e->force_bit = (uint8_t)(bit & 1);
    }
    return tand(e, a, b);
}
#endif

/* X - C if X >= C, else X, for a public C < 2^width: one ripple adder of
 * the constant 2^width - C and one multiplexer layer. */
static void condsub(ce *e, tv *num, unsigned width, uint64_t c, int last)
{
    tv s[64], carry = tk(0);
    uint64_t k = (((uint64_t)1 << width) - c);
    (void)last;
    for (unsigned i = 0; i < width; ++i) {
        tv ki = tk((unsigned)(k >> i) & 1);
        tv t1 = txor(e, num[i], carry), t2 = txor(e, ki, carry);
        s[i] = txor(e, t1, ki);
        tv a;
#ifdef CONV_TEST_HOOKS
        if (last && i == width - 1)
            /* Select bit chosen so that output bit 0 equals the target. */
            a = forced_and(
                e, t1, t2,
                tv_bit(num[0]) ^ (e->forge_y & 1) ^ tv_bit(carry));
        else
#endif
            a = tand(e, t1, t2);
        carry = txor(e, a, carry);
    }
    for (unsigned i = 0; i < width; ++i) {
        tv d = txor(e, s[i], num[i]), m;
#ifdef CONV_TEST_HOOKS
        if (last && i >= 1 && i < CONV_BITS)
            m = forced_and(e, carry, d,
                           tv_bit(num[i]) ^ ((e->forge_y >> i) & 1));
        else
#endif
            m = tand(e, carry, d);
        num[i] = txor(e, num[i], m);
    }
}

/* Fold and subtract until the value is below q. */
static int tail(ce *e, heap *h, tv *num, unsigned *width, uint64_t *bound)
{
    for (unsigned round = 0; *bound >= 8192; ++round) {
        if (round > 16)
            return 0;
        uint64_t nb = 0;
        for (unsigned i = 0; i < *width; ++i) {
            if (num[i].kind == TV_ZERO)
                continue;
            if (num[i].kind != TV_WIRE)
                return 0;
            uint64_t v = i < CONV_BITS ? (uint64_t)1 << i : pow2_mod_q(i);
            nb += v;
            for (unsigned j = 0; j < CONV_BITS; ++j)
                if ((v >> j) & 1)
                    push(h, j, num[i].w);
        }
        if (h->bad)
            return 0;
        *bound = nb;
        *width = bitlen(nb);
        reduce(e, h, num, *width);
    }
    int top = 0;
    while (((uint64_t)CONV_Q << (top + 1)) <= *bound)
        ++top;
    for (int j = top; j >= 0; --j) {
        uint64_t c = (uint64_t)CONV_Q << j;
        if (*bound < c)
            continue;
        condsub(e, num, *width, c, j == 0);
        *bound = *bound - c > c - 1 ? *bound - c : c - 1;
        unsigned w = bitlen(*bound);
        for (unsigned i = w; i < *width; ++i)
            num[i] = tk(0);
        *width = w;
    }
    return *bound < CONV_Q;
}

struct acc_ctx {
    size_t n;
    unsigned m;
    uint32_t *start, *order;
    /* Gate count of a bin by its size; UINT64_MAX = not computed. */
    uint64_t *bin_cost;
    heap g, b;
};

acc_ctx *acc_new(size_t n, unsigned m)
{
    acc_ctx *a = calloc(1, sizeof(*a));
    if (!a)
        return NULL;
    a->n = n;
    a->m = m;
    a->start = calloc((size_t)m + 1, sizeof(*a->start));
    a->order = calloc(n ? n : 1, sizeof(*a->order));
    a->bin_cost = malloc((n + 1) * sizeof(*a->bin_cost));
    if (!a->start || !a->order || !a->bin_cost) {
        acc_free(a);
        return NULL;
    }
    for (size_t i = 0; i <= n; ++i)
        a->bin_cost[i] = UINT64_MAX;
    return a;
}
void acc_free(acc_ctx *a)
{
    if (!a)
        return;
    free(a->start);
    free(a->order);
    free(a->bin_cost);
    heap_free(&a->g);
    heap_free(&a->b);
    free(a);
}
static uint64_t bin_cost(acc_ctx *a, size_t nc)
{
    if (a->bin_cost[nc] == UINT64_MAX) {
        uint64_t height[ACC_COLS] = {0};
        for (unsigned t = 0; t < CONV_BITS; ++t)
            height[t] = nc;
        a->bin_cost[nc] = reduce_cost(height, ACC_COLS);
    }
    return a->bin_cost[nc];
}

int acc_build(acc_ctx *a, ce *e, const uint16_t *coef, const cw *x,
              const cw *r, cw out[CONV_BITS])
{
    const unsigned m = a->m;
    memset(a->start, 0, ((size_t)m + 1) * sizeof(*a->start));
    for (size_t v = 0; v < a->n; ++v) {
        if (coef[v] >= m)
            return 0;
        a->start[coef[v] + 1]++;
    }
    for (unsigned c = 0; c < m; ++c)
        a->start[c + 1] += a->start[c];
    {
        /* Advanced while filling, then shifted back to bin starts. */
        uint32_t *fill = a->start;
        for (size_t v = 0; v < a->n; ++v)
            a->order[fill[coef[v]]++] = (uint32_t)v;
        for (unsigned c = m; c > 0; --c)
            fill[c] = fill[c - 1];
        fill[0] = 0;
    }
    heap_clear(&a->g);
    heap_clear(&a->b);
    uint64_t sumc = 0;
    tv bits[ACC_COLS];
    for (unsigned c = 1; c < m; ++c) {
        size_t lo = a->start[c], nc = a->start[c + 1] - lo;
        if (!nc)
            continue;
        sumc += (uint64_t)c * nc;
        unsigned p = (unsigned)__builtin_popcount(c);
        unsigned w = bitlen((uint64_t)4095 * nc);
        uint64_t direct = (uint64_t)CONV_BITS * p * nc;
        if (nc == 1 || direct <= bin_cost(a, nc) + (uint64_t)p * w) {
            for (size_t i = lo; i < lo + nc; ++i) {
                const cw *xv = x + (size_t)CONV_BITS * a->order[i];
                for (unsigned t = 0; t < CONV_BITS; ++t)
                    for (unsigned j = 0; j < 12; ++j)
                        if ((c >> j) & 1)
                            push(&a->g, t + j, xv[t]);
            }
            continue;
        }
        for (size_t i = lo; i < lo + nc; ++i) {
            const cw *xv = x + (size_t)CONV_BITS * a->order[i];
            for (unsigned t = 0; t < CONV_BITS; ++t)
                push(&a->b, t, xv[t]);
        }
        if (a->b.bad)
            return 0;
        reduce(e, &a->b, bits, w);
        for (unsigned i = 0; i < w; ++i) {
            if (bits[i].kind != TV_WIRE)
                continue;
            for (unsigned j = 0; j < 12; ++j)
                if ((c >> j) & 1)
                    push(&a->g, i + j, bits[i].w);
        }
    }
    for (unsigned t = 0; t < CONV_BITS; ++t)
        push(&a->g, t, r[t]);
    if (a->g.bad)
        return 0;
    uint64_t bound = (uint64_t)4095 * (sumc + 1);
    unsigned width = bitlen(bound);
    tv num[ACC_COLS];
    reduce(e, &a->g, num, width);
    if (a->g.bad || !tail(e, &a->g, num, &width, &bound) || a->g.bad)
        return 0;
    for (unsigned t = 0; t < CONV_BITS; ++t)
        out[t] = tv_wire(e, t < width ? num[t] : tk(0));
    return 1;
}

/* Upper bound on the gates of the fold and subtraction stage. For an input
 * of width W, a fold reduces at most 12 + sum_{12 <= i < W}
 * popcount(2^i mod q) bits (a reduction never costs more gates than its
 * input bits) and produces a value of width at most W' = bitlen(4095 +
 * sum_{12 <= i < W} (2^i mod q)); an actual run takes a prefix of these
 * folds with no larger widths. It ends with at most two conditional
 * subtractions (2q, q) on at most 13 bits, 2 * 13 gates each. */
static uint64_t tail_bound(void)
{
    uint64_t worst = 0;
    for (unsigned w0 = 12; w0 <= 56; ++w0) {
        uint64_t cost = 0;
        unsigned w = w0;
        for (unsigned round = 0; w >= 14; ++round) {
            if (round > 16)
                return UINT64_MAX;
            uint64_t nb = 4095, bits = CONV_BITS;
            for (unsigned i = CONV_BITS; i < w; ++i) {
                uint64_t v = pow2_mod_q(i);
                nb += v;
                bits += (uint64_t)__builtin_popcountll(v);
            }
            cost += bits;
            w = bitlen(nb);
        }
        cost += 2 * 2 * 13;
        if (cost > worst)
            worst = cost;
    }
    return worst;
}

typedef struct {
    double gain, cost;
} step;
static int step_cmp(const void *pa, const void *pb)
{
    const step *a = pa, *b = pb;
    /* Descending gain / cost. */
    double l = a->gain * b->cost, r = b->gain * a->cost;
    return l > r ? -1 : l < r ? 1 : 0;
}

uint64_t acc_and_bound(size_t n, unsigned m)
{
    /* Per circuit: 12 bits of R and, per nonempty bin c of size n_c and
     * p = popcount(c) set bits, at most min(12 p n_c, 12 n_c + p (12 +
     * bitlen(n_c))) gates (direct: one gate per global input bit, since a
     * reduction never costs more gates than its input bits; binned: at
     * most 12 n_c inside the bin plus p (12 + bitlen(n_c)) global bits).
     * Writing this as 12 n_c + g_c(n_c), g_c is at most the minimum of
     * the line 12 (p - 1) n and the piecewise-linear concave majorant of
     * p (12 + bitlen(n)) with breakpoints 1, 2, 4, 8, ...; this minimum
     * is concave, so the sum over bins under sum n_c = n is bounded by a
     * fractional knapsack over its linear pieces. */
    unsigned levels = bitlen(n) + 1;
    size_t cap = (size_t)(m - 1) * 2 * (levels + 1);
    step *s = malloc(cap * sizeof(*s));
    if (!s)
        return UINT64_MAX;
    size_t k = 0;
    for (unsigned c = 1; c < m; ++c) {
        double p = (double)__builtin_popcount(c), slope = 12.0 * (p - 1);
        double u = 0, lu = 0;
        for (unsigned j = 0; j <= levels; ++j) {
            double v = (double)((uint64_t)1 << j), lv = (13.0 + j) * p;
            double gu = slope * u < lu ? slope * u : lu;
            double gv = slope * v < lv ? slope * v : lv;
            /* Crossing of the line and the segment, if inside. */
            double ls = (lv - lu) / (v - u), x = v;
            if (slope != ls) {
                double cx = (lu - ls * u) / (slope - ls);
                if (cx > u && cx < v)
                    x = cx;
            }
            if (x < v) {
                double gx = slope * x;
                s[k++] = (step){gx - gu, x - u};
                s[k++] = (step){gv - gx, v - x};
            } else {
                s[k++] = (step){gv - gu, v - u};
            }
            u = v;
            lu = lv;
        }
    }
    qsort(s, k, sizeof(*s), step_cmp);
    double budget = (double)n, gain = 0;
    for (size_t i = 0; i < k && budget > 0; ++i) {
        if (s[i].gain <= 0)
            break;
        if (s[i].cost <= budget) {
            gain += s[i].gain;
            budget -= s[i].cost;
        } else {
            gain += s[i].gain * budget / s[i].cost;
            budget = 0;
        }
    }
    free(s);
    uint64_t t = tail_bound();
    if (t == UINT64_MAX)
        return UINT64_MAX;
    /* Rounding margin for the floating-point sum. */
    return (uint64_t)CONV_BITS * n + CONV_BITS +
           (uint64_t)(gain * 1.000001) + 2 + t;
}

/* ---- canonical flag ----
 * x >= q = 0b110100000001 iff x11 x10 (x9 or x8 (x7 or ... or x0)).
 * Each bit is the polynomial M_j + x_j Y (Y stands for Delta). OR of
 * polynomials of degrees da and db is a Y^db + b Y^da + a b, so every
 * intermediate is homogeneous and the leading coefficient of the degree-12
 * result is the flag. The verifier evaluates the same expression at Delta
 * from its keys. */
static void poly_mul_lin(const gc_block *a, unsigned d, cw x, gc_block *r)
{
    /* r = a (M + x Y), degree d + 1; r may not alias a. */
    for (unsigned i = 0; i <= d + 1; ++i) {
        gc_block v = {0, 0};
        if (i <= d)
            v = gf_mul(a[i], x.t);
        if (i >= 1)
            v = gf_xor(v, gf_select(a[i - 1], x.b));
        r[i] = v;
    }
}
static void poly_or_lin(const gc_block *a, unsigned d, cw x, gc_block *r)
{
    /* r = x Y^d + a Y + x a. */
    poly_mul_lin(a, d, x, r);
    for (unsigned i = 0; i <= d; ++i)
        r[i + 1] = gf_xor(r[i + 1], a[i]);
    r[d] = gf_xor(r[d], x.t);
    r[d + 1].lo ^= x.b;
}
void flag_poly(const cw x[CONV_BITS], gc_block coef[CONV_DEGREE + 1])
{
    gc_block p[CONV_DEGREE + 1], q[CONV_DEGREE + 1];
    p[0] = x[0].t;
    p[1] = (gc_block){x[0].b, 0};
    unsigned d = 1;
    for (unsigned j = 1; j <= 7; ++j, ++d) {
        poly_or_lin(p, d, x[j], q);
        memcpy(p, q, (d + 2) * sizeof(*p));
    }
    /* Degrees 9, 10, 11 and 12. */
    poly_mul_lin(p, d++, x[8], q);
    poly_or_lin(q, d++, x[9], p);
    poly_mul_lin(p, d++, x[10], q);
    poly_mul_lin(q, d++, x[11], coef);
}
gc_block flag_eval(const cw k[CONV_BITS],
                   const gc_block dpow[CONV_DEGREE + 1])
{
    gc_block t = k[0].t;
    unsigned d = 1;
    for (unsigned j = 1; j <= 7; ++j, ++d)
        t = gf_xor(gf_xor(gf_mul(k[j].t, dpow[d]), gf_mul(t, dpow[1])),
                   gf_mul(k[j].t, t));
    t = gf_mul(t, k[8].t);
    ++d;
    t = gf_xor(gf_xor(gf_mul(k[9].t, dpow[d]), gf_mul(t, dpow[1])),
               gf_mul(k[9].t, t));
    t = gf_mul(t, k[10].t);
    return gf_mul(t, k[11].t);
}
