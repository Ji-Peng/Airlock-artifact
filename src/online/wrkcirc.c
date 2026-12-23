/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Whole-circuit garbling and evaluation with per-gate evaluator checks
 * (WRK-style rows) over a scheduled Bristol circuit. AND gates of one
 * stage are processed as one batch; material, rows and authentication
 * data follow the scheduled AND order.
 */

#include <stdlib.h>
#include <string.h>

#include "online.h"

static void linear_garble(const gc_circuit *c, size_t lo, size_t hi,
                          gc_block delta, gc_block *w)
{
    for (size_t i = lo; i < hi; i++) {
        gc_gate g = c->gates[i];
        switch (g.op) {
            case GC_XOR:
                w[g.out] = gc_xor(w[g.a], w[g.b]);
                break;
            case GC_NOT:
                w[g.out] = gc_xor(w[g.a], delta);
                break;
            case GC_EQW:
                w[g.out] = w[g.a];
                break;
            case GC_ZERO:
                w[g.out] = (gc_block){0, 0};
                break;
            case GC_ONE:
                w[g.out] = delta;
                break;
            default:
                break;
        }
    }
}

static void linear_eval(const gc_circuit *c, size_t lo, size_t hi,
                        gc_block *w, uint8_t *l)
{
    for (size_t i = lo; i < hi; i++) {
        gc_gate g = c->gates[i];
        switch (g.op) {
            case GC_XOR:
                w[g.out] = gc_xor(w[g.a], w[g.b]);
                l[g.out] = (uint8_t)(l[g.a] ^ l[g.b]);
                break;
            case GC_NOT:
                w[g.out] = w[g.a];
                l[g.out] = (uint8_t)(l[g.a] ^ 1U);
                break;
            case GC_EQW:
                w[g.out] = w[g.a];
                l[g.out] = l[g.a];
                break;
            case GC_ZERO:
                w[g.out] = (gc_block){0, 0};
                l[g.out] = 0;
                break;
            case GC_ONE:
                w[g.out] = (gc_block){0, 0};
                l[g.out] = 1;
                break;
            default:
                break;
        }
    }
}

typedef struct {
    gc_block *a, *b, *o;
    uint8_t *la, *lb, *lo;
} wrk_scratch;

static int scratch_alloc(wrk_scratch *s, size_t n)
{
    size_t m = n ? n : 1U;
    memset(s, 0, sizeof(*s));
    s->a = malloc(m * sizeof(gc_block));
    s->b = malloc(m * sizeof(gc_block));
    s->o = malloc(m * sizeof(gc_block));
    s->la = malloc(m);
    s->lb = malloc(m);
    s->lo = malloc(m);
    return (s->a && s->b && s->o && s->la && s->lb && s->lo) ? 0 : -1;
}

static void scratch_free(wrk_scratch *s)
{
    free(s->a);
    free(s->b);
    free(s->o);
    free(s->la);
    free(s->lb);
    free(s->lo);
}

static size_t max_stage_ands(const gc_circuit *c)
{
    size_t mx = 0;
    for (size_t d = 1; d < c->layers; d += 2) {
        size_t k = c->layer[d + 1] - c->layer[d];
        if (k > mx)
            mx = k;
    }
    return mx;
}

int tdec_wrk_circuit_garble(const gc_wrk_ctx *ctx, gc_block delta,
                            const gc_circuit *c, gc_material m,
                            gc_material macs, gc_wrk_rows rows,
                            gc_block *w)
{
    wrk_scratch s;
    size_t ai = 0;
    if (!ctx || !c || !w || ctx->gates < c->ands ||
        scratch_alloc(&s, max_stage_ands(c)) != 0) {
        return -1;
    }
    for (size_t d = 0; d < c->layers; d++) {
        size_t lo = c->layer[d], hi = c->layer[d + 1];
        if ((d & 1U) == 0U) {
            linear_garble(c, lo, hi, delta, w);
            continue;
        }
        size_t k = hi - lo;
        for (size_t j = 0; j < k; j++) {
            s.a[j] = w[c->gates[lo + j].a];
            s.b[j] = w[c->gates[lo + j].b];
        }
        gc_material mm = {m.a + ai, m.b + ai, m.c + ai};
        gc_material mc = {macs.a + ai, macs.b + ai, macs.c + ai};
        gc_wrk_rows rr = {rows.g0 + ai, rows.g1 + ai, rows.t0 + ai,
                          rows.t1 + ai, rows.t2 + ai};
        gc_wrk_garble(ctx, delta, ai, k, s.a, s.b, mm, mc, rr, s.o);
        for (size_t j = 0; j < k; j++)
            w[c->gates[lo + j].out] = s.o[j];
        ai += k;
    }
    scratch_free(&s);
    return ai == c->ands ? 0 : -1;
}

int tdec_wrk_circuit_evaluate(const gc_wrk_ctx *ctx, gc_block delta,
                              const gc_circuit *c, gc_material m,
                              gc_wrk_auth auth, gc_wrk_rows rows,
                              gc_block *w, uint8_t *l, size_t *failure)
{
    wrk_scratch s;
    size_t ai = 0;
    int rc = 0;
    if (!ctx || !c || !w || !l || ctx->gates < c->ands ||
        scratch_alloc(&s, max_stage_ands(c)) != 0) {
        return -1;
    }
    for (size_t d = 0; d < c->layers && rc == 0; d++) {
        size_t lo = c->layer[d], hi = c->layer[d + 1];
        if ((d & 1U) == 0U) {
            linear_eval(c, lo, hi, w, l);
            continue;
        }
        size_t k = hi - lo;
        for (size_t j = 0; j < k; j++) {
            gc_gate g = c->gates[lo + j];
            s.a[j] = w[g.a];
            s.b[j] = w[g.b];
            s.la[j] = l[g.a];
            s.lb[j] = l[g.b];
        }
        gc_material mm = {m.a + ai, m.b + ai, m.c + ai};
        gc_wrk_auth aa = {
            {auth.keys.a + ai, auth.keys.b + ai, auth.keys.c + ai},
            auth.bits + ai};
        gc_wrk_rows rr = {rows.g0 + ai, rows.g1 + ai, rows.t0 + ai,
                          rows.t1 + ai, rows.t2 + ai};
        size_t bad = gc_wrk_evaluate(ctx, delta, ai, k, s.a, s.b, s.la,
                                     s.lb, mm, aa, rr, s.o, s.lo);
        if (bad != SIZE_MAX) {
            if (failure)
                *failure = bad;
            rc = 1;
            break;
        }
        for (size_t j = 0; j < k; j++) {
            gc_gate g = c->gates[lo + j];
            w[g.out] = s.o[j];
            l[g.out] = s.lo[j];
        }
        ai += k;
    }
    scratch_free(&s);
    if (rc == 0 && ai != c->ands)
        rc = -1;
    return rc;
}
