#include "zk.h"

#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>

#include "gf.h"
#include "internal.h"

#ifdef ZK_TEST_HOOKS
size_t zk_test_flip_and = SIZE_MAX;
const uint8_t *zk_test_flip_set = NULL;
#endif

/* Compiled operations. Slots index the public pool (one bit each) or the
 * committed pool (bit and MAC or key); the suffix names the pools of the
 * operands: P public, C committed, CP committed and public. */
enum {
    OP_P0,
    OP_P1,
    OP_PXOR,
    OP_PAND,
    OP_PNOT,
    OP_PCOPY,
    OP_CXOR,
    OP_CNOT,
    OP_CCOPY,
    OP_CPXOR,
    OP_CPAND,
    OP_CAND
};

typedef struct {
    uint8_t op;
    uint32_t a, b, o;
} zop;

/* Where an input or output wire lives: pool (0 public, 1 committed, 2
 * unused) and slot. */
typedef struct {
    uint8_t pool;
    uint32_t slot;
} zloc;

/* A run of consecutive operations of one kind. */
typedef struct {
    uint8_t op;
    size_t first, count;
} zrun_span;

struct zk_plan {
    zop *ops;
    zrun_span *runs;
    size_t nops, nruns, ands;
    uint32_t pub_slots, com_slots;
    uint32_t inputs, outputs;
    /* Per input wire, its location (pool 2: never read). */
    zloc *in;
    zloc *out;
    /* Segment layout the plan was compiled for. */
    zk_segment *layout;
    size_t layout_count;
};

struct zk_prover {
    const zk_plan *plan;
    /* Per committed AND: M_a M_b and a M_b + b M_a + M_c. */
    gc_block *a0, *a1;
    gc_block mask_mac, mask_value;
    uint64_t domain;
    /* A second response to one commitment, under another seed, would
     * give the verifier linear equations in the witness. */
    int answered;
};

/* Slot allocator: a stack of free slots per pool. */
typedef struct {
    uint32_t *free;
    size_t nfree, cap;
    uint32_t next;
} pool;

static int pool_get(pool *p, uint32_t *slot)
{
    if (p->nfree) {
        *slot = p->free[--p->nfree];
        return 0;
    }
    *slot = p->next++;
    return 0;
}

static int pool_put(pool *p, uint32_t slot)
{
    if (p->nfree == p->cap) {
        size_t cap = p->cap ? 2 * p->cap : 1024;
        uint32_t *f = realloc(p->free, cap * sizeof(uint32_t));
        if (!f)
            return -1;
        p->free = f;
        p->cap = cap;
    }
    p->free[p->nfree++] = slot;
    return 0;
}

void zk_plan_free(zk_plan *p)
{
    if (!p)
        return;
    free(p->ops);
    free(p->runs);
    free(p->in);
    free(p->out);
    free(p->layout);
    free(p);
}

size_t zk_plan_ands(const zk_plan *p)
{
    return p->ands;
}

size_t zk_plan_fresh(const zk_plan *p)
{
    return ZK_MASK_BITS + p->ands;
}

uint32_t zk_plan_outputs(const zk_plan *p)
{
    return p->outputs;
}

size_t zk_correction_bytes(const zk_plan *p)
{
    return (p->ands + 7) / 8;
}

enum { CL_UNSET = 0, CL_PUB = 1, CL_COM = 2 };

/* A live gate before scheduling: its operation, wires and level. */
typedef struct {
    uint32_t level, a, b, out;
    uint8_t op, nin;
} zgate;

static int gate_order(const void *x, const void *y)
{
    const zgate *g = x, *h = y;
    if (g->level != h->level)
        return g->level < h->level ? -1 : 1;
    if (g->op != h->op)
        return g->op < h->op ? -1 : 1;
    return g->out < h->out ? -1 : g->out > h->out;
}

/* Compilation: (1) classes of the input wires from the layout; (2) live
 * gates by a backward pass from the outputs; (3) the operation and the
 * topological level of every live gate; (4) gates sorted by level and,
 * within a level, by operation, so that evaluation runs long loops of one
 * operation; (5) wire slots reused by liveness in that order. */
zk_plan *zk_plan_new(const gc_circuit *c, const zk_segment *seg,
                     size_t count)
{
    if (!c || !seg || c->outputs > c->wires || c->inputs > c->wires)
        return NULL;
    size_t nw = c->wires ? c->wires : 1;
    zk_plan *p = calloc(1, sizeof(*p));
    uint8_t *cls = calloc(nw, 1), *need = calloc(nw, 1);
    uint32_t *level = calloc(nw, sizeof(uint32_t));
    size_t *last = malloc(nw * sizeof(size_t));
    uint32_t *slot = malloc(nw * sizeof(uint32_t));
    zgate *gs = malloc((c->count ? c->count : 1) * sizeof(zgate));
    pool pp = {0}, pc = {0};
    size_t ng = 0;
    int ok = p && cls && need && level && last && slot && gs;
    if (ok) {
        p->inputs = c->inputs;
        p->outputs = c->outputs;
        p->in = malloc((c->inputs ? c->inputs : 1) * sizeof(zloc));
        p->out = malloc((c->outputs ? c->outputs : 1) * sizeof(zloc));
        p->layout = malloc((count ? count : 1) * sizeof(zk_segment));
        ok = p->in && p->out && p->layout;
    }
    for (size_t s = 0; ok && s < count; ++s) {
        const zk_segment *g = &seg[s];
        if ((uint64_t)g->start + g->length > c->inputs ||
            (g->kind != ZK_PUBLIC && g->kind != ZK_COMMITTED &&
             g->kind != ZK_ZERO)) {
            ok = 0;
            break;
        }
        p->layout[s] = *g;
        p->layout[s].bits = NULL;
        p->layout[s].committed = NULL;
        for (uint32_t i = 0; i < g->length; ++i) {
            if (cls[g->start + i]) {
                ok = 0;
                break;
            }
            cls[g->start + i] = g->kind == ZK_COMMITTED ? CL_COM : CL_PUB;
        }
    }
    if (p)
        p->layout_count = count;
    for (uint32_t w = 0; ok && w < c->inputs; ++w)
        ok = cls[w] != CL_UNSET;
    /* Live gates: outputs are needed, and so are the operands of a gate
     * whose output is needed. */
    for (uint32_t k = 0; ok && k < c->outputs; ++k)
        need[c->wires - c->outputs + k] = 1;
    for (size_t i = c->count; ok && i-- > 0;) {
        const gc_gate *g = &c->gates[i];
        if (g->out >= c->wires || g->a >= c->wires ||
            ((g->op == GC_XOR || g->op == GC_AND) && g->b >= c->wires)) {
            ok = 0;
            break;
        }
        if (!need[g->out])
            continue;
        if (g->op != GC_ZERO && g->op != GC_ONE)
            need[g->a] = 1;
        if (g->op == GC_XOR || g->op == GC_AND)
            need[g->b] = 1;
    }
    /* Operation and level of every live gate, in circuit order. */
    for (size_t i = 0; ok && i < c->count; ++i) {
        const gc_gate *g = &c->gates[i];
        uint32_t a = g->a, b = g->b, o = g->out;
        if (!need[o])
            continue;
        int unary = g->op == GC_NOT || g->op == GC_EQW;
        int nullary = g->op == GC_ZERO || g->op == GC_ONE;
        if ((!nullary && cls[a] == CL_UNSET) ||
            (!unary && !nullary && cls[b] == CL_UNSET) || cls[o]) {
            ok = 0;
            break;
        }
        zgate z = {0, 0, 0, o, 0, 0};
        uint8_t oc = CL_PUB;
        if (nullary) {
            z.op = g->op == GC_ZERO ? OP_P0 : OP_P1;
        } else if (unary) {
            z.a = a;
            z.nin = 1;
            oc = cls[a];
            if (g->op == GC_NOT)
                z.op = oc == CL_PUB ? OP_PNOT : OP_CNOT;
            else
                z.op = oc == CL_PUB ? OP_PCOPY : OP_CCOPY;
            z.level = level[a] + 1;
        } else {
            int pa = cls[a] == CL_PUB, pb = cls[b] == CL_PUB;
            z.nin = 2;
            if (pa && pb) {
                z.op = g->op == GC_XOR ? OP_PXOR : OP_PAND;
                z.a = a;
                z.b = b;
            } else if (pa || pb) {
                z.op = g->op == GC_XOR ? OP_CPXOR : OP_CPAND;
                z.a = pa ? b : a;
                z.b = pa ? a : b;
                oc = CL_COM;
            } else {
                z.op = g->op == GC_XOR ? OP_CXOR : OP_CAND;
                z.a = a;
                z.b = b;
                oc = CL_COM;
                if (g->op == GC_AND)
                    ++p->ands;
            }
            z.level = (level[a] > level[b] ? level[a] : level[b]) + 1;
        }
        cls[o] = oc;
        level[o] = z.level;
        gs[ng++] = z;
    }
    for (uint32_t k = 0; ok && k < c->outputs; ++k)
        ok = cls[c->wires - c->outputs + k] != CL_UNSET;
    if (ok)
        qsort(gs, ng, sizeof(zgate), gate_order);
    /* Last reader of every wire in the scheduled order. */
    for (size_t w = 0; ok && w < nw; ++w)
        last[w] = 0;
    for (size_t i = ng; ok && i-- > 0;) {
        if (gs[i].nin >= 1 && !last[gs[i].a])
            last[gs[i].a] = i + 1;
        if (gs[i].nin == 2 && !last[gs[i].b])
            last[gs[i].b] = i + 1;
    }
    for (uint32_t k = 0; ok && k < c->outputs; ++k)
        last[c->wires - c->outputs + k] = SIZE_MAX;
    for (uint32_t w = 0; ok && w < c->inputs; ++w) {
        if (!last[w]) {
            p->in[w] = (zloc){2, 0};
            continue;
        }
        p->in[w].pool = cls[w] == CL_COM;
        pool_get(p->in[w].pool ? &pc : &pp, &slot[w]);
        p->in[w].slot = slot[w];
    }
    if (ok) {
        p->ops = malloc((ng ? ng : 1) * sizeof(zop));
        p->runs = malloc((ng ? ng : 1) * sizeof(zrun_span));
        ok = p->ops && p->runs;
    }
    for (size_t i = 0; ok && i < ng; ++i) {
        const zgate *z = &gs[i];
        zop op = {z->op, 0, 0, 0};
        if (z->nin >= 1)
            op.a = slot[z->a];
        if (z->nin == 2)
            op.b = slot[z->b];
        /* Operands whose last reader is this gate release their slots
         * before the output takes one; values are read first. */
        if (z->nin >= 1 && last[z->a] == i + 1)
            ok = !pool_put(cls[z->a] == CL_COM ? &pc : &pp, slot[z->a]);
        if (ok && z->nin == 2 && z->b != z->a && last[z->b] == i + 1)
            ok = !pool_put(cls[z->b] == CL_COM ? &pc : &pp, slot[z->b]);
        pool_get(cls[z->out] == CL_COM ? &pc : &pp, &slot[z->out]);
        op.o = slot[z->out];
        p->ops[p->nops++] = op;
        if (p->nruns && p->runs[p->nruns - 1].op == op.op)
            ++p->runs[p->nruns - 1].count;
        else
            p->runs[p->nruns++] = (zrun_span){op.op, i, 1};
    }
    for (uint32_t k = 0; ok && k < c->outputs; ++k) {
        uint32_t w = c->wires - c->outputs + k;
        p->out[k] = (zloc){(uint8_t)(cls[w] == CL_COM), slot[w]};
    }
    if (ok) {
        p->pub_slots = pp.next;
        p->com_slots = pc.next;
    }
    free(pp.free);
    free(pc.free);
    free(cls);
    free(need);
    free(level);
    free(last);
    free(slot);
    free(gs);
    if (!ok) {
        zk_plan_free(p);
        return NULL;
    }
    return p;
}

/* Evaluation state of one pass. */
enum { ZM_PROVE, ZM_VERIFY };
typedef struct {
    int mode;
    const zk_plan *plan;
    const zk_inputs *in;
    gc_block delta;
    uint8_t *pub;
    uint8_t *bit;
    gc_block *t;
} zrun;

static int load(zrun *r)
{
    const zk_plan *p = r->plan;
    const zk_inputs *in = r->in;
    if (!in || in->segment_count != p->layout_count || !in->fresh ||
        in->fresh_count < zk_plan_fresh(p))
        return -1;
    for (size_t s = 0; s < p->layout_count; ++s) {
        const zk_segment *g = &in->segments[s], *l = &p->layout[s];
        if (g->start != l->start || g->length != l->length ||
            g->kind != l->kind)
            return -1;
        if (g->length && ((g->kind == ZK_PUBLIC && !g->bits) ||
                          (g->kind == ZK_COMMITTED && !g->committed)))
            return -1;
        for (uint32_t i = 0; i < g->length; ++i) {
            const zloc *at = &p->in[g->start + i];
            if (at->pool == 2)
                continue;
            if (g->kind == ZK_PUBLIC)
                r->pub[at->slot] = g->bits[i] & 1;
            else if (g->kind == ZK_ZERO)
                r->pub[at->slot] = 0;
            else if (r->mode == ZM_VERIFY)
                r->t[at->slot] = g->committed[i].key;
            else {
                r->bit[at->slot] = g->committed[i].bit & 1;
                r->t[at->slot] = g->committed[i].mac;
            }
        }
    }
    return 0;
}

static int run_alloc(zrun *r)
{
    const zk_plan *p = r->plan;
    r->pub = calloc(p->pub_slots + 1, 1);
    r->bit = calloc(p->com_slots + 1, 1);
    r->t = calloc(p->com_slots + 1, sizeof(gc_block));
    return r->pub && r->bit && r->t ? 0 : -1;
}

static void run_free(zrun *r)
{
    free(r->pub);
    free(r->bit);
    free(r->t);
}

/* Linear and public operations, identical in both modes except for the
 * complement: the prover flips its bit, the verifier adds Delta. */
static inline void op_linear(zrun *r, const zop *op)
{
    uint8_t *pub = r->pub, *bit = r->bit;
    gc_block *t = r->t;
    switch (op->op) {
        case OP_P0:
            pub[op->o] = 0;
            break;
        case OP_P1:
            pub[op->o] = 1;
            break;
        case OP_PXOR:
            pub[op->o] = pub[op->a] ^ pub[op->b];
            break;
        case OP_PAND:
            pub[op->o] = pub[op->a] & pub[op->b];
            break;
        case OP_PNOT:
            pub[op->o] = pub[op->a] ^ 1;
            break;
        case OP_PCOPY:
            pub[op->o] = pub[op->a];
            break;
        case OP_CXOR:
            bit[op->o] = bit[op->a] ^ bit[op->b];
            t[op->o] = gf_xor(t[op->a], t[op->b]);
            break;
        case OP_CNOT:
            bit[op->o] = bit[op->a] ^ 1;
            t[op->o] = r->mode == ZM_VERIFY ? gf_xor(t[op->a], r->delta)
                                            : t[op->a];
            break;
        case OP_CCOPY:
            bit[op->o] = bit[op->a];
            t[op->o] = t[op->a];
            break;
        case OP_CPXOR: {
            uint8_t q = pub[op->b];
            bit[op->o] = bit[op->a] ^ q;
            t[op->o] = r->mode == ZM_VERIFY
                           ? gf_xor(t[op->a], gf_select(r->delta, q))
                           : t[op->a];
            break;
        }
        case OP_CPAND: {
            uint8_t q = pub[op->b];
            bit[op->o] = bit[op->a] & q;
            t[op->o] = gf_select(t[op->a], q);
            break;
        }
    }
}

static void collect(const zrun *r, prep_bit *outputs)
{
    const zk_plan *p = r->plan;
    for (uint32_t k = 0; k < p->outputs; ++k) {
        prep_bit *o = &outputs[k];
        const zloc *at = &p->out[k];
        memset(o, 0, sizeof(*o));
        if (at->pool == 0) {
            /* Public output: MAC zero, key c Delta. */
            uint8_t v = r->pub[at->slot];
            if (r->mode == ZM_VERIFY)
                o->key = gf_select(r->delta, v);
            else
                o->bit = v;
        } else if (r->mode == ZM_VERIFY) {
            o->key = r->t[at->slot];
        } else {
            o->bit = r->bit[at->slot];
            o->mac = r->t[at->slot];
        }
    }
}

/* Random check mask sum_i X^i r_i from the first ZK_MASK_BITS fresh bits:
 * its value, and its MAC (prover) or key (verifier). */
static gc_block mask_value(const prep_bit *f)
{
    gc_block v = {0, 0};
    for (unsigned i = 0; i < ZK_MASK_BITS; ++i) {
        uint64_t b = (uint64_t)(f[i].bit & 1);
        if (i < 64)
            v.lo |= b << i;
        else
            v.hi |= b << (i - 64);
    }
    return v;
}

static gc_block mask_tag(const prep_bit *f, int verifier)
{
    gc_block acc = {0, 0};
    for (unsigned i = ZK_MASK_BITS; i-- > 0;)
        acc = gf_xor(gf_mulx(acc), verifier ? f[i].key : f[i].mac);
    return acc;
}

zk_prover *zk_prove_commit(const zk_plan *p, const zk_inputs *in,
                           uint8_t *corrections, prep_bit *outputs)
{
    if (!p || (p->ands && !corrections) || (p->outputs && !outputs))
        return NULL;
    zk_prover *pv = calloc(1, sizeof(*pv));
    zrun r;
    memset(&r, 0, sizeof(r));
    r.mode = ZM_PROVE;
    r.plan = p;
    r.in = in;
    if (!pv || run_alloc(&r) || load(&r)) {
        run_free(&r);
        free(pv);
        return NULL;
    }
    pv->plan = p;
    pv->domain = in->domain;
    pv->a0 = malloc((p->ands + 1) * sizeof(gc_block));
    pv->a1 = malloc((p->ands + 1) * sizeof(gc_block));
    if (!pv->a0 || !pv->a1) {
        run_free(&r);
        zk_prover_free(pv);
        return NULL;
    }
    memset(corrections, 0, zk_correction_bytes(p));
    const prep_bit *fresh = in->fresh + ZK_MASK_BITS;
    size_t g = 0;
    uint8_t *bit = r.bit;
    gc_block *t = r.t;
    for (size_t ru = 0; ru < p->nruns; ++ru) {
        const zrun_span *sp = &p->runs[ru];
        const zop *ops = p->ops + sp->first;
        if (sp->op != OP_CAND) {
            for (size_t i = 0; i < sp->count; ++i)
                op_linear(&r, &ops[i]);
            continue;
        }
        for (size_t i = 0; i < sp->count; ++i) {
            const zop *op = &ops[i];
            const prep_bit *f = &fresh[g];
            uint8_t ba = bit[op->a], bb = bit[op->b];
            gc_block ta = t[op->a], tb = t[op->b];
            uint8_t v = ba & bb;
#ifdef ZK_TEST_HOOKS
            if (g == zk_test_flip_and ||
                (zk_test_flip_set && zk_test_flip_set[g]))
                v ^= 1;
#endif
            corrections[g >> 3] |=
                (uint8_t)(((v ^ f->bit) & 1) << (g & 7));
            /* (M_a + aD)(M_b + bD) + (M_c + cD) D
             *   = M_a M_b + (a M_b + b M_a + M_c) D + (ab + c) D^2. */
            pv->a0[g] = gf_mul(ta, tb);
            pv->a1[g] = gf_xor(
                gf_xor(gf_select(tb, ba), gf_select(ta, bb)), f->mac);
            bit[op->o] = v;
            t[op->o] = f->mac;
            ++g;
        }
    }
    collect(&r, outputs);
    pv->mask_mac = mask_tag(in->fresh, 0);
    pv->mask_value = mask_value(in->fresh);
    run_free(&r);
    return pv;
}

static void put_block(uint8_t *out, gc_block b)
{
    for (unsigned i = 0; i < 8; ++i) {
        out[i] = (uint8_t)(b.lo >> (8 * i));
        out[8 + i] = (uint8_t)(b.hi >> (8 * i));
    }
}

static gc_block take_block(const uint8_t *in)
{
    gc_block b = {0, 0};
    for (unsigned i = 0; i < 8; ++i) {
        b.lo |= (uint64_t)in[i] << (8 * i);
        b.hi |= (uint64_t)in[8 + i] << (8 * i);
    }
    return b;
}

int zk_prove_respond(zk_prover *pv, const uint8_t seed[16],
                     uint8_t response[ZK_RESPONSE_BYTES])
{
    if (!pv || !seed || !response || pv->answered)
        return -1;
    pv->answered = 1;
    chi_stream *chi = chi_new(seed, pv->domain);
    if (!chi)
        return -1;
    gf_wide acc0 = {{0, 0, 0, 0}}, acc1 = {{0, 0, 0, 0}};
    for (size_t g = 0; g < pv->plan->ands; ++g) {
        gc_block c = chi_next(chi);
        gf_wide_xor(&acc0, gf_clmul(c, pv->a0[g]));
        gf_wide_xor(&acc1, gf_clmul(c, pv->a1[g]));
    }
    chi_free(chi);
    put_block(response, gf_xor(gf_reduce(acc0), pv->mask_mac));
    put_block(response + 16, gf_xor(gf_reduce(acc1), pv->mask_value));
    return 0;
}

void zk_prover_free(zk_prover *pv)
{
    if (!pv)
        return;
    size_t n = pv->plan ? pv->plan->ands : 0;
    if (pv->a0)
        OPENSSL_cleanse(pv->a0, n * sizeof(gc_block));
    if (pv->a1)
        OPENSSL_cleanse(pv->a1, n * sizeof(gc_block));
    free(pv->a0);
    free(pv->a1);
    OPENSSL_cleanse(pv, sizeof(*pv));
    free(pv);
}

int zk_verify_pass(const zk_plan *p, const zk_inputs *in, gc_block delta,
                   const uint8_t *corrections, const uint8_t seed[16],
                   prep_bit *outputs, gc_block *expected)
{
    if (!p || (p->ands && !corrections) || !seed ||
        (p->outputs && !outputs) || !expected)
        return -1;
    zrun r;
    memset(&r, 0, sizeof(r));
    r.mode = ZM_VERIFY;
    r.plan = p;
    r.in = in;
    r.delta = delta;
    chi_stream *chi = chi_new(seed, in ? in->domain : 0);
    if (!chi || run_alloc(&r) || load(&r)) {
        if (chi)
            chi_free(chi);
        run_free(&r);
        return -1;
    }
    const prep_bit *fresh = in->fresh + ZK_MASK_BITS;
    gf_wide acc0 = {{0, 0, 0, 0}}, acc1 = {{0, 0, 0, 0}};
    size_t g = 0;
    gc_block *t = r.t;
    for (size_t ru = 0; ru < p->nruns; ++ru) {
        const zrun_span *sp = &p->runs[ru];
        const zop *ops = p->ops + sp->first;
        if (sp->op != OP_CAND) {
            for (size_t i = 0; i < sp->count; ++i)
                op_linear(&r, &ops[i]);
            continue;
        }
        for (size_t i = 0; i < sp->count; ++i) {
            const zop *op = &ops[i];
            unsigned d = (corrections[g >> 3] >> (g & 7)) & 1;
            /* K_c = K_r xor d Delta commits the corrected bit. */
            gc_block tc = gf_xor(fresh[g].key, gf_select(delta, d));
            gc_block c = chi_next(chi);
            gf_wide_xor(&acc0, gf_clmul(c, gf_mul(t[op->a], t[op->b])));
            gf_wide_xor(&acc1, gf_clmul(c, tc));
            t[op->o] = tc;
            ++g;
        }
    }
    chi_free(chi);
    collect(&r, outputs);
    /* sum chi_i (K_a K_b + K_c Delta) + K_r must equal U + V Delta. */
    gc_block w = gf_xor(gf_reduce(acc0), gf_mul(gf_reduce(acc1), delta));
    *expected = gf_xor(w, mask_tag(in->fresh, 1));
    run_free(&r);
    return 0;
}

int zk_verify_check(gc_block expected, gc_block delta,
                    const uint8_t response[ZK_RESPONSE_BYTES])
{
    if (!response)
        return 0;
    gc_block u = take_block(response), v = take_block(response + 16);
    gc_block rhs = gf_xor(u, gf_mul(v, delta));
    uint64_t d = (expected.lo ^ rhs.lo) | (expected.hi ^ rhs.hi);
    return (int)(((d | (0 - d)) >> 63) ^ 1);
}
