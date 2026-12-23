#include <limits.h>
#include <stdlib.h>

#include "../internal.h"

#define GC_CONST_ZERO UINT32_MAX
#define GC_FLIP_BIT (UINT32_C(1) << 31)
#define GC_SLOT_LIMIT (UINT32_C(1) << 30)
#define GC_SLOT_MASK (GC_SLOT_LIMIT - 1)
#define GC_AND_CHUNK 1024

typedef struct {
    size_t vec_start, vec_end;
    size_t mxor_start, mxor_end;
    size_t x2_start, x2_end;
    size_t x3_start, x3_end;
    size_t x4_start, x4_end;
    size_t x5_start, x5_end;
    size_t x6_start, x6_end;
    size_t x7_start, x7_end;
    size_t x8_start, x8_end;
    size_t xn_start, xn_end;
} gc_subdepth;

enum { GATHER_ZERO_COPY = 0, GATHER_CONTIG_FLIP = 1, GATHER_RUNS = 2 };

typedef struct {
    uint32_t count;
    uint8_t mode_a;
    uint8_t mode_b;
    uint32_t param_a;
    uint32_t param_b;
    size_t runs_a_start, runs_a_end;
    size_t runs_b_start, runs_b_end;
} gc_and_chunk;

typedef struct {
    size_t sub_start;
    size_t sub_end;
    size_t chunk_start;
    size_t chunk_end;
    size_t and_count;
    uint32_t and_out_base;
} gc_stage;

struct gc_compiled {
    uint32_t inputs;
    uint32_t outputs;
    uint32_t slots;
    uint8_t inputs_direct;
    size_t ands;
    size_t n_stages;
    size_t n_subs;
    size_t n_vec;
    size_t n_vec_terms;
    size_t n_mxor;
    size_t n_x2, n_x3, n_x4, n_x5, n_x6, n_x7, n_x8, n_xn;
    size_t n_chunks;
    size_t n_gather;
    size_t mem_bytes;
    uint32_t *in_slot;
    uint32_t *out_slot;
    gc_stage *stages;
    gc_subdepth *subs;
    gc_vec_xor_op *vec_ops;
    uint32_t *vec_terms;
    gc_vec_mxor_op *mxor_ops;
    gc_xor2_op *xor2;
    gc_xor3_op *xor3;
    gc_xor4_op *xor4;
    gc_xor5_op *xor5;
    gc_xor6_op *xor6;
    gc_xor7_op *xor7;
    gc_xor8_op *xor8;
    uint32_t *xorn;
    gc_and_chunk *chunks;
    uint32_t *gather_code;
    /* Preallocated execution scratch. */
    gc_block *wires;
    uint8_t *mask;
    gc_block *stage_a;
    gc_block *stage_b;
    uint8_t *stage_la;
    uint8_t *stage_lb;
};

static void *alloc_aligned(size_t bytes)
{
    size_t sz = bytes ? ((bytes + 63) & ~(size_t)63) : 64;
    if (sz < bytes)
        return NULL;
    return aligned_alloc(64, sz);
}

static size_t aligned_bytes(size_t bytes)
{
    return bytes ? ((bytes + 63) & ~(size_t)63) : 64;
}

typedef struct {
    uint32_t *data;
    size_t len;
    size_t cap;
} u32_vec;

static int u32_vec_reserve(u32_vec *v, size_t need)
{
    if (need <= v->cap)
        return 0;
    size_t ncap = v->cap ? v->cap : 1024;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2 / sizeof(uint32_t))
            return -1;
        ncap *= 2;
    }
    uint32_t *p = realloc(v->data, ncap * sizeof(uint32_t));
    if (!p)
        return -1;
    v->data = p;
    v->cap = ncap;
    return 0;
}

static int u32_vec_push(u32_vec *v, uint32_t val)
{
    if (v->len == v->cap && u32_vec_reserve(v, v->len + 1) != 0)
        return -1;
    v->data[v->len++] = val;
    return 0;
}

#define DEFINE_VEC(NAME, TYPE)                               \
    typedef struct {                                         \
        TYPE *data;                                          \
        size_t len;                                          \
        size_t cap;                                          \
    } NAME;                                                  \
    static int NAME##_push(NAME *v, TYPE val)                \
    {                                                        \
        if (v->len == v->cap) {                              \
            size_t ncap = v->cap ? v->cap * 2 : 256;         \
            if (ncap > SIZE_MAX / sizeof(TYPE))              \
                return -1;                                   \
            TYPE *p = realloc(v->data, ncap * sizeof(TYPE)); \
            if (!p)                                          \
                return -1;                                   \
            v->data = p;                                     \
            v->cap = ncap;                                   \
        }                                                    \
        v->data[v->len++] = val;                             \
        return 0;                                            \
    }

DEFINE_VEC(vec_xor_list, gc_vec_xor_op)
DEFINE_VEC(vec_mxor_list, gc_vec_mxor_op)
DEFINE_VEC(xor2_list, gc_xor2_op)
DEFINE_VEC(xor3_list, gc_xor3_op)
DEFINE_VEC(xor4_list, gc_xor4_op)
DEFINE_VEC(xor5_list, gc_xor5_op)
DEFINE_VEC(xor6_list, gc_xor6_op)
DEFINE_VEC(xor7_list, gc_xor7_op)
DEFINE_VEC(xor8_list, gc_xor8_op)
DEFINE_VEC(sub_list, gc_subdepth)
DEFINE_VEC(chunk_list, gc_and_chunk)

/* Contiguous bitmap slot allocator. */
typedef struct {
    uint64_t *used;
    uint32_t next_slot;
    uint32_t cap;
} slot_alloc;

static int slot_alloc_grow(slot_alloc *sa, uint32_t need)
{
    if (need <= sa->cap)
        return 0;
    if (need >= GC_SLOT_LIMIT)
        return -1;
    uint32_t ncap = sa->cap ? sa->cap : 1024;
    while (ncap < need) {
        if (ncap >= GC_SLOT_LIMIT / 2) {
            ncap = GC_SLOT_LIMIT;
            break;
        }
        ncap *= 2;
    }
    size_t old_words = ((size_t)sa->cap + 63) / 64;
    size_t new_words = ((size_t)ncap + 63) / 64;
    uint64_t *nu = realloc(sa->used, new_words * sizeof(uint64_t));
    if (!nu)
        return -1;
    if (new_words > old_words)
        memset(nu + old_words, 0,
               (new_words - old_words) * sizeof(uint64_t));
    sa->used = nu;
    sa->cap = ncap;
    return 0;
}

static void slot_alloc_free(slot_alloc *sa)
{
    free(sa->used);
    memset(sa, 0, sizeof(*sa));
}

static inline void slot_mark_used(slot_alloc *sa, uint32_t s)
{
    sa->used[s >> 6] |= UINT64_C(1) << (s & 63);
}

static inline void slot_release(slot_alloc *sa, uint32_t s)
{
    sa->used[s >> 6] &= ~(UINT64_C(1) << (s & 63));
}

static int slot_alloc_range(slot_alloc *sa, uint32_t n, uint32_t *out_base)
{
    if (n == 0) {
        *out_base = 0;
        return 0;
    }
    uint32_t limit = sa->next_slot;
    uint32_t nwords = (limit + 63) / 64;
    uint32_t run = 0;
    uint32_t run_start = 0;
    for (uint32_t w = 0; w < nwords; w++) {
        uint64_t v = sa->used[w];
        uint32_t bit_base = w * 64;
        uint32_t w_bits =
            (limit - bit_base < 64) ? (limit - bit_base) : 64;
        if (w_bits < 64)
            v |= ~((UINT64_C(1) << w_bits) - 1);
        if (v == UINT64_MAX) {
            run = 0;
            continue;
        }
        if (v == 0) {
            if (run == 0)
                run_start = bit_base;
            run += 64;
            if (run >= n) {
                for (uint32_t k = 0; k < n; k++)
                    slot_mark_used(sa, run_start + k);
                *out_base = run_start;
                return 0;
            }
            continue;
        }
        for (uint32_t b = 0; b < w_bits; b++) {
            if (!((v >> b) & 1)) {
                if (run == 0)
                    run_start = bit_base + b;
                run++;
                if (run == n) {
                    for (uint32_t k = 0; k < n; k++)
                        slot_mark_used(sa, run_start + k);
                    *out_base = run_start;
                    return 0;
                }
            } else {
                run = 0;
            }
        }
    }

    uint32_t base = (run > 0) ? run_start : sa->next_slot;
    uint32_t end = base + n;
    if (end < base || end >= GC_SLOT_LIMIT)
        return -1;
    if (end > sa->cap && slot_alloc_grow(sa, end) != 0)
        return -1;
    if (end > sa->next_slot)
        sa->next_slot = end;
    for (uint32_t k = 0; k < n; k++)
        slot_mark_used(sa, base + k);
    *out_base = base;
    return 0;
}

typedef struct {
    uint32_t a;
    uint32_t b;
    uint32_t out;
    uint8_t flags;
} norm_gate;

static size_t sort_and_cancel(uint32_t *buf, size_t n)
{
    for (size_t i = 1; i < n; i++) {
        uint32_t key = buf[i];
        size_t j = i;
        while (j > 0 && buf[j - 1] > key) {
            buf[j] = buf[j - 1];
            j--;
        }
        buf[j] = key;
    }
    size_t w = 0;
    size_t i = 0;
    while (i < n) {
        if (i + 1 < n && buf[i] == buf[i + 1]) {
            i += 2;
        } else {
            buf[w++] = buf[i++];
        }
    }
    return w;
}

static void sort_u32(uint32_t *buf, size_t n)
{
    for (size_t i = 1; i < n; i++) {
        uint32_t key = buf[i];
        size_t j = i;
        while (j > 0 && buf[j - 1] > key) {
            buf[j] = buf[j - 1];
            j--;
        }
        buf[j] = key;
    }
}

static int flatten_wire(uint32_t wire, const uint8_t *absorbed,
                        const uint32_t *xor_idx, const norm_gate *ngates,
                        u32_vec *stack, u32_vec *leaves)
{
    stack->len = 0;
    if (u32_vec_push(stack, wire) != 0)
        return -1;
    while (stack->len > 0) {
        uint32_t x = stack->data[--stack->len];
        if (x != GC_CONST_ZERO && absorbed[x]) {
            const norm_gate *g = &ngates[xor_idx[x]];
            if (u32_vec_push(stack, g->b) != 0 ||
                u32_vec_push(stack, g->a) != 0)
                return -1;
        } else if (x != GC_CONST_ZERO) {
            if (u32_vec_push(leaves, x) != 0)
                return -1;
        }
    }
    return 0;
}

typedef struct {
    uint32_t out;
    size_t off;
    uint32_t arity;
    uint32_t ldepth;
} flat_lin;

/* Encode one side (k raw entries, slot | (flip << 31)) of an AND chunk
 * into zero-copy, contiguous-flip, or run-length gather bytecode. */
static int encode_gather_side(const uint32_t *raw, uint32_t k,
                              uint8_t *mode_out, uint32_t *param_out,
                              size_t *runs_start, size_t *runs_end,
                              u32_vec *gather_code)
{
    *runs_start = gather_code->len;
    *runs_end = gather_code->len;
    if (k == 0) {
        *mode_out = GATHER_ZERO_COPY;
        *param_out = 0;
        return 0;
    }
    uint32_t f0 = raw[0] >> 31;
    uint32_t s0 = raw[0] & GC_SLOT_MASK;
    int all_contig = 1;
    for (uint32_t j = 1; j < k; j++) {
        if ((raw[j] >> 31) != f0 || (raw[j] & GC_SLOT_MASK) != s0 + j) {
            all_contig = 0;
            break;
        }
    }
    if (all_contig) {
        *mode_out = f0 ? GATHER_CONTIG_FLIP : GATHER_ZERO_COPY;
        *param_out = s0;
        return 0;
    }

    *mode_out = GATHER_RUNS;
    *param_out = 0;
    uint32_t j = 0;
    while (j < k) {
        /* Measure contiguous run starting at j. */
        uint32_t fj = raw[j] >> 31;
        uint32_t sj = raw[j] & GC_SLOT_MASK;
        uint32_t rlen = 1;
        while (j + rlen < k && (raw[j + rlen] >> 31) == fj &&
               (raw[j + rlen] & GC_SLOT_MASK) == sj + rlen) {
            rlen++;
        }
        if (rlen >= 4) {
            uint32_t hdr = (rlen << 2) | (fj << 1) | 0u;
            if (u32_vec_push(gather_code, hdr) != 0 ||
                u32_vec_push(gather_code, sj) != 0)
                return -1;
            j += rlen;
        } else {
            /* Accumulate scattered elements until a run of >= 4 begins. */
            uint32_t s_start = j;
            uint32_t s_has_flip = 0;
            while (j < k) {
                uint32_t cf = raw[j] >> 31;
                uint32_t cs = raw[j] & GC_SLOT_MASK;
                uint32_t cr = 1;
                while (j + cr < k && (raw[j + cr] >> 31) == cf &&
                       (raw[j + cr] & GC_SLOT_MASK) == cs + cr) {
                    cr++;
                    if (cr >= 4)
                        break;
                }
                if (cr >= 4)
                    break;
                if (cf)
                    s_has_flip = 1;
                j++;
            }
            uint32_t slen = j - s_start;
            uint32_t hdr = (slen << 2) | (s_has_flip << 1) | 1u;
            if (u32_vec_push(gather_code, hdr) != 0)
                return -1;
            for (uint32_t u = s_start; u < j; u++) {
                if (u32_vec_push(gather_code, raw[u]) != 0)
                    return -1;
            }
        }
    }
    *runs_end = gather_code->len;
    return 0;
}

gc_compiled *gc_circuit_compile(const gc_circuit *c)
{
    if (!c || !c->layer || (c->count && !c->gates) ||
        c->inputs > c->wires || c->outputs > c->wires || c->layers == 0)
        return NULL;

    uint32_t nw = c->wires;
    size_t ng = c->count;
    size_t n_stages = (c->layers + 1) / 2;

    uint32_t *base = malloc((nw ? nw : 1) * sizeof(uint32_t));
    uint8_t *flip = calloc(nw ? nw : 1, 1);
    norm_gate *ngates = malloc((ng ? ng : 1) * sizeof(norm_gate));
    size_t *stage_off = calloc(c->layers + 1, sizeof(size_t));
    uint8_t *live = calloc(nw ? nw : 1, 1);
    uint32_t *use_cnt = calloc(nw ? nw : 1, sizeof(uint32_t));
    uint32_t *xor_idx = malloc((nw ? nw : 1) * sizeof(uint32_t));
    uint32_t *xor_layer = malloc((nw ? nw : 1) * sizeof(uint32_t));
    uint32_t *consumer_layer = malloc((nw ? nw : 1) * sizeof(uint32_t));
    uint8_t *is_xor = calloc(nw ? nw : 1, 1);
    uint8_t *absorbed = calloc(nw ? nw : 1, 1);
    uint32_t *wire_ld = calloc(nw ? nw : 1, sizeof(uint32_t));
    size_t *last_use = malloc((nw ? nw : 1) * sizeof(size_t));
    uint32_t *slot_of = malloc((nw ? nw : 1) * sizeof(uint32_t));
    uint8_t *freed = calloc(nw ? nw : 1, 1);

    flat_lin *flin = NULL;
    flat_lin *flin_sorted = NULL;
    size_t *flin_stage_off = calloc(n_stages + 1, sizeof(size_t));
    size_t *sub_off = NULL;
    size_t n_total_subs = 0;
    size_t *stage_sub_off = calloc(n_stages + 1, sizeof(size_t));

    u32_vec flat_leaves = {0};
    u32_vec flat_stack = {0};
    u32_vec tmp_leaves = {0};
    u32_vec slot_leaves = {0};
    u32_vec vec_terms = {0};
    u32_vec xorn = {0};
    u32_vec gather_code = {0};
    vec_xor_list vec_ops = {0};
    vec_mxor_list mxor_ops = {0};
    xor2_list xor2 = {0};
    xor3_list xor3 = {0};
    xor4_list xor4 = {0};
    xor5_list xor5 = {0};
    xor6_list xor6 = {0};
    xor7_list xor7 = {0};
    xor8_list xor8 = {0};
    sub_list subs = {0};
    chunk_list chunks = {0};
    slot_alloc sa = {0};

    gc_compiled *cc = calloc(1, sizeof(*cc));
    if (!base || !flip || !ngates || !stage_off || !live || !use_cnt ||
        !xor_idx || !xor_layer || !consumer_layer || !is_xor ||
        !absorbed || !wire_ld || !last_use || !slot_of || !freed ||
        !flin_stage_off || !stage_sub_off || !cc)
        goto fail;

    for (uint32_t i = 0; i < nw; i++) {
        base[i] = i;
        last_use[i] = SIZE_MAX;
        slot_of[i] = 0;
        consumer_layer[i] = UINT32_MAX;
    }

    /* Pass 1: fold EQW, NOT, ZERO, ONE, and trivial XOR identities. */
    size_t n_norm = 0;
    size_t n_ands_seen = 0;
    for (size_t d = 0; d < c->layers; d++) {
        stage_off[d] = n_norm;
        size_t s = c->layer[d];
        size_t e = c->layer[d + 1];
        for (size_t i = s; i < e; i++) {
            gc_gate g = c->gates[i];
            if (g.op == GC_EQW) {
                base[g.out] = base[g.a];
                flip[g.out] = flip[g.a];
            } else if (g.op == GC_NOT) {
                base[g.out] = base[g.a];
                flip[g.out] = (uint8_t)(flip[g.a] ^ 1);
            } else if (g.op == GC_ZERO) {
                base[g.out] = GC_CONST_ZERO;
                flip[g.out] = 0;
            } else if (g.op == GC_ONE) {
                base[g.out] = GC_CONST_ZERO;
                flip[g.out] = 1;
            } else if (g.op == GC_XOR) {
                uint32_t ba = base[g.a];
                uint32_t bb = base[g.b];
                uint8_t f = (uint8_t)(flip[g.a] ^ flip[g.b]);
                if (ba == bb) {
                    base[g.out] = GC_CONST_ZERO;
                    flip[g.out] = f;
                } else if (ba == GC_CONST_ZERO) {
                    base[g.out] = bb;
                    flip[g.out] = f;
                } else if (bb == GC_CONST_ZERO) {
                    base[g.out] = ba;
                    flip[g.out] = f;
                } else {
                    base[g.out] = g.out;
                    flip[g.out] = f;
                    ngates[n_norm++] = (norm_gate){ba, bb, g.out, 0};
                }
            } else {
                uint32_t ba = base[g.a];
                uint32_t bb = base[g.b];
                uint8_t fl = (uint8_t)(flip[g.a] | (flip[g.b] << 1));
                base[g.out] = g.out;
                flip[g.out] = 0;
                ngates[n_norm++] = (norm_gate){ba, bb, g.out, fl};
                n_ands_seen++;
            }
        }
    }
    stage_off[c->layers] = n_norm;
    if (n_ands_seen != c->ands)
        goto fail;

    /* Pass 2: backward liveness and same-stage single-use detection. */
    uint32_t out_base = nw - c->outputs;
    for (uint32_t j = 0; j < c->outputs; j++) {
        uint32_t bw = base[out_base + j];
        if (bw != GC_CONST_ZERO) {
            live[bw] = 1;
            use_cnt[bw]++;
            consumer_layer[bw] = UINT32_MAX - 1;
        }
    }

    size_t n_live_xors = 0;
    for (size_t d = c->layers; d > 0; d--) {
        size_t ld = d - 1;
        size_t s = stage_off[ld];
        size_t e = stage_off[ld + 1];
        if (ld & 1) {
            for (size_t i = s; i < e; i++) {
                if (ngates[i].a != GC_CONST_ZERO) {
                    live[ngates[i].a] = 1;
                    use_cnt[ngates[i].a]++;
                    consumer_layer[ngates[i].a] = UINT32_MAX - 1;
                }
                if (ngates[i].b != GC_CONST_ZERO) {
                    live[ngates[i].b] = 1;
                    use_cnt[ngates[i].b]++;
                    consumer_layer[ngates[i].b] = UINT32_MAX - 1;
                }
            }
        } else {
            for (size_t i = e; i > s; i--) {
                norm_gate *g = &ngates[i - 1];
                if (live[g->out]) {
                    g->flags = 1;
                    live[g->a] = 1;
                    live[g->b] = 1;
                    use_cnt[g->a]++;
                    use_cnt[g->b]++;
                    consumer_layer[g->a] = (uint32_t)ld;
                    consumer_layer[g->b] = (uint32_t)ld;
                    is_xor[g->out] = 1;
                    xor_idx[g->out] = (uint32_t)(i - 1);
                    xor_layer[g->out] = (uint32_t)ld;
                    n_live_xors++;
                } else {
                    g->flags = 0;
                }
            }
        }
    }

    /* Absorb single-use XORs whose sole consumer is an XOR (in the same
     * or a later linear stage; never absorbed if consumed by AND or
     * output). */
    for (uint32_t w = 0; w < nw; w++) {
        if (is_xor[w] && use_cnt[w] == 1 &&
            consumer_layer[w] < UINT32_MAX - 1)
            absorbed[w] = 1;
    }

    /* Pass 3: flatten same-stage XOR trees and partition each linear stage
     * into independent sub-depths (preserving order within each sub-depth
     * so lane-parallel runs stay contiguous). */
    flin = malloc((n_live_xors ? n_live_xors : 1) * sizeof(flat_lin));
    flin_sorted =
        malloc((n_live_xors ? n_live_xors : 1) * sizeof(flat_lin));
    if (!flin || !flin_sorted)
        goto fail;

    size_t n_flin = 0;
    size_t sub_off_cap = 1024;
    sub_off = malloc(sub_off_cap * sizeof(size_t));
    if (!sub_off)
        goto fail;

    for (size_t st = 0; st < n_stages; st++) {
        size_t d_lin = 2 * st;
        size_t st_start = n_flin;
        flin_stage_off[st] = st_start;
        stage_sub_off[st] = n_total_subs;
        uint32_t max_ld = 0;

        if (d_lin < c->layers) {
            size_t s = stage_off[d_lin];
            size_t e = stage_off[d_lin + 1];
            for (size_t i = s; i < e; i++) {
                if (!ngates[i].flags)
                    continue;
                uint32_t wo = ngates[i].out;
                if (absorbed[wo])
                    continue;
                tmp_leaves.len = 0;
                if (flatten_wire(ngates[i].a, absorbed, xor_idx, ngates,
                                 &flat_stack, &tmp_leaves) != 0 ||
                    flatten_wire(ngates[i].b, absorbed, xor_idx, ngates,
                                 &flat_stack, &tmp_leaves) != 0)
                    goto fail;
                size_t k =
                    sort_and_cancel(tmp_leaves.data, tmp_leaves.len);
                size_t off = flat_leaves.len;
                uint32_t ld = 0;
                for (size_t u = 0; u < k; u++) {
                    uint32_t lw = tmp_leaves.data[u];
                    if (wire_ld[lw] > ld)
                        ld = wire_ld[lw];
                    if (u32_vec_push(&flat_leaves, lw) != 0)
                        goto fail;
                }
                ld++;
                wire_ld[wo] = ld;
                if (ld > max_ld)
                    max_ld = ld;
                flin[n_flin++] = (flat_lin){wo, off, (uint32_t)k, ld};
            }
            /* Clear wire_ld for outputs of this stage before next stage.
             */
            for (size_t i = st_start; i < n_flin; i++)
                wire_ld[flin[i].out] = 0;
        }

        if (max_ld > 0) {
            size_t *cnt = calloc((size_t)max_ld + 1, sizeof(size_t));
            size_t *cur = calloc((size_t)max_ld + 1, sizeof(size_t));
            if (!cnt || !cur) {
                free(cnt);
                free(cur);
                goto fail;
            }
            for (size_t i = st_start; i < n_flin; i++)
                cnt[flin[i].ldepth]++;
            if (n_total_subs + max_ld + 2 > sub_off_cap) {
                while (sub_off_cap < n_total_subs + max_ld + 2)
                    sub_off_cap *= 2;
                size_t *ns =
                    realloc(sub_off, sub_off_cap * sizeof(size_t));
                if (!ns) {
                    free(cnt);
                    free(cur);
                    goto fail;
                }
                sub_off = ns;
            }
            size_t pos = st_start;
            for (uint32_t ld = 1; ld <= max_ld; ld++) {
                cur[ld] = pos;
                sub_off[n_total_subs++] = pos;
                pos += cnt[ld];
            }
            for (size_t i = st_start; i < n_flin; i++) {
                uint32_t ld = flin[i].ldepth;
                flin_sorted[cur[ld]++] = flin[i];
            }
            free(cnt);
            free(cur);
        }
    }
    flin_stage_off[n_stages] = n_flin;
    stage_sub_off[n_stages] = n_total_subs;
    sub_off[n_total_subs] = n_flin;

    /* Pass 4: exact liveness ticks per sub-depth and per AND stage. */
    size_t tick = 0;
    for (size_t st = 0; st < n_stages; st++) {
        for (size_t sb = stage_sub_off[st]; sb < stage_sub_off[st + 1];
             sb++) {
            for (size_t i = sub_off[sb]; i < sub_off[sb + 1]; i++) {
                const uint32_t *lv = flat_leaves.data + flin_sorted[i].off;
                for (uint32_t u = 0; u < flin_sorted[i].arity; u++)
                    last_use[lv[u]] = tick;
            }
            tick++;
        }
        size_t d_and = 2 * st + 1;
        if (d_and < c->layers && stage_off[d_and + 1] > stage_off[d_and]) {
            for (size_t i = stage_off[d_and]; i < stage_off[d_and + 1];
                 i++) {
                if (ngates[i].a != GC_CONST_ZERO)
                    last_use[ngates[i].a] = tick;
                if (ngates[i].b != GC_CONST_ZERO)
                    last_use[ngates[i].b] = tick;
            }
            tick++;
        }
    }
    size_t out_tick = tick + 1;
    for (uint32_t j = 0; j < c->outputs; j++) {
        uint32_t bw = base[out_base + j];
        if (bw != GC_CONST_ZERO)
            last_use[bw] = out_tick;
    }

    /* Allocate compiled structures. */
    cc->inputs = c->inputs;
    cc->outputs = c->outputs;
    cc->ands = c->ands;
    cc->n_stages = n_stages;
    cc->in_slot = calloc(c->inputs ? c->inputs : 1, sizeof(uint32_t));
    cc->out_slot = calloc(c->outputs ? c->outputs : 1, sizeof(uint32_t));
    cc->stages = calloc(n_stages ? n_stages : 1, sizeof(gc_stage));
    if (!cc->in_slot || !cc->out_slot || !cc->stages)
        goto fail;

    /* Pass 5: contiguous block slot allocation, vector run detection,
     * arity bucketing, and run-encoded AND gather emission. */
    if (slot_alloc_grow(
            &sa, nw > 1024 ? (nw < GC_SLOT_LIMIT ? nw : 1024) : 1024) != 0)
        goto fail;
    slot_mark_used(&sa, 0);
    slot_mark_used(&sa, 1);
    sa.next_slot = 2;

    uint8_t inputs_direct = 1;
    uint32_t used_inputs = 0;
    for (uint32_t i = 0; i < c->inputs; i++) {
        if (last_use[i] != SIZE_MAX)
            used_inputs++;
        else
            inputs_direct = 0;
    }
    if (used_inputs > 0) {
        uint32_t in_base;
        if (slot_alloc_range(&sa, used_inputs, &in_base) != 0)
            goto fail;
        uint32_t cur_s = in_base;
        for (uint32_t i = 0; i < c->inputs; i++) {
            if (last_use[i] != SIZE_MAX) {
                slot_of[i] = cur_s;
                cc->in_slot[i] = cur_s;
                if (cur_s != i + 2)
                    inputs_direct = 0;
                cur_s++;
            } else {
                cc->in_slot[i] = 0;
            }
        }
    }
    cc->inputs_direct = inputs_direct;

    uint32_t raw_a[GC_AND_CHUNK];
    uint32_t raw_b[GC_AND_CHUNK];
    tick = 0;

    for (size_t st = 0; st < n_stages; st++) {
        size_t n_st_subs = stage_sub_off[st + 1] - stage_sub_off[st];
        size_t d_and_chk = 2 * st + 1;
        int has_and = (d_and_chk < c->layers &&
                       stage_off[d_and_chk + 1] > stage_off[d_and_chk]);
        size_t stage_end_tick =
            tick + n_st_subs - (has_and ? 0 : (n_st_subs ? 1 : 0));

        cc->stages[st].sub_start = subs.len;
        for (size_t sb = stage_sub_off[st]; sb < stage_sub_off[st + 1];
             sb++) {
            size_t s = sub_off[sb];
            size_t e = sub_off[sb + 1];
            size_t n_ld = e - s;
            if (n_ld == 0) {
                tick++;
                continue;
            }
            if (n_ld > UINT32_MAX)
                goto fail;

            /* Segregate short-lived outputs (dying within this stage) from
             * long-lived outputs so short-lived blocks free completely. */
            uint32_t n_short = 0, n_long = 0;
            for (size_t idx = 0; idx < n_ld; idx++) {
                size_t lu = last_use[flin_sorted[s + idx].out];
                if (lu == SIZE_MAX || lu <= stage_end_tick)
                    n_short++;
                else
                    n_long++;
            }
            uint32_t short_base = 0, long_base = 0;
            if (n_short > 0 &&
                slot_alloc_range(&sa, n_short, &short_base) != 0)
                goto fail;
            if (n_long > 0 &&
                slot_alloc_range(&sa, n_long, &long_base) != 0)
                goto fail;

            /* Map all input leaves of this sub-depth to sorted final
             * slots. */
            slot_leaves.len = 0;
            size_t *sl_off = malloc((n_ld + 1) * sizeof(size_t));
            if (!sl_off)
                goto fail;
            uint32_t s_cur = 0, l_cur = 0;
            for (size_t idx = 0; idx < n_ld; idx++) {
                const flat_lin *fl = &flin_sorted[s + idx];
                sl_off[idx] = slot_leaves.len;
                const uint32_t *lv = flat_leaves.data + fl->off;
                for (uint32_t u = 0; u < fl->arity; u++) {
                    if (u32_vec_push(&slot_leaves, slot_of[lv[u]]) != 0) {
                        free(sl_off);
                        goto fail;
                    }
                }
                sort_u32(slot_leaves.data + sl_off[idx], fl->arity);
                size_t lu = last_use[fl->out];
                if (lu == SIZE_MAX || lu <= stage_end_tick)
                    slot_of[fl->out] = short_base + s_cur++;
                else
                    slot_of[fl->out] = long_base + l_cur++;
            }
            sl_off[n_ld] = slot_leaves.len;

            gc_subdepth sd;
            sd.vec_start = vec_ops.len;
            sd.mxor_start = mxor_ops.len;
            sd.x2_start = xor2.len;
            sd.x3_start = xor3.len;
            sd.x4_start = xor4.len;
            sd.x5_start = xor5.len;
            sd.x6_start = xor6.len;
            sd.x7_start = xor7.len;
            sd.x8_start = xor8.len;
            sd.xn_start = xorn.len;

            /* Scan for maximal contiguous N-ary vector runs (len >= 4),
             * bitmasked vector runs (<= 4 contiguous base streams,
             * len >= 8), and bucket remaining ops by arity. */
            size_t idx = 0;
            while (idx < n_ld) {
                uint32_t ar = flin_sorted[s + idx].arity;
                uint32_t o0 = slot_of[flin_sorted[s + idx].out];
                size_t rlen = 1;
                if (ar >= 2) {
                    const uint32_t *prev = slot_leaves.data + sl_off[idx];
                    while (idx + rlen < n_ld &&
                           flin_sorted[s + idx + rlen].arity == ar &&
                           slot_of[flin_sorted[s + idx + rlen].out] ==
                               o0 + (uint32_t)rlen) {
                        const uint32_t *cur =
                            slot_leaves.data + sl_off[idx + rlen];
                        int ok = 1;
                        for (uint32_t p = 0; p < ar; p++) {
                            if (cur[p] != prev[p] + (uint32_t)rlen) {
                                ok = 0;
                                break;
                            }
                        }
                        if (!ok)
                            break;
                        rlen++;
                    }
                }
                if (ar >= 2 && rlen >= 4) {
                    size_t toff = vec_terms.len;
                    const uint32_t *base_lv =
                        slot_leaves.data + sl_off[idx];
                    for (uint32_t p = 0; p < ar; p++) {
                        if (u32_vec_push(&vec_terms, base_lv[p]) != 0) {
                            free(sl_off);
                            goto fail;
                        }
                    }
                    gc_vec_xor_op vo = {o0, (uint32_t)rlen, ar,
                                        (uint32_t)toff};
                    if (vec_xor_list_push(&vec_ops, vo) != 0) {
                        free(sl_off);
                        goto fail;
                    }
                    idx += rlen;
                    continue;
                }

                /* Try bitmasked vector XOR across up to 64 consecutive
                 * outputs sharing <= 4 contiguous input streams. */
                if (ar >= 2 && ar <= 4 && idx + 8 <= n_ld) {
                    size_t max_m = n_ld - idx;
                    if (max_m > 64)
                        max_m = 64;
                    uint32_t mbases[4] = {0};
                    uint64_t mmasks[4] = {0};
                    uint32_t nb = 0;
                    size_t mlen = 0;
                    for (size_t r = 0; r < max_m; r++) {
                        if (slot_of[flin_sorted[s + idx + r].out] !=
                            o0 + (uint32_t)r)
                            break;
                        uint32_t car = flin_sorted[s + idx + r].arity;
                        if (car < 1 || car > 4)
                            break;
                        /* Do not absorb a clean exact VEC_XOR run (>= 8)
                         * starting inside a masked run. */
                        if (r > 0 && car >= 2 && idx + r + 8 <= n_ld) {
                            const uint32_t *p0 =
                                slot_leaves.data + sl_off[idx + r];
                            uint32_t or0 =
                                slot_of[flin_sorted[s + idx + r].out];
                            int is_exact = 1;
                            for (size_t rr = 1; rr < 8; rr++) {
                                if (flin_sorted[s + idx + r + rr].arity !=
                                        car ||
                                    slot_of[flin_sorted[s + idx + r + rr]
                                                .out] !=
                                        or0 + (uint32_t)rr) {
                                    is_exact = 0;
                                    break;
                                }
                                const uint32_t *pr = slot_leaves.data +
                                                     sl_off[idx + r + rr];
                                for (uint32_t p = 0; p < car; p++) {
                                    if (pr[p] != p0[p] + (uint32_t)rr) {
                                        is_exact = 0;
                                        break;
                                    }
                                }
                                if (!is_exact)
                                    break;
                            }
                            if (is_exact)
                                break;
                        }
                        const uint32_t *clv =
                            slot_leaves.data + sl_off[idx + r];
                        uint32_t tb[4];
                        uint64_t tm[4];
                        uint32_t tnb = nb;
                        memcpy(tb, mbases, sizeof(tb));
                        memcpy(tm, mmasks, sizeof(tm));
                        int ok = 1;
                        for (uint32_t p = 0; p < car; p++) {
                            if (clv[p] < (uint32_t)r) {
                                ok = 0;
                                break;
                            }
                            uint32_t b = clv[p] - (uint32_t)r;
                            uint32_t found = UINT32_MAX;
                            for (uint32_t q = 0; q < tnb; q++) {
                                if (tb[q] == b) {
                                    found = q;
                                    break;
                                }
                            }
                            if (found == UINT32_MAX) {
                                if (tnb >= 4) {
                                    ok = 0;
                                    break;
                                }
                                found = tnb++;
                                tb[found] = b;
                                tm[found] = 0;
                            }
                            tm[found] |= UINT64_C(1) << r;
                        }
                        if (!ok)
                            break;
                        memcpy(mbases, tb, sizeof(tb));
                        memcpy(mmasks, tm, sizeof(tm));
                        nb = tnb;
                        mlen = r + 1;
                    }
                    if (mlen >= 8) {
                        int in_bounds = 1;
                        for (uint32_t q = 0; q < nb; q++) {
                            if (mbases[q] >
                                sa.next_slot - (uint32_t)mlen) {
                                in_bounds = 0;
                                break;
                            }
                        }
                        if (in_bounds) {
                            /* Sort streams by descending mask popcount so
                             * full-ones streams land in slots 0 and 1. */
                            for (uint32_t a = 0; a < nb; a++) {
                                uint32_t best = a;
                                int best_pop =
                                    __builtin_popcountll(mmasks[a]);
                                for (uint32_t b = a + 1; b < nb; b++) {
                                    int pop =
                                        __builtin_popcountll(mmasks[b]);
                                    if (pop > best_pop) {
                                        best_pop = pop;
                                        best = b;
                                    }
                                }
                                if (best != a) {
                                    uint32_t tb = mbases[a];
                                    mbases[a] = mbases[best];
                                    mbases[best] = tb;
                                    uint64_t tm = mmasks[a];
                                    mmasks[a] = mmasks[best];
                                    mmasks[best] = tm;
                                }
                            }
                            gc_vec_mxor_op mo = {0};
                            mo.out_base = o0;
                            mo.len = (uint32_t)mlen;
                            mo.nb = nb;
                            for (uint32_t q = 0; q < nb; q++) {
                                mo.base[q] = mbases[q];
                                mo.bmask[q] = mmasks[q];
                            }
                            if (vec_mxor_list_push(&mxor_ops, mo) != 0) {
                                free(sl_off);
                                goto fail;
                            }
                            idx += mlen;
                            continue;
                        }
                    }
                }

                {
                    const uint32_t *lv = slot_leaves.data + sl_off[idx];
                    uint32_t so = o0;
                    if (ar == 2) {
                        if (xor2_list_push(
                                &xor2, (gc_xor2_op){lv[0], lv[1], so}) !=
                            0) {
                            free(sl_off);
                            goto fail;
                        }
                    } else if (ar == 3) {
                        if (xor3_list_push(
                                &xor3, (gc_xor3_op){lv[0], lv[1], lv[2],
                                                    so}) != 0) {
                            free(sl_off);
                            goto fail;
                        }
                    } else if (ar == 4) {
                        if (xor4_list_push(
                                &xor4, (gc_xor4_op){lv[0], lv[1], lv[2],
                                                    lv[3], so}) != 0) {
                            free(sl_off);
                            goto fail;
                        }
                    } else if (ar == 5) {
                        if (xor5_list_push(
                                &xor5, (gc_xor5_op){lv[0], lv[1], lv[2],
                                                    lv[3], lv[4], so}) !=
                            0) {
                            free(sl_off);
                            goto fail;
                        }
                    } else if (ar == 6) {
                        gc_xor6_op op = {
                            {lv[0], lv[1], lv[2], lv[3], lv[4], lv[5]},
                            so};
                        if (xor6_list_push(&xor6, op) != 0) {
                            free(sl_off);
                            goto fail;
                        }
                    } else if (ar == 7) {
                        gc_xor7_op op = {{lv[0], lv[1], lv[2], lv[3],
                                          lv[4], lv[5], lv[6]},
                                         so};
                        if (xor7_list_push(&xor7, op) != 0) {
                            free(sl_off);
                            goto fail;
                        }
                    } else if (ar == 8) {
                        gc_xor8_op op = {{lv[0], lv[1], lv[2], lv[3],
                                          lv[4], lv[5], lv[6], lv[7]},
                                         so};
                        if (xor8_list_push(&xor8, op) != 0) {
                            free(sl_off);
                            goto fail;
                        }
                    } else {
                        if (u32_vec_push(&xorn, so) != 0 ||
                            u32_vec_push(&xorn, ar) != 0) {
                            free(sl_off);
                            goto fail;
                        }
                        for (uint32_t p = 0; p < ar; p++) {
                            if (u32_vec_push(&xorn, lv[p]) != 0) {
                                free(sl_off);
                                goto fail;
                            }
                        }
                    }
                    idx++;
                }
            }
            free(sl_off);

            sd.vec_end = vec_ops.len;
            sd.mxor_end = mxor_ops.len;
            sd.x2_end = xor2.len;
            sd.x3_end = xor3.len;
            sd.x4_end = xor4.len;
            sd.x5_end = xor5.len;
            sd.x6_end = xor6.len;
            sd.x7_end = xor7.len;
            sd.x8_end = xor8.len;
            sd.xn_end = xorn.len;
            if (sub_list_push(&subs, sd) != 0)
                goto fail;

            /* Release dying inputs and any unused outputs of this
             * sub-depth. */
            for (size_t i = s; i < e; i++) {
                const uint32_t *lv = flat_leaves.data + flin_sorted[i].off;
                for (uint32_t u = 0; u < flin_sorted[i].arity; u++) {
                    uint32_t w_in = lv[u];
                    if (last_use[w_in] == tick && !freed[w_in]) {
                        freed[w_in] = 1;
                        slot_release(&sa, slot_of[w_in]);
                    }
                }
                uint32_t wo = flin_sorted[i].out;
                if (last_use[wo] == SIZE_MAX && !freed[wo]) {
                    freed[wo] = 1;
                    slot_release(&sa, slot_of[wo]);
                }
            }
            tick++;
        }
        cc->stages[st].sub_end = subs.len;

        /* Emit AND stage chunks with zero-scatter contiguous output block
         * and run-encoded gather. */
        size_t d_and = 2 * st + 1;
        cc->stages[st].chunk_start = chunks.len;
        size_t an = 0;
        uint32_t and_out_base = 0;
        if (d_and < c->layers && stage_off[d_and + 1] > stage_off[d_and]) {
            size_t a_s = stage_off[d_and];
            size_t a_e = stage_off[d_and + 1];
            an = a_e - a_s;
            if (an > UINT32_MAX ||
                slot_alloc_range(&sa, (uint32_t)an, &and_out_base) != 0)
                goto fail;
            for (size_t off = 0; off < an; off += GC_AND_CHUNK) {
                uint32_t k = (uint32_t)(an - off);
                if (k > GC_AND_CHUNK)
                    k = GC_AND_CHUNK;
                for (uint32_t j = 0; j < k; j++) {
                    const norm_gate *g = &ngates[a_s + off + j];
                    uint32_t s_a =
                        (g->a == GC_CONST_ZERO) ? 0 : slot_of[g->a];
                    uint32_t s_b =
                        (g->b == GC_CONST_ZERO) ? 0 : slot_of[g->b];
                    if (g->flags & 1)
                        s_a |= GC_FLIP_BIT;
                    if (g->flags & 2)
                        s_b |= GC_FLIP_BIT;
                    raw_a[j] = s_a;
                    raw_b[j] = s_b;
                    slot_of[g->out] = and_out_base + (uint32_t)(off + j);
                }
                gc_and_chunk ch = {0};
                ch.count = k;
                if (encode_gather_side(raw_a, k, &ch.mode_a, &ch.param_a,
                                       &ch.runs_a_start, &ch.runs_a_end,
                                       &gather_code) != 0 ||
                    encode_gather_side(raw_b, k, &ch.mode_b, &ch.param_b,
                                       &ch.runs_b_start, &ch.runs_b_end,
                                       &gather_code) != 0 ||
                    chunk_list_push(&chunks, ch) != 0)
                    goto fail;
            }
            for (size_t i = a_s; i < a_e; i++) {
                uint32_t wa = ngates[i].a;
                uint32_t wb = ngates[i].b;
                uint32_t wo = ngates[i].out;
                if (wa != GC_CONST_ZERO && last_use[wa] == tick &&
                    !freed[wa]) {
                    freed[wa] = 1;
                    slot_release(&sa, slot_of[wa]);
                }
                if (wb != GC_CONST_ZERO && last_use[wb] == tick &&
                    !freed[wb]) {
                    freed[wb] = 1;
                    slot_release(&sa, slot_of[wb]);
                }
                if (last_use[wo] == SIZE_MAX && !freed[wo]) {
                    freed[wo] = 1;
                    slot_release(&sa, slot_of[wo]);
                }
            }
            tick++;
        }
        cc->stages[st].chunk_end = chunks.len;
        cc->stages[st].and_count = an;
        cc->stages[st].and_out_base = and_out_base;
    }

    for (uint32_t j = 0; j < c->outputs; j++) {
        uint32_t bw = base[out_base + j];
        uint32_t s = (bw == GC_CONST_ZERO) ? 0 : slot_of[bw];
        if (flip[out_base + j])
            s |= GC_FLIP_BIT;
        cc->out_slot[j] = s;
    }

    /* Shrink-copy dynamic vectors into exact compiled buffers. */
    cc->n_subs = subs.len;
    cc->n_vec = vec_ops.len;
    cc->n_vec_terms = vec_terms.len;
    cc->n_mxor = mxor_ops.len;
    cc->n_x2 = xor2.len;
    cc->n_x3 = xor3.len;
    cc->n_x4 = xor4.len;
    cc->n_x5 = xor5.len;
    cc->n_x6 = xor6.len;
    cc->n_x7 = xor7.len;
    cc->n_x8 = xor8.len;
    cc->n_xn = xorn.len;
    cc->n_chunks = chunks.len;
    cc->n_gather = gather_code.len;

    cc->subs = malloc((subs.len ? subs.len : 1) * sizeof(gc_subdepth));
    cc->vec_ops =
        malloc((vec_ops.len ? vec_ops.len : 1) * sizeof(gc_vec_xor_op));
    cc->vec_terms =
        malloc((vec_terms.len ? vec_terms.len : 1) * sizeof(uint32_t));
    cc->mxor_ops =
        malloc((mxor_ops.len ? mxor_ops.len : 1) * sizeof(gc_vec_mxor_op));
    cc->xor2 = malloc((xor2.len ? xor2.len : 1) * sizeof(gc_xor2_op));
    cc->xor3 = malloc((xor3.len ? xor3.len : 1) * sizeof(gc_xor3_op));
    cc->xor4 = malloc((xor4.len ? xor4.len : 1) * sizeof(gc_xor4_op));
    cc->xor5 = malloc((xor5.len ? xor5.len : 1) * sizeof(gc_xor5_op));
    cc->xor6 = malloc((xor6.len ? xor6.len : 1) * sizeof(gc_xor6_op));
    cc->xor7 = malloc((xor7.len ? xor7.len : 1) * sizeof(gc_xor7_op));
    cc->xor8 = malloc((xor8.len ? xor8.len : 1) * sizeof(gc_xor8_op));
    cc->xorn = malloc((xorn.len ? xorn.len : 1) * sizeof(uint32_t));
    cc->chunks =
        malloc((chunks.len ? chunks.len : 1) * sizeof(gc_and_chunk));
    cc->gather_code =
        malloc((gather_code.len ? gather_code.len : 1) * sizeof(uint32_t));
    if (!cc->subs || !cc->vec_ops || !cc->vec_terms || !cc->mxor_ops ||
        !cc->xor2 || !cc->xor3 || !cc->xor4 || !cc->xor5 || !cc->xor6 ||
        !cc->xor7 || !cc->xor8 || !cc->xorn || !cc->chunks ||
        !cc->gather_code)
        goto fail;

    if (subs.len)
        memcpy(cc->subs, subs.data, subs.len * sizeof(gc_subdepth));
    if (vec_ops.len)
        memcpy(cc->vec_ops, vec_ops.data,
               vec_ops.len * sizeof(gc_vec_xor_op));
    if (vec_terms.len)
        memcpy(cc->vec_terms, vec_terms.data,
               vec_terms.len * sizeof(uint32_t));
    if (mxor_ops.len)
        memcpy(cc->mxor_ops, mxor_ops.data,
               mxor_ops.len * sizeof(gc_vec_mxor_op));
    if (xor2.len)
        memcpy(cc->xor2, xor2.data, xor2.len * sizeof(gc_xor2_op));
    if (xor3.len)
        memcpy(cc->xor3, xor3.data, xor3.len * sizeof(gc_xor3_op));
    if (xor4.len)
        memcpy(cc->xor4, xor4.data, xor4.len * sizeof(gc_xor4_op));
    if (xor5.len)
        memcpy(cc->xor5, xor5.data, xor5.len * sizeof(gc_xor5_op));
    if (xor6.len)
        memcpy(cc->xor6, xor6.data, xor6.len * sizeof(gc_xor6_op));
    if (xor7.len)
        memcpy(cc->xor7, xor7.data, xor7.len * sizeof(gc_xor7_op));
    if (xor8.len)
        memcpy(cc->xor8, xor8.data, xor8.len * sizeof(gc_xor8_op));
    if (xorn.len)
        memcpy(cc->xorn, xorn.data, xorn.len * sizeof(uint32_t));
    if (chunks.len)
        memcpy(cc->chunks, chunks.data, chunks.len * sizeof(gc_and_chunk));
    if (gather_code.len)
        memcpy(cc->gather_code, gather_code.data,
               gather_code.len * sizeof(uint32_t));

    cc->slots = sa.next_slot;
    size_t wires_bytes = (size_t)cc->slots * sizeof(gc_block);
    size_t mask_bytes = (size_t)cc->slots;
    size_t stage_blk_bytes = GC_AND_CHUNK * sizeof(gc_block);
    size_t stage_bit_bytes = GC_AND_CHUNK;

    cc->wires = alloc_aligned(wires_bytes);
    cc->mask = alloc_aligned(mask_bytes);
    cc->stage_a = alloc_aligned(stage_blk_bytes);
    cc->stage_b = alloc_aligned(stage_blk_bytes);
    cc->stage_la = alloc_aligned(stage_bit_bytes);
    cc->stage_lb = alloc_aligned(stage_bit_bytes);
    if (!cc->wires || !cc->mask || !cc->stage_a || !cc->stage_b ||
        !cc->stage_la || !cc->stage_lb)
        goto fail;

    cc->mem_bytes =
        sizeof(*cc) +
        (size_t)(c->inputs ? c->inputs : 1) * sizeof(uint32_t) +
        (size_t)(c->outputs ? c->outputs : 1) * sizeof(uint32_t) +
        (n_stages ? n_stages : 1) * sizeof(gc_stage) +
        (subs.len ? subs.len : 1) * sizeof(gc_subdepth) +
        (vec_ops.len ? vec_ops.len : 1) * sizeof(gc_vec_xor_op) +
        (vec_terms.len ? vec_terms.len : 1) * sizeof(uint32_t) +
        (mxor_ops.len ? mxor_ops.len : 1) * sizeof(gc_vec_mxor_op) +
        (xor2.len ? xor2.len : 1) * sizeof(gc_xor2_op) +
        (xor3.len ? xor3.len : 1) * sizeof(gc_xor3_op) +
        (xor4.len ? xor4.len : 1) * sizeof(gc_xor4_op) +
        (xor5.len ? xor5.len : 1) * sizeof(gc_xor5_op) +
        (xor6.len ? xor6.len : 1) * sizeof(gc_xor6_op) +
        (xor7.len ? xor7.len : 1) * sizeof(gc_xor7_op) +
        (xor8.len ? xor8.len : 1) * sizeof(gc_xor8_op) +
        (xorn.len ? xorn.len : 1) * sizeof(uint32_t) +
        (chunks.len ? chunks.len : 1) * sizeof(gc_and_chunk) +
        (gather_code.len ? gather_code.len : 1) * sizeof(uint32_t) +
        aligned_bytes(wires_bytes) + aligned_bytes(mask_bytes) +
        2 * aligned_bytes(stage_blk_bytes) +
        2 * aligned_bytes(stage_bit_bytes);

    slot_alloc_free(&sa);
    free(chunks.data);
    free(subs.data);
    free(xor8.data);
    free(xor7.data);
    free(xor6.data);
    free(xor5.data);
    free(xor4.data);
    free(xor3.data);
    free(xor2.data);
    free(mxor_ops.data);
    free(vec_ops.data);
    free(gather_code.data);
    free(xorn.data);
    free(vec_terms.data);
    free(slot_leaves.data);
    free(tmp_leaves.data);
    free(flat_stack.data);
    free(flat_leaves.data);
    free(sub_off);
    free(stage_sub_off);
    free(flin_stage_off);
    free(flin_sorted);
    free(flin);
    free(freed);
    free(slot_of);
    free(last_use);
    free(wire_ld);
    free(absorbed);
    free(is_xor);
    free(consumer_layer);
    free(xor_layer);
    free(xor_idx);
    free(use_cnt);
    free(live);
    free(stage_off);
    free(ngates);
    free(flip);
    free(base);
    return cc;

fail:
    slot_alloc_free(&sa);
    free(chunks.data);
    free(subs.data);
    free(xor8.data);
    free(xor7.data);
    free(xor6.data);
    free(xor5.data);
    free(xor4.data);
    free(xor3.data);
    free(xor2.data);
    free(mxor_ops.data);
    free(vec_ops.data);
    free(gather_code.data);
    free(xorn.data);
    free(vec_terms.data);
    free(slot_leaves.data);
    free(tmp_leaves.data);
    free(flat_stack.data);
    free(flat_leaves.data);
    free(sub_off);
    free(stage_sub_off);
    free(flin_stage_off);
    free(flin_sorted);
    free(flin);
    free(freed);
    free(slot_of);
    free(last_use);
    free(wire_ld);
    free(absorbed);
    free(is_xor);
    free(consumer_layer);
    free(xor_layer);
    free(xor_idx);
    free(use_cnt);
    free(live);
    free(stage_off);
    free(ngates);
    free(flip);
    free(base);
    gc_compiled_free(cc);
    return NULL;
}

void gc_compiled_free(gc_compiled *cc)
{
    if (!cc)
        return;
    free(cc->in_slot);
    free(cc->out_slot);
    free(cc->stages);
    free(cc->subs);
    free(cc->vec_ops);
    free(cc->vec_terms);
    free(cc->mxor_ops);
    free(cc->xor2);
    free(cc->xor3);
    free(cc->xor4);
    free(cc->xor5);
    free(cc->xor6);
    free(cc->xor7);
    free(cc->xor8);
    free(cc->xorn);
    free(cc->chunks);
    free(cc->gather_code);
    free(cc->wires);
    free(cc->mask);
    free(cc->stage_a);
    free(cc->stage_b);
    free(cc->stage_la);
    free(cc->stage_lb);
    free(cc);
}

size_t gc_compiled_memory(const gc_compiled *cc)
{
    return cc ? cc->mem_bytes : 0;
}

uint32_t gc_compiled_slots(const gc_compiled *cc)
{
    return cc ? cc->slots : 0;
}

/* Backend-dispatched batched vector helpers. */
static inline void run_vec_garble(gc_backend b, size_t n_ops,
                                  const gc_vec_xor_op *ops,
                                  const uint32_t *terms, gc_block *w)
{
    if (!n_ops)
        return;
#ifdef GC_HAVE_X86
    if (b == GC_VAES512) {
        gc_run_vec_garble_vaes512(n_ops, ops, terms, w);
        return;
    }
    if (b == GC_AVX2) {
        gc_run_vec_garble_avx2(n_ops, ops, terms, w);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON) {
        gc_run_vec_garble_neon(n_ops, ops, terms, w);
        return;
    }
#endif
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        gc_block *dst = w + vo->out_base;
        size_t len = vo->len;
        uint32_t ar = vo->arity;
        gc_xor_layer(b, len, dst, w + tp[0], w + tp[1]);
        for (uint32_t p = 2; p < ar; p++)
            gc_xor_layer(b, len, dst, dst, w + tp[p]);
    }
}

static inline void run_vec_eval(gc_backend b, size_t n_ops,
                                const gc_vec_xor_op *ops,
                                const uint32_t *terms, gc_block *w,
                                uint8_t *mask)
{
    if (!n_ops)
        return;
#ifdef GC_HAVE_X86
    if (b == GC_VAES512) {
        gc_run_vec_eval_vaes512(n_ops, ops, terms, w, mask);
        return;
    }
    if (b == GC_AVX2) {
        gc_run_vec_eval_avx2(n_ops, ops, terms, w, mask);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON) {
        gc_run_vec_eval_neon(n_ops, ops, terms, w, mask);
        return;
    }
#endif
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        gc_block *dst = w + vo->out_base;
        uint8_t *md = mask + vo->out_base;
        size_t len = vo->len;
        uint32_t ar = vo->arity;
        gc_xor_layer(b, len, dst, w + tp[0], w + tp[1]);
        const uint8_t *m0 = mask + tp[0], *m1 = mask + tp[1];
        for (size_t i = 0; i < len; i++)
            md[i] = (uint8_t)(m0[i] ^ m1[i]);
        for (uint32_t p = 2; p < ar; p++) {
            gc_xor_layer(b, len, dst, dst, w + tp[p]);
            const uint8_t *mp = mask + tp[p];
            for (size_t i = 0; i < len; i++)
                md[i] ^= mp[i];
        }
    }
}

static inline void run_mxor_garble(gc_backend b, size_t n_ops,
                                   const gc_vec_mxor_op *ops, gc_block *w)
{
    if (!n_ops)
        return;
#ifdef GC_HAVE_X86
    if (b == GC_VAES512) {
        gc_run_mxor_garble_vaes512(n_ops, ops, w);
        return;
    }
    if (b == GC_AVX2) {
        gc_run_mxor_garble_avx2(n_ops, ops, w);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON) {
        gc_run_mxor_garble_neon(n_ops, ops, w);
        return;
    }
#endif
    for (size_t mv = 0; mv < n_ops; mv++) {
        const gc_vec_mxor_op *mo = &ops[mv];
        gc_block *dst = w + mo->out_base;
        for (size_t i = 0; i < mo->len; i++) {
            gc_block acc = {0, 0};
            for (uint32_t p = 0; p < mo->nb; p++)
                if ((mo->bmask[p] >> i) & 1)
                    acc = gc_bxor(acc, w[mo->base[p] + i]);
            dst[i] = acc;
        }
    }
}

static inline void run_mxor_eval(gc_backend b, size_t n_ops,
                                 const gc_vec_mxor_op *ops, gc_block *w,
                                 uint8_t *mask)
{
    if (!n_ops)
        return;
#ifdef GC_HAVE_X86
    if (b == GC_VAES512) {
        gc_run_mxor_eval_vaes512(n_ops, ops, w, mask);
        return;
    }
    if (b == GC_AVX2) {
        gc_run_mxor_eval_avx2(n_ops, ops, w, mask);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON) {
        gc_run_mxor_eval_neon(n_ops, ops, w, mask);
        return;
    }
#endif
    for (size_t mv = 0; mv < n_ops; mv++) {
        const gc_vec_mxor_op *mo = &ops[mv];
        gc_block *dst = w + mo->out_base;
        uint8_t *mdst = mask + mo->out_base;
        for (size_t i = 0; i < mo->len; i++) {
            gc_block acc = {0, 0};
            uint8_t macc = 0;
            for (uint32_t p = 0; p < mo->nb; p++) {
                if ((mo->bmask[p] >> i) & 1) {
                    acc = gc_bxor(acc, w[mo->base[p] + i]);
                    macc ^= mask[mo->base[p] + i];
                }
            }
            dst[i] = acc;
            mdst[i] = macc;
        }
    }
}

static inline void run_vec_masks(gc_backend b, size_t n_ops,
                                 const gc_vec_xor_op *ops,
                                 const uint32_t *terms, uint8_t *mask)
{
    if (!n_ops)
        return;
#ifdef GC_HAVE_X86
    if (b == GC_VAES512) {
        gc_run_vec_masks_vaes512(n_ops, ops, terms, mask);
        return;
    }
    if (b == GC_AVX2) {
        gc_run_vec_masks_avx2(n_ops, ops, terms, mask);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON) {
        gc_run_vec_masks_neon(n_ops, ops, terms, mask);
        return;
    }
#endif
    (void)b;
    for (size_t v = 0; v < n_ops; v++) {
        const gc_vec_xor_op *vo = &ops[v];
        const uint32_t *tp = terms + vo->term_off;
        uint8_t *md = mask + vo->out_base;
        size_t len = vo->len;
        uint32_t ar = vo->arity;
        const uint8_t *m0 = mask + tp[0];
        const uint8_t *m1 = mask + tp[1];
        for (size_t i = 0; i < len; i++)
            md[i] = (uint8_t)(m0[i] ^ m1[i]);
        for (uint32_t p = 2; p < ar; p++) {
            const uint8_t *mp = mask + tp[p];
            for (size_t i = 0; i < len; i++)
                md[i] ^= mp[i];
        }
    }
}

static inline void run_mxor_masks(gc_backend b, size_t n_ops,
                                  const gc_vec_mxor_op *ops, uint8_t *mask)
{
    if (!n_ops)
        return;
#ifdef GC_HAVE_X86
    if (b == GC_VAES512) {
        gc_run_mxor_masks_vaes512(n_ops, ops, mask);
        return;
    }
    if (b == GC_AVX2) {
        gc_run_mxor_masks_avx2(n_ops, ops, mask);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON) {
        gc_run_mxor_masks_neon(n_ops, ops, mask);
        return;
    }
#endif
    (void)b;
    for (size_t mv = 0; mv < n_ops; mv++) {
        const gc_vec_mxor_op *mo = &ops[mv];
        uint8_t *mdst = mask + mo->out_base;
        for (size_t i = 0; i < mo->len; i++) {
            uint8_t macc = 0;
            for (uint32_t p = 0; p < mo->nb; p++) {
                if ((mo->bmask[p] >> i) & 1)
                    macc ^= mask[mo->base[p] + i];
            }
            mdst[i] = macc;
        }
    }
}

static inline void xor_const_blk(gc_backend b, size_t n, gc_block *dst,
                                 const gc_block *src, gc_block c)
{
#ifdef GC_HAVE_X86
    if (b == GC_VAES512) {
        gc_xor_const_vaes512(n, dst, src, c);
        return;
    }
    if (b == GC_AVX2) {
        gc_xor_const_avx2(n, dst, src, c);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON) {
        gc_xor_const_neon(n, dst, src, c);
        return;
    }
#endif
    for (size_t i = 0; i < n; i++)
        dst[i] = gc_bxor(src[i], c);
}

static inline void xor_byte1(gc_backend b, size_t n, uint8_t *dst,
                             const uint8_t *src)
{
#ifdef GC_HAVE_X86
    if (b == GC_VAES512) {
        gc_xor_byte1_vaes512(n, dst, src);
        return;
    }
    if (b == GC_AVX2) {
        gc_xor_byte1_avx2(n, dst, src);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (b == GC_NEON) {
        gc_xor_byte1_neon(n, dst, src);
        return;
    }
#endif
    for (size_t i = 0; i < n; i++)
        dst[i] = (uint8_t)(src[i] ^ 1);
}

static void run_gather_garble(gc_backend backend,
                              const gc_block *restrict w,
                              const uint32_t *restrict code, size_t start,
                              size_t end, gc_block *restrict dst,
                              gc_block delta)
{
#ifdef GC_HAVE_X86
    if (backend == GC_VAES512) {
        gc_run_gather_garble_vaes512(w, code, start, end, dst, delta);
        return;
    }
    if (backend == GC_AVX2) {
        gc_run_gather_garble_avx2(w, code, start, end, dst, delta);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (backend == GC_NEON) {
        gc_run_gather_garble_neon(w, code, start, end, dst, delta);
        return;
    }
#endif
    size_t pos = 0;
    size_t p = start;
    while (p < end) {
        uint32_t hdr = code[p++];
        uint32_t len = hdr >> 2;
        uint32_t is_scat = hdr & 1u;
        uint32_t has_flip = (hdr >> 1) & 1u;
        if (!is_scat) {
            uint32_t base = code[p++];
            if (has_flip)
                xor_const_blk(backend, len, dst + pos, w + base, delta);
            else
                memcpy(dst + pos, w + base,
                       (size_t)len * sizeof(gc_block));
            pos += len;
        } else {
            const uint32_t *idx = code + p;
            if (has_flip) {
                for (uint32_t j = 0; j < len; j++) {
                    uint32_t r = idx[j];
                    gc_block v = w[r & GC_SLOT_MASK];
                    uint64_t mf = -(uint64_t)(r >> 31);
                    dst[pos + j] = (gc_block){v.lo ^ (delta.lo & mf),
                                              v.hi ^ (delta.hi & mf)};
                }
            } else {
                for (uint32_t j = 0; j < len; j++)
                    dst[pos + j] = w[idx[j]];
            }
            p += len;
            pos += len;
        }
    }
}

static void run_gather_eval(gc_backend backend, const gc_block *restrict w,
                            const uint8_t *restrict mask,
                            const uint32_t *restrict code, size_t start,
                            size_t end, gc_block *restrict dst,
                            uint8_t *restrict ldst)
{
#ifdef GC_HAVE_X86
    if (backend == GC_VAES512) {
        gc_run_gather_eval_vaes512(w, mask, code, start, end, dst, ldst);
        return;
    }
    if (backend == GC_AVX2) {
        gc_run_gather_eval_avx2(w, mask, code, start, end, dst, ldst);
        return;
    }
#endif
#ifdef GC_HAVE_NEON
    if (backend == GC_NEON) {
        gc_run_gather_eval_neon(w, mask, code, start, end, dst, ldst);
        return;
    }
#endif
    size_t pos = 0;
    size_t p = start;
    while (p < end) {
        uint32_t hdr = code[p++];
        uint32_t len = hdr >> 2;
        uint32_t is_scat = hdr & 1u;
        uint32_t has_flip = (hdr >> 1) & 1u;
        if (!is_scat) {
            uint32_t base = code[p++];
            memcpy(dst + pos, w + base, (size_t)len * sizeof(gc_block));
            if (has_flip)
                xor_byte1(backend, len, ldst + pos, mask + base);
            else
                memcpy(ldst + pos, mask + base, len);
            pos += len;
        } else {
            const uint32_t *idx = code + p;
            if (has_flip) {
                for (uint32_t j = 0; j < len; j++) {
                    uint32_t r = idx[j];
                    uint32_t s = r & GC_SLOT_MASK;
                    dst[pos + j] = w[s];
                    ldst[pos + j] = (uint8_t)(mask[s] ^ (r >> 31));
                }
            } else {
                for (uint32_t j = 0; j < len; j++) {
                    uint32_t s = idx[j];
                    dst[pos + j] = w[s];
                    ldst[pos + j] = mask[s];
                }
            }
            p += len;
            pos += len;
        }
    }
}

int gc_compiled_garble(const gc_ctx *ctx, gc_compiled *cc, gc_material m,
                       gc_rows rows, const gc_block *in, gc_block *out)
{
    if (!ctx || !cc || ctx->gates < cc->ands)
        return -1;
    if ((cc->inputs && !in) || (cc->outputs && !out))
        return -1;

    gc_block *restrict w = cc->wires;
    gc_block delta = ctx->delta;
    gc_backend backend = ctx->backend;
    w[0] = (gc_block){0, 0};

    if (cc->inputs) {
        if (cc->inputs_direct) {
            memcpy(w + 2, in, (size_t)cc->inputs * sizeof(gc_block));
        } else {
            const uint32_t *in_slot = cc->in_slot;
            for (uint32_t i = 0; i < cc->inputs; i++) {
                uint32_t s = in_slot[i];
                if (s)
                    w[s] = in[i];
            }
        }
    }

    const gc_subdepth *subs = cc->subs;
    const gc_vec_xor_op *vec_ops = cc->vec_ops;
    const uint32_t *vec_terms = cc->vec_terms;
    const gc_vec_mxor_op *mxor_ops = cc->mxor_ops;
    const gc_xor2_op *xor2 = cc->xor2;
    const gc_xor3_op *xor3 = cc->xor3;
    const gc_xor4_op *xor4 = cc->xor4;
    const gc_xor5_op *xor5 = cc->xor5;
    const gc_xor6_op *xor6 = cc->xor6;
    const gc_xor7_op *xor7 = cc->xor7;
    const gc_xor8_op *xor8 = cc->xor8;
    const uint32_t *xorn = cc->xorn;
    const gc_and_chunk *chunks = cc->chunks;
    const uint32_t *gcode = cc->gather_code;
    gc_block *sa_buf = cc->stage_a;
    gc_block *sb_buf = cc->stage_b;
    size_t ai = 0;

    for (size_t st = 0; st < cc->n_stages; st++) {
        const gc_stage *sg = &cc->stages[st];
        for (size_t sb = sg->sub_start; sb < sg->sub_end; sb++) {
            const gc_subdepth *sd = &subs[sb];

            run_vec_garble(backend, sd->vec_end - sd->vec_start,
                           vec_ops + sd->vec_start, vec_terms, w);
            run_mxor_garble(backend, sd->mxor_end - sd->mxor_start,
                            mxor_ops + sd->mxor_start, w);

#ifdef GC_HAVE_NEON
            if (backend == GC_NEON) {
                size_t n2 = sd->x2_end - sd->x2_start;
                size_t n3 = sd->x3_end - sd->x3_start;
                size_t n4 = sd->x4_end - sd->x4_start;
                size_t n5 = sd->x5_end - sd->x5_start;
                size_t n6 = sd->x6_end - sd->x6_start;
                size_t n7 = sd->x7_end - sd->x7_start;
                size_t n8 = sd->x8_end - sd->x8_start;
                size_t nx = sd->xn_end - sd->xn_start;
                if (n2 | n3 | n4 | n5 | n6 | n7 | n8 | nx) {
                    gc_run_xor_buckets_garble_neon(
                        w, xor2 + sd->x2_start, n2, xor3 + sd->x3_start,
                        n3, xor4 + sd->x4_start, n4, xor5 + sd->x5_start,
                        n5, xor6 + sd->x6_start, n6, xor7 + sd->x7_start,
                        n7, xor8 + sd->x8_start, n8, xorn + sd->xn_start,
                        xorn + sd->xn_end);
                }
                continue;
            }
#endif

            const gc_xor2_op *x2 = xor2 + sd->x2_start;
            size_t n2 = sd->x2_end - sd->x2_start;
            for (size_t j = 0; j < n2; j++)
                w[x2[j].out] = gc_bxor(w[x2[j].a], w[x2[j].b]);

            const gc_xor3_op *x3 = xor3 + sd->x3_start;
            size_t n3 = sd->x3_end - sd->x3_start;
            for (size_t j = 0; j < n3; j++)
                w[x3[j].out] =
                    gc_bxor(gc_bxor(w[x3[j].a], w[x3[j].b]), w[x3[j].c]);

            const gc_xor4_op *x4 = xor4 + sd->x4_start;
            size_t n4 = sd->x4_end - sd->x4_start;
            for (size_t j = 0; j < n4; j++)
                w[x4[j].out] = gc_bxor(gc_bxor(w[x4[j].a], w[x4[j].b]),
                                       gc_bxor(w[x4[j].c], w[x4[j].d]));

            const gc_xor5_op *x5 = xor5 + sd->x5_start;
            size_t n5 = sd->x5_end - sd->x5_start;
            for (size_t j = 0; j < n5; j++)
                w[x5[j].out] =
                    gc_bxor(gc_bxor(gc_bxor(w[x5[j].a], w[x5[j].b]),
                                    gc_bxor(w[x5[j].c], w[x5[j].d])),
                            w[x5[j].e]);

            const gc_xor6_op *x6 = xor6 + sd->x6_start;
            size_t n6 = sd->x6_end - sd->x6_start;
            for (size_t j = 0; j < n6; j++) {
                const uint32_t *s = x6[j].s;
                gc_block a0 = gc_bxor(w[s[0]], w[s[1]]);
                gc_block a1 = gc_bxor(w[s[2]], w[s[3]]);
                gc_block a2 = gc_bxor(w[s[4]], w[s[5]]);
                w[x6[j].out] = gc_bxor(gc_bxor(a0, a1), a2);
            }

            const gc_xor7_op *x7 = xor7 + sd->x7_start;
            size_t n7 = sd->x7_end - sd->x7_start;
            for (size_t j = 0; j < n7; j++) {
                const uint32_t *s = x7[j].s;
                gc_block a0 = gc_bxor(w[s[0]], w[s[1]]);
                gc_block a1 = gc_bxor(w[s[2]], w[s[3]]);
                gc_block a2 = gc_bxor(w[s[4]], w[s[5]]);
                w[x7[j].out] =
                    gc_bxor(gc_bxor(a0, a1), gc_bxor(a2, w[s[6]]));
            }

            const gc_xor8_op *x8 = xor8 + sd->x8_start;
            size_t n8 = sd->x8_end - sd->x8_start;
            for (size_t j = 0; j < n8; j++) {
                const uint32_t *s = x8[j].s;
                gc_block a0 = gc_bxor(w[s[0]], w[s[1]]);
                gc_block a1 = gc_bxor(w[s[2]], w[s[3]]);
                gc_block a2 = gc_bxor(w[s[4]], w[s[5]]);
                gc_block a3 = gc_bxor(w[s[6]], w[s[7]]);
                w[x8[j].out] = gc_bxor(gc_bxor(a0, a1), gc_bxor(a2, a3));
            }

            const uint32_t *xp = xorn + sd->xn_start;
            const uint32_t *xpe = xorn + sd->xn_end;
            while (xp < xpe) {
                uint32_t o = *xp++;
                uint32_t k = *xp++;
                gc_block a0 = {0, 0}, a1 = {0, 0}, a2 = {0, 0},
                         a3 = {0, 0};
                uint32_t u = 0;
                for (; u + 4 <= k; u += 4) {
                    a0 = gc_bxor(a0, w[xp[u]]);
                    a1 = gc_bxor(a1, w[xp[u + 1]]);
                    a2 = gc_bxor(a2, w[xp[u + 2]]);
                    a3 = gc_bxor(a3, w[xp[u + 3]]);
                }
                gc_block acc = gc_bxor(gc_bxor(a0, a1), gc_bxor(a2, a3));
                for (; u < k; u++)
                    acc = gc_bxor(acc, w[xp[u]]);
                w[o] = acc;
                xp += k;
            }
        }

        if (sg->and_count) {
            gc_block *and_out = w + sg->and_out_base;
            size_t off = 0;
            for (size_t ci = sg->chunk_start; ci < sg->chunk_end; ci++) {
                const gc_and_chunk *ch = &chunks[ci];
                uint32_t k = ch->count;
                const gc_block *aptr;
                const gc_block *bptr;
                if (ch->mode_a == GATHER_ZERO_COPY) {
                    aptr = w + ch->param_a;
                } else if (ch->mode_a == GATHER_CONTIG_FLIP) {
                    xor_const_blk(backend, k, sa_buf, w + ch->param_a,
                                  delta);
                    aptr = sa_buf;
                } else {
                    run_gather_garble(backend, w, gcode, ch->runs_a_start,
                                      ch->runs_a_end, sa_buf, delta);
                    aptr = sa_buf;
                }
                if (ch->mode_b == GATHER_ZERO_COPY) {
                    bptr = w + ch->param_b;
                } else if (ch->mode_b == GATHER_CONTIG_FLIP) {
                    xor_const_blk(backend, k, sb_buf, w + ch->param_b,
                                  delta);
                    bptr = sb_buf;
                } else {
                    run_gather_garble(backend, w, gcode, ch->runs_b_start,
                                      ch->runs_b_end, sb_buf, delta);
                    bptr = sb_buf;
                }
                size_t first = ai + off;
                gc_material mm = {m.a + first, m.b + first, m.c + first};
                gc_rows rr = {rows.g0 + first, rows.g1 + first,
                              rows.bit + first};
                gc_garble(ctx, first, k, aptr, bptr, mm, rr,
                          and_out + off);
                off += k;
            }
            ai += sg->and_count;
        }
    }

    const uint32_t *out_slot = cc->out_slot;
    for (uint32_t j = 0; j < cc->outputs; j++) {
        uint32_t raw = out_slot[j];
        gc_block v = w[raw & GC_SLOT_MASK];
        uint64_t mf = -(uint64_t)(raw >> 31);
        out[j] =
            (gc_block){v.lo ^ (delta.lo & mf), v.hi ^ (delta.hi & mf)};
    }
    return 0;
}

static int compiled_evaluate_impl(
    const gc_ctx *ctx, gc_compiled *cc, gc_material m, gc_rows rows,
    const gc_block *in, const uint8_t *in_masked, gc_block *out,
    uint8_t *out_masked, uint8_t *and_masked_out, uint8_t *and_packed_out,
    uint8_t *la_rec, uint8_t *lb_rec)
{
    if (!ctx || !cc || ctx->gates < cc->ands)
        return -1;
    if (cc->inputs && (!in || !in_masked))
        return -1;
    if (cc->outputs && (!out || !out_masked))
        return -1;

    gc_block *restrict w = cc->wires;
    uint8_t *restrict mask = cc->mask;
    gc_backend backend = ctx->backend;
    w[0] = (gc_block){0, 0};
    mask[0] = 0;

    if (cc->inputs) {
        if (cc->inputs_direct) {
            memcpy(w + 2, in, (size_t)cc->inputs * sizeof(gc_block));
            memcpy(mask + 2, in_masked, (size_t)cc->inputs);
        } else {
            const uint32_t *in_slot = cc->in_slot;
            for (uint32_t i = 0; i < cc->inputs; i++) {
                uint32_t s = in_slot[i];
                if (s) {
                    w[s] = in[i];
                    mask[s] = in_masked[i];
                }
            }
        }
    }

    const gc_subdepth *subs = cc->subs;
    const gc_vec_xor_op *vec_ops = cc->vec_ops;
    const uint32_t *vec_terms = cc->vec_terms;
    const gc_vec_mxor_op *mxor_ops = cc->mxor_ops;
    const gc_xor2_op *xor2 = cc->xor2;
    const gc_xor3_op *xor3 = cc->xor3;
    const gc_xor4_op *xor4 = cc->xor4;
    const gc_xor5_op *xor5 = cc->xor5;
    const gc_xor6_op *xor6 = cc->xor6;
    const gc_xor7_op *xor7 = cc->xor7;
    const gc_xor8_op *xor8 = cc->xor8;
    const uint32_t *xorn = cc->xorn;
    const gc_and_chunk *chunks = cc->chunks;
    const uint32_t *gcode = cc->gather_code;
    gc_block *sa_buf = cc->stage_a;
    gc_block *sb_buf = cc->stage_b;
    uint8_t *la_buf = cc->stage_la;
    uint8_t *lb_buf = cc->stage_lb;
    size_t ai = 0;

    for (size_t st = 0; st < cc->n_stages; st++) {
        const gc_stage *sg = &cc->stages[st];
        for (size_t sb = sg->sub_start; sb < sg->sub_end; sb++) {
            const gc_subdepth *sd = &subs[sb];

            run_vec_eval(backend, sd->vec_end - sd->vec_start,
                         vec_ops + sd->vec_start, vec_terms, w, mask);
            run_mxor_eval(backend, sd->mxor_end - sd->mxor_start,
                          mxor_ops + sd->mxor_start, w, mask);

#ifdef GC_HAVE_NEON
            if (backend == GC_NEON) {
                size_t n2 = sd->x2_end - sd->x2_start;
                size_t n3 = sd->x3_end - sd->x3_start;
                size_t n4 = sd->x4_end - sd->x4_start;
                size_t n5 = sd->x5_end - sd->x5_start;
                size_t n6 = sd->x6_end - sd->x6_start;
                size_t n7 = sd->x7_end - sd->x7_start;
                size_t n8 = sd->x8_end - sd->x8_start;
                size_t nx = sd->xn_end - sd->xn_start;
                if (n2 | n3 | n4 | n5 | n6 | n7 | n8 | nx) {
                    gc_run_xor_buckets_eval_neon(
                        w, mask, xor2 + sd->x2_start, n2,
                        xor3 + sd->x3_start, n3, xor4 + sd->x4_start, n4,
                        xor5 + sd->x5_start, n5, xor6 + sd->x6_start, n6,
                        xor7 + sd->x7_start, n7, xor8 + sd->x8_start, n8,
                        xorn + sd->xn_start, xorn + sd->xn_end);
                }
                continue;
            }
#endif

            const gc_xor2_op *x2 = xor2 + sd->x2_start;
            size_t n2 = sd->x2_end - sd->x2_start;
            for (size_t j = 0; j < n2; j++) {
                uint32_t a = x2[j].a, b = x2[j].b, o = x2[j].out;
                w[o] = gc_bxor(w[a], w[b]);
                mask[o] = (uint8_t)(mask[a] ^ mask[b]);
            }

            const gc_xor3_op *x3 = xor3 + sd->x3_start;
            size_t n3 = sd->x3_end - sd->x3_start;
            for (size_t j = 0; j < n3; j++) {
                uint32_t a = x3[j].a, b = x3[j].b, c = x3[j].c,
                         o = x3[j].out;
                w[o] = gc_bxor(gc_bxor(w[a], w[b]), w[c]);
                mask[o] = (uint8_t)(mask[a] ^ mask[b] ^ mask[c]);
            }

            const gc_xor4_op *x4 = xor4 + sd->x4_start;
            size_t n4 = sd->x4_end - sd->x4_start;
            for (size_t j = 0; j < n4; j++) {
                uint32_t a = x4[j].a, b = x4[j].b, c = x4[j].c,
                         d = x4[j].d, o = x4[j].out;
                w[o] = gc_bxor(gc_bxor(w[a], w[b]), gc_bxor(w[c], w[d]));
                mask[o] = (uint8_t)(mask[a] ^ mask[b] ^ mask[c] ^ mask[d]);
            }

            const gc_xor5_op *x5 = xor5 + sd->x5_start;
            size_t n5 = sd->x5_end - sd->x5_start;
            for (size_t j = 0; j < n5; j++) {
                uint32_t a = x5[j].a, b = x5[j].b, c = x5[j].c,
                         d = x5[j].d, e = x5[j].e, o = x5[j].out;
                w[o] = gc_bxor(
                    gc_bxor(gc_bxor(w[a], w[b]), gc_bxor(w[c], w[d])),
                    w[e]);
                mask[o] = (uint8_t)(mask[a] ^ mask[b] ^ mask[c] ^ mask[d] ^
                                    mask[e]);
            }

            const gc_xor6_op *x6 = xor6 + sd->x6_start;
            size_t n6 = sd->x6_end - sd->x6_start;
            for (size_t j = 0; j < n6; j++) {
                const uint32_t *s = x6[j].s;
                uint32_t o = x6[j].out;
                gc_block a0 = gc_bxor(w[s[0]], w[s[1]]);
                gc_block a1 = gc_bxor(w[s[2]], w[s[3]]);
                gc_block a2 = gc_bxor(w[s[4]], w[s[5]]);
                w[o] = gc_bxor(gc_bxor(a0, a1), a2);
                mask[o] = (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^
                                    mask[s[3]] ^ mask[s[4]] ^ mask[s[5]]);
            }

            const gc_xor7_op *x7 = xor7 + sd->x7_start;
            size_t n7 = sd->x7_end - sd->x7_start;
            for (size_t j = 0; j < n7; j++) {
                const uint32_t *s = x7[j].s;
                uint32_t o = x7[j].out;
                gc_block a0 = gc_bxor(w[s[0]], w[s[1]]);
                gc_block a1 = gc_bxor(w[s[2]], w[s[3]]);
                gc_block a2 = gc_bxor(w[s[4]], w[s[5]]);
                w[o] = gc_bxor(gc_bxor(a0, a1), gc_bxor(a2, w[s[6]]));
                mask[o] = (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^
                                    mask[s[3]] ^ mask[s[4]] ^ mask[s[5]] ^
                                    mask[s[6]]);
            }

            const gc_xor8_op *x8 = xor8 + sd->x8_start;
            size_t n8 = sd->x8_end - sd->x8_start;
            for (size_t j = 0; j < n8; j++) {
                const uint32_t *s = x8[j].s;
                uint32_t o = x8[j].out;
                gc_block a0 = gc_bxor(w[s[0]], w[s[1]]);
                gc_block a1 = gc_bxor(w[s[2]], w[s[3]]);
                gc_block a2 = gc_bxor(w[s[4]], w[s[5]]);
                gc_block a3 = gc_bxor(w[s[6]], w[s[7]]);
                w[o] = gc_bxor(gc_bxor(a0, a1), gc_bxor(a2, a3));
                mask[o] = (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^
                                    mask[s[3]] ^ mask[s[4]] ^ mask[s[5]] ^
                                    mask[s[6]] ^ mask[s[7]]);
            }

            const uint32_t *xp = xorn + sd->xn_start;
            const uint32_t *xpe = xorn + sd->xn_end;
            while (xp < xpe) {
                uint32_t o = *xp++;
                uint32_t k = *xp++;
                gc_block a0 = {0, 0}, a1 = {0, 0}, a2 = {0, 0},
                         a3 = {0, 0};
                uint8_t macc = 0;
                uint32_t u = 0;
                for (; u + 4 <= k; u += 4) {
                    uint32_t s0 = xp[u], s1 = xp[u + 1], s2 = xp[u + 2],
                             s3 = xp[u + 3];
                    a0 = gc_bxor(a0, w[s0]);
                    a1 = gc_bxor(a1, w[s1]);
                    a2 = gc_bxor(a2, w[s2]);
                    a3 = gc_bxor(a3, w[s3]);
                    macc ^= (uint8_t)(mask[s0] ^ mask[s1] ^ mask[s2] ^
                                      mask[s3]);
                }
                gc_block acc = gc_bxor(gc_bxor(a0, a1), gc_bxor(a2, a3));
                for (; u < k; u++) {
                    uint32_t s = xp[u];
                    acc = gc_bxor(acc, w[s]);
                    macc ^= mask[s];
                }
                w[o] = acc;
                mask[o] = macc;
                xp += k;
            }
        }

        if (sg->and_count) {
            gc_block *and_out = w + sg->and_out_base;
            uint8_t *and_lg = mask + sg->and_out_base;
            size_t off = 0;
            for (size_t ci = sg->chunk_start; ci < sg->chunk_end; ci++) {
                const gc_and_chunk *ch = &chunks[ci];
                uint32_t k = ch->count;
                const gc_block *aptr;
                const gc_block *bptr;
                const uint8_t *laptr;
                const uint8_t *lbptr;
                if (ch->mode_a == GATHER_ZERO_COPY) {
                    aptr = w + ch->param_a;
                    laptr = mask + ch->param_a;
                } else if (ch->mode_a == GATHER_CONTIG_FLIP) {
                    aptr = w + ch->param_a;
                    xor_byte1(backend, k, la_buf, mask + ch->param_a);
                    laptr = la_buf;
                } else {
                    run_gather_eval(backend, w, mask, gcode,
                                    ch->runs_a_start, ch->runs_a_end,
                                    sa_buf, la_buf);
                    aptr = sa_buf;
                    laptr = la_buf;
                }
                if (ch->mode_b == GATHER_ZERO_COPY) {
                    bptr = w + ch->param_b;
                    lbptr = mask + ch->param_b;
                } else if (ch->mode_b == GATHER_CONTIG_FLIP) {
                    bptr = w + ch->param_b;
                    xor_byte1(backend, k, lb_buf, mask + ch->param_b);
                    lbptr = lb_buf;
                } else {
                    run_gather_eval(backend, w, mask, gcode,
                                    ch->runs_b_start, ch->runs_b_end,
                                    sb_buf, lb_buf);
                    bptr = sb_buf;
                    lbptr = lb_buf;
                }
                size_t first = ai + off;
                gc_material mm = {m.a + first, m.b + first, m.c + first};
                gc_rows rr = {rows.g0 + first, rows.g1 + first,
                              rows.bit + first};
                gc_evaluate(ctx, first, k, aptr, bptr, laptr, lbptr, mm,
                            rr, and_out + off, and_lg + off);
                if (la_rec)
                    memcpy(la_rec + first, laptr, k);
                if (lb_rec)
                    memcpy(lb_rec + first, lbptr, k);
                off += k;
            }
            if (and_masked_out) {
                memcpy(and_masked_out + ai, and_lg, sg->and_count);
            }
            if (and_packed_out) {
                gc_pack_bits_at(backend, and_lg, sg->and_count,
                                and_packed_out, ai);
            }
            ai += sg->and_count;
        }
    }

    const uint32_t *out_slot = cc->out_slot;
    for (uint32_t j = 0; j < cc->outputs; j++) {
        uint32_t raw = out_slot[j];
        uint32_t s = raw & GC_SLOT_MASK;
        out[j] = w[s];
        out_masked[j] = (uint8_t)(mask[s] ^ (raw >> 31));
    }
    return 0;
}

int gc_compiled_evaluate_record(const gc_ctx *ctx, gc_compiled *cc,
                                gc_material m, gc_rows rows,
                                const gc_block *in,
                                const uint8_t *in_masked, gc_block *out,
                                uint8_t *out_masked,
                                uint8_t *and_masked_out)
{
    return compiled_evaluate_impl(ctx, cc, m, rows, in, in_masked, out,
                                  out_masked, and_masked_out, NULL, NULL,
                                  NULL);
}

int gc_compiled_evaluate_packed(const gc_ctx *ctx, gc_compiled *cc,
                                gc_material m, gc_rows rows,
                                const gc_block *in,
                                const uint8_t *in_masked, gc_block *out,
                                uint8_t *out_masked,
                                uint8_t *and_packed_out)
{
    return compiled_evaluate_impl(ctx, cc, m, rows, in, in_masked, out,
                                  out_masked, NULL, and_packed_out, NULL,
                                  NULL);
}

int gc_compiled_evaluate(const gc_ctx *ctx, gc_compiled *cc, gc_material m,
                         gc_rows rows, const gc_block *in,
                         const uint8_t *in_masked, gc_block *out,
                         uint8_t *out_masked)
{
    return compiled_evaluate_impl(ctx, cc, m, rows, in, in_masked, out,
                                  out_masked, NULL, NULL, NULL, NULL);
}

int gc_compiled_evaluate_inputs(const gc_ctx *ctx, gc_compiled *cc,
                                gc_material m, gc_rows rows,
                                const gc_block *in,
                                const uint8_t *in_masked, gc_block *out,
                                uint8_t *out_masked,
                                uint8_t *and_packed_out, uint8_t *la_out,
                                uint8_t *lb_out)
{
    return compiled_evaluate_impl(ctx, cc, m, rows, in, in_masked, out,
                                  out_masked, NULL, and_packed_out, la_out,
                                  lb_out);
}

static void gather_masks(const uint8_t *restrict mask,
                         const uint32_t *restrict code, size_t start,
                         size_t end, uint8_t *restrict ldst)
{
    size_t pos = 0;
    size_t p = start;
    while (p < end) {
        uint32_t hdr = code[p++];
        uint32_t len = hdr >> 2;
        uint32_t is_scat = hdr & 1u;
        uint32_t has_flip = (hdr >> 1) & 1u;
        if (!is_scat) {
            uint32_t base = code[p++];
            if (has_flip)
                for (uint32_t j = 0; j < len; j++)
                    ldst[pos + j] = (uint8_t)(mask[base + j] ^ 1u);
            else
                memcpy(ldst + pos, mask + base, len);
        } else {
            const uint32_t *idx = code + p;
            if (has_flip) {
                for (uint32_t j = 0; j < len; j++) {
                    uint32_t r = idx[j];
                    ldst[pos + j] =
                        (uint8_t)(mask[r & GC_SLOT_MASK] ^ (r >> 31));
                }
            } else {
                for (uint32_t j = 0; j < len; j++)
                    ldst[pos + j] = mask[idx[j]];
            }
            p += len;
        }
        pos += len;
    }
}

static void record_and_inputs(const gc_compiled *cc, const gc_stage *sg,
                              size_t ai, const uint8_t *mask,
                              uint8_t *la_out, uint8_t *lb_out)
{
    size_t off = 0;
    for (size_t ci = sg->chunk_start; ci < sg->chunk_end; ci++) {
        const gc_and_chunk *ch = &cc->chunks[ci];
        uint32_t k = ch->count;
        uint8_t *la = la_out + ai + off;
        uint8_t *lb = lb_out + ai + off;
        if (ch->mode_a == GATHER_ZERO_COPY) {
            memcpy(la, mask + ch->param_a, k);
        } else if (ch->mode_a == GATHER_CONTIG_FLIP) {
            for (uint32_t j = 0; j < k; j++)
                la[j] = (uint8_t)(mask[ch->param_a + j] ^ 1u);
        } else {
            gather_masks(mask, cc->gather_code, ch->runs_a_start,
                         ch->runs_a_end, la);
        }
        if (ch->mode_b == GATHER_ZERO_COPY) {
            memcpy(lb, mask + ch->param_b, k);
        } else if (ch->mode_b == GATHER_CONTIG_FLIP) {
            for (uint32_t j = 0; j < k; j++)
                lb[j] = (uint8_t)(mask[ch->param_b + j] ^ 1u);
        } else {
            gather_masks(mask, cc->gather_code, ch->runs_b_start,
                         ch->runs_b_end, lb);
        }
        off += k;
    }
}

static int compiled_eval_masks_impl(gc_backend backend, gc_compiled *cc,
                                    const uint8_t *in_masked,
                                    const uint8_t *and_masked,
                                    const uint8_t *and_packed,
                                    uint8_t *out_masked, uint8_t *la_out,
                                    uint8_t *lb_out)
{
    if (!cc || (!la_out) != (!lb_out))
        return -1;
    if ((cc->inputs && !in_masked) ||
        (cc->ands && !and_masked && !and_packed) ||
        (cc->outputs && !out_masked))
        return -1;

    backend = gc_resolve_backend(backend);
    uint8_t *restrict mask = cc->mask;
    mask[0] = 0;

    if (cc->inputs) {
        if (cc->inputs_direct) {
            memcpy(mask + 2, in_masked, (size_t)cc->inputs);
        } else {
            const uint32_t *in_slot = cc->in_slot;
            for (uint32_t i = 0; i < cc->inputs; i++) {
                uint32_t s = in_slot[i];
                if (s)
                    mask[s] = in_masked[i];
            }
        }
    }

    const gc_subdepth *subs = cc->subs;
    const gc_vec_xor_op *vec_ops = cc->vec_ops;
    const uint32_t *vec_terms = cc->vec_terms;
    const gc_vec_mxor_op *mxor_ops = cc->mxor_ops;
    const gc_xor2_op *xor2 = cc->xor2;
    const gc_xor3_op *xor3 = cc->xor3;
    const gc_xor4_op *xor4 = cc->xor4;
    const gc_xor5_op *xor5 = cc->xor5;
    const gc_xor6_op *xor6 = cc->xor6;
    const gc_xor7_op *xor7 = cc->xor7;
    const gc_xor8_op *xor8 = cc->xor8;
    const uint32_t *xorn = cc->xorn;
    size_t ai = 0;

    for (size_t st = 0; st < cc->n_stages; st++) {
        const gc_stage *sg = &cc->stages[st];
        for (size_t sb = sg->sub_start; sb < sg->sub_end; sb++) {
            const gc_subdepth *sd = &subs[sb];

            run_vec_masks(backend, sd->vec_end - sd->vec_start,
                          vec_ops + sd->vec_start, vec_terms, mask);
            run_mxor_masks(backend, sd->mxor_end - sd->mxor_start,
                           mxor_ops + sd->mxor_start, mask);

            const gc_xor2_op *x2 = xor2 + sd->x2_start;
            size_t n2 = sd->x2_end - sd->x2_start;
            for (size_t j = 0; j < n2; j++)
                mask[x2[j].out] = (uint8_t)(mask[x2[j].a] ^ mask[x2[j].b]);

            const gc_xor3_op *x3 = xor3 + sd->x3_start;
            size_t n3 = sd->x3_end - sd->x3_start;
            for (size_t j = 0; j < n3; j++)
                mask[x3[j].out] = (uint8_t)(mask[x3[j].a] ^ mask[x3[j].b] ^
                                            mask[x3[j].c]);

            const gc_xor4_op *x4 = xor4 + sd->x4_start;
            size_t n4 = sd->x4_end - sd->x4_start;
            for (size_t j = 0; j < n4; j++)
                mask[x4[j].out] = (uint8_t)(mask[x4[j].a] ^ mask[x4[j].b] ^
                                            mask[x4[j].c] ^ mask[x4[j].d]);

            const gc_xor5_op *x5 = xor5 + sd->x5_start;
            size_t n5 = sd->x5_end - sd->x5_start;
            for (size_t j = 0; j < n5; j++)
                mask[x5[j].out] = (uint8_t)(mask[x5[j].a] ^ mask[x5[j].b] ^
                                            mask[x5[j].c] ^ mask[x5[j].d] ^
                                            mask[x5[j].e]);

            const gc_xor6_op *x6 = xor6 + sd->x6_start;
            size_t n6 = sd->x6_end - sd->x6_start;
            for (size_t j = 0; j < n6; j++) {
                const uint32_t *s = x6[j].s;
                mask[x6[j].out] =
                    (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^
                              mask[s[3]] ^ mask[s[4]] ^ mask[s[5]]);
            }

            const gc_xor7_op *x7 = xor7 + sd->x7_start;
            size_t n7 = sd->x7_end - sd->x7_start;
            for (size_t j = 0; j < n7; j++) {
                const uint32_t *s = x7[j].s;
                mask[x7[j].out] =
                    (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^
                              mask[s[3]] ^ mask[s[4]] ^ mask[s[5]] ^
                              mask[s[6]]);
            }

            const gc_xor8_op *x8 = xor8 + sd->x8_start;
            size_t n8 = sd->x8_end - sd->x8_start;
            for (size_t j = 0; j < n8; j++) {
                const uint32_t *s = x8[j].s;
                mask[x8[j].out] =
                    (uint8_t)(mask[s[0]] ^ mask[s[1]] ^ mask[s[2]] ^
                              mask[s[3]] ^ mask[s[4]] ^ mask[s[5]] ^
                              mask[s[6]] ^ mask[s[7]]);
            }

            const uint32_t *xp = xorn + sd->xn_start;
            const uint32_t *xpe = xorn + sd->xn_end;
            while (xp < xpe) {
                uint32_t o = *xp++;
                uint32_t k = *xp++;
                uint8_t macc = 0;
                for (uint32_t u = 0; u < k; u++)
                    macc ^= mask[xp[u]];
                mask[o] = macc;
                xp += k;
            }
        }

        if (sg->and_count) {
            if (la_out)
                record_and_inputs(cc, sg, ai, mask, la_out, lb_out);
            if (and_packed) {
                gc_unpack_bits_at(backend, and_packed, ai, sg->and_count,
                                  mask + sg->and_out_base);
            } else {
                memcpy(mask + sg->and_out_base, and_masked + ai,
                       sg->and_count);
            }
            ai += sg->and_count;
        }
    }

    const uint32_t *out_slot = cc->out_slot;
    for (uint32_t j = 0; j < cc->outputs; j++) {
        uint32_t raw = out_slot[j];
        uint32_t s = raw & GC_SLOT_MASK;
        out_masked[j] = (uint8_t)(mask[s] ^ (raw >> 31));
    }
    return 0;
}

int gc_compiled_eval_masks(gc_compiled *cc, const uint8_t *in_masked,
                           const uint8_t *and_masked, uint8_t *out_masked)
{
    return compiled_eval_masks_impl(GC_AUTO, cc, in_masked, and_masked,
                                    NULL, out_masked, NULL, NULL);
}

int gc_compiled_eval_masks_packed(gc_backend backend, gc_compiled *cc,
                                  const uint8_t *in_masked,
                                  const uint8_t *and_packed,
                                  uint8_t *out_masked)
{
    return compiled_eval_masks_impl(backend, cc, in_masked, NULL,
                                    and_packed, out_masked, NULL, NULL);
}

int gc_compiled_eval_masks_inputs(gc_backend backend, gc_compiled *cc,
                                  const uint8_t *in_masked,
                                  const uint8_t *and_packed,
                                  uint8_t *out_masked, uint8_t *la_out,
                                  uint8_t *lb_out)
{
    if (!la_out || !lb_out)
        return -1;
    return compiled_eval_masks_impl(backend, cc, in_masked, NULL,
                                    and_packed, out_masked, la_out, lb_out);
}
