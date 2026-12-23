#include <limits.h>
#include <stdlib.h>

#include "../internal.h"
int gc_circuit_schedule(gc_circuit *c)
{
    if (!c || (c->count && !c->gates) || c->inputs > c->wires ||
        c->outputs > c->wires || c->count > SIZE_MAX / sizeof(gc_gate))
        return -1;
    size_t *depth = calloc(c->wires ? c->wires : 1, sizeof(size_t)),
           *stage = calloc(c->count ? c->count : 1, sizeof(size_t));
    uint8_t *seen = calloc(c->wires ? c->wires : 1, 1);
    gc_gate *sorted = malloc((c->count ? c->count : 1) * sizeof(gc_gate));
    size_t *offset = NULL, *cursor = NULL;
    int result = -1;
    size_t max = 0, ands = 0;
    if (!depth || !stage || !seen || !sorted)
        goto end;
    memset(seen, 1, c->inputs);
    for (size_t i = 0; i < c->count; i++) {
        gc_gate g = c->gates[i];
        size_t d = 0;
        if (g.out >= c->wires || seen[g.out] || g.op < GC_XOR ||
            g.op > GC_EQW)
            goto end;
        if (g.op <= GC_NOT || g.op == GC_EQW) {
            if (g.a >= c->wires || !seen[g.a])
                goto end;
            d = depth[g.a];
        }
        if (g.op <= GC_AND) {
            if (g.b >= c->wires || !seen[g.b])
                goto end;
            if (depth[g.b] > d)
                d = depth[g.b];
        }
        if (g.op == GC_AND) {
            ++d;
            ++ands;
        }
        if (d > SIZE_MAX / 2 - 1)
            goto end;
        depth[g.out] = d;
        seen[g.out] = 1;
        stage[i] = 2 * d - (g.op == GC_AND);
        if (stage[i] > max)
            max = stage[i];
    }
    for (uint32_t i = c->wires - c->outputs; i < c->wires; i++)
        if (!seen[i])
            goto end;
    offset = calloc(max + 2, sizeof(size_t));
    cursor = calloc(max + 1, sizeof(size_t));
    if (!offset || !cursor)
        goto end;
    for (size_t i = 0; i < c->count; i++)
        ++offset[stage[i] + 1];
    for (size_t i = 0; i <= max; i++)
        offset[i + 1] += offset[i];
    memcpy(cursor, offset, (max + 1) * sizeof(size_t));
    for (size_t i = 0; i < c->count; i++)
        sorted[cursor[stage[i]]++] = c->gates[i];
    free(c->gates);
    free(c->layer);
    c->gates = sorted;
    sorted = NULL;
    c->layer = offset;
    offset = NULL;
    c->layers = max + 1;
    c->ands = ands;
    result = 0;
end:
    free(depth);
    free(stage);
    free(seen);
    free(sorted);
    free(offset);
    free(cursor);
    return result;
}
int gc_bristol_read(FILE *f, gc_circuit *c)
{
    gc_circuit t = {0};
    unsigned long long ng, nw, groups, value, sum = 0;
    if (!f || !c || fscanf(f, "%llu%llu", &ng, &nw) != 2 ||
        nw > UINT32_MAX || ng > SIZE_MAX / sizeof(gc_gate))
        return -1;
    t.count = (size_t)ng;
    t.wires = (uint32_t)nw;
    if (fscanf(f, "%llu", &groups) != 1 || groups > nw)
        goto fail;
    for (unsigned long long i = 0; i < groups; i++) {
        if (fscanf(f, "%llu", &value) != 1 || value > nw - sum)
            goto fail;
        sum += value;
    }
    t.inputs = (uint32_t)sum;
    sum = 0;
    if (fscanf(f, "%llu", &groups) != 1 || groups > nw)
        goto fail;
    for (unsigned long long i = 0; i < groups; i++) {
        if (fscanf(f, "%llu", &value) != 1 || value > nw - sum)
            goto fail;
        sum += value;
    }
    t.outputs = (uint32_t)sum;
    t.gates = calloc(t.count ? t.count : 1, sizeof(gc_gate));
    if (!t.gates)
        goto fail;
    for (size_t i = 0; i < t.count; i++) {
        unsigned ni, no, a, b = 0, o;
        char op[16];
        if (fscanf(f, "%u%u%u", &ni, &no, &a) != 3 || no != 1 ||
            (ni != 1 && ni != 2))
            goto fail;
        if (ni == 2 && fscanf(f, "%u", &b) != 1)
            goto fail;
        if (fscanf(f, "%u%15s", &o, op) != 2)
            goto fail;
        gc_op code;
        if (ni == 2 && !strcmp(op, "XOR"))
            code = GC_XOR;
        else if (ni == 2 && !strcmp(op, "AND"))
            code = GC_AND;
        else if (ni == 1 && !strcmp(op, "INV"))
            code = GC_NOT;
        else if (ni == 1 && !strcmp(op, "EQW"))
            code = GC_EQW;
        else
            goto fail;
        t.gates[i] = (gc_gate){a, b, o, code};
    }
    {
        char extra;
        if (fscanf(f, " %c", &extra) == 1)
            goto fail;
    }
    if (gc_circuit_schedule(&t))
        goto fail;
    *c = t;
    return 0;
fail:
    gc_circuit_free(&t);
    return -1;
}
void gc_circuit_free(gc_circuit *c)
{
    if (c) {
        free(c->gates);
        free(c->layer);
        memset(c, 0, sizeof(*c));
    }
}
static int execute(const gc_ctx *ctx, const gc_circuit *c, gc_material m,
                   gc_rows rows, gc_block *w, uint8_t *mask)
{
    if (!c->layer || ctx->gates < c->ands)
        return -1;
    size_t width = 1;
    for (size_t d = 1; d < c->layers; d += 2)
        if (c->layer[d + 1] - c->layer[d] > width)
            width = c->layer[d + 1] - c->layer[d];
    if (width > SIZE_MAX / (3 * sizeof(gc_block)))
        return -1;
    gc_block *buf = malloc(3 * width * sizeof(gc_block));
    uint8_t *bits = malloc(3 * width);
    if (!buf || !bits) {
        free(buf);
        free(bits);
        return -1;
    }
    gc_block *a = buf, *b = buf + width, *out = buf + 2 * width;
    size_t ai = 0;
    for (size_t d = 0; d < c->layers; d++) {
        size_t start = c->layer[d], n = c->layer[d + 1] - start;
        if (d & 1) {
            for (size_t j = 0; j < n; j++) {
                gc_gate g = c->gates[start + j];
                a[j] = w[g.a];
                b[j] = w[g.b];
                if (mask) {
                    bits[j] = mask[g.a];
                    bits[width + j] = mask[g.b];
                }
            }
            gc_material mm = {m.a + ai, m.b + ai, m.c + ai};
            gc_rows rr = {rows.g0 + ai, rows.g1 + ai, rows.bit + ai};
            if (mask)
                gc_evaluate(ctx, ai, n, a, b, bits, bits + width, mm, rr,
                            out, bits + 2 * width);
            else
                gc_garble(ctx, ai, n, a, b, mm, rr, out);
            for (size_t j = 0; j < n; j++) {
                uint32_t o = c->gates[start + j].out;
                w[o] = out[j];
                if (mask)
                    mask[o] = bits[2 * width + j];
            }
            ai += n;
        } else
            for (size_t j = start; j < start + n; j++) {
                gc_gate g = c->gates[j];
                if (g.op == GC_XOR) {
                    w[g.out] = gc_bxor(w[g.a], w[g.b]);
                    if (mask)
                        mask[g.out] = mask[g.a] ^ mask[g.b];
                } else if (g.op == GC_NOT) {
                    w[g.out] = mask ? w[g.a] : gc_bxor(w[g.a], ctx->delta);
                    if (mask)
                        mask[g.out] = mask[g.a] ^ 1;
                } else if (g.op == GC_EQW) {
                    w[g.out] = w[g.a];
                    if (mask)
                        mask[g.out] = mask[g.a];
                } else {
                    unsigned v = g.op == GC_ONE;
                    w[g.out] =
                        mask ? (gc_block){0, 0} : gc_select(ctx->delta, v);
                    if (mask)
                        mask[g.out] = (uint8_t)v;
                }
            }
    }
    free(buf);
    free(bits);
    return 0;
}
int gc_circuit_garble(const gc_ctx *ctx, const gc_circuit *c,
                      gc_material m, gc_rows rows, gc_block *w)
{
    return execute(ctx, c, m, rows, w, NULL);
}
int gc_circuit_evaluate(const gc_ctx *ctx, const gc_circuit *c,
                        gc_material m, gc_rows rows, gc_block *w,
                        uint8_t *mask)
{
    if (!mask)
        return -1;
    return execute(ctx, c, m, rows, w, mask);
}
