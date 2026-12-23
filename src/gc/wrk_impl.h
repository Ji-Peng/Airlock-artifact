/* Instantiated beside each backend's hash implementation. WRK_HASH
 * returns self a/b then auth a/b, followed by their Delta partners
 * for garbling. The scalar-width tiers share the row and check algebra. */
void WRK_GARBLE(GC_WGARGS)
{
    for (size_t i = 0; i < n; i++) {
        gc_block h[8];
        WRK_HASH(ctx, first + i, a[i], b[i], &delta2, h);
        rows.g0[i] = gc_bxor(gc_bxor(h[0], h[4]), m.b[i]);
        rows.g1[i] = gc_bxor(gc_bxor(h[1], h[5]), gc_bxor(a[i], m.a[i]));
        out[i] = gc_bxor(gc_bxor(h[0], h[1]), m.c[i]);
        gc_block t[3] = {gc_bxor(gc_bxor(h[2], h[6]), macs.a[i]),
                         gc_bxor(gc_bxor(h[3], h[7]), macs.b[i]),
                         gc_bxor(gc_bxor(h[2], h[3]), macs.c[i])};
        gc_block *dst[3] = {rows.t0 + i, rows.t1 + i, rows.t2 + i};
        for (unsigned r = 0; r < 3; r++)
            *dst[r] = (gc_block){t[r].lo & ctx->window.lo,
                                 t[r].hi & ctx->window.hi};
    }
}
size_t WRK_EVALUATE(GC_WEARGS)
{
    for (size_t i = 0; i < n; i++) {
        gc_block h[8];
        WRK_HASH(ctx, first + i, a[i], b[i], NULL, h);
        gc_block v = gc_bxor(gc_bxor(h[2], h[3]),
                             gc_bxor(rows.t2[i], auth.keys.c[i]));
        v = gc_bxor(
            v, gc_bselect(gc_bxor(rows.t0[i], auth.keys.a[i]), la[i]));
        v = gc_bxor(
            v, gc_bselect(gc_bxor(rows.t1[i], auth.keys.b[i]), lb[i]));
        v.lo &= ctx->window.lo;
        v.hi &= ctx->window.hi;
        unsigned u = (unsigned)(v.lo & 1);
        gc_block expect = gc_bselect(delta1, u);
        expect.lo &= ctx->window.lo;
        expect.hi &= ctx->window.hi;
        if ((v.lo ^ expect.lo) | (v.hi ^ expect.hi))
            return first + i;
        gc_block c = gc_bxor(gc_bxor(h[0], h[1]), m.c[i]);
        c = gc_bxor(c, gc_bselect(gc_bxor(m.a[i], rows.g0[i]), la[i]));
        c = gc_bxor(
            c,
            gc_bselect(gc_bxor(gc_bxor(m.b[i], rows.g1[i]), a[i]), lb[i]));
        out[i] = c;
        unsigned r = auth.bits[i];
        lg[i] = (uint8_t)(((la[i] & lb[i]) ^ (la[i] & r) ^
                           (lb[i] & (r >> 1)) ^ (r >> 2) ^ u) &
                          1);
    }
    return SIZE_MAX;
}
#undef WRK_HASH
#undef WRK_GARBLE
#undef WRK_EVALUATE
