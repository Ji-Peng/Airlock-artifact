#include "keccak_fixture.h"
typedef struct {
    gc_circuit c;
    size_t capacity;
} builder;
static uint32_t gate(builder *b, gc_op op, uint32_t a, uint32_t c)
{
    if (b->c.count == b->capacity) {
        b->capacity = b->capacity ? 2 * b->capacity : 4096;
        b->c.gates = realloc(b->c.gates, b->capacity * sizeof(gc_gate));
        CHECK(b->c.gates);
    }
    uint32_t o = b->c.wires++;
    b->c.gates[b->c.count++] = (gc_gate){a, c, o, op};
    return o;
}
/* Materialized Boolean DAG is an independent oracle for the compact static
 * walk. */
static gc_circuit netlist(uint32_t final[1600])
{
    builder b = {0};
    b.c.wires = b.c.inputs = 1600;
    uint32_t s[25][64], t[25][64], c[5][64], d[5][64];
    for (unsigned l = 0; l < 25; l++)
        for (unsigned z = 0; z < 64; z++)
            s[l][z] = 64 * l + z;
    for (unsigned r = 0; r < 24; r++) {
        for (unsigned x = 0; x < 5; x++)
            for (unsigned z = 0; z < 64; z++) {
                c[x][z] = s[x][z];
                for (unsigned y = 1; y < 5; y++)
                    c[x][z] = gate(&b, GC_XOR, c[x][z], s[x + 5 * y][z]);
            }
        for (unsigned x = 0; x < 5; x++)
            for (unsigned z = 0; z < 64; z++)
                d[x][z] = gate(&b, GC_XOR, c[(x + 4) % 5][z],
                               c[(x + 1) % 5][(z + 63) % 64]);
        for (unsigned y = 0; y < 5; y++)
            for (unsigned x = 0; x < 5; x++)
                for (unsigned z = 0; z < 64; z++) {
                    unsigned l = x + 5 * y;
                    t[y + 5 * ((2 * x + 3 * y) % 5)]
                     [(z + test_rho[l]) % 64] =
                         gate(&b, GC_XOR, s[l][z], d[x][z]);
                }
        for (unsigned y = 0; y < 5; y++)
            for (unsigned x = 0; x < 5; x++)
                for (unsigned z = 0; z < 64; z++) {
                    uint32_t a =
                        gate(&b, GC_NOT, t[(x + 1) % 5 + 5 * y][z], 0);
                    uint32_t o =
                        gate(&b, GC_AND, a, t[(x + 2) % 5 + 5 * y][z]);
                    s[x + 5 * y][z] = gate(&b, GC_XOR, t[x + 5 * y][z], o);
                }
        for (unsigned z = 0; z < 64; z++)
            if ((test_rc[r] >> z) & 1)
                s[0][z] = gate(&b, GC_NOT, s[0][z], 0);
    }
    memcpy(final, s, sizeof(s));
    CHECK(!gc_circuit_schedule(&b.c));
    CHECK(b.c.ands == 38400);
    return b.c;
}
static void run(size_t instances, gc_backend backend, int generic, int wrk)
{
    size_t n = 1600 * instances, ands = 24 * n;
    gc_block d1 = {1, UINT64_C(0x123456789abcdef)},
             d2 = {3, UINT64_C(0xfedcba987654321)};
    gc_block *zero = allocate(n, sizeof(*zero)),
             *active = allocate(n, sizeof(*active));
    uint8_t *mask = allocate(n, 1);
    test_share *shares = allocate(n, sizeof(*shares));
    uint64_t *plain = allocate(25 * instances, sizeof(*plain));
    for (size_t k = 0; k < instances; k++)
        for (unsigned l = 0; l < 25; l++) {
            plain[25 * k + l] = k ? random64() : 0;
            for (unsigned z = 0; z < 64; z++) {
                size_t j = k * 1600 + 64 * l + z;
                unsigned lam = (unsigned)(random64() & 1);
                shares[j] = share_generate(lam, d1, d2);
                zero[j] = random_block();
                mask[j] = (uint8_t)(((plain[25 * k + l] >> z) & 1) ^ lam);
                active[j] = gc_xor(zero[j], gc_select(d2, mask[j]));
            }
        }
    for (size_t k = 0; k < instances; k++)
        gc_keccak_plain(plain + 25 * k);
    gc_circuit c = {0};
    uint32_t final[1600];
    gc_block *gz = NULL, *ge = NULL;
    uint8_t *gm = NULL;
    if (generic) {
        c = netlist(final);
        gz = allocate(c.wires, sizeof(*gz));
        ge = allocate(c.wires, sizeof(*ge));
        gm = allocate(c.wires, 1);
        memcpy(gz, zero, n * sizeof(*zero));
        memcpy(ge, active, n * sizeof(*active));
        memcpy(gm, mask, n);
    }
    test_material m = material_new(ands);
    keccak_material(instances, shares, m, d1, d2);
    gc_rows rows = rows_new(ands);
    gc_ctx ctx;
    CHECK(!gc_ctx_init(&ctx, (gc_block){41, 43}, d2, ands, backend));
    gc_block *saved_active = NULL;
    uint8_t *saved_mask = NULL;
    gc_wrk_ctx wc;
    gc_wrk_rows wr = {0};
    if (wrk) {
        CHECK(
            !gc_wrk_ctx_init(&wc, (gc_block){41, 43}, ands, 40, backend));
        wr = wrk_rows_new(ands);
        saved_active = allocate(n, sizeof(*saved_active));
        saved_mask = allocate(n, 1);
        memcpy(saved_active, active, n * sizeof(*active));
        memcpy(saved_mask, mask, n);
        CHECK(!gc_keccak_wrk_garble(&wc, d2, instances, m.g, m.macs, wr,
                                    zero));
        size_t failure;
        CHECK(!gc_keccak_wrk_evaluate(&wc, d1, instances, m.e, m.auth, wr,
                                      active, mask, &failure));
        CHECK(failure == SIZE_MAX);
    } else {
        CHECK(!gc_keccak_garble(&ctx, instances, m.g, rows, zero));
        CHECK(
            !gc_keccak_evaluate(&ctx, instances, m.e, rows, active, mask));
    }
    for (size_t k = 0; k < instances; k++)
        for (unsigned l = 0; l < 25; l++)
            for (unsigned z = 0; z < 64; z++) {
                size_t j = k * 1600 + 64 * l + z;
                CHECK((mask[j] ^ shares[j].bit[0] ^ shares[j].bit[1]) ==
                      ((plain[25 * k + l] >> z) & 1));
                CHECK(gc_label_check(zero[j], active[j], mask[j], d2));
            }
    if (generic) {
        gc_rows rr = rows_new(ands);
        CHECK(!gc_circuit_garble(&ctx, &c, m.g, rr, gz));
        CHECK(!memcmp(rows.g0, rr.g0, ands * sizeof(gc_block)));
        CHECK(!memcmp(rows.g1, rr.g1, ands * sizeof(gc_block)));
        CHECK(!memcmp(rows.bit, rr.bit, ands));
        CHECK(!gc_circuit_evaluate(&ctx, &c, m.e, rr, ge, gm));
        for (unsigned j = 0; j < 1600; j++) {
            CHECK(gc_equal(zero[j], gz[final[j]]));
            CHECK(gc_equal(active[j], ge[final[j]]));
            CHECK(mask[j] == gm[final[j]]);
        }
        rows_free(rr);
        gc_circuit_free(&c);
        free(gz);
        free(ge);
        free(gm);
    }
    printf(
        "Keccak %zu instance(s), %s, %s: semantic and label checks "
        "passed\n",
        instances, gc_backend_name(ctx.backend), wrk ? "WRK" : "KRRW");
    if (wrk) {
        /* A final-round always-used T row must stop the static walk. */
        wr.t2[ands - 7].lo ^= 8;
        size_t failure;
        CHECK(gc_keccak_wrk_evaluate(&wc, d1, instances, m.e, m.auth, wr,
                                     saved_active, saved_mask,
                                     &failure) == 1);
        CHECK(failure == ands - 7);
        free(saved_active);
        free(saved_mask);
        gc_wrk_ctx_free(&wc);
        wrk_rows_free(wr);
    }
    gc_ctx_free(&ctx);
    rows_free(rows);
    free(m.storage);
    free(zero);
    free(active);
    free(mask);
    free(shares);
    free(plain);
}
int main(void)
{
    uint64_t zero[25] = {0};
    gc_keccak_plain(zero);
    CHECK(zero[0] == UINT64_C(0xf1258f7940e1dde7));
    CHECK(zero[24] == UINT64_C(0xeaf1ff7b5ceca249));
    run(1, GC_REF, 1, 0);
    if (gc_backend_available(GC_AVX2))
        run(1, GC_AVX2, 0, 0);
    run(17, GC_AUTO, 0, 0);
    for (gc_backend b = GC_REF; b <= GC_NEON; b++)
        if (gc_backend_available(b))
            run(1, b, 0, 1);
    run(17, GC_AUTO, 0, 1);
    return 0;
}
