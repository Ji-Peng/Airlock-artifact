#include "fixture.h"
static void test_parser(void)
{
    const char *valid =
        "6 9\n2 2 1\n1 2\n2 1 0 1 3 XOR\n2 1 1 2 4 AND\n1 1 3 5 INV\n2 1 "
        "5 4 6 AND\n2 1 6 0 7 XOR\n1 1 7 8 EQW\n";
    gc_circuit c = {0};
    FILE *f = tmpfile();
    CHECK(f);
    fputs(valid, f);
    rewind(f);
    CHECK(!gc_bristol_read(f, &c));
    fclose(f);
    CHECK(c.ands == 2);
    CHECK(c.layers == 5);
    gc_block d1 = {1, 7}, d2 = {3, 11};
    for (unsigned input = 0; input < 8; input++) {
        test_share s[9] = {0};
        uint8_t clear[9] = {0}, masked[9] = {0};
        gc_block zero[9] = {0}, active[9] = {0};
        test_material m = material_new(c.ands);
        gc_rows rows = rows_new(c.ands);
        size_t ai = 0;
        for (unsigned i = 0; i < 3; i++) {
            unsigned lam = (unsigned)(random64() & 1);
            s[i] = share_generate(lam, d1, d2);
            clear[i] = (input >> i) & 1;
            masked[i] = (uint8_t)(clear[i] ^ lam);
            zero[i] = random_block();
            active[i] = gc_xor(zero[i], gc_select(d2, masked[i]));
        }
        for (size_t i = 0; i < c.count; i++) {
            gc_gate g = c.gates[i];
            if (g.op == GC_XOR) {
                s[g.out] = share_xor(s[g.a], s[g.b]);
                clear[g.out] = clear[g.a] ^ clear[g.b];
            } else if (g.op == GC_NOT) {
                s[g.out] = s[g.a];
                clear[g.out] = clear[g.a] ^ 1;
            } else if (g.op == GC_EQW) {
                s[g.out] = s[g.a];
                clear[g.out] = clear[g.a];
            } else {
                unsigned ma = s[g.a].bit[0] ^ s[g.a].bit[1],
                         mb = s[g.b].bit[0] ^ s[g.b].bit[1];
                test_share sig = share_generate(ma & mb, d1, d2);
                s[g.out] =
                    share_generate((unsigned)(random64() & 1), d1, d2);
                clear[g.out] = clear[g.a] & clear[g.b];
                material_put(m, ai++, s[g.a], s[g.b], sig, s[g.out], d2);
            }
        }
        gc_ctx ctx;
        CHECK(!gc_ctx_init(&ctx, (gc_block){29, 31}, d2, c.ands, GC_AUTO));
        CHECK(!gc_circuit_garble(&ctx, &c, m.g, rows, zero));
        CHECK(!gc_circuit_evaluate(&ctx, &c, m.e, rows, active, masked));
        for (unsigned i = 0; i < 9; i++) {
            CHECK((masked[i] ^ s[i].bit[0] ^ s[i].bit[1]) == clear[i]);
            CHECK(gc_label_check(zero[i], active[i], masked[i], d2));
        }
        rows_free(rows);
        free(m.storage);
        gc_ctx_free(&ctx);
    }
    gc_circuit_free(&c);
    const char *bad[] = {"1 2\n1 1\n1 1\n2 1 0 1 1 XOR\n",
                         "1 2\n1 1\n1 1\n1 1 0 0 INV\n",
                         "1 2\n1 1\n1 1\n2 1 0 0 1 NAND\n",
                         "1 2\n1 1\n1 1\n1 1 0 1 INV trailing\n",
                         "-1 4\n",
                         "1 3\n1 1\n1 1\n1 1 0 1 INV\n"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        f = tmpfile();
        CHECK(f);
        fputs(bad[i], f);
        rewind(f);
        CHECK(gc_bristol_read(f, &c) != 0);
        fclose(f);
    }
}
static void random_dag(void)
{
    gc_circuit c = {0};
    c.inputs = 16;
    c.outputs = 16;
    c.count = 1000;
    c.wires = (uint32_t)c.count + c.inputs;
    c.gates = allocate(c.count, sizeof(gc_gate));
    for (size_t i = 0; i < c.count; i++) {
        uint32_t o = c.inputs + (uint32_t)i;
        c.gates[i] = (gc_gate){(uint32_t)(random64() % o),
                               (uint32_t)(random64() % o), o,
                               (gc_op)(random64() % 6)};
    }
    CHECK(!gc_circuit_schedule(&c));
    test_share *s = allocate(c.wires, sizeof(*s));
    uint8_t *plain = allocate(c.wires, 1),
            *input_mask = allocate(c.wires, 1),
            *mask = allocate(c.wires, 1);
    gc_block *initial = allocate(c.wires, sizeof(*initial)),
             *selected = allocate(c.wires, sizeof(*selected)),
             *z = allocate(c.wires, sizeof(*z)),
             *e = allocate(c.wires, sizeof(*e));
    gc_block d1 = {1, UINT64_C(0x0123456789abcdef)},
             d2 = {3, UINT64_C(0xfedcba9876543210)};
    for (unsigned i = 0; i < c.inputs; i++) {
        unsigned lam = (unsigned)(random64() & 1);
        s[i] = share_generate(lam, d1, d2);
        plain[i] = (uint8_t)(random64() & 1);
        input_mask[i] = (uint8_t)(lam ^ plain[i]);
        initial[i] = random_block();
        selected[i] = gc_xor(initial[i], gc_select(d2, input_mask[i]));
    }
    test_material m = material_new(c.ands);
    size_t ai = 0;
    for (size_t i = 0; i < c.count; i++) {
        gc_gate g = c.gates[i];
        if (g.op == GC_XOR) {
            s[g.out] = share_xor(s[g.a], s[g.b]);
            plain[g.out] = plain[g.a] ^ plain[g.b];
        } else if (g.op == GC_NOT) {
            s[g.out] = s[g.a];
            plain[g.out] = plain[g.a] ^ 1;
        } else if (g.op == GC_EQW) {
            s[g.out] = s[g.a];
            plain[g.out] = plain[g.a];
        } else if (g.op == GC_ZERO || g.op == GC_ONE) {
            memset(s + g.out, 0, sizeof(*s));
            plain[g.out] = g.op == GC_ONE;
        } else {
            unsigned ma = s[g.a].bit[0] ^ s[g.a].bit[1],
                     mb = s[g.b].bit[0] ^ s[g.b].bit[1];
            test_share sig = share_generate(ma & mb, d1, d2);
            s[g.out] = share_generate((unsigned)(random64() & 1), d1, d2);
            plain[g.out] = plain[g.a] & plain[g.b];
            material_put(m, ai++, s[g.a], s[g.b], sig, s[g.out], d2);
        }
    }
    gc_rows rows = rows_new(c.ands);
    for (gc_backend b = GC_REF; b <= GC_NEON; b++)
        if (gc_backend_available(b)) {
            gc_ctx ctx;
            CHECK(!gc_ctx_init(&ctx, (gc_block){7, 11}, d2, c.ands, b));
            memcpy(z, initial, c.wires * sizeof(*z));
            memcpy(e, selected, c.wires * sizeof(*e));
            memcpy(mask, input_mask, c.wires);
            CHECK(!gc_circuit_garble(&ctx, &c, m.g, rows, z));
            CHECK(!gc_circuit_evaluate(&ctx, &c, m.e, rows, e, mask));
            for (unsigned i = 0; i < c.wires; i++) {
                CHECK((mask[i] ^ s[i].bit[0] ^ s[i].bit[1]) == plain[i]);
                CHECK(gc_label_check(z[i], e[i], mask[i], d2));
            }
            gc_ctx_free(&ctx);
        }
    rows_free(rows);
    free(m.storage);
    free(s);
    free(plain);
    free(input_mask);
    free(mask);
    free(initial);
    free(selected);
    free(z);
    free(e);
    gc_circuit_free(&c);
}
static void check_compiled_matches(const gc_circuit *c, gc_block seed,
                                   gc_block d1, gc_block d2)
{
    gc_compiled *cc = gc_circuit_compile(c);
    CHECK(cc != NULL);
    CHECK(gc_compiled_memory(cc) > 0);
    CHECK(gc_compiled_slots(cc) >= 2);

    test_share *s = allocate(c->wires, sizeof(*s));
    uint8_t *plain = allocate(c->wires, 1);
    uint8_t *input_mask = allocate(c->wires, 1);
    uint8_t *mask_ref = allocate(c->wires, 1);
    uint8_t *mask_out = allocate(c->outputs, 1);
    gc_block *initial = allocate(c->wires, sizeof(*initial));
    gc_block *selected = allocate(c->wires, sizeof(*selected));
    gc_block *z_ref = allocate(c->wires, sizeof(*z_ref));
    gc_block *e_ref = allocate(c->wires, sizeof(*e_ref));
    gc_block *z_out = allocate(c->outputs, sizeof(*z_out));
    gc_block *e_out = allocate(c->outputs, sizeof(*e_out));

    for (uint32_t i = 0; i < c->inputs; i++) {
        unsigned lam = (unsigned)(random64() & 1);
        s[i] = share_generate(lam, d1, d2);
        plain[i] = (uint8_t)(random64() & 1);
        input_mask[i] = (uint8_t)(lam ^ plain[i]);
        initial[i] = random_block();
        selected[i] = gc_xor(initial[i], gc_select(d2, input_mask[i]));
    }
    test_material m = material_new(c->ands);
    size_t ai = 0;
    for (size_t i = 0; i < c->count; i++) {
        gc_gate g = c->gates[i];
        if (g.op == GC_XOR) {
            s[g.out] = share_xor(s[g.a], s[g.b]);
            plain[g.out] = (uint8_t)(plain[g.a] ^ plain[g.b]);
        } else if (g.op == GC_NOT) {
            s[g.out] = s[g.a];
            plain[g.out] = (uint8_t)(plain[g.a] ^ 1);
        } else if (g.op == GC_EQW) {
            s[g.out] = s[g.a];
            plain[g.out] = plain[g.a];
        } else if (g.op == GC_ZERO || g.op == GC_ONE) {
            memset(s + g.out, 0, sizeof(*s));
            plain[g.out] = (uint8_t)(g.op == GC_ONE);
        } else {
            unsigned ma = s[g.a].bit[0] ^ s[g.a].bit[1];
            unsigned mb = s[g.b].bit[0] ^ s[g.b].bit[1];
            test_share sig = share_generate(ma & mb, d1, d2);
            s[g.out] = share_generate((unsigned)(random64() & 1), d1, d2);
            plain[g.out] = (uint8_t)(plain[g.a] & plain[g.b]);
            material_put(m, ai++, s[g.a], s[g.b], sig, s[g.out], d2);
        }
    }
    CHECK(ai == c->ands);

    gc_rows rows_ref = rows_new(c->ands);
    gc_rows rows_cmp = rows_new(c->ands);
    uint32_t out_base = c->wires - c->outputs;

    for (gc_backend b = GC_REF; b <= GC_NEON; b++) {
        if (!gc_backend_available(b))
            continue;
        gc_ctx ctx;
        CHECK(!gc_ctx_init(&ctx, seed, d2, c->ands, b));

        memcpy(z_ref, initial, (c->wires ? c->wires : 1) * sizeof(*z_ref));
        memcpy(e_ref, selected,
               (c->wires ? c->wires : 1) * sizeof(*e_ref));
        memcpy(mask_ref, input_mask, c->wires ? c->wires : 1);
        CHECK(!gc_circuit_garble(&ctx, c, m.g, rows_ref, z_ref));
        CHECK(
            !gc_circuit_evaluate(&ctx, c, m.e, rows_ref, e_ref, mask_ref));

        uint8_t *and_rec = allocate(c->ands ? c->ands : 1, 1);
        uint8_t *and_packed = allocate(c->ands ? (c->ands + 7) / 8 : 1, 1);
        uint8_t *and_unpack = allocate(c->ands ? c->ands : 1, 1);
        uint8_t *mask_prop = allocate(c->outputs ? c->outputs : 1, 1);
        uint8_t *mask_prop_pk = allocate(c->outputs ? c->outputs : 1, 1);
        gc_block *e_out_pk =
            allocate(c->outputs ? c->outputs : 1, sizeof(*e_out_pk));
        uint8_t *mask_out_pk = allocate(c->outputs ? c->outputs : 1, 1);
        CHECK(
            !gc_compiled_garble(&ctx, cc, m.g, rows_cmp, initial, z_out));
        CHECK(!gc_compiled_evaluate_record(&ctx, cc, m.e, rows_cmp,
                                           selected, input_mask, e_out,
                                           mask_out, and_rec));
        CHECK(!gc_compiled_evaluate_packed(&ctx, cc, m.e, rows_cmp,
                                           selected, input_mask, e_out_pk,
                                           mask_out_pk, and_packed));
        gc_unpack_bits_at(b, and_packed, 0, c->ands, and_unpack);
        for (size_t i = 0; i < c->ands; i++) {
            CHECK(and_unpack[i] == and_rec[i]);
        }
        CHECK(!gc_compiled_eval_masks(cc, input_mask, and_rec, mask_prop));
        CHECK(!gc_compiled_eval_masks_packed(b, cc, input_mask, and_packed,
                                             mask_prop_pk));
        for (uint32_t j = 0; j < c->outputs; j++) {
            CHECK(gc_equal(e_out_pk[j], e_out[j]));
            CHECK(mask_out_pk[j] == mask_out[j]);
            CHECK(mask_prop[j] == mask_out[j]);
            CHECK(mask_prop_pk[j] == mask_out[j]);
        }
        free(mask_out_pk);
        free(e_out_pk);
        free(mask_prop_pk);
        free(and_unpack);
        free(and_packed);
        /* Check recorded AND masked bits match reference AND outputs. */
        size_t chk_ai = 0;
        for (size_t gi = 0; gi < c->count; gi++) {
            if (c->gates[gi].op == GC_AND) {
                CHECK(and_rec[chk_ai] == mask_ref[c->gates[gi].out]);
                chk_ai++;
            }
        }
        CHECK(chk_ai == c->ands);
        free(mask_prop);
        free(and_rec);

        for (size_t k = 0; k < c->ands; k++) {
            CHECK(gc_equal(rows_ref.g0[k], rows_cmp.g0[k]));
            CHECK(gc_equal(rows_ref.g1[k], rows_cmp.g1[k]));
            CHECK(rows_ref.bit[k] == rows_cmp.bit[k]);
        }
        for (uint32_t j = 0; j < c->outputs; j++) {
            uint32_t w = out_base + j;
            CHECK(gc_equal(z_ref[w], z_out[j]));
            CHECK(gc_equal(e_ref[w], e_out[j]));
            CHECK(mask_ref[w] == mask_out[j]);
            CHECK((mask_out[j] ^ s[w].bit[0] ^ s[w].bit[1]) == plain[w]);
            CHECK(gc_label_check(z_out[j], e_out[j], mask_out[j], d2));
        }

        /* Also verify in-place aliasing when inputs == outputs. */
        if (c->inputs == c->outputs && c->inputs > 0) {
            gc_block *alias_z = allocate(c->inputs, sizeof(*alias_z));
            gc_block *alias_e = allocate(c->inputs, sizeof(*alias_e));
            uint8_t *alias_m = allocate(c->inputs, 1);
            memcpy(alias_z, initial, c->inputs * sizeof(*alias_z));
            memcpy(alias_e, selected, c->inputs * sizeof(*alias_e));
            memcpy(alias_m, input_mask, c->inputs);
            CHECK(!gc_compiled_garble(&ctx, cc, m.g, rows_cmp, alias_z,
                                      alias_z));
            CHECK(!gc_compiled_evaluate(&ctx, cc, m.e, rows_cmp, alias_e,
                                        alias_m, alias_e, alias_m));
            for (uint32_t j = 0; j < c->outputs; j++) {
                CHECK(gc_equal(alias_z[j], z_out[j]));
                CHECK(gc_equal(alias_e[j], e_out[j]));
                CHECK(alias_m[j] == mask_out[j]);
            }
            free(alias_m);
            free(alias_e);
            free(alias_z);
        }

        gc_ctx_free(&ctx);
    }

    rows_free(rows_cmp);
    rows_free(rows_ref);
    free(m.storage);
    free(e_out);
    free(z_out);
    free(e_ref);
    free(z_ref);
    free(selected);
    free(initial);
    free(mask_out);
    free(mask_ref);
    free(input_mask);
    free(plain);
    free(s);
    gc_compiled_free(cc);
}
static void test_compiled_dags(void)
{
    gc_block d1 = {1, UINT64_C(0x1122334455667788)};
    gc_block d2 = {3, UINT64_C(0x8877665544332211)};
    gc_block seed = {41, 43};

    /* 1. Random DAGs of several shapes including wide AND layers > 1024.
     */
    const struct {
        uint32_t inputs, outputs;
        size_t count;
    } shapes[] = {
        {16, 16, 1000},
        {64, 32, 4000},
        {32, 64, 2500},
    };
    for (size_t s = 0; s < sizeof(shapes) / sizeof(*shapes); s++) {
        gc_circuit c = {0};
        c.inputs = shapes[s].inputs;
        c.outputs = shapes[s].outputs;
        c.count = shapes[s].count;
        c.wires = c.inputs + (uint32_t)c.count;
        c.gates = allocate(c.count, sizeof(gc_gate));
        for (size_t i = 0; i < c.count; i++) {
            uint32_t o = c.inputs + (uint32_t)i;
            c.gates[i] = (gc_gate){(uint32_t)(random64() % o),
                                   (uint32_t)(random64() % o), o,
                                   (gc_op)(random64() % 6)};
        }
        CHECK(!gc_circuit_schedule(&c));
        check_compiled_matches(&c, seed, d1, d2);
        gc_circuit_free(&c);
    }

    /* 2. Wide AND layer (> 2048 independent ANDs) with mixed NOT/XOR. */
    {
        gc_circuit c = {0};
        c.inputs = 128;
        c.outputs = 128;
        size_t n_and = 2500;
        c.count = 128 + n_and + n_and + 128;
        c.wires = c.inputs + (uint32_t)c.count;
        c.gates = allocate(c.count, sizeof(gc_gate));
        size_t g = 0;
        for (uint32_t i = 0; i < 128; i++) {
            c.gates[g++] = (gc_gate){i, 0, c.inputs + i, GC_NOT};
        }
        for (size_t i = 0; i < n_and; i++) {
            uint32_t a = (uint32_t)(random64() % (c.inputs + 128));
            uint32_t b = (uint32_t)(random64() % (c.inputs + 128));
            c.gates[g++] =
                (gc_gate){a, b, c.inputs + 128 + (uint32_t)i, GC_AND};
        }
        for (size_t i = 0; i < n_and; i++) {
            uint32_t a = c.inputs + 128 + (uint32_t)i;
            uint32_t b = (uint32_t)(random64() % (c.inputs + 128));
            c.gates[g++] = (gc_gate){
                a, b, c.inputs + 128 + (uint32_t)n_and + (uint32_t)i,
                GC_XOR};
        }
        for (uint32_t i = 0; i < 128; i++) {
            uint32_t src =
                c.inputs + 128 + (uint32_t)n_and + (uint32_t)(i * 19);
            c.gates[g++] =
                (gc_gate){src, 0, c.wires - c.outputs + i, GC_EQW};
        }
        CHECK(g == c.count);
        CHECK(!gc_circuit_schedule(&c));
        check_compiled_matches(&c, seed, d1, d2);
        gc_circuit_free(&c);
    }

    /* 3. Zero-gate passthrough circuit (inputs == outputs == wires). */
    {
        gc_circuit c = {0};
        c.inputs = 16;
        c.outputs = 16;
        c.wires = 16;
        c.count = 0;
        CHECK(!gc_circuit_schedule(&c));
        check_compiled_matches(&c, seed, d1, d2);
        gc_circuit_free(&c);
    }

    /* 4. Overlapping inputs/outputs and linear-only (0 ANDs) + constants.
     */
    {
        gc_circuit c = {0};
        c.inputs = 12;
        c.outputs = 12;
        c.count = 6;
        c.wires = 18;
        c.gates = allocate(c.count, sizeof(gc_gate));
        c.gates[0] = (gc_gate){0, 0, 12, GC_ZERO};
        c.gates[1] = (gc_gate){0, 0, 13, GC_ONE};
        c.gates[2] = (gc_gate){0, 1, 14, GC_XOR};
        c.gates[3] = (gc_gate){14, 0, 15, GC_NOT};
        c.gates[4] = (gc_gate){15, 13, 16, GC_XOR};
        c.gates[5] = (gc_gate){16, 16, 17, GC_XOR};
        CHECK(!gc_circuit_schedule(&c));
        check_compiled_matches(&c, seed, d1, d2);
        gc_circuit_free(&c);
    }

    /* 5. Dead AND outputs and constant AND inputs. */
    {
        gc_circuit c = {0};
        c.inputs = 8;
        c.outputs = 4;
        c.count = 8;
        c.wires = 16;
        c.gates = allocate(c.count, sizeof(gc_gate));
        c.gates[0] = (gc_gate){0, 0, 8, GC_ZERO};
        c.gates[1] = (gc_gate){0, 0, 9, GC_ONE};
        c.gates[2] = (gc_gate){8, 0, 10, GC_AND};
        c.gates[3] = (gc_gate){9, 1, 11, GC_AND};
        c.gates[4] = (gc_gate){2, 3, 12, GC_AND};
        c.gates[5] = (gc_gate){11, 0, 13, GC_NOT};
        c.gates[6] = (gc_gate){12, 13, 14, GC_XOR};
        c.gates[7] = (gc_gate){9, 0, 15, GC_EQW};
        CHECK(!gc_circuit_schedule(&c));
        check_compiled_matches(&c, seed, d1, d2);
        gc_circuit_free(&c);
    }

    /* 6. Structured vector XOR runs (arities 2..10, varied lengths),
     * masked XOR runs (nb 2..4, full and partial masks, varied lengths),
     * and scattered/flipped AND gathers. */
    {
        size_t cap = 16384;
        gc_circuit c = {0};
        c.inputs = 768;
        c.gates = allocate(cap, sizeof(gc_gate));
        uint32_t next_w = c.inputs;
        size_t g = 0;

        /* Vector XOR runs for arities 2..10 with lengths 5, 17, 33. */
        const uint32_t v_lens[] = {5, 17, 33};
        uint32_t vec_outs[64];
        size_t n_vout = 0;
        for (uint32_t ar = 2; ar <= 10; ar++) {
            uint32_t len = v_lens[ar % 3];
            uint32_t acc_base = 0;
            for (uint32_t t = 1; t < ar; t++) {
                uint32_t src_b = t * 64;
                uint32_t out_b = next_w;
                next_w += len;
                for (uint32_t i = 0; i < len; i++)
                    c.gates[g++] = (gc_gate){acc_base + i, src_b + i,
                                             out_b + i, GC_XOR};
                acc_base = out_b;
            }
            vec_outs[n_vout++] = acc_base;
        }

        /* Masked XOR runs (nb = 2, 3, 4; partial and full01; len 9..64).
         */
        const uint32_t m_lens[] = {9, 15, 19, 33, 64};
        uint32_t mx_outs[16];
        size_t n_mout = 0;
        for (size_t k = 0; k < sizeof(m_lens) / sizeof(*m_lens); k++) {
            uint32_t len = m_lens[k];
            uint32_t out_b = next_w;
            next_w += len;
            for (uint32_t i = 0; i < len; i++) {
                uint32_t cur = i;
                /* Stream 1: full on even k, partial on odd k. */
                if ((k & 1) == 0 || (i % 5) != 0) {
                    uint32_t t = next_w++;
                    c.gates[g++] = (gc_gate){cur, 64 + i, t, GC_XOR};
                    cur = t;
                }
                /* Stream 2: alternating bits. */
                if ((i & 1) == 0) {
                    uint32_t t = next_w++;
                    c.gates[g++] = (gc_gate){cur, 128 + i, t, GC_XOR};
                    cur = t;
                }
                /* Stream 3: every 3rd bit when k >= 2. */
                if (k >= 2 && (i % 3) == 1) {
                    uint32_t t = next_w++;
                    c.gates[g++] = (gc_gate){cur, 192 + i, t, GC_XOR};
                    cur = t;
                }
                c.gates[g++] = (gc_gate){cur, 0, out_b + i, GC_EQW};
            }
            mx_outs[n_mout++] = out_b;
        }

        /* Feed every vector and masked-XOR output wire into AND gates
         * (with mixed contiguous, flipped, and scattered gathers) so none
         * are dead-code eliminated. */
        uint32_t not_base = next_w;
        next_w += 64;
        for (uint32_t i = 0; i < 64; i++)
            c.gates[g++] = (gc_gate){mx_outs[n_mout - 1] + i, 0,
                                     not_base + i, GC_NOT};

        uint32_t and_base = next_w;
        size_t n_and = 0;
        for (size_t k = 0; k < n_vout; k++) {
            uint32_t len = v_lens[(k + 2) % 3];
            for (uint32_t i = 0; i < len; i++) {
                uint32_t a = vec_outs[k] + i;
                uint32_t b = not_base + (i & 63);
                c.gates[g++] =
                    (gc_gate){a, b, and_base + (uint32_t)n_and, GC_AND};
                n_and++;
            }
        }
        for (size_t k = 0; k < n_mout; k++) {
            uint32_t len = m_lens[k];
            for (uint32_t i = 0; i < len; i++) {
                uint32_t a = mx_outs[k] + i;
                uint32_t b = (k & 1) ? (not_base + (i & 63)) : (i & 63);
                c.gates[g++] =
                    (gc_gate){a, b, and_base + (uint32_t)n_and, GC_AND};
                n_and++;
            }
        }
        next_w += (uint32_t)n_and;

        CHECK(g <= cap);
        c.count = g;
        c.wires = next_w;
        c.outputs = (uint32_t)n_and;
        CHECK(!gc_circuit_schedule(&c));
        check_compiled_matches(&c, seed, d1, d2);
        gc_circuit_free(&c);
    }
}
static void test_bit_and_ctr_helpers(void)
{
    const size_t lens[] = {0,   1,   2,   7,   8,   9,   15,  16,
                           17,  31,  32,  33,  63,  64,  65,  127,
                           128, 129, 255, 256, 257, 513, 1025};
    uint8_t bits[1040];
    uint8_t ref_packed[160];
    uint8_t got_packed[160];
    uint8_t got_bits[1040];
    for (size_t i = 0; i < sizeof(bits); i++)
        bits[i] = (uint8_t)(random64() & 1);

    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t n = lens[li];
        for (size_t off = 0; off < 16; off++) {
            size_t total_bytes = (off + n + 7) / 8 + 4;
            memset(ref_packed, 0xA5, total_bytes);
            gc_pack_bits_at(GC_REF, bits, n, ref_packed, off);
            for (gc_backend b = GC_REF; b <= GC_NEON; b++) {
                if (!gc_backend_available(b))
                    continue;
                memset(got_packed, 0xA5, total_bytes);
                gc_pack_bits_at(b, bits, n, got_packed, off);
                CHECK(memcmp(ref_packed, got_packed, total_bytes) == 0);

                memset(got_bits, 0x77, n + 4);
                gc_unpack_bits_at(b, got_packed, off, n, got_bits);
                for (size_t i = 0; i < n; i++)
                    CHECK(got_bits[i] == bits[i]);
                for (size_t i = 0; i < 4; i++)
                    CHECK(got_bits[n + i] == 0x77);
            }
        }
    }

    /* Multi-stage sequential packing across arbitrary unaligned offsets.
     */
    size_t stage_lens[] = {5, 11, 64, 1, 37, 130, 63, 7, 256, 13};
    size_t total = 0;
    for (size_t s = 0; s < sizeof(stage_lens) / sizeof(stage_lens[0]); s++)
        total += stage_lens[s];
    memset(ref_packed, 0, sizeof(ref_packed));
    gc_pack_bits_at(GC_REF, bits, total, ref_packed, 0);
    for (gc_backend b = GC_REF; b <= GC_NEON; b++) {
        if (!gc_backend_available(b))
            continue;
        memset(got_packed, 0xFF, sizeof(got_packed));
        size_t pos = 0;
        for (size_t s = 0; s < sizeof(stage_lens) / sizeof(stage_lens[0]);
             s++) {
            gc_pack_bits_at(b, bits + pos, stage_lens[s], got_packed, pos);
            pos += stage_lens[s];
        }
        CHECK(memcmp(ref_packed, got_packed, (total + 7) / 8) == 0);
    }

    /* Test gc_select_labels and gc_select_labels_bytes across all
     * backends. */
    gc_block zero[140], out_ref[140], out_got[140];
    uint8_t bytes_ref[140 * 16 + 4], bytes_got[140 * 16 + 4];
    gc_block delta = {UINT64_C(0x1122334455667789),
                      UINT64_C(0x99aabbccddeeff01)};
    for (size_t i = 0; i < 140; i++)
        zero[i] = random_block();
    const size_t slens[] = {0, 1, 2, 3, 4, 5, 63, 64, 65, 131, 140};
    for (size_t li = 0; li < sizeof(slens) / sizeof(slens[0]); li++) {
        size_t n = slens[li];
        gc_select_labels(GC_REF, n, zero, bits, delta, out_ref);
        gc_select_labels_bytes(GC_REF, n, zero, bits, delta,
                               bytes_ref + 1);
        for (gc_backend b = GC_REF; b <= GC_NEON; b++) {
            if (!gc_backend_available(b))
                continue;
            gc_select_labels(b, n, zero, bits, delta, out_got);
            for (size_t i = 0; i < n; i++)
                CHECK(gc_equal(out_ref[i], out_got[i]));
            memset(bytes_got, 0x5A, sizeof(bytes_got));
            gc_select_labels_bytes(b, n, zero, bits, delta, bytes_got + 1);
            CHECK(memcmp(bytes_ref + 1, bytes_got + 1, n * 16) == 0);
            CHECK(bytes_got[0] == 0x5A && bytes_got[1 + n * 16] == 0x5A);
        }
    }

    /* Test gc_aes_ctr_xor against gc_aes_encrypt reference oracle,
     * including counter wraparound on nonce.lo. */
    uint8_t src[1025], dst[1025], exp[1025];
    for (size_t i = 0; i < sizeof(src); i++)
        src[i] = (uint8_t)(random64() & 0xFF);
    gc_block key = random_block();
    gc_block nonces[2] = {random_block(),
                          {UINT64_MAX - 2, UINT64_C(0x0123456789abcdef)}};
    gc_block rk[11];
    gc_aes_expand(key, rk);
    for (unsigned ni = 0; ni < 2; ni++) {
        gc_block nonce = nonces[ni];
        for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            size_t len = lens[li];
            gc_aes_ctr_xor(key, nonce, dst, src, len);
            uint64_t ctr = 0;
            size_t off = 0;
            while (off < len) {
                gc_block blk = gc_aes_encrypt(
                    (gc_block){nonce.lo + ctr, nonce.hi}, rk);
                uint8_t ks[16];
                for (unsigned j = 0; j < 8; j++) {
                    ks[j] = (uint8_t)((blk.lo >> (8 * j)) & 0xFFU);
                    ks[8 + j] = (uint8_t)((blk.hi >> (8 * j)) & 0xFFU);
                }
                size_t take = (len - off < 16) ? (len - off) : 16;
                for (size_t j = 0; j < take; j++)
                    exp[off + j] = (uint8_t)(src[off + j] ^ ks[j]);
                off += take;
                ctr++;
            }
            CHECK(memcmp(dst, exp, len) == 0);
        }
    }
}

int main(void)
{
    test_parser();
    random_dag();
    test_compiled_dags();
    test_bit_and_ctr_helpers();
    puts(
        "Bristol validation, AND layers, compiled circuits and exhaustive "
        "semantics passed");
    return 0;
}
