/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Machine-readable circuit layout JSON parser and online circuit bundle
 * loader.
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "online.h"

typedef struct {
    const char *buf;
    size_t len;
    size_t pos;
} json_cursor_t;

static void skip_ws(json_cursor_t *c)
{
    while (c->pos < c->len && isspace((unsigned char)c->buf[c->pos])) {
        c->pos++;
    }
}

static int expect_char(json_cursor_t *c, char ch)
{
    skip_ws(c);
    if (c->pos >= c->len || c->buf[c->pos] != ch) {
        return -1;
    }
    c->pos++;
    return 0;
}

static int parse_string(json_cursor_t *c, char *out, size_t cap)
{
    size_t n = 0U;
    if (expect_char(c, '"') != 0) {
        return -1;
    }
    while (c->pos < c->len) {
        char ch = c->buf[c->pos++];
        if (ch == '"') {
            if (out != NULL && cap > 0U) {
                out[n < cap ? n : cap - 1U] = '\0';
            }
            return 0;
        }
        if (ch == '\\') {
            if (c->pos >= c->len) {
                return -1;
            }
            ch = c->buf[c->pos++];
        }
        if (out != NULL && cap > 0U && n + 1U < cap) {
            out[n++] = ch;
        }
    }
    return -1;
}

static int parse_u64(json_cursor_t *c, uint64_t *out)
{
    uint64_t val = 0ULL;
    size_t start;
    skip_ws(c);
    start = c->pos;
    while (c->pos < c->len && isdigit((unsigned char)c->buf[c->pos])) {
        uint64_t d = (uint64_t)(c->buf[c->pos] - '0');
        if (val > (UINT64_MAX - d) / 10ULL) {
            return -1;
        }
        val = val * 10ULL + d;
        c->pos++;
    }
    if (c->pos == start) {
        return -1;
    }
    if (out != NULL) {
        *out = val;
    }
    return 0;
}

static int skip_value(json_cursor_t *c);

static int skip_object(json_cursor_t *c)
{
    if (expect_char(c, '{') != 0) {
        return -1;
    }
    skip_ws(c);
    if (c->pos < c->len && c->buf[c->pos] == '}') {
        c->pos++;
        return 0;
    }
    for (;;) {
        if (parse_string(c, NULL, 0U) != 0 || expect_char(c, ':') != 0 ||
            skip_value(c) != 0) {
            return -1;
        }
        skip_ws(c);
        if (c->pos < c->len && c->buf[c->pos] == ',') {
            c->pos++;
            continue;
        }
        return expect_char(c, '}');
    }
}

static int skip_array(json_cursor_t *c)
{
    if (expect_char(c, '[') != 0) {
        return -1;
    }
    skip_ws(c);
    if (c->pos < c->len && c->buf[c->pos] == ']') {
        c->pos++;
        return 0;
    }
    for (;;) {
        if (skip_value(c) != 0) {
            return -1;
        }
        skip_ws(c);
        if (c->pos < c->len && c->buf[c->pos] == ',') {
            c->pos++;
            continue;
        }
        return expect_char(c, ']');
    }
}

static int skip_value(json_cursor_t *c)
{
    skip_ws(c);
    if (c->pos >= c->len) {
        return -1;
    }
    char ch = c->buf[c->pos];
    if (ch == '"') {
        return parse_string(c, NULL, 0U);
    }
    if (ch == '{') {
        return skip_object(c);
    }
    if (ch == '[') {
        return skip_array(c);
    }
    if (ch == '-' || isdigit((unsigned char)ch)) {
        if (ch == '-') {
            c->pos++;
        }
        while (c->pos < c->len &&
               (isdigit((unsigned char)c->buf[c->pos]) ||
                c->buf[c->pos] == '.' || c->buf[c->pos] == 'e' ||
                c->buf[c->pos] == 'E' || c->buf[c->pos] == '+' ||
                c->buf[c->pos] == '-')) {
            c->pos++;
        }
        return 0;
    }
    if (c->len - c->pos >= 4U &&
        memcmp(c->buf + c->pos, "true", 4U) == 0) {
        c->pos += 4U;
        return 0;
    }
    if (c->len - c->pos >= 5U &&
        memcmp(c->buf + c->pos, "false", 5U) == 0) {
        c->pos += 5U;
        return 0;
    }
    if (c->len - c->pos >= 4U &&
        memcmp(c->buf + c->pos, "null", 4U) == 0) {
        c->pos += 4U;
        return 0;
    }
    return -1;
}

static tdec_wire_class_t parse_wire_class(const char *s)
{
    if (strcmp(s, "const") == 0) {
        return TDEC_WCLS_CONST;
    }
    if (strcmp(s, "public_const") == 0) {
        return TDEC_WCLS_PUBLIC_CONST;
    }
    if (strcmp(s, "public_online") == 0) {
        return TDEC_WCLS_PUBLIC_ONLINE;
    }
    if (strcmp(s, "party0") == 0) {
        return TDEC_WCLS_PARTY0;
    }
    if (strcmp(s, "party1") == 0) {
        return TDEC_WCLS_PARTY1;
    }
    if (strcmp(s, "secret") == 0) {
        return TDEC_WCLS_SECRET;
    }
    if (strcmp(s, "cross") == 0) {
        return TDEC_WCLS_CROSS;
    }
    if (strcmp(s, "public_output") == 0) {
        return TDEC_WCLS_PUBLIC_OUTPUT;
    }
    if (strcmp(s, "bound") == 0) {
        return TDEC_WCLS_BOUND;
    }
    if (strcmp(s, "auth_share") == 0) {
        return TDEC_WCLS_AUTH_SHARE;
    }
    return TDEC_WCLS_UNKNOWN;
}

static int parse_group_object(json_cursor_t *c, tdec_wire_group_t *grp)
{
    memset(grp, 0, sizeof(*grp));
    if (expect_char(c, '{') != 0) {
        return -1;
    }
    skip_ws(c);
    if (c->pos < c->len && c->buf[c->pos] == '}') {
        c->pos++;
        return 0;
    }
    for (;;) {
        char key[32];
        if (parse_string(c, key, sizeof(key)) != 0 ||
            expect_char(c, ':') != 0) {
            return -1;
        }
        if (strcmp(key, "name") == 0) {
            if (parse_string(c, grp->name, sizeof(grp->name)) != 0) {
                return -1;
            }
        } else if (strcmp(key, "start") == 0) {
            uint64_t v = 0ULL;
            if (parse_u64(c, &v) != 0 || v > UINT32_MAX) {
                return -1;
            }
            grp->start = (uint32_t)v;
        } else if (strcmp(key, "length") == 0) {
            uint64_t v = 0ULL;
            if (parse_u64(c, &v) != 0 || v > UINT32_MAX) {
                return -1;
            }
            grp->length = (uint32_t)v;
        } else if (strcmp(key, "wire_start") == 0) {
            uint64_t v = 0ULL;
            if (parse_u64(c, &v) != 0 || v > UINT32_MAX) {
                return -1;
            }
            grp->wire_start = (uint32_t)v;
        } else if (strcmp(key, "class") == 0) {
            char cls[32];
            if (parse_string(c, cls, sizeof(cls)) != 0) {
                return -1;
            }
            grp->wire_class = parse_wire_class(cls);
        } else {
            if (skip_value(c) != 0) {
                return -1;
            }
        }
        skip_ws(c);
        if (c->pos < c->len && c->buf[c->pos] == ',') {
            c->pos++;
            continue;
        }
        return expect_char(c, '}');
    }
}

static int parse_group_array(json_cursor_t *c, tdec_wire_group_t *dst,
                             size_t *count_out)
{
    size_t n = 0U;
    if (expect_char(c, '[') != 0) {
        return -1;
    }
    skip_ws(c);
    if (c->pos < c->len && c->buf[c->pos] == ']') {
        c->pos++;
        *count_out = 0U;
        return 0;
    }
    for (;;) {
        if (n >= TDEC_ONLINE_MAX_GROUPS) {
            return -1;
        }
        if (parse_group_object(c, &dst[n]) != 0) {
            return -1;
        }
        n++;
        skip_ws(c);
        if (c->pos < c->len && c->buf[c->pos] == ',') {
            c->pos++;
            continue;
        }
        if (expect_char(c, ']') != 0) {
            return -1;
        }
        *count_out = n;
        return 0;
    }
}

int tdec_layout_load_file(const char *json_path,
                          tdec_circuit_layout_t *out)
{
    FILE *f;
    long sz;
    char *buf;
    size_t nread;
    json_cursor_t cur;
    int rc = -1;

    if (json_path == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    f = fopen(json_path, "rb");
    if (f == NULL) {
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    sz = ftell(f);
    if (sz <= 0 || sz > 4 * 1024 * 1024) {
        fclose(f);
        return -1;
    }
    rewind(f);
    buf = malloc((size_t)sz + 1U);
    if (buf == NULL) {
        fclose(f);
        return -1;
    }
    nread = fread(buf, 1U, (size_t)sz, f);
    fclose(f);
    if (nread != (size_t)sz) {
        free(buf);
        return -1;
    }
    buf[sz] = '\0';

    cur.buf = buf;
    cur.len = (size_t)sz;
    cur.pos = 0U;

    if (expect_char(&cur, '{') != 0) {
        goto done;
    }
    skip_ws(&cur);
    if (cur.pos < cur.len && cur.buf[cur.pos] == '}') {
        cur.pos++;
        rc = 0;
        goto done;
    }
    for (;;) {
        char key[48];
        if (parse_string(&cur, key, sizeof(key)) != 0 ||
            expect_char(&cur, ':') != 0) {
            goto done;
        }
        if (strcmp(key, "name") == 0) {
            if (parse_string(&cur, out->name, sizeof(out->name)) != 0) {
                goto done;
            }
        } else if (strcmp(key, "num_wires") == 0) {
            uint64_t v = 0ULL;
            if (parse_u64(&cur, &v) != 0 || v > UINT32_MAX) {
                goto done;
            }
            out->num_wires = (uint32_t)v;
        } else if (strcmp(key, "num_inputs") == 0) {
            uint64_t v = 0ULL;
            if (parse_u64(&cur, &v) != 0 || v > UINT32_MAX) {
                goto done;
            }
            out->num_inputs = (uint32_t)v;
        } else if (strcmp(key, "num_outputs") == 0) {
            uint64_t v = 0ULL;
            if (parse_u64(&cur, &v) != 0 || v > UINT32_MAX) {
                goto done;
            }
            out->num_outputs = (uint32_t)v;
        } else if (strcmp(key, "num_gates") == 0) {
            uint64_t v = 0ULL;
            if (parse_u64(&cur, &v) != 0) {
                goto done;
            }
            out->num_gates = (size_t)v;
        } else if (strcmp(key, "and_count") == 0) {
            uint64_t v = 0ULL;
            if (parse_u64(&cur, &v) != 0) {
                goto done;
            }
            out->and_count = (size_t)v;
        } else if (strcmp(key, "inputs") == 0) {
            if (parse_group_array(&cur, out->inputs, &out->n_inputs) !=
                0) {
                goto done;
            }
        } else if (strcmp(key, "outputs") == 0) {
            if (parse_group_array(&cur, out->outputs, &out->n_outputs) !=
                0) {
                goto done;
            }
        } else {
            if (skip_value(&cur) != 0) {
                goto done;
            }
        }
        skip_ws(&cur);
        if (cur.pos < cur.len && cur.buf[cur.pos] == ',') {
            cur.pos++;
            continue;
        }
        if (expect_char(&cur, '}') != 0) {
            goto done;
        }
        break;
    }
    rc = 0;

done:
    free(buf);
    return rc;
}

const tdec_wire_group_t *tdec_layout_find_input(
    const tdec_circuit_layout_t *layout, const char *name)
{
    if (layout == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0U; i < layout->n_inputs; i++) {
        if (strcmp(layout->inputs[i].name, name) == 0) {
            return &layout->inputs[i];
        }
    }
    return NULL;
}

const tdec_wire_group_t *tdec_layout_find_output(
    const tdec_circuit_layout_t *layout, const char *name)
{
    if (layout == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0U; i < layout->n_outputs; i++) {
        if (strcmp(layout->outputs[i].name, name) == 0) {
            return &layout->outputs[i];
        }
    }
    return NULL;
}

static int load_one_circuit(const char *dir, const char *prefix,
                            const char *slug, tdec_loaded_circuit_t *out)
{
    char bristol_path[512];
    char layout_path[512];
    FILE *f;
    int n1, n2;

    memset(out, 0, sizeof(*out));
    n1 = snprintf(bristol_path, sizeof(bristol_path), "%s/%s_%s.bristol",
                  dir, prefix, slug);
    n2 = snprintf(layout_path, sizeof(layout_path), "%s/%s_%s.layout.json",
                  dir, prefix, slug);
    if (n1 <= 0 || (size_t)n1 >= sizeof(bristol_path) || n2 <= 0 ||
        (size_t)n2 >= sizeof(layout_path)) {
        return -1;
    }
    if (tdec_layout_load_file(layout_path, &out->layout) != 0) {
        return -1;
    }
    f = fopen(bristol_path, "r");
    if (f == NULL) {
        return -1;
    }
    if (gc_bristol_read(f, &out->circuit) != 0) {
        fclose(f);
        return -1;
    }
    fclose(f);

    if (out->circuit.wires != out->layout.num_wires ||
        out->circuit.inputs != out->layout.num_inputs ||
        out->circuit.outputs != out->layout.num_outputs ||
        out->circuit.ands != out->layout.and_count) {
        gc_circuit_free(&out->circuit);
        return -1;
    }
    return 0;
}

static int require_in_group(const tdec_circuit_layout_t *lay,
                            const char *name, uint32_t expected_len,
                            tdec_wire_class_t expected_cls,
                            uint32_t *start_out)
{
    const tdec_wire_group_t *g = tdec_layout_find_input(lay, name);
    if (g == NULL || g->length != expected_len ||
        g->wire_class != expected_cls ||
        g->start + g->length > lay->num_inputs) {
        return -1;
    }
    *start_out = g->start;
    return 0;
}

static int require_out_group(const tdec_circuit_layout_t *lay,
                             const char *name, uint32_t expected_len,
                             tdec_wire_class_t expected_cls,
                             uint32_t *start_out)
{
    const tdec_wire_group_t *g = tdec_layout_find_output(lay, name);
    if (g == NULL || g->length != expected_len ||
        g->wire_class != expected_cls ||
        g->start + g->length > lay->num_outputs) {
        return -1;
    }
    *start_out = g->start;
    return 0;
}

int tdec_online_circuits_load(tdec_online_circuits_t *out,
                              lat_paramset_t ps, const char *dir)
{
    return tdec_online_circuits_load_typed(out, ps, dir,
                                           TDEC_REQUESTER_EXTERNAL);
}

int tdec_online_circuits_load_typed(tdec_online_circuits_t *out,
                                    lat_paramset_t ps,
                                    const char *circuit_dir,
                                    tdec_requester_role_t requester)
{
    return tdec_online_circuits_load_mode(out, ps, circuit_dir, requester,
                                          TDEC_MODE_E);
}

int tdec_online_circuits_load_mode(tdec_online_circuits_t *out,
                                   lat_paramset_t ps,
                                   const char *circuit_dir,
                                   tdec_requester_role_t requester,
                                   tdec_mode_t mode)
{
    const char *slug;
    uint32_t n_u, n_v, n_tot, n_r;

    if ((mode != TDEC_MODE_E && mode != TDEC_MODE_A) ||
        requester < TDEC_REQUESTER_EXTERNAL ||
        requester > TDEC_REQUESTER_P1 || out == NULL ||
        circuit_dir == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (lat_params_get(ps, &out->params) != 0) {
        return -1;
    }
    out->ps = ps;
    if (ps == LAT_MLKEM_512) {
        slug = "ml_kem_512";
    } else if (ps == LAT_MLKEM_768) {
        slug = "ml_kem_768";
    } else if (ps == LAT_MLKEM_1024) {
        slug = "ml_kem_1024";
    } else {
        return -1;
    }

    out->requester = requester;
    if (load_one_circuit(circuit_dir, "alpha_online", slug, &out->alpha) !=
            0 ||
        load_one_circuit(circuit_dir, "beta_j", slug, &out->beta_j) != 0 ||
        load_one_circuit(circuit_dir,
                         requester ? "beta_tail_server" : "beta_tail",
                         slug, &out->beta_tail) != 0) {
        tdec_online_circuits_free(out);
        return -1;
    }

    n_u = (uint32_t)out->params.k * LAT_N;
    n_v = LAT_N;
    n_tot = n_u + n_v;
    n_r = (uint32_t)out->params.reenc_in_polys * LAT_N;

    /* Validate alpha_online layout groups and wire classes. */
    if (require_in_group(&out->alpha.layout, "w_L", LAT_N * 12U,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->a_w_l) != 0 ||
        require_in_group(&out->alpha.layout, "w_R", LAT_N * 12U,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->a_w_r) != 0 ||
        require_in_group(&out->alpha.layout, "w_wrap", LAT_N,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->a_w_wrap) != 0 ||
        require_in_group(&out->alpha.layout, "h", 256U,
                         TDEC_WCLS_PUBLIC_CONST, &out->a_h) != 0 ||
        require_in_group(&out->alpha.layout, "rho", LAT_N * 12U,
                         TDEC_WCLS_AUTH_SHARE, &out->a_rho) != 0 ||
        require_in_group(&out->alpha.layout, "r", n_r * 12U,
                         TDEC_WCLS_AUTH_SHARE, &out->a_r) != 0 ||
        require_out_group(&out->alpha.layout, "y_hat", n_r * 12U,
                          TDEC_WCLS_PUBLIC_OUTPUT,
                          &out->a_out_yhat) != 0 ||
        require_out_group(&out->alpha.layout, "K_prime", 256U,
                          TDEC_WCLS_CROSS, &out->a_out_kprime) != 0) {
        tdec_online_circuits_free(out);
        return -1;
    }

    /* Validate beta_j layout groups and wire classes. */
    if (require_in_group(&out->beta_j.layout, "c",
                         (uint32_t)out->params.ct_bytes * 8U,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->bj_c) != 0 ||
        require_in_group(&out->beta_j.layout, "z_0", 256U, TDEC_WCLS_BOUND,
                         &out->bj_z0) != 0 ||
        require_in_group(&out->beta_j.layout, "z_1", 256U, TDEC_WCLS_BOUND,
                         &out->bj_z1) != 0 ||
        require_out_group(&out->beta_j.layout, "K_bar", 256U,
                          TDEC_WCLS_CROSS, &out->bj_out_kbar) != 0) {
        tdec_online_circuits_free(out);
        return -1;
    }

    /* Validate beta_tail layout groups and wire classes. */
    if (require_in_group(&out->beta_tail.layout, "u_L", n_u * 12U,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->bt_u_l) != 0 ||
        require_in_group(&out->beta_tail.layout, "u_R", n_u * 12U,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->bt_u_r) != 0 ||
        require_in_group(&out->beta_tail.layout, "u_wrap", n_u,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->bt_u_wrap) != 0 ||
        require_in_group(&out->beta_tail.layout, "v_L", n_v * 12U,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->bt_v_l) != 0 ||
        require_in_group(&out->beta_tail.layout, "v_R", n_v * 12U,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->bt_v_r) != 0 ||
        require_in_group(&out->beta_tail.layout, "v_wrap", n_v,
                         TDEC_WCLS_PUBLIC_ONLINE, &out->bt_v_wrap) != 0 ||
        require_in_group(&out->beta_tail.layout, "rho_p", n_tot * 12U,
                         TDEC_WCLS_AUTH_SHARE, &out->bt_rhop) != 0 ||
        require_in_group(&out->beta_tail.layout, "K_bar", 256U,
                         TDEC_WCLS_CROSS, &out->bt_kbar) != 0 ||
        require_in_group(&out->beta_tail.layout, "K_prime", 256U,
                         TDEC_WCLS_CROSS, &out->bt_kprime) != 0 ||
        (!requester &&
         require_in_group(&out->beta_tail.layout, "k_R_0", 128U,
                          TDEC_WCLS_PARTY0, &out->bt_kr0) != 0) ||
        (!requester &&
         require_in_group(&out->beta_tail.layout, "k_p_R_0", 128U,
                          TDEC_WCLS_PARTY0, &out->bt_kpr0) != 0) ||
        (!requester &&
         require_in_group(&out->beta_tail.layout, "k_R_1", 128U,
                          TDEC_WCLS_PARTY1, &out->bt_kr1) != 0) ||
        (!requester &&
         require_in_group(&out->beta_tail.layout, "k_p_R_1", 128U,
                          TDEC_WCLS_PARTY1, &out->bt_kpr1) != 0) ||
        require_out_group(&out->beta_tail.layout, "K", 256U,
                          TDEC_WCLS_SECRET, &out->bt_out_k) != 0 ||
        (!requester &&
         require_out_group(&out->beta_tail.layout, "tau", 128U,
                           TDEC_WCLS_SECRET, &out->bt_out_tau) != 0) ||
        (!requester &&
         require_out_group(&out->beta_tail.layout, "nu", 128U,
                           TDEC_WCLS_SECRET, &out->bt_out_nu) != 0)) {
        tdec_online_circuits_free(out);
        return -1;
    }

    out->mode = mode;
    if (mode == TDEC_MODE_A) {
#ifdef TDEC_HAVE_ZK
        zk_segment seg[3] = {
            {out->bj_c, (uint32_t)out->params.ct_bytes * 8, ZK_PUBLIC,
             NULL, NULL},
            {out->bj_z0, 256, ZK_ZERO, NULL, NULL},
            {out->bj_z1, 256, ZK_COMMITTED, NULL, NULL}};
        out->rejection_plan = zk_plan_new(&out->beta_j.circuit, seg, 3);
        if (!out->rejection_plan) {
            tdec_online_circuits_free(out);
            return -1;
        }
        out->zk_fresh_count = zk_plan_fresh(out->rejection_plan);
        out->zk_correction_size = zk_correction_bytes(out->rejection_plan);
        for (size_t i = 0; i < out->beta_tail.layout.n_inputs; i++)
            if (out->beta_tail.layout.inputs[i].start == out->bt_kbar)
                out->beta_tail.layout.inputs[i].wire_class =
                    TDEC_WCLS_BOUND;
#else
        tdec_online_circuits_free(out);
        return -1;
#endif
    }

    return 0;
}

void tdec_online_circuits_free(tdec_online_circuits_t *circs)
{
    if (circs == NULL) {
        return;
    }
#ifdef TDEC_HAVE_ZK
    zk_plan_free(circs->rejection_plan);
#endif
    gc_circuit_free(&circs->alpha.circuit);
    gc_circuit_free(&circs->beta_j.circuit);
    gc_circuit_free(&circs->beta_tail.circuit);
    memset(circs, 0, sizeof(*circs));
}

int tdec_party_exec_ctx_init(tdec_party_exec_ctx_t *ctx,
                             const tdec_online_circuits_t *circs,
                             unsigned party)
{
    const lat_params_t *p;
    const gc_circuit *ca, *cbj, *cbt;
    size_t n_tot, n_r, c_bits, alpha_pub_bits, beta_pub_bits, yhat_bits;
    size_t yhat_bytes, alpha_and_bytes, j_and_bytes;
    size_t f1_len, f2a_len, f2b_len, f3_plain_len, f3_len, max_hash;

    if (ctx == NULL || circs == NULL || party > 1U) {
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->alpha_cc = gc_circuit_compile(&circs->alpha.circuit);
    if (ctx->alpha_cc == NULL) {
        goto fail;
    }

    p = &circs->params;
    ca = &circs->alpha.circuit;
    cbj = &circs->beta_j.circuit;
    cbt = &circs->beta_tail.circuit;
    n_tot = ((size_t)p->k + 1U) * LAT_N;
    n_r = p->reenc_in_polys * LAT_N;
    c_bits = p->ct_bytes * 8U;
    alpha_pub_bits = LAT_N * 25U;
    beta_pub_bits = n_tot * 25U;
    yhat_bits = n_r * 12U;
    yhat_bytes = yhat_bits / 8U;
    alpha_and_bytes = (ca->ands + 7U) / 8U;
    j_and_bytes = (cbj->ands + 7U) / 8U;

    f1_len = 32U + LAT_POLY_BYTES + c_bits * 16U;
    if (circs->mode == TDEC_MODE_A)
        f1_len = 32U + LAT_POLY_BYTES + circs->zk_correction_size + 64U +
                 256U * 16U;
    f2a_len = LAT_POLY_BYTES + alpha_pub_bits * 16U + 32U;
    f2b_len = j_and_bytes + 32U;
    f3_plain_len = yhat_bytes + 32U + 32U + beta_pub_bits * 16U +
                   256U * 16U + 32U + 256U * 16U + 256U * 16U;
    f3_len = (alpha_and_bytes + 32U) + (f3_plain_len + 32U);
    max_hash =
        (alpha_and_bytes > j_and_bytes) ? alpha_and_bytes : j_and_bytes;
    if (p->ct_bytes > max_hash) {
        max_hash = p->ct_bytes;
    }
    ctx->hash_scratch_cap = max_hash + 128U;

    /* Slack for the MAC digests of preprocessing mode. */
    ctx->f1_buf = malloc(f1_len + 64U);
    ctx->f2a_buf = malloc(f2a_len + 64U);
    ctx->f2b_buf = malloc(f2b_len + 64U);
    ctx->f3_buf = malloc(f3_len + 64U);
    ctx->f3_plain = malloc(f3_plain_len + 64U);
    if (circs->mode == TDEC_MODE_A) {
        ctx->zk_req_buf = malloc(circs->zk_correction_size + 64U);
        if (!ctx->zk_req_buf) {
            goto fail;
        }
    }
    ctx->yhat_bits_dec = calloc(yhat_bits, 1U);
    ctx->yhat_coeffs = calloc(n_r, sizeof(uint16_t));
    ctx->beta_bounds_bits = calloc(beta_pub_bits, 1U);
    ctx->hash_scratch = malloc(ctx->hash_scratch_cap);
    if (!ctx->f1_buf || !ctx->f2a_buf || !ctx->f2b_buf || !ctx->f3_buf ||
        !ctx->f3_plain || !ctx->yhat_bits_dec || !ctx->yhat_coeffs ||
        !ctx->beta_bounds_bits || !ctx->hash_scratch) {
        goto fail;
    }

    {
        uint16_t zeros[LAT_MAX_K * LAT_N];
        memset(zeros, 0, sizeof(zeros));
        if (lat_sk_share_init_ntt(&ctx->zero_share, p->paramset, zeros) !=
            0) {
            goto fail;
        }
    }
    ctx->a_la = malloc(ca->ands ? ca->ands : 1U);
    ctx->a_lb = malloc(ca->ands ? ca->ands : 1U);
    ctx->j_la = malloc(cbj->ands ? cbj->ands : 1U);
    ctx->j_lb = malloc(cbj->ands ? cbj->ands : 1U);
    ctx->j_out_mask = calloc(cbj->outputs ? cbj->outputs : 1U, 1U);
    if (!ctx->a_la || !ctx->a_lb || !ctx->j_la || !ctx->j_lb ||
        !ctx->j_out_mask) {
        goto fail;
    }
    if (party == 1U) {
        ctx->beta_j_cc = circs->mode == TDEC_MODE_E
                             ? gc_circuit_compile(&circs->beta_j.circuit)
                             : NULL;
        if (circs->mode == TDEC_MODE_E && ctx->beta_j_cc == NULL) {
            goto fail;
        }
        ctx->a_in_lbl = calloc(ca->inputs, sizeof(gc_block));
        ctx->a_in_mask = calloc(ca->inputs, 1U);
        ctx->a_out_lbl = calloc(ca->outputs, sizeof(gc_block));
        ctx->a_out_mask = calloc(ca->outputs, 1U);
        ctx->c_bit_arr = calloc(c_bits, 1U);
        if (!ctx->a_in_lbl || !ctx->a_in_mask || !ctx->a_out_lbl ||
            !ctx->a_out_mask || !ctx->c_bit_arr) {
            goto fail;
        }
    } else {
        ctx->beta_j_cc = circs->mode == TDEC_MODE_E
                             ? gc_circuit_compile(&circs->beta_j.circuit)
                             : NULL;
        ctx->beta_tail_cc = gc_circuit_compile(&circs->beta_tail.circuit);
        ctx->bj_in_lbl = calloc(cbj->inputs, sizeof(gc_block));
        ctx->bj_in_mask = calloc(cbj->inputs, 1U);
        ctx->alpha_in_mask = calloc(ca->inputs, 1U);
        ctx->alpha_out_mask = calloc(ca->outputs, 1U);
        ctx->alpha_exp_lbl = calloc(ca->outputs, sizeof(gc_block));
        ctx->yhat_mask_p1 = calloc(yhat_bits, 1U);
        ctx->bt_in_lbl = calloc(cbt->inputs, sizeof(gc_block));
        ctx->bt_in_mask = calloc(cbt->inputs, 1U);
        ctx->bt_wires = calloc(cbt->wires, sizeof(gc_block));
        ctx->bt_wmask = calloc(cbt->wires, 1U);
        if (!ctx->bt_wires || !ctx->bt_wmask ||
            (circs->mode == TDEC_MODE_E && !ctx->beta_j_cc) ||
            !ctx->beta_tail_cc || !ctx->bj_in_lbl || !ctx->bj_in_mask ||
            !ctx->alpha_in_mask || !ctx->alpha_out_mask ||
            !ctx->alpha_exp_lbl || !ctx->yhat_mask_p1 || !ctx->bt_in_lbl ||
            !ctx->bt_in_mask) {
            goto fail;
        }
    }
    return 0;

fail:
    tdec_party_exec_ctx_free(ctx);
    return -1;
}

void tdec_party_exec_ctx_free(tdec_party_exec_ctx_t *ctx)
{
    if (ctx == NULL) {
        return;
    }
    free(ctx->bt_wmask);
    free(ctx->bt_wires);
    free(ctx->j_out_mask);
    free(ctx->j_lb);
    free(ctx->j_la);
    free(ctx->a_lb);
    free(ctx->a_la);
    free(ctx->bt_in_mask);
    free(ctx->bt_in_lbl);
    free(ctx->yhat_mask_p1);
    free(ctx->alpha_exp_lbl);
    free(ctx->alpha_out_mask);
    free(ctx->alpha_in_mask);
    free(ctx->bj_in_mask);
    free(ctx->bj_in_lbl);
    free(ctx->c_bit_arr);
    free(ctx->a_out_mask);
    free(ctx->a_out_lbl);
    free(ctx->a_in_mask);
    free(ctx->a_in_lbl);
    free(ctx->hash_scratch);
    free(ctx->beta_bounds_bits);
    free(ctx->yhat_coeffs);
    free(ctx->yhat_bits_dec);
    free(ctx->zk_req_buf);
    free(ctx->f3_plain);
    free(ctx->f3_buf);
    free(ctx->f2b_buf);
    free(ctx->f2a_buf);
    free(ctx->f1_buf);
    gc_compiled_free(ctx->alpha_cc);
    gc_compiled_free(ctx->beta_j_cc);
    gc_compiled_free(ctx->beta_tail_cc);
    memset(ctx, 0, sizeof(*ctx));
}

int tdec_loaded_circuit_load(tdec_loaded_circuit_t *out, lat_paramset_t ps,
                             const char *circuit_dir, const char *prefix)
{
    const char *slug;
    if (out == NULL || circuit_dir == NULL || prefix == NULL) {
        return -1;
    }
    if (ps == LAT_MLKEM_512) {
        slug = "ml_kem_512";
    } else if (ps == LAT_MLKEM_768) {
        slug = "ml_kem_768";
    } else if (ps == LAT_MLKEM_1024) {
        slug = "ml_kem_1024";
    } else {
        return -1;
    }
    return load_one_circuit(circuit_dir, prefix, slug, out);
}

void tdec_loaded_circuit_free(tdec_loaded_circuit_t *c)
{
    if (c == NULL) {
        return;
    }
    gc_circuit_free(&c->circuit);
    memset(c, 0, sizeof(*c));
}
