#include "prep.h"
#include "conv.h"
#include "online.h"
#include <emp-ag/backend/triple/cut_and_choose_star_triples.h>
#include <emp-ag/backend/triple/cut_and_choose_triples.h>
#include <emp-ot/ot_extension/ferret/ferret.h>
#include <openssl/rand.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

namespace {

std::pair<size_t, size_t> count_circuit_stars(const gc_circuit *k,
                                              const uint8_t *zero_in) {
    const uint32_t mask_zero = UINT32_MAX;
    if (!k->ands) return {0, 0};
    std::vector<uint32_t> mid(k->wires, mask_zero);
    std::vector<uint32_t> and_ma(k->ands), and_mb(k->ands);
    std::vector<uint32_t> waiting(k->wires, UINT32_MAX);
    std::vector<uint8_t> used(k->ands, 0);
    for (uint32_t w = 0; w < k->inputs; ++w)
        mid[w] = (zero_in && zero_in[w]) ? mask_zero : w;
    size_t ai = 0;
    for (size_t i = 0; i < k->count; ++i) {
        const gc_gate g = k->gates[i];
        switch (g.op) {
            case GC_XOR: {
                const uint32_t ma = mid[g.a], mb = mid[g.b];
                if (ma == mask_zero) mid[g.out] = mb;
                else if (mb == mask_zero) mid[g.out] = ma;
                else if (ma == mb) mid[g.out] = mask_zero;
                else mid[g.out] = g.out;
                break;
            }
            case GC_NOT:
            case GC_EQW:
                mid[g.out] = mid[g.a];
                break;
            case GC_ZERO:
            case GC_ONE:
                mid[g.out] = mask_zero;
                break;
            case GC_AND:
                and_ma[ai] = mid[g.a];
                and_mb[ai] = mid[g.b];
                mid[g.out] = g.out;
                ++ai;
                break;
        }
    }
    emp::expecting(ai == k->ands, "unexpected AND gate count");
    size_t ns = 0, nc = 0;
    for (size_t idx = 0; idx < k->ands; ++idx) {
        const uint32_t ma = and_ma[idx], mb = and_mb[idx];
        uint32_t cands[2];
        size_t ncands = 0;
        if (ma != mask_zero) cands[ncands++] = ma;
        if (mb != mask_zero && mb != ma) cands[ncands++] = mb;
        bool matched = false;
        for (size_t ci = 0; ci < ncands; ++ci) {
            const uint32_t x = cands[ci];
            if (waiting[x] != UINT32_MAX) {
                const uint32_t other = waiting[x];
                waiting[x] = UINT32_MAX;
                if (!used[other]) {
                    const uint32_t oma = and_ma[other], omb = and_mb[other];
                    if (oma != mask_zero && waiting[oma] == other)
                        waiting[oma] = UINT32_MAX;
                    if (omb != mask_zero && waiting[omb] == other)
                        waiting[omb] = UINT32_MAX;
                    used[other] = 1;
                    used[idx] = 1;
                    ++ns;
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            for (size_t ci = 0; ci < ncands; ++ci) {
                const uint32_t x = cands[ci];
                if (waiting[x] == UINT32_MAX) waiting[x] = (uint32_t)idx;
            }
        }
    }
    for (size_t idx = 0; idx < k->ands; ++idx)
        if (!used[idx]) ++nc;
    emp::expecting(2 * ns + nc == k->ands, "star pairing accounting mismatch");
    return {ns, nc};
}

bool file_exists(const std::string &path) {
    std::ifstream in(path);
    return in.good();
}

int parse_paramset(const std::string &s) {
    if (s == "512") return 512;
    if (s == "768") return 768;
    if (s == "1024") return 1024;
    emp::expecting(false, "paramset must be 512, 768, or 1024");
    return 0;
}

tdec_mode_t parse_mode(const std::string &s) {
    if (s == "E" || s == "e") return TDEC_MODE_E;
    if (s == "A" || s == "a") return TDEC_MODE_A;
    emp::expecting(false, "mode must be E or A");
    return TDEC_MODE_E;
}

int detect_paramset(const std::string &dir) {
    const int candidates[3] = {512, 768, 1024};
    std::vector<int> found;
    for (int ps : candidates) {
        const std::string path =
            dir + "/alpha_online_ml_kem_" + std::to_string(ps) + ".bristol";
        if (file_exists(path)) found.push_back(ps);
    }
    if (found.size() == 1) return found[0];
    for (int ps : found)
        if (ps == 768) return 768;
    emp::expecting(false,
                   "cannot infer parameter set from circuit directory; pass --paramset 512|768|1024");
    return 768;
}

lat_paramset_t to_lat_paramset(int ps) {
    if (ps == 512) return LAT_MLKEM_512;
    if (ps == 768) return LAT_MLKEM_768;
    if (ps == 1024) return LAT_MLKEM_1024;
    emp::expecting(false, "unsupported paramset");
    return LAT_MLKEM_768;
}

uint32_t find_bind_group(const tdec_circuit_layout_t *l, const char *name,
                         uint32_t expected_len) {
    const tdec_wire_group_t *g = tdec_layout_find_input(l, name);
    emp::expecting(g != nullptr && g->length == expected_len &&
                       g->start + g->length <= l->num_inputs,
                   "binding circuit layout mismatch");
    return g->start;
}

}  // namespace

extern "C" int randombytes(uint8_t *out, size_t outlen) {
    if (outlen > (size_t)INT_MAX) return -1;
    return RAND_bytes(out, (int)outlen) == 1 ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *usage =
        "usage: prep_ferret_plan CIRCUIT_DIR SLOTS [BANK_CAP] [PARAMSET] [MODE] "
        "[--paramset 512|768|1024] [--mode E|A]";
    int paramset = 0;
    bool has_mode = false;
    tdec_mode_t mode = TDEC_MODE_E;
    std::vector<std::string> pos;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--paramset") {
            emp::expecting(i + 1 < argc, usage);
            paramset = parse_paramset(argv[++i]);
        } else if (arg == "--mode") {
            emp::expecting(i + 1 < argc, usage);
            mode = parse_mode(argv[++i]);
            has_mode = true;
        } else {
            pos.push_back(arg);
        }
    }
    emp::expecting(pos.size() >= 2 && pos.size() <= 5, usage);
    const std::string dir = pos[0];
    const size_t B = std::stoull(pos[1]);
    const size_t cap = pos.size() >= 3 ? std::stoull(pos[2]) : 0;
    if (pos.size() >= 4) {
        emp::expecting(paramset == 0, "duplicate paramset argument");
        paramset = parse_paramset(pos[3]);
    }
    if (pos.size() >= 5) {
        emp::expecting(!has_mode, "duplicate mode argument");
        mode = parse_mode(pos[4]);
    }
    if (paramset == 0) paramset = detect_paramset(dir);
    emp::expecting(B >= 1 && B <= 1024, "invalid slot count");

    const lat_paramset_t lps = to_lat_paramset(paramset);
    tdec_online_circuits_t circs{};
    emp::expecting(
        tdec_online_circuits_load_mode(&circs, lps, dir.c_str(),
                                       TDEC_REQUESTER_EXTERNAL, mode) == 0,
        "cannot load online circuits");
    tdec_loaded_circuit_t bind{};
    emp::expecting(
        tdec_loaded_circuit_load(&bind, lps, dir.c_str(), "binding") == 0,
        "cannot load binding circuit");

    const size_t kN = (size_t)circs.params.k * LAT_N;
    const size_t n_r = circs.params.reenc_in_polys * LAT_N;
    const size_t n_tot = kN + LAT_N;
    const size_t per_slot = LAT_N + n_r + n_tot;
    const size_t n_conv = B * per_slot + 2 * kN;

    const size_t a = circs.alpha.circuit.ands;
    const size_t j = (mode == TDEC_MODE_A) ? 0 : circs.beta_j.circuit.ands;
    const size_t t = circs.beta_tail.circuit.ands;
    const size_t binding = bind.circuit.ands;
    const size_t zk_fresh = (mode == TDEC_MODE_A) ? circs.zk_fresh_count : 0;

    std::pair<size_t, size_t> sp_alpha{0, 0}, sp_bj{0, 0}, sp_bt{0, 0}, sp_bind{0, 0};
    {
        const gc_circuit *ca = &circs.alpha.circuit;
        std::vector<uint8_t> z(ca->inputs ? ca->inputs : 1, 1);
        std::memset(z.data() + circs.a_rho, 0, LAT_N * 12);
        std::memset(z.data() + circs.a_r, 0, n_r * 12);
        sp_alpha = count_circuit_stars(ca, z.data());
    }
    if (mode == TDEC_MODE_E) {
        const gc_circuit *cj = &circs.beta_j.circuit;
        std::vector<uint8_t> z(cj->inputs ? cj->inputs : 1, 1);
        std::memset(z.data() + circs.bj_z0, 0, 256);
        std::memset(z.data() + circs.bj_z1, 0, 256);
        sp_bj = count_circuit_stars(cj, z.data());
    }
    {
        const gc_circuit *ct = &circs.beta_tail.circuit;
        std::vector<uint8_t> z(ct->inputs ? ct->inputs : 1, 1);
        std::memset(z.data() + circs.bt_rhop, 0, n_tot * 12);
        std::memset(z.data() + circs.bt_kbar, 0, 256);
        std::memset(z.data() + circs.bt_kprime, 0, 256);
        std::memset(z.data() + circs.bt_kr0, 0, 128);
        std::memset(z.data() + circs.bt_kpr0, 0, 128);
        std::memset(z.data() + circs.bt_kr1, 0, 128);
        std::memset(z.data() + circs.bt_kpr1, 0, 128);
        sp_bt = count_circuit_stars(ct, z.data());
    }
    {
        const gc_circuit *bi = &bind.circuit;
        const uint32_t k12 = (uint32_t)(12 * kN);
        std::vector<uint8_t> z(bi->inputs ? bi->inputs : 1, 1);
        std::memset(z.data() + find_bind_group(&bind.layout, "a", k12), 0, k12);
        std::memset(z.data() + find_bind_group(&bind.layout, "m", k12), 0, k12);
        std::memset(z.data() + find_bind_group(&bind.layout, "z_0", 256), 0, 256);
        std::memset(z.data() + find_bind_group(&bind.layout, "z_1", 256), 0, 256);
        std::memset(z.data() + find_bind_group(&bind.layout, "omega_0", 256), 0, 256);
        std::memset(z.data() + find_bind_group(&bind.layout, "omega_1", 256), 0, 256);
        sp_bind = count_circuit_stars(bi, z.data());
    }

    conv_params cp{};
    cp.n = n_conv; cp.m = 1024; cp.t = 7;
    const size_t fresh = conv_fresh_bound(&cp);
    const size_t masks = 12 * (n_conv + cp.t) + fresh +
        B * (a + j + (mode == TDEC_MODE_A ? zk_fresh + 256 : 512) + t + 512) +
        1024 + binding + 512;
    const size_t triples = n_conv * 36 + B * (a + j + t) + binding;
    const size_t total_stars = 6 * n_conv +
        B * (sp_alpha.first + sp_bj.first + sp_bt.first) + sp_bind.first;
    const size_t total_scalars = 24 * n_conv +
        B * (sp_alpha.second + sp_bj.second + sp_bt.second) + sp_bind.second;
    emp::expecting(2 * total_stars + total_scalars == triples,
                   "total star/scalar product mismatch");

    prep_stats plan{};
    emp::expecting(
        prep_bank_plan_mixed(total_stars, total_scalars, cap, 0, &plan) == 0,
        "invalid bank plan");

    const size_t total_batches = plan.batches + plan.star_batches;
    const size_t eff_scalars = plan.star_batches ? total_scalars : triples;
    uint64_t planned = masks;
    if (plan.star_batch) {
        for (auto n : emp::ag::CutAndChooseStarTriples<2>::draws(
                 total_stars, 65, plan.star_batch, total_batches))
            planned += (uint64_t)n;
    }
    if (plan.batch) {
        for (auto n : emp::ag::CutAndChooseTriples<2>::draws(
                 eff_scalars, 65, plan.batch, total_batches))
            planned += (uint64_t)n;
    }

    const auto preset = emp::tuning::ferret_b13;
    const emp::PrimalLPNParameter main(preset.t, preset.logk, preset.tree_depth, true);
    const auto inner = emp::tuning::ferret_b9;
    const emp::PrimalLPNParameter nested(inner.t, inner.logk, inner.tree_depth, true);
    const uint64_t chunk = uint64_t(1) << main.tree_depth;
    const uint64_t capacity = (main.t - main.refill_trees) * chunk;
    // The mint reserves one additional whole chunk for partial draw tails.
    const uint64_t prepaid = planned + chunk;
    const uint64_t n_it = (prepaid + capacity - 1) / capacity;
    const uint64_t nested_capacity = (nested.t - nested.refill_trees) *
        (uint64_t(1) << nested.tree_depth);
    const uint64_t nested_rounds = main.M > 2 * nested.M ?
        (main.M + nested_capacity - 1) / nested_capacity : 0;

    std::printf(
        "{\"paramset\":%d,\"slots\":%zu,\"mode\":\"%s\",\"alpha_ands\":%zu,"
        "\"beta_j_ands\":%zu,\"beta_tail_ands\":%zu,\"bind_ands\":%zu,"
        "\"conv_values\":%zu,\"conv_fresh\":%zu,\"zk_fresh\":%zu,"
        "\"masks\":%zu,\"triples\":%zu,\"stars\":%zu,\"scalars\":%zu,"
        "\"star_bank_width\":%zu,\"star_banks\":%zu,\"star_candidates\":%zu,"
        "\"star_combine\":%u,\"star_sacrifice\":%u,"
        "\"bank_width\":%zu,\"banks\":%zu,\"candidates\":%zu,"
        "\"combine\":%u,\"sacrifice\":%u,\"predicted_triple_bytes\":%llu,"
        "\"planned_cots\":%llu,\"prepaid_cots\":%llu,"
        "\"round_capacity\":%llu,\"main_rounds_per_direction\":%llu,"
        "\"nested_base_cots\":%lld,\"nested_round_capacity\":%llu,"
        "\"nested_rounds_per_direction\":%llu}\n",
        paramset, B, mode == TDEC_MODE_A ? "A" : "E", a, j, t, binding,
        n_conv, fresh, zk_fresh, masks, triples, total_stars, total_scalars,
        plan.star_batch, plan.star_batches, plan.star_candidates,
        plan.star_combine, plan.star_sacrifice,
        plan.batch, plan.batches, plan.candidates,
        plan.combine, plan.sacrifice,
        (unsigned long long)plan.predicted_triple_bytes,
        (unsigned long long)planned, (unsigned long long)prepaid,
        (unsigned long long)capacity, (unsigned long long)n_it,
        (long long)main.M, (unsigned long long)nested_capacity,
        (unsigned long long)nested_rounds);

    tdec_loaded_circuit_free(&bind);
    tdec_online_circuits_free(&circs);
    return 0;
}
