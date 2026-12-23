#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "net.h"
#include "prep.h"

#define CHECK(x)                                                        \
    do {                                                                \
        if (!(x)) {                                                     \
            std::fprintf(stderr, "check failed: %s:%d: %s\n", __FILE__, \
                         __LINE__, #x);                                 \
            std::exit(2);                                               \
        }                                                               \
    } while (0)
using Bits = std::vector<prep_bit>;
static uint64_t random64()
{
    static uint64_t s = 0xb4ec28e1751247a9ULL;
    s ^= s >> 12;
    s ^= s << 25;
    s ^= s >> 27;
    return s * 2685821657736338717ULL;
}
static gc_block random_block()
{
    return {random64(), random64()};
}
static gc_circuit circuit(const char *path)
{
    gc_circuit c{};
    if (std::strcmp(path, "random")) {
        FILE *f = std::fopen(path, "r");
        CHECK(f);
        CHECK(gc_bristol_read(f, &c) == 0);
        std::fclose(f);
    } else {
        c.inputs = 32;
        c.outputs = 16;
        c.count = 384;
        c.wires = c.inputs + c.count;
        c.gates =
            static_cast<gc_gate *>(std::calloc(c.count, sizeof(gc_gate)));
        CHECK(c.gates);
        for (size_t k = 0; k < c.count; ++k) {
            const auto w = uint32_t(c.inputs + k);
            const auto op = gc_op(random64() % 6);
            c.gates[k] = {uint32_t(random64() % w),
                          uint32_t(random64() % w), w, op};
        }
        CHECK(gc_circuit_schedule(&c) == 0);
    }
    return c;
}
struct Prepared {
    Bits wires, a, b, product, out;
    std::array<std::vector<gc_block>, 2> storage;
    std::array<std::vector<uint8_t>, 2> packed;
    prep_material material[2];
};
static Prepared prepare(prep_session *s, const gc_circuit &c, bool corrupt,
                        size_t mask_offset = 0, int stale_coordinate = -1)
{
    Prepared p;
    p.wires.resize(c.wires);
    p.a.resize(c.ands);
    p.b.resize(c.ands);
    p.product.resize(c.ands);
    p.out.resize(c.ands);
    const prep_bit *masks = prep_masks(s) + mask_offset;
    std::copy_n(masks, c.inputs, p.wires.begin());
    size_t ai = 0;
    for (size_t d = 0; d < c.layers; ++d) {
        const size_t start = c.layer[d], n = c.layer[d + 1] - start;
        if (d & 1) {
            for (size_t j = 0; j < n; ++j) {
                const auto g = c.gates[start + j];
                p.a[ai + j] = p.wires[g.a];
                p.b[ai + j] = p.wires[g.b];
                p.out[ai + j] = masks[c.inputs + ai + j];
            }
            for (size_t j = 0; j < n; ++j)
                p.wires[c.gates[start + j].out] = p.out[ai + j];
            ai += n;
        } else
            for (size_t k = start; k < start + n; ++k) {
                const auto g = c.gates[k];
                switch (g.op) {
                    case GC_XOR:
                        p.wires[g.out] =
                            prep_xor(p.wires[g.a], p.wires[g.b]);
                        break;
                    case GC_NOT:
                    case GC_EQW:
                        p.wires[g.out] = p.wires[g.a];
                        break;
                    case GC_ZERO:
                    case GC_ONE:
                        p.wires[g.out] = {};
                        break;
                    default:
                        CHECK(false);
                }
            }
    }
    CHECK(ai == c.ands);
    if (corrupt && ai)
        p.a[0].mac.hi ^= 1;
    if (stale_coordinate >= 0 && ai)
        p.a[0].auxiliary ^= uint8_t(1U << stale_coordinate);
    prep_stats before{};
    prep_get_stats(s, &before);
    if (before.mode == PREP_LEAKY && c.ands > 1)
        CHECK(prep_multiply(s, c.ands - 1, p.a.data(), p.b.data(),
                            p.product.data()) == -1);
    CHECK(prep_multiply(s, c.ands, p.a.data(), p.b.data(),
                        p.product.data()) == 0);
    for (unsigned g = 0; g < 2; ++g) {
        p.storage[g].resize(6 * c.ands);
        p.packed[g].resize(c.ands);
        CHECK(prep_pack(s, g, c.ands, p.a.data(), p.b.data(),
                        p.product.data(), p.out.data(),
                        p.storage[g].data(), p.packed[g].data(),
                        &p.material[g]) == 0);
    }
    return p;
}
static gc_material slice(gc_material m, size_t k)
{
    return {m.a + k, m.b + k, m.c + k};
}
static void send(tdec_net_t *net, const void *p, size_t n)
{
    CHECK(tdec_net_send(net, p, n) == 0);
}
static void recv(tdec_net_t *net, void *p, size_t n)
{
    CHECK(tdec_net_recv(net, p, n) == 0);
}
// Validation opens all masks. This reveals the fixture input and is
// test-only.
static void run(prep_session *s, tdec_net_t *net, unsigned party,
                unsigned garbler, const gc_circuit &c, Prepared &p,
                bool wrk, bool flip, gc_backend backend,
                uint64_t circuit_id = 0)
{
    const bool g = party == garbler;
    std::vector<uint8_t> lambda(c.wires), clear(c.wires), masked(c.wires);
    CHECK(prep_open(s, c.wires, p.wires.data(), lambda.data()) == 0);
    std::vector<gc_block> wires(c.wires);
    for (uint32_t k = 0; k < c.inputs; ++k) {
        clear[k] = uint8_t((k * 0x9e37U + 0x51U) >> (k % 13) & 1);
        masked[k] = clear[k] ^ lambda[k];
    }
    uint64_t plain[25]{};
    if (c.inputs == 1600)
        for (size_t k = 0; k < 1600; ++k)
            plain[k / 64] |= uint64_t(clear[k]) << (k % 64);
    if (c.inputs == 1600)
        gc_keccak_plain(plain);
    for (size_t k = 0; k < c.count; ++k) {
        const auto q = c.gates[k];
        switch (q.op) {
            case GC_XOR:
                clear[q.out] = clear[q.a] ^ clear[q.b];
                break;
            case GC_AND:
                clear[q.out] = clear[q.a] & clear[q.b];
                break;
            case GC_NOT:
                clear[q.out] = clear[q.a] ^ 1;
                break;
            case GC_EQW:
                clear[q.out] = clear[q.a];
                break;
            case GC_ONE:
                clear[q.out] = 1;
                break;
            case GC_ZERO:
                clear[q.out] = 0;
                break;
        }
    }
    gc_ctx ctx{};
    gc_wrk_ctx wc{};
    const gc_block delta = prep_delta(s),
                   dummy{(UINT64_C(1) << (garbler + 1)) | 1, 0};
    const gc_block seed = prep_hash_seed(s, garbler, 2 * circuit_id + wrk);
    CHECK(gc_ctx_init_mask_bit(&ctx, seed, g ? delta : dummy, c.ands,
                               backend, garbler + 1) == 0);
    CHECK(gc_wrk_ctx_init(&wc, seed, c.ands, 64, backend) == 0);
    CHECK(gc_equal(wc.window, prep_wrk_window()));
    if (g) {
        std::vector<gc_block> active(c.inputs);
        for (size_t k = 0; k < c.inputs; ++k) {
            wires[k] = random_block();
            active[k] = gc_xor(wires[k], gc_select(delta, masked[k]));
        }
        send(net, active.data(), active.size() * sizeof(gc_block));
    } else
        recv(net, wires.data(), c.inputs * sizeof(gc_block));
    size_t ai = 0;
    bool flipped = false;
    for (size_t d = 0; d < c.layers; ++d) {
        const size_t st = c.layer[d], n = c.layer[d + 1] - st;
        if (!(d & 1)) {
            for (size_t k = st; k < st + n; ++k) {
                const auto q = c.gates[k];
                if (q.op == GC_XOR) {
                    wires[q.out] = gc_xor(wires[q.a], wires[q.b]);
                    masked[q.out] = masked[q.a] ^ masked[q.b];
                } else if (q.op == GC_EQW || q.op == GC_NOT) {
                    wires[q.out] = q.op == GC_NOT && g
                                       ? gc_xor(wires[q.a], delta)
                                       : wires[q.a];
                    masked[q.out] = masked[q.a] ^ (q.op == GC_NOT);
                } else {
                    wires[q.out] =
                        g ? gc_select(delta, q.op == GC_ONE) : gc_block{};
                    masked[q.out] = q.op == GC_ONE;
                }
            }
            continue;
        }
        std::vector<gc_block> a(n), b(n), out(n), rows(5 * n);
        std::vector<uint8_t> la(n), lb(n), lo(n), rowbit(n);
        for (size_t k = 0; k < n; ++k) {
            const auto q = c.gates[st + k];
            a[k] = wires[q.a];
            b[k] = wires[q.b];
            la[k] = masked[q.a];
            lb[k] = masked[q.b];
        }
        const auto m = slice(p.material[garbler].primary, ai);
        const auto auth = slice(p.material[garbler].check, ai);
        gc_rows rr{rows.data(), rows.data() + n, rowbit.data()};
        gc_wrk_rows wr{rows.data(), rows.data() + n, rows.data() + 2 * n,
                       rows.data() + 3 * n, rows.data() + 4 * n};
        if (g) {
            if (wrk)
                gc_wrk_garble(&wc, delta, ai, n, a.data(), b.data(), m,
                              auth, wr, out.data());
            else
                gc_garble(&ctx, ai, n, a.data(), b.data(), m, rr,
                          out.data());
            // T2 is used on every gate, independently of the masked input.
            if (flip && !flipped) {
                rows[4 * n].lo ^= 8;
                flipped = true;
            }
            if (wrk) {
                std::vector<uint8_t> payload(prep_wrk_payload_size(n));
                CHECK(prep_wrk_encode(payload.data(), payload.size(), wr,
                                      n) == 0);
                send(net, payload.data(), payload.size());
            } else {
                send(net, rows.data(), 2 * n * sizeof(gc_block));
                send(net, rowbit.data(), n);
            }
        } else {
            if (wrk) {
                std::vector<uint8_t> payload(prep_wrk_payload_size(n));
                recv(net, payload.data(), payload.size());
                CHECK(prep_wrk_decode(wr, n, payload.data(),
                                      payload.size()) == 0);
            } else {
                recv(net, rows.data(), 2 * n * sizeof(gc_block));
                recv(net, rowbit.data(), n);
            }
            if (wrk) {
                const gc_wrk_auth check{auth,
                                        p.material[garbler].packed + ai};
                const size_t failure = gc_wrk_evaluate(
                    &wc, delta, ai, n, a.data(), b.data(), la.data(),
                    lb.data(), m, check, wr, out.data(), lo.data());
                if (failure != SIZE_MAX) {
                    std::fprintf(stderr, "WRK row rejected at %zu\n",
                                 failure);
                    std::exit(7);
                }
            } else
                gc_evaluate(&ctx, ai, n, a.data(), b.data(), la.data(),
                            lb.data(), m, rr, out.data(), lo.data());
        }
        for (size_t k = 0; k < n; ++k) {
            const auto q = c.gates[st + k];
            wires[q.out] = out[k];
            masked[q.out] = lo[k];
        }
        ai += n;
    }
    if (!g) {
        for (size_t k = c.wires - c.outputs; k < c.wires; ++k) {
            CHECK((masked[k] ^ lambda[k]) == clear[k]);
            if (c.inputs == 1600) {
                size_t j = k - (c.wires - c.outputs);
                CHECK(clear[k] == ((plain[j / 64] >> (j % 64)) & 1));
            }
        }
    }
    // Trusted test harness verifies membership without disclosing Delta.
    if (g) {
        std::vector<gc_block> active(c.outputs);
        std::vector<uint8_t> bits(c.outputs);
        recv(net, active.data(), active.size() * sizeof(gc_block));
        recv(net, bits.data(), bits.size());
        for (size_t k = 0; k < c.outputs; ++k)
            CHECK(gc_label_check(wires[c.wires - c.outputs + k], active[k],
                                 bits[k], delta));
    } else {
        send(net, wires.data() + c.wires - c.outputs,
             c.outputs * sizeof(gc_block));
        send(net, masked.data() + c.wires - c.outputs, c.outputs);
    }
    gc_ctx_free(&ctx);
    gc_wrk_ctx_free(&wc);
    std::printf("PASS party=%u garbler=%u mode=%s backend=%s ANDs=%zu\n",
                party, garbler, wrk ? "WRK" : "KRRW",
                gc_backend_name(backend), c.ands);
    std::fflush(stdout);
}
// Count a compact WRK payload by packing and round-tripping real rows.
// The selected authentication coordinates are bit 0 and bits 3 through 66.
static size_t measure_wrk_payload(prep_session *s, unsigned party,
                                  size_t n, const prep_bit *a,
                                  const prep_bit *b,
                                  const prep_bit *product,
                                  const prep_bit *out)
{
    std::vector<gc_block> material(6 * n), labels(3 * n), rows(5 * n);
    std::vector<uint8_t> bits(n);
    prep_material m{};
    CHECK(prep_pack(s, party, n, a, b, product, out, material.data(),
                    bits.data(), &m) == 0);
    for (size_t k = 0; k < 2 * n; ++k)
        labels[k] = random_block();
    gc_wrk_ctx ctx{};
    CHECK(gc_wrk_ctx_init(&ctx, prep_hash_seed(s, party, 100), n, 64,
                          GC_AUTO) == 0);
    CHECK(gc_equal(ctx.window, prep_wrk_window()));
    gc_wrk_rows r{rows.data(), rows.data() + n, rows.data() + 2 * n,
                  rows.data() + 3 * n, rows.data() + 4 * n};
    gc_wrk_garble(&ctx, prep_delta(s), 0, n, labels.data(),
                  labels.data() + n, m.primary, m.check, r,
                  labels.data() + 2 * n);
    std::vector<uint8_t> payload(prep_wrk_payload_size(n));
    CHECK(prep_wrk_encode(payload.data(), payload.size(), r, n) == 0);
    std::vector<gc_block> decoded(5 * n);
    gc_wrk_rows copy{decoded.data(), decoded.data() + n,
                     decoded.data() + 2 * n, decoded.data() + 3 * n,
                     decoded.data() + 4 * n};
    CHECK(prep_wrk_decode(copy, n, payload.data(), payload.size()) == 0);
    CHECK(std::memcmp(decoded.data(), rows.data(),
                      rows.size() * sizeof(gc_block)) == 0);
    CHECK(prep_wrk_decode(copy, n, payload.data(), payload.size() - 1) ==
          -1);
    gc_wrk_ctx_free(&ctx);
    return payload.size();
}
int main(int argc, char **argv)
{
    CHECK(argc >= 5);
    const unsigned party = std::stoul(argv[1]), port = std::stoul(argv[2]);
    const std::string mode = argv[3];
    const unsigned workers = argc > 5 ? std::stoul(argv[5]) : 4;
    const prep_mode protocol = argc > 7 && std::string(argv[7]) == "leaky"
                                   ? PREP_LEAKY
                                   : PREP_BANK;
    if (mode == "bench") {
        const size_t n = std::stoull(argv[4]);
        CHECK(n && n <= (size_t(1) << 22));
        const size_t width = std::min(n, size_t(1) << 15);
        const size_t layers = (n + width - 1) / width;
        std::vector<size_t> widths;
        for (size_t first = 0; first < n; first += size_t(1) << 20)
            widths.push_back(std::min(n - first, size_t(1) << 20));
        const size_t bank_cap = argc > 8 ? std::stoull(argv[8]) : 0;
        prep_options o{party,     workers, port,    nullptr,
                       n + width, n,       bank_cap};
        o.mode = protocol;
        if (protocol == PREP_LEAKY) {
            o.product_widths = widths.data();
            o.product_calls = widths.size();
        }
        const auto begin = std::chrono::steady_clock::now();
        prep_session *s = prep_create(&o);
        CHECK(s);
        const auto generation =
            std::chrono::duration<double>(
                std::chrono::steady_clock::now() - begin)
                .count();
        prep_stats raw{};
        prep_get_stats(s, &raw);
        Bits a(n), b(n), product(n), outputs(n);
        // Public seeded random graph: 32 XOR/AND layers at the main size.
        // Each AND output gets a fresh mask, so all mask inputs can be
        // assembled before any mask product is computed.
        Bits previous(prep_masks(s), prep_masks(s) + width);
        for (size_t layer = 0; layer < layers; ++layer) {
            const size_t first = layer * width,
                         count = std::min(width, n - first);
            for (size_t j = 0; j < count; ++j) {
                a[first + j] = prep_xor(previous[random64() % width],
                                        previous[random64() % width]);
                b[first + j] = prep_xor(previous[random64() % width],
                                        previous[random64() % width]);
                outputs[first + j] = prep_masks(s)[width + first + j];
            }
            for (size_t j = 0; j < count; ++j)
                previous[j] = outputs[first + j];
        }
        if (protocol == PREP_LEAKY) {
            size_t first = 0;
            for (size_t count : widths) {
                CHECK(prep_multiply(s, count, a.data() + first,
                                    b.data() + first,
                                    product.data() + first) == 0);
                first += count;
            }
        } else {
            CHECK(prep_multiply(s, n, a.data(), b.data(),
                                product.data()) == 0);
        }
        std::vector<gc_block> storage(6 * n);
        std::vector<uint8_t> packed(n);
        prep_material material{};
        for (unsigned g = 0; g < 2; ++g)
            CHECK(prep_pack(s, g, n, a.data(), b.data(), product.data(),
                            outputs.data(), storage.data(), packed.data(),
                            &material) == 0);
        const auto seconds = std::chrono::duration<double>(
                                 std::chrono::steady_clock::now() - begin)
                                 .count();
        prep_stats stats{};
        prep_get_stats(s, &stats);
        std::printf("RAW party=%u sent=%llu received=%llu seconds=%.9f\n",
                    party, (unsigned long long)raw.sent,
                    (unsigned long long)raw.received, generation);
        std::printf(
            "STATS party=%u n=%zu workers=%u sent=%llu received=%llu "
            "seconds=%.9f generation=%.9f batch=%zu batches=%zu "
            "candidates=%zu B=%u T=%u t=%llu cut=%llu log2corr=%.9f "
            "log2leak=%.9f prep=%s ssp=%u calls=%zu layers=%zu "
            "width=%zu planned_cots=%llu predicted_bank_bytes=%llu\n",
            party, n, workers, (unsigned long long)stats.sent,
            (unsigned long long)stats.received, seconds, generation,
            stats.batch, stats.batches, stats.candidates, stats.combine,
            stats.sacrifice, (unsigned long long)stats.prime,
            (unsigned long long)stats.cut, stats.log2_correctness,
            stats.log2_leakage, protocol == PREP_LEAKY ? "leaky" : "bank",
            stats.statistical_bits, stats.product_calls, layers, width,
            (unsigned long long)stats.planned_cots,
            (unsigned long long)stats.predicted_triple_bytes);
        const prep_phase phases[] = {
            stats.control,        stats.setup,           stats.mask_cots,
            stats.candidate_cots, stats.triple_protocol, stats.products,
            stats.openings};
        const char *names[] = {
            "control",         "setup",    "mask_cots", "candidate_cots",
            "triple_protocol", "products", "openings"};
        uint64_t sent = 0, received = 0;
        for (size_t k = 0; k < 7; ++k) {
            const auto p = phases[k];
            sent += p.sent;
            received += p.received;
            std::printf(
                "PHASE party=%u name=%s sent=%llu received=%llu "
                "seconds=%.9f\n",
                party, names[k], (unsigned long long)p.sent,
                (unsigned long long)p.received, p.seconds);
        }
        CHECK(sent == stats.sent && received == stats.received);
        const size_t sample = std::min(n, size_t(4096));
        const size_t payload =
            measure_wrk_payload(s, party, sample, a.data(), b.data(),
                                product.data(), outputs.data());
        std::printf(
            "TABLES party=%u sample=%zu sample_wrk_bytes=%zu "
            "wrk_bytes=%zu krrw_rows_bytes=%zu krrw_full_bytes=%zu\n",
            party, sample, payload, prep_wrk_payload_size(n), 32 * n,
            32 * n + (n + 7) / 8);
        prep_destroy(s);
        return 0;
    }
    auto c = circuit(argv[4]);
    const bool distinct = std::strcmp(argv[4], "random") != 0;
    gc_circuit other{};
    if (distinct)
        other = circuit("random");
    prep_options o{party,
                   workers,
                   port,
                   nullptr,
                   c.inputs + c.ands + other.inputs + other.ands,
                   c.ands + other.ands,
                   0};
    const size_t calls[] = {c.ands, other.ands};
    o.mode = protocol;
    if (protocol == PREP_LEAKY) {
        o.product_widths = calls;
        o.product_calls = distinct ? 2 : 1;
    }
    prep_session *s = prep_create(&o);
    CHECK(s);
    CHECK((prep_delta(s).lo & 7) == (party ? 5U : 3U));
    const int stale = mode.size() == 4 && mode.compare(0, 3, "aux") == 0 &&
                              mode[3] >= '0' && mode[3] <= '3' &&
                              party == 0
                          ? mode[3] - '0'
                          : -1;
    Prepared p = prepare(s, c, mode == "mac" && party == 0, 0, stale);
    Prepared q;
    if (distinct)
        q = prepare(s, other, false, c.inputs + c.ands);
    CHECK(prep_multiply(s, 1, p.a.data(), p.b.data(), p.product.data()) ==
          -1);
    tdec_net_t net{};
    CHECK(party == 0 ? tdec_net_tcp_server(&net, "127.0.0.1", port + 10,
                                           party) == 0
                     : tdec_net_tcp_connect(&net, "127.0.0.1", port + 10,
                                            party, 10000) == 0);
    gc_backend backend = GC_AUTO;
    if (argc > 6 && std::string(argv[6]) == "ref")
        backend = GC_REF;
    if (argc > 6 && std::string(argv[6]) == "avx2")
        backend = GC_AVX2;
    for (unsigned j = 0; j < 2; ++j) {
        const unsigned garbler = (j + (mode == "row_reverse")) % 2;
        run(s, &net, party, garbler, c, p, mode != "krrw",
            mode.compare(0, 3, "row") == 0, backend);
        if (distinct)
            run(s, &net, party, 1 - garbler, other, q, mode != "krrw",
                false, backend, 1);
    }
    tdec_net_close(&net);
    prep_destroy(s);
    gc_circuit_free(&c);
    gc_circuit_free(&other);
    return 0;
}
