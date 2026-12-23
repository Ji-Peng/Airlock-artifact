#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "prep.h"

#define CHECK(x)                                                        \
    do {                                                                \
        if (!(x)) {                                                     \
            std::fprintf(stderr, "check failed: %s:%d: %s\n", __FILE__, \
                         __LINE__, #x);                                 \
            std::exit(2);                                               \
        }                                                               \
    } while (0)

static void run_mixed_check(unsigned party, unsigned port, unsigned workers,
                            size_t n_stars, size_t n_scalars, size_t batch,
                            uint8_t force_stars, bool expect_star_bank)
{
    const size_t n_masks = 3 * n_stars + 2 * n_scalars + 16;
    prep_options o{};
    o.party = party;
    o.workers = workers;
    o.port = port;
    o.masks = n_masks;
    o.triples = n_scalars;
    o.stars = n_stars;
    o.batch = batch;
    o.mode = PREP_BANK;
    o.force_stars = force_stars;

    prep_session *s = prep_create(&o);
    CHECK(s != nullptr);

    prep_stats st{};
    prep_get_stats(s, &st);
    if (expect_star_bank) {
        CHECK(st.star_batches >= 1);
    } else {
        CHECK(st.star_batches == 0);
    }
    CHECK(st.total_log2_error <= -65.0);

    const prep_bit *m = prep_masks(s);
    std::vector<prep_bit> a0(n_stars), a1(n_stars), b0(n_stars), b1(n_stars),
        p0(n_stars), p1(n_stars);
    for (size_t k = 0; k < n_stars; ++k) {
        // Combine masks with prep_xor so inputs are non-trivial linear combos.
        prep_bit a = prep_xor(m[k], m[(k + 7) % n_masks]);
        a0[k] = a;
        a1[k] = a;
        b0[k] = m[n_stars + k];
        b1[k] = m[2 * n_stars + k];
    }
    // Split star consumption across two calls when n_stars >= 4.
    const size_t split = n_stars >= 4 ? n_stars / 3 : n_stars;
    if (split > 0) {
        CHECK(prep_multiply_stars(s, split, a0.data(), a1.data(), b0.data(),
                                  b1.data(), p0.data(), p1.data()) == 0);
    }
    if (n_stars > split) {
        CHECK(prep_multiply_stars(s, n_stars - split, a0.data() + split,
                                  a1.data() + split, b0.data() + split,
                                  b1.data() + split, p0.data() + split,
                                  p1.data() + split) == 0);
    }

    std::vector<prep_bit> sa(n_scalars), sb(n_scalars), sp(n_scalars);
    for (size_t k = 0; k < n_scalars; ++k) {
        sa[k] = m[3 * n_stars + k];
        sb[k] = m[3 * n_stars + n_scalars + k];
    }
    if (n_scalars > 0) {
        CHECK(prep_multiply(s, n_scalars, sa.data(), sb.data(), sp.data()) ==
              0);
    }

    // Open all inputs and products and verify algebraic correctness.
    std::vector<uint8_t> oa(n_stars), ob0(n_stars), ob1(n_stars),
        op0(n_stars), op1(n_stars);
    if (n_stars > 0) {
        CHECK(prep_open(s, n_stars, a0.data(), oa.data()) == 0);
        CHECK(prep_open(s, n_stars, b0.data(), ob0.data()) == 0);
        CHECK(prep_open(s, n_stars, b1.data(), ob1.data()) == 0);
        CHECK(prep_open(s, n_stars, p0.data(), op0.data()) == 0);
        CHECK(prep_open(s, n_stars, p1.data(), op1.data()) == 0);
        for (size_t k = 0; k < n_stars; ++k) {
            CHECK(op0[k] == (oa[k] & ob0[k]));
            CHECK(op1[k] == (oa[k] & ob1[k]));
        }
    }
    if (n_scalars > 0) {
        std::vector<uint8_t> osa(n_scalars), osb(n_scalars), osp(n_scalars);
        CHECK(prep_open(s, n_scalars, sa.data(), osa.data()) == 0);
        CHECK(prep_open(s, n_scalars, sb.data(), osb.data()) == 0);
        CHECK(prep_open(s, n_scalars, sp.data(), osp.data()) == 0);
        for (size_t k = 0; k < n_scalars; ++k) {
            CHECK(osp[k] == (osa[k] & osb[k]));
        }
    }

    prep_get_stats(s, &st);
    CHECK(st.triple_protocol.sent + st.triple_protocol.received ==
          st.predicted_triple_bytes);
    prep_destroy(s);
}

static void run_mismatch_check(unsigned party, unsigned port,
                               unsigned workers, uint8_t force_stars)
{
    prep_options o{};
    o.party = party;
    o.workers = workers;
    o.port = port;
    o.masks = 16;
    o.triples = 0;
    o.stars = 4;
    o.mode = PREP_BANK;
    o.force_stars = force_stars;
    prep_session *s = prep_create(&o);
    CHECK(s != nullptr);
    const prep_bit *m = prep_masks(s);
    prep_bit a0[4] = {m[0], m[1], m[2], m[3]};
    prep_bit a1[4] = {m[0], m[1], m[5], m[3]};  // Deliberate mismatch at k=2.
    prep_bit b0[4] = {m[4], m[5], m[6], m[7]};
    prep_bit b1[4] = {m[8], m[9], m[10], m[11]};
    prep_bit p0[4], p1[4];
    (void)prep_multiply_stars(s, 4, a0, a1, b0, b1, p0, p1);
    // Must have aborted inside prep_multiply_stars before reaching here.
    CHECK(false);
}

int main(int argc, char **argv)
{
    CHECK(argc >= 4);
    const unsigned party = std::stoul(argv[1]);
    const unsigned port = std::stoul(argv[2]);
    const std::string mode = argv[3];
    const unsigned workers = argc > 4 ? std::stoul(argv[4]) : 2;

    if (mode == "correct") {
        run_mixed_check(party, port, workers, 256, 0, 0, 1, true);
        run_mixed_check(party, port + 4, workers, 128, 64, 0, 1, true);
        run_mixed_check(party, port + 8, workers, 250, 150, 100, 1, true);
        run_mixed_check(party, port + 12, workers, 128, 64, 0, 0, false);
        std::printf("PASS party=%u mode=correct\n", party);
        return 0;
    }
    if (mode == "hook") {
        run_mixed_check(party, port, workers, 64, 0, 0, 1, true);
        std::printf("PASS party=%u mode=hook\n", party);
        return 0;
    }
    if (mode == "mismatch_star") {
        run_mismatch_check(party, port, workers, 1);
        return 0;
    }
    if (mode == "mismatch_fallback") {
        run_mismatch_check(party, port, workers, 0);
        return 0;
    }
    CHECK(false);
    return 1;
}
