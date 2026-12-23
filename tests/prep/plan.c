#include <math.h>
#include <stdio.h>

#include "prep.h"

#define CHECK(x)                                                 \
    do {                                                         \
        if (!(x)) {                                              \
            fprintf(stderr, "failed: %s at %d\n", #x, __LINE__); \
            return 1;                                            \
        }                                                        \
    } while (0)

static double log2_add(double a, double b)
{
    double m = fmax(a, b);
    return m + log2(exp2(a - m) + exp2(b - m));
}

static double whole_bound(prep_stats p)
{
    double err = -INFINITY;
    if (p.star_batches > 0) {
        double e = log2((double)p.star_batches) +
                   log2_add(p.star_log2_correctness, p.star_log2_leakage);
        err = e;
    }
    if (p.batches > 0) {
        double e = log2((double)p.batches) +
                   log2_add(p.log2_correctness, p.log2_leakage);
        err = p.star_batches > 0 ? log2_add(err, e) : e;
    }
    return err;
}

int main(void)
{
    prep_stats small, large, capped, padded;
    CHECK(prep_bank_plan(1U << 20, 0, &small) == 0);
    CHECK(prep_bank_plan(1U << 22, 0, &large) == 0);
    CHECK(prep_bank_plan(1U << 20, 1U << 18, &capped) == 0);
    CHECK(prep_bank_plan(600000, 0, &padded) == 0);
    CHECK(small.batch == (1U << 20) && small.batches == 1);
    CHECK(small.combine == 5 && small.sacrifice == 4);
    CHECK(large.batch == (1U << 21) && large.batches == 2);
    CHECK(large.combine == 4 && large.sacrifice == 4);
    CHECK(capped.batch <= (1U << 18));
    CHECK(small.predicted_triple_bytes < capped.predicted_triple_bytes);
    CHECK(whole_bound(small) <= -65 && whole_bound(large) <= -65);
    CHECK(whole_bound(capped) <= -65 && whole_bound(padded) <= -65);
    CHECK(padded.batch * padded.batches >= 600000);
    CHECK(small.predicted_triple_bytes / (double)(1U << 20) + .5 < 20);
    CHECK(large.predicted_triple_bytes / (double)(1U << 22) + .5 < 20);
    CHECK(prep_bank_plan(1U << 28, 0, &small) == -1);
    CHECK(prep_bank_plan(1, 1U << 23, &small) == -1);
    CHECK(prep_bank_plan(0, 0, &small) == 0 && small.batches == 0);

    /* Two-kind (star + scalar) planner checks across parameter sets. */
    struct {
        const char *name;
        size_t slots, stars, scalars;
        int expect_stars;
    } cases[] = {
        {"512-E-B16", 16, 3877168, 3144143, 1},
        {"512-A-B16", 16, 2409776, 2414031, 1},
        {"768-E-B16", 16, 4713584, 3955135, 1},
        {"768-A-B16", 16, 2508912, 2856383, 1},
        {"1024-E-B16", 16, 6036944, 5014319, 0},
        {"1024-A-B16", 16, 3094992, 3546927, 0},
        {"512-E-B8", 8, 1955288, 1588551, 1},
        {"512-E-B2", 2, 513878, 421857, 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        prep_stats base, mixed;
        size_t total = 2 * cases[i].stars + cases[i].scalars;
        CHECK(prep_bank_plan(total, 0, &base) == 0);
        CHECK(prep_bank_plan_mixed(cases[i].stars, cases[i].scalars, 0, 0,
                                   &mixed) == 0);
        CHECK(whole_bound(mixed) <= -65.0);
        CHECK(fabs(mixed.total_log2_error - whole_bound(mixed)) < 1e-9);
        uint64_t base_pop = base.candidates / base.batches;
        CHECK(mixed.peak_candidate_bytes <= 5 * base_pop * 32);
        if (cases[i].expect_stars) {
            CHECK(mixed.star_batches > 0);
            CHECK(mixed.star_combine == 4 && mixed.combine == 4);
            CHECK(mixed.star_candidates / mixed.star_batches <= base_pop);
            CHECK(mixed.star_batch * mixed.star_batches >= cases[i].stars);
            CHECK(mixed.batch * mixed.batches >= cases[i].scalars);
            CHECK(mixed.predicted_triple_bytes <
                  base.predicted_triple_bytes);
        } else {
            /* Falls back to scalar-only instead of exceeding the memory
             * bound or dropping to B=5. */
            CHECK(mixed.star_batches == 0);
            CHECK(mixed.batches == base.batches);
            CHECK(mixed.batch == base.batch);
        }
        printf(
            "%-10s star=%zux%zu(B=%u,T=%u) sc=%zux%zu(B=%u,T=%u) "
            "err=2^%.2f bytes=%.3fMB/s(base=%.3f) cand=%.2fGB\n",
            cases[i].name, mixed.star_batches, mixed.star_batch,
            mixed.star_combine, mixed.star_sacrifice, mixed.batches,
            mixed.batch, mixed.combine, mixed.sacrifice,
            mixed.total_log2_error,
            (double)mixed.predicted_triple_bytes / (double)cases[i].slots /
                1e6,
            (double)base.predicted_triple_bytes / (double)cases[i].slots /
                1e6,
            (double)mixed.peak_candidate_bytes / 1e9);
    }
    /* Forced star plan on small input (used by tests). */
    prep_stats forced;
    CHECK(prep_bank_plan_mixed(513878, 421857, 0, 1, &forced) == 0);
    CHECK(forced.star_batches >= 1 && forced.batches >= 1);
    CHECK(whole_bound(forced) <= -65.0);
    /* Star-only plan (zero scalars). */
    prep_stats star_only;
    CHECK(prep_bank_plan_mixed(1000, 0, 0, 1, &star_only) == 0);
    CHECK(star_only.star_batches == 1 && star_only.batches == 0);
    CHECK(star_only.star_batch >= 1000);
    CHECK(whole_bound(star_only) <= -65.0);
    /* Reject out-of-range inputs. */
    CHECK(prep_bank_plan_mixed((size_t)1U << 27, 0, 0, 0, &forced) == -1);
    CHECK(prep_bank_plan_mixed(1, (size_t)1U << 27, 0, 0, &forced) == -1);
    CHECK(prep_bank_plan_mixed(0, 0, 0, 0, &forced) == 0 &&
          forced.star_batches == 0 && forced.batches == 0);
    return 0;
}
