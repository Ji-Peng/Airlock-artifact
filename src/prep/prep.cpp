#include "prep.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <vector>

#include "emp-ag/backend/ashare/ashare_gen.h"
#include "emp-ag/backend/triple/cut_and_choose_star_triples.h"
#include "emp-ag/backend/triple/cut_and_choose_triples.h"
#include "emp-ag/backend/triple/leaky_and_prep.h"

using namespace emp;
namespace ag = emp::ag;
namespace {
// The larger Ferret set halves the correlated-OT traffic per output at
// the same estimated LPN security as the library default.
using NativeGenerator =
    ag::AShareGen<2, ag::SilentFerretMint<2, emp::tuning::ferret_b13>>;
using Clock = std::chrono::steady_clock;
// Combined bank error uses half the 2^-64 session budget; the remaining
// half covers authentication/check events under the API limits.
constexpr unsigned kBankSecurity = 65;
prep_phase phase_since(NetIOMP<2> &io, NetTraffic before,
                       Clock::time_point start)
{
    auto t = io.traffic();
    return {t.sent - before.sent, t.received - before.received,
            std::chrono::duration<double>(Clock::now() - start).count()};
}
void add_phase(prep_phase &a, prep_phase b)
{
    a.sent += b.sent;
    a.received += b.received;
    a.seconds += b.seconds;
}
// The two-party source seam measures COT draws without altering their
// protocol, layout, or check ordering. Native construction is timed by its
// caller, separately from these draws.
class Generator final : public ag::AShareSource<2> {
    NetIOMP<2> &io_;
    NativeGenerator source_;
    template <class F>
    void meter(F f)
    {
        auto before = io_.traffic();
        auto begin = Clock::now();
        f();
        add_phase(draws, phase_since(io_, before, begin));
    }

   public:
    prep_phase draws{};
    Generator(NetIOMP<2> *io, ThreadPool *pool, int party, block sid,
              int64_t cots)
        : io_(*io),
          source_(io, pool, party, nullptr, sid, BaseOtKind::BMM, cots,
                  cots)
    {
    }
    block delta() const override
    {
        return source_.delta();
    }
    void compute(BlockVec m[3], BlockVec k[3], int n) override
    {
        meter([&] { source_.compute(m, k, n); });
    }
    void compute_deferred(BlockVec m[3], BlockVec k[3], int n) override
    {
        meter([&] { source_.compute_deferred(m, k, n); });
    }
    void fold_check2(block coin) override
    {
        meter([&] { source_.fold_check2(coin); });
    }
    void maybe_flush_cot_check() override
    {
        meter([&] { source_.maybe_flush_cot_check(); });
    }
    bool cots_unchecked() const override
    {
        return source_.cots_unchecked();
    }
    bool check2_pending() const override
    {
        return source_.check2_pending();
    }
    ag::PendingCheck2 take_pending_check2() override
    {
        return source_.take_pending_check2();
    }
    void settle_check2() override
    {
        meter([&] { source_.settle_check2(); });
    }
    void draw_cots(int p, bool sender, block *out, int64_t n) override
    {
        meter([&] { source_.draw_cots(p, sender, out, n); });
    }
};
uint64_t bank_bytes(const ag::CutAndChooseParams &p)
{
    const uint64_t opens =
        3 * p.cut + 2 * p.t * (p.T - 1) + p.ell * (p.B - 1);
    return 4 * ((p.pop + 7) / 8) + 2 * ((opens + 7) / 8) +
           4 * ag::FsHash::DIGEST_SIZE + 64;
}
uint64_t star_bank_bytes(const ag::CutAndChooseParams &p)
{
    const uint64_t opens =
        5 * p.cut + 3 * p.t * (p.T - 1) + 2 * p.ell * (p.B - 1);
    return 4 * ((2 * p.pop + 7) / 8) + 2 * ((opens + 7) / 8) +
           4 * ag::FsHash::DIGEST_SIZE + 64;
}
struct KindPlan {
    ag::CutAndChooseParams p{};
    size_t banks = 0;
    uint64_t bytes = UINT64_MAX;
};
// Find the cheapest single-kind bank width in [ceil(n/banks), high] for
// fixed bank count and per-bank statistical target, testing padding widths
// that cross a (B, T) threshold while keeping candidate aShares within
// max_cand_shares.
KindPlan plan_one_kind(size_t n, size_t banks, double target, size_t cap,
                       uint64_t max_cand_shares, bool star)
{
    KindPlan best{};
    if (!n || !banks)
        return best;
    const size_t width = (n + banks - 1) / banks;
    const size_t high =
        banks == 1 ? cap : std::min(cap, (n - 1) / (banks - 1));
    if (width > high)
        return best;
    const uint64_t share_mult = star ? 5 : 3;
    auto bytes_of = [&](const ag::CutAndChooseParams &p) {
        return banks * (star ? star_bank_bytes(p) : bank_bytes(p));
    };
    auto consider = [&](size_t w) {
        auto p = ag::cut_and_choose_params(w, target);
        if (p.pop == 0)
            return;
        if (share_mult * uint64_t(p.pop) > max_cand_shares)
            return;
        const uint64_t bytes = bytes_of(p);
        if (bytes >= best.bytes)
            return;
        best.p = p;
        best.banks = banks;
        best.bytes = bytes;
    };
    consider(width);
    for (int B = 2; B <= 128; ++B) {
        if (max_cand_shares < UINT64_MAX &&
            share_mult * uint64_t(B) * 2 * uint64_t(width) > max_cand_shares)
            break;
        if (ag::bucket_log2_leakage(B, std::log2(double(high))) >= -target)
            continue;
        for (int T = 2; T <= 128; ++T) {
            const double lb =
                star ? (1.75 * double(B * T) - 0.25 * double(B) - 0.5)
                     : (double(B * T) - 0.25 * double(B) - 0.25);
            if (double(banks) * double(width) * lb >= double(best.bytes))
                break;
            size_t bt_high = high;
            if (max_cand_shares < UINT64_MAX) {
                const uint64_t denom =
                    share_mult * uint64_t(B) * uint64_t(T);
                const uint64_t max_w = max_cand_shares / denom;
                if (max_w < width)
                    break;
                if (max_w < bt_high)
                    bt_high = size_t(max_w);
            }
            auto feasible = [&](size_t w) {
                int64_t t = int64_t(B) * w;
                while (!ag::cut_and_choose_is_prime(t))
                    ++t;
                int64_t cut = std::max<int64_t>(
                    T, int64_t(std::ceil(3 * std::log2(double(t)))));
                double corr = ag::cut_and_choose_log2_add(
                    (1.0 - T) * std::log2(double(t)),
                    -ag::cut_and_choose_log2_binomial(t * T + cut, cut));
                return ag::cut_and_choose_log2_add(
                           corr, ag::bucket_log2_leakage(
                                     B, std::log2(double(w)))) <= -target;
            };
            if (!feasible(bt_high))
                continue;
            size_t lo = width, hi = bt_high;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (feasible(mid))
                    hi = mid;
                else
                    lo = mid + 1;
            }
            consider(lo);
        }
    }
    return best;
}
double kind_relaxed_mult(size_t width, double target, bool star)
{
    double relaxed = std::numeric_limits<double>::infinity();
    for (int B = 2; B <= 128; ++B) {
        if (ag::bucket_log2_leakage(B, std::log2(double(width))) >= -target)
            continue;
        const int T = std::max(
            2, int(std::floor(target / std::log2(2.0 * B * width))) + 2);
        const double lb =
            star ? (1.75 * double(B * T) - 0.25 * double(B) - 0.5)
                 : (double(B * T) - 0.25 * double(B) - 0.25);
        relaxed = std::min(relaxed, lb);
    }
    return relaxed;
}
prep_stats assemble_plan(const KindPlan &star, const KindPlan &scalar)
{
    prep_stats out{};
    const uint64_t star_bytes = star.banks ? star.bytes : 0;
    const uint64_t scalar_bytes = scalar.banks ? scalar.bytes : 0;
    if (scalar.banks) {
        out.batch = size_t(scalar.p.ell);
        out.batches = scalar.banks;
        out.candidates = scalar.banks * size_t(scalar.p.pop);
        out.combine = scalar.p.B;
        out.sacrifice = scalar.p.T;
        out.prime = scalar.p.t;
        out.cut = scalar.p.cut;
        out.log2_correctness = scalar.p.log2_correctness;
        out.log2_leakage = scalar.p.log2_leakage;
    }
    if (star.banks) {
        out.star_batch = size_t(star.p.ell);
        out.star_batches = star.banks;
        out.star_candidates = star.banks * size_t(star.p.pop);
        out.star_combine = star.p.B;
        out.star_sacrifice = star.p.T;
        out.star_prime = star.p.t;
        out.star_cut = star.p.cut;
        out.star_log2_correctness = star.p.log2_correctness;
        out.star_log2_leakage = star.p.log2_leakage;
    }
    out.predicted_triple_bytes = star_bytes + scalar_bytes;
    double err = -INFINITY;
    if (star.banks) {
        const double e =
            std::log2(double(star.banks)) +
            ag::cut_and_choose_log2_add(star.p.log2_correctness,
                                        star.p.log2_leakage);
        err = e;
    }
    if (scalar.banks) {
        const double e =
            std::log2(double(scalar.banks)) +
            ag::cut_and_choose_log2_add(scalar.p.log2_correctness,
                                        scalar.p.log2_leakage);
        err = star.banks ? ag::cut_and_choose_log2_add(err, e) : e;
    }
    out.total_log2_error = err;
    const uint64_t star_mem =
        star.banks ? uint64_t(5) * uint64_t(star.p.pop) * 32 : 0;
    const uint64_t scalar_mem =
        scalar.banks ? uint64_t(3) * uint64_t(scalar.p.pop) * 32 : 0;
    out.peak_candidate_bytes = std::max(star_mem, scalar_mem);
    out.statistical_bits = kBankSecurity;
    return out;
}
// Compare balanced bank counts under the caller's memory cap. The relaxed
// prime upper bound gives a lower traffic bound for all later counts, so
// search stops once they cannot improve the selected plan.
prep_stats bank_plan_capped(size_t n, size_t cap)
{
    prep_stats best{};
    if (!n)
        return best;
    uint64_t best_bytes = UINT64_MAX;
    KindPlan best_kind{};
    const uint64_t fixed = 4 * ag::FsHash::DIGEST_SIZE + 64;
    for (size_t banks = (n + cap - 1) / cap; banks <= n; ++banks) {
        const size_t width = (n + banks - 1) / banks;
        const double target =
            ag::cut_and_choose_declared_target(kBankSecurity, banks);
        const double relaxed = kind_relaxed_mult(width, target, false);
        if (double(n) * relaxed + double(banks) * fixed >=
            double(best_bytes))
            break;
        KindPlan kp =
            plan_one_kind(n, banks, target, cap, UINT64_MAX, false);
        if (kp.banks && kp.bytes < best_bytes) {
            best_bytes = kp.bytes;
            best_kind = kp;
        }
    }
    return best_kind.banks ? assemble_plan({}, best_kind) : best;
}
// Two-kind (star + scalar) planner under one declared batch count K =
// ks + kc, one 2^-65 total error budget, and an optional per-bank
// candidate-aShare cap. When force_stars is false, also evaluates
// scalar-only for all 2*n_star + n_scalar products and refuses a two-kind
// plan that costs more wire bytes (bank + Beaver openings) or drops a kind
// to B >= 5 while scalar-only stays at B <= 4.
prep_stats bank_plan_mixed_capped(size_t n_star, size_t n_scalar,
                                  size_t cap, uint64_t max_cand_shares,
                                  bool force_stars)
{
    if (!n_star)
        return bank_plan_capped(n_scalar, cap);
    const uint64_t fixed = 4 * ag::FsHash::DIGEST_SIZE + 64;
    uint64_t best_bytes = UINT64_MAX;
    KindPlan best_star{}, best_scalar{};
    const size_t ks_min = (n_star + cap - 1) / cap;
    const size_t kc_min = n_scalar ? (n_scalar + cap - 1) / cap : 0;
    for (size_t ks = ks_min; ks <= n_star; ++ks) {
        const size_t w_star = (n_star + ks - 1) / ks;
        const double target_min =
            ag::cut_and_choose_declared_target(kBankSecurity, ks + kc_min);
        const double lb_star =
            double(n_star) * kind_relaxed_mult(w_star, target_min, true) +
            double(ks) * fixed;
        if (lb_star >= double(best_bytes))
            break;
        if (!n_scalar) {
            KindPlan ps = plan_one_kind(n_star, ks, target_min, cap,
                                        max_cand_shares, true);
            if (ps.banks && ps.bytes < best_bytes) {
                best_bytes = ps.bytes;
                best_star = ps;
                best_scalar = {};
            }
            continue;
        }
        // Skip ks entirely if even the loosest target has no feasible
        // star bank under the memory bound.
        if (max_cand_shares < UINT64_MAX &&
            !plan_one_kind(n_star, ks, target_min, cap, max_cand_shares,
                           true)
                 .banks)
            continue;
        for (size_t kc = kc_min; kc <= n_scalar; ++kc) {
            const size_t K = ks + kc;
            const size_t w_sc = (n_scalar + kc - 1) / kc;
            const double target =
                ag::cut_and_choose_declared_target(kBankSecurity, K);
            const double lb =
                double(n_star) * kind_relaxed_mult(w_star, target, true) +
                double(n_scalar) * kind_relaxed_mult(w_sc, target, false) +
                double(K) * fixed;
            if (lb >= double(best_bytes))
                break;
            KindPlan ps = plan_one_kind(n_star, ks, target, cap,
                                        max_cand_shares, true);
            if (!ps.banks || ps.bytes >= best_bytes)
                continue;
            KindPlan pc = plan_one_kind(n_scalar, kc, target, cap,
                                        max_cand_shares, false);
            if (!pc.banks)
                continue;
            if (ps.bytes + pc.bytes < best_bytes) {
                best_bytes = ps.bytes + pc.bytes;
                best_star = ps;
                best_scalar = pc;
            }
        }
    }
    prep_stats two_kind =
        best_star.banks ? assemble_plan(best_star, best_scalar)
                        : prep_stats{};
    if (force_stars)
        return two_kind;
    const size_t total_products = 2 * n_star + n_scalar;
    const prep_stats scalar_only = bank_plan_capped(total_products, cap);
    if (!two_kind.star_batches)
        return scalar_only;
    const bool two_kind_b5 =
        two_kind.star_combine >= 5 ||
        (two_kind.batches > 0 && two_kind.combine >= 5);
    if (two_kind_b5 && scalar_only.batches > 0 && scalar_only.combine <= 4)
        return scalar_only;
    const uint64_t beaver_two =
        2 * ((3 * uint64_t(n_star) + 2 * uint64_t(n_scalar) + 7) / 8);
    const uint64_t beaver_sc =
        2 * ((2 * uint64_t(total_products) + 7) / 8);
    if (scalar_only.predicted_triple_bytes + beaver_sc <=
        two_kind.predicted_triple_bytes + beaver_two)
        return scalar_only;
    return two_kind;
}
prep_stats bank_plan(size_t n, size_t cap);
// Without a caller cap, bound every star bank's candidate count to at most
// the scalar-only baseline's widest bank (pop_star <= pop_base, and each
// bank at most 5 * pop_base candidate aShares) so large instances split
// stars across multiple banks instead of inflating peak memory; then take
// the narrowest width whose traffic is within 0.1% of the cheapest plan
// under that memory bound.
prep_stats bank_plan_mixed(size_t n_star, size_t n_scalar, size_t cap,
                           bool force_stars)
{
    if (cap)
        return bank_plan_mixed_capped(n_star, n_scalar, cap, UINT64_MAX,
                                      force_stars);
    const size_t top = size_t(1) << 22;
    uint64_t max_cand_shares = UINT64_MAX;
    if (n_star) {
        const prep_stats base = bank_plan(2 * n_star + n_scalar, 0);
        if (base.batches) {
            const uint64_t base_pop =
                uint64_t(base.candidates) / uint64_t(base.batches);
            max_cand_shares = uint64_t(5) * base_pop;
        }
    }
    const prep_stats cheapest = bank_plan_mixed_capped(
        n_star, n_scalar, top, max_cand_shares, force_stars);
    if (!n_star && !n_scalar)
        return cheapest;
    const uint64_t limit = cheapest.predicted_triple_bytes +
                           cheapest.predicted_triple_bytes / 1000;
    const bool want_stars = cheapest.star_batches > 0;
    const unsigned max_star_b = cheapest.star_combine;
    const unsigned max_sc_b = cheapest.combine;
    size_t lo = size_t(1) << 16, hi = top;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const prep_stats p = bank_plan_mixed_capped(
            n_star, n_scalar, mid, max_cand_shares, force_stars);
        const bool ok = (p.star_batches > 0) == want_stars &&
                        p.predicted_triple_bytes <= limit &&
                        (!want_stars || p.star_combine <= max_star_b) &&
                        (!p.batches || p.combine <= max_sc_b);
        if (ok)
            hi = mid;
        else
            lo = mid + 1;
    }
    return bank_plan_mixed_capped(n_star, n_scalar, lo, max_cand_shares,
                                  force_stars);
}
prep_stats bank_plan(size_t n, size_t cap)
{
    return bank_plan_mixed(0, n, cap, false);
}
block eb(gc_block b)
{
    block v;
    std::memcpy(&v, &b, 16);
    return v;
}
gc_block cb(block b)
{
    gc_block v;
    std::memcpy(&v, &b, 16);
    return v;
}
gc_block pin(gc_block x, unsigned owner)
{
    x.lo &= ~UINT64_C(6);
    x.lo |= (x.lo & 1) << (owner ? 2 : 1);
    return x;
}
prep_bit convert(block mac, block key, unsigned party)
{
    return {pin(cb(mac), 1 - party), pin(cb(key), party),
            static_cast<uint8_t>(getLSB(mac)),
            static_cast<uint8_t>(((cb(mac).lo >> 1) & 3) |
                                 (((cb(key).lo >> 1) & 3) << 2))};
}
block lift(gc_block mapped, uint8_t coordinate, unsigned owner)
{
    gc_block native = mapped;
    native.lo =
        (native.lo & ~UINT64_C(6)) | (uint64_t(coordinate & 3) << 1);
    expecting(gc_equal(pin(native, owner), mapped),
              "noncanonical mapped authentication");
    return eb(native);
}
prep_bit public_bit(gc_block native_delta, unsigned party, unsigned bit)
{
    gc_block mac{}, key{};
    if (bit & 1) {
        if (party == 1)
            mac.lo = 1;
        else
            key = gc_xor(native_delta, {1, 0});
    }
    return convert(eb(mac), eb(key), party);
}
}  // namespace
struct prep_session {
    unsigned party, native;
    ThreadPool pool;
    NetIOMP<2> io;
    PRG prg;
    block sid;
    gc_block delta;
    gc_block native_delta;
    prep_mode mode;
    std::vector<size_t> product_widths;
    std::unique_ptr<Generator> generator;
    std::unique_ptr<ag::LeakyAndPrep<2>> leaky;
    std::vector<prep_bit> masks;
    // BANK: banks are generated when products consume them, so at most
    // one bank of candidates and outputs is resident at a time. The banks
    // refer to the generator and are declared after it.
    std::unique_ptr<ag::CutAndChooseTriples<2>> bank;
    std::unique_ptr<ag::CutAndChooseStarTriples<2>> star_bank;
    size_t triples = 0;
    size_t stars = 0;
    size_t planned_scalar_batches = 0;
    size_t planned_star_batches = 0;
    prep_phase bank_total{};
    std::unique_ptr<ag::PairwiseOpenCheck<2>> checker;
    size_t used = 0;
    size_t stars_used = 0;
    uint64_t checked = 0;
    prep_stats stats{};
    void (*open_observer)(void *) = nullptr;
    void *open_observer_context = nullptr;
    Clock::time_point start = Clock::now();

    prep_session(const prep_options &o, const char *const *ips)
        : party(o.party),
          native(2 - o.party),
          pool(o.workers),
          io(native, o.port, ips)
    {
        const auto begin = Clock::now();
        start = begin;
        mode = o.mode;
        if (mode == PREP_LEAKY && o.product_calls)
            product_widths.assign(o.product_widths,
                                  o.product_widths + o.product_calls);
        const unsigned security =
            mode == PREP_BANK
                ? kBankSecurity
                : 66 + (mode == PREP_LEAKY && o.product_calls > 1
                            ? unsigned(std::ceil(
                                  std::log2(double(o.product_calls))))
                            : 0);
        stats.mode = mode;
        stats.statistical_bits = security;
        sid = ag::sampleRandom<2>(&io, &prg, &pool, native);
        if (mode == PREP_BANK) {
            auto selected = bank_plan_mixed(o.stars, o.triples, o.batch,
                                            o.force_stars != 0);
            selected.mode = mode;
            selected.statistical_bits = security;
            stats = selected;
        }
        const size_t batch = stats.batch, batches = stats.batches;
        const size_t star_batch = stats.star_batch,
                     star_batches = stats.star_batches;
        const size_t total_batches = batches + star_batches;
        // Agree the public plan before COT setup; no peer-dependent
        // allocation.
        // Upper bits bind the optional caller plan tag and packed-opening
        // wire version; low bits bind the public statistical target.
        const uint64_t plan[] = {
            o.masks,
            o.triples,
            o.stars,
            batch,
            batches,
            star_batch,
            star_batches,
            (uint64_t(o.plan_tag) << 40) | (UINT64_C(2) << 32) | 64,
            uint64_t(mode),
            product_widths.size()};
        uint64_t peer_plan[10];
        auto sending = pool.enqueue([&] {
            io.send_data(3 - native, plan, sizeof(plan));
            io.flush();
        });
        io.recv_data(3 - native, peer_plan, sizeof(peer_plan));
        sending.get();
        if (std::memcmp(plan, peer_plan, sizeof(plan)) != 0) {
            if (o.plan_mismatch)
                *o.plan_mismatch = 1;
            throw std::runtime_error("preprocessing plan mismatch");
        }
        sid = RO("prep:plan", sid)
                  .absorb(plan, sizeof(plan))
                  .squeeze_block();
        for (size_t width : product_widths) {
            const uint64_t mine = width;
            uint64_t theirs;
            auto send_width = pool.enqueue([&] {
                io.send_data(3 - native, &mine, sizeof(mine));
                io.flush();
            });
            io.recv_data(3 - native, &theirs, sizeof(theirs));
            send_width.get();
            expecting(mine == theirs,
                      "preprocessing product plan mismatch");
            sid = RO("prep:width", sid).absorb(mine).squeeze_block();
        }
        int64_t cots = static_cast<int64_t>(o.masks);
        const size_t eff_scalars =
            star_batches ? o.triples : (2 * o.stars + o.triples);
        if (star_batch) {
            for (auto d : ag::CutAndChooseStarTriples<2>::draws(
                     o.stars, kBankSecurity, star_batch, total_batches))
                cots += d;
        }
        if (batch) {
            for (auto d : ag::CutAndChooseTriples<2>::draws(
                     eff_scalars, kBankSecurity, batch, total_batches))
                cots += d;
        }
        for (size_t width : product_widths)
            for (auto d : ag::LeakyAndPrep<2>::draws(width, security))
                cots += d;
        stats.planned_cots = cots;
        auto before_setup = io.traffic();
        auto setup_begin = Clock::now();
        stats.control = {
            before_setup.sent, before_setup.received,
            std::chrono::duration<double>(setup_begin - begin).count()};
        generator =
            std::make_unique<Generator>(&io, &pool, native, sid, cots);
        stats.setup = phase_since(io, before_setup, setup_begin);
        auto before_masks = io.traffic();
        auto masks_begin = Clock::now();
        native_delta = cb(generator->delta());
        delta = pin(native_delta, party);
        BlockVec mac[3], key[3];
        generator->compute(mac, key, static_cast<int>(o.masks));
        generator->maybe_flush_cot_check();
        generator->settle_check2();
        stats.mask_cots = phase_since(io, before_masks, masks_begin);
        generator->draws = {};
        masks.resize(o.masks);
        const int peer = 3 - native;
        for (size_t k = 0; k < o.masks; ++k)
            masks[k] = convert(mac[peer][k], key[peer][k], party);
        // Release the raw mask shares before the banks: the banks refill
        // these buffers at their own width only.
        for (int i = 0; i < 3; ++i) {
            BlockVec().swap(mac[i]);
            BlockVec().swap(key[i]);
        }
        if (star_batch) {
            stars = o.stars;
            planned_star_batches = star_batches;
            star_bank = std::make_unique<ag::CutAndChooseStarTriples<2>>(
                &io, &pool, native, *generator, sid, kBankSecurity,
                star_batch, nullptr, total_batches);
        }
        if (batch) {
            triples = eff_scalars;
            planned_scalar_batches = batches;
            bank = std::make_unique<ag::CutAndChooseTriples<2>>(
                &io, &pool, native, *generator, sid, kBankSecurity, batch,
                nullptr, total_batches);
        }
        expecting(
            !generator->cots_unchecked() && !generator->check2_pending(),
            "preprocessing has unsettled checks");
        if (mode == PREP_LEAKY) {
            ag::AndPrepContext<2> context;
            context.io = &io;
            context.pool = &pool;
            context.party = native;
            context.ssp = security;
            context.session_id = sid;
            context.abit = generator.get();
            leaky = std::make_unique<ag::LeakyAndPrep<2>>(context);
            stats.log2_correctness = stats.log2_leakage = -INFINITY;
            for (size_t width : product_widths) {
                const unsigned B = ag::bucket_size(int(width), security);
                stats.combine = std::max(stats.combine, B);
                stats.candidates += B * width;
                stats.log2_leakage = ag::cut_and_choose_log2_add(
                    stats.log2_leakage,
                    ag::bucket_log2_leakage(B, std::log2(double(width))));
            }
            if (!product_widths.empty())
                stats.log2_correctness =
                    std::log2(double(product_widths.size())) - security;
        } else if (!bank && !star_bank) {
            generator.reset();
        }
        checker = std::make_unique<ag::PairwiseOpenCheck<2>>(
            &io, &pool, native, eb(delta), sid, &prg, nullptr,
            "prep:open");
        stats.seconds =
            std::chrono::duration<double>(Clock::now() - begin).count();
        // Constructor timing starts after connection establishment.
        // Traffic includes mesh handshakes, session agreement, COT setup
        // and the masks; banks follow as products consume them.
        const auto traffic = io.traffic();
        stats.sent = traffic.sent;
        stats.received = traffic.received;
    }
    void maybe_finish_banks()
    {
        if (bank && used == triples) {
            const auto &p = bank->last_params();
            expecting(size_t(bank->batches()) == planned_scalar_batches,
                      "scalar bank count differs from its plan");
            stats.batches = bank->batches();
            stats.candidates = bank->candidates();
            stats.combine = p.B;
            stats.sacrifice = p.T;
            stats.prime = p.t;
            stats.cut = p.cut;
            stats.log2_correctness = p.log2_correctness;
            stats.log2_leakage = p.log2_leakage;
            bank.reset();
        }
        if (star_bank && stars_used == stars) {
            const auto &p = star_bank->last_params();
            expecting(size_t(star_bank->batches()) == planned_star_batches,
                      "star bank count differs from its plan");
            stats.star_batches = star_bank->batches();
            stats.star_candidates = star_bank->candidates();
            stats.star_combine = p.B;
            stats.star_sacrifice = p.T;
            stats.star_prime = p.t;
            stats.star_cut = p.cut;
            stats.star_log2_correctness = p.log2_correctness;
            stats.star_log2_leakage = p.log2_leakage;
            star_bank.reset();
        }
        if (!bank && !star_bank && generator) {
            expecting(stats.triple_protocol.sent +
                              stats.triple_protocol.received ==
                          stats.predicted_triple_bytes,
                      "BANK traffic differs from its plan");
            generator.reset();
        }
    }
    // Serves the next n scalar triples, generating banks as needed.
    void take(size_t n, BlockVec mac[3], BlockVec key[3])
    {
        auto before = io.traffic();
        auto begin = Clock::now();
        bank->take(static_cast<int64_t>(n), mac, key);
        add_phase(bank_total, phase_since(io, before, begin));
        used += n;
        expecting(
            !generator->cots_unchecked() && !generator->check2_pending(),
            "preprocessing has unsettled checks");
        stats.candidate_cots = generator->draws;
        stats.triple_protocol = bank_total;
        stats.triple_protocol.sent -= stats.candidate_cots.sent;
        stats.triple_protocol.received -= stats.candidate_cots.received;
        stats.triple_protocol.seconds -= stats.candidate_cots.seconds;
        maybe_finish_banks();
    }
    // Serves the next n star triples, generating star banks as needed.
    void take_stars(size_t n, BlockVec mac[3], BlockVec key[3])
    {
        auto before = io.traffic();
        auto begin = Clock::now();
        star_bank->take(static_cast<int64_t>(n), mac, key);
        add_phase(bank_total, phase_since(io, before, begin));
        stars_used += n;
        expecting(
            !generator->cots_unchecked() && !generator->check2_pending(),
            "preprocessing has unsettled checks");
        stats.candidate_cots = generator->draws;
        stats.triple_protocol = bank_total;
        stats.triple_protocol.sent -= stats.candidate_cots.sent;
        stats.triple_protocol.received -= stats.candidate_cots.received;
        stats.triple_protocol.seconds -= stats.candidate_cots.seconds;
        maybe_finish_banks();
    }
};
extern "C" int prep_bank_plan(size_t n, size_t cap, prep_stats *out)
try {
    if (!out || n > (size_t(1) << 27) || cap > (size_t(1) << 22))
        return -1;
    *out = bank_plan(n, cap);
    out->statistical_bits = kBankSecurity;
    return 0;
} catch (...) {
    return -1;
}
extern "C" int prep_bank_plan_mixed(size_t stars, size_t scalars,
                                    size_t cap, int force_stars,
                                    prep_stats *out)
try {
    if (!out || cap > (size_t(1) << 22) ||
        stars > (size_t(1) << 26) ||
        scalars > (size_t(1) << 27) - 2 * stars)
        return -1;
    *out = bank_plan_mixed(stars, scalars, cap, force_stars != 0);
    out->statistical_bits = kBankSecurity;
    return 0;
} catch (...) {
    return -1;
}
extern "C" prep_session *prep_create(const prep_options *o)
{
    if (o && o->plan_mismatch)
        *o->plan_mismatch = 0;
    if (!o || o->party > 1 || o->workers < 2 || o->workers > 256 ||
        o->port < 1 || o->port > 65533 || o->masks > (size_t(1) << 27) ||
        o->stars > (size_t(1) << 26) ||
        o->triples > (size_t(1) << 27) - 2 * o->stars ||
        o->batch > (size_t(1) << 22) || o->plan_tag > 0xffffffU)
        return nullptr;
    if (o->mode != PREP_BANK && o->mode != PREP_LEAKY)
        return nullptr;
    if (o->mode == PREP_BANK && (o->product_calls || o->product_widths))
        return nullptr;
    if (o->mode == PREP_LEAKY && (o->stars || o->force_stars))
        return nullptr;
    if (o->mode == PREP_LEAKY) {
        if (o->product_calls > o->triples ||
            (o->product_calls && !o->product_widths))
            return nullptr;
        size_t sum = 0;
        for (size_t i = 0; i < o->product_calls; ++i) {
            const size_t width = o->product_widths[i];
            if (!width || width > (size_t(1) << 20) ||
                width > o->triples - sum)
                return nullptr;
            sum += width;
        }
        if (sum != o->triples)
            return nullptr;
    }
    const char *ips[3] = {nullptr,
                          o->peer_ipv4 ? o->peer_ipv4 : "127.0.0.1",
                          o->peer_ipv4 ? o->peer_ipv4 : "127.0.0.1"};
    try {
        return new prep_session(*o, ips);
    } catch (...) {
        return nullptr;
    }
}
extern "C" void prep_destroy(prep_session *s)
{
    delete s;
}
extern "C" gc_block prep_delta(const prep_session *s)
{
    return s->delta;
}
extern "C" const prep_bit *prep_masks(const prep_session *s)
{
    return s->masks.data();
}
extern "C" void prep_get_stats(const prep_session *s, prep_stats *out)
{
    *out = s->stats;
    const auto t = s->io.traffic();
    out->product_calls =
        s->mode == PREP_LEAKY ? s->stats.product_calls : 0;
    out->sent = t.sent;
    out->received = t.received;
    out->seconds =
        std::chrono::duration<double>(Clock::now() - s->start).count();
}
extern "C" gc_block prep_hash_seed(const prep_session *s, unsigned garbler,
                                   uint64_t circuit)
{
    return cb(RO("prep:garble-seed", s->sid)
                  .absorb(uint64_t(garbler))
                  .absorb(circuit)
                  .squeeze_block());
}
extern "C" prep_bit prep_xor(prep_bit a, prep_bit b)
{
    return {gc_xor(a.mac, b.mac), gc_xor(a.key, b.key),
            uint8_t(a.bit ^ b.bit), uint8_t(a.auxiliary ^ b.auxiliary)};
}
extern "C" prep_bit prep_public(const prep_session *s, unsigned bit)
{
    return public_bit(s->native_delta, s->party, bit);
}
extern "C" void prep_observe_next_open(prep_session *s,
                                        void (*observer)(void *), void *ctx)
{
    s->open_observer = observer;
    s->open_observer_context = ctx;
}
extern "C" int prep_open(prep_session *s, size_t n, const prep_bit *x,
                         uint8_t *out)
try {
    if (!s || n > (size_t(1) << 28) || (n && (!x || !out)) ||
        s->checked + n > (UINT64_C(1) << 32))
        return -1;
    s->checked += n;
    if (!n)
        return 0;
    const int peer = 3 - s->native;
    auto before_open = s->io.traffic();
    auto open_begin = Clock::now();
    std::vector<uint8_t> mine(n), theirs(n), sent((n + 7) / 8),
        got((n + 7) / 8);
    for (size_t k = 0; k < n; ++k) {
        expecting(x[k].bit < 2, "invalid authenticated bit");
        mine[k] = x[k].bit;
        sent[k / 8] |= mine[k] << (k % 8);
    }
#ifdef EMP_AG_TEST_HOOKS
    // Fault only the unused padding, preserving every authenticated bit.
    if (ag::hooks().flip_xy && s->party == 0 && n % 8)
        sent.back() |= 0x80;
#endif
    auto sending = s->pool.enqueue([&] {
        s->io.send_data(peer, sent.data(), sent.size());
        s->io.flush();
    });
    s->io.recv_data(peer, got.data(), got.size());
    sending.get();
    expecting(!(n % 8) || !(got.back() >> (n % 8)),
              "noncanonical opened-bit padding");
    for (size_t k = 0; k < n; ++k)
        theirs[k] = (got[k / 8] >> (k % 8)) & 1;
    const unsigned char *bits[3]{};
    bits[s->native] = mine.data();
    bits[peer] = theirs.data();
    s->checker->add(
        n, bits, [&](int, int64_t k) { return eb(x[k].mac); },
        [&](int, int64_t k) { return eb(x[k].key); });
    if (s->open_observer) {
        // Use the backend's supplied-tag comparison so diagnostics survive
        // its fatal error path. Tag contents and ordering are unchanged.
        block got[3]{};
        const block mine = s->checker->tag(peer);
        const size_t tag_bytes = s->checker->tag_bytes();
        auto sending_tag = s->pool.enqueue([&] {
            s->io.send_data(peer, &mine, tag_bytes);
            s->io.flush(peer);
        });
        s->io.recv_data(peer, &got[peer], tag_bytes);
        sending_tag.get();
        auto observer = s->open_observer;
        s->open_observer = nullptr;
        observer(s->open_observer_context);
        s->checker->check_result(got);
    } else {
        s->checker->check_result();
    }
    add_phase(s->stats.openings,
              phase_since(s->io, before_open, open_begin));
    for (size_t k = 0; k < n; ++k)
        out[k] = mine[k] ^ theirs[k];
    return 0;
} catch (...) {
    return -1;
}
extern "C" int prep_multiply(prep_session *s, size_t n, const prep_bit *a,
                             const prep_bit *b, prep_bit *out)
try {
    if (!s || (n && (!a || !b || !out)))
        return -1;
    if (s->mode == PREP_LEAKY) {
        if (!n)
            return 0;
        if (s->stats.product_calls >= s->product_widths.size() ||
            n != s->product_widths[s->stats.product_calls])
            return -1;
        auto input = s->leaky->inputs(n);
        const int peer = 3 - s->native;
        for (size_t k = 0; k < n; ++k) {
            expecting(a[k].bit < 2 && b[k].bit < 2,
                      "invalid authenticated bit");
            input.alpha_bit[k] = a[k].bit;
            input.alpha_mac[peer][k] =
                lift(a[k].mac, a[k].auxiliary, 1 - s->party);
            input.alpha_key[peer][k] =
                lift(a[k].key, a[k].auxiliary >> 2, s->party);
            input.beta_mac[peer][k] =
                lift(b[k].mac, b[k].auxiliary, 1 - s->party);
            input.beta_key[peer][k] =
                lift(b[k].key, b[k].auxiliary >> 2, s->party);
            expecting(getLSB(input.beta_mac[peer][k]) == bool(b[k].bit),
                      "inconsistent authenticated bit");
        }
        ag::AShareBundleVec<2> product;
        auto before_product = s->io.traffic();
        auto product_begin = Clock::now();
        const auto before_cots = s->generator->draws;
        s->leaky->run(n, product);
        auto total = phase_since(s->io, before_product, product_begin);
        auto after_cots = s->generator->draws;
        prep_phase cots{after_cots.sent - before_cots.sent,
                        after_cots.received - before_cots.received,
                        after_cots.seconds - before_cots.seconds};
        add_phase(s->stats.candidate_cots, cots);
        total.sent -= cots.sent;
        total.received -= cots.received;
        total.seconds -= cots.seconds;
        add_phase(s->stats.products, total);
        expecting(!s->generator->cots_unchecked() &&
                      !s->generator->check2_pending(),
                  "preprocessing has unsettled checks");
        for (size_t k = 0; k < n; ++k)
            out[k] =
                convert(product[k].mac(0), product[k].key(0), s->party);
        s->used += n;
        ++s->stats.product_calls;
        return 0;
    }
    if (!s || n > s->triples - s->used ||
        s->checked + 2 * n > (UINT64_C(1) << 32) ||
        (n && (!a || !b || !out)))
        return -1;
    if (!n)
        return 0;
    // Triple k is a at [0, n), b at [n, 2n), c at [2n, 3n) of the peer
    // slot, converted on use so that no triple outlives its product.
    BlockVec mac[3], key[3];
    s->take(n, mac, key);
    const int peer = 3 - s->native;
    auto triple_bit = [&](size_t i) {
        return convert(mac[peer][i], key[peer][i], s->party);
    };
    std::vector<prep_bit> diff(2 * n);
    std::vector<uint8_t> opened(2 * n);
    for (size_t k = 0; k < n; ++k) {
        diff[k] = prep_xor(a[k], triple_bit(k));
        diff[n + k] = prep_xor(b[k], triple_bit(n + k));
    }
    if (prep_open(s, 2 * n, diff.data(), opened.data()))
        return -1;
    for (size_t k = 0; k < n; ++k) {
        prep_bit r = triple_bit(2 * n + k);
        if (opened[k])
            r = prep_xor(r, triple_bit(n + k));
        if (opened[n + k])
            r = prep_xor(r, triple_bit(k));
        r = prep_xor(r, prep_public(s, opened[k] & opened[n + k]));
        out[k] = r;
    }
    return 0;
} catch (...) {
    return -1;
}
extern "C" int prep_multiply_stars(prep_session *s, size_t n,
                                   const prep_bit *a0, const prep_bit *a1,
                                   const prep_bit *b0, const prep_bit *b1,
                                   prep_bit *p0, prep_bit *p1)
try {
    if (!s || s->mode != PREP_BANK ||
        (n && (!a0 || !a1 || !b0 || !b1 || !p0 || !p1)))
        return -1;
    // Security invariant: both gates of every star must share the exact
    // same first input wire. Enforce before any opening leaves, even on
    // the scalar-only fallback path.
    for (size_t k = 0; k < n; ++k) {
        expecting(gc_equal(a0[k].mac, a1[k].mac) &&
                      gc_equal(a0[k].key, a1[k].key) &&
                      a0[k].bit == a1[k].bit &&
                      a0[k].auxiliary == a1[k].auxiliary,
                  "star pair first input wires differ");
    }
    if (!n)
        return 0;
    if (!s->star_bank) {
        std::vector<prep_bit> a(2 * n), b(2 * n), out(2 * n);
        for (size_t k = 0; k < n; ++k) {
            a[k] = a0[k];
            b[k] = b0[k];
            a[n + k] = a1[k];
            b[n + k] = b1[k];
        }
        if (prep_multiply(s, 2 * n, a.data(), b.data(), out.data()))
            return -1;
        for (size_t k = 0; k < n; ++k) {
            p0[k] = out[k];
            p1[k] = out[n + k];
        }
        return 0;
    }
    if (n > s->stars - s->stars_used ||
        s->checked + 3 * n > (UINT64_C(1) << 32))
        return -1;
    // Star k: a at [0, n), b_0 at [n, 2n), b_1 at [2n, 3n), c_0 at
    // [3n, 4n), c_1 at [4n, 5n) of the peer slot.
    BlockVec mac[3], key[3];
    s->take_stars(n, mac, key);
    const int peer = 3 - s->native;
    auto star_bit = [&](size_t i) {
        return convert(mac[peer][i], key[peer][i], s->party);
    };
    std::vector<prep_bit> diff(3 * n);
    std::vector<uint8_t> opened(3 * n);
    for (size_t k = 0; k < n; ++k) {
        diff[k] = prep_xor(a0[k], star_bit(k));
        diff[n + k] = prep_xor(b0[k], star_bit(n + k));
        diff[2 * n + k] = prep_xor(b1[k], star_bit(2 * n + k));
    }
    if (prep_open(s, 3 * n, diff.data(), opened.data()))
        return -1;
    for (size_t k = 0; k < n; ++k) {
        const uint8_t da = opened[k], db0 = opened[n + k],
                      db1 = opened[2 * n + k];
        const prep_bit sa = star_bit(k);
        prep_bit r0 = star_bit(3 * n + k);
        if (da)
            r0 = prep_xor(r0, star_bit(n + k));
        if (db0)
            r0 = prep_xor(r0, sa);
        r0 = prep_xor(r0, prep_public(s, da & db0));
        p0[k] = r0;
        prep_bit r1 = star_bit(4 * n + k);
        if (da)
            r1 = prep_xor(r1, star_bit(2 * n + k));
        if (db1)
            r1 = prep_xor(r1, sa);
        r1 = prep_xor(r1, prep_public(s, da & db1));
        p1[k] = r1;
    }
    return 0;
} catch (...) {
    return -1;
}
extern "C" int prep_pack(const prep_session *s, unsigned g, size_t n,
                         const prep_bit *a, const prep_bit *b,
                         const prep_bit *product, const prep_bit *out,
                         gc_block *storage, uint8_t *packed,
                         prep_material *m)
{
    if (!s || g > 1 || n > (size_t(1) << 27) || !m ||
        (n && (!a || !b || !product || !out || !storage || !packed)))
        return -1;
    if (!n) {
        *m = {};
        return 0;
    }
    *m = {{storage, storage + n, storage + 2 * n},
          {storage + 3 * n, storage + 4 * n, storage + 5 * n},
          packed};
    for (size_t k = 0; k < n; ++k) {
        const prep_bit c = prep_xor(product[k], out[k]);
        const prep_bit ordered[3] = {b[k], a[k], c};
        const prep_bit direct[3] = {a[k], b[k], c};
        for (size_t r = 0; r < 3; ++r) {
            storage[r * n + k] =
                s->party == g ? gc_xor(direct[r].key,
                                       gc_select(s->delta, direct[r].bit))
                              : ordered[r].mac;
            storage[(r + 3) * n + k] =
                s->party == g ? ordered[r].mac : ordered[r].key;
        }
        packed[k] = b[k].bit | (a[k].bit << 1) | (c.bit << 2);
    }
    return 0;
}
extern "C" gc_block prep_wrk_window(void)
{
    return gc_wrk_default_window(64);
}

#ifdef EMP_AG_TEST_HOOKS
extern "C" gc_block prep_test_pin(gc_block native, unsigned owner)
{
    return pin(native, owner);
}
extern "C" prep_bit prep_test_convert(gc_block mac, gc_block key,
                                      unsigned party)
{
    return convert(eb(mac), eb(key), party);
}
extern "C" gc_block prep_test_lift(gc_block mapped, uint8_t coordinates,
                                   unsigned owner)
{
    return cb(lift(mapped, coordinates, owner));
}
extern "C" prep_bit prep_test_public(gc_block native_delta, unsigned party,
                                     unsigned bit)
{
    return public_bit(native_delta, party, bit);
}
#endif
