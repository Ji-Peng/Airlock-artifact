#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "emp-ag/backend/garble/halfgate.h"
#include "emp-ag/backend/garble/protocol.h"
#include "gc.h"
using namespace emp;
#define CHECK(x)                                                              \
  do {                                                                        \
    if (!(x)) {                                                               \
      std::fprintf(stderr, "oracle mismatch: %s at line %d\n", #x, __LINE__); \
      std::exit(1);                                                           \
    }                                                                         \
  } while (0)
static uint64_t rng = 0xa5b35713579bdf01ULL;
static uint64_t next() {
  rng ^= rng >> 12;
  rng ^= rng << 25;
  rng ^= rng >> 27;
  return rng * 2685821657736338717ULL;
}
static gc_block random_block() { return {next(), next()}; }
static block eb(gc_block x) {
  block y;
  std::memcpy(&y, &x, 16);
  return y;
}
static gc_block cb(block x) {
  gc_block y;
  std::memcpy(&y, &x, 16);
  return y;
}
static ag::AShareBundle<2> bundle() {
  ag::AShareBundle<2> b;
  b.mac(0) = eb(random_block());
  gc_block k = random_block();
  k.lo &= ~UINT64_C(1);
  b.key(0) = eb(k);
  return b;
}
static void run(size_t n) {
  gc_block d = random_block();
  d.lo |= 3;
  gc_block d1 = random_block();
  d1.lo = (d1.lo & ~UINT64_C(3)) | 1;
  gc_block seed = random_block();
  gc_ctx ctx;
  CHECK(!gc_ctx_init(&ctx, seed, d, n, GC_REF));
  std::vector<gc_block> a(n), b(n), out(n), active_a(n), active_b(n),
      evaluated(n), ma(n), mb(n), mc(n), ea(n), ee_b(n), ec(n), g0(n), g1(n);
  std::vector<uint8_t> la(n), lb(n), lg(n), designated(n);
  ag::ComputeCtx<2> st;
  st.num_in = 2 * n;
  st.num_ands = n;
  st.num_wires = 3 * n;
  st.num_slots = 3 * n;
  st.phys_identity = true;
  st.halfgate_seed = eb(seed);
  st.eval_slot[2].resize(3 * n);
  st.mask_input.resize(3 * n);
  st.ev_tg.resize(3 * n);
  st.ev_mu.resize(3 * n);
  st.cgamma_mu.resize(n);
  st.Lambda_AND.resize(n);
  ag::EvalChunk<2> rows;
  rows.n = n;
  rows.G.resize(2 * n);
  rows.b.resize(n);
  ag::HalfGateHash<2> hash;
  hash.setS(ag::halfgate_stream_start(eb(seed), 2));
  hash.set_delta(eb(d));
  for (size_t i = 0; i < n; i++) {
    a[i] = random_block();
    b[i] = i % 5 == 0 ? a[i] : i % 5 == 1 ? gc_xor(a[i], d) : random_block();
    la[i] = i & 1;
    lb[i] = (i >> 1) & 1;
    active_a[i] = gc_xor(a[i], gc_select(d, la[i]));
    active_b[i] = gc_xor(b[i], gc_select(d, lb[i]));
    auto aa = bundle(), bb = bundle(), sig = bundle(), o = bundle();
    ma[i] = cb(aa.key(0) ^ ag::own_dot(aa, eb(d)));
    mb[i] = cb(bb.key(0) ^ ag::own_dot(bb, eb(d)));
    mc[i] = cb(sig.key(0) ^ ag::own_dot(sig, eb(d)) ^ o.key(0) ^
               ag::own_dot(o, eb(d)));
    /* P1's MAC records under Delta_2 with the same key/share relations. */
    auto p1a = bundle(), p1b = bundle(), p1s = bundle(), p1o = bundle();
    p1a.mac(0) = aa.key(0) ^ (select_mask[getLSB(p1a.mac(0))] & eb(d));
    p1b.mac(0) = bb.key(0) ^ (select_mask[getLSB(p1b.mac(0))] & eb(d));
    p1s.mac(0) = sig.key(0) ^ (select_mask[getLSB(p1s.mac(0))] & eb(d));
    p1o.mac(0) = o.key(0) ^ (select_mask[getLSB(p1o.mac(0))] & eb(d));
    ea[i] = cb(p1b.mac(0));
    ee_b[i] = cb(p1a.mac(0));
    ec[i] = cb(p1s.mac(0) ^ p1o.mac(0));
    block x[2] = {eb(a[i]), eb(b[i])}, h0[2], h1[2];
    ag::halfgate_hash_garbler<2>(hash, h0, h1, x);
    CHECK(gc_equal(gc_hash(&ctx, a[i], 2 * i), cb(h0[0])));
    CHECK(gc_equal(gc_hash(&ctx, b[i], 2 * i + 1), cb(h0[1])));
    CHECK(gc_equal(gc_hash(&ctx, gc_xor(a[i], d), 2 * i), cb(h1[0])));
    CHECK(gc_equal(gc_hash(&ctx, gc_xor(b[i], d), 2 * i + 1), cb(h1[1])));
    block c;
    ag::self_halfgate_row(h0[0], h1[0], h0[1], h1[1], x[0], aa, bb, sig, o,
                          eb(d), rows.G[2 * i], rows.G[2 * i + 1], c);
    out[i] = cb(c);
    rows.b[i] = ag::LSB1(c);
    st.EVAL(2, 2 * i) = eb(active_a[i]);
    st.EVAL(2, 2 * i + 1) = eb(active_b[i]);
    st.MASK(2 * i) = la[i];
    st.MASK(2 * i + 1) = lb[i];
    st.ev_tg[3 * i] = eb(ea[i]);
    st.ev_tg[3 * i + 1] = eb(ee_b[i]);
    st.ev_tg[3 * i + 2] = eb(ec[i]);
    st.ev_mu[3 * i] = eb(random_block());
    st.ev_mu[3 * i + 1] = eb(random_block());
    st.ev_mu[3 * i + 2] = eb(random_block());
  }
  std::vector<gc_block> zero(n);
  gc_rows rr = {g0.data(), g1.data(), designated.data()};
  gc_garble(&ctx, 0, n, a.data(), b.data(), {ma.data(), mb.data(), mc.data()},
            rr, zero.data());
  CHECK(!std::memcmp(zero.data(), out.data(), 16 * n));
  for (size_t i = 0; i < n; i++) {
    CHECK(gc_equal(g0[i], cb(rows.G[2 * i])));
    CHECK(gc_equal(g1[i], cb(rows.G[2 * i + 1])));
    CHECK(designated[i] == rows.b[i]);
  }
  gc_evaluate(&ctx, 0, n, active_a.data(), active_b.data(), la.data(),
              lb.data(), {ea.data(), ee_b.data(), ec.data()}, rr,
              evaluated.data(), lg.data());
  ag::StreamEvaluatePass<2, ag::Auth::KRRW> pass(
      st, nullptr, nullptr, eb(d1), 40, ag::Delivery::DIRECT, &rows);
  for (size_t i = 0; i < n; i++) {
    uint32_t w = pass.and_gate(2 * i, 2 * i + 1);
    CHECK(w == 2 * n + i);
    CHECK(gc_equal(evaluated[i], cb(st.EVAL(2, w))));
    CHECK(lg[i] == st.MASK(w));
    gc_block mu = gc_witness(d1, cb(st.ev_mu[3 * i]), cb(st.ev_mu[3 * i + 1]),
                             cb(st.ev_mu[3 * i + 2]), la[i], lb[i], lg[i]);
    CHECK(gc_equal(mu, cb(st.cgamma_mu[i])));
  }
  gc_ctx_free(&ctx);
}
/* Two role-separated bundles with the same authenticated bit relation
 * as upstream preprocessing. */
using Bundle = ag::AShareBundle<2>;
struct Pair {
  Bundle p1, p2;
};
static Pair share(unsigned lambda, gc_block d1, gc_block d2) {
  Pair p;
  unsigned b1 = next() & 1, b2 = lambda ^ b1;
  gc_block k1 = random_block(), k2 = random_block();
  k1.lo &= ~UINT64_C(1);
  k2.lo &= ~UINT64_C(1);
  p.p1.key(0) = eb(k1);
  p.p2.key(0) = eb(k2);
  p.p1.mac(0) = eb(gc_xor(k2, gc_select(d2, b1)));
  p.p2.mac(0) = eb(gc_xor(k1, gc_select(d1, b2)));
  return p;
}
static void run_wrk(size_t n, unsigned rho) {
  gc_block d2 = random_block(), d1 = random_block(), seed = random_block();
  d2.lo |= 3;
  d1.lo = (d1.lo & ~UINT64_C(3)) | 1;
  std::vector<gc_block> a(n), b(n), aa(n), bb(n), zero(n), evaluated(n), ga(n),
      gb(n), gc(n), ea(n), e_b(n), ec(n), mac_a(n), mac_b(n), mac_c(n), ka(n),
      kb(n), kc(n), g0(n), g1(n), t0(n), t1(n), t2(n);
  std::vector<uint8_t> la(n), lb(n), lg(n), bits(n);
  ag::ComputeCtx<2> st, draw;
  for (auto *s : {&st, &draw}) {
    s->num_in = 2 * n;
    s->num_ands = n;
    s->num_wires = s->num_slots = 3 * n;
    s->phys_identity = true;
    s->halfgate_seed = eb(seed);
  }
  st.eval_slot[2].resize(3 * n);
  st.mask_input.resize(3 * n);
  st.ev_tg.resize(3 * n);
  st.ev_auth.resize(3 * n);
  st.ev_auth_bits.resize(n);
  draw.wire_slot.resize(3 * n);
  BlockVec pre_mac(n), pre_key(n), expected_zero(n);
  std::vector<Pair> sigmas(n);
  ag::EvalChunk<2> rows;
  rows.n = n;
  rows.G.resize(2 * n);
  rows.T.resize(3 * n);
  ag::HalfGateHash<2> hash;
  hash.setS(ag::halfgate_stream_start(eb(seed), 2));
  hash.set_delta(eb(d2));
  for (size_t i = 0; i < n; i++) {
    unsigned ma = next() & 1, mb = next() & 1, mo = next() & 1;
    Pair sa = share(ma, d1, d2), sb = share(mb, d1, d2),
         sig = share(ma & mb, d1, d2), out = share(mo, d1, d2);
    sigmas[i] = sig;
    a[i] = random_block();
    b[i] = i % 5 == 0 ? a[i] : i % 5 == 1 ? gc_xor(a[i], d2) : random_block();
    la[i] = i & 1;
    lb[i] = (i >> 1) & 1;
    aa[i] = gc_xor(a[i], gc_select(d2, la[i]));
    bb[i] = gc_xor(b[i], gc_select(d2, lb[i]));
    ga[i] = cb(ag::peer_key_sum(sa.p2) ^ ag::own_dot(sa.p2, eb(d2)));
    gb[i] = cb(ag::peer_key_sum(sb.p2) ^ ag::own_dot(sb.p2, eb(d2)));
    gc[i] = cb(ag::peer_key_sum(sig.p2) ^ ag::own_dot(sig.p2, eb(d2)) ^
               ag::peer_key_sum(out.p2) ^ ag::own_dot(out.p2, eb(d2)));
    ea[i] = cb(sb.p1.mac(0));
    e_b[i] = cb(sa.p1.mac(0));
    ec[i] = cb(sig.p1.mac(0) ^ out.p1.mac(0));
    mac_a[i] = cb(sb.p2.mac(0));
    mac_b[i] = cb(sa.p2.mac(0));
    mac_c[i] = cb(sig.p2.mac(0) ^ out.p2.mac(0));
    ka[i] = cb(sb.p1.key(0));
    kb[i] = cb(sa.p1.key(0));
    kc[i] = cb(sig.p1.key(0) ^ out.p1.key(0));
    bits[i] = ag::own_bit(sb.p1) | (ag::own_bit(sa.p1) << 1) |
              ((ag::own_bit(sig.p1) ^ ag::own_bit(out.p1)) << 2);
    draw.WIRE(2 * i) = sa.p1;
    draw.WIRE(2 * i + 1) = sb.p1;
    pre_mac[i] = out.p1.mac(0);
    pre_key[i] = out.p1.key(0);
    /* These are the unmodified upstream GarblePass row kernels and
     * WRK hash call shape, including the extra destination. */
    block x[4] = {eb(a[i]), eb(b[i]), eb(a[i]), eb(b[i])}, h0[4], h1[4];
    ag::halfgate_hash_garbler<2, 2>(hash, h0, h1, x);
    ag::self_halfgate_row(h0[0], h1[0], h0[1], h1[1], x[0], sa.p2, sb.p2,
                          sig.p2, out.p2, eb(d2), rows.G[2 * i],
                          rows.G[2 * i + 1], expected_zero[i]);
    ag::cross_rows(h0 + 2, h1 + 2, sa.p2, sb.p2, sig.p2, out.p2,
                   ag::peer_slot(2, 1), &rows.T[3 * i]);
    st.EVAL(2, 2 * i) = eb(aa[i]);
    st.EVAL(2, 2 * i + 1) = eb(bb[i]);
    st.MASK(2 * i) = la[i];
    st.MASK(2 * i + 1) = lb[i];
  }
  /* Exercise the real upstream material capture and the exact sigma
   * sweep from draw_and_seed before invoking its stored-row evaluator. */
  const block *pm[3] = {nullptr, nullptr, pre_mac.data()};
  const block *pk[3] = {nullptr, nullptr, pre_key.data()};
  ag::AndInputs<2> inputs{};
  ag::DrawBeaverPass<2> dp(draw, pm, pk, 1, inputs);
  dp.tg_ = st.ev_tg.data();
  dp.auth_ = st.ev_auth.data();
  dp.auth_bits_ = st.ev_auth_bits.data();
  for (size_t i = 0; i < n; i++) {
    CHECK(dp.and_gate(2 * i, 2 * i + 1) == 2 * n + i);
    st.ev_tg[3 * i + 2] ^= sigmas[i].p1.mac(0);
    st.ev_auth[3 * i + 2] ^= ag::peer_key_sum(sigmas[i].p1);
    st.ev_auth_bits[i] ^= ag::own_bit(sigmas[i].p1) << 2;
    CHECK(gc_equal(cb(st.ev_tg[3 * i]), ea[i]));
    CHECK(gc_equal(cb(st.ev_tg[3 * i + 1]), e_b[i]));
    CHECK(gc_equal(cb(st.ev_tg[3 * i + 2]), ec[i]));
    CHECK(gc_equal(cb(st.ev_auth[3 * i]), ka[i]));
    CHECK(gc_equal(cb(st.ev_auth[3 * i + 1]), kb[i]));
    CHECK(gc_equal(cb(st.ev_auth[3 * i + 2]), kc[i]));
    CHECK(st.ev_auth_bits[i] == bits[i]);
  }
  /* Round-trip through upstream's real packed transport functions.
   * The C API exposes these same truncated logical row contents. */
  unsigned width = rho + 2;
  std::vector<unsigned char> packed(ag::p1_row_bytes(true, n, width));
  ag::pack_p1_rows(packed.data(), rows.T.data(), 3 * n, width);
  ag::unpack_p1_rows(rows.T.data(), packed.data(), 3 * n, width);
  ag::StreamEvaluatePass<2, ag::Auth::WRK> pass(
      st, nullptr, nullptr, eb(d1), rho, ag::Delivery::DIRECT, &rows);
  for (size_t i = 0; i < n; i++) {
    uint32_t w = pass.and_gate(2 * i, 2 * i + 1);
    CHECK(st.MASK(w) < 2);
  }
  for (gc_backend backend = GC_REF; backend <= GC_NEON;
       backend = static_cast<gc_backend>(backend + 1)) {
    if (!gc_backend_available(backend)) continue;
    gc_wrk_ctx ctx;
    CHECK(!gc_wrk_ctx_init(&ctx, seed, n, rho > 125 ? 125 : rho, backend));
    // The oracle uses emp's native two-public-coordinate window explicitly.
    gc_block native_window{
        width >= 64 ? UINT64_MAX : (UINT64_C(1) << width) - 1,
        width == 128 ? UINT64_MAX : width <= 64 ? 0
                                               : (UINT64_C(1) << (width - 64)) - 1};
    CHECK(!gc_wrk_ctx_set_window(&ctx, native_window, rho, {3, 0}));
    gc_wrk_rows rr = {g0.data(), g1.data(), t0.data(), t1.data(), t2.data()};
    gc_wrk_garble(&ctx, d2, 0, n, a.data(), b.data(),
                  {ga.data(), gb.data(), gc.data()},
                  {mac_a.data(), mac_b.data(), mac_c.data()}, rr, zero.data());
    for (size_t i = 0; i < n; i++) {
      CHECK(gc_equal(zero[i], cb(expected_zero[i])));
      CHECK(gc_equal(g0[i], cb(rows.G[2 * i])));
      CHECK(gc_equal(g1[i], cb(rows.G[2 * i + 1])));
      CHECK(gc_equal(t0[i], cb(rows.T[3 * i])));
      CHECK(gc_equal(t1[i], cb(rows.T[3 * i + 1])));
      CHECK(gc_equal(t2[i], cb(rows.T[3 * i + 2])));
    }
    CHECK(gc_wrk_evaluate(&ctx, d1, 0, n, aa.data(), bb.data(), la.data(),
                          lb.data(), {ea.data(), e_b.data(), ec.data()},
                          {{ka.data(), kb.data(), kc.data()}, bits.data()}, rr,
                          evaluated.data(), lg.data()) == SIZE_MAX);
    for (size_t i = 0; i < n; i++) {
      CHECK(gc_equal(evaluated[i], cb(st.EVAL(2, 2 * n + i))));
      CHECK(lg[i] == st.MASK(2 * n + i));
      CHECK(gc_label_check(zero[i], evaluated[i], lg[i], d2));
    }
    gc_wrk_ctx_free(&ctx);
  }
}
int main() {
  for (size_t n : {size_t(1), size_t(17), size_t(1600), size_t(27200)}) run(n);
  for (size_t n : {size_t(1), size_t(17), size_t(1600), size_t(27200)})
    run_wrk(n, 40);
  for (unsigned rho : {1u, 6u, 61u, 62u, 63u, 126u}) run_wrk(17, rho);
  std::puts(
      "Pinned emp-ag: hashes, self rows, actual stored evaluator and KRRW "
      "witnesses; WRK rows, material capture, packed windows and stored "
      "evaluator agree bit for bit");
}
