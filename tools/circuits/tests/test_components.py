"""Tests for Boolean circuit components against mlkem_ref and hashlib."""

from __future__ import annotations

import hashlib
import random
import unittest

from tools.circuits import components as comp
from tools.circuits import mlkem_ref as ref
from tools.circuits.builder import Circuit, InputClass


def _int_to_bits(val: int, width: int) -> list[int]:
    return [(val >> i) & 1 for i in range(width)]


def _bits_to_int(bits: list[int]) -> int:
    v = 0
    for i, b in enumerate(bits):
        v |= (b & 1) << i
    return v


def _bits_to_signed(bits: list[int]) -> int:
    v = _bits_to_int(bits)
    w = len(bits)
    if v >= (1 << (w - 1)):
        v -= 1 << w
    return v


def _signed_to_bits(val: int, width: int) -> list[int]:
    return _int_to_bits(val & ((1 << width) - 1), width)


class TestComponents(unittest.TestCase):
    def test_keccak_f1600_exact_count_and_depth(self) -> None:
        c = Circuit("keccak_f1600")
        st = c.add_input("state", 1600, InputClass.PARTY0)
        out = comp.keccak_f1600(c, st)
        c.add_output("out", out)
        s = c.stats()
        self.assertEqual(s.and_count, 38400)
        self.assertEqual(s.and_depth, 24)

    def test_sha3_and_shake256_against_hashlib(self) -> None:
        rng = random.Random(12345)

        # 1. SHA3-256 on 37 bytes (mix of secret and public-online bytes)
        c = Circuit("sha3_256_37")
        s_in = c.add_input("sec", 20 * 8, InputClass.PARTY0)
        p_in = c.add_input("pub", 17 * 8, InputClass.PUBLIC_ONLINE)
        c.add_output("h", comp.sha3_256(c, s_in + p_in))
        self.assertEqual(c.stats(live_only=False).and_count, 38400)
        self.assertEqual(c.stats(live_only=True).and_count, 38400 - (1600 - 256))
        self.assertEqual(c.stats().and_depth, 24)
        for _ in range(3):
            sb = rng.randbytes(20)
            pb = rng.randbytes(17)
            got = ref.bits_to_bytes(
                c.eval({"sec": ref.bytes_to_bits(sb), "pub": ref.bytes_to_bits(pb)})["h"]
            )
            self.assertEqual(got, hashlib.sha3_256(sb + pb).digest())

        # 2. SHA3-512 on 64 bytes (m' || h, where h is public_const)
        c512 = Circuit("sha3_512_64")
        m_in = c512.add_input("m", 32 * 8, InputClass.PARTY0)
        h_in = c512.add_input("h", 32 * 8, InputClass.PUBLIC_CONST)
        c512.add_output("g", comp.sha3_512(c512, m_in + h_in))
        self.assertEqual(c512.stats(live_only=False).and_count, 38400)
        self.assertEqual(c512.stats(live_only=True).and_count, 38400 - (1600 - 512))
        self.assertEqual(c512.stats().and_depth, 24)
        for _ in range(3):
            mb = rng.randbytes(32)
            hb = rng.randbytes(32)
            got = ref.bits_to_bytes(
                c512.eval({"m": ref.bytes_to_bits(mb), "h": ref.bytes_to_bits(hb)})["g"]
            )
            self.assertEqual(got, hashlib.sha3_512(mb + hb).digest())

        # 3. SHAKE256 multi-block absorb (150 bytes) and multi-block squeeze (192 bytes)
        c_sh = Circuit("shake256_multi")
        b0 = c_sh.add_input("b0", 32 * 8, InputClass.PARTY0)
        b1 = c_sh.add_input("b1", 118 * 8, InputClass.PUBLIC_ONLINE)
        c_sh.add_output("out", comp.shake256(c_sh, b0 + b1, out_bytes=192))
        # 150 bytes -> 2 absorb blocks, 192 bytes -> 2 squeeze blocks (total 3 permutations)
        self.assertEqual(c_sh.stats(live_only=False).and_count, 3 * 38400)
        self.assertEqual(c_sh.stats(live_only=True).and_count, 3 * 38400 - (1600 - (192 - 136) * 8))
        self.assertEqual(c_sh.stats().and_depth, 3 * 24)
        m0 = rng.randbytes(32)
        m1 = rng.randbytes(118)
        got = ref.bits_to_bytes(
            c_sh.eval({"b0": ref.bytes_to_bits(m0), "b1": ref.bytes_to_bits(m1)})["out"]
        )
        self.assertEqual(got, hashlib.shake_256(m0 + m1).digest(192))

        # 4. SHAKE256 exact rate boundary (136 bytes -> padding needs a 2nd block!)
        c_b = Circuit("shake256_136")
        x136 = c_b.add_input("x", 136 * 8, InputClass.PARTY0)
        c_b.add_output("out", comp.shake256(c_b, x136, out_bytes=32))
        self.assertEqual(c_b.stats(live_only=False).and_count, 2 * 38400)
        self.assertEqual(c_b.stats(live_only=True).and_count, 2 * 38400 - (1600 - 256))
        m136 = rng.randbytes(136)
        got = ref.bits_to_bytes(c_b.eval({"x": ref.bytes_to_bits(m136)})["out"])
        self.assertEqual(got, hashlib.shake_256(m136).digest(32))

        # 5. SHAKE256 rate-1 boundary (135 bytes -> 0x1F | 0x80 = 0x9F in last byte, 1 block!)
        c_b1 = Circuit("shake256_135")
        x135 = c_b1.add_input("x", 135 * 8, InputClass.PARTY0)
        c_b1.add_output("out", comp.shake256(c_b1, x135, out_bytes=32))
        self.assertEqual(c_b1.stats(live_only=False).and_count, 38400)
        self.assertEqual(c_b1.stats(live_only=True).and_count, 38400 - (1600 - 256))
        m135 = rng.randbytes(135)
        got = ref.bits_to_bytes(c_b1.eval({"x": ref.bytes_to_bits(m135)})["out"])
        self.assertEqual(got, hashlib.shake_256(m135).digest(32))

    def test_cbd_exhaustive_and_poly(self) -> None:
        # Exhaustive check of CBD_2 (16 inputs) and CBD_3 (64 inputs).
        for eta in (2, 3):
            c = Circuit(f"cbd_{eta}")
            inp = c.add_input("b", 2 * eta, InputClass.PARTY0)
            fn = comp.cbd_coeff_eta2 if eta == 2 else comp.cbd_coeff_eta3
            c.add_output("s", fn(c, inp))
            self.assertEqual(c.stats().and_count, 4)
            for v in range(1 << (2 * eta)):
                bits = _int_to_bits(v, 2 * eta)
                expected = sum(bits[:eta]) - sum(bits[eta:])
                got = _bits_to_signed(c.eval({"b": bits})["s"])
                self.assertEqual(got, expected, f"eta={eta}, v={v}")

        # Full polynomial check against mlkem_ref.sample_poly_cbd_signed.
        rng = random.Random(99)
        for eta in (2, 3):
            c = Circuit(f"cbd_poly_{eta}")
            inp = c.add_input("prf", 512 * eta, InputClass.PARTY0)
            coeffs = comp.cbd_poly(c, inp, eta)
            c.add_output("poly", [w for coeff in coeffs for w in coeff])
            self.assertEqual(c.stats().and_count, 256 * 4)
            raw = rng.randbytes(64 * eta)
            out_bits = c.eval({"prf": ref.bytes_to_bits(raw)})["poly"]
            got = [_bits_to_signed(out_bits[3 * i : 3 * (i + 1)]) for i in range(256)]
            self.assertEqual(got, ref.sample_poly_cbd_signed(eta, raw))

    def test_compress1_exhaustive(self) -> None:
        c = Circuit("compress1")
        x = c.add_input("x", 12, InputClass.PARTY0)
        c.add_output("b", [comp.compress1(c, x)])
        st = c.stats()
        self.assertEqual(st.and_count, 11)

        # Bit-sliced exhaustive check over all 3329 values in [0, 3328].
        x_masks = [0] * 12
        for v in range(ref.Q):
            for i in range(12):
                if (v >> i) & 1:
                    x_masks[i] |= 1 << v
        out_mask = c.eval_bitsliced({"x": x_masks}, ref.Q)["b"][0]
        for v in range(ref.Q):
            self.assertEqual((out_mask >> v) & 1, ref.compress(1, v), f"x={v}")

    def test_cyclic_interval_public_online_exhaustive(self) -> None:
        c = Circuit("iv_online")
        x = c.add_input("x", 12, InputClass.PARTY0)
        L_w = c.add_input("L", 12, InputClass.PUBLIC_ONLINE)
        R_w = c.add_input("R", 12, InputClass.PUBLIC_ONLINE)
        wrap_w = c.add_input_bit("wrap", InputClass.PUBLIC_ONLINE)
        c.add_output("ok", [comp.cyclic_interval_public_online(c, x, L_w, R_w, wrap_w)])
        st = c.stats()
        self.assertEqual(st.and_count, 24)
        self.assertEqual(st.and_depth, 12)

        # Pack all 3329 values of x once.
        x_masks = [0] * 12
        for v in range(ref.Q):
            for i in range(12):
                if (v >> i) & 1:
                    x_masks[i] |= 1 << v
        all_ones = (1 << ref.Q) - 1

        # Verify exhaustively over all 3329 x for representative intervals of every Compress_d.
        test_cases = []
        for d in (1, 4, 5, 10, 11):
            m = 1 << d
            for y in sorted({y for y in (0, 1, 2, m // 3, m // 2, m - 2, m - 1) if 0 <= y < m}):
                test_cases.append((d, y))

        for d, y in test_cases:
            L, R = ref.compress_preimage_interval(d, y)
            wrap = 1 if L > R else 0
            L_masks = [all_ones if ((L >> i) & 1) else 0 for i in range(12)]
            R_masks = [all_ones if ((R >> i) & 1) else 0 for i in range(12)]
            out_mask = c.eval_bitsliced(
                {"x": x_masks, "L": L_masks, "R": R_masks, "wrap": [all_ones if wrap else 0]},
                ref.Q,
            )["ok"][0]
            for v in range(ref.Q):
                self.assertEqual(
                    (out_mask >> v) & 1,
                    1 if ref.compress(d, v) == y else 0,
                    f"d={d}, y={y}, L={L}, R={R}, x={v}",
                )

    def test_cyclic_interval_const_exhaustive(self) -> None:
        # Pack all 3329 values of x once.
        x_masks = [0] * 12
        for v in range(ref.Q):
            for i in range(12):
                if (v >> i) & 1:
                    x_masks[i] |= 1 << v

        for d in (1, 4, 5, 10, 11):
            m = 1 << d
            ys = sorted({y for y in (0, 1, 2, 3, m // 4, m // 2, m - 2, m - 1) if 0 <= y < m})
            for y in ys:
                L, R = ref.compress_preimage_interval(d, y)
                c = Circuit(f"iv_const_d{d}_y{y}")
                x = c.add_input("x", 12, InputClass.PARTY0)
                c.add_output("ok", [comp.cyclic_interval_const(c, x, L, R)])
                out_mask = c.eval_bitsliced({"x": x_masks}, ref.Q)["ok"][0]
                for v in range(ref.Q):
                    self.assertEqual(
                        (out_mask >> v) & 1,
                        1 if ref.compress(d, v) == y else 0,
                        f"const d={d}, y={y}, L={L}, R={R}, x={v}",
                    )

    def test_and_tree_and_select_256(self) -> None:
        # AND tree on 768 bits -> 767 AND gates, depth 10.
        c = Circuit("and_tree_768")
        bits = c.add_input("b", 768, InputClass.PARTY0)
        c.add_output("all", [c.and_tree(bits)])
        self.assertEqual(c.stats().and_count, 767)
        self.assertEqual(c.stats().and_depth, 10)
        self.assertEqual(c.eval({"b": [1] * 768})["all"], [1])
        bad = [1] * 768
        bad[513] = 0
        self.assertEqual(c.eval({"b": bad})["all"], [0])

        # 256-bit 2:1 select -> 256 AND gates, depth 1.
        cs = Circuit("select_256")
        sel = cs.add_input_bit("sel", InputClass.PARTY0)
        a = cs.add_input("a", 256, InputClass.PARTY0)
        b = cs.add_input("b", 256, InputClass.PARTY1)
        cs.add_output("out", comp.select_bits(cs, sel, a, b))
        self.assertEqual(cs.stats().and_count, 256)
        self.assertEqual(cs.stats().and_depth, 1)
        rng = random.Random(7)
        av = [rng.randint(0, 1) for _ in range(256)]
        bv = [rng.randint(0, 1) for _ in range(256)]
        self.assertEqual(cs.eval({"sel": [0], "a": av, "b": bv})["out"], av)
        self.assertEqual(cs.eval({"sel": [1], "a": av, "b": bv})["out"], bv)

    def test_mod_add_small_exhaustive(self) -> None:
        # 1. (m' + r) mod 3329 for m' in {0, 1}, r in [0, 3328] -> 14 AND gates.
        c1 = Circuit("mod_add_bit")
        m = c1.add_input_bit("m", InputClass.PARTY0)
        r = c1.add_input("r", 12, InputClass.PARTY1)
        c1.add_output("s", comp.mod_add_bit_q(c1, m, r))
        self.assertEqual(c1.stats().and_count, 14)

        n_lanes = 2 * ref.Q
        m_mask = 0
        r_masks = [0] * 12
        lane = 0
        for mv in (0, 1):
            for rv in range(ref.Q):
                if mv:
                    m_mask |= 1 << lane
                for i in range(12):
                    if (rv >> i) & 1:
                        r_masks[i] |= 1 << lane
                lane += 1
        out_masks = c1.eval_bitsliced({"m": [m_mask], "r": r_masks}, n_lanes)["s"]
        lane = 0
        for mv in (0, 1):
            for rv in range(ref.Q):
                got = sum(((out_masks[i] >> lane) & 1) << i for i in range(12))
                self.assertEqual(got, (mv + rv) % ref.Q, f"m={mv}, r={rv}")
                lane += 1

        # 2. (1665 * m' + r) mod 3329 -> 16 AND gates.
        cd = Circuit("mod_add_decomp1")
        md = cd.add_input_bit("m", InputClass.PARTY0)
        rd = cd.add_input("r", 12, InputClass.PARTY1)
        cd.add_output("s", comp.mod_add_decompress1_q(cd, md, rd))
        self.assertEqual(cd.stats().and_count, 16)
        out_masks = cd.eval_bitsliced({"m": [m_mask], "r": r_masks}, n_lanes)["s"]
        lane = 0
        for mv in (0, 1):
            for rv in range(ref.Q):
                got = sum(((out_masks[i] >> lane) & 1) << i for i in range(12))
                self.assertEqual(got, (1665 * mv + rv) % ref.Q, f"decomp1 m={mv}, r={rv}")
                lane += 1

        # 3. (x + r) mod 3329 for CBD x in [-eta, eta], r in [0, 3328].
        for eta, expected_ands in ((3, 18), (2, 17)):
            cc = Circuit(f"mod_add_cbd_{eta}")
            x = cc.add_input("x", 3, InputClass.PARTY0)
            rr = cc.add_input("r", 12, InputClass.PARTY1)
            cc.add_output("s", comp.mod_add_cbd_q(cc, x, rr, eta=eta))
            self.assertEqual(cc.stats().and_count, expected_ands)

            xs = list(range(-eta, eta + 1))
            n_l = len(xs) * ref.Q
            x_masks = [0] * 3
            rr_masks = [0] * 12
            lane = 0
            for xv in xs:
                xb = _signed_to_bits(xv, 3)
                for rv in range(ref.Q):
                    for i in range(3):
                        if xb[i]:
                            x_masks[i] |= 1 << lane
                    for i in range(12):
                        if (rv >> i) & 1:
                            rr_masks[i] |= 1 << lane
                    lane += 1
            out_masks = cc.eval_bitsliced({"x": x_masks, "r": rr_masks}, n_l)["s"]
            lane = 0
            for xv in xs:
                for rv in range(ref.Q):
                    got = sum(((out_masks[i] >> lane) & 1) << i for i in range(12))
                    self.assertEqual(got, (xv + rv) % ref.Q, f"eta={eta}, x={xv}, r={rv}")
                    lane += 1

    def test_mod_sub_small_exhaustive(self) -> None:
        # 1. (x - e) mod 3329 for x in [0, 3328], signed 3-bit e in [-eta, eta].
        for eta, expected_ands, expected_depth in ((2, 17, 14), (3, 18, 16)):
            c = Circuit(f"mod_sub_small_{eta}")
            x = c.add_input("x", 12, InputClass.PARTY0)
            e = c.add_input("e", 3, InputClass.PARTY0)
            c.add_output("t", comp.mod_sub_small_q(c, x, e, eta=eta))
            st = c.stats()
            self.assertEqual(st.and_count, expected_ands)
            self.assertEqual(st.and_depth, expected_depth)

            es = list(range(-eta, eta + 1))
            n_l = len(es) * ref.Q
            x_masks = [0] * 12
            e_masks = [0] * 3
            lane = 0
            for ev in es:
                eb = _signed_to_bits(ev, 3)
                for xv in range(ref.Q):
                    for i in range(12):
                        if (xv >> i) & 1:
                            x_masks[i] |= 1 << lane
                    for i in range(3):
                        if eb[i]:
                            e_masks[i] |= 1 << lane
                    lane += 1
            out_masks = c.eval_bitsliced({"x": x_masks, "e": e_masks}, n_l)["t"]
            lane = 0
            for ev in es:
                for xv in range(ref.Q):
                    got = sum(((out_masks[i] >> lane) & 1) << i for i in range(12))
                    self.assertEqual(got, (xv - ev) % ref.Q, f"eta={eta}, x={xv}, e={ev}")
                    lane += 1

        # 2. (x - e - 1665 * m') mod 3329 for x in [0, 3328], signed e in [-eta, eta], m' in {0, 1}.
        for eta, expected_ands in ((2, 22), (3, 24)):
            cd = Circuit(f"mod_sub_small_decomp1_{eta}")
            x = cd.add_input("x", 12, InputClass.PARTY0)
            e = cd.add_input("e", 3, InputClass.PARTY0)
            m = cd.add_input_bit("m", InputClass.PARTY0)
            cd.add_output("t", comp.mod_sub_small_decompress1_q(cd, x, e, m, eta=eta))
            self.assertEqual(cd.stats().and_count, expected_ands)

            es = list(range(-eta, eta + 1))
            n_l = 2 * len(es) * ref.Q
            x_masks = [0] * 12
            e_masks = [0] * 3
            m_mask = 0
            lane = 0
            for mv in (0, 1):
                for ev in es:
                    eb = _signed_to_bits(ev, 3)
                    for xv in range(ref.Q):
                        if mv:
                            m_mask |= 1 << lane
                        for i in range(12):
                            if (xv >> i) & 1:
                                x_masks[i] |= 1 << lane
                        for i in range(3):
                            if eb[i]:
                                e_masks[i] |= 1 << lane
                        lane += 1
            out_masks = cd.eval_bitsliced({"x": x_masks, "e": e_masks, "m": [m_mask]}, n_l)["t"]
            lane = 0
            for mv in (0, 1):
                for ev in es:
                    for xv in range(ref.Q):
                        got = sum(((out_masks[i] >> lane) & 1) << i for i in range(12))
                        self.assertEqual(
                            got,
                            (xv - ev - 1665 * mv) % ref.Q,
                            f"decomp1 eta={eta}, x={xv}, e={ev}, m={mv}",
                        )
                        lane += 1

    def test_mod_arith_q(self) -> None:
        rng = random.Random(2026)

        # mod_add_q & mod_sub_q
        ca = Circuit("mod_add_sub")
        a = ca.add_input("a", 12, InputClass.PARTY0)
        b = ca.add_input("b", 12, InputClass.PARTY1)
        ca.add_output("add", comp.mod_add_q(ca, a, b))
        ca.add_output("sub", comp.mod_sub_q(ca, a, b))

        # mod_mul_q
        cm = Circuit("mod_mul")
        am = cm.add_input("a", 12, InputClass.PARTY0)
        bm = cm.add_input("b", 12, InputClass.PARTY1)
        cm.add_output("mul", comp.mod_mul_q(cm, am, bm))

        # mod_mul_const_q (e.g. inv_128 = 3303)
        cc = Circuit("mod_mul_const")
        ac = cc.add_input("a", 12, InputClass.PARTY0)
        cc.add_output("mul", comp.mod_mul_const_q(cc, ac, ref.INV_128_MOD_Q))

        pairs = [(0, 0), (0, 3328), (3328, 3328), (1664, 1665), (3328, 1), (1, 3328)]
        pairs += [(rng.randrange(ref.Q), rng.randrange(ref.Q)) for _ in range(200)]
        n_l = len(pairs)
        a_m = [0] * 12
        b_m = [0] * 12
        for idx, (av, bv) in enumerate(pairs):
            for i in range(12):
                if (av >> i) & 1:
                    a_m[i] |= 1 << idx
                if (bv >> i) & 1:
                    b_m[i] |= 1 << idx

        res_as = ca.eval_bitsliced({"a": a_m, "b": b_m}, n_l)
        res_m = cm.eval_bitsliced({"a": a_m, "b": b_m}, n_l)["mul"]
        res_c = cc.eval_bitsliced({"a": a_m}, n_l)["mul"]
        for idx, (av, bv) in enumerate(pairs):
            g_add = sum(((res_as["add"][i] >> idx) & 1) << i for i in range(12))
            g_sub = sum(((res_as["sub"][i] >> idx) & 1) << i for i in range(12))
            g_mul = sum(((res_m[i] >> idx) & 1) << i for i in range(12))
            g_cm = sum(((res_c[i] >> idx) & 1) << i for i in range(12))
            self.assertEqual(g_add, (av + bv) % ref.Q)
            self.assertEqual(g_sub, (av - bv) % ref.Q)
            self.assertEqual(g_mul, (av * bv) % ref.Q)
            self.assertEqual(g_cm, (av * ref.INV_128_MOD_Q) % ref.Q)

    def test_gf128_karatsuba_and_square(self) -> None:
        c = Circuit("gf128_mul_test")
        a = c.add_input("a", 128, InputClass.PARTY0)
        b = c.add_input("b", 128, InputClass.PARTY1)
        c.add_output("p", comp.gf128_mul(c, a, b))
        st = c.stats()
        self.assertEqual(st.and_count, 3**7)
        self.assertEqual(st.and_depth, 1)

        cs = Circuit("gf128_sq_test")
        sa = cs.add_input("a", 128, InputClass.PARTY0)
        cs.add_output("sq", comp.gf128_square(cs, sa))
        st_sq = cs.stats()
        self.assertEqual(st_sq.and_count, 0)
        self.assertEqual(st_sq.and_depth, 0)

        # Independent shift-and-reduce reference over GF(2^128) mod (x^128 + x^7 + x^2 + x + 1).
        def shift_reduce_mul(x: int, y: int) -> int:
            mask = (1 << 128) - 1
            acc = 0
            cur = x & mask
            for i in range(128):
                if (y >> i) & 1:
                    acc ^= cur
                hi = (cur >> 127) & 1
                cur = (cur << 1) & mask
                if hi:
                    cur ^= 0x87
            return acc

        rng = random.Random(202612)
        mask128 = (1 << 128) - 1
        pairs = [
            (0, 0),
            (0, 1),
            (1, 0),
            (1, 1),
            (2, 1 << 127),  # x * x^127 = x^128 == 0x87
            (1 << 127, 1 << 127),
            (mask128, mask128),
            (0x87, 1 << 126),
        ]
        pairs += [(rng.getrandbits(128), rng.getrandbits(128)) for _ in range(248)]

        n_lanes = len(pairs)
        a_m = [0] * 128
        b_m = [0] * 128
        for lane, (av, bv) in enumerate(pairs):
            for i in range(128):
                if (av >> i) & 1:
                    a_m[i] |= 1 << lane
                if (bv >> i) & 1:
                    b_m[i] |= 1 << lane

        out_mul = c.eval_bitsliced({"a": a_m, "b": b_m}, n_lanes)["p"]
        out_sq = cs.eval_bitsliced({"a": a_m}, n_lanes)["sq"]
        for lane, (av, bv) in enumerate(pairs):
            got_mul = sum(((out_mul[i] >> lane) & 1) << i for i in range(128))
            got_sq = sum(((out_sq[i] >> lane) & 1) << i for i in range(128))
            exp_mul = shift_reduce_mul(av, bv)
            self.assertEqual(comp.gf128_mul_ref(av, bv), exp_mul)
            self.assertEqual(got_mul, exp_mul)
            self.assertEqual(got_sq, shift_reduce_mul(av, av))


if __name__ == "__main__":
    unittest.main()
