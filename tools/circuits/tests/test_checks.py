"""Tests for mechanical structural checks (tools.circuits.checks)."""

from __future__ import annotations

import unittest

from tools.circuits import checks
from tools.circuits import circuits as circ
from tools.circuits import cli
from tools.circuits.builder import Circuit, InputClass, Op


class TestStructuralChecks(unittest.TestCase):
    def test_check1_inputs_reach_and_positive_and_negative(self) -> None:
        # Positive: public and cross-circuit inputs reach live AND via XOR/NOT only.
        c = Circuit("c1_ok")
        sec = c.add_input("sec", 2, InputClass.PARTY0)
        pub = c.add_input("pub", 2, InputClass.PUBLIC_ONLINE)
        cross = c.add_input("cross", 2, InputClass.PARTY0)
        g0 = c.and_gate(c.xor_gate(sec[0], pub[0]), c.not_gate(cross[0]))
        g1 = c.and_gate(c.not_gate(c.xor_gate(sec[1], pub[1])), c.xor_gate(cross[1], sec[0]))
        c.add_output("out", [g0, g1])
        r = checks.check_inputs_reach_and(c, cross_circuit_inputs=("cross",))
        self.assertTrue(r.passed)
        self.assertEqual(r.checked_count, 4)
        self.assertEqual(r.violations, ())

        # Negative 1: public wire bypasses AND gates straight to output via XOR/NOT.
        c_lin = Circuit("c1_linear_bypass")
        sec = c_lin.add_input("sec", 2, InputClass.PARTY0)
        pub = c_lin.add_input("pub", 2, InputClass.PUBLIC_ONLINE)
        g = c_lin.and_gate(sec[0], pub[0])
        bypass = c_lin.xor_gate(g, c_lin.not_gate(pub[1]))
        c_lin.add_output("out", [bypass])
        r_lin = checks.check_inputs_reach_and(c_lin)
        self.assertFalse(r_lin.passed)
        self.assertEqual(len(r_lin.violations), 1)
        self.assertEqual(r_lin.violations[0].group, "pub")
        self.assertEqual(r_lin.violations[0].index, 1)

        # Negative 2: cross-circuit wire feeds only a dead (pruned) AND gate.
        c_dead = Circuit("c1_dead_and")
        sec = c_dead.add_input("sec", 2, InputClass.PARTY0)
        cross = c_dead.add_input("cross", 2, InputClass.PARTY0)
        live_g = c_dead.and_gate(sec[0], cross[0])
        _dead_g = c_dead.and_gate(sec[1], cross[1])  # unreachable from outputs
        c_dead.add_output("out", [live_g])
        r_dead = checks.check_inputs_reach_and(c_dead, cross_circuit_inputs=("cross",))
        self.assertFalse(r_dead.passed)
        self.assertEqual(len(r_dead.violations), 1)
        self.assertEqual(r_dead.violations[0].group, "cross")
        self.assertEqual(r_dead.violations[0].index, 1)

    def test_check2_opened_outputs_and_support(self) -> None:
        c = Circuit("c2_test")
        a = c.add_input_bit("a", InputClass.PARTY0)
        b = c.add_input_bit("b", InputClass.PARTY0)
        r = c.add_input_bit("r", InputClass.PARTY1)
        g = c.and_gate(a, b)
        ok_and = g
        ok_xor = c.xor_gate(g, r)
        ok_not = c.not_gate(ok_xor)
        bad_raw = r
        bad_lin = c.xor_gate(a, r)
        bad_not = c.not_gate(bad_lin)

        # Artificially build a self-canceling XOR (g ^ r) ^ g bypassing structural hashing.
        g_xor_r = c._new_wire(Op.XOR, g, r, 1, InputClass.SECRET)
        bad_cancel = c._new_wire(Op.XOR, g_xor_r, g, 1, InputClass.SECRET)

        c.add_output("good", [ok_and, ok_xor, ok_not])
        c.add_output("bad", [bad_raw, bad_lin, bad_not, bad_cancel])

        r_good = checks.check_opened_outputs_have_and_support(c, output_groups=("good",))
        self.assertTrue(r_good.passed)
        self.assertEqual(r_good.checked_count, 3)

        r_bad = checks.check_opened_outputs_have_and_support(c, output_groups=("bad",))
        self.assertFalse(r_bad.passed)
        self.assertEqual(len(r_bad.violations), 4)
        self.assertEqual([v.index for v in r_bad.violations], [0, 1, 2, 3])

    def test_check3_no_constant_inputs(self) -> None:
        # Positive: folded constants leave zero constant operands or outputs.
        c_ok = Circuit("c3_ok")
        a = c_ok.add_input_bit("a", InputClass.PARTY0)
        b = c_ok.add_input_bit("b", InputClass.PARTY1)
        out = c_ok.xor_gate(c_ok.and_gate(a, b), c_ok.const(1))
        c_ok.add_output("o", [out])
        self.assertTrue(checks.check_no_constant_inputs(c_ok).passed)

        # Negative 1: bare constant output wire.
        c_out = Circuit("c3_const_out")
        a = c_out.add_input_bit("a", InputClass.PARTY0)
        c_out.add_output("o", [a, c_out.const(0)])
        r_out = checks.check_no_constant_inputs(c_out)
        self.assertFalse(r_out.passed)
        self.assertTrue(any(v.group == "o" and v.index == 1 for v in r_out.violations))

        # Negative 2: live AND on two PUBLIC_CONST wires.
        c_pc = Circuit("c3_pub_const_and")
        p0 = c_pc.add_input_bit("p0", InputClass.PUBLIC_CONST)
        p1 = c_pc.add_input_bit("p1", InputClass.PUBLIC_CONST)
        c_pc.add_output("o", [c_pc.and_gate(p0, p1)])
        r_pc = checks.check_no_constant_inputs(c_pc)
        self.assertFalse(r_pc.passed)

        # Negative 3: raw gate referencing CONST0 directly.
        c_raw = Circuit("c3_raw_const")
        a = c_raw.add_input_bit("a", InputClass.PARTY0)
        w_bad = c_raw._new_wire(Op.XOR, a, 0, 0, InputClass.PARTY0)
        c_raw.add_output("o", [w_bad])
        r_raw = checks.check_no_constant_inputs(c_raw)
        self.assertFalse(r_raw.passed)

    def test_all_paramsets_both_variants(self) -> None:
        for name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            for nw in (False, True):
                a_c = circ.circuit_alpha(name, optimize=True, noise_wires=nw)
                rep_a = checks.check_alpha(a_c, noise_wires=nw)
                self.assertTrue(rep_a.passed, rep_a.format_summary())

                b_c = circ.circuit_beta(name, bound_mode="public_online", noise_wires=nw)
                rep_b = checks.check_beta(b_c, noise_wires=nw)
                self.assertTrue(rep_b.passed, rep_b.format_summary())

    def test_cli_check_subcommand(self) -> None:
        rc = cli.main(["check", "--paramset", "512", "--noise-wires"])
        self.assertEqual(rc, 0)

    def test_public_output_obligation_positive_and_negative(self) -> None:
        # Build a small circuit with an offline region and an online region.
        c = Circuit("pub_out_obligation_unit")
        sh0 = c.add_input_bit("sh0", InputClass.AUTH_SHARE)
        sh1 = c.add_input_bit("sh1", InputClass.AUTH_SHARE)
        p0 = c.add_input_bit("p0", InputClass.PARTY0)
        p1 = c.add_input_bit("p1", InputClass.PARTY1)

        with c.region("offline.share_add"):
            g_off = c.and_gate(sh0, sh1)
        with c.region("alpha.online"):
            g_on = c.and_gate(p0, p1)
            ok_direct = g_on
            ok_xor_off = c.xor_gate(g_on, g_off)
            ok_not = c.not_gate(c.xor_gate(g_on, sh0))
            bad_off_only = c.xor_gate(g_off, p0)
            bad_linear = c.xor_gate(p0, sh0)
            # Self-canceling online AND: (g_on ^ g_off) ^ g_on = g_off.
            t_mix = c._new_wire(Op.XOR, g_on, g_off, 1, InputClass.SECRET)
            bad_cancel = c._new_wire(Op.XOR, t_mix, g_on, 1, InputClass.SECRET)

        # Positive circuit: only PUBLIC_OUTPUT opened, all bits have online AND support.
        c_ok = Circuit("pub_out_ok")
        a0 = c_ok.add_input_bit("a0", InputClass.AUTH_SHARE)
        a1 = c_ok.add_input_bit("a1", InputClass.AUTH_SHARE)
        b0 = c_ok.add_input_bit("b0", InputClass.PARTY0)
        b1 = c_ok.add_input_bit("b1", InputClass.PARTY1)
        with c_ok.region("offline.share_add"):
            goff = c_ok.and_gate(a0, a1)
        with c_ok.region("alpha.online"):
            gon = c_ok.and_gate(b0, b1)
            c_ok.add_output(
                "opened",
                [gon, c_ok.xor_gate(gon, goff), c_ok.not_gate(c_ok.xor_gate(gon, a0))],
                output_class=InputClass.PUBLIC_OUTPUT,
            )
            c_ok.add_output("cross", [goff], output_class=InputClass.CROSS)
        r_ok = checks.check_public_output_obligation(c_ok, opened_outputs=("opened",))
        self.assertTrue(r_ok.passed)
        self.assertEqual(r_ok.violations, ())

        # Negative: opening a non-PUBLIC_OUTPUT group fails.
        r_nonpub = checks.check_public_output_obligation(c_ok, opened_outputs=("opened", "cross"))
        self.assertFalse(r_nonpub.passed)
        self.assertTrue(any(v.group == "cross" for v in r_nonpub.violations))

        # Negative: omitting a PUBLIC_OUTPUT group from opened_outputs fails.
        r_omit = checks.check_public_output_obligation(c_ok, opened_outputs=())
        self.assertFalse(r_omit.passed)
        self.assertTrue(any(v.group == "opened" for v in r_omit.violations))

        # Negative: offline-only AND, purely linear, and self-canceling online AND all fail.
        c.add_output("good", [ok_direct, ok_xor_off, ok_not], output_class=InputClass.SECRET)
        c.add_output(
            "bad",
            [bad_off_only, bad_linear, bad_cancel],
            output_class=InputClass.PUBLIC_OUTPUT,
        )
        r_bad = checks.check_public_output_obligation(c, opened_outputs=("bad",))
        self.assertFalse(r_bad.passed)
        self.assertEqual(len(r_bad.violations), 3)
        self.assertEqual([v.index for v in r_bad.violations], [0, 1, 2])

    def test_v2_obligation_checks_all_paramsets(self) -> None:
        for name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
            a_c = circ.circuit_alpha_v2(name, optimize=True)
            rep_a = checks.check_alpha_v2(a_c)
            self.assertTrue(rep_a.passed, rep_a.format_summary())

            b_c = circ.circuit_beta_v2(name)
            rep_b = checks.check_beta_v2(b_c)
            self.assertTrue(rep_b.passed, rep_b.format_summary())

        rc = cli.main(["check", "--v2", "--paramset", "512"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()


class TestOpenedMasksFresh(unittest.TestCase):
    def test_small_positive_and_negative(self) -> None:
        c = Circuit("fresh_ok")
        x = c.add_input("x", 4, InputClass.PARTY0)
        r = c.add_input("r", 2, InputClass.AUTH_SHARE)
        g0 = c.and_gate(x[0], x[1])
        g1 = c.and_gate(x[2], x[3])
        # Shared AND parts, but independent: g0 + g1 and g1.
        o0 = c.xor_gate(c.xor_gate(g0, g1), r[0])
        o1 = c.xor_gate(g1, r[1])
        c.add_output("y", [o0, o1], output_class=InputClass.PUBLIC_OUTPUT)
        res = checks.check_opened_masks_fresh(c, output_groups=("y",))
        self.assertTrue(res.passed, res)

        # Two opened masks with the same AND part: their XOR reveals r0 + r1.
        d = Circuit("fresh_dependent")
        x = d.add_input("x", 2, InputClass.PARTY0)
        r = d.add_input("r", 2, InputClass.AUTH_SHARE)
        g = d.and_gate(x[0], x[1])
        d.add_output(
            "y",
            [d.xor_gate(g, r[0]), d.xor_gate(g, r[1])],
            output_class=InputClass.PUBLIC_OUTPUT,
        )
        res = checks.check_opened_masks_fresh(d, output_groups=("y",))
        self.assertFalse(res.passed)

        # An opened mask without any AND-output part.
        e = Circuit("fresh_linear")
        x = e.add_input("x", 2, InputClass.PARTY0)
        r = e.add_input("r", 1, InputClass.AUTH_SHARE)
        g = e.and_gate(x[0], x[1])
        e.add_output("y", [g, e.xor_gate(x[0], r[0])], output_class=InputClass.PUBLIC_OUTPUT)
        res = checks.check_opened_masks_fresh(e, output_groups=("y",))
        self.assertFalse(res.passed)
        self.assertEqual(res.violations[0].index, 1)

    def test_alpha_online_y_hat_512(self) -> None:
        c = circ.circuit_alpha_online("ML-KEM-512", optimize=True)
        res = checks.check_opened_masks_fresh(c, output_groups=("y_hat",))
        self.assertTrue(res.passed, res)
        self.assertEqual(res.checked_count, 6 * 256 * 12)
