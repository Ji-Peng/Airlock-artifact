"""Tests for Boolean netlist builder, evaluator, optimizer, and Bristol export."""

from __future__ import annotations

import random
import unittest

from tools.circuits.builder import (
    Circuit,
    InputClass,
    eval_bristol,
    is_offline_region,
    optimize_public_const_and_sharing,
)


class TestBuilder(unittest.TestCase):
    def test_constant_propagation_and_structural_hashing(self) -> None:
        c = Circuit("test_shash")
        a = c.add_input_bit("a", InputClass.PARTY0)
        b = c.add_input_bit("b", InputClass.PARTY1)
        p = c.add_input_bit("p", InputClass.PUBLIC_CONST)

        # Constants
        self.assertEqual(c.xor_gate(a, 0), a)
        self.assertEqual(c.xor_gate(a, a), 0)
        self.assertEqual(c.and_gate(a, 0), 0)
        self.assertEqual(c.and_gate(a, 1), a)
        self.assertEqual(c.and_gate(a, a), a)
        self.assertEqual(c.and_gate(a, c.not_gate(a)), 0)
        self.assertEqual(c.not_gate(c.not_gate(a)), a)

        # XOR with public_const costs 0 AND gates and 0 AND depth.
        ap = c.xor_gate(a, p)
        self.assertEqual(c.stats(live_only=False).and_count, 0)
        self.assertEqual(c.and_depth[ap], 0)

        # Structural hashing merges identical AND gates (commutativity included).
        g1 = c.and_gate(a, b)
        g2 = c.and_gate(b, a)
        self.assertEqual(g1, g2)
        self.assertEqual(c.stats(live_only=False).and_count, 1)
        self.assertEqual(c.and_depth[g1], 1)

        c.add_output("out", [g1, ap])
        st = c.stats()
        self.assertEqual(st.and_count, 1)
        self.assertEqual(st.and_depth, 1)

    def test_bristol_export_and_bitsliced_eval(self) -> None:
        c = Circuit("bristol_test")
        x = c.add_input("x", 4, InputClass.PARTY0)
        y = c.add_input("y", 4, InputClass.PARTY1)
        out = [c.mux(x[0], y[i], c.xor_gate(x[i], y[i])) for i in range(4)]
        out.append(c.const(1))
        out.append(c.const(0))
        c.add_output("z", out)

        bristol = c.to_bristol()
        rng = random.Random(42)
        n_cases = 32
        x_cases = [[rng.randint(0, 1) for _ in range(4)] for _ in range(n_cases)]
        y_cases = [[rng.randint(0, 1) for _ in range(4)] for _ in range(n_cases)]

        # Pack into bit-sliced masks.
        x_masks = [0] * 4
        y_masks = [0] * 4
        for lane in range(n_cases):
            for i in range(4):
                x_masks[i] |= x_cases[lane][i] << lane
                y_masks[i] |= y_cases[lane][i] << lane
        bs_out = c.eval_bitsliced({"x": x_masks, "y": y_masks}, n_cases)["z"]

        for lane in range(n_cases):
            ev = c.eval({"x": x_cases[lane], "y": y_cases[lane]})["z"]
            br = eval_bristol(bristol, x_cases[lane] + y_cases[lane])
            bs = [(bs_out[i] >> lane) & 1 for i in range(len(out))]
            self.assertEqual(ev, br)
            self.assertEqual(ev, bs)

    def test_public_const_and_normalization(self) -> None:
        # Build AND(a ^ 0, b ^ 1) and AND(a ^ 1, b ^ 0) -> should merge to 1 AND gate!
        c = Circuit("norm_test")
        a = c.add_input_bit("a", InputClass.PARTY0)
        b = c.add_input_bit("b", InputClass.PARTY0)
        g1 = c.and_gate(a, c.not_gate(b))
        g2 = c.and_gate(c.not_gate(a), b)
        g3 = c.and_gate(c.not_gate(a), c.not_gate(b))
        c.add_output("o", [g1, g2, g3])
        self.assertEqual(c.stats().and_count, 3)

        opt = optimize_public_const_and_sharing(c)
        self.assertEqual(opt.stats().and_count, 1)
        for va in (0, 1):
            for vb in (0, 1):
                self.assertEqual(
                    c.eval({"a": [va], "b": [vb]})["o"],
                    opt.eval({"a": [va], "b": [vb]})["o"],
                )

    def test_bristol_export_on_mlkem_components(self) -> None:
        from tools.circuits import components as comp
        from tools.circuits import mlkem_ref as ref

        c = Circuit("compress1_bristol")
        x = c.add_input("x", 12, InputClass.PARTY0)
        c.add_output("b", [comp.compress1(c, x)])
        br = c.to_bristol()
        for val in (0, 832, 833, 1664, 2496, 2497, 3328):
            bits = [(val >> i) & 1 for i in range(12)]
            self.assertEqual(eval_bristol(br, bits), [ref.compress(1, val)])

    def test_wire_classes_and_regions(self) -> None:
        c = Circuit("classes_regions")
        sh0 = c.add_input("sh0", 2, InputClass.AUTH_SHARE)
        sh1 = c.add_input("sh1", 2, InputClass.AUTH_SHARE)
        bnd = c.add_input("bnd", 2, InputClass.BOUND)
        crs = c.add_input("crs", 2, InputClass.CROSS)
        pub = c.add_input("pub", 2, InputClass.PUBLIC_ONLINE)

        with self.assertRaises(ValueError):
            c.add_input("bad_const", 1, InputClass.CONST)
        with self.assertRaises(ValueError):
            c.add_input("bad_pubout", 1, InputClass.PUBLIC_OUTPUT)

        with c.region("offline.share_add"):
            off = [c.and_gate(sh0[i], sh1[i]) for i in range(2)]
        with c.region("alpha.online"):
            onl = [c.and_gate(c.xor_gate(off[i], pub[i]), c.not_gate(bnd[i])) for i in range(2)]
            # Duplicate up to constant parity to test region preservation under optimization.
            dup = c.and_gate(c.not_gate(c.xor_gate(off[0], pub[0])), bnd[0])
            out_pub = [c.xor_gate(onl[0], dup), onl[1]]
            out_crs = [c.and_gate(crs[i], onl[i]) for i in range(2)]

        c.add_output("opened", out_pub, output_class=InputClass.PUBLIC_OUTPUT)
        c.add_output("cross_out", out_crs, output_class=InputClass.CROSS)

        st = c.stats()
        self.assertEqual(st.inputs_by_class["auth_share"], 4)
        self.assertEqual(st.inputs_by_class["bound"], 2)
        self.assertEqual(st.inputs_by_class["cross"], 2)
        self.assertEqual(st.inputs_by_class["public_online"], 2)
        self.assertEqual(st.outputs_by_class["public_output"], 2)
        self.assertEqual(st.outputs_by_class["cross"], 2)
        self.assertEqual(st.and_counts_by_region, {"offline.share_add": 2, "alpha.online": 5})
        self.assertTrue(is_offline_region("offline.share_add"))
        self.assertTrue(is_offline_region("offline"))
        self.assertFalse(is_offline_region("alpha.online"))

        opt = optimize_public_const_and_sharing(c)
        opt_st = opt.stats()
        self.assertEqual(opt_st.and_counts_by_region, {"offline.share_add": 2, "alpha.online": 4})
        self.assertEqual(opt.output_groups[0].output_class, InputClass.PUBLIC_OUTPUT)
        self.assertEqual(opt.output_groups[1].output_class, InputClass.CROSS)

        vec = {"sh0": [1, 0], "sh1": [1, 1], "bnd": [0, 1], "crs": [1, 1], "pub": [0, 1]}
        self.assertEqual(c.eval(vec), opt.eval(vec))


if __name__ == "__main__":
    unittest.main()
