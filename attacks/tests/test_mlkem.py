"""Unit tests for the ML-KEM algebraic model and threshold tree helpers."""

from __future__ import annotations

import unittest

import numpy as np

from attacks.sim.mlkem import (
    MLKEM,
    N,
    PARAMS,
    Q,
    centered,
    compress,
    decompress,
    negacyclic_matrix,
    pmul,
    poly_inv,
    solve_mod_q,
    verify_honest_decaps,
)
from attacks.sim.trees import (
    cbd_pmf,
    minimax_threshold_tree,
    optimal_threshold_tree,
    threshold_table,
)


class TestMLKEMAlgebra(unittest.TestCase):
    def test_pmul_matches_negacyclic_matrix(self) -> None:
        rng = np.random.default_rng(42)
        a = rng.integers(0, Q, size=N, dtype=np.int64)
        b = rng.integers(0, Q, size=N, dtype=np.int64)
        prod_conv = pmul(a, b)
        prod_mat = (negacyclic_matrix(b) @ a) % Q
        self.assertTrue(np.array_equal(prod_conv, prod_mat))

    def test_poly_inv_and_singular(self) -> None:
        rng = np.random.default_rng(123)
        a = rng.integers(0, Q, size=N, dtype=np.int64)
        inv = poly_inv(a)
        self.assertIsNotNone(inv)
        e0 = np.zeros(N, dtype=np.int64)
        e0[0] = 1
        self.assertTrue(np.array_equal(pmul(a, inv), e0))
        self.assertIsNone(poly_inv(np.zeros(N, dtype=np.int64)))

    def test_solve_mod_q_random_and_singular(self) -> None:
        rng = np.random.default_rng(99)
        dim = 32
        mat = rng.integers(0, Q, size=(dim, dim), dtype=np.int64)
        x_true = rng.integers(0, Q, size=dim, dtype=np.int64)
        rhs = (mat @ x_true) % Q
        sol = solve_mod_q(mat, rhs)
        self.assertIsNotNone(sol)
        self.assertTrue(np.array_equal(sol, x_true))

        mat_sing = mat.copy()
        mat_sing[1] = mat_sing[0]
        self.assertIsNone(solve_mod_q(mat_sing, rhs))

    def test_honest_decaps_and_shares_all_params(self) -> None:
        for param in sorted(PARAMS.keys()):
            kem = MLKEM(param, seed=2000 + param)
            self.assertTrue(
                np.array_equal(centered((kem.s0 + kem.s1) % Q), kem.s)
            )
            rng = np.random.default_rng(3000 + param)
            self.assertTrue(verify_honest_decaps(kem, rng, num_tests=6))

    def test_determinism_keygen_and_enc(self) -> None:
        kem1 = MLKEM(768, seed=1768)
        kem2 = MLKEM(768, seed=1768)
        self.assertTrue(np.array_equal(kem1.A, kem2.A))
        self.assertTrue(np.array_equal(kem1.s, kem2.s))
        self.assertTrue(np.array_equal(kem1.t, kem2.t))
        self.assertEqual(kem1.h, kem2.h)
        m = np.zeros(N, dtype=np.int64)
        c1, _ = kem1.enc(m)
        c2, _ = kem2.enc(m)
        self.assertTrue(np.array_equal(c1[0], c2[0]))
        self.assertTrue(np.array_equal(c1[1], c2[1]))

    def test_binding_joint_vs_split(self) -> None:
        kem = MLKEM(512, seed=1512)
        zero = np.zeros((kem.k, N), dtype=np.int64)
        self.assertTrue(kem.binding_check_joint(zero))
        self.assertEqual(kem.binding_check_split(zero), (True, True))

        # Single-coefficient shift by +1: joint check rejects; split check
        # reveals [s[0, 0] <= eta1 - 1].
        ds = np.zeros((kem.k, N), dtype=np.int64)
        ds[0, 0] = 1
        self.assertFalse(kem.binding_check_joint(ds))
        s_ok, e_ok = kem.binding_check_split(ds)
        self.assertEqual(s_ok, bool(kem.s[0, 0] <= kem.eta1 - 1))
        self.assertFalse(e_ok)

    def test_threshold_table_and_trees(self) -> None:
        for param in sorted(PARAMS.keys()):
            kem = MLKEM(param, seed=1000 + param)
            a_idx, tab = threshold_table(kem)
            a = int(decompress(a_idx, kem.du))
            eta = kem.eta1
            for tau in range(-eta, eta):
                v = int(decompress(tab[tau], kem.dv))
                for s_val in range(-eta, eta + 1):
                    bit = int(compress((v - a * s_val) % Q, 1))
                    self.assertEqual(bit, 1 if s_val <= tau else 0)

        exp3, _, _ = optimal_threshold_tree(3)
        exp2, _, _ = optimal_threshold_tree(2)
        self.assertAlmostEqual(exp3, 2.5625, places=6)
        self.assertAlmostEqual(exp2, 2.3125, places=6)
        self.assertAlmostEqual(sum(cbd_pmf(3).values()), 1.0, places=12)
        self.assertEqual(minimax_threshold_tree(3)[0], 3)
        self.assertEqual(minimax_threshold_tree(2)[0], 3)


if __name__ == "__main__":
    unittest.main()
