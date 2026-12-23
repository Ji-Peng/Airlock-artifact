"""Fast end-to-end unit tests for all seven threshold ML-KEM attacks and CLI."""

from __future__ import annotations

import csv
import os
import tempfile
import unittest

import numpy as np

from attacks.sim.__main__ import CSV_FIELDS, main as cli_main
from attacks.sim.attacks import (
    attack_input_substitution,
    attack_kpke_oracle,
    attack_reenc_shift,
    attack_rollback,
    attack_split_binding,
    attack_validity_flip,
    attack_w_shift,
)
from attacks.sim.mlkem import MLKEM, PARAMS


class TestAttacks(unittest.TestCase):
    def test_kpke_oracle_all_params(self) -> None:
        expected = {512: 6, 768: 9, 1024: 12}
        for param in sorted(PARAMS.keys()):
            kem = MLKEM(param, seed=1000 + param)
            res = attack_kpke_oracle(kem, np.random.default_rng(7 + param))
            self.assertTrue(res.key_recovered)
            self.assertEqual(res.queries, expected[param])

    def test_rollback_all_params(self) -> None:
        for param, (k, *_rest) in sorted(PARAMS.items()):
            kem = MLKEM(param, seed=1000 + param)
            res = attack_rollback(kem, np.random.default_rng(7 + param))
            self.assertTrue(res.key_recovered)
            self.assertEqual(res.reuses, k)
            self.assertEqual(res.queries, 2 * k)

    def test_split_binding_512(self) -> None:
        kem = MLKEM(512, seed=1512)
        res = attack_split_binding(kem, np.random.default_rng(519))
        self.assertTrue(res.key_recovered)
        self.assertEqual(res.aborts, res.queries)
        self.assertGreater(res.aborts, 1200)
        self.assertLess(res.aborts, 1450)

    def test_validity_flip_bruteforce_and_emulated(self) -> None:
        kem = MLKEM(512, seed=1512)
        res_p4 = attack_validity_flip(
            kem,
            np.random.default_rng(1),
            batch_size=4,
            emulate_offline_search=False,
        )
        self.assertTrue(res_p4.key_recovered)
        self.assertEqual(res_p4.offline_mode, "bruteforce")

        res_p8 = attack_validity_flip(
            kem,
            np.random.default_rng(1),
            batch_size=8,
            emulate_offline_search=False,
        )
        self.assertTrue(res_p8.key_recovered)
        self.assertEqual(res_p8.offline_mode, "bruteforce")
        self.assertLess(res_p8.queries, res_p4.queries)

        res_p32 = attack_validity_flip(
            kem,
            np.random.default_rng(1),
            batch_size=32,
            emulate_offline_search=True,
        )
        self.assertTrue(res_p32.key_recovered)
        self.assertEqual(res_p32.offline_mode, "emulated")
        self.assertLess(res_p32.queries, 50)

    def test_reenc_shift_512(self) -> None:
        kem = MLKEM(512, seed=1512)
        res = attack_reenc_shift(kem, np.random.default_rng(519))
        self.assertTrue(res.key_recovered)
        self.assertEqual(res.queries, 1325)

    def test_w_shift_and_input_substitution_equivalence_512(self) -> None:
        kem1 = MLKEM(512, seed=1512)
        kem2 = MLKEM(512, seed=1512)
        res_w = attack_w_shift(kem1, np.random.default_rng(519))
        res_sub = attack_input_substitution(kem2, np.random.default_rng(519))
        self.assertTrue(res_w.key_recovered)
        self.assertTrue(res_sub.key_recovered)
        self.assertEqual(res_w.queries, res_sub.queries)

    def test_determinism_and_cli_csv_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            csv1 = os.path.join(tmpdir, "out1.csv")
            csv2 = os.path.join(tmpdir, "out2.csv")
            rc1 = cli_main(
                [
                    "rollback",
                    "--param",
                    "512",
                    "--trials",
                    "2",
                    "--seed",
                    "1000",
                    "--out",
                    csv1,
                ]
            )
            rc2 = cli_main(
                [
                    "rollback",
                    "--param",
                    "512",
                    "--trials",
                    "2",
                    "--seed",
                    "1000",
                    "--out",
                    csv2,
                ]
            )
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)

            with open(csv1, newline="", encoding="utf-8") as f1:
                rows1 = list(csv.DictReader(f1))
            with open(csv2, newline="", encoding="utf-8") as f2:
                rows2 = list(csv.DictReader(f2))

            self.assertEqual(list(rows1[0].keys()), CSV_FIELDS)
            self.assertEqual(len(rows1), 2)
            for r1, r2 in zip(rows1, rows2):
                self.assertEqual(r1["queries"], r2["queries"])
                self.assertEqual(r1["reuses"], r2["reuses"])
                self.assertEqual(r1["seed"], r2["seed"])
                self.assertEqual(r1["key_recovered"], "True")


if __name__ == "__main__":
    unittest.main()
