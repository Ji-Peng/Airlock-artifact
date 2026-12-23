#!/usr/bin/env python3
"""Regression checks for the selective-leak test's acceptance conditions."""
import contextlib
import io
import unittest
from unittest.mock import patch

import run_star


def records(fixture, flipped):
    a, b0, b1 = fixture
    return (f"STAR_TEST_INPUT bank=1 candidate=0 a={a} b0={b0} b1={b1}\n"
            f"STAR_TEST_HOOK bank=1 candidate=0 flipped={flipped}\n")


def result(fixture, flipped, survives=None):
    if survives is None:
        survives = fixture[0] == "0"
    out = records(fixture, flipped)
    if survives:
        return [0, 0], out + "PASS party=0 mode=hook\nPASS party=1 mode=hook\n"
    return [1, -15], out + "cut-and-choose-star: a cut star is incorrect\n"


class SelectiveLeakTest(unittest.TestCase):
    def test_all_predicates(self):
        for flipped in (1, 2, 3):
            for code in range(8):
                fixture = f"{code:03b}"
                run_star.check_selective_run(*result(fixture, flipped), fixture, flipped)

    def test_ignored_hook_is_rejected(self):
        rcs, out = result("000", 0)
        with self.assertRaisesRegex(AssertionError, "required coordinates"):
            run_star.check_selective_run(rcs, out, "000", 2)

    def test_missing_record_is_rejected(self):
        with self.assertRaisesRegex(AssertionError, "input record"):
            run_star.check_selective_run([0, 0], "", "000", 1)

    def test_wrong_survival_predicate_is_rejected(self):
        for fixture in ("001", "100"):
            # A broken implementation selects on b1 instead of a.
            with self.assertRaises(AssertionError):
                run_star.check_selective_run(
                    *result(fixture, 2, survives=fixture[2] == "0"), fixture, 2)

    def test_supervisor_checks_every_case(self):
        def pair(exe, mode, workers, hook, fixture):
            mask = {"cnc_star_flip_prod0_one": 1, "cnc_star_flip_prod1_one": 2,
                    "cnc_star_flip_prod_both_one": 3}[hook]
            return result(fixture, mask)
        with patch.object(run_star, "run_pair", side_effect=pair) as runner:
            with contextlib.redirect_stdout(io.StringIO()):
                run_star.check_selective_leaks("unused", 2)
        self.assertEqual(runner.call_count, 24)
        self.assertEqual(len({(c.kwargs["hook"], c.kwargs["fixture"])
                              for c in runner.call_args_list}), 24)

    def test_one_ignored_coordinate_cannot_hide_in_total(self):
        def pair(exe, mode, workers, hook, fixture):
            mask = 1 if hook == "cnc_star_flip_prod0_one" else 0
            return result(fixture, mask, survives=mask == 0 or fixture[0] == "0")
        with patch.object(run_star, "run_pair", side_effect=pair):
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(AssertionError, "required coordinates"):
                    run_star.check_selective_leaks("unused", 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
