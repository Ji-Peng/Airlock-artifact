"""Direct CBD sampling and masking, including a 200-key distribution check."""

import hashlib
import math
import random
import unittest
from collections import Counter

from tools.circuits.circuits import circuit_keygen, circuit_beta_tail
from tools.circuits.checks import check_opened_masks_fresh, check_public_output_obligation, check_no_constant_inputs
from tools.circuits.mlkem_ref import get_params


def bits(x, n):
    return [(x >> b) & 1 for b in range(n)]


class KeygenTests(unittest.TestCase):
    def check_keys(self, ps, samples):
        p = get_params(ps)
        c = circuit_keygen(p)
        for check in (check_opened_masks_fresh(c, output_groups=['masked', 'C_z']),
                      check_public_output_obligation(c), check_no_constant_inputs(c)):
            self.assertTrue(check.passed, check.violations[:3])
        rng = random.Random(0x12345678 + p.k)
        count = 2 * p.k * 256
        cases = []
        expected = []
        hist = [Counter(), Counter()]
        for _ in range(samples):
            coins = [rng.randrange(2) ^ rng.randrange(2) for _ in range(count * 2 * p.eta1)]
            masks = [(rng.randrange(3329) + rng.randrange(3329)) % 3329 for _ in range(count)]
            z = rng.randbytes(32)
            omega = rng.randbytes(32)
            case = dict(coins=coins, r=[b for r in masks for b in bits(r, 12)],
                        z=[b for r in z for b in bits(r, 8)],
                        omega=[b for r in omega for b in bits(r, 8)])
            cases.append(case)
            cbd = []
            for j in range(count):
                off = 2 * p.eta1 * j
                x = sum(coins[off:off + p.eta1]) - sum(coins[off + p.eta1:off + 2 * p.eta1])
                self.assertTrue(-p.eta1 <= x <= p.eta1)
                cbd.append(x)
                hist[int(j >= count // 2)][x] += 1
            expected.append(([(x + r) % 3329 for x, r in zip(cbd, masks)],
                             hashlib.sha3_256(z + omega).digest()))
        packed = {name: [sum(case[name][i] << lane for lane, case in enumerate(cases))
                         for i in range(len(cases[0][name]))] for name in cases[0]}
        result = c.eval_bitsliced(packed, n_lanes=samples)
        for lane, (masked, cz) in enumerate(expected):
            got = [sum(((result['masked'][12 * i + b] >> lane) & 1) << b for b in range(12))
                   for i in range(count)]
            self.assertEqual(got, masked)
            got_hash = bytes(sum(((result['C_z'][8 * i + b] >> lane) & 1) << b for b in range(8))
                             for i in range(32))
            self.assertEqual(got_hash, cz)
        if samples >= 200:
            for name, counts in zip(('s', 'e'), hist):
                n = samples * count // 2
                expected_hist = {j: n * math.comb(2 * p.eta1, j + p.eta1) / 2**(2 * p.eta1)
                                 for j in range(-p.eta1, p.eta1 + 1)}
                chi = sum((counts[j] - v)**2 / v for j, v in expected_hist.items())
                print(f'{ps} {name}: keys={samples}, histogram={dict(sorted(counts.items()))}, '
                      f'chi_square={chi:.6f}, df={2 * p.eta1}', flush=True)
                self.assertLess(chi, 40)
        print(f'{ps}: AND={c.stats().and_count}, regions={c.and_counts_by_region()}', flush=True)

    def test_server_suffix(self):
        for ps, expected in [('512', 19455), ('768', 25855)]:
            c = circuit_beta_tail(ps, server_requester=True)
            self.assertEqual([g.name for g in c.output_groups], ['K'])
            self.assertFalse(any(g.name.startswith(('k_R', 'k_p_R')) for g in c.input_groups))
            self.assertEqual(c.stats().and_count, expected)

    def test_512_distribution(self):
        self.check_keys('512', 200)

    def test_768(self):
        self.check_keys('768', 8)


if __name__ == '__main__':
    unittest.main()
