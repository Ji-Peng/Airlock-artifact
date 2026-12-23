"""Threshold-test tables and optimal decision trees over CBD secrets."""

from __future__ import annotations

import math
from functools import lru_cache
from typing import Callable, Dict, List, Tuple

import numpy as np

from .mlkem import MLKEM, N, Q, compress, decompress


def threshold_table(kem: MLKEM) -> Tuple[int, Dict[int, int]]:
    """Find (a_idx, v_idx_by_tau) for crafted single-coefficient threshold tests.

    Returns the smallest compressed scalar a_idx (with Decompress_du(a_idx) <= q/2)
    and a mapping tab[tau] -> v_idx for tau in [-eta1, eta1 - 1] such that:
      - untouched coefficients (v_idx = 0) decrypt to 0 for all s in [-eta1, eta1],
      - setting cv[i] = tab[tau] decrypts coefficient i to 1 iff s[j, i] <= tau.
    """
    eta = kem.eta1
    for a_idx in range(1, 1 << kem.du):
        a = int(decompress(a_idx, kem.du))
        if a > Q // 2:
            continue
        if any(
            int(compress((0 - a * s) % Q, 1)) != 0 for s in range(-eta, eta + 1)
        ):
            continue
        tab: Dict[int, int] = {}
        for tau in range(-eta, eta):
            for v_idx in range(1 << kem.dv):
                v = int(decompress(v_idx, kem.dv))
                bits = [
                    int(compress((v - a * s) % Q, 1))
                    for s in range(-eta, eta + 1)
                ]
                want = [1 if s <= tau else 0 for s in range(-eta, eta + 1)]
                if bits == want:
                    tab[tau] = v_idx
                    break
        if len(tab) == 2 * eta:
            return a_idx, tab
    raise RuntimeError(f"Failed to build threshold table for ML-KEM-{kem.level}")


def cbd_pmf(eta: int) -> Dict[int, float]:
    """Return the exact probability mass function of B_eta on [-eta, eta]."""
    return {
        v: math.comb(2 * eta, eta + v) / (4.0**eta)
        for v in range(-eta, eta + 1)
    }


def optimal_threshold_tree(
    eta: int,
) -> Tuple[float, Callable[[int, int], int], List[int]]:
    """Build the minimum expected-depth threshold decision tree for B_eta.

    Returns:
        expected_depth: Exact expected number of threshold tests per coefficient.
        split_fn: Function mapping (lo, hi) with lo < hi to split index sp
            testing [s <= vals[sp]].
        vals: Sorted list of possible values [-eta, ..., eta].
    """
    pmf = cbd_pmf(eta)
    vals = list(range(-eta, eta + 1))

    @lru_cache(maxsize=None)
    def cost(lo: int, hi: int) -> Tuple[float, int]:
        if lo == hi:
            return 0.0, -1
        weight = sum(pmf[vals[i]] for i in range(lo, hi + 1))
        best_cost = float("inf")
        best_sp = lo
        for sp in range(lo, hi):
            c = weight + cost(lo, sp)[0] + cost(sp + 1, hi)[0]
            if c < best_cost - 1e-12:
                best_cost = c
                best_sp = sp
        return best_cost, best_sp

    expected_depth = cost(0, len(vals) - 1)[0]

    def split_fn(lo: int, hi: int) -> int:
        return cost(lo, hi)[1]

    return expected_depth, split_fn, vals


def minimax_threshold_tree(
    eta: int,
) -> Tuple[int, Callable[[int, int], int], List[int]]:
    """Build a balanced threshold tree minimizing worst-case depth.

    Used when all N coefficients are tested in parallel (e.g. a K-PKE
    decryption oracle), where query count is governed by the maximum depth
    across all N coefficients rather than expected depth.
    """
    vals = list(range(-eta, eta + 1))
    max_depth = math.ceil(math.log2(len(vals)))

    def split_fn(lo: int, hi: int) -> int:
        return (lo + hi) // 2

    return max_depth, split_fn, vals


def craft_ciphertext(
    kem: MLKEM, a_idx: int, poly_idx: int, vidx_vec: np.ndarray
) -> Tuple[np.ndarray, np.ndarray]:
    """Build a crafted ciphertext targeting polynomial poly_idx with cu[poly_idx, 0] = a_idx."""
    cu = np.zeros((kem.k, N), dtype=np.int64)
    cu[poly_idx, 0] = a_idx
    return cu, vidx_vec.astype(np.int64)
