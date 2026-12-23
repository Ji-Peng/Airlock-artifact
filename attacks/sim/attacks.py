"""Key-recovery attack simulations against weakened threshold ML-KEM protocols.

Each attack takes an MLKEM instance (and RNG where applicable), interacts only
through the modelled oracle/deviation interface, recovers the secret vector s,
and verifies exact equality against the true secret key.
"""

from __future__ import annotations

import hashlib
import math
import time
from dataclasses import dataclass
from typing import Callable, Dict, Optional

import numpy as np

from .mlkem import (
    MLKEM,
    N,
    Q,
    centered,
    decompress,
    negacyclic_matrix,
    poly_inv,
    solve_mod_q,
)
from .trees import (
    craft_ciphertext,
    minimax_threshold_tree,
    optimal_threshold_tree,
    threshold_table,
)


@dataclass
class AttackResult:
    """Outcome of a single key-recovery attack trial."""

    attack: str
    param: int
    seed: int
    queries: int
    key_recovered: bool
    wall_time_s: float
    aborts: Optional[int] = None
    reuses: Optional[int] = None
    batch_size: Optional[int] = None
    offline_mode: str = ""
    notes: str = ""


def _negacyclic_shift(poly: np.ndarray, shift: int) -> np.ndarray:
    """Compute (X^shift * poly) mod (X^N + 1) in Z_q[X]/(X^N + 1)."""
    if shift == 0:
        return poly % Q
    out = np.empty(N, dtype=np.int64)
    out[shift:] = poly[: N - shift]
    out[:shift] = (-poly[N - shift :]) % Q
    return out % Q


def _run_honest_shift_attack(
    kem: MLKEM,
    rng: np.random.Generator,
    attack_name: str,
    use_key_share_substitution: bool,
) -> AttackResult:
    """Recover s via Gaussian-prior binary search on honest ciphertexts.

    When use_key_share_substitution is False, the server adds dw directly to
    its share of w before Compress_1 (w_shift). When True, the server instead
    re-inputs a shifted key share s1' = s1 + ds into an otherwise honest
    one-shot malicious 2PC decapsulation (input_substitution), choosing
    ds[j] = -dw * u[j]^{-1} mod (q, X^N + 1) to induce the identical shift on w.
    """
    t0 = time.perf_counter()
    k = kem.k
    rows = []
    rhs = []
    queries = 0
    per_coeff = []

    for _ in range(k):
        # Generate an honest ciphertext; for input substitution ensure at least
        # one component u[j] is invertible in Z_q[X]/(X^N + 1).
        inv_j = -1
        u_inv = None
        while True:
            m = rng.integers(0, 2, size=N).astype(np.int64)
            c, (uu, vv, (y, e1, e2)) = kem.enc(m)
            if not use_key_share_substitution:
                break
            u_dec = decompress(c[0], kem.du)
            for j in range(k):
                cand = poly_inv(u_dec[j])
                if cand is not None:
                    inv_j = j
                    u_inv = cand
                    break
            if u_inv is not None:
                break

        k_star = kem.kprime(m)
        du_err = centered(decompress(c[0], kem.du) - uu)
        dv_err = centered(decompress(c[1], kem.dv) - vv)
        known = e2 + dv_err
        g = e1 + du_err

        var_s = kem.eta1 / 2.0
        sigma = math.sqrt(
            var_s
            * (
                float((y.astype(float) ** 2).sum())
                + float((g.astype(float) ** 2).sum())
            )
        )
        radius = int(8 * sigma)
        xs = np.arange(-radius, radius + 1)
        prior = np.exp(-xs.astype(float) ** 2 / (2.0 * sigma * sigma))
        prior /= prior.sum()

        nu_found = np.zeros(N, dtype=np.int64)
        for i in range(N):
            lo, hi = 0, len(xs) - 1
            hiwin = 832 if m[i] == 0 else 831
            nq = 0
            u_inv_shifted = (
                _negacyclic_shift(u_inv, i)
                if use_key_share_substitution and u_inv is not None
                else None
            )
            while lo < hi:
                p = prior[lo : hi + 1]
                cs = np.cumsum(p)
                mid = lo + int(np.searchsorted(cs, cs[-1] / 2.0))
                mid = min(max(mid, lo), hi - 1)
                tau = int(xs[mid] + known[i])
                delta = hiwin - tau

                if use_key_share_substitution:
                    ds = np.zeros((k, N), dtype=np.int64)
                    ds[inv_j] = ((-delta) * u_inv_shifted) % Q
                    ok = kem.decaps(c, ds=ds) == k_star
                else:
                    dw = np.zeros(N, dtype=np.int64)
                    dw[i] = delta
                    ok = kem.decaps(c, dw=dw) == k_star

                nq += 1
                if ok:
                    hi = mid
                else:
                    lo = mid + 1
            nu_found[i] = xs[lo] + known[i]
            per_coeff.append(nq)
            queries += nq

        # Linear equations: nu - known = (e^T y) - (s^T g), substituting e = t - A s.
        x = (nu_found - known) % Q
        my_mats = [negacyclic_matrix(y[j]) for j in range(k)]
        const = np.zeros(N, dtype=np.int64)
        for j in range(k):
            const = (const + my_mats[j] @ kem.t[j]) % Q
        blocks = []
        for col_idx in range(k):
            block = (-negacyclic_matrix(g[col_idx])) % Q
            for j in range(k):
                block = (
                    block - my_mats[j] @ negacyclic_matrix(kem.A[j, col_idx])
                ) % Q
            blocks.append(block)
        rows.append(np.concatenate(blocks, axis=1))
        rhs.append((x - const) % Q)

    mat = np.concatenate(rows, axis=0)
    vec = np.concatenate(rhs)
    sol = solve_mod_q(mat, vec)
    recovered = sol is not None and bool(
        np.array_equal(centered(sol), kem.s.reshape(-1))
    )
    elapsed = time.perf_counter() - t0
    avg_q = float(np.mean(per_coeff))
    return AttackResult(
        attack=attack_name,
        param=kem.level,
        seed=0,
        queries=queries,
        key_recovered=recovered,
        wall_time_s=elapsed,
        notes=f"avg_per_coeff={avg_q:.2f}",
    )


def attack_w_shift(
    kem: MLKEM, rng: np.random.Generator, **_kwargs
) -> AttackResult:
    """Shift one coefficient of w before Compress_1 on honest ciphertexts.

    Oracle: binary check [K == K*] on honest ciphertexts encapsulated by the
    adversary.
    """
    return _run_honest_shift_attack(
        kem, rng, attack_name="w_shift", use_key_share_substitution=False
    )


def attack_input_substitution(
    kem: MLKEM, rng: np.random.Generator, **_kwargs
) -> AttackResult:
    """Substitute a shifted key share in one-shot malicious 2PC decapsulation.

    Thin wrapper around the honest-ciphertext shift attack: each desired shift
    dw on w is realized by re-inputting s1' = s1 - dw * u_j^{-1} into an
    otherwise honest decapsulation execution.
    """
    return _run_honest_shift_attack(
        kem,
        rng,
        attack_name="input_substitution",
        use_key_share_substitution=True,
    )


def attack_reenc_shift(
    kem: MLKEM, rng: np.random.Generator, **_kwargs
) -> AttackResult:
    """Shift re-encrypted (u', v') on crafted ciphertexts (binary oracle).

    For each target coefficient, crafts c so that m' = 0^256 iff s[j, i] > tau,
    and shifts (u', v') by Decompress(c) - Enc_uncompressed(0^256). The FO
    comparison passes iff m' = 0^256, giving a binary threshold oracle.
    """
    del rng  # Deterministic attack given kem.
    t0 = time.perf_counter()
    a_idx, tab = threshold_table(kem)
    _, split_fn, vals = optimal_threshold_tree(kem.eta1)
    k = kem.k
    rec = np.zeros((k, N), dtype=np.int64)
    queries = 0

    m0 = np.zeros(N, dtype=np.int64)
    u0, v0, _ = kem.enc_uncompressed(m0)
    k0 = kem.kprime(m0)

    for j in range(k):
        st = [[0, len(vals) - 1] for _ in range(N)]
        pending = list(range(N))
        while pending:
            i = pending[0]
            lo, hi = st[i]
            sp = split_fn(lo, hi)
            vvec = np.zeros(N, dtype=np.int64)
            vvec[i] = tab[vals[sp]]
            c = craft_ciphertext(kem, a_idx, j, vvec)
            dre = (
                (decompress(c[0], kem.du) - u0) % Q,
                (decompress(c[1], kem.dv) - v0) % Q,
            )
            key = kem.decaps(c, dre=dre)
            queries += 1
            bit = 0 if key == k0 else 1
            if bit == 1:
                st[i] = [lo, sp]
            else:
                st[i] = [sp + 1, hi]
            if st[i][0] == st[i][1]:
                pending.pop(0)
        for i in range(N):
            rec[j, i] = vals[st[i][0]]

    recovered = bool(np.array_equal(rec, kem.s))
    elapsed = time.perf_counter() - t0
    return AttackResult(
        attack="reenc_shift",
        param=kem.level,
        seed=0,
        queries=queries,
        key_recovered=recovered,
        wall_time_s=elapsed,
    )


def attack_validity_flip(
    kem: MLKEM,
    rng: np.random.Generator,
    batch_size: int = 8,
    emulate_offline_search: Optional[bool] = None,
    **_kwargs,
) -> AttackResult:
    """Flip the validity share on crafted ciphertexts testing P coefficients.

    Because crafted ciphertexts fail the FO check honestly, flipping the
    validity bit returns K = K'(m') instead of the implicit-rejection key.
    The requester recovers the P tested bits of m' by enumerating 2^P
    candidates offline against K.

    Args:
        batch_size: Number of coefficients P tested per query (P >= 1).
        emulate_offline_search: If False, brute-forces all 2^{len(batch)}
            SHA3-256 hashes offline. If True, executes decaps(c, flip_b=True)
            genuinely and verifies K == K'(m') on the P-bit slice without
            running 2^P hashes (useful for P = 32). Defaults to False for
            P <= 16 and True for P > 16.
    """
    del rng  # Deterministic attack given kem and batch_size.
    if batch_size < 1 or batch_size > N:
        raise ValueError(f"batch_size must be in [1, {N}], got {batch_size}")
    if emulate_offline_search is None:
        emulate_offline_search = batch_size > 16

    t0 = time.perf_counter()
    a_idx, tab = threshold_table(kem)
    _, split_fn, vals = optimal_threshold_tree(kem.eta1)
    k = kem.k
    rec = np.zeros((k, N), dtype=np.int64)
    queries = 0

    for j in range(k):
        st = [[0, len(vals) - 1] for _ in range(N)]
        pending = list(range(N))
        while pending:
            # Prioritize coefficients with the widest remaining candidate
            # interval so partial batches occur only at the very end of each
            # polynomial.
            pending.sort(key=lambda idx: -(st[idx][1] - st[idx][0]))
            batch = pending[:batch_size]
            vvec = np.zeros(N, dtype=np.int64)
            taus: Dict[int, int] = {}
            for i in batch:
                lo, hi = st[i]
                sp = split_fn(lo, hi)
                taus[i] = sp
                vvec[i] = tab[vals[sp]]
            c = craft_ciphertext(kem, a_idx, j, vvec)
            key = kem.decaps(c, flip_b=True)
            queries += 1

            if emulate_offline_search:
                # Verify that the P-bit message produced by K-PKE hashes to the
                # returned key K, confirming an offline 2^P search finds it.
                m_cand = np.zeros(N, dtype=np.int64)
                w = kem.w_of(c)
                from .mlkem import compress

                mp = compress(w, 1)
                for i in batch:
                    m_cand[i] = int(mp[i])
                if kem.kprime(m_cand) != key:
                    raise RuntimeError(
                        "Crafted ciphertext decrypted outside tested batch"
                    )
                bits = {i: int(m_cand[i]) for i in batch}
            else:
                buf = bytearray(N)
                found_pat = None
                h_bytes = kem.h
                b_len = len(batch)
                for pat in range(1 << b_len):
                    for b_idx, coeff_i in enumerate(batch):
                        buf[coeff_i] = (pat >> b_idx) & 1
                    if (
                        hashlib.sha3_256(b"K" + buf + h_bytes).digest()
                        == key
                    ):
                        found_pat = pat
                        break
                if found_pat is None:
                    raise RuntimeError("Offline hash search failed to match K")
                m_check = np.zeros(N, dtype=np.int64)
                for b_idx, coeff_i in enumerate(batch):
                    m_check[coeff_i] = (found_pat >> b_idx) & 1
                assert kem.kprime(m_check) == key
                bits = {
                    coeff_i: (found_pat >> b_idx) & 1
                    for b_idx, coeff_i in enumerate(batch)
                }

            for i in batch:
                lo, hi = st[i]
                sp = taus[i]
                if bits[i] == 1:
                    st[i] = [lo, sp]
                else:
                    st[i] = [sp + 1, hi]
            pending = [i for i in pending if st[i][0] != st[i][1]]
        for i in range(N):
            rec[j, i] = vals[st[i][0]]

    recovered = bool(np.array_equal(rec, kem.s))
    elapsed = time.perf_counter() - t0
    mode_label = "emulated" if emulate_offline_search else "bruteforce"
    return AttackResult(
        attack="validity_flip",
        param=kem.level,
        seed=0,
        queries=queries,
        key_recovered=recovered,
        wall_time_s=elapsed,
        batch_size=batch_size,
        offline_mode=mode_label,
        notes=f"P={batch_size},offline={mode_label}",
    )


def attack_kpke_oracle(
    kem: MLKEM, rng: np.random.Generator, **_kwargs
) -> AttackResult:
    """Recover s from a threshold K-PKE decryption oracle returning m' directly.

    Tests all N = 256 coefficients of one polynomial per query using a balanced
    minimax threshold tree of depth ceil(log2(2*eta1 + 1)) = 3, recovering the
    entire secret key in 3 * k queries (6 / 9 / 12 for ML-KEM-512/768/1024).
    """
    del rng  # Deterministic attack given kem.
    t0 = time.perf_counter()
    a_idx, tab = threshold_table(kem)
    _, split_fn, vals = minimax_threshold_tree(kem.eta1)
    k = kem.k
    rec = np.zeros((k, N), dtype=np.int64)
    queries = 0

    for j in range(k):
        st = [[0, len(vals) - 1] for _ in range(N)]
        pending = list(range(N))
        while pending:
            vvec = np.zeros(N, dtype=np.int64)
            taus: Dict[int, int] = {}
            for i in pending:
                lo, hi = st[i]
                sp = split_fn(lo, hi)
                taus[i] = sp
                vvec[i] = tab[vals[sp]]
            c = craft_ciphertext(kem, a_idx, j, vvec)
            mp = kem.kpke_dec(c)
            queries += 1
            for i in pending:
                lo, hi = st[i]
                sp = taus[i]
                if int(mp[i]) == 1:
                    st[i] = [lo, sp]
                else:
                    st[i] = [sp + 1, hi]
            pending = [i for i in pending if st[i][0] != st[i][1]]
        for i in range(N):
            rec[j, i] = vals[st[i][0]]

    recovered = bool(np.array_equal(rec, kem.s))
    elapsed = time.perf_counter() - t0
    return AttackResult(
        attack="kpke_oracle",
        param=kem.level,
        seed=0,
        queries=queries,
        key_recovered=recovered,
        wall_time_s=elapsed,
    )


def attack_rollback(
    kem: MLKEM, rng: np.random.Generator, **_kwargs
) -> AttackResult:
    """Recover s in k reuses of a masked opening of w via state rollback.

    For each secret polynomial j in 0..k-1, the honest server opens its masked
    share of w on an honest ciphertext c1 and, after rollback to the same
    preprocessing state (reusing the same arithmetic mask share), on c2
    differing only in cu[j, 0]. Subtracting the two masked openings cancels the
    mask and yields Delta_u * s0[j] mod q, recovering s[j] in one reuse.
    """
    t0 = time.perf_counter()
    k = kem.k
    rec = np.zeros((k, N), dtype=np.int64)
    queries = 0
    reuses = 0

    for j in range(k):
        # Honest baseline ciphertext and fresh arithmetic mask share for party 0.
        m = rng.integers(0, 2, size=N).astype(np.int64)
        c1, _ = kem.enc(m)
        mask_share = rng.integers(0, Q, size=N, dtype=np.int64)

        # Second ciphertext differing in a single compressed coefficient of u.
        cu2 = c1[0].copy()
        cu2[j, 0] = (cu2[j, 0] + 1) % (1 << kem.du)
        c2 = (cu2, c1[1].copy())

        u1_0 = int(decompress(c1[0][j, 0], kem.du))
        u2_0 = int(decompress(cu2[j, 0], kem.du))
        delta_u = (u2_0 - u1_0) % Q
        if delta_u == 0:
            raise RuntimeError("Decompressed difference unexpectedly zero")

        # Execute twice with the same mask share (one rollback reuse).
        d1 = kem.masked_w_opening(c1, mask_share)
        d2 = kem.masked_w_opening(c2, mask_share)
        queries += 2
        reuses += 1

        # d1 - d2 = (u2_0 - u1_0) * s0[j] (mod q).
        inv_du = pow(delta_u, Q - 2, Q)
        s0_rec = ((d1 - d2) * inv_du) % Q
        rec[j] = centered((s0_rec + kem.s1[j]) % Q)

    recovered = bool(np.array_equal(rec, kem.s))
    elapsed = time.perf_counter() - t0
    return AttackResult(
        attack="rollback",
        param=kem.level,
        seed=0,
        queries=queries,
        key_recovered=recovered,
        wall_time_s=elapsed,
        reuses=reuses,
        notes=f"reuses={reuses}",
    )


def attack_split_binding(
    kem: MLKEM, rng: np.random.Generator, **_kwargs
) -> AttackResult:
    """Recover s through aborts when public-key binding splits s- and e-checks.

    Submitting a share shifted at one coefficient (j, i) by d = eta1 - tau > 0
    passes the s-range check iff s[j, i] <= tau while failing the e-range check
    with overwhelming probability. Each query triggers an abort whose reason
    (s-range vs e-range failure) implements a binary threshold oracle.
    """
    del rng  # Deterministic attack given kem.
    t0 = time.perf_counter()
    _, split_fn, vals = optimal_threshold_tree(kem.eta1)
    k = kem.k
    rec = np.zeros((k, N), dtype=np.int64)
    queries = 0
    aborts = 0

    for j in range(k):
        for i in range(N):
            lo, hi = 0, len(vals) - 1
            while lo < hi:
                sp = split_fn(lo, hi)
                tau = vals[sp]
                shift = kem.eta1 - tau  # in [1, 2 * eta1]
                ds = np.zeros((k, N), dtype=np.int64)
                ds[j, i] = shift
                s_ok, e_ok = kem.binding_check_split(ds)
                queries += 1
                if not (s_ok and e_ok):
                    aborts += 1
                if s_ok:
                    hi = sp
                else:
                    lo = sp + 1
            rec[j, i] = vals[lo]

    recovered = bool(np.array_equal(rec, kem.s))
    elapsed = time.perf_counter() - t0
    return AttackResult(
        attack="split_binding",
        param=kem.level,
        seed=0,
        queries=queries,
        key_recovered=recovered,
        wall_time_s=elapsed,
        aborts=aborts,
        notes=f"aborts={aborts}",
    )


ATTACK_REGISTRY: Dict[str, Callable[..., AttackResult]] = {
    "w_shift": attack_w_shift,
    "reenc_shift": attack_reenc_shift,
    "validity_flip": attack_validity_flip,
    "kpke_oracle": attack_kpke_oracle,
    "rollback": attack_rollback,
    "input_substitution": attack_input_substitution,
    "split_binding": attack_split_binding,
}
