"""Structure-exact ML-KEM algebraic model for threshold decapsulation attacks.

K-PKE polynomial ring arithmetic in Z_q[X]/(X^256 + 1), compression and
decompression, centered binomial distributions, and the Fujisaki-Okamoto
re-encryption check follow FIPS 203 parameters. Public matrix A, encryption
coins, and domain-separated hashes are generated via SHA3-256 and NumPy's
PCG64 PRNG rather than byte-exact XOF/NTT encodings; the algebraic structure
and error distributions are identical for key-recovery analysis.
"""

from __future__ import annotations

import hashlib
from typing import Optional, Tuple

import numpy as np

Q = 3329
N = 256

# Mapping from ML-KEM parameter set to (k, eta1, eta2, du, dv).
PARAMS = {
    512: (2, 3, 2, 10, 4),
    768: (3, 2, 2, 10, 4),
    1024: (4, 2, 2, 11, 5),
}


def pmul(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Multiply two polynomials in Z_q[X]/(X^N + 1)."""
    c = np.convolve(a.astype(np.int64), b.astype(np.int64))
    r = c[:N].copy()
    r[: N - 1] -= c[N:]
    return r % Q


def centered(x: np.ndarray) -> np.ndarray:
    """Map residues modulo q to the symmetric interval [-(q-1)/2, (q-1)/2]."""
    arr = np.asarray(x, dtype=np.int64) % Q
    return np.where(arr > Q // 2, arr - Q, arr)


def compress(x: np.ndarray, d: int) -> np.ndarray:
    """FIPS 203 Compress_d on integers modulo q."""
    arr = np.asarray(x, dtype=np.int64) % Q
    return ((2 * arr * (1 << d) + Q) // (2 * Q)) % (1 << d)


def decompress(y: np.ndarray, d: int) -> np.ndarray:
    """FIPS 203 Decompress_d back to integers modulo q."""
    arr = np.asarray(y, dtype=np.int64)
    return (arr * Q + (1 << (d - 1))) >> d


def cbd(rng: np.random.Generator, eta: int, shape: Tuple[int, ...]) -> np.ndarray:
    """Sample from the centered binomial distribution B_eta."""
    a = rng.integers(0, 2, size=shape + (eta,)).sum(-1)
    b = rng.integers(0, 2, size=shape + (eta,)).sum(-1)
    return (a - b).astype(np.int64)


def negacyclic_matrix(b: np.ndarray) -> np.ndarray:
    """Return M such that (a * b)_i = sum_l M[i, l] a_l in Z_q[X]/(X^N + 1)."""
    idx = (np.arange(N)[:, None] - np.arange(N)[None, :]) % N
    sign = np.where(np.arange(N)[None, :] > np.arange(N)[:, None], -1, 1)
    return (b[idx] * sign) % Q


def solve_mod_q(M: np.ndarray, rhs: np.ndarray) -> Optional[np.ndarray]:
    """Solve M x = rhs (mod q) for a square matrix M over F_q.

    Returns the unique solution vector in {0, ..., q-1}^n, or None if M is
    singular modulo q.
    """
    n_rows, n_cols = M.shape
    if n_rows != n_cols:
        raise ValueError(f"Expected square matrix, got {M.shape}")
    aug = np.empty((n_rows, n_cols + 1), dtype=np.int64)
    aug[:, :n_cols] = M % Q
    aug[:, n_cols] = rhs % Q

    # Forward elimination to row-echelon form.
    for col in range(n_cols):
        nz = np.nonzero(aug[col:, col])[0]
        if len(nz) == 0:
            return None
        piv = col + int(nz[0])
        if piv != col:
            aug[[col, piv]] = aug[[piv, col]]
        inv = pow(int(aug[col, col]), Q - 2, Q)
        aug[col, col:] = (aug[col, col:] * inv) % Q
        if col + 1 < n_cols:
            factors = aug[col + 1 :, col]
            nz_rows = np.nonzero(factors)[0]
            if len(nz_rows) > 0:
                rows = col + 1 + nz_rows
                f = factors[nz_rows]
                aug[rows, col:] = (
                    aug[rows, col:] - f[:, None] * aug[col, col:][None, :]
                ) % Q

    # Back substitution.
    sol = np.zeros(n_cols, dtype=np.int64)
    for row in range(n_cols - 1, -1, -1):
        val = int(aug[row, n_cols])
        if row + 1 < n_cols:
            dot = int(np.dot(aug[row, row + 1 : n_cols], sol[row + 1 : n_cols]) % Q)
            val = (val - dot) % Q
        sol[row] = val
    return sol


def poly_inv(a: np.ndarray) -> Optional[np.ndarray]:
    """Compute the multiplicative inverse of a in Z_q[X]/(X^N + 1), or None."""
    e0 = np.zeros(N, dtype=np.int64)
    e0[0] = 1
    return solve_mod_q(negacyclic_matrix(a), e0)


class MLKEM:
    """Structure-exact ML-KEM instance with deviation hooks for attack studies.

    Additive two-party shares (s0, s1) of the secret key s are maintained so
    that protocols exposing masked openings, key-share substitutions, or split
    binding checks can be simulated directly at the share level.
    """

    def __init__(self, level: int, seed: int) -> None:
        if level not in PARAMS:
            raise ValueError(f"Unsupported ML-KEM parameter set: {level}")
        self.level = level
        self.k, self.eta1, self.eta2, self.du, self.dv = PARAMS[level]
        rng = np.random.default_rng(seed)
        k = self.k

        self.A = rng.integers(0, Q, size=(k, k, N), dtype=np.int64)
        self.s = cbd(rng, self.eta1, (k, N))
        self.e = cbd(rng, self.eta1, (k, N))
        self.t = np.zeros((k, N), dtype=np.int64)
        for i in range(k):
            acc = self.e[i].copy()
            for j in range(k):
                acc = acc + pmul(self.A[i, j], self.s[j])
            self.t[i] = acc % Q
        self.z = rng.bytes(32)
        self.h = hashlib.sha3_256(self.t.tobytes()).digest()

        # Two-party additive secret sharing s = s0 + s1 (mod q), derived after
        # key generation so the keypair is independent of the sharing.
        self.s0 = rng.integers(0, Q, size=(k, N), dtype=np.int64)
        self.s1 = (self.s - self.s0) % Q

        self.ndec = 0

    # ---- Public K-PKE / FO operations --------------------------------------

    def coins(self, m: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Deterministically derive K-PKE encryption coins (y, e1, e2) from m."""
        digest = hashlib.sha3_256(
            b"G" + m.astype(np.uint8).tobytes() + self.h
        ).digest()
        seed = int.from_bytes(digest, "little")
        rng = np.random.default_rng(seed)
        y = cbd(rng, self.eta1, (self.k, N))
        e1 = cbd(rng, self.eta2, (self.k, N))
        e2 = cbd(rng, self.eta2, (N,))
        return y, e1, e2

    def kprime(self, m: np.ndarray) -> bytes:
        """Compute the pre-key K'(m) derived from m and H(ek)."""
        return hashlib.sha3_256(
            b"K" + m.astype(np.uint8).tobytes() + self.h
        ).digest()

    def reject_key(self, c: Tuple[np.ndarray, np.ndarray]) -> bytes:
        """Compute the implicit-rejection key J(z || c)."""
        return hashlib.sha3_256(
            b"J" + self.z + c[0].tobytes() + c[1].tobytes()
        ).digest()

    def enc_uncompressed(
        self, m: np.ndarray
    ) -> Tuple[np.ndarray, np.ndarray, Tuple[np.ndarray, np.ndarray, np.ndarray]]:
        """Run K-PKE encryption up to uncompressed (u, v) and coins."""
        y, e1, e2 = self.coins(m)
        k = self.k
        u = np.zeros((k, N), dtype=np.int64)
        for i in range(k):
            acc = e1[i].copy()
            for j in range(k):
                acc = acc + pmul(self.A[j, i], y[j])
            u[i] = acc % Q
        v = e2 + 1665 * m
        for j in range(k):
            v = v + pmul(self.t[j], y[j])
        return u, v % Q, (y, e1, e2)

    def enc(
        self, m: np.ndarray
    ) -> Tuple[
        Tuple[np.ndarray, np.ndarray],
        Tuple[np.ndarray, np.ndarray, Tuple[np.ndarray, np.ndarray, np.ndarray]],
    ]:
        """Encrypt message bits m into compressed ciphertext c = (cu, cv)."""
        u, v, r = self.enc_uncompressed(m)
        return (compress(u, self.du), compress(v, self.dv)), (u, v, r)

    # ---- Secret operations and modelled deviations -------------------------

    def w_of(
        self, c: Tuple[np.ndarray, np.ndarray], ds: Optional[np.ndarray] = None
    ) -> np.ndarray:
        """Compute w = Decompress_dv(cv) - (s + ds)^T Decompress_du(cu) mod q."""
        cu, cv = c
        u = decompress(cu, self.du)
        w = decompress(cv, self.dv)
        s_eff = self.s if ds is None else (self.s + ds) % Q
        for j in range(self.k):
            w = w - pmul(s_eff[j], u[j])
        return w % Q

    def masked_w_opening(
        self, c: Tuple[np.ndarray, np.ndarray], mask_share: np.ndarray
    ) -> np.ndarray:
        """Return the honest server's masked opening of its share of w.

        Honest party 0 holds share s0 and arithmetic mask share mask_share and
        broadcasts delta0 = (Decompress_dv(cv) - s0^T u + mask_share) mod q.
        """
        self.ndec += 1
        cu, cv = c
        u = decompress(cu, self.du)
        w0 = decompress(cv, self.dv)
        for j in range(self.k):
            w0 = w0 - pmul(self.s0[j], u[j])
        return (w0 + mask_share) % Q

    def kpke_dec(
        self,
        c: Tuple[np.ndarray, np.ndarray],
        dw: Optional[np.ndarray] = None,
        ds: Optional[np.ndarray] = None,
    ) -> np.ndarray:
        """Decrypt K-PKE ciphertext c with optional additive shift dw or ds."""
        self.ndec += 1
        w = self.w_of(c, ds=ds)
        if dw is not None:
            w = (w + dw) % Q
        return compress(w, 1)

    def decaps(
        self,
        c: Tuple[np.ndarray, np.ndarray],
        dw: Optional[np.ndarray] = None,
        ds: Optional[np.ndarray] = None,
        dre: Optional[Tuple[np.ndarray, np.ndarray]] = None,
        flip_b: bool = False,
    ) -> bytes:
        """Execute ML-KEM decapsulation with optional adversarial deviations.

        Args:
            c: Ciphertext tuple (cu, cv).
            dw: Additive shift on w before Compress_1 (shape (N,)).
            ds: Additive shift on the secret key share s1 before K-PKE
                decryption (shape (k, N)), modelling input substitution in
                one-shot malicious 2PC.
            dre: Additive shift (du', dv') on uncompressed re-encryption
                (u', v') before compression and FO comparison.
            flip_b: Flip the validity bit b before selecting K' vs J(z || c).
        """
        m1 = self.kpke_dec(c, dw=dw, ds=ds)
        u1, v1, _ = self.enc_uncompressed(m1)
        if dre is not None:
            u1 = (u1 + dre[0]) % Q
            v1 = (v1 + dre[1]) % Q
        b = bool(
            np.array_equal(compress(u1, self.du), c[0])
            and np.array_equal(compress(v1, self.dv), c[1])
        )
        if flip_b:
            b = not b
        if b:
            return self.kprime(m1)
        return self.reject_key(c)

    def binding_check_split(self, ds: np.ndarray) -> Tuple[bool, bool]:
        """Evaluate public-key binding with separately opened s- and e-range bits.

        Party 1 submits s1' = (s1 + ds) mod q; the check reconstructs
        s' = centered((s0 + s1') mod q) and e' = centered((t - A s') mod q),
        returning (s_ok, e_ok) where each bit tests infinity norm <= eta1.
        """
        s_prime = centered((self.s0 + self.s1 + ds) % Q)
        s_ok = bool(np.all(np.abs(s_prime) <= self.eta1))
        e_prime = np.zeros((self.k, N), dtype=np.int64)
        for i in range(self.k):
            acc = np.zeros(N, dtype=np.int64)
            for j in range(self.k):
                acc = acc + pmul(self.A[i, j], s_prime[j] % Q)
            e_prime[i] = centered((self.t[i] - acc) % Q)
        e_ok = bool(np.all(np.abs(e_prime) <= self.eta1))
        return s_ok, e_ok

    def binding_check_joint(self, ds: np.ndarray) -> bool:
        """Evaluate public-key binding as a single joint bit (s_ok and e_ok)."""
        s_ok, e_ok = self.binding_check_split(ds)
        return bool(s_ok and e_ok)


def verify_honest_decaps(
    kem: MLKEM, rng: np.random.Generator, num_tests: int = 8
) -> bool:
    """Verify honest decapsulation matches encapsulation and rejects tampering."""
    for _ in range(num_tests):
        m = rng.integers(0, 2, size=N).astype(np.int64)
        c, _ = kem.enc(m)
        if kem.decaps(c) != kem.kprime(m):
            return False
        # Flip one bucket in cv and check implicit rejection triggers.
        cv_bad = c[1].copy()
        cv_bad[0] = (cv_bad[0] + 1) % (1 << kem.dv)
        c_bad = (c[0], cv_bad)
        if kem.decaps(c_bad) != kem.reject_key(c_bad):
            return False
    return True
