"""Straightforward FIPS 203 (ML-KEM) reference implementation in Python 3.

Implements ML-KEM-512, ML-KEM-768, and ML-KEM-1024 (KeyGen, Encaps, Decaps,
K-PKE, NTT/InvNTT, CBD, Compress/Decompress, ByteEncode/ByteDecode, and the
SHA-3/SHAKE primitives G, H, J, PRF, XOF). Also provides intermediate-value
helpers used to cross-check Boolean circuit components.
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
from typing import Dict, List, Sequence, Tuple

Q = 3329
N = 256
ZETA = 17
INV_128_MOD_Q = 3303  # 128 * 3303 == 1 (mod 3329)


@dataclasses.dataclass(frozen=True)
class MLKEMParams:
    name: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int

    @property
    def ek_bytes(self) -> int:
        return 384 * self.k + 32

    @property
    def dk_pke_bytes(self) -> int:
        return 384 * self.k

    @property
    def dk_bytes(self) -> int:
        return 768 * self.k + 96

    @property
    def u_bytes(self) -> int:
        return 32 * self.du * self.k

    @property
    def v_bytes(self) -> int:
        return 32 * self.dv

    @property
    def ct_bytes(self) -> int:
        return self.u_bytes + self.v_bytes


PARAM_SETS: Dict[str, MLKEMParams] = {
    "ML-KEM-512": MLKEMParams("ML-KEM-512", k=2, eta1=3, eta2=2, du=10, dv=4),
    "ML-KEM-768": MLKEMParams("ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4),
    "ML-KEM-1024": MLKEMParams("ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5),
}

_ALIASES: Dict[str, str] = {
    "512": "ML-KEM-512",
    "768": "ML-KEM-768",
    "1024": "ML-KEM-1024",
    "ml-kem-512": "ML-KEM-512",
    "ml-kem-768": "ML-KEM-768",
    "ml-kem-1024": "ML-KEM-1024",
}


def get_params(paramset: str | MLKEMParams) -> MLKEMParams:
    if isinstance(paramset, MLKEMParams):
        return paramset
    key = PARAM_SETS.get(paramset) or PARAM_SETS.get(_ALIASES.get(paramset.lower(), ""))
    if key is None:
        raise ValueError(f"Unknown ML-KEM parameter set: {paramset!r}")
    return key


def bitrev7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


ZETAS: Tuple[int, ...] = tuple(pow(ZETA, bitrev7(i), Q) for i in range(128))
GAMMAS: Tuple[int, ...] = tuple(pow(ZETA, 2 * bitrev7(i) + 1, Q) for i in range(128))


# --- Hash and XOF primitives (FIPS 203 Section 4.1) ---


def hash_G(data: bytes) -> Tuple[bytes, bytes]:
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def hash_H(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def hash_J(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(32)


def prf(eta: int, s: bytes, b: int) -> bytes:
    if len(s) != 32:
        raise ValueError("PRF seed must be 32 bytes")
    return hashlib.shake_256(s + bytes([b & 0xFF])).digest(64 * eta)


def xof_stream(rho: bytes, i: int, j: int, length: int) -> bytes:
    return hashlib.shake_128(rho + bytes([i & 0xFF, j & 0xFF])).digest(length)


# --- Bit / byte conversions and compression (FIPS 203 Section 4.2.1) ---


def bytes_to_bits(data: bytes) -> List[int]:
    bits: List[int] = []
    for byte in data:
        for i in range(8):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits: Sequence[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("bit length must be a multiple of 8")
    out = bytearray(len(bits) // 8)
    for i, b in enumerate(bits):
        if b & 1:
            out[i >> 3] |= 1 << (i & 7)
    return bytes(out)


def compress(d: int, x: int) -> int:
    """FIPS 203 Compress_d(x) = round((2^d / q) * x) mod 2^d."""
    return (((x % Q) << d) + (Q // 2)) // Q & ((1 << d) - 1)


def decompress(d: int, y: int) -> int:
    """FIPS 203 Decompress_d(y) = round((q / 2^d) * y)."""
    return ((y * Q) + (1 << (d - 1))) >> d


def compress_preimage_interval(d: int, y: int) -> Tuple[int, int]:
    """Return cyclic half-open interval [L, R) mod q of all x in Z_q with Compress_d(x) == y.

    When L < R, membership is (L <= x < R).
    When L > R (which occurs for y == 0), membership is (x >= L or x < R).
    """
    m = 1 << d
    if not (0 <= y < m):
        raise ValueError(f"y={y} out of range for d={d}")
    # Compress_d(x) == y iff ((2^d * x + 1664) // q) mod 2^d == y.
    # For y > 0: y * q <= 2^d * x + 1664 < (y + 1) * q
    #   => L = ceil((y * q - 1664) / 2^d), R = ceil(((y + 1) * q - 1664) / 2^d).
    # For y == 0: 2^d * x + 1664 < q  OR  2^d * x + 1664 >= 2^d * q
    #   => x < ceil((q - 1664) / 2^d)  OR  x >= ceil((2^d * q - 1664) / 2^d).
    half = Q // 2  # 1664
    if y == 0:
        L = ((m * Q - half) + m - 1) // m
        R = ((Q - half) + m - 1) // m
        return (L % Q, R % Q)
    L = ((y * Q - half) + m - 1) // m
    R = (((y + 1) * Q - half) + m - 1) // m
    return (L, R)


def byte_encode(d: int, coeffs: Sequence[int]) -> bytes:
    """FIPS 203 Algorithm 5 ByteEncode_d."""
    if len(coeffs) != N:
        raise ValueError(f"expected {N} coefficients, got {len(coeffs)}")
    bits: List[int] = []
    for a in coeffs:
        for i in range(d):
            bits.append((a >> i) & 1)
    return bits_to_bytes(bits)


def byte_decode(d: int, data: bytes) -> List[int]:
    """FIPS 203 Algorithm 6 ByteDecode_d."""
    if len(data) != 32 * d:
        raise ValueError(f"expected {32 * d} bytes, got {len(data)}")
    bits = bytes_to_bits(data)
    m = Q if d == 12 else (1 << d)
    coeffs: List[int] = []
    for i in range(N):
        val = 0
        for j in range(d):
            val |= bits[i * d + j] << j
        coeffs.append(val % m)
    return coeffs


# --- Sampling (FIPS 203 Section 4.2.2) ---


def sample_ntt(rho: bytes, i: int, j: int) -> List[int]:
    """FIPS 203 Algorithm 7 SampleNTT(rho || i || j)."""
    # 840 bytes is ample in practice; expand if ever needed.
    needed = 840
    while True:
        buf = xof_stream(rho, i, j, needed)
        a_hat: List[int] = []
        pos = 0
        while len(a_hat) < N and pos + 3 <= len(buf):
            d1 = buf[pos] + 256 * (buf[pos + 1] & 0x0F)
            d2 = (buf[pos + 1] >> 4) + 16 * buf[pos + 2]
            if d1 < Q:
                a_hat.append(d1)
            if d2 < Q and len(a_hat) < N:
                a_hat.append(d2)
            pos += 3
        if len(a_hat) == N:
            return a_hat
        needed *= 2


def sample_poly_cbd(eta: int, data: bytes) -> List[int]:
    """FIPS 203 Algorithm 8 SamplePolyCBD_eta returning signed values in [-eta, eta] mod q."""
    if len(data) != 64 * eta:
        raise ValueError(f"expected {64 * eta} bytes, got {len(data)}")
    bits = bytes_to_bits(data)
    f: List[int] = []
    for i in range(N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f


def sample_poly_cbd_signed(eta: int, data: bytes) -> List[int]:
    """Same as sample_poly_cbd, returning signed integers in [-eta, eta]."""
    if len(data) != 64 * eta:
        raise ValueError(f"expected {64 * eta} bytes, got {len(data)}")
    bits = bytes_to_bits(data)
    f: List[int] = []
    for i in range(N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        f.append(x - y)
    return f


# --- NTT arithmetic (FIPS 203 Section 4.3) ---


def ntt(f: Sequence[int]) -> List[int]:
    """FIPS 203 Algorithm 9 NTT."""
    f_hat = [x % Q for x in f]
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f_hat[j + length]) % Q
                f_hat[j + length] = (f_hat[j] - t) % Q
                f_hat[j] = (f_hat[j] + t) % Q
        length //= 2
    return f_hat


def inv_ntt(f_hat: Sequence[int]) -> List[int]:
    """FIPS 203 Algorithm 10 NTT^{-1}."""
    f = [x % Q for x in f_hat]
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
        length *= 2
    return [(x * INV_128_MOD_Q) % Q for x in f]


def base_case_multiply(a0: int, a1: int, b0: int, b1: int, gamma: int) -> Tuple[int, int]:
    c0 = (a0 * b0 + a1 * b1 * gamma) % Q
    c1 = (a0 * b1 + a1 * b0) % Q
    return c0, c1


def multiply_ntts(f_hat: Sequence[int], g_hat: Sequence[int]) -> List[int]:
    """FIPS 203 Algorithm 11 MultiplyNTTs."""
    h_hat = [0] * N
    for i in range(128):
        c0, c1 = base_case_multiply(
            f_hat[2 * i], f_hat[2 * i + 1], g_hat[2 * i], g_hat[2 * i + 1], GAMMAS[i]
        )
        h_hat[2 * i] = c0
        h_hat[2 * i + 1] = c1
    return h_hat


def poly_add(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a: Sequence[int], b: Sequence[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def mat_vec_mul_ntt(
    a_hat: Sequence[Sequence[Sequence[int]]], v_hat: Sequence[Sequence[int]]
) -> List[List[int]]:
    k = len(a_hat)
    res: List[List[int]] = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = poly_add(acc, multiply_ntts(a_hat[i][j], v_hat[j]))
        res.append(acc)
    return res


def vec_dot_ntt(u_hat: Sequence[Sequence[int]], v_hat: Sequence[Sequence[int]]) -> List[int]:
    acc = [0] * N
    for u_i, v_i in zip(u_hat, v_hat):
        acc = poly_add(acc, multiply_ntts(u_i, v_i))
    return acc


# --- K-PKE (FIPS 203 Section 5) ---


def kpke_keygen(params: MLKEMParams, d: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13 K-PKE.KeyGen."""
    if len(d) != 32:
        raise ValueError("seed d must be 32 bytes")
    rho, sigma = hash_G(d + bytes([params.k]))
    a_hat = [[sample_ntt(rho, j, i) for j in range(params.k)] for i in range(params.k)]
    nonce = 0
    s: List[List[int]] = []
    for _ in range(params.k):
        s.append(sample_poly_cbd(params.eta1, prf(params.eta1, sigma, nonce)))
        nonce += 1
    e: List[List[int]] = []
    for _ in range(params.k):
        e.append(sample_poly_cbd(params.eta1, prf(params.eta1, sigma, nonce)))
        nonce += 1
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = [poly_add(r, e_i) for r, e_i in zip(mat_vec_mul_ntt(a_hat, s_hat), e_hat)]
    ek_pke = b"".join(byte_encode(12, p) for p in t_hat) + rho
    dk_pke = b"".join(byte_encode(12, p) for p in s_hat)
    return ek_pke, dk_pke


def kpke_encrypt_trace(
    params: MLKEMParams, ek_pke: bytes, m: bytes, r: bytes
) -> Tuple[bytes, List[List[int]], List[int], List[List[int]], List[List[int]], List[int]]:
    """K-PKE.Encrypt returning ciphertext along with (u_raw, v_raw, y, e1, e2)."""
    k = params.k
    t_hat = [byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
    rho = ek_pke[384 * k : 384 * k + 32]
    a_hat_t = [[sample_ntt(rho, i, j) for j in range(k)] for i in range(k)]

    nonce = 0
    y: List[List[int]] = []
    for _ in range(k):
        y.append(sample_poly_cbd(params.eta1, prf(params.eta1, r, nonce)))
        nonce += 1
    e1: List[List[int]] = []
    for _ in range(k):
        e1.append(sample_poly_cbd(params.eta2, prf(params.eta2, r, nonce)))
        nonce += 1
    e2 = sample_poly_cbd(params.eta2, prf(params.eta2, r, nonce))

    y_hat = [ntt(p) for p in y]
    a_t_y = mat_vec_mul_ntt(a_hat_t, y_hat)
    u = [poly_add(inv_ntt(a_t_y[i]), e1[i]) for i in range(k)]
    mu = [decompress(1, b) for b in byte_decode(1, m)]
    v = poly_add(poly_add(inv_ntt(vec_dot_ntt(t_hat, y_hat)), e2), mu)

    c1 = b"".join(byte_encode(params.du, [compress(params.du, x) for x in u[i]]) for i in range(k))
    c2 = byte_encode(params.dv, [compress(params.dv, x) for x in v])
    return c1 + c2, u, v, y, e1, e2


def kpke_encrypt(params: MLKEMParams, ek_pke: bytes, m: bytes, r: bytes) -> bytes:
    """FIPS 203 Algorithm 14 K-PKE.Encrypt."""
    c, *_ = kpke_encrypt_trace(params, ek_pke, m, r)
    return c


def kpke_decrypt_w(params: MLKEMParams, dk_pke: bytes, c: bytes) -> List[int]:
    """Compute pre-compression decryption polynomial w = v - NTT^{-1}(s_hat^T * NTT(u))."""
    k = params.k
    c1 = c[: params.u_bytes]
    c2 = c[params.u_bytes : params.ct_bytes]
    u = [
        [decompress(params.du, x) for x in byte_decode(params.du, c1[32 * params.du * i : 32 * params.du * (i + 1)])]
        for i in range(k)
    ]
    v = [decompress(params.dv, x) for x in byte_decode(params.dv, c2)]
    s_hat = [byte_decode(12, dk_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
    u_hat = [ntt(p) for p in u]
    return poly_sub(v, inv_ntt(vec_dot_ntt(s_hat, u_hat)))


def kpke_decrypt(params: MLKEMParams, dk_pke: bytes, c: bytes) -> bytes:
    """FIPS 203 Algorithm 15 K-PKE.Decrypt."""
    w = kpke_decrypt_w(params, dk_pke, c)
    return byte_encode(1, [compress(1, x) for x in w])


# --- ML-KEM (FIPS 203 Sections 6 & 7) ---


def keygen_internal(paramset: str | MLKEMParams, d: bytes, z: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 16 ML-KEM.KeyGen_internal."""
    params = get_params(paramset)
    if len(d) != 32 or len(z) != 32:
        raise ValueError("d and z must be 32 bytes each")
    ek_pke, dk_pke = kpke_keygen(params, d)
    ek = ek_pke
    dk = dk_pke + ek + hash_H(ek) + z
    return ek, dk


def keygen(paramset: str | MLKEMParams) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 19 ML-KEM.KeyGen."""
    return keygen_internal(paramset, os.urandom(32), os.urandom(32))


def encaps_internal(paramset: str | MLKEMParams, ek: bytes, m: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 17 ML-KEM.Encaps_internal."""
    params = get_params(paramset)
    if len(ek) != params.ek_bytes or len(m) != 32:
        raise ValueError("invalid ek or m length")
    k_shared, r = hash_G(m + hash_H(ek))
    c = kpke_encrypt(params, ek, m, r)
    return k_shared, c


def encaps(paramset: str | MLKEMParams, ek: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 20 ML-KEM.Encaps."""
    return encaps_internal(paramset, ek, os.urandom(32))


def decaps_internal(paramset: str | MLKEMParams, dk: bytes, c: bytes) -> bytes:
    """FIPS 203 Algorithm 18 ML-KEM.Decaps_internal."""
    params = get_params(paramset)
    if len(dk) != params.dk_bytes or len(c) != params.ct_bytes:
        raise ValueError("invalid dk or c length")
    k = params.k
    dk_pke = dk[: 384 * k]
    ek_pke = dk[384 * k : 768 * k + 32]
    h = dk[768 * k + 32 : 768 * k + 64]
    z = dk[768 * k + 64 : 768 * k + 96]

    m_prime = kpke_decrypt(params, dk_pke, c)
    k_prime, r_prime = hash_G(m_prime + h)
    k_bar = hash_J(z + c)
    c_prime = kpke_encrypt(params, ek_pke, m_prime, r_prime)
    return k_prime if c == c_prime else k_bar


def decaps(paramset: str | MLKEMParams, dk: bytes, c: bytes) -> bytes:
    """FIPS 203 Algorithm 21 ML-KEM.Decaps."""
    return decaps_internal(paramset, dk, c)


def decode_ciphertext_digits(params: MLKEMParams, c: bytes) -> Tuple[List[List[int]], List[int]]:
    """Decode compressed ciphertext digits u (k polys in [0, 2^du)) and v (1 poly in [0, 2^dv))."""
    c1 = c[: params.u_bytes]
    c2 = c[params.u_bytes : params.ct_bytes]
    u_digits = [
        byte_decode(params.du, c1[32 * params.du * i : 32 * params.du * (i + 1)])
        for i in range(params.k)
    ]
    v_digits = byte_decode(params.dv, c2)
    return u_digits, v_digits
