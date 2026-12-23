"""Boolean circuit components for ML-KEM (FIPS 203).

Includes:
- Keccak-f[1600] (exact 38,400 AND, depth 24), SHA3-256, SHA3-512, SHAKE128/256
- CBD_eta (eta=2 and eta=3) from PRF output bits (4 AND per coefficient)
- Compress_1 on a 12-bit value (11 AND, provably optimal)
- Cyclic interval tests x in [L, R) mod 3329:
  - public-online bounds (24 AND, depth 12)
  - public-constant bounds (minimized per interval; 10-22 AND)
- Balanced AND tree and 256-bit 2:1 select
- Modular adders (x + r) mod 3329 for small x:
  - 1-bit m' in {0, 1}: 14 AND
  - Decompress_1(m') = 1665*m': 16 AND
  - CBD signed x in [-3, 3]: 18 AND
  - CBD signed x in [-2, 2]: 17 AND
- Modular subtractors (x - e) mod 3329 and (x - e - 1665*m') mod 3329 for small signed e:
  - CBD signed e in [-2, 2]: 17 AND (depth 14)
  - CBD signed e in [-3, 3]: 18 AND (depth 16)
  - Fused (x - e - 1665*m') mod 3329 for e in [-2, 2]: 22 AND (depth 18)
  - Fused (x - e - 1665*m') mod 3329 for e in [-3, 3]: 24 AND (depth 19)
- General 12-bit modular arithmetic mod 3329 (add, sub, mul, mul-by-const, Compress_d)
  used for the whole-decaps Boolean baseline.
- GF(2^128) Karatsuba multiplication (2,187 AND, depth 1) and linear squaring (0 AND)
  modulo x^128 + x^7 + x^2 + x + 1.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple

from tools.circuits.builder import Circuit

Q = 3329

# --- Keccak-f[1600] constants (FIPS 202) ---

_ROTATION_OFFSETS: Tuple[Tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_ROUND_CONSTANTS: Tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)


def keccak_f1600(c: Circuit, state: Sequence[int]) -> List[int]:
    """Keccak-f[1600] permutation on 1600 bit wires (exact 38,400 AND, depth 24)."""
    if len(state) != 1600:
        raise ValueError(f"Keccak state must have 1600 bits, got {len(state)}")

    # Represent state as 5x5 matrix of 64-bit lanes: A[x][y][z] = state[64*(5*y + x) + z].
    A: List[List[List[int]]] = [
        [list(state[64 * (5 * y + x) : 64 * (5 * y + x + 1)]) for y in range(5)]
        for x in range(5)
    ]

    xor_gate = c.xor_gate
    and_gate = c.and_gate
    not_gate = c.not_gate

    for rc in _ROUND_CONSTANTS:
        # Theta
        C = [
            [
                xor_gate(
                    xor_gate(xor_gate(A[x][0][z], A[x][1][z]), xor_gate(A[x][2][z], A[x][3][z])),
                    A[x][4][z],
                )
                for z in range(64)
            ]
            for x in range(5)
        ]
        D = [
            [xor_gate(C[(x - 1) % 5][z], C[(x + 1) % 5][(z - 1) % 64]) for z in range(64)]
            for x in range(5)
        ]
        for x in range(5):
            Dx = D[x]
            for y in range(5):
                Axy = A[x][y]
                A[x][y] = [xor_gate(Axy[z], Dx[z]) for z in range(64)]

        # Rho and Pi
        B: List[List[List[int]]] = [[[] for _ in range(5)] for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = _ROTATION_OFFSETS[x][y]
                lane = A[x][y]
                if r == 0:
                    rot = lane
                else:
                    rot = lane[64 - r :] + lane[: 64 - r]
                B[y][(2 * x + 3 * y) % 5] = rot

        # Chi
        for x in range(5):
            x1 = (x + 1) % 5
            x2 = (x + 2) % 5
            for y in range(5):
                b0 = B[x][y]
                b1 = B[x1][y]
                b2 = B[x2][y]
                A[x][y] = [xor_gate(b0[z], and_gate(not_gate(b1[z]), b2[z])) for z in range(64)]

        # Iota
        lane00 = A[0][0]
        for z in range(64):
            if (rc >> z) & 1:
                lane00[z] = not_gate(lane00[z])

    out: List[int] = [0] * 1600
    for y in range(5):
        for x in range(5):
            base = 64 * (5 * y + x)
            out[base : base + 64] = A[x][y]
    return out


def keccak_sponge(
    c: Circuit,
    msg_bits: Sequence[int],
    rate_bytes: int,
    domain_byte: int,
    out_bytes: int,
) -> List[int]:
    """FIPS 202 sponge construction on byte-aligned bit wires (LSB-first per byte)."""
    if len(msg_bits) % 8 != 0:
        raise ValueError("msg_bits length must be a multiple of 8")
    rate_bits = rate_bytes * 8

    # Pad message bytes with domain_byte (0x06 for SHA-3, 0x1F for SHAKE) and trailing 0x80.
    msg_bytes = len(msg_bits) // 8
    rem = msg_bytes % rate_bytes
    pad_len = rate_bytes - rem
    padded = list(msg_bits)
    if pad_len == 1:
        b = domain_byte | 0x80
        padded.extend(c.const_bits(b, 8))
    else:
        padded.extend(c.const_bits(domain_byte, 8))
        if pad_len > 2:
            padded.extend([0] * (8 * (pad_len - 2)))
        padded.extend(c.const_bits(0x80, 8))

    state = [0] * 1600
    for off in range(0, len(padded), rate_bits):
        block = padded[off : off + rate_bits]
        for i in range(rate_bits):
            state[i] = c.xor_gate(state[i], block[i])
        state = keccak_f1600(c, state)

    out_bits_needed = out_bytes * 8
    out: List[int] = []
    while len(out) < out_bits_needed:
        take = min(rate_bits, out_bits_needed - len(out))
        out.extend(state[:take])
        if len(out) < out_bits_needed:
            state = keccak_f1600(c, state)
    return out


def sha3_256(c: Circuit, msg_bits: Sequence[int]) -> List[int]:
    return keccak_sponge(c, msg_bits, rate_bytes=136, domain_byte=0x06, out_bytes=32)


def sha3_512(c: Circuit, msg_bits: Sequence[int]) -> List[int]:
    return keccak_sponge(c, msg_bits, rate_bytes=72, domain_byte=0x06, out_bytes=64)


def shake256(c: Circuit, msg_bits: Sequence[int], out_bytes: int) -> List[int]:
    return keccak_sponge(c, msg_bits, rate_bytes=136, domain_byte=0x1F, out_bytes=out_bytes)


def shake128(c: Circuit, msg_bits: Sequence[int], out_bytes: int) -> List[int]:
    return keccak_sponge(c, msg_bits, rate_bytes=168, domain_byte=0x1F, out_bytes=out_bytes)


def prf_circuit(c: Circuit, r_bits: Sequence[int], nonce: int, eta: int) -> List[int]:
    """PRF_eta(r, nonce) = SHAKE256(r || byte(nonce), 64 * eta) with public constant nonce."""
    if len(r_bits) != 256:
        raise ValueError("PRF seed must be 256 bits")
    msg = list(r_bits) + c.const_bits(nonce & 0xFF, 8)
    return shake256(c, msg, out_bytes=64 * eta)


# --- Centered Binomial Distribution (CBD_eta) ---


def cbd_coeff_eta2(c: Circuit, bits4: Sequence[int]) -> List[int]:
    """Compute a0 + a1 - b0 - b1 in [-2, 2] as 3-bit two's complement (4 AND, depth 2)."""
    a0, a1, b0, b1 = bits4
    p0 = c.xor_gate(a0, a1)
    p1 = c.xor_gate(b0, b1)
    g0 = c.and_gate(a0, a1)
    g1 = c.and_gate(c.not_gate(b0), c.not_gate(b1))
    c1 = c.and_gate(p0, p1)
    eq_p2 = c.and_gate(g0, g1)

    s0 = c.xor_gate(p0, p1)
    s1 = c.not_gate(c.xor_gate(c.xor_gate(g0, g1), c1))
    s2 = c.xor_gate(s1, eq_p2)
    return [s0, s1, s2]


def _full_adder(c: Circuit, a: int, b: int, cin: int) -> Tuple[int, int]:
    """1-AND full adder returning (sum, carry_out)."""
    t0 = c.xor_gate(a, cin)
    t1 = c.xor_gate(b, cin)
    s = c.xor_gate(t0, b)
    cout = c.xor_gate(cin, c.and_gate(t0, t1))
    return s, cout


def cbd_coeff_eta3(c: Circuit, bits6: Sequence[int]) -> List[int]:
    """Compute a0 + a1 + a2 - b0 - b1 - b2 in [-3, 3] as 3-bit two's complement (4 AND, depth 2)."""
    a0, a1, a2, b0, b1, b2 = bits6
    sa, ca = _full_adder(c, a0, a1, a2)
    sb, cb = _full_adder(c, c.not_gate(b0), c.not_gate(b1), c.not_gate(b2))
    # T = sa + sb + 2*(ca + cb); two_comp(T - 3) = (T + 5) mod 8 = (sa + sb + 1) + 2*(ca + cb) + 4.
    s0 = c.not_gate(c.xor_gate(sa, sb))
    c1 = c.or_gate(sa, sb)
    s1, c2 = _full_adder(c, ca, cb, c1)
    s2 = c.not_gate(c2)
    return [s0, s1, s2]


def cbd_poly(c: Circuit, prf_bits: Sequence[int], eta: int) -> List[List[int]]:
    """Sample 256 signed CBD_eta coefficients (each 3-bit two's complement) from PRF bits."""
    expected = 512 * eta
    if len(prf_bits) != expected:
        raise ValueError(f"Expected {expected} PRF bits for eta={eta}, got {len(prf_bits)}")
    fn = cbd_coeff_eta2 if eta == 2 else cbd_coeff_eta3
    step = 2 * eta
    return [fn(c, prf_bits[i * step : (i + 1) * step]) for i in range(256)]


# --- Compress_1 on a 12-bit value in [0, 3328] ---


def compress1(c: Circuit, x: Sequence[int]) -> int:
    """Exact Compress_1(x) = 1 iff x in [833, 2497) on 12-bit x in [0, 3328] (11 AND gates).

    833 = 6*128 + 65, 2497 = 19*128 + 65: both endpoints share the 7-bit suffix
    comparison lt6 = (x[0..6] < 65), computed in 6 AND gates, followed by an exact
    5-AND combination on the top 5 bits x[7..11] and lt6.
    """
    if len(x) != 12:
        raise ValueError("compress1 expects 12 input bits")
    # lt6 = (x[0..6] < 65) = ~x6 | (~x5 & ~x4 & ~x3 & ~x2 & ~x1 & ~x0) (6 AND, depth 4)
    z01 = c.and_gate(c.not_gate(x[0]), c.not_gate(x[1]))
    z23 = c.and_gate(c.not_gate(x[2]), c.not_gate(x[3]))
    z45 = c.and_gate(c.not_gate(x[4]), c.not_gate(x[5]))
    z03 = c.and_gate(z01, z23)
    all0 = c.and_gate(z03, z45)
    lt6 = c.not_gate(c.and_gate(x[6], c.not_gate(all0)))

    # Top 5 bits x[7..11] combined with lt6 (5 AND gates).
    x7, x8, x9, x10, x11 = x[7], x[8], x[9], x[10], x[11]
    a_term = c.and_gate(c.xor_gate(x7, c.not_gate(x11)), c.xor_gate(lt6, x11))
    r_term = c.xor_gate(x11, c.and_gate(x8, c.xor_gate(x11, c.not_gate(a_term))))
    cond = c.and_gate(c.not_gate(x10), c.xor_gate(x11, x9))
    cr = c.and_gate(cond, r_term)
    mid = c.and_gate(c.not_gate(x11), x10)
    return c.xor_gate(mid, cr)


# --- Unsigned comparators and cyclic interval tests x in [L, R) mod 3329 ---


def lt_unsigned(c: Circuit, x: Sequence[int], y: Sequence[int]) -> int:
    """Unsigned comparator (x < y) on n-bit wire vectors (n AND gates, depth n)."""
    n = len(x)
    if len(y) != n:
        raise ValueError("Bit-width mismatch in lt_unsigned")
    if n == 0:
        return 0
    lt = c.and_gate(c.not_gate(x[0]), y[0])
    for i in range(1, n):
        lt = c.xor_gate(lt, c.and_gate(c.xor_gate(x[i], y[i]), c.xor_gate(lt, y[i])))
    return lt


def lt_const(c: Circuit, x: Sequence[int], bound: int) -> int:
    """Unsigned comparator (x < bound) for known constant bound (at most n - 1 - ctz(bound) AND)."""
    n = len(x)
    if bound <= 0:
        return 0
    if bound >= (1 << n):
        return 1
    lt = 0
    for i in range(n):
        bi = (bound >> i) & 1
        if bi == 0:
            lt = c.and_gate(c.not_gate(x[i]), lt)
        else:
            lt = c.or_gate(c.not_gate(x[i]), lt)
    return lt


def cyclic_interval_public_online(
    c: Circuit,
    x: Sequence[int],
    L_bits: Sequence[int],
    R_bits: Sequence[int],
    wrap_bit: int,
) -> int:
    """Test x in [L, R) mod 3329 for public-online wire bounds L, R and wrap = (L > R).

    Uses the exact identity 1[x in [L, R) mod q] = (x < L) ^ (x < R) ^ wrap,
    requiring 24 AND gates (12 per comparator, 0 combining ANDs) and depth 12.
    """
    if len(x) != 12 or len(L_bits) != 12 or len(R_bits) != 12:
        raise ValueError("cyclic_interval_public_online expects 12-bit operands")
    lt_l = lt_unsigned(c, x, L_bits)
    lt_r = lt_unsigned(c, x, R_bits)
    return c.xor_gate(c.xor_gate(lt_l, lt_r), wrap_bit)


def _eq_const(c: Circuit, bits: Sequence[int], val: int) -> int:
    lits = [bits[i] if ((val >> i) & 1) else c.not_gate(bits[i]) for i in range(len(bits))]
    return c.and_tree(lits)


def _in_pair_const(c: Circuit, x: Sequence[int], a: int, b: int) -> int:
    """Test x in {a, b} for two distinct constants a, b on n-bit x (exact n - 2 AND gates)."""
    n = len(x)
    diff = a ^ b
    pivot = (diff & -diff).bit_length() - 1
    lits: List[int] = []
    a_piv = (a >> pivot) & 1
    for i in range(n):
        if i == pivot:
            continue
        ai = (a >> i) & 1
        if (diff >> i) & 1 == 0:
            lits.append(x[i] if ai else c.not_gate(x[i]))
        else:
            eq_bit = c.xor_gate(x[i], x[pivot])
            lits.append(eq_bit if (ai ^ a_piv) else c.not_gate(eq_bit))
    return c.and_tree(lits)


def _nonwrap_interval_const_raw(c: Circuit, x: Sequence[int], L: int, R: int) -> int:
    """Non-wrapping interval [L, R) with 0 <= L < R <= 2^n using prefix factoring."""
    n = len(x)
    width = R - L
    if width <= 0:
        return 0
    if L == 0 and R >= (1 << n):
        return 1
    if width == 1:
        return _eq_const(c, x, L)
    if width == 2:
        return _in_pair_const(c, x, L, L + 1)

    hi_val = R - 1
    diff = L ^ hi_val
    # Number of matching top bits.
    lo_bits = diff.bit_length()
    if lo_bits < n:
        prefix_val = L >> lo_bits
        prefix_ok = _eq_const(c, x[lo_bits:], prefix_val)
        mask = (1 << lo_bits) - 1
        l_lo = L & mask
        r_lo = (hi_val & mask) + 1
        sub_ok = _nonwrap_interval_const_raw(c, x[:lo_bits], l_lo, r_lo)
        return c.and_gate(prefix_ok, sub_ok)

    # No common prefix bits: use (x < L) ^ (x < R) (structural hashing merges common suffixes).
    if L == 0:
        return lt_const(c, x, R)
    if R == (1 << n):
        return c.not_gate(lt_const(c, x, L))
    return c.xor_gate(lt_const(c, x, L), lt_const(c, x, R))


def cyclic_interval_const(c: Circuit, x: Sequence[int], L: int, R: int) -> int:
    """Minimized cyclic interval test x in [L, R) mod 3329 for compile-time constant L, R.

    Selects the lowest-AND-count construction among:
      1. Exact 1-element / 2-element affine-subspace test (10-11 AND, incl. wrap).
      2. Specialized Compress_1 test for [833, 2497) / [2497, 833) (11 AND).
      3. Prefix-factored test on [L, R) (or complement [R, L) when L > R).
      4. Direct suffix-sharing (x < L) ^ (x < R) ^ wrap.
    """
    if len(x) != 12:
        raise ValueError("cyclic_interval_const expects 12-bit input")
    L %= Q
    R %= Q
    if L == R:
        return 0

    width = (R - L) % Q
    if width == 1:
        return _eq_const(c, x, L)
    if width == 2:
        return _in_pair_const(c, x, L, (L + 1) % Q)
    if L == 833 and R == 2497:
        return compress1(c, x)
    if L == 2497 and R == 833:
        return c.not_gate(compress1(c, x))

    # Measure candidate strategies on tiny scratch circuits to pick the minimum-AND one.
    def build_prefix(circ: Circuit, xv: Sequence[int]) -> int:
        if L < R:
            return _nonwrap_interval_const_raw(circ, xv, L, R)
        return circ.not_gate(_nonwrap_interval_const_raw(circ, xv, R, L))

    def build_xor_lt(circ: Circuit, xv: Sequence[int]) -> int:
        res = circ.xor_gate(lt_const(circ, xv, L), lt_const(circ, xv, R))
        return circ.not_gate(res) if L > R else res

    best_fn = build_prefix
    best_ands = 10**9
    for fn in (build_prefix, build_xor_lt):
        probe = Circuit("probe")
        px = probe.add_input("x", 12)
        probe.add_output("o", [fn(probe, px)])
        cnt = probe.stats().and_count
        if cnt < best_ands:
            best_ands = cnt
            best_fn = fn
    return best_fn(c, x)


# --- 256-bit (or arbitrary width) 2:1 select ---


def select_bits(c: Circuit, sel: int, when_zero: Sequence[int], when_one: Sequence[int]) -> List[int]:
    """Bitwise 2:1 select: returns when_one if sel == 1 else when_zero (len AND, depth 1)."""
    if len(when_zero) != len(when_one):
        raise ValueError("Width mismatch in select_bits")
    return [c.mux(sel, a, b) for a, b in zip(when_zero, when_one)]


# --- Modular adders (x + r) mod 3329 for small x and r in [0, 3328] ---


def mod_add_bit_q(c: Circuit, m_bit: int, r: Sequence[int]) -> List[int]:
    """Compute (m_bit + r) mod 3329 for 1-bit m_bit in {0, 1} and 12-bit r in [0, 3328].

    Exact cost: 14 AND gates (11 half-adder carries + 2 for is_3328 + 1 for wrap).
    """
    if len(r) != 12:
        raise ValueError("r must be 12 bits")
    s = [0] * 12
    carry = m_bit
    for i in range(11):
        s[i] = c.xor_gate(r[i], carry)
        carry = c.and_gate(r[i], carry)
    s[11] = c.xor_gate(r[11], carry)

    # For r in [0, 3328], r == 3328 (0b1101_0000_0000) iff r[11] & r[10] & r[8].
    is_3328 = c.and_gate(c.and_gate(r[11], r[10]), r[8])
    wrap = c.and_gate(m_bit, is_3328)

    # When wrap == 1, s == 3329 = 0b1101_0000_0001; XORing wrap into bits 0, 8, 10, 11 yields 0.
    for idx in (0, 8, 10, 11):
        s[idx] = c.xor_gate(s[idx], wrap)
    return s


def mod_add_decompress1_q(c: Circuit, m_bit: int, r: Sequence[int]) -> List[int]:
    """Compute (1665 * m_bit + r) mod 3329 for 1-bit m_bit and 12-bit r in [0, 3328].

    Exact cost: 16 AND gates (4 for r >= 1664, 1 for inc, 7 low carries, 4 high carries).
    """
    if len(r) != 12:
        raise ValueError("r must be 12 bits")
    # 1664 = 0b0110_1000_0000; r >= 1664 iff r11 | (r10 & r9 & (r8 | r7)).
    ge_1664 = c.or_gate(r[11], c.and_gate(c.and_gate(r[10], r[9]), c.or_gate(r[8], r[7])))
    inc = c.and_gate(m_bit, c.not_gate(ge_1664))  # m_bit == 1 and r < 1664 (+1665)
    dec = c.xor_gate(m_bit, inc)  # m_bit == 1 and r >= 1664 (-1664 = +19*128 mod 4096)

    s = [0] * 12
    carry = inc
    for i in range(7):
        s[i] = c.xor_gate(r[i], carry)
        carry = c.and_gate(r[i], carry)

    # Top 5 bits add d = 0b01101 (inc) or 0b10011 (dec) or 0b00000 (m_bit=0).
    d_hi = (m_bit, dec, inc, inc, dec)
    for j in range(4):
        s[7 + j], carry = _full_adder(c, r[7 + j], d_hi[j], carry)
    s[11] = c.xor_gate(c.xor_gate(r[11], d_hi[4]), carry)
    return s


def mod_add_cbd_q(c: Circuit, x: Sequence[int], r: Sequence[int], eta: int = 3) -> List[int]:
    """Compute (x + r) mod 3329 for 3-bit two's-complement x in [-eta, eta] and r in [0, 3328].

    Exact cost:
    - eta = 3 (x in [-3, 3]): 18 AND gates (12 signed add + 2 hi + 4 wrap/underflow).
    - eta = 2 (x in [-2, 2]): 17 AND gates (S == 3331 impossible, saving 1 AND gate).
    """
    if len(x) != 3 or len(r) != 12:
        raise ValueError("mod_add_cbd_q expects 3-bit signed x and 12-bit r")
    if eta not in (2, 3):
        raise ValueError("eta must be 2 or 3")

    # 13-bit signed sum S = r + sign_extend(x) in [-eta, 3328 + eta] (12 AND gates).
    S = [0] * 13
    S[0] = c.xor_gate(r[0], x[0])
    carry = c.and_gate(r[0], x[0])
    S[1], carry = _full_adder(c, r[1], x[1], carry)
    S[2], carry = _full_adder(c, r[2], x[2], carry)
    sign = x[2]
    for i in range(3, 12):
        S[i], carry = _full_adder(c, r[i], sign, carry)
    # Sign bit S[12]: underflow flag u = (r + x < 0).
    u = c.xor_gate(sign, carry)

    # hi = S[11] & S[10] & S[8] is 1 iff S in {-3,-2,-1} U {3328,3329,3330,3331} (2 AND).
    hi = c.and_gate(c.and_gate(S[11], S[10]), S[8])

    # Shared low-bit products with hi:
    # - hi_s0 = hi & S[0] (1 AND)
    # - hi_s1 = hi & S[1] (1 AND)
    # - hi_p01 = hi_s0 & S[1] (1 AND; equals 1 iff S in {-1, 3331})
    hi_s0 = c.and_gate(hi, S[0])
    hi_s1 = c.and_gate(hi, S[1])
    hi_p01 = c.and_gate(hi_s0, S[1])

    # When eta == 2, S <= 3330 so hi_p01 == 1 iff S == -1 (0 extra AND);
    # when eta == 3, S == 3331 is possible so is_neg1 = u & hi_p01 (1 AND).
    is_neg1 = hi_p01 if eta == 2 else c.and_gate(u, hi_p01)

    # Exact bit flips derived from S in {-3,-2,-1, 3329,3330,3331}:
    #   hi & (S0 | S1) = hi_s0 ^ hi_s1 ^ hi_p01  (= u ^ overflow)
    #   hi & (S1 & ~S0) = hi_s1 ^ hi_p01
    u_xor_ov = c.xor_gate(c.xor_gate(hi_s0, hi_s1), hi_p01)
    overflow = c.xor_gate(u, u_xor_ov)
    bit1_flip = c.xor_gate(u, c.xor_gate(hi_s1, hi_p01))

    out = list(S[:12])
    out[0] = c.xor_gate(out[0], u_xor_ov)
    out[1] = c.xor_gate(out[1], bit1_flip)
    for i in range(2, 8):
        out[i] = c.xor_gate(out[i], is_neg1)
    out[8] = c.xor_gate(out[8], c.xor_gate(u_xor_ov, is_neg1))
    out[9] = c.xor_gate(out[9], u)
    out[10] = c.xor_gate(out[10], overflow)
    out[11] = c.xor_gate(out[11], overflow)
    return out


def mod_sub_small_q(c: Circuit, x: Sequence[int], e: Sequence[int], eta: int = 2) -> List[int]:
    """Compute (x - e) mod 3329 for 12-bit x in [0, 3328] and 3-bit signed e in [-eta, eta].

    Computes the 12-bit wrapped difference S = (x + sign_ext(~e) + 1) mod 4096 in 11 AND
    gates, then reduces S in [-eta, 3328 + eta] modulo 3329 using S[11] & S[10] shared
    between underflow (S[9] == 1) and high-range detection (S[8] == 1):
    - eta = 2 (e in [-2, 2]): 17 AND gates, depth 14.
    - eta = 3 (e in [-3, 3]): 18 AND gates, depth 16.
    """
    if len(x) != 12 or len(e) != 3:
        raise ValueError("mod_sub_small_q expects 12-bit x and 3-bit signed e")
    if eta not in (2, 3):
        raise ValueError("eta must be 2 or 3")

    # 12-bit sum S = (x + sign_ext(~e) + 1) mod 4096 (11 AND gates; no bit-11 carry needed).
    s = c.not_gate(e[2])
    S = [0] * 12
    S[0] = c.xor_gate(x[0], e[0])
    carry = c.or_gate(x[0], c.not_gate(e[0]))
    S[1], carry = _full_adder(c, x[1], c.not_gate(e[1]), carry)
    for i in range(2, 11):
        S[i], carry = _full_adder(c, x[i], s, carry)
    S[11] = c.xor_gate(c.xor_gate(x[11], s), carry)

    # For S in [-eta, 3328 + eta], (S[11], S[10], S[9]) == (1, 1, 1) iff S < 0,
    # and (S[11], S[10], S[9], S[8]) == (1, 1, 0, 1) iff S in [3328, 3328 + eta].
    p1011 = c.and_gate(S[11], S[10])
    u = c.and_gate(p1011, S[9])
    if eta == 2:
        # S in {-2, -1} (u=1) or S in {3328, 3329, 3330} (hi_pos=1).
        hi_pos = c.and_gate(p1011, c.xor_gate(S[8], S[9]))
        overflow = c.and_gate(hi_pos, c.xor_gate(S[0], S[1]))
        is_3330 = c.and_gate(hi_pos, S[1])
        is_neg1 = c.and_gate(u, S[0])
        u_xor_ov = c.xor_gate(u, overflow)
        bit1_flip = c.xor_gate(is_neg1, is_3330)
    else:
        hi = c.and_gate(p1011, S[8])
        hi_s0 = c.and_gate(hi, S[0])
        hi_s1 = c.and_gate(hi, S[1])
        hi_p01 = c.and_gate(hi_s0, S[1])
        is_neg1 = c.and_gate(u, hi_p01)
        u_xor_ov = c.xor_gate(c.xor_gate(hi_s0, hi_s1), hi_p01)
        overflow = c.xor_gate(u, u_xor_ov)
        bit1_flip = c.xor_gate(u, c.xor_gate(hi_s1, hi_p01))

    out = list(S)
    out[0] = c.xor_gate(out[0], u_xor_ov)
    out[1] = c.xor_gate(out[1], bit1_flip)
    for i in range(2, 8):
        out[i] = c.xor_gate(out[i], is_neg1)
    out[8] = c.xor_gate(out[8], c.xor_gate(u_xor_ov, is_neg1))
    out[9] = c.xor_gate(out[9], u)
    out[10] = c.xor_gate(out[10], overflow)
    out[11] = c.xor_gate(out[11], overflow)
    return out


def mod_sub_small_decompress1_q(
    c: Circuit, x: Sequence[int], e: Sequence[int], m_bit: int, eta: int = 2
) -> List[int]:
    """Compute (x - e - 1665 * m_bit) mod 3329 for x in [0, 3328], signed e in [-eta, eta], m_bit in {0, 1}.

    Fuses the -1665 * m_bit term with -e in a single 12-bit addition:
    since -1665 == +1664 (mod 3329) and 1664 = 13 * 128, comparing x >= 1664 on x[7..11]
    takes 3 AND gates (x[11] and x[10]&x[9] are mutually exclusive on [0, 3328]).
    Adding +1664 when m_bit=1, x < 1664 and -1665 = -1664 - 1 when m_bit=1, x >= 1664
    keeps S in [-3, 3330] for eta=2 ([-4, 3331] for eta=3), so a single small modular
    reduction suffices.

    Exact cost:
    - eta = 2: 22 AND gates, depth 18 (saves 11 AND vs separate subtraction + Decompress_1).
    - eta = 3: 24 AND gates, depth 19.
    """
    if len(x) != 12 or len(e) != 3:
        raise ValueError("mod_sub_small_decompress1_q expects 12-bit x and 3-bit signed e")
    if eta not in (2, 3):
        raise ValueError("eta must be 2 or 3")

    # ge = 1[x >= 1664] = x[11] ^ ((x[10] & x[9]) & (x[8] | x[7])) (3 AND gates).
    ge = c.xor_gate(x[11], c.and_gate(c.and_gate(x[10], x[9]), c.or_gate(x[8], x[7])))
    inc = c.and_gate(m_bit, c.not_gate(ge))  # m_bit == 1 and x < 1664: +1664 = +13*128
    dec = c.xor_gate(m_bit, inc)  # m_bit == 1 and x >= 1664: -1665 = -13*128 - 1

    # Combine sign_ext(~e[2]) and +/-13 on top 5 bits x[7..11] using 1 AND gate (z = s & ~m_bit).
    s = c.not_gate(e[2])
    z = c.and_gate(s, c.not_gate(m_bit))
    b_hi = (
        c.xor_gate(m_bit, s),
        c.xor_gate(dec, z),
        c.xor_gate(inc, z),
        c.xor_gate(inc, z),
        c.xor_gate(dec, z),
    )

    # Single 12-bit addition: S = x + sign_ext(~e) + (1 - dec) + 128 * (13*inc - 13*dec) mod 4096 (11 AND).
    S = [0] * 12
    S[0], carry = _full_adder(c, x[0], c.not_gate(e[0]), c.not_gate(dec))
    S[1], carry = _full_adder(c, x[1], c.not_gate(e[1]), carry)
    for i in range(2, 7):
        S[i], carry = _full_adder(c, x[i], s, carry)
    for j in range(4):
        S[7 + j], carry = _full_adder(c, x[7 + j], b_hi[j], carry)
    S[11] = c.xor_gate(c.xor_gate(x[11], b_hi[4]), carry)

    p1011 = c.and_gate(S[11], S[10])
    u = c.and_gate(p1011, S[9])
    if eta == 2:
        # S in [-3, 3330]: S == 3331 is impossible, so hi & S[0] & S[1] == 1 iff S == -1.
        hi = c.and_gate(p1011, S[8])
        hi_s0 = c.and_gate(hi, S[0])
        hi_s1 = c.and_gate(hi, S[1])
        hi_p01 = c.and_gate(hi_s0, S[1])
        is_neg1 = hi_p01
        u_xor_ov = c.xor_gate(c.xor_gate(hi_s0, hi_s1), hi_p01)
        overflow = c.xor_gate(u, u_xor_ov)
        bit1_flip = c.xor_gate(u, c.xor_gate(hi_s1, hi_p01))
    else:
        # S in [-4, 3331]: S == -4 has S[1..0] == 00 and S == 3331 has S[1..0] == 11.
        hi_pos = c.and_gate(p1011, c.xor_gate(S[8], S[9]))
        u_s0 = c.and_gate(u, S[0])
        is_neg1 = c.and_gate(u_s0, S[1])
        hp_s0 = c.and_gate(hi_pos, S[0])
        hp_s1 = c.and_gate(hi_pos, S[1])
        hp_p01 = c.and_gate(hp_s0, S[1])
        overflow = c.xor_gate(c.xor_gate(hp_s0, hp_s1), hp_p01)
        is_3330 = c.xor_gate(hp_s1, hp_p01)
        u_xor_ov = c.xor_gate(u, overflow)
        bit1_flip = c.xor_gate(u_s0, is_3330)

    out = list(S)
    out[0] = c.xor_gate(out[0], u_xor_ov)
    out[1] = c.xor_gate(out[1], bit1_flip)
    for i in range(2, 8):
        out[i] = c.xor_gate(out[i], is_neg1)
    out[8] = c.xor_gate(out[8], c.xor_gate(u_xor_ov, is_neg1))
    out[9] = c.xor_gate(out[9], u)
    out[10] = c.xor_gate(out[10], overflow)
    out[11] = c.xor_gate(out[11], overflow)
    return out


# --- General 12-bit modular arithmetic mod 3329 (for whole_decaps baseline) ---


def add_unsigned(c: Circuit, a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Unsigned n-bit + n-bit -> (n+1)-bit ripple-carry adder (n AND gates)."""
    n = len(a)
    if len(b) != n:
        raise ValueError("Width mismatch in add_unsigned")
    out = [0] * (n + 1)
    out[0] = c.xor_gate(a[0], b[0])
    carry = c.and_gate(a[0], b[0])
    for i in range(1, n):
        out[i], carry = _full_adder(c, a[i], b[i], carry)
    out[n] = carry
    return out


def sub_unsigned(c: Circuit, a: Sequence[int], b: Sequence[int]) -> Tuple[List[int], int]:
    """Unsigned n-bit - n-bit -> (n-bit diff, borrow_out) (n AND gates)."""
    n = len(a)
    if len(b) != n:
        raise ValueError("Width mismatch in sub_unsigned")
    # a - b = a + ~b + 1; borrow = ~carry_out.
    out = [0] * n
    carry = 1
    for i in range(n):
        out[i], carry = _full_adder(c, a[i], c.not_gate(b[i]), carry)
    return out, c.not_gate(carry)


def add_const_unsigned(c: Circuit, a: Sequence[int], const_val: int) -> List[int]:
    """Unsigned n-bit + constant -> n-bit sum (ignoring carry out)."""
    n = len(a)
    out = [0] * n
    carry = 0
    for i in range(n):
        bi = (const_val >> i) & 1
        if carry == 0:
            if bi == 0:
                out[i] = a[i]
                carry = 0
            else:
                out[i] = c.not_gate(a[i])
                carry = a[i]
        else:
            if bi == 0:
                out[i] = c.xor_gate(a[i], carry)
                carry = c.and_gate(a[i], carry)
            else:
                out[i] = c.not_gate(c.xor_gate(a[i], carry))
                carry = c.or_gate(a[i], carry)
    return out


def mod_add_q(c: Circuit, a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Compute (a + b) mod 3329 for 12-bit a, b in [0, 3328].

    Computes s = a + b (13 bits, 12 AND), t = s - 3329 (13-bit borrow, 11 AND with const),
    and 12-bit mux (12 AND) -> 35 AND gates.
    """
    if len(a) != 12 or len(b) != 12:
        raise ValueError("mod_add_q expects 12-bit operands")
    s = add_unsigned(c, a, b)  # 13 bits in [0, 6656]
    # Compute t = s - 3329 using constant 2's complement add: -3329 mod 8192 = 4863 = 0b1_0010_1111_1111.
    # Actually 4863 + s: carry_out of bit 12 is 1 iff s >= 3329!
    neg_q = (1 << 13) - Q  # 4863
    t = [0] * 13
    carry = 0
    for i in range(13):
        bi = (neg_q >> i) & 1
        t[i], carry = _full_adder(c, s[i], bi, carry)
    # carry == 1 iff s >= 3329!
    return select_bits(c, carry, s[:12], t[:12])


def mod_sub_q(c: Circuit, a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Compute (a - b) mod 3329 for 12-bit a, b in [0, 3328].

    Computes d, borrow = a - b (12 AND), d_plus_q = d + 3329 (const add, 11 AND),
    and 12-bit mux (12 AND) -> 35 AND gates.
    """
    if len(a) != 12 or len(b) != 12:
        raise ValueError("mod_sub_q expects 12-bit operands")
    d, borrow = sub_unsigned(c, a, b)
    d_plus_q = add_const_unsigned(c, d, Q)
    return select_bits(c, borrow, d, d_plus_q)


def _wallace_sum_columns(c: Circuit, cols: List[List[int]], width: int) -> List[int]:
    """Reduce bit columns with carry-save full/half adders and final ripple add (mod 2^width)."""
    cols = [list(col) for col in cols[:width]]
    while any(len(col) > 2 for col in cols):
        nxt: List[List[int]] = [[] for _ in range(width)]
        for idx in range(width):
            col = cols[idx]
            p = 0
            m = len(col)
            while p + 3 <= m:
                s, co = _full_adder(c, col[p], col[p + 1], col[p + 2])
                nxt[idx].append(s)
                if idx + 1 < width:
                    nxt[idx + 1].append(co)
                p += 3
            if p + 2 == m:
                s = c.xor_gate(col[p], col[p + 1])
                co = c.and_gate(col[p], col[p + 1])
                nxt[idx].append(s)
                if idx + 1 < width:
                    nxt[idx + 1].append(co)
            elif p + 1 == m:
                nxt[idx].append(col[p])
        cols = nxt
    row0 = [cols[i][0] if len(cols[i]) >= 1 else 0 for i in range(width)]
    row1 = [cols[i][1] if len(cols[i]) >= 2 else 0 for i in range(width)]
    return add_unsigned(c, row0, row1)[:width]


def reduce_mod_q_24(c: Circuit, x: Sequence[int]) -> List[int]:
    """Exact Barrett reduction of 24-bit unsigned x < 3329^2 modulo q = 3329.

    Uses q_hat = ((x >> 10) * 5039) >> 14, which guarantees
    0 <= r = x - q_hat * 3329 <= 5911 < 2 * 3329 for all x in [0, 3329^2 - 1].
    Since r < 2^13, r is computed modulo 2^13 followed by a single conditional
    subtraction of 3329.
    """
    if len(x) != 24:
        raise ValueError("reduce_mod_q_24 expects 24-bit input")

    # 1. q_hat = ((x >> 10) * 5039) >> 14  (hi is 14 bits; 5039 is 13 bits; product is 27 bits).
    hi = x[10:24]  # 14 bits
    cols_q: List[List[int]] = [[] for _ in range(27)]
    for j in range(13):
        if (5039 >> j) & 1:
            for i in range(14):
                if i + j < 27:
                    cols_q[i + j].append(hi[i])
    prod_q = _wallace_sum_columns(c, cols_q, 27)
    q_hat = prod_q[14:26]  # 12 bits (max 3328)

    # 2. Compute (q_hat * 3329) mod 2^13; 3329 = 1 + 2^8 + 2^10 + 2^11 (only 4 shifts!).
    cols_mul: List[List[int]] = [[] for _ in range(13)]
    for shift in (0, 8, 10, 11):
        for i in range(12):
            if i + shift < 13:
                cols_mul[i + shift].append(q_hat[i])
    qh_q = _wallace_sum_columns(c, cols_mul, 13)

    # 3. r = (x[:13] - qh_q) mod 2^13, guaranteed in [0, 5911].
    r, _ = sub_unsigned(c, x[:13], qh_q)

    # 4. Single conditional subtraction of 3329 (r + 4863 has carry_out == 1 iff r >= 3329).
    neg_q = (1 << 13) - Q  # 4863
    t = [0] * 13
    carry = 0
    for i in range(13):
        bi = (neg_q >> i) & 1
        t[i], carry = _full_adder(c, r[i], bi, carry)
    return select_bits(c, carry, r[:12], t[:12])


def mod_mul_q(c: Circuit, a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Compute (a * b) mod 3329 for two 12-bit secret values a, b in [0, 3328].

    Uses a 12x12 Wallace-tree multiplier followed by exact Barrett mod-3329 reduction.
    """
    if len(a) != 12 or len(b) != 12:
        raise ValueError("mod_mul_q expects 12-bit operands")
    cols: List[List[int]] = [[] for _ in range(24)]
    for i in range(12):
        ai = a[i]
        for j in range(12):
            cols[i + j].append(c.and_gate(ai, b[j]))
    prod = _wallace_sum_columns(c, cols, 24)
    return reduce_mod_q_24(c, prod)


def mod_mul_const_q(c: Circuit, a: Sequence[int], const_b: int) -> List[int]:
    """Compute (a * const_b) mod 3329 for 12-bit secret a and compile-time constant const_b."""
    const_b %= Q
    if const_b == 0:
        return [0] * 12
    if const_b == 1:
        return list(a)
    cols: List[List[int]] = [[] for _ in range(24)]
    for j in range(12):
        if (const_b >> j) & 1:
            for i in range(12):
                cols[i + j].append(a[i])
    prod = _wallace_sum_columns(c, cols, 24)
    return reduce_mod_q_24(c, prod)


# --- GF(2^128) arithmetic modulo x^128 + x^7 + x^2 + x + 1 ---

GF128_REDUCTION_POLY = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1


def gf128_mul_ref(a: int, b: int) -> int:
    """Reference carry-less multiplication in GF(2^128) mod (x^128 + x^7 + x^2 + x + 1).

    Bit i of an integer represents the coefficient of x^i.
    """
    mask128 = (1 << 128) - 1
    a &= mask128
    b &= mask128
    prod = 0
    for i in range(128):
        if (b >> i) & 1:
            prod ^= a << i
    for i in range(254, 127, -1):
        if (prod >> i) & 1:
            prod ^= GF128_REDUCTION_POLY << (i - 128)
    return prod


def _clmul_karatsuba(c: Circuit, a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Recursive Karatsuba carry-less multiplier over GF(2) for power-of-two width n.

    Produces a (2n - 1)-bit polynomial product using 3^(log2 n) AND gates and AND depth 1.
    """
    n = len(a)
    if len(b) != n:
        raise ValueError("Width mismatch in _clmul_karatsuba")
    if n == 1:
        return [c.and_gate(a[0], b[0])]
    if n & (n - 1) != 0:
        raise ValueError(f"Karatsuba width must be a power of 2, got {n}")

    half = n // 2
    a0, a1 = a[:half], a[half:]
    b0, b1 = b[:half], b[half:]

    p0 = _clmul_karatsuba(c, a0, b0)
    p1 = _clmul_karatsuba(c, a1, b1)
    a01 = [c.xor_gate(x, y) for x, y in zip(a0, a1)]
    b01 = [c.xor_gate(x, y) for x, y in zip(b0, b1)]
    p2 = _clmul_karatsuba(c, a01, b01)

    m = n - 1  # length of p0, p1, p2
    out = [0] * (2 * n - 1)
    for i in range(m):
        out[i] = p0[i]
    for i in range(m):
        mid = c.xor_gate(c.xor_gate(p0[i], p1[i]), p2[i])
        out[half + i] = c.xor_gate(out[half + i], mid)
    for i in range(m):
        out[n + i] = c.xor_gate(out[n + i], p1[i])
    return out


def _gf128_reduce(c: Circuit, prod: Sequence[int]) -> List[int]:
    """Linear (0-AND) reduction of a <= 255-bit polynomial modulo x^128 + x^7 + x^2 + x + 1."""
    res = list(prod)
    for i in range(len(res) - 1, 127, -1):
        bit = res[i]
        if bit != 0:
            base = i - 128
            res[base] = c.xor_gate(res[base], bit)
            res[base + 1] = c.xor_gate(res[base + 1], bit)
            res[base + 2] = c.xor_gate(res[base + 2], bit)
            res[base + 7] = c.xor_gate(res[base + 7], bit)
    return res[:128]


def gf128_mul(c: Circuit, a: Sequence[int], b: Sequence[int]) -> List[int]:
    """Multiply two 128-bit elements of GF(2^128) = F_2[x]/(x^128 + x^7 + x^2 + x + 1).

    Uses recursive Karatsuba down to 1-bit products: exact 3^7 = 2,187 AND gates, depth 1.
    """
    if len(a) != 128 or len(b) != 128:
        raise ValueError("gf128_mul expects two 128-bit operands")
    prod = _clmul_karatsuba(c, a, b)
    return _gf128_reduce(c, prod)


def gf128_square(c: Circuit, a: Sequence[int]) -> List[int]:
    """Square a 128-bit element of GF(2^128) = F_2[x]/(x^128 + x^7 + x^2 + x + 1) (0 AND gates)."""
    if len(a) != 128:
        raise ValueError("gf128_square expects a 128-bit operand")
    prod = [0] * 255
    for i in range(128):
        prod[2 * i] = a[i]
    return _gf128_reduce(c, prod)
