"""Top-level Boolean circuits for two-party ML-KEM (FIPS 203) decapsulation.

Provides:
- circuit_prf_bank(paramset, optimize=True): the 2k+1 PRF_eta(r', N) bank
- circuit_alpha(paramset, optimize=True): party-0 garbled circuit
  (w -> m' = Compress_1(w) -> (K', r') = G(m' || h) -> 2k+1 PRF + CBD -> y, e1, e2, m', K')
- circuit_beta(paramset, bound_mode="public_online", ...): party-1 garbled circuit
  (z, c, u', v', bounds, K' -> cyclic interval tests -> AND tree -> J(z || c) -> select)
- circuit_alpha_v2(paramset, optimize=True), circuit_beta_v2(paramset): exact protocol v2
  circuits with explicit wire classes (PUBLIC_ONLINE, BOUND, AUTH_SHARE, CROSS, PUBLIC_OUTPUT),
  tagged offline/online regions, shifted m' interval tests, and GF(2^128) authentication tag
- circuit_whole_decaps(paramset, materialize=False, ...): full Boolean Decaps baseline
  with exact per-component measurements and optional full netlist materialization.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, List, Optional, Sequence, Tuple

from tools.circuits import components as comp
from tools.circuits import mlkem_ref as ref
from tools.circuits.builder import (
    Circuit,
    CircuitStats,
    InputClass,
    Op,
    optimize_public_const_and_sharing,
)


def _poly_to_bits(coeffs: Sequence[int], width: int = 12) -> List[int]:
    bits: List[int] = []
    for x in coeffs:
        for i in range(width):
            bits.append((x >> i) & 1)
    return bits


def _bits_to_poly(bits: Sequence[int], width: int = 12, signed: bool = False) -> List[int]:
    out: List[int] = []
    half = 1 << (width - 1)
    full = 1 << width
    for off in range(0, len(bits), width):
        v = 0
        for i in range(width):
            v |= (bits[off + i] & 1) << i
        if signed and v >= half:
            v -= full
        out.append(v)
    return out


# --- PRF bank (2k + 1 calls sharing secret r' with public constant nonce N) ---


def circuit_prf_bank(
    paramset: str | ref.MLKEMParams,
    *,
    optimize: bool = True,
    canonicalize_linear: bool = True,
) -> Circuit:
    """Build the 2k+1 PRF bank PRF_eta(r', N) for N = 0..2k sharing secret r'."""
    params = ref.get_params(paramset)
    c = Circuit(f"prf_bank_{params.name}")
    r_bits = c.add_input("r_prime", 256, InputClass.PARTY0)
    etas = [params.eta1] * params.k + [params.eta2] * (params.k + 1)
    for nonce, eta in enumerate(etas):
        out = comp.prf_circuit(c, r_bits, nonce, eta)
        c.add_output(f"prf_{nonce}", out)
    if optimize:
        c = optimize_public_const_and_sharing(c, canonicalize_linear=canonicalize_linear)
        c.name = f"prf_bank_{params.name}_opt"
    return c


def prf_bank_independent_and_counts(paramset: str | ref.MLKEMParams) -> Tuple[int, int]:
    """Return (live_ands, all_ands) for 2k+1 completely independent (unshared) PRF calls."""
    params = ref.get_params(paramset)
    etas = [params.eta1] * params.k + [params.eta2] * (params.k + 1)
    # eta=2 and eta=3 have identical single-call counts across all nonces.
    cache: Dict[int, Tuple[int, int]] = {}
    total_live = 0
    total_all = 0
    for nonce, eta in enumerate(etas):
        if eta not in cache:
            ci = Circuit(f"prf_single_eta{eta}")
            ri = ci.add_input("r_prime", 256, InputClass.PARTY0)
            ci.add_output("out", comp.prf_circuit(ci, ri, nonce, eta))
            cache[eta] = (ci.stats(live_only=True).and_count, ci.stats(live_only=False).and_count)
        lv, al = cache[eta]
        total_live += lv
        total_all += al
    return total_live, total_all


# --- Circuit alpha (garbled by party 0) ---


def circuit_alpha(
    paramset: str | ref.MLKEMParams,
    *,
    optimize: bool = True,
    noise_wires: bool = False,
) -> Circuit:
    """Build circuit alpha for two-party ML-KEM decapsulation.

    Default (noise_wires=False):
      Inputs:
        - w (party0): 256 secret 12-bit values (3,072 bits)
        - h (public_const): 256-bit public key hash H(ek)
      Outputs:
        - y: k * 256 * 3 bits (signed 3-bit two's complement in [-eta1, eta1])
        - e1: k * 256 * 3 bits (signed 3-bit two's complement in [-eta2, eta2])
        - e2: 256 * 3 bits (signed 3-bit two's complement in [-eta2, eta2])
        - m_prime: 256 bits
        - K_prime: 256 bits

    Revised (noise_wires=True):
      Inputs:
        - w (party0): 256 secret 12-bit values (3,072 bits)
        - h (public_const): 256-bit public key hash H(ek)
        - r_y (party1): k * 256 * 12 bits (12-bit mod-q masks for y)
      Outputs:
        - y_masked: k * 256 * 12 bits ((y + r_y) mod q via mod_add_cbd_q)
        - e1: k * 256 * 3 bits (raw signed CBD, passed directly to beta)
        - e2: 256 * 3 bits (raw signed CBD, passed directly to beta)
        - m_prime: 256 bits (plain wires, passed directly to beta)
        - K_prime: 256 bits (passed directly to beta)
    """
    params = ref.get_params(paramset)
    suffix = "_nw" if noise_wires else ""
    c = Circuit(f"alpha_{params.name}{suffix}")
    w_bits = c.add_input("w", 256 * 12, InputClass.PARTY0)
    h_bits = c.add_input("h", 256, InputClass.PUBLIC_CONST)
    r_y_bits = (
        c.add_input("r_y", params.k * ref.N * 12, InputClass.PARTY1) if noise_wires else None
    )

    m_prime = [comp.compress1(c, w_bits[12 * i : 12 * (i + 1)]) for i in range(256)]
    g_out = comp.sha3_512(c, m_prime + h_bits)
    k_prime = g_out[:256]
    r_prime = g_out[256:512]

    nonce = 0
    y_out: List[int] = []
    if noise_wires:
        assert r_y_bits is not None
        coeff_idx = 0
        for _ in range(params.k):
            prf_bits = comp.prf_circuit(c, r_prime, nonce, params.eta1)
            nonce += 1
            for coeff in comp.cbd_poly(c, prf_bits, params.eta1):
                r_coeff = r_y_bits[12 * coeff_idx : 12 * (coeff_idx + 1)]
                y_out.extend(comp.mod_add_cbd_q(c, coeff, r_coeff, eta=params.eta1))
                coeff_idx += 1
    else:
        for _ in range(params.k):
            prf_bits = comp.prf_circuit(c, r_prime, nonce, params.eta1)
            nonce += 1
            for coeff in comp.cbd_poly(c, prf_bits, params.eta1):
                y_out.extend(coeff)

    e1_out: List[int] = []
    for _ in range(params.k):
        prf_bits = comp.prf_circuit(c, r_prime, nonce, params.eta2)
        nonce += 1
        for coeff in comp.cbd_poly(c, prf_bits, params.eta2):
            e1_out.extend(coeff)

    prf_e2 = comp.prf_circuit(c, r_prime, nonce, params.eta2)
    e2_out: List[int] = []
    for coeff in comp.cbd_poly(c, prf_e2, params.eta2):
        e2_out.extend(coeff)

    c.add_output("y_masked" if noise_wires else "y", y_out)
    c.add_output("e1", e1_out)
    c.add_output("e2", e2_out)
    c.add_output("m_prime", m_prime)
    c.add_output("K_prime", k_prime)

    if optimize:
        c = optimize_public_const_and_sharing(c, canonicalize_linear=True)
        c.name = f"alpha_{params.name}{suffix}_opt"
    return c


# --- Circuit beta (garbled by party 1) ---


def derive_bounds_from_ciphertext(
    params: ref.MLKEMParams,
    ct: bytes,
    *,
    u_masks_pub: Optional[Sequence[Sequence[int]]] = None,
    v_masks_pub: Optional[Sequence[int]] = None,
) -> Dict[str, List[int]]:
    """Derive public-online interval bound inputs (L, R, wrap) from ciphertext bytes.

    If u_masks_pub / v_masks_pub are given (where z_i = (u'_i + r_i) mod q is the
    masked public value and r_i is the secret mask), shifts each preimage interval
    [L, R) mod q to [L', R') mod q with L' = (z_i - R + 1) mod q and
    R' = (z_i - L + 1) mod q so that u'_i in [L, R) iff r_i in [L', R').
    """
    u_digits, v_digits = ref.decode_ciphertext_digits(params, ct)
    u_L: List[int] = []
    u_R: List[int] = []
    u_wrap: List[int] = []
    for i in range(params.k):
        for j in range(ref.N):
            L, R = ref.compress_preimage_interval(params.du, u_digits[i][j])
            if u_masks_pub is not None:
                z_ij = u_masks_pub[i][j] % ref.Q
                L, R = (z_ij - R + 1) % ref.Q, (z_ij - L + 1) % ref.Q
            u_L.append(L)
            u_R.append(R)
            u_wrap.append(1 if L > R else 0)

    v_L: List[int] = []
    v_R: List[int] = []
    v_wrap: List[int] = []
    for j in range(ref.N):
        L, R = ref.compress_preimage_interval(params.dv, v_digits[j])
        if v_masks_pub is not None:
            z_j = v_masks_pub[j] % ref.Q
            L, R = (z_j - R + 1) % ref.Q, (z_j - L + 1) % ref.Q
        v_L.append(L)
        v_R.append(R)
        v_wrap.append(1 if L > R else 0)

    return {
        "u_L": _poly_to_bits(u_L, 12),
        "u_R": _poly_to_bits(u_R, 12),
        "u_wrap": u_wrap,
        "v_L": _poly_to_bits(v_L, 12),
        "v_R": _poly_to_bits(v_R, 12),
        "v_wrap": v_wrap,
    }


def circuit_beta(
    paramset: str | ref.MLKEMParams,
    *,
    bound_mode: str = "public_online",
    const_bounds: Optional[Tuple[Sequence[Tuple[int, int]], Sequence[Tuple[int, int]]]] = None,
    noise_wires: bool = False,
) -> Circuit:
    """Build circuit beta for two-party ML-KEM decapsulation.

    bound_mode:
      - "public_online" (default): bounds (u_L, u_R, u_wrap, v_L, v_R, v_wrap) are
        public-online input wires (24 AND per coefficient). Identical topology is used
        when the test input is a masked public value z_i = (u'_i + r_i) mod q and the
        secret input is the mask r_i, by shifting the public bounds outside the circuit
        to [(z_i - R + 1) mod q, (z_i - L + 1) mod q).
      - "public_const": bounds are compile-time constants passed via const_bounds =
        (u_intervals, v_intervals), modeling online garbling when ciphertext c (and
        any public masked values) are known to the garbler.
      - "masked_in_circuit": unmasks u'_i = (z_i - r_i) mod q inside the circuit
        before the public-online interval test (for comparison with bound shifting).

    noise_wires:
      - False (default): tests u_prime and v_prime directly against the bounds.
      - True: accepts raw cross-circuit wires e1 (k * 256 * 3 bits), e2 (256 * 3 bits),
        and m_prime (256 bits) from alpha. For each u' coefficient, computes
        t = (rho'_u - e1) mod q via mod_sub_small_q; for each v' coefficient, computes
        t = (rho'_v - e2 - 1665 * m') mod q via mod_sub_small_decompress1_q; then
        applies the interval test to t (same bound derivation: delta' - t mod q lies in
        the preimage interval of the public digit).
    """
    params = ref.get_params(paramset)
    if bound_mode not in ("public_online", "public_const", "masked_in_circuit"):
        raise ValueError(f"Unsupported bound_mode: {bound_mode!r}")

    suffix = "_nw" if noise_wires else ""
    c = Circuit(f"beta_{params.name}_{bound_mode}{suffix}")
    z_bits = c.add_input("z", 256, InputClass.PARTY1)
    ct_bits = c.add_input("c", params.ct_bytes * 8, InputClass.PUBLIC_ONLINE)
    n_u = params.k * ref.N
    n_v = ref.N

    u_secret = c.add_input("u_prime", n_u * 12, InputClass.PARTY0)
    v_secret = c.add_input("v_prime", n_v * 12, InputClass.PARTY0)
    if noise_wires:
        e1_bits = c.add_input("e1", n_u * 3, InputClass.PARTY0)
        e2_bits = c.add_input("e2", n_v * 3, InputClass.PARTY0)
        m_prime_bits = c.add_input("m_prime", n_v, InputClass.PARTY0)
    else:
        e1_bits = None
        e2_bits = None
        m_prime_bits = None
    k_prime = c.add_input("K_prime", 256, InputClass.PARTY0)

    if noise_wires:
        assert e1_bits is not None and e2_bits is not None and m_prime_bits is not None
        u_vals = [
            comp.mod_sub_small_q(
                c, u_secret[12 * idx : 12 * (idx + 1)], e1_bits[3 * idx : 3 * (idx + 1)], eta=params.eta2
            )
            for idx in range(n_u)
        ]
        v_vals = [
            comp.mod_sub_small_decompress1_q(
                c,
                v_secret[12 * idx : 12 * (idx + 1)],
                e2_bits[3 * idx : 3 * (idx + 1)],
                m_prime_bits[idx],
                eta=params.eta2,
            )
            for idx in range(n_v)
        ]
    else:
        u_vals = [u_secret[12 * idx : 12 * (idx + 1)] for idx in range(n_u)]
        v_vals = [v_secret[12 * idx : 12 * (idx + 1)] for idx in range(n_v)]

    test_bits: List[int] = []
    if bound_mode == "public_online":
        u_L = c.add_input("u_L", n_u * 12, InputClass.PUBLIC_ONLINE)
        u_R = c.add_input("u_R", n_u * 12, InputClass.PUBLIC_ONLINE)
        u_wrap = c.add_input("u_wrap", n_u, InputClass.PUBLIC_ONLINE)
        v_L = c.add_input("v_L", n_v * 12, InputClass.PUBLIC_ONLINE)
        v_R = c.add_input("v_R", n_v * 12, InputClass.PUBLIC_ONLINE)
        v_wrap = c.add_input("v_wrap", n_v, InputClass.PUBLIC_ONLINE)

        for idx in range(n_u):
            s = 12 * idx
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, u_vals[idx], u_L[s : s + 12], u_R[s : s + 12], u_wrap[idx]
                )
            )
        for idx in range(n_v):
            s = 12 * idx
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, v_vals[idx], v_L[s : s + 12], v_R[s : s + 12], v_wrap[idx]
                )
            )
    elif bound_mode == "masked_in_circuit":
        # u_vals / v_vals hold secret masks; u_masked / v_masked hold public delta' values.
        u_masked = c.add_input("u_masked", n_u * 12, InputClass.PUBLIC_ONLINE)
        v_masked = c.add_input("v_masked", n_v * 12, InputClass.PUBLIC_ONLINE)
        u_L = c.add_input("u_L", n_u * 12, InputClass.PUBLIC_ONLINE)
        u_R = c.add_input("u_R", n_u * 12, InputClass.PUBLIC_ONLINE)
        u_wrap = c.add_input("u_wrap", n_u, InputClass.PUBLIC_ONLINE)
        v_L = c.add_input("v_L", n_v * 12, InputClass.PUBLIC_ONLINE)
        v_R = c.add_input("v_R", n_v * 12, InputClass.PUBLIC_ONLINE)
        v_wrap = c.add_input("v_wrap", n_v, InputClass.PUBLIC_ONLINE)

        for idx in range(n_u):
            s = 12 * idx
            unmasked = comp.mod_sub_q(c, u_masked[s : s + 12], u_vals[idx])
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, unmasked, u_L[s : s + 12], u_R[s : s + 12], u_wrap[idx]
                )
            )
        for idx in range(n_v):
            s = 12 * idx
            unmasked = comp.mod_sub_q(c, v_masked[s : s + 12], v_vals[idx])
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, unmasked, v_L[s : s + 12], v_R[s : s + 12], v_wrap[idx]
                )
            )
    else:  # public_const
        if const_bounds is None:
            raise ValueError("const_bounds must be provided when bound_mode='public_const'")
        u_ivs, v_ivs = const_bounds
        if len(u_ivs) != n_u or len(v_ivs) != n_v:
            raise ValueError("const_bounds length mismatch")
        for idx, (L, R) in enumerate(u_ivs):
            test_bits.append(comp.cyclic_interval_const(c, u_vals[idx], L, R))
        for idx, (L, R) in enumerate(v_ivs):
            test_bits.append(comp.cyclic_interval_const(c, v_vals[idx], L, R))

    b_ok = c.and_tree(test_bits)
    k_bar = comp.shake256(c, z_bits + ct_bits, out_bytes=32)
    k_out = comp.select_bits(c, b_ok, k_bar, k_prime)
    c.add_output("K", k_out)
    return c


# --- Protocol v2 circuits (alpha_v2, beta_v2) with explicit wire classes and regions ---

M_PRIME_LO = 833
M_PRIME_HI = 2496


def derive_m_prime_bound(
    delta_j: int, lo: int = M_PRIME_LO, hi: int = M_PRIME_HI
) -> Tuple[int, int, int]:
    """Derive cyclic half-open bounds (L, R, wrap) on rho_j for [lo <= (delta_j - rho_j) mod q <= hi].

    For closed interval [lo, hi] (equivalently half-open [lo, hi + 1) mod q):
      (delta_j - rho_j) mod q in [lo, hi]
      iff rho_j in [(delta_j - hi) mod q, (delta_j - lo + 1) mod q) mod q.
    Returns (L, R, wrap) where wrap = 1 if L > R else 0, matching cyclic_interval_public_online.
    """
    d = delta_j % ref.Q
    L = (d - hi) % ref.Q
    R = (d - lo + 1) % ref.Q
    wrap = 1 if L > R else 0
    return L, R, wrap


def derive_m_prime_bounds(
    delta: Sequence[int], lo: int = M_PRIME_LO, hi: int = M_PRIME_HI
) -> Dict[str, List[int]]:
    """Derive public-online bound input bits (w_L, w_R, w_wrap) from public opening delta."""
    w_L: List[int] = []
    w_R: List[int] = []
    w_wrap: List[int] = []
    for d in delta:
        L, R, wrap = derive_m_prime_bound(d, lo=lo, hi=hi)
        w_L.append(L)
        w_R.append(R)
        w_wrap.append(wrap)
    return {
        "w_L": _poly_to_bits(w_L, 12),
        "w_R": _poly_to_bits(w_R, 12),
        "w_wrap": w_wrap,
    }


def circuit_alpha_v2(
    paramset: str | ref.MLKEMParams,
    *,
    optimize: bool = True,
) -> Circuit:
    """Build protocol v2 circuit alpha with explicit wire classes and offline/online regions.

    Inputs:
      - w_L, w_R (PUBLIC_ONLINE): n * 12 bits each (shifted interval bounds for m')
      - w_wrap (PUBLIC_ONLINE): n bits (wrap flags for m' interval tests)
      - h (PUBLIC_CONST): 256-bit public key hash H(ek)
      - rho_0, rho_1 (AUTH_SHARE): n * 12 bits each (additive shares of rho mod q)
      - r_0, r_1 (AUTH_SHARE): (2k + 2) * n * 12 bits each (additive shares of output masks r mod q)

    Regions:
      - offline.share_add: mod_add_q on (rho_0, rho_1) and (r_0, r_1)
      - alpha.w_test: n cyclic_interval_public_online tests on rho producing m'
      - alpha.G: SHA3-512(m' || h) producing (K', r')
      - alpha.PRF: 2k + 1 shared PRF calls on r'
      - alpha.CBD: 2k + 1 centered binomial samplers producing (y, e1, e2)
      - alpha.mask_add: masking (y, e1, e2, m') + r mod q producing y_hat (2k + 2 polynomials)

    Outputs:
      - y_hat (PUBLIC_OUTPUT): (2k + 2) * n * 12 bits (masked y, e1, e2, m')
      - K_prime (CROSS): 256 bits (passed directly as CROSS input to beta_v2)
    """
    params = ref.get_params(paramset)
    k = params.k
    n_polys_r = 2 * k + 2
    n_r = n_polys_r * ref.N

    c = Circuit(f"alpha_v2_{params.name}")
    w_L = c.add_input("w_L", ref.N * 12, InputClass.PUBLIC_ONLINE)
    w_R = c.add_input("w_R", ref.N * 12, InputClass.PUBLIC_ONLINE)
    w_wrap = c.add_input("w_wrap", ref.N, InputClass.PUBLIC_ONLINE)
    h_bits = c.add_input("h", 256, InputClass.PUBLIC_CONST)
    rho_0 = c.add_input("rho_0", ref.N * 12, InputClass.AUTH_SHARE)
    rho_1 = c.add_input("rho_1", ref.N * 12, InputClass.AUTH_SHARE)
    r_0 = c.add_input("r_0", n_r * 12, InputClass.AUTH_SHARE)
    r_1 = c.add_input("r_1", n_r * 12, InputClass.AUTH_SHARE)

    with c.region("offline.share_add"):
        rho = [
            comp.mod_add_q(c, rho_0[12 * j : 12 * (j + 1)], rho_1[12 * j : 12 * (j + 1)])
            for j in range(ref.N)
        ]
        r_masks = [
            comp.mod_add_q(c, r_0[12 * j : 12 * (j + 1)], r_1[12 * j : 12 * (j + 1)])
            for j in range(n_r)
        ]

    with c.region("alpha.w_test"):
        m_prime = [
            comp.cyclic_interval_public_online(
                c, rho[j], w_L[12 * j : 12 * (j + 1)], w_R[12 * j : 12 * (j + 1)], w_wrap[j]
            )
            for j in range(ref.N)
        ]

    with c.region("alpha.G"):
        g_out = comp.sha3_512(c, m_prime + h_bits)
        k_prime = g_out[:256]
        r_prime = g_out[256:512]

    with c.region("alpha.PRF"):
        nonce = 0
        y_prfs: List[List[int]] = []
        for _ in range(k):
            y_prfs.append(comp.prf_circuit(c, r_prime, nonce, params.eta1))
            nonce += 1
        e1_prfs: List[List[int]] = []
        for _ in range(k):
            e1_prfs.append(comp.prf_circuit(c, r_prime, nonce, params.eta2))
            nonce += 1
        e2_prf = comp.prf_circuit(c, r_prime, nonce, params.eta2)

    with c.region("alpha.CBD"):
        y_coeffs = [coeff for prf_bits in y_prfs for coeff in comp.cbd_poly(c, prf_bits, params.eta1)]
        e1_coeffs = [coeff for prf_bits in e1_prfs for coeff in comp.cbd_poly(c, prf_bits, params.eta2)]
        e2_coeffs = comp.cbd_poly(c, e2_prf, params.eta2)

    with c.region("alpha.mask_add"):
        y_hat_out: List[int] = []
        r_idx = 0
        for coeff in y_coeffs:
            y_hat_out.extend(comp.mod_add_cbd_q(c, coeff, r_masks[r_idx], eta=params.eta1))
            r_idx += 1
        for coeff in e1_coeffs:
            y_hat_out.extend(comp.mod_add_cbd_q(c, coeff, r_masks[r_idx], eta=params.eta2))
            r_idx += 1
        for coeff in e2_coeffs:
            y_hat_out.extend(comp.mod_add_cbd_q(c, coeff, r_masks[r_idx], eta=params.eta2))
            r_idx += 1
        for m_bit in m_prime:
            y_hat_out.extend(comp.mod_add_bit_q(c, m_bit, r_masks[r_idx]))
            r_idx += 1

    c.add_output("y_hat", y_hat_out, output_class=InputClass.PUBLIC_OUTPUT)
    c.add_output("K_prime", k_prime, output_class=InputClass.CROSS)

    if optimize:
        c = optimize_public_const_and_sharing(c, canonicalize_linear=True)
        c.name = f"alpha_v2_{params.name}_opt"
    return c


def circuit_beta_v2(paramset: str | ref.MLKEMParams) -> Circuit:
    """Build protocol v2 circuit beta with explicit wire classes and offline/online regions.

    Inputs:
      - c (PUBLIC_ONLINE): ciphertext bytes (for J(z || c))
      - u_L, u_R, u_wrap, v_L, v_R, v_wrap (PUBLIC_ONLINE): shifted bounds for (k + 1) * n tests
      - z_0, z_1 (BOUND): 256-bit authenticated shares of rejection seed z = z_0 ^ z_1
      - rho_p_0, rho_p_1 (AUTH_SHARE): (k + 1) * n * 12 bits each (additive shares of rho' mod q)
      - K_prime (CROSS): 256 bits from alpha_v2
      - k_R_0, k_p_R_0 (PARTY0): 128-bit shares of requester tag keys (k, k')
      - k_R_1, k_p_R_1 (PARTY1): 128-bit shares of requester tag keys (k, k')

    Regions:
      - offline.share_add: mod_add_q on (rho_p_0, rho_p_1)
      - beta.J: SHAKE256((z_0 ^ z_1) || c, 32)
      - beta.tests: (k + 1) * n cyclic_interval_public_online tests on rho'
      - beta.and_tree: balanced AND tree over all (k + 1) * n test bits
      - beta.select: 256-bit 2:1 select between J(z || c) and K_prime
      - beta.tag: tau = k^2 * K_1 + k * K_2 and nu = k * k' over GF(2^128)

    Outputs:
      - K (SECRET): 256-bit selected decapsulated key
      - tau (SECRET): 128-bit GF(2^128) tag on K = (K_1, K_2)
      - nu (SECRET): 128-bit GF(2^128) product k * k'
    """
    params = ref.get_params(paramset)
    k = params.k
    n_u = k * ref.N
    n_v = ref.N
    n_tot = n_u + n_v

    c = Circuit(f"beta_v2_{params.name}")
    ct_bits = c.add_input("c", params.ct_bytes * 8, InputClass.PUBLIC_ONLINE)
    u_L = c.add_input("u_L", n_u * 12, InputClass.PUBLIC_ONLINE)
    u_R = c.add_input("u_R", n_u * 12, InputClass.PUBLIC_ONLINE)
    u_wrap = c.add_input("u_wrap", n_u, InputClass.PUBLIC_ONLINE)
    v_L = c.add_input("v_L", n_v * 12, InputClass.PUBLIC_ONLINE)
    v_R = c.add_input("v_R", n_v * 12, InputClass.PUBLIC_ONLINE)
    v_wrap = c.add_input("v_wrap", n_v, InputClass.PUBLIC_ONLINE)

    z_0 = c.add_input("z_0", 256, InputClass.BOUND)
    z_1 = c.add_input("z_1", 256, InputClass.BOUND)
    rho_p_0 = c.add_input("rho_p_0", n_tot * 12, InputClass.AUTH_SHARE)
    rho_p_1 = c.add_input("rho_p_1", n_tot * 12, InputClass.AUTH_SHARE)
    k_prime = c.add_input("K_prime", 256, InputClass.CROSS)
    k_r_0 = c.add_input("k_R_0", 128, InputClass.PARTY0)
    kp_r_0 = c.add_input("k_p_R_0", 128, InputClass.PARTY0)
    k_r_1 = c.add_input("k_R_1", 128, InputClass.PARTY1)
    kp_r_1 = c.add_input("k_p_R_1", 128, InputClass.PARTY1)

    with c.region("offline.share_add"):
        rho_p = [
            comp.mod_add_q(c, rho_p_0[12 * idx : 12 * (idx + 1)], rho_p_1[12 * idx : 12 * (idx + 1)])
            for idx in range(n_tot)
        ]
        rho_p_u = rho_p[:n_u]
        rho_p_v = rho_p[n_u:]

    with c.region("beta.J"):
        z_bits = [c.xor_gate(a, b) for a, b in zip(z_0, z_1)]
        k_bar = comp.shake256(c, z_bits + ct_bits, out_bytes=32)

    with c.region("beta.tests"):
        test_bits: List[int] = []
        for idx in range(n_u):
            s = 12 * idx
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, rho_p_u[idx], u_L[s : s + 12], u_R[s : s + 12], u_wrap[idx]
                )
            )
        for idx in range(n_v):
            s = 12 * idx
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, rho_p_v[idx], v_L[s : s + 12], v_R[s : s + 12], v_wrap[idx]
                )
            )

    with c.region("beta.and_tree"):
        b_ok = c.and_tree(test_bits)

    with c.region("beta.select"):
        k_out = comp.select_bits(c, b_ok, k_bar, k_prime)

    with c.region("beta.tag"):
        k_key = [c.xor_gate(a, b) for a, b in zip(k_r_0, k_r_1)]
        kp_key = [c.xor_gate(a, b) for a, b in zip(kp_r_0, kp_r_1)]
        k_sq = comp.gf128_square(c, k_key)
        k1 = k_out[:128]
        k2 = k_out[128:256]
        t1 = comp.gf128_mul(c, k_sq, k1)
        t2 = comp.gf128_mul(c, k_key, k2)
        tau = [c.xor_gate(a, b) for a, b in zip(t1, t2)]
        nu = comp.gf128_mul(c, k_key, kp_key)

    c.add_output("K", k_out, output_class=InputClass.SECRET)
    c.add_output("tau", tau, output_class=InputClass.SECRET)
    c.add_output("nu", nu, output_class=InputClass.SECRET)
    return c


def circuit_alpha_online(
    paramset: str | ref.MLKEMParams,
    *,
    optimize: bool = True,
) -> Circuit:
    """Build online-phase alpha circuit (offline share additions already folded).

    Inputs:
      - w_L, w_R (PUBLIC_ONLINE): n * 12 bits each
      - w_wrap (PUBLIC_ONLINE): n bits
      - h (PUBLIC_CONST): 256-bit public key hash H(ek)
      - rho (AUTH_SHARE): n * 12 bits (pre-summed mod-q w mask)
      - r (AUTH_SHARE): (2k + 2) * n * 12 bits (pre-summed mod-q output masks)

    Outputs:
      - y_hat (PUBLIC_OUTPUT): (2k + 2) * n * 12 bits
      - K_prime (CROSS): 256 bits
    """
    params = ref.get_params(paramset)
    k = params.k
    n_polys_r = 2 * k + 2
    n_r = n_polys_r * ref.N

    c = Circuit(f"alpha_online_{params.name}")
    w_L = c.add_input("w_L", ref.N * 12, InputClass.PUBLIC_ONLINE)
    w_R = c.add_input("w_R", ref.N * 12, InputClass.PUBLIC_ONLINE)
    w_wrap = c.add_input("w_wrap", ref.N, InputClass.PUBLIC_ONLINE)
    h_bits = c.add_input("h", 256, InputClass.PUBLIC_CONST)
    rho_bits = c.add_input("rho", ref.N * 12, InputClass.AUTH_SHARE)
    r_bits = c.add_input("r", n_r * 12, InputClass.AUTH_SHARE)

    rho = [rho_bits[12 * j : 12 * (j + 1)] for j in range(ref.N)]
    r_masks = [r_bits[12 * j : 12 * (j + 1)] for j in range(n_r)]

    with c.region("alpha.w_test"):
        m_prime = [
            comp.cyclic_interval_public_online(
                c, rho[j], w_L[12 * j : 12 * (j + 1)], w_R[12 * j : 12 * (j + 1)], w_wrap[j]
            )
            for j in range(ref.N)
        ]

    with c.region("alpha.G"):
        g_out = comp.sha3_512(c, m_prime + h_bits)
        k_prime = g_out[:256]
        r_prime = g_out[256:512]

    with c.region("alpha.PRF"):
        nonce = 0
        y_prfs: List[List[int]] = []
        for _ in range(k):
            y_prfs.append(comp.prf_circuit(c, r_prime, nonce, params.eta1))
            nonce += 1
        e1_prfs: List[List[int]] = []
        for _ in range(k):
            e1_prfs.append(comp.prf_circuit(c, r_prime, nonce, params.eta2))
            nonce += 1
        e2_prf = comp.prf_circuit(c, r_prime, nonce, params.eta2)

    with c.region("alpha.CBD"):
        y_coeffs = [coeff for prf_bits in y_prfs for coeff in comp.cbd_poly(c, prf_bits, params.eta1)]
        e1_coeffs = [coeff for prf_bits in e1_prfs for coeff in comp.cbd_poly(c, prf_bits, params.eta2)]
        e2_coeffs = comp.cbd_poly(c, e2_prf, params.eta2)

    with c.region("alpha.mask_add"):
        y_hat_out: List[int] = []
        r_idx = 0
        for coeff in y_coeffs:
            y_hat_out.extend(comp.mod_add_cbd_q(c, coeff, r_masks[r_idx], eta=params.eta1))
            r_idx += 1
        for coeff in e1_coeffs:
            y_hat_out.extend(comp.mod_add_cbd_q(c, coeff, r_masks[r_idx], eta=params.eta2))
            r_idx += 1
        for coeff in e2_coeffs:
            y_hat_out.extend(comp.mod_add_cbd_q(c, coeff, r_masks[r_idx], eta=params.eta2))
            r_idx += 1
        for m_bit in m_prime:
            y_hat_out.extend(comp.mod_add_bit_q(c, m_bit, r_masks[r_idx]))
            r_idx += 1

    c.add_output("y_hat", y_hat_out, output_class=InputClass.PUBLIC_OUTPUT)
    c.add_output("K_prime", k_prime, output_class=InputClass.CROSS)

    if optimize:
        c = optimize_public_const_and_sharing(c, canonicalize_linear=True)
        c.name = f"alpha_online_{params.name}_opt"
    return c


def circuit_beta_j(paramset: str | ref.MLKEMParams) -> Circuit:
    """Build the J(z || c) prefix of circuit beta evaluated between Flight 1 and Flight 2.

    Inputs:
      - c (PUBLIC_ONLINE): ciphertext bits
      - z_0, z_1 (BOUND): 256-bit shares of z = z_0 ^ z_1

    Outputs:
      - K_bar (CROSS): 256-bit implicit rejection key fed directly into beta_tail
    """
    params = ref.get_params(paramset)
    c = Circuit(f"beta_j_{params.name}")
    ct_bits = c.add_input("c", params.ct_bytes * 8, InputClass.PUBLIC_ONLINE)
    z_0 = c.add_input("z_0", 256, InputClass.BOUND)
    z_1 = c.add_input("z_1", 256, InputClass.BOUND)

    with c.region("beta.J"):
        z_bits = [c.xor_gate(a, b) for a, b in zip(z_0, z_1)]
        k_bar = comp.shake256(c, z_bits + ct_bits, out_bytes=32)

    c.add_output("K_bar", k_bar, output_class=InputClass.CROSS)
    return c


def circuit_beta_tail(paramset: str | ref.MLKEMParams, *, server_requester: bool = False) -> Circuit:
    """Build the post-F3 suffix of circuit beta (interval tests, select, requester tag).

    Inputs:
      - u_L, u_R, u_wrap, v_L, v_R, v_wrap (PUBLIC_ONLINE): shifted bounds for (k + 1) * n tests
      - rho_p (AUTH_SHARE): (k + 1) * n * 12 bits (pre-summed mod-q re-encryption masks)
      - K_bar (CROSS): 256 bits from beta_j
      - K_prime (CROSS): 256 bits from alpha_online
      - k_R_0, k_p_R_0 (PARTY0): 128-bit requester tag key shares
      - k_R_1, k_p_R_1 (PARTY1): 128-bit requester tag key shares

    Outputs:
      - K (SECRET): 256-bit selected decapsulated key
      - tau (SECRET): 128-bit GF(2^128) tag
      - nu (SECRET): 128-bit GF(2^128) check value
    """
    params = ref.get_params(paramset)
    k = params.k
    n_u = k * ref.N
    n_v = ref.N
    n_tot = n_u + n_v

    c = Circuit(f"beta_tail_{params.name}")
    u_L = c.add_input("u_L", n_u * 12, InputClass.PUBLIC_ONLINE)
    u_R = c.add_input("u_R", n_u * 12, InputClass.PUBLIC_ONLINE)
    u_wrap = c.add_input("u_wrap", n_u, InputClass.PUBLIC_ONLINE)
    v_L = c.add_input("v_L", n_v * 12, InputClass.PUBLIC_ONLINE)
    v_R = c.add_input("v_R", n_v * 12, InputClass.PUBLIC_ONLINE)
    v_wrap = c.add_input("v_wrap", n_v, InputClass.PUBLIC_ONLINE)
    rho_p_bits = c.add_input("rho_p", n_tot * 12, InputClass.AUTH_SHARE)
    k_bar = c.add_input("K_bar", 256, InputClass.CROSS)
    k_prime = c.add_input("K_prime", 256, InputClass.CROSS)
    if not server_requester:
        k_r_0 = c.add_input("k_R_0", 128, InputClass.PARTY0)
        kp_r_0 = c.add_input("k_p_R_0", 128, InputClass.PARTY0)
        k_r_1 = c.add_input("k_R_1", 128, InputClass.PARTY1)
        kp_r_1 = c.add_input("k_p_R_1", 128, InputClass.PARTY1)

    rho_p = [rho_p_bits[12 * idx : 12 * (idx + 1)] for idx in range(n_tot)]
    rho_p_u = rho_p[:n_u]
    rho_p_v = rho_p[n_u:]

    with c.region("beta.tests"):
        test_bits: List[int] = []
        for idx in range(n_u):
            s = 12 * idx
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, rho_p_u[idx], u_L[s : s + 12], u_R[s : s + 12], u_wrap[idx]
                )
            )
        for idx in range(n_v):
            s = 12 * idx
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, rho_p_v[idx], v_L[s : s + 12], v_R[s : s + 12], v_wrap[idx]
                )
            )

    with c.region("beta.and_tree"):
        b_ok = c.and_tree(test_bits)

    with c.region("beta.select"):
        k_out = comp.select_bits(c, b_ok, k_bar, k_prime)

    if server_requester:
        c.name = f"beta_tail_server_{params.name}"
        c.add_output("K", k_out, output_class=InputClass.SECRET)
        return c

    with c.region("beta.tag"):
        k_key = [c.xor_gate(a, b) for a, b in zip(k_r_0, k_r_1)]
        kp_key = [c.xor_gate(a, b) for a, b in zip(kp_r_0, kp_r_1)]
        k_sq = comp.gf128_square(c, k_key)
        k1 = k_out[:128]
        k2 = k_out[128:256]
        t1 = comp.gf128_mul(c, k_sq, k1)
        t2 = comp.gf128_mul(c, k_key, k2)
        tau = [c.xor_gate(a, b) for a, b in zip(t1, t2)]
        nu = comp.gf128_mul(c, k_key, kp_key)

    c.add_output("K", k_out, output_class=InputClass.SECRET)
    c.add_output("tau", tau, output_class=InputClass.SECRET)
    c.add_output("nu", nu, output_class=InputClass.SECRET)
    return c


def circuit_keygen(paramset: str | ref.MLKEMParams) -> Circuit:
    """Sample CBD secret/error vectors and open only their masked values and H(z||omega).

    All inputs are jointly random authenticated bits, except the canonical
    mod-q mask, whose bits come from the conversion proof and share addition.
    """
    params = ref.get_params(paramset)
    count = 2 * params.k * ref.N
    c = Circuit(f"keygen_{params.name}")
    coins = c.add_input("coins", count * 2 * params.eta1, InputClass.AUTH_SHARE)
    r = c.add_input("r", count * 12, InputClass.AUTH_SHARE)
    z = c.add_input("z", 256, InputClass.AUTH_SHARE)
    omega = c.add_input("omega", 256, InputClass.AUTH_SHARE)
    masked = []
    sampler = comp.cbd_coeff_eta3 if params.eta1 == 3 else comp.cbd_coeff_eta2
    for j in range(count):
        with c.region("keygen.CBD"):
            x = sampler(c, coins[2 * params.eta1 * j:2 * params.eta1 * (j + 1)])
        with c.region("keygen.mask_add"):
            masked.extend(comp.mod_add_cbd_q(c, x, r[12 * j:12 * (j + 1)], params.eta1))
    with c.region("keygen.commitment"):
        commitment = comp.sha3_256(c, z + omega)
    c.add_output("masked", masked, output_class=InputClass.PUBLIC_OUTPUT)
    c.add_output("C_z", commitment, output_class=InputClass.PUBLIC_OUTPUT)
    return c


def binding_bounds(paramset: str | ref.MLKEMParams, public: Sequence[int]) -> Tuple[List[int], List[int], List[int]]:
    """Shifted interval bounds of the binding range tests.

    The circuit tests x = public + mask mod q in [-eta1, eta1] mod q on the
    authenticated mask, i.e. mask in [L, R) mod q with L = -eta1 - public and
    R = eta1 + 1 - public (mod q), wrap = (L > R).
    """
    params = ref.get_params(paramset)
    eta = params.eta1
    lo: List[int] = []
    hi: List[int] = []
    wrap: List[int] = []
    for d in public:
        L = (-eta - d) % ref.Q
        R = (eta + 1 - d) % ref.Q
        lo.append(L)
        hi.append(R)
        wrap.append(1 if L > R else 0)
    return lo, hi, wrap


def circuit_binding(paramset: str | ref.MLKEMParams) -> Circuit:
    """Build the single-bit binding predicate of one instance.

    Inputs:
      - s_L, s_R, s_wrap, e_L, e_R, e_wrap (PUBLIC_ONLINE): shifted bounds of the
        k * n range tests on s and on e = t - A s (derived from the opened
        public parts D = s - a and E = e + m; the e test runs on -e = m - E,
        so its public value is -E)
      - a, m (AUTH_SHARE): k * n * 12 bits each (pre-summed mod-q pads)
      - z_0, z_1, omega_0, omega_1 (BOUND): 256 bits each
      - c_z (PUBLIC_CONST): 256-bit commitment C_z = H(z || omega)

    Output:
      - b_bind (SECRET): AND of all 2kn range tests and [H(z || omega) = C_z];
        opened only by the dedicated output protocol.
    """
    params = ref.get_params(paramset)
    n_s = params.k * ref.N

    c = Circuit(f"binding_{params.name}")
    s_L = c.add_input("s_L", n_s * 12, InputClass.PUBLIC_ONLINE)
    s_R = c.add_input("s_R", n_s * 12, InputClass.PUBLIC_ONLINE)
    s_wrap = c.add_input("s_wrap", n_s, InputClass.PUBLIC_ONLINE)
    e_L = c.add_input("e_L", n_s * 12, InputClass.PUBLIC_ONLINE)
    e_R = c.add_input("e_R", n_s * 12, InputClass.PUBLIC_ONLINE)
    e_wrap = c.add_input("e_wrap", n_s, InputClass.PUBLIC_ONLINE)
    a_bits = c.add_input("a", n_s * 12, InputClass.AUTH_SHARE)
    m_bits = c.add_input("m", n_s * 12, InputClass.AUTH_SHARE)
    z_0 = c.add_input("z_0", 256, InputClass.BOUND)
    z_1 = c.add_input("z_1", 256, InputClass.BOUND)
    w_0 = c.add_input("omega_0", 256, InputClass.BOUND)
    w_1 = c.add_input("omega_1", 256, InputClass.BOUND)
    c_z = c.add_input("c_z", 256, InputClass.PUBLIC_CONST)

    tests: List[int] = []
    with c.region("bind.range"):
        for lo, hi, wr, x in ((s_L, s_R, s_wrap, a_bits), (e_L, e_R, e_wrap, m_bits)):
            for j in range(n_s):
                b = 12 * j
                tests.append(
                    comp.cyclic_interval_public_online(
                        c, x[b : b + 12], lo[b : b + 12], hi[b : b + 12], wr[j]
                    )
                )
    with c.region("bind.hash"):
        z = [c.xor_gate(x, y) for x, y in zip(z_0, z_1)]
        w = [c.xor_gate(x, y) for x, y in zip(w_0, w_1)]
        h = comp.sha3_256(c, z + w)
        tests.extend(c.not_gate(c.xor_gate(x, y)) for x, y in zip(h, c_z))
    with c.region("bind.and_tree"):
        b_bind = c.and_tree(tests)

    c.add_output("b_bind", [b_bind], output_class=InputClass.SECRET)
    return c


@dataclasses.dataclass(frozen=True)
class V2CircuitSummary:
    paramset: str
    alpha_regions: Dict[str, int]
    beta_regions: Dict[str, int]
    offline_share_add_alpha: int
    offline_share_add_beta: int
    offline_share_add: int
    alpha_online: int
    beta_J: int
    beta_tail: int
    alpha_depth: int
    beta_depth: int
    public_online_bits_alpha: int
    public_online_bits_beta: int
    public_online_bits: int
    cross_bits: int
    public_output_bits: int

    def costmodel_overrides(self) -> Dict[str, int]:
        """Return exact gate-count map in the tools/costmodel/costmodel.py --counts format."""
        out: Dict[str, int] = {}
        for key in ("alpha.w_test", "alpha.G", "alpha.PRF", "alpha.CBD", "alpha.mask_add"):
            out[key] = self.alpha_regions.get(key, 0)
        for key in ("beta.J", "beta.tests", "beta.and_tree", "beta.select", "beta.tag"):
            out[key] = self.beta_regions.get(key, 0)
        out["offline.share_add"] = self.offline_share_add
        return out


def summarize_v2(
    paramset: str | ref.MLKEMParams,
    *,
    alpha: Optional[Circuit] = None,
    beta: Optional[Circuit] = None,
    optimize: bool = True,
) -> V2CircuitSummary:
    """Build (or reuse) alpha_v2 and beta_v2 and summarize exact per-region AND and wire counts."""
    params = ref.get_params(paramset)
    a_c = circuit_alpha_v2(params, optimize=optimize) if alpha is None else alpha
    b_c = circuit_beta_v2(params) if beta is None else beta
    sa = a_c.stats(live_only=True)
    sb = b_c.stats(live_only=True)

    a_reg = dict(sa.and_counts_by_region)
    b_reg = dict(sb.and_counts_by_region)
    off_a = a_reg.get("offline.share_add", 0)
    off_b = b_reg.get("offline.share_add", 0)
    alpha_online = sum(v for k, v in a_reg.items() if k.startswith("alpha."))
    beta_j = b_reg.get("beta.J", 0)
    beta_tail = sum(v for k, v in b_reg.items() if k.startswith("beta.") and k != "beta.J")

    pub_a = sa.inputs_by_class.get("public_online", 0)
    pub_b = sb.inputs_by_class.get("public_online", 0)
    cross_out = sa.outputs_by_class.get("cross", 0)
    cross_in = sb.inputs_by_class.get("cross", 0)
    if cross_out != cross_in:
        raise ValueError(f"CROSS bit count mismatch: alpha out={cross_out}, beta in={cross_in}")
    pub_out = sa.outputs_by_class.get("public_output", 0) + sb.outputs_by_class.get("public_output", 0)

    return V2CircuitSummary(
        paramset=params.name,
        alpha_regions=a_reg,
        beta_regions=b_reg,
        offline_share_add_alpha=off_a,
        offline_share_add_beta=off_b,
        offline_share_add=off_a + off_b,
        alpha_online=alpha_online,
        beta_J=beta_j,
        beta_tail=beta_tail,
        alpha_depth=sa.and_depth,
        beta_depth=sb.and_depth,
        public_online_bits_alpha=pub_a,
        public_online_bits_beta=pub_b,
        public_online_bits=pub_a + pub_b,
        cross_bits=cross_out,
        public_output_bits=pub_out,
    )


# --- Polynomial Boolean components & whole_decaps baseline ---


def ntt_circuit(c: Circuit, poly: Sequence[Sequence[int]]) -> List[List[int]]:
    """Exact FIPS 203 NTT on a 256-coefficient polynomial of 12-bit wires."""
    f = [list(x) for x in poly]
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, ref.N, 2 * length):
            zeta = ref.ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = comp.mod_mul_const_q(c, f[j + length], zeta)
                f[j + length] = comp.mod_sub_q(c, f[j], t)
                f[j] = comp.mod_add_q(c, f[j], t)
        length //= 2
    return f


def inv_ntt_circuit(c: Circuit, poly: Sequence[Sequence[int]]) -> List[List[int]]:
    """Exact FIPS 203 NTT^{-1} on a 256-coefficient polynomial of 12-bit wires."""
    f = [list(x) for x in poly]
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, ref.N, 2 * length):
            zeta = ref.ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = comp.mod_add_q(c, t, f[j + length])
                diff = comp.mod_sub_q(c, f[j + length], t)
                f[j + length] = comp.mod_mul_const_q(c, diff, zeta)
        length *= 2
    return [comp.mod_mul_const_q(c, x, ref.INV_128_MOD_Q) for x in f]


def multiply_ntts_circuit(
    c: Circuit,
    f_hat: Sequence[Sequence[int]],
    g_hat: Sequence[Sequence[int]],
    *,
    g_is_premul_gamma: bool = False,
) -> List[List[int]]:
    """Exact FIPS 203 MultiplyNTTs on two 256-coeff polynomials of 12-bit wires.

    If g_is_premul_gamma is False, computes (a1 * b1) * gamma_i inside the circuit.
    If g_is_premul_gamma is True, assumes g_hat[2i+1] was already scaled by gamma_i
    (possible when g_hat is public), saving 128 constant multiplications.
    """
    out: List[List[int]] = [[0] * 12 for _ in range(ref.N)]
    for i in range(128):
        a0, a1 = f_hat[2 * i], f_hat[2 * i + 1]
        b0, b1 = g_hat[2 * i], g_hat[2 * i + 1]
        p00 = comp.mod_mul_q(c, a0, b0)
        p11 = comp.mod_mul_q(c, a1, b1)
        if not g_is_premul_gamma:
            p11 = comp.mod_mul_const_q(c, p11, ref.GAMMAS[i])
        out[2 * i] = comp.mod_add_q(c, p00, p11)
        p01 = comp.mod_mul_q(c, a0, b1)
        p10 = comp.mod_mul_q(c, a1, b0)
        out[2 * i + 1] = comp.mod_add_q(c, p01, p10)
    return out


def multiply_ntts_const_circuit(
    c: Circuit, f_hat: Sequence[Sequence[int]], const_g_hat: Sequence[int]
) -> List[List[int]]:
    """Exact MultiplyNTTs when g_hat is a compile-time public constant polynomial."""
    out: List[List[int]] = [[0] * 12 for _ in range(ref.N)]
    for i in range(128):
        a0, a1 = f_hat[2 * i], f_hat[2 * i + 1]
        b0 = const_g_hat[2 * i] % ref.Q
        b1 = const_g_hat[2 * i + 1] % ref.Q
        b1_g = (b1 * ref.GAMMAS[i]) % ref.Q
        out[2 * i] = comp.mod_add_q(
            c, comp.mod_mul_const_q(c, a0, b0), comp.mod_mul_const_q(c, a1, b1_g)
        )
        out[2 * i + 1] = comp.mod_add_q(
            c, comp.mod_mul_const_q(c, a0, b1), comp.mod_mul_const_q(c, a1, b0)
        )
    return out


@dataclasses.dataclass(frozen=True)
class WholeDecapsBreakdown:
    paramset: str
    component_and_counts: Dict[str, int]
    total_and_count: int
    total_and_depth: int
    # Also record the variant where public-key polynomials (A_hat, t_hat) are folded as constants.
    total_and_count_const_ek: int
    modular_mul_ands: int
    modular_mul_depth: int
    ntt_ands: int
    ntt_depth: int
    inv_ntt_ands: int
    inv_ntt_depth: int
    mul_ntts_wire_ands: int
    mul_ntts_wire_depth: int
    mul_ntts_const_avg_ands: int
    circuit: Optional[Circuit] = None


_WHOLE_DECAPS_COMPONENT_CACHE: Dict[str, Tuple[int, int]] = {}


def _measure_whole_decaps_primitives() -> Dict[str, Tuple[int, int]]:
    """Build and measure exact AND count and depth of each modular/poly primitive once."""
    if _WHOLE_DECAPS_COMPONENT_CACHE:
        return _WHOLE_DECAPS_COMPONENT_CACHE

    # 1. Scalar modular operations
    for name, fn in (
        ("mod_add_q", lambda c: comp.mod_add_q(c, c.add_input("a", 12), c.add_input("b", 12))),
        ("mod_sub_q", lambda c: comp.mod_sub_q(c, c.add_input("a", 12), c.add_input("b", 12))),
        ("mod_mul_q", lambda c: comp.mod_mul_q(c, c.add_input("a", 12), c.add_input("b", 12))),
        (
            "mod_add_cbd_2",
            lambda c: comp.mod_add_cbd_q(c, c.add_input("x", 3), c.add_input("r", 12), eta=2),
        ),
        (
            "mod_add_decomp1",
            lambda c: comp.mod_add_decompress1_q(c, c.add_input_bit("m"), c.add_input("r", 12)),
        ),
    ):
        circ = Circuit(name)
        circ.add_output("o", fn(circ))
        st = circ.stats()
        _WHOLE_DECAPS_COMPONENT_CACHE[name] = (st.and_count, st.and_depth)

    # 2. Exact 256-coeff NTT
    c_ntt = Circuit("ntt_256")
    inp = [c_ntt.add_input(f"a_{i}", 12) for i in range(ref.N)]
    out = ntt_circuit(c_ntt, inp)
    c_ntt.add_output("o", [w for p in out for w in p])
    st = c_ntt.stats()
    _WHOLE_DECAPS_COMPONENT_CACHE["ntt"] = (st.and_count, st.and_depth)

    # 3. Exact 256-coeff InvNTT
    c_intt = Circuit("inv_ntt_256")
    inp = [c_intt.add_input(f"a_{i}", 12) for i in range(ref.N)]
    out = inv_ntt_circuit(c_intt, inp)
    c_intt.add_output("o", [w for p in out for w in p])
    st = c_intt.stats()
    _WHOLE_DECAPS_COMPONENT_CACHE["inv_ntt"] = (st.and_count, st.and_depth)

    # 4. Exact 256-coeff MultiplyNTTs (wire x wire, with gamma folded into public operand vs in-circuit)
    c_mn = Circuit("mul_ntts_wire")
    fa = [c_mn.add_input(f"f_{i}", 12) for i in range(ref.N)]
    gb = [c_mn.add_input(f"g_{i}", 12) for i in range(ref.N)]
    out = multiply_ntts_circuit(c_mn, fa, gb, g_is_premul_gamma=False)
    c_mn.add_output("o", [w for p in out for w in p])
    st = c_mn.stats()
    _WHOLE_DECAPS_COMPONENT_CACHE["mul_ntts_wire"] = (st.and_count, st.and_depth)

    # Average MultiplyNTTs when multiplying by a public constant polynomial (SampleNTT-like uniform coeffs)
    # Using deterministic representative uniform polynomial in Z_q.
    sample_g = [(i * 131 + 17) % ref.Q for i in range(ref.N)]
    c_mc = Circuit("mul_ntts_const")
    fc = [c_mc.add_input(f"f_{i}", 12) for i in range(ref.N)]
    out = multiply_ntts_const_circuit(c_mc, fc, sample_g)
    c_mc.add_output("o", [w for p in out for w in p])
    st = c_mc.stats()
    _WHOLE_DECAPS_COMPONENT_CACHE["mul_ntts_const"] = (st.and_count, st.and_depth)

    return _WHOLE_DECAPS_COMPONENT_CACHE


def circuit_whole_decaps(
    paramset: str | ref.MLKEMParams,
    *,
    optimize_prf: bool = True,
    materialize: bool = False,
    ek: Optional[bytes] = None,
    shared_dk: bool = True,
) -> WholeDecapsBreakdown:
    """Compute exact Boolean AND count and depth for full ML-KEM Decaps baseline.

    Measures every polynomial and cryptographic subcircuit directly (exact Barrett
    multiplier mod 3329 = 481 AND, depth 38; exact 256-coeff NTT, InvNTT,
    MultiplyNTTs; exact alpha and beta Boolean parts).

    Models standard FIPS 203 Decaps(dk, c) where dk_pke = s_hat and z are secret,
    c (and thus Decompress(c), u_hat = NTT(u), and interval bounds) is public online,
    and ek_pke = (t_hat, rho) -> A_hat is public. Reports both:
      - total_and_count: static circuit with public-online/key wires (mod_mul_q)
      - total_and_count_const_ek: key-specialized circuit where public A_hat and t_hat
        are folded as compile-time constants (mod_mul_const_q).

    If materialize=True, additionally constructs the full monolithic Circuit object
    (note: several million AND gates, takes ~30-90s in pure Python).
    """
    params = ref.get_params(paramset)
    k = params.k
    prim = _measure_whole_decaps_primitives()

    mod_add_a, mod_add_d = prim["mod_add_q"]
    mod_sub_a, mod_sub_d = prim["mod_sub_q"]
    mod_mul_a, mod_mul_d = prim["mod_mul_q"]
    cbd_add_a, cbd_add_d = prim["mod_add_cbd_2"]
    dec1_add_a, dec1_add_d = prim["mod_add_decomp1"]
    ntt_a, ntt_d = prim["ntt"]
    inv_ntt_a, inv_ntt_d = prim["inv_ntt"]
    mn_wire_a, mn_wire_d = prim["mul_ntts_wire"]
    mn_const_a, mn_const_d = prim["mul_ntts_const"]

    # Reuse exact alpha and beta circuits (live AND counts).
    alpha_c = circuit_alpha(params, optimize=optimize_prf)
    alpha_st = alpha_c.stats(live_only=True)
    beta_c = circuit_beta(params, bound_mode="public_online")
    beta_st = beta_c.stats(live_only=True)

    # Breakdown of K-PKE.Decrypt (given public u_hat = NTT(Decompress(u)) and public v):
    #   s_hat^T * u_hat: k MultiplyNTTs + (k-1)*256 mod_add_q
    #   InvNTT: 1 InvNTT
    #   w = v - inv_ntt(...): 256 mod_sub_q
    #   (m' = Compress_1(w) is already counted inside alpha_st!)
    dec_mul_a = k * mn_wire_a + (k - 1) * ref.N * mod_add_a
    dec_invntt_a = inv_ntt_a
    dec_sub_a = ref.N * mod_sub_a
    dec_depth = mn_wire_d + (k - 1).bit_length() * mod_add_d + inv_ntt_d + mod_sub_d

    # Breakdown of K-PKE.Encrypt linear algebra (given CBD outputs y, e1, e2 and m' from alpha):
    #   y_hat = NTT(y): k NTTs (note y is 3-bit signed -> sign-extended mod q is 0-AND wiring, or 12-bit)
    #   A_hat^T * y_hat: k^2 MultiplyNTTs + k*(k-1)*256 mod_add_q
    #   u' = InvNTT(A_hat^T * y_hat) + e1: k InvNTTs + k*256 mod_add_cbd_q(eta=2)
    #   t_hat^T * y_hat: k MultiplyNTTs + (k-1)*256 mod_add_q
    #   v' = InvNTT(t_hat^T * y_hat) + e2 + Decompress_1(m'):
    #       1 InvNTT + 256 mod_add_cbd_q(eta=2) + 256 mod_add_decompress1_q
    # Note: mapping 3-bit signed y in [-eta1, eta1] to 12-bit Z_q uses 0 extra ANDs for eta=2/3?
    # Wait: let's be exact! {-3..3} -> Z_q = {3326,3327,3328,0,1,2,3}:
    #   -3 (101) -> 1100_1111_1110, -2 (110) -> 1100_1111_1111, -1 (111) -> 1101_0000_0000.
    #   That conversion is exact in 2 ANDs per coeff (or 0 if NTT input takes 3-bit signed; 2*k*256 is negligible: <= 2048 ANDs).
    #   Include 2*k*256 ANDs explicitly for exactness:
    #     sign = x2; is_neg1 = x2 & x1 & x0 (2 ANDs):
    #     b0 = x0 ^ x2; b1 = x1 ^ is_neg1; b2..b7 = x2 ^ is_neg1; b8 = is_neg1; b9 = 0; b10 = x2; b11 = x2.
    y_to_zq_a = k * ref.N * 2
    enc_ntt_a = k * ntt_a
    enc_matvec_wire_a = (k * k + k) * mn_wire_a + (k * (k - 1) + (k - 1)) * ref.N * mod_add_a
    enc_matvec_const_a = (k * k + k) * mn_const_a + (k * (k - 1) + (k - 1)) * ref.N * mod_add_a
    enc_invntt_a = (k + 1) * inv_ntt_a
    enc_add_err_a = (k + 1) * ref.N * cbd_add_a + ref.N * dec1_add_a

    # Critical path depth of K-PKE.Encrypt after alpha finishes CBD:
    #   y_to_zq (2) + NTT + MultiplyNTTs + reduction-tree mod_add + InvNTT + e2 + Decompress_1(m')
    enc_depth = (
        2
        + ntt_d
        + mn_wire_d
        + (k - 1).bit_length() * mod_add_d
        + inv_ntt_d
        + cbd_add_d
        + dec1_add_d
    )

    # Note: in beta, J(z || c) runs in parallel with decrypt+alpha+re-encrypt, while
    # the interval tests + AND tree (depth 12 + ceil(log2((k+1)*256))) follow u', v',
    # and the final select (depth 1) follows max(b_ok, J(z || c)).
    interval_and_tree_depth = 12 + ((k + 1) * ref.N - 1).bit_length()
    j_depth = ((32 + params.ct_bytes) // 136 + 1) * 24
    total_depth = max(dec_depth + alpha_st.and_depth + enc_depth + interval_and_tree_depth, j_depth) + 1

    components_map = {
        "kpke_decrypt_s_dot_u": dec_mul_a,
        "kpke_decrypt_inv_ntt": dec_invntt_a,
        "kpke_decrypt_sub_v": dec_sub_a,
        "alpha_compress1_G_PRF_CBD": alpha_st.and_count,
        "kpke_encrypt_y_to_zq": y_to_zq_a,
        "kpke_encrypt_ntt_y": enc_ntt_a,
        "kpke_encrypt_matvec_dot": enc_matvec_wire_a,
        "kpke_encrypt_inv_ntt_uv": enc_invntt_a,
        "kpke_encrypt_add_errors_mu": enc_add_err_a,
        "beta_intervals_tree_J_select": beta_st.and_count,
    }
    total_wire = sum(components_map.values())
    total_const_ek = total_wire - enc_matvec_wire_a + enc_matvec_const_a

    mat_circuit: Optional[Circuit] = None
    if materialize:
        mat_circuit = materialize_whole_decaps(
            params, ek=ek, optimize_prf=optimize_prf, shared_dk=shared_dk
        )

    return WholeDecapsBreakdown(
        paramset=params.name,
        component_and_counts=components_map,
        total_and_count=total_wire,
        total_and_depth=total_depth,
        total_and_count_const_ek=total_const_ek,
        modular_mul_ands=mod_mul_a,
        modular_mul_depth=mod_mul_d,
        ntt_ands=ntt_a,
        ntt_depth=ntt_d,
        inv_ntt_ands=inv_ntt_a,
        inv_ntt_depth=inv_ntt_d,
        mul_ntts_wire_ands=mn_wire_a,
        mul_ntts_wire_depth=mn_wire_d,
        mul_ntts_const_avg_ands=mn_const_a,
        circuit=mat_circuit,
    )


def _signed3_to_zq12(c: Circuit, x: Sequence[int]) -> List[int]:
    """Convert 3-bit two's-complement x in [-3, 3] to 12-bit x mod 3329 (2 AND gates)."""
    x0, x1, x2 = x[0], x[1], x[2]
    p12 = c.and_gate(x2, x1)
    is_neg1 = c.and_gate(p12, x0)
    b0 = c.xor_gate(x0, x2)
    b1 = c.xor_gate(c.xor_gate(x1, x2), c.xor_gate(p12, is_neg1))
    mid = c.xor_gate(x2, is_neg1)
    return [b0, b1, mid, mid, mid, mid, mid, mid, is_neg1, 0, x2, x2]


def _splice_subcircuit(
    dst: Circuit, src: Circuit, input_wire_map: Sequence[int]
) -> Dict[str, List[int]]:
    """Splice live gates of src into dst, mapping src input wires via input_wire_map."""
    if len(input_wire_map) != len(src._input_wires):
        raise ValueError(
            f"Subcircuit input map mismatch: expected {len(src._input_wires)}, got {len(input_wire_map)}"
        )
    n_src = len(src.ops)
    live = src._live_mask() if src._output_wires else bytearray(b"\x01" * n_src)
    wmap: List[int] = [0] * n_src
    wmap[0] = 0
    wmap[1] = 1
    for sw, dw in zip(src._input_wires, input_wire_map):
        wmap[sw] = dw

    saved_reg = dst._current_region
    ops = src.ops
    in0 = src.in0
    in1 = src.in1
    wreg = src.wire_region
    OP_INPUT = Op.INPUT
    OP_NOT = Op.NOT
    OP_XOR = Op.XOR
    OP_AND = Op.AND
    try:
        for sw in range(2, n_src):
            if not live[sw]:
                continue
            op = ops[sw]
            if op == OP_INPUT:
                continue
            dst._current_region = wreg[sw]
            if op == OP_NOT:
                wmap[sw] = dst.not_gate(wmap[in0[sw]])
            elif op == OP_XOR:
                wmap[sw] = dst.xor_gate(wmap[in0[sw]], wmap[in1[sw]])
            elif op == OP_AND:
                wmap[sw] = dst.and_gate(wmap[in0[sw]], wmap[in1[sw]])
    finally:
        dst._current_region = saved_reg

    return {grp.name: [wmap[ow] for ow in grp.wires] for grp in src.output_groups}


def derive_whole_decaps_inputs(
    paramset: str | ref.MLKEMParams,
    dk: bytes,
    ct: bytes,
    *,
    s_mask_bits: Optional[Sequence[int]] = None,
    z_mask_bits: Optional[Sequence[int]] = None,
    shared_dk: bool = True,
    include_ek_wires: bool = False,
) -> Dict[str, List[int]]:
    """Derive input bit groups for materialize_whole_decaps from (dk, ct)."""
    params = ref.get_params(paramset)
    k = params.k
    if len(dk) != params.dk_bytes or len(ct) != params.ct_bytes:
        raise ValueError("invalid dk or ct length")

    dk_pke = dk[: 384 * k]
    ek_pke = dk[384 * k : 768 * k + 32]
    h = dk[768 * k + 32 : 768 * k + 64]
    z = dk[768 * k + 64 : 768 * k + 96]

    s_hat = [ref.byte_decode(12, dk_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
    s_bits = _poly_to_bits([x for poly in s_hat for x in poly], 12)
    z_bits = ref.bytes_to_bits(z)

    c1 = ct[: params.u_bytes]
    c2 = ct[params.u_bytes : params.ct_bytes]
    u = [
        [
            ref.decompress(params.du, x)
            for x in ref.byte_decode(params.du, c1[32 * params.du * i : 32 * params.du * (i + 1)])
        ]
        for i in range(k)
    ]
    v = [ref.decompress(params.dv, x) for x in ref.byte_decode(params.dv, c2)]
    u_hat = [ref.ntt(poly) for poly in u]
    bounds = derive_bounds_from_ciphertext(params, ct)

    values: Dict[str, List[int]] = {}
    if shared_dk:
        s0 = [0] * len(s_bits) if s_mask_bits is None else [int(b) & 1 for b in s_mask_bits]
        z0 = [0] * 256 if z_mask_bits is None else [int(b) & 1 for b in z_mask_bits]
        if len(s0) != len(s_bits) or len(z0) != 256:
            raise ValueError("invalid secret-key share mask length")
        values["s_0"] = s0
        values["s_1"] = [a ^ b for a, b in zip(s_bits, s0)]
        values["z_0"] = z0
        values["z_1"] = [a ^ b for a, b in zip(z_bits, z0)]
    else:
        values["s"] = s_bits
        values["z"] = z_bits

    if include_ek_wires:
        t_hat = [ref.byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
        rho_ek = ek_pke[384 * k : 384 * k + 32]
        a_hat_t = [[ref.sample_ntt(rho_ek, i, j) for j in range(k)] for i in range(k)]
        values["A_hat_t"] = _poly_to_bits(
            [x for row in a_hat_t for poly in row for x in poly], 12
        )
        values["t_hat"] = _poly_to_bits([x for poly in t_hat for x in poly], 12)
        values["h"] = ref.bytes_to_bits(h)

    values["c"] = ref.bytes_to_bits(ct)
    values["u_hat"] = _poly_to_bits([x for poly in u_hat for x in poly], 12)
    values["v_pub"] = _poly_to_bits(v, 12)
    values["u_L"] = bounds["u_L"]
    values["u_R"] = bounds["u_R"]
    values["u_wrap"] = bounds["u_wrap"]
    values["v_L"] = bounds["v_L"]
    values["v_R"] = bounds["v_R"]
    values["v_wrap"] = bounds["v_wrap"]
    return values


def materialize_whole_decaps(
    paramset: str | ref.MLKEMParams,
    *,
    ek: Optional[bytes] = None,
    optimize_prf: bool = True,
    shared_dk: bool = True,
    clear_shash_per_block: bool = True,
) -> Circuit:
    """Materialize the complete monolithic Boolean circuit for ML-KEM Decaps.

    When ek is provided, the public encapsulation key (A_hat_t, t_hat, and h = H(ek))
    is folded into the netlist as compile-time constants (multiply_ntts_const_circuit
    and constant h bits). When ek is None, A_hat_t, t_hat, and h remain PUBLIC_CONST
    input wires (wire-ek baseline).

    When shared_dk is True (default), secret key inputs s_hat and z are split into
    two-party XOR shares (s_0, s_1) and (z_0, z_1) reconstructed with free XOR gates.
    """
    params = ref.get_params(paramset)
    k = params.k
    n_u = k * ref.N
    n_v = ref.N
    mode_tag = "const_ek" if ek is not None else "wire_ek"
    c = Circuit(f"whole_decaps_{params.name}_{mode_tag}")

    a_hat_t_const: Optional[List[List[List[int]]]] = None
    t_hat_const: Optional[List[List[int]]] = None
    h_const_bits: Optional[List[int]] = None
    if ek is not None:
        if len(ek) != params.ek_bytes:
            raise ValueError(f"ek must be {params.ek_bytes} bytes for {params.name}, got {len(ek)}")
        t_hat_const = [ref.byte_decode(12, ek[384 * i : 384 * (i + 1)]) for i in range(k)]
        rho_ek = ek[384 * k : 384 * k + 32]
        a_hat_t_const = [[ref.sample_ntt(rho_ek, i, j) for j in range(k)] for i in range(k)]
        h_const_bits = ref.bytes_to_bits(ref.hash_H(ek))

    # Secret inputs: shares of dk_pke (s_hat) and rejection seed z.
    if shared_dk:
        s0_flat = c.add_input("s_0", n_u * 12, InputClass.PARTY0)
        s1_flat = c.add_input("s_1", n_u * 12, InputClass.PARTY1)
        z0_bits = c.add_input("z_0", 256, InputClass.PARTY0)
        z1_bits = c.add_input("z_1", 256, InputClass.PARTY1)
        s_flat = [c.xor_gate(a, b) for a, b in zip(s0_flat, s1_flat)]
        z_bits = [c.xor_gate(a, b) for a, b in zip(z0_bits, z1_bits)]
    else:
        s_flat = c.add_input("s", n_u * 12, InputClass.PARTY0)
        z_bits = c.add_input("z", 256, InputClass.PARTY0)

    s_hat = [
        [s_flat[(i * ref.N + j) * 12 : (i * ref.N + j + 1) * 12] for j in range(ref.N)]
        for i in range(k)
    ]

    # Optional wire-ek public-constant inputs when ek is not folded.
    a_hat_t_wires: Optional[List[List[List[List[int]]]]] = None
    t_hat_wires: Optional[List[List[List[int]]]] = None
    h_wire_bits: Optional[List[int]] = None
    if ek is None:
        a_flat = c.add_input("A_hat_t", k * k * ref.N * 12, InputClass.PUBLIC_CONST)
        t_flat = c.add_input("t_hat", n_u * 12, InputClass.PUBLIC_CONST)
        h_wire_bits = c.add_input("h", 256, InputClass.PUBLIC_CONST)
        a_hat_t_wires = [
            [
                [
                    a_flat[((i * k + j) * ref.N + t) * 12 : ((i * k + j) * ref.N + t + 1) * 12]
                    for t in range(ref.N)
                ]
                for j in range(k)
            ]
            for i in range(k)
        ]
        t_hat_wires = [
            [t_flat[(i * ref.N + j) * 12 : (i * ref.N + j + 1) * 12] for j in range(ref.N)]
            for i in range(k)
        ]

    # Public-online ciphertext inputs: raw c bytes, pre-NTT u_hat, decompressed v, and bounds.
    ct_bits = c.add_input("c", params.ct_bytes * 8, InputClass.PUBLIC_ONLINE)
    u_hat_flat = c.add_input("u_hat", n_u * 12, InputClass.PUBLIC_ONLINE)
    v_pub_flat = c.add_input("v_pub", n_v * 12, InputClass.PUBLIC_ONLINE)
    u_L = c.add_input("u_L", n_u * 12, InputClass.PUBLIC_ONLINE)
    u_R = c.add_input("u_R", n_u * 12, InputClass.PUBLIC_ONLINE)
    u_wrap = c.add_input("u_wrap", n_u, InputClass.PUBLIC_ONLINE)
    v_L = c.add_input("v_L", n_v * 12, InputClass.PUBLIC_ONLINE)
    v_R = c.add_input("v_R", n_v * 12, InputClass.PUBLIC_ONLINE)
    v_wrap = c.add_input("v_wrap", n_v, InputClass.PUBLIC_ONLINE)

    u_hat = [
        [u_hat_flat[(i * ref.N + j) * 12 : (i * ref.N + j + 1) * 12] for j in range(ref.N)]
        for i in range(k)
    ]
    v_pub = [v_pub_flat[j * 12 : (j + 1) * 12] for j in range(ref.N)]

    def maybe_clear_shash() -> None:
        if clear_shash_per_block:
            c._shash.clear()

    # 1. K-PKE.Decrypt: w = v - InvNTT(s_hat^T * u_hat), m' = Compress_1(w)
    with c.region("kpke_decrypt_s_dot_u"):
        acc = multiply_ntts_circuit(c, s_hat[0], u_hat[0])
        maybe_clear_shash()
        for i in range(1, k):
            prod = multiply_ntts_circuit(c, s_hat[i], u_hat[i])
            maybe_clear_shash()
            acc = [comp.mod_add_q(c, a, b) for a, b in zip(acc, prod)]
            maybe_clear_shash()

    with c.region("kpke_decrypt_inv_ntt"):
        su = inv_ntt_circuit(c, acc)
        maybe_clear_shash()

    with c.region("kpke_decrypt_sub_v"):
        w = [comp.mod_sub_q(c, v_pub[j], su[j]) for j in range(ref.N)]
        maybe_clear_shash()

    with c.region("alpha.compress1"):
        m_prime = [comp.compress1(c, w[j]) for j in range(ref.N)]
        maybe_clear_shash()

    # 2. (K', r') = G(m' || h), 2k+1 PRFs, CBD.
    # Optimize this compact subcircuit locally so PRF cross-call sharing matches circuit_alpha
    # without cloning the multi-million-gate polynomial netlist.
    sub = Circuit(f"whole_alpha_sub_{params.name}")
    sub_m = sub.add_input("m_prime", 256, InputClass.SECRET)
    sub_inputs: List[int] = list(m_prime)
    if h_const_bits is not None:
        sub_h = [sub.const(b) for b in h_const_bits]
    else:
        assert h_wire_bits is not None
        sub_h = sub.add_input("h", 256, InputClass.PUBLIC_CONST)
        sub_inputs.extend(h_wire_bits)

    with sub.region("alpha.G"):
        g_out = comp.sha3_512(sub, sub_m + sub_h)
        sub_k_prime = g_out[:256]
        sub_r_prime = g_out[256:512]

    nonce = 0
    sub_y_prfs: List[List[int]] = []
    sub_e1_prfs: List[List[int]] = []
    with sub.region("alpha.PRF"):
        for _ in range(k):
            sub_y_prfs.append(comp.prf_circuit(sub, sub_r_prime, nonce, params.eta1))
            nonce += 1
        for _ in range(k):
            sub_e1_prfs.append(comp.prf_circuit(sub, sub_r_prime, nonce, params.eta2))
            nonce += 1
        sub_e2_prf = comp.prf_circuit(sub, sub_r_prime, nonce, params.eta2)

    with sub.region("alpha.CBD"):
        sub_y_flat = [w_id for prf_b in sub_y_prfs for coeff in comp.cbd_poly(sub, prf_b, params.eta1) for w_id in coeff]
        sub_e1_flat = [w_id for prf_b in sub_e1_prfs for coeff in comp.cbd_poly(sub, prf_b, params.eta2) for w_id in coeff]
        sub_e2_flat = [w_id for coeff in comp.cbd_poly(sub, sub_e2_prf, params.eta2) for w_id in coeff]

    sub.add_output("K_prime", sub_k_prime)
    sub.add_output("y", sub_y_flat)
    sub.add_output("e1", sub_e1_flat)
    sub.add_output("e2", sub_e2_flat)
    if optimize_prf:
        sub = optimize_public_const_and_sharing(sub, canonicalize_linear=True)

    spliced = _splice_subcircuit(c, sub, sub_inputs)
    del sub
    maybe_clear_shash()

    k_prime = spliced["K_prime"]
    y_flat = spliced["y"]
    e1_flat = spliced["e1"]
    e2_flat = spliced["e2"]
    y_polys = [
        [y_flat[(i * ref.N + j) * 3 : (i * ref.N + j + 1) * 3] for j in range(ref.N)]
        for i in range(k)
    ]
    e1_polys = [
        [e1_flat[(i * ref.N + j) * 3 : (i * ref.N + j + 1) * 3] for j in range(ref.N)]
        for i in range(k)
    ]
    e2_poly = [e2_flat[j * 3 : (j + 1) * 3] for j in range(ref.N)]

    # 3. K-PKE.Encrypt: y_hat = NTT(y), u' = InvNTT(A^T y_hat) + e1, v' = InvNTT(t^T y_hat) + e2 + mu
    y_zq_polys: List[List[List[int]]] = []
    with c.region("kpke_encrypt_y_to_zq"):
        for poly in y_polys:
            y_zq_polys.append([_signed3_to_zq12(c, coeff) for coeff in poly])
        maybe_clear_shash()

    y_hat: List[List[List[int]]] = []
    with c.region("kpke_encrypt_ntt_y"):
        for poly in y_zq_polys:
            y_hat.append(ntt_circuit(c, poly))
            maybe_clear_shash()

    u_prime: List[List[List[int]]] = []
    for i in range(k):
        with c.region("kpke_encrypt_matvec_dot"):
            if a_hat_t_const is not None:
                row_acc = multiply_ntts_const_circuit(c, y_hat[0], a_hat_t_const[i][0])
            else:
                assert a_hat_t_wires is not None
                row_acc = multiply_ntts_circuit(c, a_hat_t_wires[i][0], y_hat[0])
            maybe_clear_shash()
            for j in range(1, k):
                if a_hat_t_const is not None:
                    prod = multiply_ntts_const_circuit(c, y_hat[j], a_hat_t_const[i][j])
                else:
                    assert a_hat_t_wires is not None
                    prod = multiply_ntts_circuit(c, a_hat_t_wires[i][j], y_hat[j])
                maybe_clear_shash()
                row_acc = [comp.mod_add_q(c, a, b) for a, b in zip(row_acc, prod)]
                maybe_clear_shash()
        with c.region("kpke_encrypt_inv_ntt_uv"):
            inv_row = inv_ntt_circuit(c, row_acc)
            maybe_clear_shash()
        with c.region("kpke_encrypt_add_errors_mu"):
            u_prime.append(
                [comp.mod_add_cbd_q(c, e1_polys[i][t], inv_row[t], eta=params.eta2) for t in range(ref.N)]
            )
            maybe_clear_shash()

    with c.region("kpke_encrypt_matvec_dot"):
        if t_hat_const is not None:
            ty_acc = multiply_ntts_const_circuit(c, y_hat[0], t_hat_const[0])
        else:
            assert t_hat_wires is not None
            ty_acc = multiply_ntts_circuit(c, t_hat_wires[0], y_hat[0])
        maybe_clear_shash()
        for i in range(1, k):
            if t_hat_const is not None:
                prod = multiply_ntts_const_circuit(c, y_hat[i], t_hat_const[i])
            else:
                assert t_hat_wires is not None
                prod = multiply_ntts_circuit(c, t_hat_wires[i], y_hat[i])
            maybe_clear_shash()
            ty_acc = [comp.mod_add_q(c, a, b) for a, b in zip(ty_acc, prod)]
            maybe_clear_shash()

    with c.region("kpke_encrypt_inv_ntt_uv"):
        inv_ty = inv_ntt_circuit(c, ty_acc)
        maybe_clear_shash()

    with c.region("kpke_encrypt_add_errors_mu"):
        v_prime = [
            comp.mod_add_decompress1_q(
                c, m_prime[t], comp.mod_add_cbd_q(c, e2_poly[t], inv_ty[t], eta=params.eta2)
            )
            for t in range(ref.N)
        ]
        maybe_clear_shash()

    # 4. Re-encryption check via cyclic interval tests + AND tree + J(z || c) + select
    test_bits: List[int] = []
    with c.region("beta.tests"):
        for i in range(k):
            for j in range(ref.N):
                idx = i * ref.N + j
                s = 12 * idx
                test_bits.append(
                    comp.cyclic_interval_public_online(
                        c, u_prime[i][j], u_L[s : s + 12], u_R[s : s + 12], u_wrap[idx]
                    )
                )
        for j in range(ref.N):
            s = 12 * j
            test_bits.append(
                comp.cyclic_interval_public_online(
                    c, v_prime[j], v_L[s : s + 12], v_R[s : s + 12], v_wrap[j]
                )
            )
        maybe_clear_shash()

    with c.region("beta.and_tree"):
        b_ok = c.and_tree(test_bits)

    with c.region("beta.J"):
        k_bar = comp.shake256(c, z_bits + ct_bits, out_bytes=32)
        maybe_clear_shash()

    with c.region("beta.select"):
        k_out = comp.select_bits(c, b_ok, k_bar, k_prime)

    c.add_output("K", k_out, output_class=InputClass.SECRET)
    if optimize_prf:
        c.name = f"{c.name}_opt"
    c._shash.clear()
    return c


def _materialize_whole_decaps(
    params: ref.MLKEMParams,
    *,
    optimize_prf: bool = True,
    ek: Optional[bytes] = None,
    shared_dk: bool = True,
) -> Circuit:
    """Backward-compatible wrapper around materialize_whole_decaps."""
    return materialize_whole_decaps(
        params, ek=ek, optimize_prf=optimize_prf, shared_dk=shared_dk
    )
