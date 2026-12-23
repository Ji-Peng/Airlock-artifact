"""Generate input/expected-output test vectors for v2 garbled circuits.

Builds protocol v2 circuits (alpha_v2, beta_v2) for ML-KEM-512 and ML-KEM-768,
derives inputs from FIPS 203 reference key pairs and ciphertexts with random
additive/XOR masks, evaluates the Python circuits in the clear, verifies
outputs against the FIPS 203 and GF(2^128) references, and writes flat bit
vector files matching the exported Bristol-Fashion wire order.
"""

from __future__ import annotations

import argparse
import os
import random
import time
from typing import Dict, List, Sequence, Tuple

from tools.circuits import circuits as circ
from tools.circuits import components as comp
from tools.circuits import mlkem_ref as ref
from tools.circuits.builder import Circuit

DEFAULT_PARAMSETS = ("ML-KEM-512", "ML-KEM-768")
NUM_CASES = 3


def _poly_to_bits(coeffs: Sequence[int], width: int = 12) -> List[int]:
    out: List[int] = []
    for x in coeffs:
        for i in range(width):
            out.append((x >> i) & 1)
    return out


def _bits_to_poly(bits: Sequence[int], width: int = 12) -> List[int]:
    out: List[int] = []
    for off in range(0, len(bits), width):
        v = 0
        for i in range(width):
            v |= (bits[off + i] & 1) << i
        out.append(v)
    return out


def _int_to_bits(val: int, width: int) -> List[int]:
    return [(val >> i) & 1 for i in range(width)]


def _bits_to_int(bits: Sequence[int]) -> int:
    val = 0
    for i, b in enumerate(bits):
        if b & 1:
            val |= 1 << i
    return val


def _linear_reenc(
    k: int,
    a_hat_t: Sequence[Sequence[Sequence[int]]],
    t_hat: Sequence[Sequence[int]],
    flat_polys: Sequence[int],
) -> Tuple[List[List[int]], List[int]]:
    y_polys = [flat_polys[i * ref.N : (i + 1) * ref.N] for i in range(k)]
    e1_polys = [flat_polys[(k + i) * ref.N : (k + i + 1) * ref.N] for i in range(k)]
    e2_poly = flat_polys[2 * k * ref.N : (2 * k + 1) * ref.N]
    m_poly = flat_polys[(2 * k + 1) * ref.N : (2 * k + 2) * ref.N]

    y_ntt = [ref.ntt(poly) for poly in y_polys]
    u_part = [
        ref.poly_add(ref.inv_ntt(au), e1_i)
        for au, e1_i in zip(ref.mat_vec_mul_ntt(a_hat_t, y_ntt), e1_polys)
    ]
    v_base = ref.poly_add(ref.inv_ntt(ref.vec_dot_ntt(t_hat, y_ntt)), e2_poly)
    v_part = ref.poly_add(v_base, [(1665 * mv) % ref.Q for mv in m_poly])
    return u_part, v_part


def _pack_lanes(cases: Sequence[Dict[str, List[int]]]) -> Dict[str, List[int]]:
    packed: Dict[str, List[int]] = {}
    for name in cases[0]:
        width = len(cases[0][name])
        masks = [0] * width
        for lane, case in enumerate(cases):
            bit = 1 << lane
            vals = case[name]
            for i, b in enumerate(vals):
                if b & 1:
                    masks[i] |= bit
        packed[name] = masks
    return packed


def _unpack_lane(
    packed: Dict[str, List[int]], lane: int
) -> Dict[str, List[int]]:
    return {
        name: [(mask >> lane) & 1 for mask in masks]
        for name, masks in packed.items()
    }


def _flatten_inputs(circuit: Circuit, values: Dict[str, Sequence[int]]) -> List[int]:
    bits: List[int] = []
    for grp in circuit.input_groups:
        grp_bits = values[grp.name]
        if len(grp_bits) != len(grp.wires):
            raise ValueError(
                f"Input group {grp.name!r}: expected {len(grp.wires)} bits, got {len(grp_bits)}"
            )
        bits.extend(int(b) & 1 for b in grp_bits)
    return bits


def _flatten_outputs(circuit: Circuit, values: Dict[str, Sequence[int]]) -> List[int]:
    bits: List[int] = []
    for grp in circuit.output_groups:
        grp_bits = values[grp.name]
        if len(grp_bits) != len(grp.wires):
            raise ValueError(
                f"Output group {grp.name!r}: expected {len(grp.wires)} bits, got {len(grp_bits)}"
            )
        bits.extend(int(b) & 1 for b in grp_bits)
    return bits


def _write_vector_file(
    path: str,
    header: str,
    in_bits: Sequence[int],
    out_bits: Sequence[int],
) -> None:
    in_str = "".join("1" if (b & 1) else "0" for b in in_bits)
    out_str = "".join("1" if (b & 1) else "0" for b in out_bits)
    with open(path, "w", encoding="ascii") as f:
        f.write(f"# {header}\n")
        f.write(f"inputs {len(in_bits)}\n")
        f.write(in_str + "\n")
        f.write(f"outputs {len(out_bits)}\n")
        f.write(out_str + "\n")


def generate_for_paramset(
    paramset: str,
    out_dir: str,
    *,
    bristol_dir: str | None = None,
    seed: int = 20260101,
) -> Dict[str, List[str]]:
    """Build v2 circuits for one parameter set and write 3 vector files each."""
    p = ref.get_params(paramset)
    k = p.k
    n_r = (2 * k + 2) * ref.N
    slug = p.name.lower().replace("-", "_")
    rng = random.Random(seed ^ (k * 0x9E3779B9))

    os.makedirs(out_dir, exist_ok=True)
    if bristol_dir is not None:
        os.makedirs(bristol_dir, exist_ok=True)

    t0 = time.perf_counter()
    c_alpha = circ.circuit_alpha_v2(p, optimize=True)
    c_beta = circ.circuit_beta_v2(p)
    t_build = time.perf_counter() - t0

    if bristol_dir is not None:
        alpha_bristol_path = os.path.join(bristol_dir, f"alpha_v2_{slug}.bristol")
        beta_bristol_path = os.path.join(bristol_dir, f"beta_v2_{slug}.bristol")
        c_alpha.write_bristol_and_layout(alpha_bristol_path)
        c_beta.write_bristol_and_layout(beta_bristol_path)

    # Cases 0 and 1 use valid ciphertexts; case 2 flips a ciphertext bit to
    # exercise the implicit rejection path in beta_v2.
    alpha_cases: List[Dict[str, List[int]]] = []
    case_meta = []
    for idx in range(NUM_CASES):
        is_valid = idx < NUM_CASES - 1
        ek, dk = ref.keygen_internal(p, rng.randbytes(32), rng.randbytes(32))
        k_enc, ct_valid = ref.encaps_internal(p, ek, rng.randbytes(32))
        if is_valid:
            ct = ct_valid
        else:
            ct_bad = bytearray(ct_valid)
            ct_bad[17] ^= 0x04
            ct = bytes(ct_bad)

        dk_pke = dk[: 384 * k]
        ek_pke = dk[384 * k : 768 * k + 32]
        h = dk[768 * k + 32 : 768 * k + 64]
        z = dk[768 * k + 64 : 768 * k + 96]

        k_ref = ref.decaps(p, dk, ct)
        if is_valid:
            if k_ref != k_enc:
                raise RuntimeError(f"{p.name} case {idx}: valid decaps mismatch")
        else:
            k_rej = ref.hash_J(z + ct)
            if k_ref != k_rej or k_ref == k_enc:
                raise RuntimeError(f"{p.name} case {idx}: invalid ct did not trigger rejection")

        w = ref.kpke_decrypt_w(p, dk_pke, ct)
        rho_0 = [rng.randrange(ref.Q) for _ in range(ref.N)]
        rho_1 = [rng.randrange(ref.Q) for _ in range(ref.N)]
        rho = [(a + b) % ref.Q for a, b in zip(rho_0, rho_1)]
        delta = [(wi + ri) % ref.Q for wi, ri in zip(w, rho)]
        w_bounds = circ.derive_m_prime_bounds(delta)

        r_0 = [rng.randrange(ref.Q) for _ in range(n_r)]
        r_1 = [rng.randrange(ref.Q) for _ in range(n_r)]

        alpha_cases.append(
            {
                "w_L": w_bounds["w_L"],
                "w_R": w_bounds["w_R"],
                "w_wrap": w_bounds["w_wrap"],
                "h": ref.bytes_to_bits(h),
                "rho_0": _poly_to_bits(rho_0, 12),
                "rho_1": _poly_to_bits(rho_1, 12),
                "r_0": _poly_to_bits(r_0, 12),
                "r_1": _poly_to_bits(r_1, 12),
            }
        )
        m_prime_ref = ref.kpke_decrypt(p, dk_pke, ct)
        k_prime_ref, _ = ref.hash_G(m_prime_ref + h)
        case_meta.append((is_valid, ek_pke, z, ct, r_0, r_1, k_ref, k_prime_ref))

    ev_alpha_packed = c_alpha.eval_bitsliced(_pack_lanes(alpha_cases), NUM_CASES)
    alpha_paths: List[str] = []
    beta_cases: List[Dict[str, List[int]]] = []
    tag_keys: List[Tuple[int, int]] = []

    for idx in range(NUM_CASES):
        is_valid, ek_pke, z, ct, r_0, r_1, k_ref, k_prime_ref = case_meta[idx]
        alpha_out = _unpack_lane(ev_alpha_packed, idx)
        got_kp = ref.bits_to_bytes(alpha_out["K_prime"])
        if got_kp != k_prime_ref:
            raise RuntimeError(f"{p.name} case {idx}: alpha_v2 K_prime mismatch")
        if not is_valid and got_kp == k_ref:
            raise RuntimeError(f"{p.name} case {idx}: invalid ct collided with K_prime")

        kind = "valid" if is_valid else "invalid_ct"
        a_path = os.path.join(out_dir, f"alpha_v2_{slug}_vec{idx}.txt")
        _write_vector_file(
            a_path,
            f"circuit=alpha_v2 paramset={p.name} case={idx} kind={kind}",
            _flatten_inputs(c_alpha, alpha_cases[idx]),
            _flatten_outputs(c_alpha, alpha_out),
        )
        alpha_paths.append(a_path)

        t_hat = [ref.byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(k)]
        rho_ek = ek_pke[384 * k : 384 * k + 32]
        a_hat_t = [[ref.sample_ntt(rho_ek, i, j) for j in range(k)] for i in range(k)]

        y_hat_flat = _bits_to_poly(alpha_out["y_hat"], width=12)
        delta_p_u, delta_p_v = _linear_reenc(k, a_hat_t, t_hat, y_hat_flat)
        rho_p_u_0, rho_p_v_0 = _linear_reenc(k, a_hat_t, t_hat, r_0)
        rho_p_u_1, rho_p_v_1 = _linear_reenc(k, a_hat_t, t_hat, r_1)

        bounds = circ.derive_bounds_from_ciphertext(
            p, ct, u_masks_pub=delta_p_u, v_masks_pub=delta_p_v
        )

        z_0 = rng.randbytes(32)
        z_1 = bytes(a ^ b for a, b in zip(z, z_0))
        k_r0 = rng.getrandbits(128)
        kp_r0 = rng.getrandbits(128)
        k_r1 = rng.getrandbits(128)
        kp_r1 = rng.getrandbits(128)
        tag_keys.append((k_r0 ^ k_r1, kp_r0 ^ kp_r1))

        rho_p_0_flat = [x for poly in rho_p_u_0 for x in poly] + rho_p_v_0
        rho_p_1_flat = [x for poly in rho_p_u_1 for x in poly] + rho_p_v_1

        beta_cases.append(
            {
                "c": ref.bytes_to_bits(ct),
                "u_L": bounds["u_L"],
                "u_R": bounds["u_R"],
                "u_wrap": bounds["u_wrap"],
                "v_L": bounds["v_L"],
                "v_R": bounds["v_R"],
                "v_wrap": bounds["v_wrap"],
                "z_0": ref.bytes_to_bits(z_0),
                "z_1": ref.bytes_to_bits(z_1),
                "rho_p_0": _poly_to_bits(rho_p_0_flat, 12),
                "rho_p_1": _poly_to_bits(rho_p_1_flat, 12),
                "K_prime": alpha_out["K_prime"],
                "k_R_0": _int_to_bits(k_r0, 128),
                "k_p_R_0": _int_to_bits(kp_r0, 128),
                "k_R_1": _int_to_bits(k_r1, 128),
                "k_p_R_1": _int_to_bits(kp_r1, 128),
            }
        )

    ev_beta_packed = c_beta.eval_bitsliced(_pack_lanes(beta_cases), NUM_CASES)
    beta_paths: List[str] = []

    for idx in range(NUM_CASES):
        is_valid, _ek_pke, _z, _ct, _r0, _r1, k_ref, _kp_ref = case_meta[idx]
        beta_out = _unpack_lane(ev_beta_packed, idx)
        got_k = ref.bits_to_bytes(beta_out["K"])
        if got_k != k_ref:
            raise RuntimeError(f"{p.name} case {idx}: beta_v2 K mismatch")

        k_val, kp_val = tag_keys[idx]
        k1_val = int.from_bytes(got_k[:16], "little")
        k2_val = int.from_bytes(got_k[16:], "little")
        k_sq = comp.gf128_mul_ref(k_val, k_val)
        exp_tau = comp.gf128_mul_ref(k_sq, k1_val) ^ comp.gf128_mul_ref(k_val, k2_val)
        exp_nu = comp.gf128_mul_ref(k_val, kp_val)

        if _bits_to_int(beta_out["tau"]) != exp_tau:
            raise RuntimeError(f"{p.name} case {idx}: beta_v2 tau mismatch")
        if _bits_to_int(beta_out["nu"]) != exp_nu:
            raise RuntimeError(f"{p.name} case {idx}: beta_v2 nu mismatch")

        kind = "valid" if is_valid else "invalid_ct"
        b_path = os.path.join(out_dir, f"beta_v2_{slug}_vec{idx}.txt")
        _write_vector_file(
            b_path,
            f"circuit=beta_v2 paramset={p.name} case={idx} kind={kind}",
            _flatten_inputs(c_beta, beta_cases[idx]),
            _flatten_outputs(c_beta, beta_out),
        )
        beta_paths.append(b_path)

    dt = time.perf_counter() - t0
    print(
        f"e2e_vectors: {p.name} wrote {len(alpha_paths)} alpha_v2 + "
        f"{len(beta_paths)} beta_v2 vectors in {dt:.2f}s (build {t_build:.2f}s)"
    )
    return {"alpha_v2": alpha_paths, "beta_v2": beta_paths}


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m tools.circuits.e2e_vectors",
        description=(
            "Generate end-to-end input/expected-output vector files for "
            "ML-KEM-512 and ML-KEM-768 protocol v2 circuits."
        ),
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Directory to write vector files (and Bristol files if --export-bristol).",
    )
    parser.add_argument(
        "--paramset",
        choices=("512", "768", "all"),
        default="all",
        help="Parameter set(s) to generate (default: all = 512 and 768).",
    )
    parser.add_argument(
        "--export-bristol",
        action="store_true",
        help="Also export Bristol-Fashion circuit files into --bristol-dir (or --out-dir).",
    )
    parser.add_argument(
        "--bristol-dir",
        default=None,
        help="Directory for exported Bristol-Fashion files (implies --export-bristol).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20260101,
        help="Deterministic PRNG seed (default: 20260101).",
    )
    args = parser.parse_args(argv)

    psets = (
        DEFAULT_PARAMSETS
        if args.paramset == "all"
        else (ref.get_params(args.paramset).name,)
    )
    bdir = args.bristol_dir
    if args.export_bristol and bdir is None:
        bdir = args.out_dir

    for name in psets:
        generate_for_paramset(name, args.out_dir, bristol_dir=bdir, seed=args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
