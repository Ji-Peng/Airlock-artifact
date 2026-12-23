"""Materialize, verify, and export whole-ML-KEM-decapsulation Boolean circuits.

Builds the monolithic Boolean circuit for FIPS 203 ML-KEM decapsulation with the
public encapsulation key ek (A_hat_t, t_hat, and h = H(ek)) folded as compile-time
constants, secret key material (s_hat, z) supplied as two-party XOR shares, and
public-online ciphertext inputs derived from c. Verifies clear-text execution
against mlkem_ref on valid and invalid ciphertexts, and exports Bristol-Fashion
netlists, JSON wire layouts, and gc_e2e_circuit vector files.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import random
import resource
import time
from typing import Any, Dict, List, Sequence

from tools.circuits import circuits as circ
from tools.circuits import mlkem_ref as ref
from tools.circuits.builder import Circuit

ALL_SETS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")


def _pack_lanes(cases: Sequence[Dict[str, List[int]]]) -> Dict[str, List[int]]:
    packed: Dict[str, List[int]] = {}
    for name in cases[0]:
        width = len(cases[0][name])
        masks = [0] * width
        for lane, case in enumerate(cases):
            bit = 1 << lane
            for i, b in enumerate(case[name]):
                if b & 1:
                    masks[i] |= bit
        packed[name] = masks
    return packed


def _unpack_lane(packed: Dict[str, List[int]], lane: int) -> Dict[str, List[int]]:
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


def export_whole_paramset(
    paramset: str,
    out_dir: str,
    *,
    seed: int = 20260401,
    num_valid: int = 3,
    num_invalid: int = 1,
    wire_ek: bool = False,
    export_bristol: bool = True,
) -> Dict[str, Any]:
    """Materialize, verify, and export whole_decaps for one ML-KEM parameter set."""
    p = ref.get_params(paramset)
    k = p.k
    slug = p.name.lower().replace("-", "_")
    rng = random.Random(seed ^ (k * 0x9E3779B9))
    os.makedirs(out_dir, exist_ok=True)

    # 1. Generate deterministic FIPS 203 key pair and test ciphertexts.
    ek, dk = ref.keygen_internal(p, rng.randbytes(32), rng.randbytes(32))
    z = dk[768 * k + 64 : 768 * k + 96]

    test_cases: List[Dict[str, Any]] = []
    for i in range(num_valid):
        k_enc, ct = ref.encaps_internal(p, ek, rng.randbytes(32))
        k_ref = ref.decaps(p, dk, ct)
        if k_ref != k_enc:
            raise RuntimeError(f"{p.name}: reference valid decaps mismatch at case {i}")
        test_cases.append({"kind": "valid", "ct": ct, "k_ref": k_ref, "k_enc": k_enc})

    for i in range(num_invalid):
        k_enc, ct_valid = ref.encaps_internal(p, ek, rng.randbytes(32))
        ct_bad = bytearray(ct_valid)
        ct_bad[(17 + 31 * i) % len(ct_bad)] ^= 0x04
        ct = bytes(ct_bad)
        k_ref = ref.decaps(p, dk, ct)
        k_rej = ref.hash_J(z + ct)
        if k_ref != k_rej or k_ref == k_enc:
            raise RuntimeError(f"{p.name}: invalid ciphertext did not trigger implicit rejection")
        test_cases.append({"kind": "invalid_ct", "ct": ct, "k_ref": k_ref, "k_enc": k_enc})

    # 2. Materialize whole-decapsulation circuit.
    t0 = time.perf_counter()
    c = circ.materialize_whole_decaps(
        p,
        ek=None if wire_ek else ek,
        optimize_prf=True,
        shared_dk=True,
        clear_shash_per_block=True,
    )
    t_build = time.perf_counter() - t0

    # 3. Measure exact live stats and compare against component-cached breakdown.
    t_st0 = time.perf_counter()
    st = c.stats(live_only=True)
    t_stats = time.perf_counter() - t_st0
    cached = circ.circuit_whole_decaps(p, optimize_prf=True, materialize=False)
    cached_ands = cached.total_and_count if wire_ek else cached.total_and_count_const_ek

    # 4. Derive shared-dk + public-online inputs and verify all cases in the clear.
    t_ev0 = time.perf_counter()
    s_bit_len = k * ref.N * 12
    input_cases: List[Dict[str, List[int]]] = []
    for tc in test_cases:
        s0_bits = [rng.getrandbits(1) for _ in range(s_bit_len)]
        z0_bits = [rng.getrandbits(1) for _ in range(256)]
        input_cases.append(
            circ.derive_whole_decaps_inputs(
                p,
                dk,
                tc["ct"],
                s_mask_bits=s0_bits,
                z_mask_bits=z0_bits,
                shared_dk=True,
                include_ek_wires=wire_ek,
            )
        )

    packed_out = c.eval_bitsliced(_pack_lanes(input_cases), len(input_cases))
    t_eval = time.perf_counter() - t_ev0

    mode_tag = "wire_ek" if wire_ek else "const_ek"
    vec_paths: List[str] = []
    for idx, tc in enumerate(test_cases):
        out_case = _unpack_lane(packed_out, idx)
        got_k = ref.bits_to_bytes(out_case["K"])
        if got_k != tc["k_ref"]:
            raise RuntimeError(
                f"{p.name} case {idx} ({tc['kind']}): circuit output K mismatch vs FIPS 203 ref"
            )
        if tc["kind"] == "invalid_ct" and got_k == tc["k_enc"]:
            raise RuntimeError(f"{p.name} case {idx}: invalid ciphertext matched encapsulated key")

        v_path = os.path.join(out_dir, f"whole_decaps_{slug}_{mode_tag}_vec{idx}.txt")
        _write_vector_file(
            v_path,
            f"circuit=whole_decaps_{mode_tag} paramset={p.name} case={idx} kind={tc['kind']}",
            _flatten_inputs(c, input_cases[idx]),
            _flatten_outputs(c, out_case),
        )
        vec_paths.append(v_path)

    # 5. Stream Bristol-Fashion netlist and JSON layout.
    bristol_path: str | None = None
    layout_path: str | None = None
    bristol_bytes = 0
    t_export = 0.0
    if export_bristol:
        t_ex0 = time.perf_counter()
        bristol_path = os.path.join(out_dir, f"whole_decaps_{slug}_{mode_tag}.bristol")
        layout_path = c.write_bristol_and_layout(bristol_path, live_only=True)
        t_export = time.perf_counter() - t_ex0
        bristol_bytes = os.path.getsize(bristol_path)

    rss_mib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0

    # Group region breakdown to match circuit_whole_decaps component buckets.
    reg = dict(st.and_counts_by_region)
    alpha_reg_total = (
        reg.get("alpha.compress1", 0)
        + reg.get("alpha.G", 0)
        + reg.get("alpha.PRF", 0)
        + reg.get("alpha.CBD", 0)
    )
    beta_reg_total = (
        reg.get("beta.tests", 0)
        + reg.get("beta.and_tree", 0)
        + reg.get("beta.J", 0)
        + reg.get("beta.select", 0)
    )

    summary: Dict[str, Any] = {
        "paramset": p.name,
        "mode": mode_tag,
        "and_count": st.and_count,
        "cached_and_count": cached_ands,
        "and_diff": st.and_count - cached_ands,
        "and_diff_pct": 100.0 * (st.and_count - cached_ands) / cached_ands,
        "xor_count": st.xor_count,
        "not_count": st.not_count,
        "num_wires_internal": st.num_wires,
        "and_depth": st.and_depth,
        "cached_and_depth": cached.total_and_depth,
        "num_inputs": st.num_inputs,
        "num_outputs": st.num_outputs,
        "inputs_by_class": dict(st.inputs_by_class),
        "ct_bytes": p.ct_bytes,
        "ct_bits": p.ct_bytes * 8,
        "public_online_bits": st.inputs_by_class.get("public_online", 0),
        "and_counts_by_region": reg,
        "grouped_region_comparison": {
            "kpke_decrypt_s_dot_u": (
                reg.get("kpke_decrypt_s_dot_u", 0),
                cached.component_and_counts["kpke_decrypt_s_dot_u"],
            ),
            "kpke_decrypt_inv_ntt": (
                reg.get("kpke_decrypt_inv_ntt", 0),
                cached.component_and_counts["kpke_decrypt_inv_ntt"],
            ),
            "kpke_decrypt_sub_v": (
                reg.get("kpke_decrypt_sub_v", 0),
                cached.component_and_counts["kpke_decrypt_sub_v"],
            ),
            "alpha_compress1_G_PRF_CBD": (
                alpha_reg_total,
                cached.component_and_counts["alpha_compress1_G_PRF_CBD"],
            ),
            "kpke_encrypt_y_to_zq": (
                reg.get("kpke_encrypt_y_to_zq", 0),
                cached.component_and_counts["kpke_encrypt_y_to_zq"],
            ),
            "kpke_encrypt_ntt_y": (
                reg.get("kpke_encrypt_ntt_y", 0),
                cached.component_and_counts["kpke_encrypt_ntt_y"],
            ),
            "kpke_encrypt_matvec_dot": (
                reg.get("kpke_encrypt_matvec_dot", 0),
                (
                    cached.component_and_counts["kpke_encrypt_matvec_dot"]
                    if wire_ek
                    else cached.component_and_counts["kpke_encrypt_matvec_dot"]
                    - (cached.total_and_count - cached.total_and_count_const_ek)
                ),
            ),
            "kpke_encrypt_inv_ntt_uv": (
                reg.get("kpke_encrypt_inv_ntt_uv", 0),
                cached.component_and_counts["kpke_encrypt_inv_ntt_uv"],
            ),
            "kpke_encrypt_add_errors_mu": (
                reg.get("kpke_encrypt_add_errors_mu", 0),
                cached.component_and_counts["kpke_encrypt_add_errors_mu"],
            ),
            "beta_intervals_tree_J_select": (
                beta_reg_total,
                cached.component_and_counts["beta_intervals_tree_J_select"],
            ),
        },
        "verified_valid": num_valid,
        "verified_invalid": num_invalid,
        "bristol_path": bristol_path,
        "layout_path": layout_path,
        "bristol_bytes": bristol_bytes,
        "vector_paths": vec_paths,
        "build_s": round(t_build, 2),
        "stats_s": round(t_stats, 2),
        "eval_s": round(t_eval, 2),
        "export_s": round(t_export, 2),
        "peak_rss_mib": round(rss_mib, 1),
    }

    del c
    gc.collect()

    print(
        f"[{p.name} ({mode_tag})] "
        f"AND={summary['and_count']:,} (cached={cached_ands:,}, diff={summary['and_diff']:+,} / {summary['and_diff_pct']:+.4f}%), "
        f"depth={summary['and_depth']} (cached={cached.total_and_depth}), "
        f"in={summary['num_inputs']:,} (pub_on={summary['public_online_bits']:,}, c={summary['ct_bits']:,}), "
        f"out={summary['num_outputs']}, "
        f"verified={num_valid}v+{num_invalid}i OK, "
        f"build={t_build:.1f}s eval={t_eval:.1f}s export={t_export:.1f}s, "
        f"rss={rss_mib:.1f}MiB",
        flush=True,
    )
    return summary


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m tools.circuits.whole_export",
        description=(
            "Materialize, verify against FIPS 203, and export whole ML-KEM decapsulation "
            "Boolean circuits (with ek folded as public constants by default)."
        ),
    )
    parser.add_argument(
        "--paramset",
        choices=("512", "768", "1024", "all"),
        default="all",
        help="Parameter set to materialize and export (default: all).",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Output directory for Bristol circuits, JSON layouts, and vector files.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20260401,
        help="Deterministic PRNG seed (default: 20260401).",
    )
    parser.add_argument(
        "--num-valid",
        type=int,
        default=3,
        help="Number of valid ciphertext vectors per parameter set (default: 3).",
    )
    parser.add_argument(
        "--num-invalid",
        type=int,
        default=1,
        help="Number of invalid ciphertext vectors per parameter set (default: 1).",
    )
    parser.add_argument(
        "--wire-ek",
        action="store_true",
        help="Keep ek (A_hat_t, t_hat, h) as PUBLIC_CONST input wires instead of folding constants.",
    )
    parser.add_argument(
        "--no-export-bristol",
        action="store_true",
        help="Skip writing Bristol-Fashion circuit files (verify in clear and write vectors only).",
    )
    parser.add_argument(
        "--summary-json",
        default=None,
        help="Optional path to write a JSON summary of all materialized parameter sets.",
    )
    args = parser.parse_args(argv)

    psets = ALL_SETS if args.paramset == "all" else (ref.get_params(args.paramset).name,)
    summaries: List[Dict[str, Any]] = []
    for name in psets:
        summaries.append(
            export_whole_paramset(
                name,
                args.out_dir,
                seed=args.seed,
                num_valid=args.num_valid,
                num_invalid=args.num_invalid,
                wire_ek=args.wire_ek,
                export_bristol=not args.no_export_bristol,
            )
        )

    if args.summary_json is not None:
        parent = os.path.dirname(os.path.abspath(args.summary_json))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.summary_json, "w", encoding="ascii") as f:
            json.dump(summaries, f, indent=2)
            f.write("\n")
        print(f"Wrote summary JSON to {args.summary_json}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
