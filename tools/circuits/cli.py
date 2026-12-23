"""Command-line interface for generating and reporting ML-KEM Boolean circuits."""

from __future__ import annotations

import argparse
import json
import os
import random
import time
from typing import Dict, List, Sequence, Tuple

from tools.circuits import checks
from tools.circuits import circuits as circ
from tools.circuits import components as comp
from tools.circuits import mlkem_ref as ref
from tools.circuits.builder import Circuit, InputClass

ALL_SETS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")


def _interval_stats_for_d(d: int) -> Tuple[int, float, int]:
    counts: List[int] = []
    for y in range(1 << d):
        L, R = ref.compress_preimage_interval(d, y)
        c = Circuit()
        x = c.add_input("x", 12, InputClass.PARTY0)
        c.add_output("o", [comp.cyclic_interval_const(c, x, L, R)])
        counts.append(c.stats().and_count)
    return min(counts), sum(counts) / len(counts), max(counts)


def _sample_const_bounds_for_beta(
    params: ref.MLKEMParams, seed: int = 2026
) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]], List[Tuple[int, int]], List[Tuple[int, int]]]:
    """Generate a real ciphertext's preimage bounds and a random-masked shifted bound set."""
    rng = random.Random(seed)
    ek, _ = ref.keygen_internal(params, rng.randbytes(32), rng.randbytes(32))
    _, ct = ref.encaps_internal(params, ek, rng.randbytes(32))
    u_digits, v_digits = ref.decode_ciphertext_digits(params, ct)

    u_ivs: List[Tuple[int, int]] = []
    u_shifted_ivs: List[Tuple[int, int]] = []
    for i in range(params.k):
        for j in range(ref.N):
            L, R = ref.compress_preimage_interval(params.du, u_digits[i][j])
            u_ivs.append((L, R))
            z_ij = rng.randrange(ref.Q)
            u_shifted_ivs.append(((z_ij - R + 1) % ref.Q, (z_ij - L + 1) % ref.Q))

    v_ivs: List[Tuple[int, int]] = []
    v_shifted_ivs: List[Tuple[int, int]] = []
    for j in range(ref.N):
        L, R = ref.compress_preimage_interval(params.dv, v_digits[j])
        v_ivs.append((L, R))
        z_j = rng.randrange(ref.Q)
        v_shifted_ivs.append(((z_j - R + 1) % ref.Q, (z_j - L + 1) % ref.Q))

    return u_ivs, v_ivs, u_shifted_ivs, v_shifted_ivs


def run_report(
    paramsets: Sequence[str] = ALL_SETS,
    *,
    export_dir: str | None = None,
    include_whole_decaps: bool = True,
    noise_wires: bool = False,
) -> None:
    t_total = time.perf_counter()

    variant_label = "noise_wires=True (y masked, e1/e2/m' as cross-circuit wires)" if noise_wires else "default"
    print(f"=== Two-Party ML-KEM Decapsulation Boolean Circuit Summary ({variant_label}) ===\n")

    # 1. PRF bank before/after cross-call sharing
    print("1. PRF Bank Cross-Call Sharing (2k+1 calls sharing secret r')")
    print(
        f"{'Param Set':<12} {'Calls':>5} {'Unshared (live)':>16} {'Raw Shared':>12} "
        f"{'Opt Shared':>12} {'Savings':>10} {'Depth':>6} {'Time':>7}"
    )
    print("-" * 86)
    for name in paramsets:
        p = ref.get_params(name)
        t0 = time.perf_counter()
        ind_live, _ = circ.prf_bank_independent_and_counts(p)
        raw_c = circ.circuit_prf_bank(p, optimize=False)
        raw_live = raw_c.stats(live_only=True).and_count
        opt_c = circ.circuit_prf_bank(p, optimize=True)
        opt_st = opt_c.stats(live_only=True)
        dt = time.perf_counter() - t0
        print(
            f"{name:<12} {2*p.k+1:>5} {ind_live:>16,} {raw_live:>12,} "
            f"{opt_st.and_count:>12,} {ind_live - opt_st.and_count:>10,} "
            f"{opt_st.and_depth:>6} {dt:>6.2f}s"
        )
    print()

    # 2. Alpha and Beta circuits
    print(f"2. Split Decapsulation Circuits (alpha + beta, noise_wires={noise_wires})")
    print(
        f"{'Param Set':<12} {'alpha (unopt)':>14} {'alpha (opt)':>12} {'a-depth':>8} "
        f"{'beta (online)':>14} {'b-depth':>8} {'alpha+beta':>12} {'Time':>7}"
    )
    print("-" * 95)
    alpha_beta_totals = {}
    beta_variant_rows = []
    for name in paramsets:
        p = ref.get_params(name)
        t0 = time.perf_counter()
        a_unopt = circ.circuit_alpha(p, optimize=False, noise_wires=noise_wires)
        a_opt = circ.circuit_alpha(p, optimize=True, noise_wires=noise_wires)
        b_online = circ.circuit_beta(p, bound_mode="public_online", noise_wires=noise_wires)

        # Also measure online-garbled (const bounds) and masked variants for beta.
        u_ivs, v_ivs, u_sh, v_sh = _sample_const_bounds_for_beta(p)
        b_const = circ.circuit_beta(
            p, bound_mode="public_const", const_bounds=(u_ivs, v_ivs), noise_wires=noise_wires
        )
        b_masked_const = circ.circuit_beta(
            p, bound_mode="public_const", const_bounds=(u_sh, v_sh), noise_wires=noise_wires
        )
        b_masked_in = circ.circuit_beta(p, bound_mode="masked_in_circuit", noise_wires=noise_wires)
        dt = time.perf_counter() - t0

        sa_u = a_unopt.stats(live_only=True)
        sa_o = a_opt.stats(live_only=True)
        sb_o = b_online.stats(live_only=True)
        alpha_beta_totals[name] = sa_o.and_count + sb_o.and_count

        print(
            f"{name:<12} {sa_u.and_count:>14,} {sa_o.and_count:>12,} {sa_o.and_depth:>8} "
            f"{sb_o.and_count:>14,} {sb_o.and_depth:>8} {sa_o.and_count + sb_o.and_count:>12,} "
            f"{dt:>6.2f}s"
        )
        beta_variant_rows.append(
            (
                name,
                sb_o.and_count,
                b_const.stats(live_only=True).and_count,
                b_masked_const.stats(live_only=True).and_count,
                b_masked_in.stats(live_only=True).and_count,
            )
        )

        if export_dir is not None:
            os.makedirs(export_dir, exist_ok=True)
            slug = name.lower().replace("-", "_")
            nw_suffix = "_nw" if noise_wires else ""
            with open(os.path.join(export_dir, f"alpha_{slug}{nw_suffix}.bristol"), "w") as f:
                f.write(a_opt.to_bristol())
            with open(os.path.join(export_dir, f"beta_{slug}{nw_suffix}.bristol"), "w") as f:
                f.write(b_online.to_bristol())
    print()

    # 3. Beta interval-test variants
    print(f"3. Beta Circuit Variants (AND counts, live, noise_wires={noise_wires})")
    print(
        f"{'Param Set':<12} {'Public-online':>14} {'Masked (shift)':>15} "
        f"{'Online-const':>13} {'Masked-const':>13} {'In-circ unmask':>15}"
    )
    print("-" * 88)
    for name, online_a, const_a, mconst_a, minc_a in beta_variant_rows:
        print(
            f"{name:<12} {online_a:>14,} {online_a:>15,} "
            f"{const_a:>13,} {mconst_a:>13,} {minc_a:>15,}"
        )
    print()

    # 4. Component counts (interval tests & modular adders/subtractors)
    print("4. Key Component AND Counts")
    print("  Cyclic interval test x in [L, R) mod 3329:")
    print("    - Public-online wire bounds (all d): 24 AND, depth 12")
    for d in (1, 4, 5, 10, 11):
        mn, avg, mx = _interval_stats_for_d(d)
        print(f"    - Constant bounds (Compress_{d:2d}, all {1<<d:4d} preimages): min={mn:2d}, avg={avg:5.2f}, max={mx:2d} AND")
    print("  Small-operand modular adders (x + r) mod 3329 (r in [0, 3328]):")
    print("    - 1-bit m' in {0, 1}            : 14 AND")
    print("    - Decompress_1(m') = 1665 * m'  : 16 AND")
    print("    - CBD signed x in [-2, 2]       : 17 AND")
    print("    - CBD signed x in [-3, 3]       : 18 AND")
    print("  Small-operand modular subtractors (x - e [- 1665*m']) mod 3329 (x in [0, 3328]):")
    print("    - CBD signed e in [-2, 2]       : 17 AND, depth 14")
    print("    - CBD signed e in [-3, 3]       : 18 AND, depth 16")
    print("    - Fused e in [-2, 2] + 1665*m'  : 22 AND, depth 18")
    print("    - Fused e in [-3, 3] + 1665*m'  : 24 AND, depth 19")
    print("  Compress_1(w)                     : 11 AND")
    print("  CBD_2 / CBD_3 per coefficient     :  4 AND")
    print("  Keccak-f[1600]                    : 38,400 AND, depth 24")
    print()

    # 5. Whole-Decaps baseline
    if include_whole_decaps:
        print("5. Full Boolean Decaps Baseline vs Split (alpha + beta)")
        print(
            f"{'Param Set':<12} {'Whole (wire ek)':>16} {'Whole (const ek)':>17} "
            f"{'Depth':>7} {'alpha+beta':>12} {'Speedup':>9}"
        )
        print("-" * 79)
        for name in paramsets:
            wd = circ.circuit_whole_decaps(name, optimize_prf=True, materialize=False)
            ab = alpha_beta_totals[name]
            print(
                f"{name:<12} {wd.total_and_count:>16,} {wd.total_and_count_const_ek:>17,} "
                f"{wd.total_and_depth:>7} {ab:>12,} {wd.total_and_count / ab:>8.2f}x"
            )
        print(
            f"\n  Whole-Decaps modular arithmetic primitives (exact Barrett mod 3329):\n"
            f"    mod_mul_q = {wd.modular_mul_ands} AND (depth {wd.modular_mul_depth}), "
            f"NTT = {wd.ntt_ands:,} AND (depth {wd.ntt_depth}), "
            f"InvNTT = {wd.inv_ntt_ands:,} AND (depth {wd.inv_ntt_depth}), "
            f"MultiplyNTTs(wire) = {wd.mul_ntts_wire_ands:,} AND (depth {wd.mul_ntts_wire_depth}), "
            f"MultiplyNTTs(const avg) = {wd.mul_ntts_const_avg_ands:,} AND"
        )
    print(f"\nTotal CLI elapsed: {time.perf_counter() - t_total:.2f}s")


def run_v2_report(
    paramsets: Sequence[str] = ALL_SETS,
    *,
    json_path: str | None = None,
    export_dir: str | None = None,
    run_check: bool = False,
) -> bool:
    """Build protocol v2 alpha/beta circuits, report region & wire counts, and optionally export JSON."""
    t_total = time.perf_counter()
    summaries: List[circ.V2CircuitSummary] = []
    overrides: Dict[str, Dict[str, int]] = {}
    check_reports: List[checks.CircuitCheckReport] = []
    all_ok = True

    print("=== Two-Party ML-KEM Protocol v2 Circuits (alpha_v2 + beta_v2) ===\n")
    print("1. Live AND Gates by Region")
    print(
        f"{'Param Set':<12} {'offline_add':>12} {'alpha_online':>13} {'beta.J':>10} "
        f"{'beta_tail':>10} {'total':>10} {'a-dep':>6} {'b-dep':>6} {'Time':>7}"
    )
    print("-" * 96)

    for name in paramsets:
        p = ref.get_params(name)
        t0 = time.perf_counter()
        a_c = circ.circuit_alpha_v2(p, optimize=True)
        b_c = circ.circuit_beta_v2(p)
        s = circ.summarize_v2(p, alpha=a_c, beta=b_c)
        dt = time.perf_counter() - t0
        summaries.append(s)
        overrides[name] = s.costmodel_overrides()

        tot = s.offline_share_add + s.alpha_online + s.beta_J + s.beta_tail
        print(
            f"{name:<12} {s.offline_share_add:>12,} {s.alpha_online:>13,} {s.beta_J:>10,} "
            f"{s.beta_tail:>10,} {tot:>10,} {s.alpha_depth:>6} {s.beta_depth:>6} {dt:>6.2f}s"
        )

        if export_dir is not None:
            os.makedirs(export_dir, exist_ok=True)
            slug = name.lower().replace("-", "_")
            a_c.write_bristol_and_layout(os.path.join(export_dir, f"alpha_v2_{slug}.bristol"))
            b_c.write_bristol_and_layout(os.path.join(export_dir, f"beta_v2_{slug}.bristol"))

        if run_check:
            rep_a = checks.check_alpha_v2(a_c)
            rep_b = checks.check_beta_v2(b_c)
            if not (rep_a.passed and rep_b.passed):
                all_ok = False
            check_reports.extend((rep_a, rep_b))

    print()
    print("2. Detailed Per-Region Live AND Breakdown")
    print(
        f"{'Param Set':<12} {'w_test':>7} {'G':>7} {'PRF':>8} {'CBD':>6} {'mask':>7} "
        f"{'tests':>7} {'tree':>5} {'sel':>4} {'tag':>6} {'off_a':>7} {'off_b':>7}"
    )
    print("-" * 96)
    for s in summaries:
        ar = s.alpha_regions
        br = s.beta_regions
        print(
            f"{s.paramset:<12} {ar.get('alpha.w_test', 0):>7,} {ar.get('alpha.G', 0):>7,} "
            f"{ar.get('alpha.PRF', 0):>8,} {ar.get('alpha.CBD', 0):>6,} {ar.get('alpha.mask_add', 0):>7,} "
            f"{br.get('beta.tests', 0):>7,} {br.get('beta.and_tree', 0):>5,} "
            f"{br.get('beta.select', 0):>4,} {br.get('beta.tag', 0):>6,} "
            f"{s.offline_share_add_alpha:>7,} {s.offline_share_add_beta:>7,}"
        )
    print("  (GF(2^128) Karatsuba mul = 2,187 AND, depth 1; beta.tag = 3 muls = 6,561 AND)")
    print()

    print("3. Interface Wire Bit Counts")
    print(
        f"{'Param Set':<12} {'pub_on(a)':>10} {'pub_on(b)':>10} {'pub_on(tot)':>12} "
        f"{'CROSS':>7} {'PUB_OUT':>9}"
    )
    print("-" * 66)
    for s in summaries:
        print(
            f"{s.paramset:<12} {s.public_online_bits_alpha:>10,} {s.public_online_bits_beta:>10,} "
            f"{s.public_online_bits:>12,} {s.cross_bits:>7,} {s.public_output_bits:>9,}"
        )

    if check_reports:
        print()
        print("4. Structural & PUBLIC_OUTPUT Obligation Checks")
        for rep in check_reports:
            print(rep.format_summary())

    if json_path is not None:
        parent = os.path.dirname(os.path.abspath(json_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(json_path, "w") as f:
            json.dump(overrides, f, indent=2)
            f.write("\n")
        print(f"\nWrote costmodel --counts overrides to {json_path}")

    print(f"\nTotal CLI elapsed: {time.perf_counter() - t_total:.2f}s")
    return all_ok


def run_checks(
    paramsets: Sequence[str] = ALL_SETS,
    *,
    variants: Sequence[bool] = (False, True),
    v2: bool = False,
) -> bool:
    """Run structural checks on alpha and beta across parameter sets and variants."""
    all_ok = True
    if v2:
        print("=== Structural & Obligation Checks: v2 ===")
        for name in paramsets:
            p = ref.get_params(name)
            a_c = circ.circuit_alpha_v2(p, optimize=True)
            b_c = circ.circuit_beta_v2(p)
            rep_a = checks.check_alpha_v2(a_c)
            rep_b = checks.check_beta_v2(b_c)
            print(rep_a.format_summary())
            print(rep_b.format_summary())
            if not (rep_a.passed and rep_b.passed):
                all_ok = False
        print()
        return all_ok

    for nw in variants:
        label = "noise_wires=True" if nw else "default (noise_wires=False)"
        print(f"=== Structural Checks: {label} ===")
        for name in paramsets:
            p = ref.get_params(name)
            a_c = circ.circuit_alpha(p, optimize=True, noise_wires=nw)
            b_c = circ.circuit_beta(p, bound_mode="public_online", noise_wires=nw)
            rep_a = checks.check_alpha(a_c, noise_wires=nw)
            rep_b = checks.check_beta(b_c, noise_wires=nw)
            print(rep_a.format_summary())
            print(rep_b.format_summary())
            if not (rep_a.passed and rep_b.passed):
                all_ok = False
        print()
    return all_ok


def run_online_export(
    paramsets: Sequence[str] = ALL_SETS,
    *,
    export_dir: str,
) -> None:
    """Export decapsulation, server requester, binding and KeyGen circuits with layouts."""
    os.makedirs(export_dir, exist_ok=True)
    t_total = time.perf_counter()
    for name in paramsets:
        p = ref.get_params(name)
        slug = name.lower().replace("-", "_")
        t0 = time.perf_counter()
        c_alpha = circ.circuit_alpha_online(p, optimize=True)
        c_bj = circ.circuit_beta_j(p)
        c_bt = circ.circuit_beta_tail(p)
        c_server = circ.circuit_beta_tail(p, server_requester=True)
        c_server.write_bristol_and_layout(os.path.join(export_dir, f"beta_tail_server_{slug}.bristol"))
        c_bind = circ.circuit_binding(p)
        c_kg = circ.circuit_keygen(p)
        c_kg.write_bristol_and_layout(os.path.join(export_dir, f"keygen_{slug}.bristol"))
        c_bind.write_bristol_and_layout(os.path.join(export_dir, f"binding_{slug}.bristol"))
        c_alpha.write_bristol_and_layout(os.path.join(export_dir, f"alpha_online_{slug}.bristol"))
        c_bj.write_bristol_and_layout(os.path.join(export_dir, f"beta_j_{slug}.bristol"))
        c_bt.write_bristol_and_layout(os.path.join(export_dir, f"beta_tail_{slug}.bristol"))
        sa = c_alpha.stats(live_only=True)
        sbj = c_bj.stats(live_only=True)
        sbt = c_bt.stats(live_only=True)
        sbind = c_bind.stats(live_only=True)
        dt = time.perf_counter() - t0
        print(
            f"{name}: alpha_online={sa.and_count:,} ANDs, "
            f"beta_j={sbj.and_count:,} ANDs, beta_tail={sbt.and_count:,} ANDs, "
            f"binding={sbind.and_count:,} ANDs "
            f"({dt:.2f}s)"
        )
    print(f"Exported online circuits and layouts to {export_dir} in {time.perf_counter() - t_total:.2f}s")


def main(argv: List[str] | None = None) -> int:
    import sys

    args_list = list(sys.argv[1:] if argv is None else argv)

    if args_list and args_list[0] == "whole":
        from tools.circuits import whole_export

        return whole_export.main(args_list[1:])

    if args_list and args_list[0] == "online":
        on_parser = argparse.ArgumentParser(
            prog="python3 -m tools.circuits online",
            description="Export online-phase Bristol circuits and JSON layouts (alpha_online, beta_j, beta_tail).",
        )
        on_parser.add_argument(
            "--paramset",
            choices=("512", "768", "1024", "all"),
            default="all",
            help="Parameter set to export (default: all).",
        )
        on_parser.add_argument(
            "--export-dir",
            metavar="DIR",
            required=True,
            help="Directory to write Bristol and .layout.json files.",
        )
        on_args = on_parser.parse_args(args_list[1:])
        psets = ALL_SETS if on_args.paramset == "all" else (ref.get_params(on_args.paramset).name,)
        run_online_export(psets, export_dir=on_args.export_dir)
        return 0

    if args_list and args_list[0] == "v2":
        v2_parser = argparse.ArgumentParser(
            prog="python3 -m tools.circuits v2",
            description="Build protocol v2 circuits, report region/wire counts, and export costmodel --counts JSON.",
        )
        v2_parser.add_argument(
            "--paramset",
            choices=("512", "768", "1024", "all"),
            default="all",
            help="Parameter set to analyze (default: all).",
        )
        v2_parser.add_argument(
            "--json",
            metavar="PATH",
            default=None,
            help="Write region AND counts in tools/costmodel/costmodel.py --counts format.",
        )
        v2_parser.add_argument(
            "--export-bristol",
            metavar="DIR",
            default=None,
            help="Optional directory to write Bristol-Fashion files for alpha_v2 and beta_v2.",
        )
        v2_parser.add_argument(
            "--check",
            action="store_true",
            help="Also run mechanical structural and PUBLIC_OUTPUT obligation checks.",
        )
        v2_args = v2_parser.parse_args(args_list[1:])
        psets = ALL_SETS if v2_args.paramset == "all" else (ref.get_params(v2_args.paramset).name,)
        ok = run_v2_report(
            psets,
            json_path=v2_args.json,
            export_dir=v2_args.export_bristol,
            run_check=v2_args.check,
        )
        return 0 if ok else 1

    if args_list and args_list[0] == "check":
        check_parser = argparse.ArgumentParser(
            prog="python3 -m tools.circuits check",
            description="Run mechanical structural checks on alpha and beta circuits.",
        )
        check_parser.add_argument(
            "--paramset",
            choices=("512", "768", "1024", "all"),
            default="all",
            help="Parameter set to check (default: all).",
        )
        mode_grp = check_parser.add_mutually_exclusive_group()
        mode_grp.add_argument(
            "--noise-wires",
            action="store_true",
            help="Check only the revised noise_wires=True variant.",
        )
        mode_grp.add_argument(
            "--default-only",
            action="store_true",
            help="Check only the default (noise_wires=False) variant.",
        )
        mode_grp.add_argument(
            "--v2",
            action="store_true",
            help="Check the protocol v2 circuits (alpha_v2 and beta_v2).",
        )
        cargs = check_parser.parse_args(args_list[1:])
        psets = ALL_SETS if cargs.paramset == "all" else (ref.get_params(cargs.paramset).name,)
        if cargs.v2:
            return 0 if run_checks(psets, v2=True) else 1
        if cargs.noise_wires:
            variants: Tuple[bool, ...] = (True,)
        elif cargs.default_only:
            variants = (False,)
        else:
            variants = (False, True)
        return 0 if run_checks(psets, variants=variants) else 1

    parser = argparse.ArgumentParser(
        prog="python3 -m tools.circuits",
        description=(
            "Generate and benchmark Boolean circuits for two-party ML-KEM decapsulation. "
            "Use subcommand 'check' to run mechanical structural checks."
        ),
    )
    parser.add_argument(
        "--paramset",
        choices=("512", "768", "1024", "all"),
        default="all",
        help="Parameter set to analyze (default: all).",
    )
    parser.add_argument(
        "--export-bristol",
        metavar="DIR",
        default=None,
        help="Optional directory to write Bristol-Fashion files for alpha and beta.",
    )
    parser.add_argument(
        "--no-whole-decaps",
        action="store_true",
        help="Skip the whole-decaps baseline computation.",
    )
    parser.add_argument(
        "--noise-wires",
        action="store_true",
        help="Build the revised circuit variant (y masked mod q in alpha; e1, e2, m' passed as wires into beta).",
    )
    args = parser.parse_args(args_list)
    psets = ALL_SETS if args.paramset == "all" else (ref.get_params(args.paramset).name,)
    run_report(
        psets,
        export_dir=args.export_bristol,
        include_whole_decaps=not args.no_whole_decaps,
        noise_wires=args.noise_wires,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
