#!/usr/bin/env python3
"""Extract per-AND-layer B3 online schedules from tools/circuits.

Generates round-by-round schedule CSV files for maliciously secure GF(2)
authenticated Beaver secret-sharing evaluation (TinyOT/BDOZ-style MACs) of:
  (a) whole_decaps with ek folded as compile-time constants (whole_export.py),
  (b) Airlock's own split (alpha_online, beta_j, beta_tail) with linear lattice
      steps performed locally and only AND layers interactive.

Online communication model:
  - Input c is public (0 input rounds).
  - Each AND layer exchanges 2 bits per AND gate (opened d, e) per party in
    one simultaneous bidirectional round, packed into whole bytes.
  - In the split protocol, opening delta (256 * 12 bits) precedes alpha_online
    and opening y_hat ((2k + 2) * 256 * 12 bits) precedes beta_tail's interval
    tests; both overlap with concurrent beta_j layers.
  - All opening MAC checks are batched into one 16-byte hash exchange at the
    end (1 round), followed by one output-opening round.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
import gc
import json
import os
from pathlib import Path
import random
import statistics
import sys
import time
from typing import Any, Dict, List, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.circuits import circuits as circ
from tools.circuits import mlkem_ref as ref
from tools.circuits.builder import Circuit, InputClass, Op


def _analyze_circuit_layers(c: Circuit) -> Dict[str, Any]:
    """Return exact live per-layer AND counts, XOR/NOT counts, and pub sensitivity."""
    n_wires = len(c.ops)
    live = c._live_mask() if c._output_wires else bytearray([1] * n_wires)
    ops = c.ops
    in0 = c.in0
    in1 = c.in1
    ad = c.and_depth
    wcls = c.wire_class
    wreg = c.wire_region

    # Sensitivity check: fold AND(PUBLIC_ONLINE, *) as local (depth +0).
    is_pub = bytearray(n_wires)
    is_pub[0] = 1
    is_pub[1] = 1
    pub_depth = [0] * n_wires
    for w in range(2, n_wires):
        op = ops[w]
        if op == Op.INPUT:
            is_pub[w] = 1 if wcls[w] <= InputClass.PUBLIC_ONLINE else 0
            pub_depth[w] = 0
        elif op == Op.NOT:
            is_pub[w] = is_pub[in0[w]]
            pub_depth[w] = pub_depth[in0[w]]
        elif op == Op.XOR:
            is_pub[w] = is_pub[in0[w]] & is_pub[in1[w]]
            da = pub_depth[in0[w]]
            db = pub_depth[in1[w]]
            pub_depth[w] = da if da >= db else db
        elif op == Op.AND:
            p0 = is_pub[in0[w]]
            p1 = is_pub[in1[w]]
            da = pub_depth[in0[w]]
            db = pub_depth[in1[w]]
            dm = da if da >= db else db
            if p0 and p1:
                is_pub[w] = 1
                pub_depth[w] = dm
            elif p0 or p1:
                is_pub[w] = 0
                pub_depth[w] = dm
            else:
                is_pub[w] = 0
                pub_depth[w] = dm + 1

    layers_std: Counter[int] = Counter()
    layers_pub: Counter[int] = Counter()
    reg_ands: Counter[str] = Counter()
    xor_count = 0
    not_count = 0
    for w in range(2, n_wires):
        if not live[w]:
            continue
        op = ops[w]
        if op == Op.AND and wcls[w] > InputClass.PUBLIC_CONST:
            layers_std[ad[w]] += 1
            reg_ands[wreg[w] or "default"] += 1
            if not (is_pub[in0[w]] or is_pub[in1[w]]):
                layers_pub[pub_depth[w]] += 1
        elif op == Op.XOR:
            xor_count += 1
        elif op == Op.NOT:
            not_count += 1

    max_d = max(layers_std) if layers_std else 0
    layer_list = [layers_std.get(d, 0) for d in range(1, max_d + 1)]
    return {
        "and_layers": max_d,
        "total_ands": sum(layer_list),
        "layer_ands": layer_list,
        "pub_folded_layers": max(layers_pub) if layers_pub else 0,
        "pub_folded_ands": sum(layers_pub.values()),
        "xor_count": xor_count,
        "not_count": not_count,
        "and_counts_by_region": dict(reg_ands),
    }


def _summarize_distribution(layer_ands: Sequence[int]) -> Dict[str, Any]:
    if not layer_ands:
        return {}
    s = sorted(layer_ands)
    n = len(s)

    def pct(p: int) -> int:
        idx = (n * p) // 100
        if idx >= n:
            idx = n - 1
        return s[idx]

    return {
        "layers": n,
        "nonzero_layers": sum(1 for x in layer_ands if x > 0),
        "total_ands": sum(layer_ands),
        "min": s[0],
        "p25": pct(25),
        "median": int(round(statistics.median(s))),
        "mean": round(sum(s) / n, 2),
        "p75": pct(75),
        "p90": pct(90),
        "p95": pct(95),
        "p99": pct(99),
        "max": s[-1],
    }


def _write_schedule_csv(
    path: Path,
    meta: Dict[str, Any],
    rows: Sequence[Tuple[int, str, int, int, int]],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="ascii", newline="\n") as f:
        f.write("# B3 authenticated GF(2) Beaver online schedule\n")
        for k, v in meta.items():
            f.write(f"# {k}: {v}\n")
        f.write("round,flight,ands,bytes_per_party,compute_ns\n")
        w = csv.writer(f, lineterminator="\n")
        for r in rows:
            w.writerow(r)


def build_whole_schedule(
    paramset: str,
    ns_per_and: float,
    out_dir: Path,
    seed: int = 20260401,
) -> Dict[str, Any]:
    """Materialize whole_decaps (const_ek) and write its B3 schedule CSV."""
    p = ref.get_params(paramset)
    rng = random.Random(seed ^ (p.k * 0x9E3779B9))
    ek, _dk = ref.keygen_internal(p, rng.randbytes(32), rng.randbytes(32))

    t0 = time.perf_counter()
    c = circ.materialize_whole_decaps(
        p,
        ek=ek,
        optimize_prf=True,
        shared_dk=True,
        clear_shash_per_block=True,
    )
    t_build = time.perf_counter() - t0
    info = _analyze_circuit_layers(c)
    del c
    gc.collect()

    rows: List[Tuple[int, str, int, int, int]] = []
    total_bytes = 0
    total_compute_ns = 0
    for idx, n_and in enumerate(info["layer_ands"], start=1):
        b = (2 * n_and + 7) // 8
        cns = int(round(n_and * ns_per_and))
        rows.append((idx, "and_layers", n_and, b, cns))
        total_bytes += b
        total_compute_ns += cns

    # Batched MAC check (16-byte hash each way) + output opening (256-bit K).
    r_mac = len(rows) + 1
    rows.append((r_mac, "mac_check", 0, 16, 0))
    total_bytes += 16
    r_out = len(rows) + 1
    rows.append((r_out, "output_open", 0, 32, 0))
    total_bytes += 32

    sched_path = out_dir / f"b3_whole_{paramset}.sched.csv"
    meta = {
        "name": f"b3_whole_{paramset}",
        "paramset": paramset,
        "mode": "whole_const_ek",
        "and_layers": info["and_layers"],
        "total_rounds": len(rows),
        "total_ands": info["total_ands"],
        "total_xors": info["xor_count"],
        "bytes_per_party": total_bytes,
        "total_s2s_bytes": 2 * total_bytes,
        "ns_per_and": f"{ns_per_and:.3f}",
        "local_compute_ms": f"{total_compute_ns / 1e6:.3f}",
    }
    _write_schedule_csv(sched_path, meta, rows)

    dist = _summarize_distribution(info["layer_ands"])
    print(
        f"[whole {paramset}] build={t_build:.1f}s layers={info['and_layers']} "
        f"rounds={len(rows)} ANDs={info['total_ands']:,} "
        f"(pub_folded={info['pub_folded_ands']:,} / {info['pub_folded_layers']}L) "
        f"bytes/party={total_bytes:,} compute={total_compute_ns/1e6:.3f} ms",
        flush=True,
    )
    return {
        "paramset": int(paramset),
        "mode": "whole",
        "schedule_file": sched_path.name,
        "and_layers": info["and_layers"],
        "total_rounds": len(rows),
        "total_ands": info["total_ands"],
        "total_xors": info["xor_count"],
        "total_nots": info["not_count"],
        "pub_folded_layers": info["pub_folded_layers"],
        "pub_folded_ands": info["pub_folded_ands"],
        "bytes_per_party": total_bytes,
        "total_s2s_bytes": 2 * total_bytes,
        "ns_per_and": ns_per_and,
        "local_compute_ms": round(total_compute_ns / 1e6, 3),
        "layer_distribution": dist,
        "and_counts_by_region": info["and_counts_by_region"],
    }


def _schedule_beta_tail_asap(
    c_bt: Circuit,
    round_bounds_ready: int,
    round_kprime_ready: int,
    round_kbar_ready: int,
) -> Tuple[Counter[int], Dict[str, Counter[int]]]:
    """Compute exact ASAP interactive round for every live AND gate in beta_tail."""
    n_wires = len(c_bt.ops)
    live = c_bt._live_mask()
    ready = [0] * n_wires

    group_ready: Dict[str, int] = {
        "u_L": round_bounds_ready,
        "u_R": round_bounds_ready,
        "u_wrap": round_bounds_ready,
        "v_L": round_bounds_ready,
        "v_R": round_bounds_ready,
        "v_wrap": round_bounds_ready,
        "rho_p": 0,
        "K_bar": round_kbar_ready,
        "K_prime": round_kprime_ready,
        "k_R_0": 0,
        "k_p_R_0": 0,
        "k_R_1": 0,
        "k_p_R_1": 0,
    }
    for grp in c_bt.input_groups:
        r0 = group_ready[grp.name]
        for w in grp.wires:
            ready[w] = r0

    ops = c_bt.ops
    in0 = c_bt.in0
    in1 = c_bt.in1
    wcls = c_bt.wire_class
    wreg = c_bt.wire_region
    by_round: Counter[int] = Counter()
    by_reg: Dict[str, Counter[int]] = {}

    for w in range(2, n_wires):
        op = ops[w]
        if op == Op.INPUT:
            continue
        elif op == Op.NOT:
            ready[w] = ready[in0[w]]
        elif op == Op.XOR:
            da = ready[in0[w]]
            db = ready[in1[w]]
            ready[w] = da if da >= db else db
        elif op == Op.AND:
            da = ready[in0[w]]
            db = ready[in1[w]]
            dm = da if da >= db else db
            if wcls[w] <= InputClass.PUBLIC_CONST:
                ready[w] = dm
            else:
                r_gate = dm + 1
                ready[w] = r_gate
                if live[w]:
                    by_round[r_gate] += 1
                    reg = wreg[w] or "default"
                    by_reg.setdefault(reg, Counter())[r_gate] += 1

    return by_round, by_reg


def build_split_schedule(
    paramset: str,
    ns_per_and: float,
    out_dir: Path,
) -> Dict[str, Any]:
    """Build B3 schedule for Airlock's split (alpha_online, beta_j, beta_tail)."""
    p = ref.get_params(paramset)
    k = p.k

    c_alpha = circ.circuit_alpha_online(p, optimize=True)
    c_bj = circ.circuit_beta_j(p)
    c_bt = circ.circuit_beta_tail(p)

    ia = _analyze_circuit_layers(c_alpha)
    ibj = _analyze_circuit_layers(c_bj)
    ibt = _analyze_circuit_layers(c_bt)

    # Exact data-dependency timing of the concurrent split:
    # - Round 1: open delta (256 * 12 bits) + beta_j layer 1 + beta_tail pre-work (nu)
    # - Rounds 2 .. 1 + D_alpha: alpha_online layers 1..D_alpha + beta_j layers
    # - Round 2 + D_alpha: open y_hat ((2k+2)*256*12 bits) + beta_j layer
    # - beta_tail ASAP given bounds ready at 2 + D_alpha, K_prime at 1 + 36,
    #   and K_bar at D_bj.
    d_alpha = ia["and_layers"]
    d_bj = ibj["and_layers"]
    round_delta_open = 1
    round_alpha_start = 2
    round_alpha_end = 1 + d_alpha
    round_yhat_open = round_alpha_end + 1

    # Exact K_prime ready round inside alpha_online (offset by +1 for delta open).
    kprime_group = [g for g in c_alpha.output_groups if g.name == "K_prime"][0]
    kprime_depth_in_alpha = max(c_alpha.and_depth[w] for w in kprime_group.wires)
    round_kprime_ready = 1 + kprime_depth_in_alpha

    bt_by_round, bt_by_reg = _schedule_beta_tail_asap(
        c_bt,
        round_bounds_ready=round_yhat_open,
        round_kprime_ready=round_kprime_ready,
        round_kbar_ready=d_bj,
    )

    max_and_round = max(d_bj, max(bt_by_round))
    delta_bits = ref.N * 12
    yhat_bits = (2 * k + 2) * ref.N * 12

    # Determine end of beta_cmp (beta.tests + beta.and_tree) for flight labeling.
    cmp_rounds = list(bt_by_reg.get("beta.tests", Counter()).keys()) + list(
        bt_by_reg.get("beta.and_tree", Counter()).keys()
    )
    round_cmp_end = max(cmp_rounds)
    round_select = min(bt_by_reg["beta.select"].keys())
    round_tag_tau = max(bt_by_reg["beta.tag"].keys())

    rows: List[Tuple[int, str, int, int, int]] = []
    combined_layer_ands: List[int] = []
    total_bytes = 0
    total_compute_ns = 0
    total_extra_open_bytes = 0

    for r in range(1, max_and_round + 1):
        n_a = ia["layer_ands"][r - 2] if (round_alpha_start <= r <= round_alpha_end) else 0
        n_j = ibj["layer_ands"][r - 1] if (1 <= r <= d_bj) else 0
        n_t = bt_by_round.get(r, 0)
        n_and = n_a + n_j + n_t
        combined_layer_ands.append(n_and)

        extra_bits = 0
        if r == round_delta_open:
            extra_bits += delta_bits
            total_extra_open_bytes += delta_bits // 8
        if r == round_yhat_open:
            extra_bits += yhat_bits
            total_extra_open_bytes += yhat_bits // 8

        b = (2 * n_and + extra_bits + 7) // 8
        cns = int(round(n_and * ns_per_and))

        if r == round_delta_open:
            fl = "delta_open+beta_j"
        elif round_alpha_start <= r <= round_alpha_end:
            fl = "alpha+beta_j"
        elif r == round_yhat_open:
            fl = "yhat_open+beta_j"
        elif r <= round_cmp_end:
            fl = "beta_cmp+beta_j"
        elif r <= d_bj:
            fl = "beta_j_tail"
        elif r == round_select:
            fl = "beta_select"
        elif r == round_tag_tau:
            fl = "beta_tag"
        else:
            fl = "beta_tail"

        rows.append((r, fl, n_and, b, cns))
        total_bytes += b
        total_compute_ns += cns

    # Batched MAC check (16 bytes each way) + output opening (512 bits = 64 B).
    r_mac = len(rows) + 1
    rows.append((r_mac, "mac_check", 0, 16, 0))
    total_bytes += 16
    r_out = len(rows) + 1
    rows.append((r_out, "output_open", 0, 64, 0))
    total_bytes += 64

    total_ands = ia["total_ands"] + ibj["total_ands"] + ibt["total_ands"]
    assert sum(combined_layer_ands) == total_ands

    sched_path = out_dir / f"b3_split_{paramset}.sched.csv"
    meta = {
        "name": f"b3_split_{paramset}",
        "paramset": paramset,
        "mode": "airlock_split",
        "and_layers": max_and_round,
        "total_rounds": len(rows),
        "total_ands": total_ands,
        "alpha_online_ands": ia["total_ands"],
        "alpha_online_layers": ia["and_layers"],
        "beta_j_ands": ibj["total_ands"],
        "beta_j_layers": ibj["and_layers"],
        "beta_tail_ands": ibt["total_ands"],
        "beta_tail_layers": ibt["and_layers"],
        "total_xors": ia["xor_count"] + ibj["xor_count"] + ibt["xor_count"],
        "extra_open_bytes_per_party": total_extra_open_bytes,
        "bytes_per_party": total_bytes,
        "total_s2s_bytes": 2 * total_bytes,
        "ns_per_and": f"{ns_per_and:.3f}",
        "local_compute_ms": f"{total_compute_ns / 1e6:.3f}",
    }
    _write_schedule_csv(sched_path, meta, rows)

    print(
        f"[split {paramset}] layers={max_and_round} (a={ia['and_layers']}, "
        f"j={ibj['and_layers']}, t={ibt['and_layers']}) rounds={len(rows)} "
        f"ANDs={total_ands:,} bytes/party={total_bytes:,} "
        f"compute={total_compute_ns/1e6:.3f} ms",
        flush=True,
    )
    return {
        "paramset": int(paramset),
        "mode": "split",
        "schedule_file": sched_path.name,
        "and_layers": max_and_round,
        "total_rounds": len(rows),
        "total_ands": total_ands,
        "total_xors": ia["xor_count"] + ibj["xor_count"] + ibt["xor_count"],
        "total_nots": ia["not_count"] + ibj["not_count"] + ibt["not_count"],
        "extra_open_bytes_per_party": total_extra_open_bytes,
        "bytes_per_party": total_bytes,
        "total_s2s_bytes": 2 * total_bytes,
        "ns_per_and": ns_per_and,
        "local_compute_ms": round(total_compute_ns / 1e6, 3),
        "layer_distribution": _summarize_distribution(combined_layer_ands),
        "subcircuits": {
            "alpha_online": {
                "and_layers": ia["and_layers"],
                "total_ands": ia["total_ands"],
                "pub_folded_layers": ia["pub_folded_layers"],
                "pub_folded_ands": ia["pub_folded_ands"],
                "xor_count": ia["xor_count"],
                "layer_distribution": _summarize_distribution(ia["layer_ands"]),
                "and_counts_by_region": ia["and_counts_by_region"],
            },
            "beta_j": {
                "and_layers": ibj["and_layers"],
                "total_ands": ibj["total_ands"],
                "pub_folded_layers": ibj["pub_folded_layers"],
                "pub_folded_ands": ibj["pub_folded_ands"],
                "xor_count": ibj["xor_count"],
                "layer_distribution": _summarize_distribution(ibj["layer_ands"]),
                "and_counts_by_region": ibj["and_counts_by_region"],
            },
            "beta_tail": {
                "and_layers": ibt["and_layers"],
                "total_ands": ibt["total_ands"],
                "pub_folded_layers": ibt["pub_folded_layers"],
                "pub_folded_ands": ibt["pub_folded_ands"],
                "xor_count": ibt["xor_count"],
                "layer_distribution": _summarize_distribution(ibt["layer_ands"]),
                "and_counts_by_region": ibt["and_counts_by_region"],
            },
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract B3 online communication schedules from tools/circuits."
    )
    parser.add_argument(
        "--out-dir",
        default="bench/b3",
        help="Output directory for schedule CSV files (default: bench/b3).",
    )
    parser.add_argument(
        "--ns-per-and",
        type=float,
        required=True,
        help="Measured local Beaver evaluation time in nanoseconds per AND gate.",
    )
    parser.add_argument(
        "--paramsets",
        nargs="+",
        default=["512", "768"],
        choices=("512", "768", "1024"),
        help="Parameter sets to extract (default: 512 768).",
    )
    parser.add_argument(
        "--skip-whole",
        action="store_true",
        help="Skip materializing whole_decaps (build split schedules only).",
    )
    parser.add_argument(
        "--summary-json",
        default=None,
        help="Optional path to write JSON summary.",
    )
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    summaries: List[Dict[str, Any]] = []

    for ps in args.paramsets:
        summaries.append(build_split_schedule(ps, args.ns_per_and, out_dir))
        if not args.skip_whole:
            summaries.append(build_whole_schedule(ps, args.ns_per_and, out_dir))

    if args.summary_json:
        sp = Path(args.summary_json)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(json.dumps(summaries, indent=2) + "\n", encoding="ascii")
        print(f"Wrote summary JSON to {sp}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
