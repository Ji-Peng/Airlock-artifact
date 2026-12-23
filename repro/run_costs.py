#!/usr/bin/env python3
"""Run the analytic cost model with measured back-end prices and emit CSV/JSON.

Uses Python standard library only and imports tools/costmodel/costmodel.py
directly against tools/costmodel/counts_v2.json.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools" / "costmodel"))
import costmodel  # noqa: E402

# Measured unit prices (s = 64, BMM post-quantum base OT, VAES-512 kernel):
# - 52.7 B/AND: measured bidirectional preprocessing + garbled rows (cut-and-choose, 2^22 batch)
# - 24.25 B/AND: extra per-gate authentication row payload (56.375 - 32.125 B/AND at rho = 64)
# - 39.0 B/value: conversion consistency proof (19.5 B/value per prover x 2 directions)
# - 20.0 B/AND: triple-based offline share additions
# - 8.7 ns/AND: VAES-512 Keccak evaluation speed
# - 2.9 MB setup amortized over B = 16 decapsulations per instance
DEFAULT_PRICES = {
    "auth": "release3",
    "o1": False,
    "o2": True,
    "price": 52.7,
    "conv_bytes": 39.0,
    "row_extra": 24.25,
    "gmw_price": 20.0,
    "ns_per_and": 8.7,
    "setup_mb": 2.9,
    "batch": 16,
    "rtt_s": 35.0,
    "rtt_c": 0.0,
    "mbps": 1000.0,
    "conversion": "prover-local",
}

CSV_FIELDS = [
    "paramset",
    "mode",
    "auth",
    "flights",
    "alpha_ands",
    "beta_ands",
    "beta_j_ands",
    "offline_share_add_ands",
    "total_ands",
    "keccak_pct",
    "per_gate_checked_ands",
    "offline_mb",
    "online_s2s_bytes",
    "online_kb",
    "latency_rtt35_ms",
    "gmw_latency_rtt35_ms",
]


def compute_costs(
    counts_path: Path,
    modes: list[str],
    sets: list[str],
    prices: dict,
) -> tuple[list[dict], dict]:
    raw_counts = json.loads(counts_path.read_text(encoding="utf-8"))
    rows: list[dict] = []
    raw_out: dict = {"prices": prices, "modes": {}}

    for mode in modes:
        # For modes A and Z, J(z || c) is outside the garbled circuit.
        overrides = {}
        for ps_name, gate_map in raw_counts.items():
            overrides[ps_name] = {
                k: (0 if (mode != "E" and k == "beta.J") else v)
                for k, v in gate_map.items()
            }

        mode_data = {}
        for ps_name in sets:
            g, c_len, j_perms = costmodel.gate_counts(
                ps_name,
                conversion=prices["conversion"],
                trim=True,
                overrides=overrides,
                mode=mode,
                o1=prices["o1"],
            )
            alpha = sum(v for k, v in g.items() if k.startswith("alpha."))
            beta = sum(v for k, v in g.items() if k.startswith("beta."))
            rest = sum(
                v for k, v in g.items() if not k.startswith(("alpha.", "beta."))
            )
            total = alpha + beta + rest
            msg = costmodel.online_bytes(
                ps_name,
                c_len,
                mode=mode,
                j_perms=j_perms,
                o1=prices["o1"],
                gates=g,
                auth=prices["auth"],
            )
            s2s = sum(
                v for k, v in msg.items() if k.startswith(("F1", "F2", "F3"))
            )
            k_dim = costmodel.PARAMS[ps_name][0]
            n_conv = (
                costmodel.conv_values(k_dim, prices["o1"])
                if prices["conversion"] == "prover-local"
                else 0
            )
            checked = costmodel.per_gate_region(g, prices["auth"])
            garbled = total
            gmw_bytes = 0.0
            share_add = g.get("offline.share_add", 0)
            if prices["o2"] and "offline.share_add" in g:
                garbled -= share_add
                gmw_bytes = share_add * prices["gmw_price"]
            off_mb = (
                garbled * prices["price"]
                + checked * prices["row_extra"]
                + gmw_bytes
                + n_conv * prices["conv_bytes"]
            ) / 1e6 + prices["setup_mb"] / prices["batch"]
            flights, rtts = costmodel.SCHEDULES[prices["auth"]]
            eval_alpha = alpha * prices["ns_per_and"] / 1e6
            eval_beta_tail = (beta - g["beta.J"]) * prices["ns_per_and"] / 1e6
            wire = 8.0 * s2s / (prices["mbps"] * 1e6) * 1e3
            lat = (
                prices["rtt_c"]
                + rtts * prices["rtt_s"]
                + eval_alpha
                + eval_beta_tail
                + wire
            )
            keccak_pct = (
                100.0 * (g["alpha.G"] + g["alpha.PRF"] + g["beta.J"]) / total
            )
            gmw_lat = (
                prices["rtt_c"]
                + (24 * (j_perms if mode == "E" else 2) + 8)
                * prices["rtt_s"]
                / 2.0
            )

            mode_data[ps_name] = {
                "gates": g,
                "online": msg,
                "alpha_ands": alpha,
                "beta_ands": beta,
                "total_ands": total,
                "offline_mb": round(off_mb, 3),
                "online_s2s_bytes": s2s,
                "latency_rtt35_ms": round(lat, 2),
                "gmw_latency_rtt35_ms": round(gmw_lat, 1),
            }
            rows.append(
                {
                    "paramset": ps_name,
                    "mode": mode,
                    "auth": prices["auth"],
                    "flights": flights,
                    "alpha_ands": alpha,
                    "beta_ands": beta,
                    "beta_j_ands": g["beta.J"],
                    "offline_share_add_ands": share_add,
                    "total_ands": total,
                    "keccak_pct": f"{keccak_pct:.2f}",
                    "per_gate_checked_ands": checked,
                    "offline_mb": f"{off_mb:.3f}",
                    "online_s2s_bytes": s2s,
                    "online_kb": f"{s2s / 1000.0:.2f}",
                    "latency_rtt35_ms": f"{lat:.2f}",
                    "gmw_latency_rtt35_ms": f"{gmw_lat:.1f}",
                }
            )
        raw_out["modes"][mode] = mode_data

    return rows, raw_out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--counts",
        type=Path,
        default=REPO_ROOT / "tools" / "costmodel" / "counts_v2.json",
    )
    ap.add_argument("--modes", default="E,A,Z")
    ap.add_argument("--sets", default="512,768,1024")
    ap.add_argument("--csv-out", type=Path, required=True)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args()

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    sets = [
        s.strip() if s.strip().startswith("ML-KEM-") else f"ML-KEM-{s.strip()}"
        for s in args.sets.split(",")
        if s.strip()
    ]
    rows, raw_out = compute_costs(args.counts, modes, sets, DEFAULT_PRICES)

    args.csv_out.parent.mkdir(parents=True, exist_ok=True)
    with args.csv_out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(raw_out, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    print(
        f"Wrote {len(rows)} cost rows to {args.csv_out} "
        f"(price={DEFAULT_PRICES['price']} B/AND, conv={DEFAULT_PRICES['conv_bytes']} B/val)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
