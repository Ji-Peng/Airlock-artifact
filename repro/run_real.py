#!/usr/bin/env python3
"""Run full-protocol real-preprocessing ML-KEM decapsulation benchmarks.

Invokes build/tdec_real sequentially over the configured (paramset, B,
prep_batch) sweep, verifies that offline_rc == [0, 0] and every online slot
has ok == 1, saves the raw JSON outputs, and writes results/csv/real.csv.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent

PHASES = (
    "prep",
    "prep_setup",
    "prep_triples",
    "commit",
    "conv",
    "add",
    "garble",
    "open",
    "bind",
)

REAL_FIELDS = [
    "paramset",
    "B",
    "prep_batch",
    "workers",
    "banks",
    "bank_width",
    "combine",
    "offline_p0_sent_bytes",
    "offline_p1_sent_bytes",
    "offline_bytes_per_slot",
    "offline_seconds",
    *[col for p in PHASES for col in (f"{p}_bytes", f"{p}_seconds")],
    "peak_rss_p0_kb",
    "peak_rss_p1_kb",
    "rss_prep_p0_kb",
    "rss_prep_p1_kb",
    "table_p0_bytes",
    "table_p1_bytes",
    "online_s2s_bytes",
    "online_rtt0_median_ms",
    "online_rtt35_median_ms",
    "cpu_model",
]


def read_cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        lines = cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines()
        for prefix in ("model name", "Model"):
            for line in lines:
                if line.startswith(prefix):
                    parts = line.split(":", 1)
                    if len(parts) == 2 and parts[1].strip():
                        return parts[1].strip()
    return "unknown"


def ensure_circuits(circuit_dir: Path, paramsets: list[str]) -> None:
    circuit_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        str(REPO_ROOT) if not existing else f"{REPO_ROOT}{os.pathsep}{existing}"
    )
    for ps in paramsets:
        slug = f"ml_kem_{ps}"
        present = all(
            (circuit_dir / f"{prefix}_{slug}.bristol").is_file()
            and (circuit_dir / f"{prefix}_{slug}.layout.json").is_file()
            for prefix in ("alpha_online", "beta_j", "beta_tail", "binding")
        )
        if not present:
            print(f"Exporting circuits for ML-KEM-{ps}...", flush=True)
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "tools.circuits",
                    "online",
                    "--paramset",
                    ps,
                    "--export-dir",
                    str(circuit_dir),
                ],
                check=True,
                env=env,
            )


def build_sweep(
    mode: str,
    sets_arg: str | None,
    slots_arg: str | None,
    prep_batches_arg: str | None,
) -> list[tuple[str, int, int]]:
    if slots_arg is None and prep_batches_arg is None:
        if sets_arg is not None:
            sets = [s.strip() for s in sets_arg.split(",") if s.strip()]
        elif mode == "smoke":
            sets = ["512"]
        elif mode == "quick":
            sets = ["768"]
        else:
            sets = ["512", "768", "1024"]

        plan: list[tuple[str, int, int]] = []
        if mode == "smoke":
            for ps in sets:
                plan.append((ps, 1, 0))
        elif mode == "quick":
            for ps in sets:
                plan.append((ps, 1, 0))
                plan.append((ps, 8, 0))
                plan.append((ps, 8, 262144))
        else:
            for ps in sets:
                for b in (1, 8, 16):
                    for cap in (0, 262144):
                        plan.append((ps, b, cap))
        return plan

    if sets_arg is not None:
        sets = [s.strip() for s in sets_arg.split(",") if s.strip()]
    elif mode == "smoke":
        sets = ["512"]
    elif mode == "quick":
        sets = ["768"]
    else:
        sets = ["512", "768", "1024"]

    if slots_arg is not None:
        slots_list = [int(s.strip()) for s in slots_arg.split(",") if s.strip()]
    elif mode == "smoke":
        slots_list = [1]
    elif mode == "quick":
        slots_list = [1, 8]
    else:
        slots_list = [1, 8, 16]

    if prep_batches_arg is not None:
        caps = [int(c.strip()) for c in prep_batches_arg.split(",") if c.strip()]
    elif mode == "smoke":
        caps = [0]
    else:
        caps = [0, 262144]

    return [(ps, b, cap) for ps in sets for b in slots_list for cap in caps]


def parse_and_validate(
    raw_json: str,
    expected_ps: str,
    expected_b: int,
    prep_batch: int,
    cpu_model: str,
) -> dict[str, str]:
    data = json.loads(raw_json)
    offline_rc = data.get("offline_rc")
    if offline_rc != [0, 0]:
        raise RuntimeError(
            f"ML-KEM-{expected_ps} B={expected_b} cap={prep_batch}: "
            f"offline_rc={offline_rc} (expected [0, 0]), "
            f"fail_stage={data.get('fail_stage')}"
        )

    online = data.get("online")
    if not isinstance(online, list) or len(online) != expected_b:
        raise RuntimeError(
            f"ML-KEM-{expected_ps} B={expected_b} cap={prep_batch}: "
            f"expected {expected_b} online entries, got {len(online) if isinstance(online, list) else type(online).__name__}"
        )

    for idx, entry in enumerate(online):
        if int(entry.get("ok", 0)) != 1:
            raise RuntimeError(
                f"ML-KEM-{expected_ps} B={expected_b} cap={prep_batch}: "
                f"online slot {idx} failed (ok={entry.get('ok')})"
            )

    s2s_vals = {int(entry["s2s_bytes"]) for entry in online}
    if len(s2s_vals) != 1:
        raise RuntimeError(
            f"ML-KEM-{expected_ps} B={expected_b} cap={prep_batch}: "
            f"inconsistent online s2s_bytes across slots: {sorted(s2s_vals)}"
        )
    online_s2s_bytes = next(iter(s2s_vals))

    by_rtt: dict[int, list[float]] = {}
    for entry in online:
        rtt = int(round(float(entry["rtt_ms"])))
        by_rtt.setdefault(rtt, []).append(float(entry["latency_ms"]))

    rtt0_med = f"{statistics.median(by_rtt[0]):.2f}" if 0 in by_rtt else ""
    rtt35_med = f"{statistics.median(by_rtt[35]):.2f}" if 35 in by_rtt else ""

    phases = data["phases"]
    tot = phases["total"]
    off_p0 = int(tot["p0_sent"])
    off_p1 = int(tot["p1_sent"])
    off_per_slot = (off_p0 + off_p1) / float(expected_b)

    row: dict[str, str] = {
        "paramset": str(int(data["paramset"])),
        "B": str(int(data["slots"])),
        "prep_batch": str(prep_batch),
        "workers": str(int(data["workers"])),
        "banks": str(int(data["prep_banks"])),
        "bank_width": str(int(data["prep_bank_width"])),
        "combine": str(int(data["prep_combine"])),
        "offline_p0_sent_bytes": str(off_p0),
        "offline_p1_sent_bytes": str(off_p1),
        "offline_bytes_per_slot": f"{off_per_slot:.2f}",
        "offline_seconds": f"{float(tot['seconds']):.3f}",
        "peak_rss_p0_kb": str(int(data["peak_rss_kb"][0])),
        "peak_rss_p1_kb": str(int(data["peak_rss_kb"][1])),
        "rss_prep_p0_kb": str(int(data["rss_prep_kb"][0])),
        "rss_prep_p1_kb": str(int(data["rss_prep_kb"][1])),
        "table_p0_bytes": str(int(data["table_bytes"][0])),
        "table_p1_bytes": str(int(data["table_bytes"][1])),
        "online_s2s_bytes": str(online_s2s_bytes),
        "online_rtt0_median_ms": rtt0_med,
        "online_rtt35_median_ms": rtt35_med,
        "cpu_model": cpu_model,
    }
    for p in PHASES:
        ph = phases[p]
        row[f"{p}_bytes"] = str(int(ph["p0_sent"]) + int(ph["p1_sent"]))
        row[f"{p}_seconds"] = f"{float(ph['seconds']):.3f}"
    return row


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build-dir", type=Path, default=Path("build"))
    ap.add_argument("--circuit-dir", type=Path, default=None)
    ap.add_argument("--mode", choices=["smoke", "quick", "full"], default="quick")
    ap.add_argument("--sets", default=None, help="Optional comma-separated parameter sets")
    ap.add_argument("--slots", default=None, help="Optional comma-separated B values")
    ap.add_argument("--prep-batches", default=None, help="Optional comma-separated --prep-batch values")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--csv-out", type=Path, required=True)
    ap.add_argument("--raw-dir", type=Path, required=True)
    args = ap.parse_args()

    binary = args.build_dir / "tdec_real"
    if not binary.is_file():
        raise SystemExit(
            f"Binary not found: {binary}. Configure with -DGC_PREP=ON to build tdec_real."
        )

    plan = build_sweep(args.mode, args.sets, args.slots, args.prep_batches)
    unique_sets = list(dict.fromkeys(ps for ps, _, _ in plan))
    circuit_dir = args.circuit_dir or (args.build_dir / "online_circuits")
    ensure_circuits(circuit_dir, unique_sets)

    args.raw_dir.mkdir(parents=True, exist_ok=True)
    cpu_model = read_cpu_model()
    rows: list[dict[str, str]] = []

    for ps, b, cap in plan:
        cmd = [
            str(binary),
            "--bench",
            "--circuit-dir",
            str(circuit_dir),
            "--paramset",
            ps,
            "--slots",
            str(b),
            "--workers",
            str(args.workers),
        ]
        if cap > 0:
            cmd.extend(["--prep-batch", str(cap)])

        cap_label = "default" if cap == 0 else str(cap)
        print(
            f"Running tdec_real ML-KEM-{ps} (B={b}, prep_batch={cap_label}, workers={args.workers})...",
            flush=True,
        )
        proc = subprocess.run(cmd, capture_output=True, text=True)
        raw_json_path = args.raw_dir / f"tdec_real_{ps}_b{b}_cap{cap}.json"
        raw_json_path.write_text(proc.stdout, encoding="utf-8")
        if proc.stderr:
            (args.raw_dir / f"tdec_real_{ps}_b{b}_cap{cap}.stderr.log").write_text(
                proc.stderr, encoding="utf-8"
            )
        if proc.returncode != 0:
            raise SystemExit(
                f"tdec_real failed for ML-KEM-{ps} B={b} cap={cap} "
                f"(exit {proc.returncode}); see {raw_json_path}"
            )

        try:
            row = parse_and_validate(proc.stdout, ps, b, cap, cpu_model)
        except Exception as exc:
            raise SystemExit(f"Validation failed: {exc}") from exc

        rows.append(row)
        mb_slot = float(row["offline_bytes_per_slot"]) / 1e6
        sec_slot = float(row["offline_seconds"]) / float(b)
        rss_p0 = int(row["peak_rss_p0_kb"]) / 1048576.0
        rss_p1 = int(row["peak_rss_p1_kb"]) / 1048576.0
        print(
            f"  OK ML-KEM-{ps} B={b} cap={cap_label}: "
            f"banks={row['banks']}x{row['bank_width']} (c={row['combine']}), "
            f"{mb_slot:.2f} MB/slot, {row['offline_seconds']}s ({sec_slot:.2f} s/slot), "
            f"RSS={rss_p0:.2f}/{rss_p1:.2f} GB, "
            f"online s2s={row['online_s2s_bytes']} B "
            f"(rtt0={row['online_rtt0_median_ms'] or 'n/a'} ms, "
            f"rtt35={row['online_rtt35_median_ms'] or 'n/a'} ms)",
            flush=True,
        )

    args.csv_out.parent.mkdir(parents=True, exist_ok=True)
    with args.csv_out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=REAL_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} real-preprocessing rows to {args.csv_out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
