#!/usr/bin/env python3
"""Compare reproduced CSVs in results/csv/ against repro/expected/*.csv.

Implements the tolerance classes (E, D, R, P, C, W) and claim predicate checks,
writes results/check_report.md and results/tex/check.tex, and optionally
exports sanitized CSVs back to repro/expected/ via --export.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import sys

STRIP_ON_EXPORT = {"affinity", "hostname", "host", "user", "path", "job_id", "instance_id"}


def read_cpu_model(results_dir: Path) -> str:
    env_file = results_dir / "env.txt"
    if env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("cpu_model:"):
                return line.split(":", 1)[1].strip()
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


def norm_key_val(v: str) -> str:
    s = v.strip()
    try:
        f = float(s)
        if f.is_integer():
            return str(int(f))
    except ValueError:
        pass
    return s


def load_indexed(csv_path: Path, keys: list[str]) -> tuple[list[str], dict[tuple[str, ...], dict[str, str]]]:
    with csv_path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        fields = list(reader.fieldnames or [])
        out: dict[tuple[str, ...], dict[str, str]] = {}
        for row in reader:
            k = tuple(norm_key_val(row[col]) for col in keys)
            out[k] = row
    return fields, out


def effective_class(spec_cls: str, row: dict[str, str]) -> str | None:
    if spec_cls == "P_ONLY":
        rtt = float(row.get("rtt_ms", "0") or 0.0)
        return "P" if rtt >= 35.0 else None
    if spec_cls != "P_OR_C":
        return spec_cls
    rtt = float(row.get("rtt_ms", "0") or 0.0)
    return "P" if rtt >= 35.0 else "C"


def tolerance_for(cls: str, mode: str, same_cpu: bool, manifest: dict) -> float:
    tc = manifest["tolerance_classes"][cls]
    if cls in ("E", "D"):
        return 0.0
    if "same_cpu_rel" in tc:
        return float(tc["same_cpu_rel"] if same_cpu else tc["other_cpu_rel"])
    if "full_rel" in tc and "quick_rel" in tc and tc["quick_rel"] is not None:
        return float(tc["full_rel"] if mode == "full" else tc["quick_rel"])
    return float(tc.get("full_rel") or 0.15)


def compare_value(
    measured_raw: str,
    expected_raw: str,
    cls: str,
    rel_tol: float,
    abs_eps: float = 1e-6,
) -> tuple[bool, str]:
    m_s = measured_raw.strip()
    e_s = expected_raw.strip()
    if e_s == "":
        return True, "n.a."
    try:
        m_f = float(m_s)
        e_f = float(e_s)
    except ValueError:
        ok = m_s == e_s
        return ok, "exact" if ok else "mismatch"

    if cls in ("E", "D"):
        ok = abs(m_f - e_f) <= abs_eps
        diff_str = f"{m_f - e_f:+.6g}"
        return ok, diff_str

    if e_f == 0.0:
        ok = abs(m_f) <= abs_eps
        return ok, f"{m_f:+.3f}"
    rel = (m_f - e_f) / abs(e_f)
    ok = abs(rel) <= rel_tol
    return ok, f"{rel * 100.0:+.2f}%"


def run_predicates(csv_dir: Path, manifest: dict) -> list[dict]:
    preds: list[dict] = []

    online_path = csv_dir / "online.csv"
    costs_path = csv_dir / "costs.csv"
    b4_path = csv_dir / "b4_schedule.csv"
    whole_path = csv_dir / "emp_ag_whole.csv"

    online_rows = []
    if online_path.is_file():
        online_rows = list(csv.DictReader(online_path.open(newline="", encoding="utf-8")))
        all_3 = bool(online_rows) and all(int(r["flights"]) == 3 for r in online_rows)
        preds.append(
            {
                "name": "online_flights == 3 (all measured rows)",
                "class": "E",
                "observed": ",".join(sorted(set(r["flights"] for r in online_rows))),
                "threshold": "== 3",
                "status": "PASS" if all_3 else "FAIL",
            }
        )
        r768_35 = [
            r
            for r in online_rows
            if norm_key_val(r["paramset"]) == "768" and norm_key_val(r["rtt_ms"]) == "35"
        ]
        if r768_35:
            med = float(r768_35[0]["median_ms"])
            preds.append(
                {
                    "name": "online_p50[768, rtt=35ms] <= 150 ms (target 100 ms)",
                    "class": "P",
                    "observed": f"{med:.3f} ms",
                    "threshold": "<= 150.0 ms",
                    "status": "PASS" if med <= 150.0 else "FAIL",
                }
            )
    else:
        preds.append(
            {
                "name": "online_flights == 3",
                "class": "E",
                "observed": "n.r.",
                "threshold": "== 3",
                "status": "n.r.",
            }
        )

    costs_rows = []
    if costs_path.is_file():
        costs_rows = list(csv.DictReader(costs_path.open(newline="", encoding="utf-8")))
        c768_e = [r for r in costs_rows if r["paramset"] == "ML-KEM-768" and r["mode"] == "E"]
        c768_a = [r for r in costs_rows if r["paramset"] == "ML-KEM-768" and r["mode"] == "A"]
        if c768_e:
            off_e = float(c768_e[0]["offline_mb"])
            preds.append(
                {
                    "name": "offline_MB[768, E] <= 45.0 MB",
                    "class": "E",
                    "observed": f"{off_e:.3f} MB",
                    "threshold": "<= 45.0 MB",
                    "status": "PASS" if off_e <= 45.0 else "FAIL",
                }
            )
            if c768_a:
                off_a = float(c768_a[0]["offline_mb"])
                ratio = off_a / off_e
                preds.append(
                    {
                        "name": "offline_MB[768, A] / offline_MB[768, E] <= 0.56",
                        "class": "E",
                        "observed": f"{ratio:.4f} ({off_a:.2f}/{off_e:.2f} MB)",
                        "threshold": "<= 0.56",
                        "status": "PASS" if ratio <= 0.56 else "FAIL",
                    }
                )
    else:
        preds.append(
            {
                "name": "offline_MB[768, E] <= 45.0 MB",
                "class": "E",
                "observed": "n.r.",
                "threshold": "<= 45.0 MB",
                "status": "n.r.",
            }
        )

    if online_rows and b4_path.is_file():
        b4_rows = list(csv.DictReader(b4_path.open(newline="", encoding="utf-8")))
        r768_35 = [
            r
            for r in online_rows
            if norm_key_val(r["paramset"]) == "768" and norm_key_val(r["rtt_ms"]) == "35"
        ]
        b768_35 = [
            r
            for r in b4_rows
            if norm_key_val(r["paramset"]) == "768" and norm_key_val(r["rtt_ms"]) == "35"
        ]
        if r768_35 and b768_35:
            speedup = float(b768_35[0]["median_ms"]) / float(r768_35[0]["median_ms"])
            preds.append(
                {
                    "name": "semi_honest_p50 / online_p50 [768, rtt=35ms] >= 10x",
                    "class": "P",
                    "observed": f"{speedup:.1f}x",
                    "threshold": ">= 10.0x",
                    "status": "PASS" if speedup >= 10.0 else "FAIL",
                }
            )
    else:
        preds.append(
            {
                "name": "semi_honest_p50 / online_p50 [768, rtt=35ms] >= 10x",
                "class": "P",
                "observed": "n.r.",
                "threshold": ">= 10.0x",
                "status": "n.r.",
            }
        )

    if costs_rows and whole_path.is_file():
        whole_rows = list(csv.DictReader(whole_path.open(newline="", encoding="utf-8")))
        c768_e = [r for r in costs_rows if r["paramset"] == "ML-KEM-768" and r["mode"] == "E"]
        w768 = [
            r
            for r in whole_rows
            if r["paramset"] == "ML-KEM-768"
            and r["ssp"] == "64"
            and r["and_prep"] == "cut"
            and r["phase"] in ("setup", "preprocessing")
        ]
        if c768_e and len(w768) == 2:
            whole_mb = sum(int(r["total_bytes"]) for r in w768) / 1e6
            off_e = float(c768_e[0]["offline_mb"])
            ratio = whole_mb / off_e
            preds.append(
                {
                    "name": "whole_offline_MB / offline_MB [768, s=64] >= 3x",
                    "class": "E",
                    "observed": f"{ratio:.2f}x ({whole_mb:.1f}/{off_e:.1f} MB)",
                    "threshold": ">= 3.0x",
                    "status": "PASS" if ratio >= 3.0 else "FAIL",
                }
            )

    real_path = csv_dir / "real.csv"
    if real_path.is_file():
        real_rows = list(csv.DictReader(real_path.open(newline="", encoding="utf-8")))
        r768_b8_def = [
            r
            for r in real_rows
            if norm_key_val(r["paramset"]) == "768"
            and norm_key_val(r["B"]) == "8"
            and norm_key_val(r["prep_batch"]) == "0"
        ]
        r768_b8_cap = [
            r
            for r in real_rows
            if norm_key_val(r["paramset"]) == "768"
            and norm_key_val(r["B"]) == "8"
            and norm_key_val(r["prep_batch"]) == "262144"
        ]
        if r768_b8_def and r768_b8_cap:
            rss_def = max(
                int(r768_b8_def[0]["peak_rss_p0_kb"]),
                int(r768_b8_def[0]["peak_rss_p1_kb"]),
            ) / 1048576.0
            rss_cap = max(
                int(r768_b8_cap[0]["peak_rss_p0_kb"]),
                int(r768_b8_cap[0]["peak_rss_p1_kb"]),
            ) / 1048576.0
            preds.append(
                {
                    "name": "real peak_rss[768, B=8, cap=262144] < cap=default",
                    "class": "L",
                    "observed": f"{rss_cap:.2f} GB vs {rss_def:.2f} GB",
                    "threshold": "< 1.0x",
                    "status": "PASS" if rss_cap < rss_def else "FAIL",
                }
            )
    return preds


def export_sanitized(csv_dir: Path, expected_dir: Path) -> int:
    expected_dir.mkdir(parents=True, exist_ok=True)
    exported = 0
    for src in sorted(csv_dir.glob("*.csv")):
        with src.open(newline="", encoding="utf-8") as fin:
            reader = csv.DictReader(fin)
            kept = [c for c in (reader.fieldnames or []) if c not in STRIP_ON_EXPORT]
            rows = [{k: r[k] for k in kept} for r in reader]
        dst = expected_dir / src.name
        with dst.open("w", newline="", encoding="utf-8") as fout:
            writer = csv.DictWriter(fout, fieldnames=kept, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
        print(f"Exported sanitized CSV: {dst} ({len(rows)} rows)")
        exported += 1
    return 0 if exported > 0 else 1


def tex_escape(s: str) -> str:
    return (
        s.replace("\\", "\\textbackslash{}")
        .replace("_", "\\_")
        .replace("%", "\\%")
        .replace("&", "\\&")
        .replace("#", "\\#")
        .replace("<=", "$\\le$")
        .replace(">=", "$\\ge$")
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=["smoke", "quick", "full"], default="quick")
    ap.add_argument("--results-dir", type=Path, default=Path("results"))
    ap.add_argument("--expected-dir", type=Path, default=Path("repro/expected"))
    ap.add_argument("--manifest", type=Path, default=Path("repro/manifest.json"))
    ap.add_argument("--export", action="store_true", help="Export sanitized CSVs to expected-dir")
    args = ap.parse_args()

    csv_dir = args.results_dir / "csv"
    if args.export:
        return export_sanitized(csv_dir, args.expected_dir)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    ref_cpu = manifest.get("reference_cpu_model", "")
    host_cpu = read_cpu_model(args.results_dir)
    same_cpu = bool(ref_cpu) and (host_cpu == ref_cpu)

    all_classes = list(manifest["tolerance_classes"].keys())
    checks: list[dict] = []
    datasets_run: list[str] = []
    datasets_not_run: list[str] = []
    class_counts: dict[str, dict[str, int]] = {
        c: {"pass": 0, "fail": 0} for c in all_classes
    }

    for ds_name, ds_cfg in manifest["datasets"].items():
        res_csv = csv_dir / ds_cfg["csv"]
        exp_csv = args.expected_dir / ds_cfg["csv"]
        if not res_csv.is_file():
            datasets_not_run.append(ds_name)
            continue
        datasets_run.append(ds_name)
        if not exp_csv.is_file():
            checks.append(
                {
                    "dataset": ds_name,
                    "key": "-",
                    "metric": "expected_file",
                    "class": "E",
                    "measured": str(res_csv.name),
                    "expected": "missing",
                    "tol": "-",
                    "delta": "missing",
                    "status": "FAIL",
                }
            )
            class_counts["E"]["fail"] += 1
            continue

        keys = ds_cfg["keys"]
        _, res_map = load_indexed(res_csv, keys)
        _, exp_map = load_indexed(exp_csv, keys)

        for key, r_row in res_map.items():
            key_str = "/".join(key)
            if key not in exp_map:
                # Extra parameter set not yet in expected (e.g., 1024 online): record info, do not fail.
                continue
            e_row = exp_map[key]
            for col, spec_cls in ds_cfg["columns"].items():
                if col not in r_row or col not in e_row:
                    continue
                if e_row[col].strip() == "":
                    continue
                cls = effective_class(spec_cls, r_row)
                if cls is None:
                    continue
                rel_tol = tolerance_for(cls, args.mode, same_cpu, manifest)
                ok, delta = compare_value(r_row[col], e_row[col], cls, rel_tol)
                tol_label = "exact" if cls in ("E", "D") else f"+/-{rel_tol * 100:.0f}%"
                status = "PASS" if ok else "FAIL"
                class_counts[cls]["pass" if ok else "fail"] += 1
                checks.append(
                    {
                        "dataset": ds_name,
                        "key": key_str,
                        "metric": col,
                        "class": cls,
                        "measured": r_row[col].strip(),
                        "expected": e_row[col].strip(),
                        "tol": tol_label,
                        "delta": delta,
                        "status": status,
                    }
                )

    preds = run_predicates(csv_dir, manifest)
    pred_fails = sum(1 for p in preds if p["status"] == "FAIL")
    total_fails = sum(v["fail"] for v in class_counts.values()) + pred_fails
    total_pass = sum(v["pass"] for v in class_counts.values()) + sum(
        1 for p in preds if p["status"] == "PASS"
    )

    # Write results/check_report.md
    md_lines = [
        "# Reproduction Check Report",
        "",
        f"- Mode: `{args.mode}`",
        f"- Host CPU: `{host_cpu}` ({'matches' if same_cpu else 'differs from'} reference CPU `{ref_cpu}`)",
        f"- Datasets checked: `{', '.join(datasets_run) if datasets_run else 'none'}`",
        f"- Datasets not run: `{', '.join(datasets_not_run) if datasets_not_run else 'none'}`",
        f"- Overall status: **{'PASS' if total_fails == 0 else 'FAIL'}** ({total_pass} passed, {total_fails} failed)",
        "",
        "## Summary by Tolerance Class",
        "",
        "| Class | Description | Passed | Failed | Status |",
        "|---|---|---:|---:|---|",
    ]
    for cls in all_classes:
        desc = manifest["tolerance_classes"][cls]["description"]
        p_cnt = class_counts[cls]["pass"]
        f_cnt = class_counts[cls]["fail"]
        st = "n.r." if (p_cnt + f_cnt == 0) else ("PASS" if f_cnt == 0 else "FAIL")
        md_lines.append(f"| {cls} | {desc} | {p_cnt} | {f_cnt} | {st} |")

    md_lines.extend(
        [
            "",
            "## Claim Threshold Predicates",
            "",
            "| Predicate | Class | Observed | Threshold | Status |",
            "|---|---|---|---|---|",
        ]
    )
    for p in preds:
        md_lines.append(
            f"| {p['name']} | {p['class']} | {p['observed']} | {p['threshold']} | {p['status']} |"
        )

    md_lines.extend(
        [
            "",
            "## Detailed Metric Comparisons",
            "",
            "| Dataset | Key | Metric | Class | Measured | Expected | Tolerance | Delta | Status |",
            "|---|---|---|---|---:|---:|---|---:|---|",
        ]
    )
    for c in checks:
        md_lines.append(
            f"| {c['dataset']} | {c['key']} | {c['metric']} | {c['class']} "
            f"| {c['measured']} | {c['expected']} | {c['tol']} | {c['delta']} | {c['status']} |"
        )

    report_path = args.results_dir / "check_report.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    # Write results/tex/check.tex
    tex_dir = args.results_dir / "tex"
    tex_dir.mkdir(parents=True, exist_ok=True)
    tex_lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\begin{talltblr}[",
        "  caption = {Automated Verification Summary by Tolerance Class},",
        "  label = {tab:check-summary},",
        f"  remark{{Note}} = {{Mode: {tex_escape(args.mode)}. Overall: {'PASS' if total_fails == 0 else 'FAIL'} ({total_pass} passed, {total_fails} failed).}},",
        "]{colspec={llrrr}, rowhead=1}",
        "\\toprule",
        "Class & Scope & Passed & Failed & Status \\\\",
        "\\midrule",
    ]
    for cls in all_classes:
        p_cnt = class_counts[cls]["pass"]
        f_cnt = class_counts[cls]["fail"]
        st = "n.r." if (p_cnt + f_cnt == 0) else ("PASS" if f_cnt == 0 else "FAIL")
        short_desc = {
            "E": "Exact deterministic counts and bytes",
            "D": "Seeded deterministic runs",
            "R": "Statistical/random runs",
            "P": "Propagation-bound WAN (RTT $\\ge$ 35 ms)",
            "C": "Compute-bound LAN and kernels",
            "W": "Real-WAN cloud measurements",
            "B": "Randomized-challenge proof bytes ($\\pm 1\\%$)",
            "L": "Loose multi-process time and peak RSS",
        }.get(cls, tex_escape(manifest["tolerance_classes"][cls]["description"]))
        tex_lines.append(f"{cls} & {short_desc} & {p_cnt} & {f_cnt} & {st} \\\\")
    tex_lines.extend(["\\bottomrule", "\\end{talltblr}", "\\end{table}"])
    (tex_dir / "check.tex").write_text("\n".join(tex_lines) + "\n", encoding="utf-8")

    print(
        f"Check report written to {report_path}: "
        f"{'PASS' if total_fails == 0 else 'FAIL'} "
        f"({total_pass} passed, {total_fails} failed)"
    )
    return 0 if total_fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
