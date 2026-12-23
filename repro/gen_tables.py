#!/usr/bin/env python3
"""Generate standalone LaTeX tables, pgfplots figures, and PDF from results CSVs.

Uses Python standard library only. Reads CSVs from <results-dir>/csv/ and falls
back to <expected-dir>/ for datasets not run in the current invocation, marking
fallback rows and curves clearly as reference data.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def load_csv_with_fallback(
    csv_name: str, results_csv_dir: Path, expected_dir: Path
) -> tuple[list[dict[str, str]], bool]:
    """Return (rows, is_measured). False means loaded from expected fallback."""
    primary = results_csv_dir / csv_name
    if primary.is_file():
        with primary.open(newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f)), True
    fallback = expected_dir / csv_name
    if fallback.is_file():
        with fallback.open(newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f)), False
    return [], False


def fmt_int(v: str) -> str:
    return f"{int(float(v)):,}"


def write_cost_table(tex_dir: Path, rows: list[dict[str, str]], measured: bool) -> dict[str, str]:
    macros: dict[str, str] = {}
    src_note = "Freshly computed by the cost model." if measured else "Loaded from expected reference."
    lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\begin{talltblr}[",
        "  caption = {Protocol Cost Breakdown per Parameter Set and Mode},",
        "  label = {tab:costs},",
        f"  remark{{Note}} = {{{src_note} Measured prices at $s=64$, 3 server flights, 35 ms RTT, 1 Gbit/s.}},",
        "]{colspec={llrrrrrr}, rowhead=1}",
        "\\toprule",
        "Set & Mode & $\\alpha$ ANDs & $\\beta$ ANDs & Total ANDs & Offline (MB) & Online (KB) & Lat. (ms) \\\\",
        "\\midrule",
    ]
    for mode in ("E", "A", "Z"):
        sub = [r for r in rows if r["mode"] == mode]
        for r in sub:
            ps = r["paramset"]
            lines.append(
                f"{ps} & {mode} & {fmt_int(r['alpha_ands'])} & {fmt_int(r['beta_ands'])} "
                f"& {fmt_int(r['total_ands'])} & {float(r['offline_mb']):.1f} "
                f"& {float(r['online_kb']):.1f} & {float(r['latency_rtt35_ms']):.1f} \\\\"
            )
            slug = ps.replace("ML-KEM-", "")
            if mode == "E":
                macros[f"CostTotalAnds{slug}"] = fmt_int(r["total_ands"])
                macros[f"CostOfflineMB{slug}"] = f"{float(r['offline_mb']):.1f}"
                macros[f"CostOnlineKB{slug}"] = f"{float(r['online_kb']):.1f}"
            elif mode == "A":
                macros[f"CostModeAOfflineMB{slug}"] = f"{float(r['offline_mb']):.1f}"
        if mode != "Z" and sub:
            lines.append("\\midrule")
    lines.extend(["\\bottomrule", "\\end{talltblr}", "\\end{table}"])
    (tex_dir / "table_costs.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return macros


def write_online_table(tex_dir: Path, rows: list[dict[str, str]], measured: bool) -> dict[str, str]:
    macros: dict[str, str] = {}
    src_note = "Measured over TCP with emulated WAN (1 Gbit/s)." if measured else "Loaded from expected reference."
    lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\begin{talltblr}[",
        "  caption = {Online Latency and Flight Bytes over Emulated WAN},",
        "  label = {tab:online},",
        f"  remark{{Note}} = {{{src_note} Exact bytes per flight are constant across RTTs (3 flights).}},",
        "]{colspec={lrrrrrrr}, rowhead=1}",
        "\\toprule",
        "Set & RTT (ms) & F1 (B) & F2 (B) & F3 (B) & Total (KB) & p50 (ms) & p95 (ms) \\\\",
        "\\midrule",
    ]
    sorted_rows = sorted(rows, key=lambda r: (int(r["paramset"]), int(float(r["rtt_ms"]))))
    last_ps = None
    for r in sorted_rows:
        ps = r["paramset"]
        if last_ps is not None and ps != last_ps:
            lines.append("\\midrule")
        last_ps = ps
        rtt = int(float(r["rtt_ms"]))
        tot_kb = int(r["s2s_total_bytes"]) / 1000.0
        lines.append(
            f"ML-KEM-{ps} & {rtt} & {fmt_int(r['f1_bytes'])} & {fmt_int(r['f2_bytes'])} "
            f"& {fmt_int(r['f3_bytes'])} & {tot_kb:.1f} "
            f"& {float(r['median_ms']):.2f} & {float(r['p95_ms']):.2f} \\\\"
        )
        if rtt == 35:
            macros[f"OnlineMedianRtt35_{ps}"] = f"{float(r['median_ms']):.2f}"
        if rtt == 0:
            macros[f"OnlineMedianRtt0_{ps}"] = f"{float(r['median_ms']):.2f}"
            macros[f"OnlineBytes_{ps}"] = fmt_int(r["s2s_total_bytes"])
    lines.extend(["\\bottomrule", "\\end{talltblr}", "\\end{table}"])
    (tex_dir / "table_online.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return macros


def write_rtt_figure(
    tex_dir: Path,
    online_rows: list[dict[str, str]],
    online_measured: bool,
    b4_rows: list[dict[str, str]],
    b4_measured: bool,
) -> None:
    def write_dat(path: Path, pts: list[tuple[int, float]]) -> None:
        pts_sorted = sorted(pts, key=lambda x: x[0])
        body = ["rtt_ms median_ms"] + [f"{rtt} {lat:.3f}" for rtt, lat in pts_sorted]
        path.write_text("\n".join(body) + "\n", encoding="utf-8")

    air512 = [
        (int(float(r["rtt_ms"])), float(r["median_ms"]))
        for r in online_rows
        if r["paramset"] == "512"
    ]
    air768 = [
        (int(float(r["rtt_ms"])), float(r["median_ms"]))
        for r in online_rows
        if r["paramset"] == "768"
    ]
    b4_768 = [
        (int(float(r["rtt_ms"])), float(r["median_ms"]))
        for r in b4_rows
        if r["paramset"] == "768"
    ]

    write_dat(tex_dir / "rtt_airlock_512.dat", air512)
    write_dat(tex_dir / "rtt_airlock_768.dat", air768)
    write_dat(tex_dir / "rtt_b4_768.dat", b4_768)

    o_tag = "" if online_measured else " (ref.)"
    b_tag = " (re-impl.)" if b4_measured else " (re-impl., ref.)"

    plot_lines = [
        "\\begin{figure}[htbp]",
        "\\centering",
        "\\begin{tikzpicture}",
        "\\begin{semilogyaxis}[",
        "  width=0.92\\linewidth,",
        "  height=6.8cm,",
        "  xlabel={Server-to-server RTT (ms)},",
        "  ylabel={Online decapsulation latency (ms)},",
        "  xmin=0, xmax=155,",
        "  ymin=8, ymax=25000,",
        "  xtick={0,10,35,70,100,150},",
        "  grid=both,",
        "  grid style={line width=0.2pt, draw=gray!30},",
        "  legend pos=south east,",
        "  legend cell align=left,",
        "  legend style={font=\\small, fill=white, fill opacity=0.85},",
        "]",
    ]
    if b4_768:
        plot_lines.extend(
            [
                "\\addplot[color=red!75!black, mark=triangle*, thick, dashed]",
                "  table[x=rtt_ms, y=median_ms] {tex/rtt_b4_768.dat};",
                f"\\addlegendentry{{Semi-honest baseline 768{b_tag}}}",
            ]
        )
    if air768:
        plot_lines.extend(
            [
                "\\addplot[color=blue!80!black, mark=*, thick]",
                "  table[x=rtt_ms, y=median_ms] {tex/rtt_airlock_768.dat};",
                f"\\addlegendentry{{Airlock 768 (malicious){o_tag}}}",
            ]
        )
    if air512:
        plot_lines.extend(
            [
                "\\addplot[color=teal!80!black, mark=square*, thick]",
                "  table[x=rtt_ms, y=median_ms] {tex/rtt_airlock_512.dat};",
                f"\\addlegendentry{{Airlock 512 (malicious){o_tag}}}",
            ]
        )
    plot_lines.extend(
        [
            "\\end{semilogyaxis}",
            "\\end{tikzpicture}",
            "\\caption{Online Decapsulation Latency vs. Server-to-Server RTT (1 Gbit/s, log-scale y).}",
            "\\label{fig:rtt-latency}",
            "\\end{figure}",
        ]
    )
    (tex_dir / "fig_rtt_latency.tex").write_text("\n".join(plot_lines) + "\n", encoding="utf-8")


def write_kernels_table(tex_dir: Path, rows: list[dict[str, str]], measured: bool) -> None:
    if not rows:
        return
    src_note = "Measured on this host (single thread, $\\rho=64$)." if measured else "Loaded from expected reference ($\\rho=64$)."
    # Keep representative rows: batch 27200 (independent AND) and keccak 17 (whole permutations).
    picked = [
        r
        for r in rows
        if (r["workload"] == "and" and r["batch"] == "27200")
        or (r["workload"] == "keccak" and r["batch"] == "17")
    ]
    lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\begin{talltblr}[",
        "  caption = {Single-Thread Authenticated Garbling Kernel Latency},",
        "  label = {tab:kernels},",
        f"  remark{{Note}} = {{{src_note} Values in ns/AND (median of 11 samples).}},",
        "]{colspec={lllrrr}, rowhead=1}",
        "\\toprule",
        "Backend & Mode & Workload & B/AND & Garble (ns) & Eval (ns) \\\\",
        "\\midrule",
    ]
    for r in picked:
        wl = "AND (27.2k)" if r["workload"] == "and" else "Keccak ($17\\times$)"
        lines.append(
            f"{r['backend']} & {r['mode']} & {wl} "
            f"& {float(r['payload_bytes_per_and']):.3f} "
            f"& {float(r['garble_ns_per_and']):.2f} "
            f"& {float(r['evaluate_ns_per_and']):.2f} \\\\"
        )
    lines.extend(["\\bottomrule", "\\end{talltblr}", "\\end{table}"])
    (tex_dir / "table_kernels.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_whole_table(tex_dir: Path, rows: list[dict[str, str]], measured: bool) -> None:
    if not rows:
        return
    src_note = "Measured locally with BMM post-quantum base OT." if measured else "Loaded from expected reference (BMM base OT)."
    # Group by (paramset, ssp, and_prep)
    groups: dict[tuple[str, str, str], dict[str, dict[str, str]]] = {}
    for r in rows:
        key = (r["paramset"], r["ssp"], r["and_prep"])
        groups.setdefault(key, {})[r["phase"]] = r

    lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\begin{talltblr}[",
        "  caption = {Monolithic Whole-Decapsulation Garbled Circuit Baseline},",
        "  label = {tab:whole},",
        f"  remark{{Note}} = {{{src_note} Offline combines setup and preprocessing traffic.}},",
        "]{colspec={lclrrrr}, rowhead=1}",
        "\\toprule",
        "Set & $s$ & Prep & ANDs & Offline (MB) & Online (MB) & Peak RSS (GiB) \\\\",
        "\\midrule",
    ]
    for (ps, ssp, prep), phases in sorted(
        groups.items(), key=lambda kv: (int(kv[0][0].split("-")[-1]), int(kv[0][1]), kv[0][2])
    ):
        if "preprocessing" not in phases or "online" not in phases:
            continue
        setup_b = int(phases["setup"]["total_bytes"]) if "setup" in phases else 0
        prep_b = int(phases["preprocessing"]["total_bytes"])
        on_b = int(phases["online"]["total_bytes"])
        ands = phases["preprocessing"]["and_gates"]
        rss_gib = max(int(p["peak_rss_kib"]) for p in phases.values()) / 1048576.0
        lines.append(
            f"{ps} & {ssp} & {prep} & {fmt_int(ands)} "
            f"& {(setup_b + prep_b) / 1e6:.1f} & {on_b / 1e6:.2f} & {rss_gib:.2f} \\\\"
        )
    lines.extend(["\\bottomrule", "\\end{talltblr}", "\\end{table}"])
    (tex_dir / "table_whole.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_real_table(tex_dir: Path, rows: list[dict[str, str]], measured: bool) -> dict[str, str]:
    macros: dict[str, str] = {}
    if not rows:
        return macros
    src_note = (
        "Measured with two-party preprocessing (4 workers/party)."
        if measured
        else "Loaded from expected reference (4 workers/party)."
    )
    lines = [
        "\\begin{table}[htbp]",
        "\\centering",
        "\\begin{talltblr}[",
        "  caption = {Offline Cost and Memory per Instance Size},",
        "  label = {tab:real},",
        f"  remark{{Note}} = {{{src_note} Offline MB $= 10^6$ B; RSS GB $= 1024^2$ KiB (Linux ru\\_maxrss).}},",
        "]{colspec={lrlrrrr}, rowhead=1}",
        "\\toprule",
        "Set & $B$ & Cap & Offline (MB/slot) & Offline (s/slot) & P0 RSS (GB) & P1 RSS (GB) \\\\",
        "\\midrule",
    ]
    sorted_rows = sorted(
        rows,
        key=lambda r: (int(r["paramset"]), int(r["B"]), int(r["prep_batch"])),
    )
    last_ps = None
    for r in sorted_rows:
        ps = r["paramset"]
        if last_ps is not None and ps != last_ps:
            lines.append("\\midrule")
        last_ps = ps
        b = int(r["B"])
        cap = int(r["prep_batch"])
        cap_str = "default" if cap == 0 else fmt_int(str(cap))
        off_mb = float(r["offline_bytes_per_slot"]) / 1e6
        off_s = float(r["offline_seconds"]) / float(b)
        rss_p0 = int(r["peak_rss_p0_kb"]) / 1048576.0
        rss_p1 = int(r["peak_rss_p1_kb"]) / 1048576.0
        lines.append(
            f"ML-KEM-{ps} & {b} & {cap_str} & {off_mb:.2f} & {off_s:.2f} "
            f"& {rss_p0:.2f} & {rss_p1:.2f} \\\\"
        )
        if cap == 0:
            macros[f"RealOfflineMB_{ps}_B{b}"] = f"{off_mb:.2f}"
            macros[f"RealOfflineS_{ps}_B{b}"] = f"{off_s:.2f}"
    lines.extend(["\\bottomrule", "\\end{talltblr}", "\\end{table}"])
    (tex_dir / "table_real.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return macros


def write_standalone_tex(
    results_dir: Path,
    has_kernels: bool,
    has_whole: bool,
    has_real: bool,
    has_check: bool,
) -> Path:
    tex_path = results_dir / "paper-results.tex"
    sections = [
        "\\section{Protocol Cost Model}",
        "\\input{tex/table_costs.tex}",
        "",
        "\\section{Online WAN Latency Comparison}",
        "\\input{tex/fig_rtt_latency.tex}",
        "\\input{tex/table_online.tex}",
    ]
    if has_real:
        sections.extend(["", "\\section{Offline Cost and Memory per Instance Size}", "\\input{tex/table_real.tex}"])
    if has_kernels:
        sections.extend(["", "\\section{Garbling Kernel Microbenchmarks}", "\\input{tex/table_kernels.tex}"])
    if has_whole:
        sections.extend(["", "\\section{Whole-Circuit Baseline}", "\\input{tex/table_whole.tex}"])
    if has_check:
        sections.extend(["", "\\section{Automated Verification Summary}", "\\input{tex/check.tex}"])

    doc = "\n".join(
        [
            "\\documentclass[10pt]{article}",
            "\\usepackage[margin=0.85in]{geometry}",
            "\\usepackage{booktabs}",
            "\\usepackage{tabularray}",
            "\\UseTblrLibrary{booktabs}",
            "\\usepackage{pgfplots}",
            "\\pgfplotsset{compat=1.17}",
            "\\usepackage{xcolor}",
            "\\pdfinfo{/Author () /Creator () /Producer () /Title (Airlock Reproduction Results)}",
            "\\title{Airlock: Reproduced Tables and Figures}",
            "\\author{Anonymous Artifact Evaluation}",
            "\\date{}",
            "\\begin{document}",
            "\\maketitle",
            "\\input{tex/numbers.tex}",
            "",
            *sections,
            "\\end{document}",
            "",
        ]
    )
    tex_path.write_text(doc, encoding="utf-8")
    return tex_path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results-dir", type=Path, default=Path("results"))
    ap.add_argument("--expected-dir", type=Path, default=Path("repro/expected"))
    ap.add_argument("--manifest", type=Path, default=Path("repro/manifest.json"))
    ap.add_argument("--no-compile", action="store_true")
    args = ap.parse_args()

    csv_dir = args.results_dir / "csv"
    tex_dir = args.results_dir / "tex"
    tex_dir.mkdir(parents=True, exist_ok=True)

    costs_rows, costs_meas = load_csv_with_fallback("costs.csv", csv_dir, args.expected_dir)
    online_rows, online_meas = load_csv_with_fallback("online.csv", csv_dir, args.expected_dir)
    b4_rows, b4_meas = load_csv_with_fallback("b4_schedule.csv", csv_dir, args.expected_dir)
    kernel_rows, kernel_meas = load_csv_with_fallback("kernels.csv", csv_dir, args.expected_dir)
    whole_rows, whole_meas = load_csv_with_fallback("emp_ag_whole.csv", csv_dir, args.expected_dir)
    real_rows, real_meas = load_csv_with_fallback("real.csv", csv_dir, args.expected_dir)

    macros: dict[str, str] = {}
    if costs_rows:
        macros.update(write_cost_table(tex_dir, costs_rows, costs_meas))
    if online_rows:
        macros.update(write_online_table(tex_dir, online_rows, online_meas))
    if real_rows:
        macros.update(write_real_table(tex_dir, real_rows, real_meas))
    write_rtt_figure(tex_dir, online_rows, online_meas, b4_rows, b4_meas)
    write_kernels_table(tex_dir, kernel_rows, kernel_meas)
    write_whole_table(tex_dir, whole_rows, whole_meas)

    # LaTeX macros cannot contain digits or underscores in command names.
    num_lines = ["% Generated evaluation macros"]
    digit_words = {
        "0": "Zero", "1": "One", "2": "Two", "3": "Three", "4": "Four",
        "5": "Five", "6": "Six", "7": "Seven", "8": "Eight", "9": "Nine",
    }
    for k, v in sorted(macros.items()):
        safe = "".join(digit_words.get(ch, ch) for ch in k if ch.isalnum())
        num_lines.append(f"\\newcommand{{\\{safe}}}{{{v}}}")
    (tex_dir / "numbers.tex").write_text("\n".join(num_lines) + "\n", encoding="utf-8")

    tex_path = write_standalone_tex(
        args.results_dir,
        has_kernels=bool(kernel_rows),
        has_whole=bool(whole_rows),
        has_real=bool(real_rows),
        has_check=(tex_dir / "check.tex").is_file(),
    )
    print(f"Generated {tex_path}")

    if not args.no_compile and shutil.which("latexmk"):
        print(f"Compiling {tex_path} with latexmk...", flush=True)
        cmd = [
            "latexmk",
            "-g",
            "-pdf",
            "-synctex=1",
            "-interaction=nonstopmode",
            "-halt-on-error",
            f"-outdir={args.results_dir.resolve()}",
            tex_path.name,
        ]
        tex_env = os.environ.copy()
        tex_env["TZ"] = "UTC"
        proc = subprocess.run(
            cmd,
            cwd=str(args.results_dir.resolve()),
            env=tex_env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            print(proc.stdout[-3000:], file=sys.stderr)
            print(proc.stderr[-2000:], file=sys.stderr)
            raise SystemExit(f"latexmk failed with exit code {proc.returncode}")
        pdf_path = args.results_dir / "paper-results.pdf"
        print(f"Compiled PDF: {pdf_path}")
    elif not args.no_compile:
        print("Note: latexmk not found; skipping PDF compilation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
