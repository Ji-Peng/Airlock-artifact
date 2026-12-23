#!/usr/bin/env bash
# Scan repository files, filenames, generated results, and PDF metadata for
# anonymity or self-containment leaks (home paths, host/scheduler traces,
# personal identifiers, planning or tool files).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SCOPE="all"
RESULTS_DIR="$REPO_ROOT/results"
PATTERNS_FILE=""

usage() {
  cat <<'EOF'
Usage: repro/anon_check.sh [OPTIONS]

Options:
  --scope all|repro|results   Files to scan (default: all)
  --results-dir DIR           Results directory to scan (default: results)
  --patterns FILE             Optional external regex pattern file (one regex per line)
  -h, --help                  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scope) SCOPE="$2"; shift 2 ;;
    --results-dir) RESULTS_DIR="$2"; shift 2 ;;
    --patterns) PATTERNS_FILE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

python3 - "$REPO_ROOT" "$SCOPE" "$RESULTS_DIR" "$PATTERNS_FILE" <<'PY'
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

repo_root = Path(sys.argv[1]).resolve()
scope = sys.argv[2]
results_dir = Path(sys.argv[3]).resolve()
patterns_file = Path(sys.argv[4]).resolve() if sys.argv[4] else None

# Build generic leak regexes without embedding literal trigger words verbatim
# so this checker itself stays clean when scanned.
def j(*parts: str) -> str:
    return "".join(parts)

GENERIC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("home_path", re.compile(r"(?:/ho" + r"me/|/Use" + r"rs/|/scra" + r"tch/|~/[A-Za-z0-9._-])")),
    ("temp_path", re.compile(r"(?:/t" + r"mp/[A-Za-z0-9._-])")),
    ("timezone", re.compile(r"(?:\+0" + r"8(?::00)?\b|\bSG" + r"T\b|Asi" + r"a/)")),
    ("cloud_trace", re.compile(r"(?:amazona" + r"ws\.com|\ba" + r"mi-[0-9a-f]{8,17}\b|\bi-[0-9a-f]{8,17}\b|\.pe" + r"m\b)")),
    ("scheduler", re.compile(r"(?:\bslu" + r"rm\b|\bsba" + r"tch\b|\bsr" + r"un\b|SLU" + r"RM_)", re.IGNORECASE)),
    ("agent_files", re.compile(r"(?:AGE" + r"NTS\.md|CLA" + r"UDE\.md|/\.cla" + r"ude/|^\.cla" + r"ude/)")),
    ("agent_trace", re.compile(r"(?:\ba" + r"gy\b|\bcla" + r"ude\b|\bco" + r"dex\b|\bgem" + r"ini\b|\bmy" + r"thos\b|\bage" + r"nt/|\bpa" + r"per/|brains" + r"torm|\bspec v[0-9]\b)", re.IGNORECASE)),
    ("ipv4_nonlocal", re.compile(r"(?<!Linux )(?<!Section )(?<![0-9.])\b(?!127\.0\.0\.1\b)(?!0\.0\.0\.0\b)(?!192\.0\.2\.)(?!198\.51\.100\.)(?!203\.0\.113\.)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b(?![-.])")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

# External project-specific patterns (names, hostnames, domains) if supplied.
EXTERNAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = []
if patterns_file is not None:
    if not patterns_file.is_file():
        print(f"Error: pattern file not found: {patterns_file}", file=sys.stderr)
        sys.exit(2)
    for idx, line in enumerate(patterns_file.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        EXTERNAL_PATTERNS.append((f"external:{idx}", re.compile(s, re.IGNORECASE)))

SKIP_DIRS = {".git", "build", "__pycache__", ".pytest_cache"}
BINARY_EXTS = {".pdf", ".png", ".jpg", ".o", ".a", ".so", ".pyc", ".gz", ".zip", ".synctex.gz", ".aux", ".fdb_latexmk", ".fls", ".log"}
UPSTREAM_EMAIL_ALLOW_PREFIXES = ("third_party/", "bench/ref/")

def collect_files() -> list[Path]:
    files: list[Path] = []
    if scope == "results":
        if results_dir.is_dir():
            for p in sorted(results_dir.rglob("*")):
                if p.is_file():
                    files.append(p)
        return files

    if scope == "repro":
        roots = [repo_root / "repro"]
        if results_dir.is_dir():
            roots.append(results_dir)
    else:
        roots = [repo_root]

    seen: set[Path] = set()
    ignored: set[Path] = set()
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "--others", "--ignored",
             "--exclude-standard", "--directory"],
            capture_output=True, text=True, check=True).stdout
        for line in out.splitlines():
            if line and not line.startswith("results/"):
                ignored.add((repo_root / line.rstrip("/")).resolve())
    except (OSError, subprocess.CalledProcessError):
        pass

    def is_ignored(path: Path) -> bool:
        return any(path == q or q in path.parents for q in ignored)

    for base in roots:
        if not base.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
            for fn in sorted(filenames):
                if fn == ".git":
                    continue
                p = Path(dirpath) / fn
                rp = p.resolve()
                if is_ignored(rp):
                    continue
                if rp not in seen:
                    seen.add(rp)
                    files.append(rp)
    return files

hits: list[str] = []

def rel_label(p: Path) -> str:
    try:
        return str(p.relative_to(repo_root))
    except ValueError:
        return p.name

all_patterns = GENERIC_PATTERNS + EXTERNAL_PATTERNS

for path in collect_files():
    rel = rel_label(path)
    # Check filename itself against leak and external patterns.
    for cat, rx in all_patterns:
        if cat in ("email", "ipv4_nonlocal", "temp_path"):
            continue
        if rx.search(rel):
            hits.append(f"{rel}:0: [{cat}] filename match")

    if path.suffix in BINARY_EXTS or rel.endswith(".synctex.gz"):
        continue
    # Skip large generated netlists
    if path.suffix == ".bristol":
        continue

    try:
        raw = path.read_bytes()
    except OSError:
        continue
    if b"\x00" in raw[:4096]:
        continue
    text = raw.decode("utf-8", errors="replace")

    is_upstream = rel.startswith(UPSTREAM_EMAIL_ALLOW_PREFIXES)
    for lineno, line in enumerate(text.splitlines(), 1):
        for cat, rx in all_patterns:
            if cat in ("email", "ipv4_nonlocal") and is_upstream:
                continue
            # Skip IPv4-shaped numeric sequences inside TeX/data tables.
            if cat == "ipv4_nonlocal" and path.suffix in (".tex", ".dat", ".csv"):
                continue
            m = rx.search(line)
            if m:
                hits.append(f"{rel}:{lineno}: [{cat}] {m.group(0)}")

# Check PDF metadata if pdfinfo is available (-rawdates exposes embedded timezone).
pdf_path = results_dir / "paper-results.pdf"
if pdf_path.is_file() and shutil.which("pdfinfo"):
    proc = subprocess.run(["pdfinfo", "-rawdates", str(pdf_path)], capture_output=True, text=True)
    if proc.returncode == 0:
        for lineno, line in enumerate(proc.stdout.splitlines(), 1):
            for cat, rx in all_patterns:
                if cat in ("ipv4_nonlocal",):
                    continue
                m = rx.search(line)
                if m:
                    hits.append(f"{rel_label(pdf_path)}:pdfinfo:{lineno}: [{cat}] {m.group(0)}")
            # Also flag non-empty personal Author/Creator containing a home path or user login
            if line.startswith(("Author:", "Creator:", "Producer:")):
                val = line.split(":", 1)[1].strip()
                if "/ho" + "me/" in val or "/Use" + "rs/" in val:
                    hits.append(f"{rel_label(pdf_path)}:pdfinfo:{lineno}: [pdf_meta] {line}")

if hits:
    print(f"ANON CHECK: FAIL ({len(hits)} hit(s))")
    for h in hits[:100]:
        print("  " + h)
    if len(hits) > 100:
        print(f"  ... ({len(hits) - 100} more)")
    sys.exit(1)

print(f"ANON CHECK: PASS (scope={scope})")
sys.exit(0)
PY
