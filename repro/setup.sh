#!/usr/bin/env bash
# Check host prerequisites and CPU ISA flags for building and reproducing
# threshold ML-KEM decapsulation benchmarks.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: repro/setup.sh [--check] [--help]

Checks required and optional build/reproduction tools, CPU ISA extensions,
core count, memory, and disk space. Exits non-zero if any required tool is
missing. Never modifies system packages or requires root.
EOF
}

case "${1:-}" in
  ""|--check) ;;
  -h|--help) usage; exit 0 ;;
  *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
esac

missing_req=0
missing_opt=0

ok()   { printf '  [OK]   %s\n' "$1"; }
warn() { printf '  [WARN] %s\n' "$1"; missing_opt=$((missing_opt + 1)); }
fail() { printf '  [FAIL] %s\n' "$1"; missing_req=$((missing_req + 1)); }

ver_ge() {
  # Returns 0 if version $1 >= $2 (dot-separated integers).
  python3 - "$1" "$2" <<'PY' 2>/dev/null
import sys
def parse(v):
    out = []
    for part in v.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out)
sys.exit(0 if parse(sys.argv[1]) >= parse(sys.argv[2]) else 1)
PY
}

echo "=== Host platform and resources ==="
arch="$(uname -m)"
printf '  Kernel/Arch: %s\n' "$(uname -srm)"
cores="$(nproc 2>/dev/null || echo 1)"
printf '  Logical CPUs: %s\n' "$cores"
if [[ -r /proc/meminfo ]]; then
  mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
  mem_gb="$(awk -v k="$mem_kb" 'BEGIN {printf "%.1f", k/1048576.0}')"
  printf '  Memory: %s GiB\n' "$mem_gb"
fi
if command -v df >/dev/null 2>&1; then
  avail_kb="$(df -Pk . | awk 'NR==2 {print $4}')"
  avail_gb="$(awk -v k="$avail_kb" 'BEGIN {printf "%.1f", k/1048576.0}')"
  printf '  Free disk (cwd): %s GiB\n' "$avail_gb"
fi

echo
echo "=== CPU ISA extensions ==="
cpu_model="unknown"
cpu_flags=""
if [[ -r /proc/cpuinfo ]]; then
  cpu_model="$(awk -F: '/^(model name|Model)/ {sub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo || true)"
  cpu_flags="$(awk -F: '/^(flags|Features)/ {print $2; exit}' /proc/cpuinfo || true)"
fi
printf '  CPU model: %s\n' "${cpu_model:-unknown}"

has_flag() {
  [[ " $cpu_flags " == *" $1 "* ]]
}

if [[ "$arch" == "x86_64" || "$arch" == "amd64" ]]; then
  found=()
  for f in avx2 aes pclmulqdq avx512f avx512bw avx512dq vaes vpclmulqdq; do
    if has_flag "$f"; then
      found+=("$f")
    fi
  done
  printf '  Relevant x86_64 flags: %s\n' "${found[*]:-none}"
  if has_flag vaes && has_flag avx512f && has_flag avx512bw && has_flag avx512dq; then
    ok "Fast path: vaes-avx512 (garbling) + avx2 (lattice)"
  elif has_flag avx2 && has_flag aes; then
    ok "Fast path: aesni-avx2 (garbling) + avx2 (lattice)"
  else
    warn "No AVX2/AES-NI detected; portable scalar C fallback will be used (slower)"
  fi
elif [[ "$arch" == "aarch64" || "$arch" == "arm64" ]]; then
  found=()
  for f in asimd aes pmull sha3; do
    if has_flag "$f"; then
      found+=("$f")
    fi
  done
  printf '  Relevant AArch64 flags: %s\n' "${found[*]:-none}"
  if has_flag asimd && has_flag aes; then
    ok "Fast path: neon-aes (garbling) + neon (lattice)"
  else
    warn "No NEON/AES detected; portable scalar C fallback will be used (slower)"
  fi
else
  warn "Unrecognised architecture '$arch'; portable scalar C fallback will be used"
fi

echo
echo "=== Required toolchain ==="
if command -v python3 >/dev/null 2>&1; then
  py_ver="$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:3])))')"
  if ver_ge "$py_ver" "3.10.0"; then
    ok "python3 $py_ver (>= 3.10, standard library only)"
  else
    fail "python3 $py_ver found, but >= 3.10 is required (no-root: install via conda/micromamba or pyenv)"
  fi
else
  fail "python3 not found (no-root: install via conda/micromamba or pyenv)"
fi

cc_bin=""
if command -v gcc >/dev/null 2>&1; then
  cc_bin="gcc"
elif command -v clang >/dev/null 2>&1; then
  cc_bin="clang"
elif command -v cc >/dev/null 2>&1; then
  cc_bin="cc"
fi
if [[ -n "$cc_bin" ]]; then
  ok "C compiler: $($cc_bin --version | head -n 1)"
else
  fail "No C11 compiler (gcc or clang) found (no-root: conda/spack/nix)"
fi

if command -v cmake >/dev/null 2>&1; then
  cm_ver="$(cmake --version | awk 'NR==1 {print $3}')"
  if ver_ge "$cm_ver" "3.20.0"; then
    ok "cmake $cm_ver (>= 3.20; >= 3.25 needed for optional GC_PREP=ON)"
  else
    fail "cmake $cm_ver found, but >= 3.20 is required (no-root: pip install --user cmake or official tarball)"
  fi
else
  fail "cmake not found (no-root: pip install --user cmake or official tarball)"
fi

if command -v make >/dev/null 2>&1 || command -v ninja >/dev/null 2>&1; then
  ok "Build tool: $(command -v ninja >/dev/null 2>&1 && echo ninja || echo make)"
else
  fail "Neither make nor ninja found"
fi

echo
echo "=== Optional tools ==="
if command -v g++ >/dev/null 2>&1; then
  ok "C++ compiler: $(g++ --version | head -n 1) (for GC_PREP / emp-ag baseline)"
elif command -v clang++ >/dev/null 2>&1; then
  ok "C++ compiler: $(clang++ --version | head -n 1)"
else
  warn "No C++20 compiler found (only needed for GC_PREP=ON and emp-ag baseline)"
fi

if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libcrypto; then
  ok "OpenSSL libcrypto: $(pkg-config --modversion libcrypto)"
elif [[ -f /usr/include/openssl/evp.h ]]; then
  ok "OpenSSL headers found (/usr/include/openssl/evp.h)"
else
  warn "OpenSSL development headers not found (needed for conversion/preprocessing targets)"
fi

if command -v taskset >/dev/null 2>&1; then
  ok "taskset available (core pinning)"
else
  warn "taskset not found (util-linux; optional core pinning)"
fi

if command -v latexmk >/dev/null 2>&1 && command -v pdflatex >/dev/null 2>&1; then
  if kpsewhich tabularray.sty >/dev/null 2>&1 && kpsewhich pgfplots.sty >/dev/null 2>&1; then
    ok "TeX toolchain: latexmk + pdflatex + tabularray + pgfplots"
  else
    warn "latexmk/pdflatex found, but tabularray.sty or pgfplots.sty is missing (PDF compile may fail; no-root: TinyTeX)"
  fi
else
  warn "latexmk/pdflatex not found (results/paper-results.tex will be generated but not compiled; no-root: TinyTeX)"
fi

if command -v pdfinfo >/dev/null 2>&1; then
  ok "pdfinfo available (PDF metadata anonymity check)"
else
  warn "pdfinfo not found (poppler-utils; PDF metadata check skipped)"
fi

echo
if [[ "$missing_req" -gt 0 ]]; then
  echo "SETUP CHECK: FAIL ($missing_req required item(s) missing, $missing_opt optional warning(s))"
  exit 1
fi
echo "SETUP CHECK: PASS ($missing_opt optional warning(s))"
exit 0
