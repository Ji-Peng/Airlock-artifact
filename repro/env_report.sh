#!/usr/bin/env bash
# Emit an anonymous environment report (no hostname, username, IP address,
# absolute paths, or local timezone).
set -euo pipefail

build_dir="build"
out_file=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-dir) build_dir="$2"; shift 2 ;;
    --out) out_file="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: repro/env_report.sh [--build-dir DIR] [--out FILE]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

emit() {
  echo "utc_timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel_arch: $(uname -srm)"

  local model="unknown"
  local flags="none"
  local sockets="unknown"
  local cores_per_socket="unknown"
  local threads_per_core="unknown"
  local logical_cpus
  logical_cpus="$(nproc 2>/dev/null || echo unknown)"

  if [[ -r /proc/cpuinfo ]]; then
    model="$(awk -F: '/^(model name|Model)/ {sub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo || true)"
    local raw_flags
    raw_flags="$(awk -F: '/^(flags|Features)/ {print $2; exit}' /proc/cpuinfo || true)"
    local kept=()
    for f in avx2 aes pclmulqdq avx512f avx512bw avx512dq vaes vpclmulqdq asimd pmull sha3; do
      if [[ " $raw_flags " == *" $f "* ]]; then
        kept+=("$f")
      fi
    done
    flags="${kept[*]:-none}"
  fi

  if command -v lscpu >/dev/null 2>&1; then
    sockets="$(LC_ALL=C lscpu | awk -F: '/^Socket\(s\):/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' || true)"
    cores_per_socket="$(LC_ALL=C lscpu | awk -F: '/^Core\(s\) per socket:/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' || true)"
    threads_per_core="$(LC_ALL=C lscpu | awk -F: '/^Thread\(s\) per core:/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' || true)"
  fi

  echo "cpu_model: ${model:-unknown}"
  echo "logical_cpus: $logical_cpus"
  echo "sockets: ${sockets:-unknown}"
  echo "cores_per_socket: ${cores_per_socket:-unknown}"
  echo "threads_per_core: ${threads_per_core:-unknown}"
  echo "isa_flags: $flags"

  if [[ -r /proc/meminfo ]]; then
    local mem_kb
    mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
    awk -v k="$mem_kb" 'BEGIN {printf "memory_gib: %.2f\n", k/1048576.0}'
  fi

  local gov="unreadable"
  if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]]; then
    gov="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
  fi
  echo "cpu_governor: $gov"

  local turbo="unreadable"
  if [[ -r /sys/devices/system/cpu/intel_pstate/no_turbo ]]; then
    local nt
    nt="$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)"
    turbo="$([[ "$nt" == "0" ]] && echo enabled || echo disabled)"
  elif [[ -r /sys/devices/system/cpu/cpufreq/boost ]]; then
    local b
    b="$(cat /sys/devices/system/cpu/cpufreq/boost)"
    turbo="$([[ "$b" == "1" ]] && echo enabled || echo disabled)"
  fi
  echo "cpu_turbo: $turbo"

  local cur_mhz="unreadable"
  local max_mhz="unreadable"
  if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq ]]; then
    cur_mhz="$(awk '{printf "%.0f", $1/1000.0}' /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq)"
  fi
  if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq ]]; then
    max_mhz="$(awk '{printf "%.0f", $1/1000.0}' /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq)"
  fi
  echo "cpu_cur_mhz: $cur_mhz"
  echo "cpu_max_mhz: $max_mhz"

  if [[ -r /proc/loadavg ]]; then
    echo "load_avg: $(awk '{print $1, $2, $3}' /proc/loadavg)"
  fi

  echo "cc_version: $( (cc --version 2>/dev/null || gcc --version 2>/dev/null || clang --version 2>/dev/null || echo unavailable) | head -n 1 )"
  echo "cmake_version: $(cmake --version 2>/dev/null | head -n 1 || echo unavailable)"
  echo "python3_version: $(python3 --version 2>/dev/null || echo unavailable)"
  echo "openssl_version: $(openssl version 2>/dev/null || echo unavailable)"
  echo "latexmk: $(command -v latexmk >/dev/null 2>&1 && echo available || echo absent)"

  echo "binary_sha256:"
  local any_bin=0
  for bin in gc_bench tdec_online tdec_real b4_schedule mlkem_bench lattice_bench; do
    if [[ -f "$build_dir/$bin" ]]; then
      local digest
      digest="$(sha256sum "$build_dir/$bin" | awk '{print $1}')"
      printf '  %s: %s\n' "$bin" "$digest"
      any_bin=1
    fi
  done
  if [[ "$any_bin" -eq 0 ]]; then
    echo "  none"
  fi
}

if [[ -n "$out_file" ]]; then
  mkdir -p "$(dirname "$out_file")"
  emit > "$out_file"
else
  emit
fi
