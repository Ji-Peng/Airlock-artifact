#!/usr/bin/env bash
# Main reproduction entry point for threshold ML-KEM decapsulation benchmarks.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

MODE="quick"
ONLY_GROUPS=""
SKIP_GROUPS=""
SETS=""
USER_SETS=""
RESULTS_DIR="results"
BUILD_DIR="build"
SEED="20261209"
NO_BUILD=0
TEX_ONLY=0
JOBS="$(nproc 2>/dev/null || echo 4)"
if [[ "$JOBS" -gt 8 ]]; then
  JOBS=8
fi

usage() {
  cat <<'EOF'
Usage: repro/run_all.sh [OPTIONS]

Modes:
  --smoke               Fast end-to-end check: build, ctest, 20 online decaps (768, RTT 0/35 ms), costs
  --quick               Quick reproduction of all implemented groups (default)
  --full                Full parameter sweep for all implemented groups

Group selection (implemented: kernels, online, baselines, costs, real):
  --only g1,g2          Run only the listed comma-separated groups
  --skip g1,g2          Skip the listed comma-separated groups
  --sets 512,768,1024   Parameter sets for online/costs/real (default: 768 smoke; 512,768 quick; 512,768,1024 full; real defaults: 512 smoke, 768 quick, 512,768,1024 full)

Other options:
  --results-dir DIR     Output directory (default: results)
  --build-dir DIR       CMake build directory (default: build)
  --seed N              Seed recorded in metadata (default: 20261209)
  --no-build            Skip CMake configure/build
  --tex-only            Skip benchmarks; only regenerate tables/PDF and check report
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --smoke) MODE="smoke"; shift ;;
    --quick) MODE="quick"; shift ;;
    --full) MODE="full"; shift ;;
    --only) ONLY_GROUPS="$2"; shift 2 ;;
    --skip) SKIP_GROUPS="$2"; shift 2 ;;
    --sets) SETS="$2"; USER_SETS="$2"; shift 2 ;;
    --results-dir) RESULTS_DIR="$2"; shift 2 ;;
    --build-dir) BUILD_DIR="$2"; shift 2 ;;
    --seed) SEED="$2"; shift 2 ;;
    --no-build) NO_BUILD=1; shift ;;
    --tex-only) TEX_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

IMPLEMENTED_GROUPS=("kernels" "online" "baselines" "costs" "real")
ALL_SPEC_GROUPS=("tests" "kat" "keygen" "flights" "aborts" "robust" "circuits" "bounds" "attacks" "modes" "online" "offline" "wan" "tput" "kernels" "baselines" "costs" "demo" "aws")

in_csv() {
  local needle="$1"
  local haystack="$2"
  [[ ",${haystack}," == *",${needle},"* ]]
}

if [[ -n "$ONLY_GROUPS" ]]; then
  IFS=',' read -ra REQUESTED <<< "$ONLY_GROUPS"
  SELECTED_GROUPS=()
  for g in "${REQUESTED[@]}"; do
    [[ -z "$g" ]] && continue
    known=0
    for ig in "${IMPLEMENTED_GROUPS[@]}"; do
      if [[ "$g" == "$ig" ]]; then
        known=1
        break
      fi
    done
    if [[ "$known" -eq 0 ]]; then
      echo "Error: group '$g' is not implemented yet. Implemented groups: ${IMPLEMENTED_GROUPS[*]}" >&2
      exit 2
    fi
    SELECTED_GROUPS+=("$g")
  done
elif [[ "$MODE" == "smoke" ]]; then
  SELECTED_GROUPS=("online" "costs")
else
  SELECTED_GROUPS=("${IMPLEMENTED_GROUPS[@]}")
fi

if [[ -n "$SKIP_GROUPS" ]]; then
  FILTERED=()
  for g in "${SELECTED_GROUPS[@]}"; do
    if ! in_csv "$g" "$SKIP_GROUPS"; then
      FILTERED+=("$g")
    fi
  done
  SELECTED_GROUPS=("${FILTERED[@]}")
fi

if [[ -z "$SETS" ]]; then
  if [[ "$MODE" == "smoke" ]]; then
    SETS="768"
  elif [[ "$MODE" == "full" ]]; then
    SETS="512,768,1024"
  else
    SETS="512,768"
  fi
fi

mkdir -p "$RESULTS_DIR/csv" "$RESULTS_DIR/raw" "$RESULTS_DIR/tex"

T_START="$(date +%s)"
declare -A GROUP_SECONDS=()
RUN_LOG=()
SKIP_LOG=()

echo "=== Airlock Artifact Reproduction ==="
echo "Mode: $MODE | Sets: $SETS | Seed: $SEED | Results: $RESULTS_DIR"
echo "Selected groups: ${SELECTED_GROUPS[*]:-none}"
echo

echo "--- Step 1: Prerequisites and environment ---"
"$SCRIPT_DIR/setup.sh" --check

if [[ "$TEX_ONLY" -eq 0 ]]; then
  need_build=0
  if [[ "$MODE" == "smoke" ]]; then
    need_build=1
  else
    for g in "${SELECTED_GROUPS[@]}"; do
      if [[ "$g" == "kernels" || "$g" == "online" || "$g" == "baselines" || "$g" == "real" ]]; then
        need_build=1
        break
      fi
    done
  fi

  if [[ "$need_build" -eq 1 && "$NO_BUILD" -eq 0 ]]; then
    echo
    echo "--- Step 2: Build (Release) ---"
    t0="$(date +%s)"
    cmake -S "$REPO_ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
    cmake --build "$BUILD_DIR" -j"$JOBS"
    t1="$(date +%s)"
    GROUP_SECONDS["build"]=$((t1 - t0))
  fi

  "$SCRIPT_DIR/env_report.sh" --build-dir "$BUILD_DIR" --out "$RESULTS_DIR/env.txt"
  echo "Wrote anonymous environment report to $RESULTS_DIR/env.txt"

  if [[ "$MODE" == "smoke" && -z "$ONLY_GROUPS" ]]; then
    echo
    echo "--- Step 2b: Unit and integration tests (ctest) ---"
    t0="$(date +%s)"
    ctest --test-dir "$BUILD_DIR" --output-on-failure -j4 -E '^(real_|online_real)'
    t1="$(date +%s)"
    GROUP_SECONDS["ctest"]=$((t1 - t0))
    RUN_LOG+=("ctest")
  fi

  for g in "${SELECTED_GROUPS[@]}"; do
    echo
    echo "--- Group: $g ---"
    t0="$(date +%s)"
    case "$g" in
      kernels)
        mkdir -p "$RESULTS_DIR/raw/kernels"
        if command -v taskset >/dev/null 2>&1; then
          taskset -c 0 env GC_RHO=64 "$BUILD_DIR/gc_bench" > "$RESULTS_DIR/csv/kernels.csv" 2> "$RESULTS_DIR/raw/kernels/gc_bench.stderr.log"
        else
          GC_RHO=64 "$BUILD_DIR/gc_bench" > "$RESULTS_DIR/csv/kernels.csv" 2> "$RESULTS_DIR/raw/kernels/gc_bench.stderr.log"
        fi
        cp "$RESULTS_DIR/csv/kernels.csv" "$RESULTS_DIR/raw/kernels/kernels.csv"
        echo "Wrote $(wc -l < "$RESULTS_DIR/csv/kernels.csv") lines to $RESULTS_DIR/csv/kernels.csv"
        ;;
      online)
        if [[ "$MODE" == "smoke" ]]; then
          rtts="0,35"
          queries=20
        elif [[ "$MODE" == "full" ]]; then
          rtts="0,10,35,70,100,150"
          queries=15
        else
          rtts="0,10,35,70,100,150"
          queries=15
        fi
        python3 "$SCRIPT_DIR/run_online.py" \
          --build-dir "$BUILD_DIR" \
          --sets "$SETS" \
          --rtts "$rtts" \
          --bw-mbps 1000 \
          --queries "$queries" \
          --csv-out "$RESULTS_DIR/csv/online.csv" \
          --real-csv-out "$RESULTS_DIR/csv/online_real.csv" \
          --raw-dir "$RESULTS_DIR/raw/online"
        ;;
      baselines)
        python3 "$SCRIPT_DIR/run_baselines.py" \
          --build-dir "$BUILD_DIR" \
          --mode "$MODE" \
          --b4-paramset 768 \
          --bw-mbps 1000 \
          --raw-dir "$RESULTS_DIR/raw/baselines" \
          --csv-dir "$RESULTS_DIR/csv"
        ;;
      costs)
        python3 "$SCRIPT_DIR/run_costs.py" \
          --sets "512,768,1024" \
          --modes "E,A,Z" \
          --csv-out "$RESULTS_DIR/csv/costs.csv" \
          --json-out "$RESULTS_DIR/raw/costs/costs.json"
        ;;
      real)
        real_args=(
          --build-dir "$BUILD_DIR"
          --mode "$MODE"
          --workers 4
          --csv-out "$RESULTS_DIR/csv/real.csv"
          --raw-dir "$RESULTS_DIR/raw/real"
        )
        if [[ -n "$USER_SETS" ]]; then
          real_args+=(--sets "$USER_SETS")
        fi
        python3 "$SCRIPT_DIR/run_real.py" "${real_args[@]}"
        ;;
    esac
    t1="$(date +%s)"
    GROUP_SECONDS["$g"]=$((t1 - t0))
    RUN_LOG+=("$g")
  done
else
  "$SCRIPT_DIR/env_report.sh" --build-dir "$BUILD_DIR" --out "$RESULTS_DIR/env.txt"
fi

echo
echo "--- Step 3: Check results against repro/expected/ ---"
check_rc=0
python3 "$SCRIPT_DIR/check_results.py" \
  --mode "$MODE" \
  --results-dir "$RESULTS_DIR" \
  --expected-dir "$SCRIPT_DIR/expected" \
  --manifest "$SCRIPT_DIR/manifest.json" || check_rc=$?

echo
echo "--- Step 4: Generate LaTeX tables, figures, and PDF ---"
python3 "$SCRIPT_DIR/gen_tables.py" \
  --results-dir "$RESULTS_DIR" \
  --expected-dir "$SCRIPT_DIR/expected" \
  --manifest "$SCRIPT_DIR/manifest.json"

echo
echo "--- Step 5: Anonymity check on generated results ---"
anon_rc=0
"$SCRIPT_DIR/anon_check.sh" --scope results --results-dir "$RESULTS_DIR" || anon_rc=$?

T_END="$(date +%s)"
WALL_TOTAL=$((T_END - T_START))

echo
echo "=== Reproduction Summary ==="
echo "Mode:        $MODE"
echo "Wall time:   ${WALL_TOTAL}s"
for k in build ctest kernels online baselines costs real; do
  if [[ -n "${GROUP_SECONDS[$k]:-}" ]]; then
    printf '  %-10s %ss\n' "$k:" "${GROUP_SECONDS[$k]}"
  fi
done
echo "Groups run:  ${RUN_LOG[*]:-none}"
not_run=()
for ig in "${IMPLEMENTED_GROUPS[@]}"; do
  found=0
  for rg in "${RUN_LOG[@]:-}"; do
    [[ "$ig" == "$rg" ]] && found=1 && break
  done
  [[ "$found" -eq 0 ]] && not_run+=("$ig")
done
if [[ "${#not_run[@]}" -gt 0 ]]; then
  echo "Not run:     ${not_run[*]} (excluded by mode/flags)"
fi
echo "Check report: $RESULTS_DIR/check_report.md"
if [[ -f "$RESULTS_DIR/paper-results.pdf" ]]; then
  echo "Generated PDF: $RESULTS_DIR/paper-results.pdf"
else
  echo "Generated TeX: $RESULTS_DIR/paper-results.tex (PDF not compiled)"
fi
echo "Check status: $([[ "$check_rc" -eq 0 ]] && echo PASS || echo FAIL)"
echo "Anon status:  $([[ "$anon_rc" -eq 0 ]] && echo PASS || echo FAIL)"

if [[ "$check_rc" -ne 0 || "$anon_rc" -ne 0 ]]; then
  exit 1
fi
exit 0
