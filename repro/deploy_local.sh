#!/usr/bin/env bash
# Local three-process deployment test on loopback: two airlockd server
# daemons (party 0 and party 1) with pipelined background offline
# preprocessing and one airlock_client requester.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PARAMSET="768"
SLOTS="2"
QUERIES="6"
WORKERS="4"
MODE="E"
PREP_BATCH="0"
REFILL_AT=""
INTERVAL_MS="10000"
MAX_LATENCY_MS="1000"
INVALID_FRACTION="0.0"
BUILD_DIR="$REPO_ROOT/build"
CIRCUIT_DIR=""
READY_TIMEOUT="180"

usage() {
  cat <<'EOF'
Usage: repro/deploy_local.sh [OPTIONS]

Options:
  --paramset 512|768|1024   ML-KEM parameter set (default: 768)
  --slots B                 Slots per instance (default: 2)
  --queries N               Total requester queries (default: 6)
  --workers W               Preprocessing worker threads (default: 4)
  --mode E|A                Protocol mode: E (garbled) or A (proof-carrying) (default: E)
  --prep-batch N            Optional triple bank cap (default: 0)
  --refill-at N             Low-water mark for background refill (default: daemon B/2)
  --interval-ms MS          Delay between consecutive client queries (default: 10000)
  --max-latency-ms MS       Maximum allowed per-query latency in ms (default: 1000)
  --invalid-fraction F      Fraction of invalid ciphertexts (default: 0.0)
  --build-dir DIR           CMake build directory (default: <repo>/build)
  --circuit-dir DIR         Circuit directory (default: <build>/online_circuits)
  --ready-timeout SEC       Max seconds to wait for daemons (default: 180)
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --paramset) PARAMSET="$2"; shift 2 ;;
    --slots) SLOTS="$2"; shift 2 ;;
    --queries) QUERIES="$2"; shift 2 ;;
    --workers) WORKERS="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --prep-batch) PREP_BATCH="$2"; shift 2 ;;
    --refill-at) REFILL_AT="$2"; shift 2 ;;
    --interval-ms) INTERVAL_MS="$2"; shift 2 ;;
    --max-latency-ms) MAX_LATENCY_MS="$2"; shift 2 ;;
    --invalid-fraction) INVALID_FRACTION="$2"; shift 2 ;;
    --build-dir) BUILD_DIR="$2"; shift 2 ;;
    --circuit-dir) CIRCUIT_DIR="$2"; shift 2 ;;
    --ready-timeout) READY_TIMEOUT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$MODE" != "E" && "$MODE" != "A" ]]; then
  echo "Invalid --mode: $MODE (expected E or A)" >&2
  exit 2
fi

if [[ -z "$CIRCUIT_DIR" ]]; then
  CIRCUIT_DIR="$BUILD_DIR/online_circuits"
fi

AIRLOCKD="$BUILD_DIR/airlockd"
CLIENT="$BUILD_DIR/airlock_client"

if [[ ! -x "$AIRLOCKD" || ! -x "$CLIENT" ]]; then
  echo "Missing binaries: expected $AIRLOCKD and $CLIENT" >&2
  exit 1
fi

SLUG="ml_kem_${PARAMSET}"
CIRCUITS_OK=1
for prefix in alpha_online beta_j beta_tail binding keygen beta_tail_server; do
  if [[ ! -f "$CIRCUIT_DIR/${prefix}_${SLUG}.bristol" || ! -f "$CIRCUIT_DIR/${prefix}_${SLUG}.layout.json" ]]; then
    CIRCUITS_OK=0
    break
  fi
done

if [[ "$CIRCUITS_OK" -eq 0 ]]; then
  mkdir -p "$CIRCUIT_DIR"
  PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" \
    python3 -m tools.circuits online --paramset "$PARAMSET" --export-dir "$CIRCUIT_DIR"
fi

WORKDIR="$(mktemp -d)"
P0_PID=""
P1_PID=""

cleanup() {
  local rc=$?
  for pid in "$P0_PID" "$P1_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
  for pid in "$P0_PID" "$P1_PID"; do
    if [[ -n "$pid" ]]; then
      for _ in $(seq 1 50); do
        if ! kill -0 "$pid" 2>/dev/null; then
          break
        fi
        sleep 0.1
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$WORKDIR"
  return "$rc"
}
trap cleanup EXIT INT TERM

# Reserve 12 contiguous ports (two 6-port peer banks: base+1..base+5 and
# base+7..base+11) plus two distinct requester ports.
read -r BASE_PORT REQ_P0_PORT REQ_P1_PORT < <(
python3 - <<'PY'
import socket

def pick_ports():
    for _ in range(128):
        socks = []
        try:
            s0 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s0.bind(("0.0.0.0", 0))
            base = s0.getsockname()[1]
            socks.append(s0)
            if base > 65515:
                continue
            ok = True
            for off in range(1, 12):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s.bind(("0.0.0.0", base + off))
                    socks.append(s)
                except OSError:
                    s.close()
                    ok = False
                    break
            if not ok:
                continue
            r0 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            r0.bind(("127.0.0.1", 0))
            socks.append(r0)
            req0 = r0.getsockname()[1]
            r1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            r1.bind(("127.0.0.1", 0))
            socks.append(r1)
            req1 = r1.getsockname()[1]
            ports = set(range(base, base + 12)) | {req0, req1}
            if len(ports) == 14:
                print(base, req0, req1)
                return
        finally:
            for s in socks:
                s.close()
    raise SystemExit("failed to reserve free ports")

pick_ports()
PY
)

mkdir -p "$WORKDIR/p0_store" "$WORKDIR/p0_counter" "$WORKDIR/p1_store" "$WORKDIR/p1_counter"
EK_FILE="$WORKDIR/ek.bin"
P0_LOG="$WORKDIR/p0.log"
P1_LOG="$WORKDIR/p1.log"
P0_ERR="$WORKDIR/p0.err"
P1_ERR="$WORKDIR/p1.err"
CLIENT_LOG="$WORKDIR/client.log"

EXTRA_ARGS=(--mode "$MODE")
if [[ "$PREP_BATCH" != "0" ]]; then
  EXTRA_ARGS+=(--prep-batch "$PREP_BATCH")
fi
if [[ -n "$REFILL_AT" ]]; then
  EXTRA_ARGS+=(--refill-at "$REFILL_AT")
fi

"$AIRLOCKD" \
  --party 0 \
  --peer 127.0.0.1 \
  --port "$BASE_PORT" \
  --paramset "$PARAMSET" \
  --slots "$SLOTS" \
  --workers "$WORKERS" \
  --circuit-dir "$CIRCUIT_DIR" \
  --store-dir "$WORKDIR/p0_store" \
  --counter-dir "$WORKDIR/p0_counter" \
  --listen-requester "$REQ_P0_PORT" \
  --bind-requester 127.0.0.1 \
  --key "$WORKDIR/p0.key" \
  --ek-out "$EK_FILE" \
  "${EXTRA_ARGS[@]}" \
  >"$P0_LOG" 2>"$P0_ERR" &
P0_PID=$!

"$AIRLOCKD" \
  --party 1 \
  --peer 127.0.0.1 \
  --port "$BASE_PORT" \
  --paramset "$PARAMSET" \
  --slots "$SLOTS" \
  --workers "$WORKERS" \
  --circuit-dir "$CIRCUIT_DIR" \
  --store-dir "$WORKDIR/p1_store" \
  --counter-dir "$WORKDIR/p1_counter" \
  --listen-requester "$REQ_P1_PORT" \
  --bind-requester 127.0.0.1 \
  --key "$WORKDIR/p1.key" \
  "${EXTRA_ARGS[@]}" \
  >"$P1_LOG" 2>"$P1_ERR" &
P1_PID=$!

# Wait until KeyGen and the first instance offline phase complete on both daemons.
READY=0
DEADLINE=$((SECONDS + READY_TIMEOUT))
while [[ $SECONDS -lt $DEADLINE ]]; do
  if ! kill -0 "$P0_PID" 2>/dev/null || ! kill -0 "$P1_PID" 2>/dev/null; then
    echo "Daemon exited prematurely during startup" >&2
    echo "--- p0 stderr ---" >&2; cat "$P0_ERR" >&2 || true
    echo "--- p1 stderr ---" >&2; cat "$P1_ERR" >&2 || true
    echo "--- p0 stdout ---" >&2; cat "$P0_LOG" >&2 || true
    echo "--- p1 stdout ---" >&2; cat "$P1_LOG" >&2 || true
    exit 1
  fi
  if [[ -s "$EK_FILE" ]] && \
     grep -q '"event":"instance".*"ok":true' "$P0_LOG" 2>/dev/null && \
     grep -q '"event":"instance".*"ok":true' "$P1_LOG" 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.2
done

if [[ "$READY" -ne 1 ]]; then
  echo "Timed out waiting for daemons to finish first instance offline" >&2
  echo "--- p0 stderr ---" >&2; cat "$P0_ERR" >&2 || true
  echo "--- p1 stderr ---" >&2; cat "$P1_ERR" >&2 || true
  exit 1
fi

CLIENT_ARGS=(
  --p0 "127.0.0.1:${REQ_P0_PORT}"
  --p1 "127.0.0.1:${REQ_P1_PORT}"
  --paramset "$PARAMSET"
  --ek "$EK_FILE"
  --queries "$QUERIES"
  --invalid-fraction "$INVALID_FRACTION"
)
if [[ "$INTERVAL_MS" != "0" ]]; then
  CLIENT_ARGS+=(--interval-ms "$INTERVAL_MS")
fi

"$CLIENT" "${CLIENT_ARGS[@]}" | tee "$CLIENT_LOG"

# Verify client and daemon NDJSON outputs and pipelined latency bound.
python3 - "$CLIENT_LOG" "$P0_LOG" "$P1_LOG" "$PARAMSET" "$SLOTS" "$QUERIES" "$MAX_LATENCY_MS" "$MODE" <<'PY'
import json
import math
import sys

client_log, p0_log, p1_log = sys.argv[1], sys.argv[2], sys.argv[3]
ps = int(sys.argv[4])
slots = int(sys.argv[5])
queries = int(sys.argv[6])
max_latency_ms = float(sys.argv[7])
mode = sys.argv[8]

def load_ndjson(path):
    rows = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows

c_rows = load_ndjson(client_log)
c_queries = [r for r in c_rows if r.get("event") == "query"]
c_summary = [r for r in c_rows if r.get("event") == "summary"]
if len(c_queries) != queries:
    raise SystemExit(f"expected {queries} client query records, got {len(c_queries)}")
if any(not (r.get("ok") and r.get("key_ok")) for r in c_queries):
    raise SystemExit(f"one or more client queries failed: {c_queries}")
if len(c_summary) != 1 or c_summary[0].get("succeeded") != queries or c_summary[0].get("failed") != 0:
    raise SystemExit(f"unexpected client summary: {c_summary}")

slow = [r for r in c_queries if r.get("latency_ms", 1e9) >= max_latency_ms]
if slow:
    raise SystemExit(
        f"pipelined latency check failed (limit {max_latency_ms:.1f} ms): {slow}"
    )

expected_instances = math.ceil(queries / slots)
for party, path in ((0, p0_log), (1, p1_log)):
    rows = load_ndjson(path)
    insts = [r for r in rows if r.get("event") == "instance" and r.get("ok") is True]
    qrows = [r for r in rows if r.get("event") == "query" and r.get("ok") is True]
    if len(insts) < expected_instances:
        raise SystemExit(f"party {party}: expected >= {expected_instances} instances, got {len(insts)}")
    if len(qrows) != queries:
        raise SystemExit(f"party {party}: expected {queries} successful queries, got {len(qrows)}")
    inst_ids = [r["inst_id"] for r in insts]
    if inst_ids != sorted(inst_ids) or len(set(inst_ids)) != len(inst_ids):
        raise SystemExit(f"party {party}: instance IDs not strictly increasing: {inst_ids}")
    for r in insts:
        if r.get("mode") != mode:
            raise SystemExit(f"party {party}: expected mode {mode} in {r}")
    for r in qrows:
        if r.get("bytes_to_peer", 0) <= 0:
            raise SystemExit(f"party {party}: missing bytes_to_peer in {r}")

print(
    f"PASS deploy_local: ML-KEM-{ps}, mode={mode}, slots={slots}, queries={queries}, "
    f"instances={expected_instances}, median_ms={c_summary[0]['median_ms']:.3f}, "
    f"p95_ms={c_summary[0]['p95_ms']:.3f}, max_ms={c_summary[0]['max_ms']:.3f}"
)
PY

echo "--- P0 daemon log ---"
cat "$P0_LOG"
echo "--- P1 daemon log ---"
cat "$P1_LOG"
