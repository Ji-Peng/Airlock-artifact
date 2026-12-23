#!/usr/bin/env bash
# End-to-end demo of the Airlock OpenSSL 3 provider on loopback:
# starts two airlockd server daemons (512, B = 2), runs provider/demo
# to encapsulate locally with EVP_PKEY_encapsulate and decapsulate
# through both servers with EVP_PKEY_decapsulate (both valid and
# corrupted ciphertexts verified against FIPS 203 implicit rejection),
# verifies openssl.cnf provider-parameter loading, and verifies that a
# server crash causes EVP_PKEY_decapsulate to return an error.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PARAMSET="512"
SLOTS="2"
WORKERS="4"
BUILD_DIR="$REPO_ROOT/build"
CIRCUIT_DIR=""
READY_TIMEOUT="120"

usage() {
  cat <<'EOF'
Usage: repro/provider_demo.sh [OPTIONS]

Options:
  --paramset 512|768|1024   ML-KEM parameter set (default: 512)
  --slots B                 Slots per instance (default: 2)
  --workers W               Preprocessing worker threads (default: 4)
  --build-dir DIR           CMake build directory (default: <repo>/build)
  --circuit-dir DIR         Circuit directory (default: <build>/online_circuits)
  --ready-timeout SEC       Max seconds to wait for daemons (default: 120)
  -h, --help                Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --paramset) PARAMSET="$2"; shift 2 ;;
    --slots) SLOTS="$2"; shift 2 ;;
    --workers) WORKERS="$2"; shift 2 ;;
    --build-dir) BUILD_DIR="$2"; shift 2 ;;
    --circuit-dir) CIRCUIT_DIR="$2"; shift 2 ;;
    --ready-timeout) READY_TIMEOUT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$CIRCUIT_DIR" ]]; then
  CIRCUIT_DIR="$BUILD_DIR/online_circuits"
fi

AIRLOCKD="$BUILD_DIR/airlockd"
DEMO="$BUILD_DIR/airlock_provider_demo"
PROV_SO="$BUILD_DIR/airlock.so"

if [[ ! -x "$AIRLOCKD" || ! -x "$DEMO" || ! -f "$PROV_SO" ]]; then
  echo "Missing build outputs: expected $AIRLOCKD, $DEMO, and $PROV_SO" >&2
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

# Reserve 12 contiguous ports (two 6-port peer banks) plus two requester ports.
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
DK_FILE="$WORKDIR/dk.bin"
EK_FILE="$WORKDIR/ek.bin"
AIRLOCK_CONF_FILE="$WORKDIR/airlock.conf"
OSSL_CONF_FILE="$WORKDIR/openssl.cnf"
P0_LOG="$WORKDIR/p0.log"
P1_LOG="$WORKDIR/p1.log"
P0_ERR="$WORKDIR/p0.err"
P1_ERR="$WORKDIR/p1.err"
DEMO_LOG="$WORKDIR/demo.log"

# Generate a dealt test key so demo can verify exact FIPS 203 implicit rejection.
"$DEMO" --gen-test-dk --paramset "$PARAMSET" --dk-out "$DK_FILE"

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
  --key "$DK_FILE" \
  --ek-out "$EK_FILE" \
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
  --key "$DK_FILE" \
  >"$P1_LOG" 2>"$P1_ERR" &
P1_PID=$!

# Wait until the first instance offline phase completes on both daemons.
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

cat >"$AIRLOCK_CONF_FILE" <<EOF
paramset = $PARAMSET
ek = $EK_FILE
p0 = 127.0.0.1:${REQ_P0_PORT}
p1 = 127.0.0.1:${REQ_P1_PORT}
EOF

cat >"$OSSL_CONF_FILE" <<EOF
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
airlock = airlock_sect

[default_sect]
activate = 1

[airlock_sect]
module = $PROV_SO
activate = 1
config = $AIRLOCK_CONF_FILE
EOF

# Verify OpenSSL CLI discovers the provider and its KEM algorithms.
openssl list -provider-path "$BUILD_DIR" -provider airlock -provider default -kem-algorithms \
  | grep -q "airlock-ml-kem-${PARAMSET}"

# Run EVP encapsulate/decapsulate demo (valid + corrupted ciphertext).
AIRLOCK_CONF="$AIRLOCK_CONF_FILE" "$DEMO" \
  --provider-dir "$BUILD_DIR" \
  --paramset "$PARAMSET" \
  --test-dk "$DK_FILE" \
  --openssl-conf "$OSSL_CONF_FILE" | tee "$DEMO_LOG"

# Verify that killing one server causes EVP_PKEY_decapsulate to fail cleanly.
kill -TERM "$P1_PID" 2>/dev/null || true
wait "$P1_PID" 2>/dev/null || true
P1_PID=""

AIRLOCK_CONF="$AIRLOCK_CONF_FILE" "$DEMO" \
  --provider-dir "$BUILD_DIR" \
  --paramset "$PARAMSET" \
  --expect-fail | tee -a "$DEMO_LOG"

python3 - "$DEMO_LOG" "$PARAMSET" <<'PY'
import json
import sys

log_path, ps = sys.argv[1], int(sys.argv[2])
rows = []
with open(log_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            rows.append(json.loads(line))

valid = [r for r in rows if r.get("event") == "decap" and r.get("case") == "valid"]
corrupt = [r for r in rows if r.get("event") == "decap" and r.get("case") == "corrupted"]
failchk = [r for r in rows if r.get("event") == "server_failure_check"]
if len(valid) != 1 or not (valid[0].get("ok") and valid[0].get("match")):
    raise SystemExit(f"valid decapsulation check failed: {valid}")
if len(corrupt) != 1 or not (corrupt[0].get("ok") and corrupt[0].get("implicit_reject_match") and corrupt[0].get("dk_checked")):
    raise SystemExit(f"corrupted decapsulation check failed: {corrupt}")
if len(failchk) != 1 or not failchk[0].get("ok"):
    raise SystemExit(f"server failure check failed: {failchk}")

print(
    f"PASS provider_demo: ML-KEM-{ps}, "
    f"valid_ms={valid[0]['latency_ms']:.3f}, "
    f"corrupted_ms={corrupt[0]['latency_ms']:.3f}"
)
PY
