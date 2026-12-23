#!/usr/bin/env bash
# Reproduces the w-shift experiment on the public semi-honest threshold ML-KEM
# prototype: clones the pinned commit into a temporary directory, applies
# patch.diff, builds the ML-KEM-768 library and the oracle, runs the driver.
#
#   ./run.sh                full key recovery (about 5,900 decapsulations)
#   ./run.sh --quick 8      self-test on 8 coefficients (about 10 seconds)
#
# Further arguments are passed to driver.py (--seed, --parties, --threshold,
# --deviating-party, --out). UPSTREAM_URL may point to a local mirror.
set -euo pipefail

UPSTREAM_URL="${UPSTREAM_URL:-https://github.com/The-AnhTa/ThresholdMLKEM}"
UPSTREAM_COMMIT="ff7a68d38fce25e74038a10640bdf6ea639f0f5e"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git clone --quiet "$UPSTREAM_URL" "$work/src"
git -C "$work/src" checkout --quiet "$UPSTREAM_COMMIT"
git -C "$work/src" apply "$here/patch.diff"

cmake -S "$work/src" -B "$work/build" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$work/build" --target scheme_a_768 scheme_a_768_demo -j >/dev/null
# The patched build still passes the prototype's own end-to-end self-test.
"$work/build/scheme_a_768_demo" --self-test >/dev/null
"${CXX:-c++}" -std=c++17 -O2 -I"$work/src/include" "$here/oracle.cpp" \
    "$work/build/libscheme_a_768.a" -o "$work/oracle"

cd "$root"
python3 -m attacks.poc_ta.driver --oracle "$work/oracle" \
    --upstream-commit "$UPSTREAM_COMMIT" "$@"
