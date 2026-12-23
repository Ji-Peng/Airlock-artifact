#!/usr/bin/env python3
"""Foreground two-process supervisor for the conversion proof tests and
benchmark. Picks an ephemeral loopback port; the driver uses port + 1..4."""
import argparse
import json
import socket
import subprocess
import sys
import time

p = argparse.ArgumentParser()
p.add_argument('--exe', required=True)
p.add_argument('--mode', default='honest')
p.add_argument('--n', type=int, required=True)
p.add_argument('--trials', type=int, default=1)
p.add_argument('--m', type=int, default=1024)
p.add_argument('--t', type=int, default=7)
p.add_argument('--timeout', type=float, default=580)
p.add_argument('--output')
a = p.parse_args()


def free_base():
    # Five consecutive free ports: base and base + 1..4.
    for _ in range(64):
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            base = s.getsockname()[1]
        if base + 4 > 65535:
            continue
        ok = True
        for k in range(1, 5):
            with socket.socket() as s:
                try:
                    s.bind(('127.0.0.1', base + k))
                except OSError:
                    ok = False
                    break
        if ok:
            return base
    raise RuntimeError('no free port range')


def attempt():
    port = free_base()
    args = [a.mode, str(a.n), str(a.trials), str(a.m), str(a.t)]
    children = []
    try:
        for party in (0, 1):
            children.append(subprocess.Popen(
                [a.exe, str(party), str(port), *args], stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True))
        results = []
        deadline = time.monotonic() + a.timeout
        for child in children:
            try:
                out, _ = child.communicate(
                    timeout=max(1, deadline - time.monotonic()))
                results.append((child.returncode, out))
                # The peer finishes shortly after; bound a teardown hang.
                deadline = min(deadline, time.monotonic() + 60)
            except subprocess.TimeoutExpired:
                child.kill()
                out, _ = child.communicate()
                results.append((None, out))
        return results
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait()


for tries in range(3):
    results = attempt()
    for party, (rc, out) in enumerate(results):
        print(f'party {party}: exit {rc}\n{out}', end='')
    verdicts = [next((l for l in out.splitlines()
                      if l.startswith(('PASS', 'FAIL'))), None)
                for _, out in results]
    started = any('"trial"' in out for _, out in results)
    if all(v is not None for v in verdicts):
        # Both verdicts were printed before teardown; a teardown hang or
        # crash afterwards does not change the protocol result.
        if any(rc != 0 for rc, _ in results):
            print('warning: nonzero exit or hang after the verdict '
                  f'(exit codes {[rc for rc, _ in results]})')
        break
    if started:
        sys.exit('failure during the protocol run')
    print('setup failed before any trial ran; retrying with new ports')
else:
    sys.exit('setup failed repeatedly')
assert all(v.startswith('PASS') for v in verdicts), verdicts
recs = [[json.loads(l) for l in out.splitlines() if l.startswith('{')]
        for _, out in results]
runs = [r for party in recs for r in party if 'trial' in r]
if a.mode != 'honest' and a.mode != 'bench':
    provers = [r for r in runs if r['role'] == 'prover']
    assert len(provers) == a.trials, len(provers)
    assert not any(r['accept'] for r in runs)
    ver = [r for r in runs if r['role'] == 'verifier']
    zero_fail = sum(1 for r in ver if not r['zero_ok'])
    check_fail = sum(1 for r in ver if not r['check_ok'])
    codes = sorted({r['fail'] for r in ver})
    print(f'{a.mode}: 0 of {a.trials} accepted; zero check failed '
          f'{zero_fail}, batched check failed {check_fail}, '
          f'verifier failure codes {codes}')
if a.mode == 'bench':
    head = [party[0] for party in recs]
    prep_total = sum(h['prep_sent'] for h in head)
    summary = dict(n=a.n, m=a.m, t=a.t, fresh_bound=head[0]['fresh_bound'],
                   masks=head[0]['masks'],
                   prep_bytes=prep_total,
                   prep_seconds=max(h['prep_seconds'] for h in head))
    dirs = []
    for d in (0, 1):
        pr = next(r for r in runs if r['direction'] == d and r['role'] == 'prover')
        vr = next(r for r in runs if r['direction'] == d and r['role'] == 'verifier')
        proof = pr['conv_sent'] + vr['conv_sent'] + pr['open_sent'] + vr['open_sent']
        dirs.append(dict(direction=d, ands=pr['ands'],
                         and_per_value=pr['ands'] / a.n,
                         proof_bytes=proof,
                         corrections_bytes=(pr['ands'] + 7) // 8,
                         prover_seconds=pr['seconds'],
                         prover_pass1_seconds=pr['seconds_pass1'],
                         verifier_seconds=vr['seconds'],
                         verifier_check_seconds=vr['seconds_check']))
    commit_bits = sum(r['commit_bits_sent'] for r in runs)
    arith_commit = sum(r['arith_commit_sent'] for r in runs)
    proof_total = sum(d['proof_bytes'] for d in dirs)
    # Per value and prover: two provers of n values each share one
    # preprocessing session (each uses only its own bit shares).
    summary.update(
        directions=dirs,
        proof_bytes_per_value=proof_total / (2 * a.n),
        commit_bits_bytes_per_value=commit_bits / (2 * a.n),
        prep_bytes_per_value=prep_total / (2 * a.n),
        arith_commit_bytes_per_value=arith_commit / (2 * a.n),
        total_without_arith_commit_per_value=(proof_total + commit_bits + prep_total) / (2 * a.n),
        masks_per_value=head[0]['masks'] / a.n,
    )
    print(json.dumps(summary, indent=2))
    if a.output:
        with open(a.output, 'w') as f:
            json.dump(summary, f, indent=2)
