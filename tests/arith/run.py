#!/usr/bin/env python3
"""Foreground two-process supervisor for protocol tests and benchmarks."""
import argparse
import json
import socket
import subprocess
import time

p = argparse.ArgumentParser()
p.add_argument('--exe', required=True)
p.add_argument('--mode', default='honest')
p.add_argument('--n', type=int)
p.add_argument('--owner', default='0')
p.add_argument('--output')
a = p.parse_args()
with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
args = [str(a.n)] if a.n is not None else [a.mode, a.owner]
children = []
try:
    for party in (0, 1):
        children.append(subprocess.Popen([a.exe, str(party), str(port), *args],
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         text=True))
    results = []
    deadline = time.monotonic() + 110
    for child in children:
        output, _ = child.communicate(timeout=max(1, deadline-time.monotonic()))
        results.append((child.returncode, output))
    for party, (rc, output) in enumerate(results):
        print(f'party {party}: exit {rc}\n{output}', end='')
    # Early malformed messages cause a fatal peer-close in emp at the peer.
    if a.mode in ('range', 'correction_range') and a.n is None:
        assert any(rc == 0 and 'PASS' in out for rc, out in results), results
        assert all(rc == 0 or 'peer closed or read error' in out for rc, out in results), results
    else:
        assert all(rc == 0 for rc, _ in results), results
    if a.n is not None:
        records = [json.loads(line) for _, out in results for line in out.splitlines()
                   if line.startswith('{')]
        assert len(records) == 2
        total = sum(r['sent'] for r in records)
        elapsed = max(r['seconds'] for r in records)
        assert records[0]['sent'] == records[1]['received']
        assert records[1]['sent'] == records[0]['received']
        result = dict(n_per_party=a.n, total_values=2*a.n, bytes=total,
                      bytes_per_value=total/(2*a.n), seconds=elapsed,
                      values_per_second=2*a.n/elapsed, parties=records)
        print(json.dumps(result, indent=2))
        if a.output:
            with open(a.output, 'w') as f:
                json.dump(result, f, indent=2)
finally:
    for child in children:
        if child.poll() is None:
            child.kill()
        child.wait()
