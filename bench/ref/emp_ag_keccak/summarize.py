#!/usr/bin/env python3
"""Reproduce the result tables from unrounded raw CSV rows."""
import argparse
import collections
import csv
import statistics
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument('csv', type=Path, nargs='+')
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
rows = []
for path in a.csv:
    with path.open() as f:
        rows.extend(csv.DictReader(f))
groups = collections.defaultdict(list)
for r in rows:
    groups[(int(r['permutations']), int(r['ssp']), r['auth'], r['base_ot'], r['and_prep'])].append(r)


def median(rs, col):
    return statistics.median(float(r[col]) for r in rs)


lines = ['# Local measurement tables', '',
         'Three fresh-session repetitions per setting; medians of times, maximum RSS.',
         'BMM base OT, SilentFerret B12, one lane. Bytes are exact and identical across repetitions.',
         'P1 is evaluator; P2 is garbler. Phase CPU includes all process threads.', '',
         '| N | s | Auth | Prep | Phase | P1→P2 B | P2→P1 B | Sum B/AND | Wall ms P1/P2 | CPU ms P1/P2 |',
         '|---:|---:|:---|:---|:---|---:|---:|---:|---:|---:|']
for key, rs in sorted(groups.items()):
    n, s, auth, base, prep = key
    for phase in ('setup', 'preprocessing', 'online'):
        parties = [[r for r in rs if r['phase'] == phase and r['party'] == str(i)] for i in (1, 2)]
        assert all(len(ps) == 3 for ps in parties), 'Expected three repeats per phase'
        for ps in parties:
            assert len({r['sent_bytes'] for r in ps}) == 1
        b1, b2 = [int(ps[0]['sent_bytes']) for ps in parties]
        wall = '/'.join(f'{median(ps,"wall_s")*1000:.2f}' for ps in parties)
        cpu = '/'.join(f'{median(ps,"cpu_s")*1000:.2f}' for ps in parties)
        lines.append(f'| {n} | {s} | {auth} | {prep} | {phase} | {b1:,} | {b2:,} | {(b1+b2)/(38400*n):.3f} | {wall} | {cpu} |')
lines += ['', '| N | s | Auth | Prep | Total B/AND | Garble wall/thread ns/AND | Eval wall/thread ns/AND | Peak MiB P1/P2 |',
          '|---:|---:|:---|:---|---:|---:|---:|---:|']
for key, rs in sorted(groups.items()):
    n, s, auth, base, prep = key
    garble = [r for r in rs if r['party'] == '2' and r['phase'] == 'preprocessing']
    evaluate = [r for r in rs if r['party'] == '1' and r['phase'] == 'online']
    total = sum(int(r['sent_bytes']) for r in rs if r['repeat'] == '1')/(38400*n)
    kernels = ['/'.join(f'{median(ps,col):.2f}' for col in
               ('kernel_wall_ns_per_and','kernel_thread_cpu_ns_per_and')) for ps in (garble, evaluate)]
    rss = '/'.join(f'{max(int(r["peak_rss_kib"]) for r in rs if r["party"]==str(i))/1024:.1f}' for i in (1,2))
    lines.append(f'| {n} | {s} | {auth} | {prep} | {total:.3f} | {kernels[0]} | {kernels[1]} | {rss} |')
lines += ['', 'Kernel scopes include linear gates and the overhead described in README.md.',
          'Thread CPU excludes helper threads; phase CPU includes them. RSS includes circuit import.', '',
          '| N | s | Auth | Prep | Sum phase wall ms P1 range | Sum phase wall ms P2 range |',
          '|---:|---:|:---|:---|---:|---:|']
for key, rs in sorted(groups.items()):
    n, s, auth, base, prep = key
    ranges = []
    for party in ('1','2'):
        sums = [sum(float(r['wall_s']) for r in rs if r['party']==party and r['repeat']==str(i))*1000 for i in (1,2,3)]
        ranges.append(f'{min(sums):.2f}–{max(sums):.2f}')
    lines.append(f'| {n} | {s} | {auth} | {prep} | {ranges[0]} | {ranges[1]} |')
a.output.write_text('\n'.join(lines)+'\n')
