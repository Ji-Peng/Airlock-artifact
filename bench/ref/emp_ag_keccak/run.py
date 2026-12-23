#!/usr/bin/env python3
"""Foreground supervisor. One configuration at a time, two concurrent peers.

No shell background jobs, detached workers, or persistent services are used.
"""
import argparse
import asyncio
import csv
import datetime
import os
from pathlib import Path
import subprocess

FIELDS = ['party', 'permutations', 'ssp', 'auth', 'base_ot', 'phase', 'planned_cots',
          'sent_bytes', 'received_bytes', 'wall_s', 'cpu_s', 'peak_rss_kib',
          'kernel_wall_s', 'kernel_thread_cpu_s', 'and_prep']
EXTRA = ['repeat', 'and_gates', 'sent_bytes_per_and', 'kernel_wall_ns_per_and',
         'kernel_thread_cpu_ns_per_and', 'cot', 'lpn', 'lanes', 'pool_workers',
         'ferret_threads', 'affinity']


async def pair(args, batch, ssp, auth, repeat, writer, output):
    fixture = args.build / f'circuit_{batch}'
    if not (fixture / 'keccak.txt').exists():
        subprocess.run(['python3', 'generate.py', '--batch', str(batch), '--out', str(fixture)], check=True)
    processes = []
    available = sorted(os.sched_getaffinity(0))
    cores = {}
    for cpu in available:
        topology = Path(f'/sys/devices/system/cpu/cpu{cpu}/topology')
        key = ((topology / 'physical_package_id').read_text().strip(),
               (topology / 'core_id').read_text().strip())
        cores.setdefault(key, cpu)
    physical = list(cores.values())
    if len(physical) < 8:
        raise RuntimeError('At least eight physical cores are required for this affinity policy')
    affinities = [physical[:4], physical[4:8]]
    try:
        for party in (1, 2):
            affinity = ','.join(map(str, affinities[party-1]))
            cmd = ['taskset', '-c', affinity, str(args.build / 'emp_ag_keccak'),
                   str(party), str(args.port), str(batch), str(ssp), auth, args.base_ot, args.prep, str(fixture)]
            processes.append(await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT))
        logs = await asyncio.wait_for(asyncio.gather(*(p.communicate() for p in processes)), args.timeout)
        rows = []
        for party, (proc, (stdout, _)) in enumerate(zip(processes, logs), 1):
            log = stdout.decode(errors='replace')
            (args.build / f'run_{batch}_{ssp}_{auth}_{args.base_ot}_{args.prep}_{repeat}_p{party}.log').write_text(log)
            if proc.returncode or f'CHECK,party={party},output=PASS' not in log:
                raise RuntimeError(f'Party {party} failed ({proc.returncode}):\n{log[-5000:]}')
            party_rows = list(csv.reader(line for line in log.splitlines() if line.startswith('RESULT,')))
            if len(party_rows) != 3:
                raise RuntimeError('Expected exactly three phase rows per party')
            for row in party_rows:
                data = dict(zip(FIELDS, row[1:], strict=True))
                n = 38400 * batch
                data.update(repeat=repeat, and_gates=n,
                            sent_bytes_per_and=f'{int(data["sent_bytes"])/n:.9f}',
                            kernel_wall_ns_per_and=f'{float(data["kernel_wall_s"])*1e9/n:.6f}',
                            kernel_thread_cpu_ns_per_and=f'{float(data["kernel_thread_cpu_s"])*1e9/n:.6f}',
                            cot='SilentFerret', lpn='B12', lanes=1, pool_workers=4,
                            ferret_threads=2, affinity=':'.join(map(str, affinities[party-1])))
                rows.append(data)
        for phase in ('setup', 'preprocessing', 'online'):
            a, b = [r for r in rows if r['phase'] == phase]
            if a['sent_bytes'] != b['received_bytes'] or a['received_bytes'] != b['sent_bytes']:
                raise RuntimeError(f'Directional byte accounting mismatch: {phase}')
        writer.writerows(rows)
        output.flush()
        print(f'PASS batch={batch} s={ssp} {auth} {args.base_ot} {args.prep} repeat={repeat}', flush=True)
    finally:
        for proc in processes:
            if proc.returncode is None:
                proc.kill()
        await asyncio.gather(*(p.wait() for p in processes))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build', type=Path, default=Path('build'))
    p.add_argument('--batch', choices=['1', '17', 'all'], default='all')
    p.add_argument('--ssp', choices=['40', '64', 'all'], default='all')
    p.add_argument('--auth', choices=['KRRW', 'WRK', 'all'], default='all')
    p.add_argument('--base-ot', choices=['BMM', 'CSW'], default='BMM')
    p.add_argument('--prep', choices=['leaky', 'cut', 'all'], default='leaky')
    p.add_argument('--repeats', type=int, default=3)
    p.add_argument('--port', type=int, default=23100)
    p.add_argument('--timeout', type=int, default=600)
    p.add_argument('--output', type=Path,
                   default=Path('results') / f'local_{datetime.date.today().isoformat()}.csv')
    args = p.parse_args()
    args.build = args.build.resolve()
    if args.repeats < 1:
        p.error('--repeats must be positive')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Refuse to overwrite prior measurements accidentally. Explicitly choose another file.
    with args.output.open('x', newline='') as output:
        writer = csv.DictWriter(output, FIELDS + EXTRA)
        writer.writeheader()
        async def run():
            for batch in ([1, 17] if args.batch == 'all' else [int(args.batch)]):
                for ssp in ([40, 64] if args.ssp == 'all' else [int(args.ssp)]):
                    for auth in (['KRRW', 'WRK'] if args.auth == 'all' else [args.auth]):
                        for repeat in range(1, args.repeats+1):
                            for prep in (['leaky', 'cut'] if args.prep == 'all' else [args.prep]):
                                selected = argparse.Namespace(**vars(args))
                                selected.prep = prep
                                await pair(selected, batch, ssp, auth, repeat, writer, output)
        asyncio.run(run())


if __name__ == '__main__':
    main()
