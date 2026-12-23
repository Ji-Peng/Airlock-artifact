#!/usr/bin/env python3
"""Record build and CPU metadata without paths, users, or machine identifiers."""
import argparse
import json
from pathlib import Path
import platform
import shlex
import subprocess


def output(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


p = argparse.ArgumentParser()
p.add_argument('--build', type=Path, default=Path('build'))
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
commands = json.loads((a.build / 'compile_commands.json').read_text())
command = next(shlex.split(c['command']) for c in commands if c['file'].endswith('/main.cpp'))
flags = [v for v in command[1:] if v.startswith(('-D', '-m', '-O', '-f', '-std=', '-W'))]
compiler = command[0]
macros = output(compiler, *flags, '-dM', '-E', '-x', 'c++', '-', input='')
selected = sorted(line.split()[1] for line in macros.splitlines()
                  if line.startswith('#define __') and any(x in line for x in
                     ('AVX', 'AES', 'PCLMUL', 'SHA__', 'SSE', 'BMI', 'GFNI')))
cpus = json.loads(output('lscpu', '--json'))['lscpu']
keep = {'Architecture:', 'CPU(s):', 'Model name:', 'Thread(s) per core:',
        'Core(s) per socket:', 'Socket(s):', 'Flags:', 'Hypervisor vendor:',
        'Virtualization type:', 'L3 cache:'}
data = {
    'compiler': output(compiler, '--version').splitlines()[0],
    'cmake': output('cmake', '--version').splitlines()[0],
    'openssl': output('openssl', 'version').split(' (')[0],
    'os': platform.system(), 'kernel_release': platform.release(),
    'benchmark_flags': flags, 'compiler_feature_macros': selected,
    'cpu': {r['field'].rstrip(':'):r['data'] for r in cpus if r['field'] in keep},
    'frequency_controls': 'unchanged; turbo and governor not fixed',
    'cpu_affinity': 'first logical CPU of each physical core; four cores per party',
    'hash_backend': 'sha256', 'ot_autotune': False,
    'dependency_commits': {
        'emp-tool': 'a86af26cce26081565f66f76508a75358c6d54ba',
        'emp-ot': '5215f259f9fddac0f05f98b858ec056fa5d8d6e9',
        'emp-ag': '2f7c1e903e1cc86149a89e20d3ac0e5df378d616'},
}
a.output.write_text(json.dumps(data, indent=2)+'\n')
