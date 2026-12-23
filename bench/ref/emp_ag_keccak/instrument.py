#!/usr/bin/env python3
"""Build-local timing overlay; no protocol or dependency source is changed."""
import pathlib
import sys

src, dst = map(pathlib.Path, sys.argv[1:])
for filename, needle, label in [
    ("garble.h", "void AGMPCProtocol<nP, Cfg>::garble_and_ship(ComputeCtx &ctx, Source &source) {", "garble"),
    ("evaluate.h", "    ComputeCtx &ctx, Source &source, EvalChunk<nP> &&rows) {", "evaluate"),
]:
    relative = pathlib.Path("emp-ag/backend/garble/passes") / filename
    text = (src / relative).read_text()
    if text.count(needle) != 1:
        raise SystemExit(f"Timing insertion point changed: {filename}")
    text = text.replace(needle, needle + f'\n  ::bench::KernelScope benchmark_scope("{label}");')
    target = dst / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
