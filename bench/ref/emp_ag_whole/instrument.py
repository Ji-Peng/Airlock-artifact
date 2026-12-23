#!/usr/bin/env python3
"""Build-local timing and sub-phase overlay; no protocol or dependency source is changed."""
import pathlib
import sys

src, dst = map(pathlib.Path, sys.argv[1:])

PATCHES = [
    (
        pathlib.Path("emp-ag/backend/garble/passes/garble.h"),
        [
            (
                "void AGMPCProtocol<nP, Cfg>::garble_and_ship(ComputeCtx &ctx, Source &source) {",
                '\n  ::bench::KernelScope benchmark_scope("garble");',
            ),
        ],
    ),
    (
        pathlib.Path("emp-ag/backend/garble/passes/evaluate.h"),
        [
            (
                "    ComputeCtx &ctx, Source &source, EvalChunk<nP> &&rows) {",
                '\n  ::bench::KernelScope benchmark_scope("evaluate");',
            ),
        ],
    ),
    (
        pathlib.Path("emp-ag/backend/garble/engine.h"),
        [
            (
                "      produce_(st, source);",
                "\n      ::bench::mark_prep(0);",
            ),
            (
                '      AG_PHASE("prepared-garble/store");',
                "\n      ::bench::mark_prep(1);",
            ),
        ],
    ),
]

for relative, insertions in PATCHES:
    text = (src / relative).read_text()
    for needle, suffix in insertions:
        if text.count(needle) != 1:
            raise SystemExit(f"Instrumentation insertion point changed: {relative} ({needle!r})")
        text = text.replace(needle, needle + suffix)
    target = dst / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
