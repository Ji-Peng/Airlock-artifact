"""Boolean netlist builder, evaluator, optimizer, and Bristol-Fashion exporter.

Supports AND/XOR/NOT gates, constants, input secrecy classes
(party0, party1, public_online, public_const), constant propagation,
structural hashing, exact AND count and AND-depth computation,
bit-sliced batch evaluation, and cross-call public-constant AND normalization.
"""

from __future__ import annotations

import array
import contextlib
import dataclasses
import json
from enum import IntEnum
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple


class Op(IntEnum):
    CONST0 = 0
    CONST1 = 1
    INPUT = 2
    NOT = 3
    XOR = 4
    AND = 5


class InputClass(IntEnum):
    CONST = 0
    PUBLIC_CONST = 1
    PUBLIC_ONLINE = 2
    PARTY0 = 3
    PARTY1 = 4
    SECRET = 5  # Generic secret / derived from private wires
    CROSS = 6  # Input of one circuit that is an output of the other
    PUBLIC_OUTPUT = 7  # Output whose value is opened in the clear
    BOUND = 8  # Party input bound to an authenticated source
    AUTH_SHARE = 9  # Party's authenticated bit used as its share of an offline value


WireClass = InputClass

INPUT_CLASS_NAMES: Dict[InputClass, str] = {
    InputClass.CONST: "const",
    InputClass.PUBLIC_CONST: "public_const",
    InputClass.PUBLIC_ONLINE: "public_online",
    InputClass.PARTY0: "party0",
    InputClass.PARTY1: "party1",
    InputClass.SECRET: "secret",
    InputClass.CROSS: "cross",
    InputClass.PUBLIC_OUTPUT: "public_output",
    InputClass.BOUND: "bound",
    InputClass.AUTH_SHARE: "auth_share",
}


def is_offline_region(region: str) -> bool:
    """Return True if a gate region belongs to the offline preprocessing phase."""
    return region == "offline" or region.startswith("offline.")


@dataclasses.dataclass(frozen=True)
class WireGroup:
    name: str
    wires: Tuple[int, ...]
    input_class: Optional[InputClass] = None
    output_class: Optional[InputClass] = None


@dataclasses.dataclass(frozen=True)
class CircuitStats:
    num_wires: int
    num_inputs: int
    num_outputs: int
    and_count: int
    xor_count: int
    not_count: int
    and_depth: int
    inputs_by_class: Dict[str, int]
    public_const_and_count: int = 0
    outputs_by_class: Dict[str, int] = dataclasses.field(default_factory=dict)
    and_counts_by_region: Dict[str, int] = dataclasses.field(default_factory=dict)


def _shash_key(op: int, a: int, b: int = 0) -> int:
    return (op << 56) | (a << 28) | b


def _combine_class(c1: int, c2: int) -> int:
    if c1 == InputClass.CONST:
        return c2
    if c2 == InputClass.CONST:
        return c1
    if c1 == c2:
        return c1
    if c1 >= InputClass.PARTY0 or c2 >= InputClass.PARTY0:
        return InputClass.SECRET
    return max(c1, c2)


class Circuit:
    """DAG Boolean circuit with constant propagation and structural hashing."""

    def __init__(self, name: str = "circuit") -> None:
        self.name = name
        # Wire 0 is CONST0, wire 1 is CONST1.
        self.ops: List[int] = [Op.CONST0, Op.CONST1]
        self.in0: List[int] = [0, 0]
        self.in1: List[int] = [0, 0]
        self.and_depth: List[int] = [0, 0]
        self.wire_class: List[int] = [InputClass.CONST, InputClass.CONST]
        self.wire_region: List[str] = ["", ""]

        self._region_stack: List[str] = []
        self._current_region: str = ""

        self._shash: Dict[int, int] = {}
        self.input_groups: List[WireGroup] = []
        self.output_groups: List[WireGroup] = []
        self._input_wires: List[int] = []
        self._output_wires: List[int] = []

        self._and_count: int = 0
        self._xor_count: int = 0
        self._not_count: int = 0
        self._public_const_and_count: int = 0

    @property
    def zero(self) -> int:
        return 0

    @property
    def one(self) -> int:
        return 1

    def const(self, value: int) -> int:
        return 1 if (value & 1) else 0

    def const_bits(self, value: int, width: int) -> List[int]:
        return [1 if ((value >> i) & 1) else 0 for i in range(width)]

    @contextlib.contextmanager
    def region(self, name: str) -> Iterator[None]:
        """Tag gates created inside this block with the given region name."""
        self._region_stack.append(name)
        self._current_region = name
        try:
            yield
        finally:
            self._region_stack.pop()
            self._current_region = self._region_stack[-1] if self._region_stack else ""

    def add_input_bit(self, name: str, input_class: InputClass = InputClass.PARTY0) -> int:
        return self.add_input(name, 1, input_class)[0]

    def add_input(
        self, name: str, width: int, input_class: InputClass = InputClass.PARTY0
    ) -> List[int]:
        if input_class == InputClass.CONST:
            raise ValueError("Input wire cannot have InputClass.CONST")
        if input_class == InputClass.PUBLIC_OUTPUT:
            raise ValueError("Input wire cannot have InputClass.PUBLIC_OUTPUT")
        wires: List[int] = []
        ops = self.ops
        in0 = self.in0
        in1 = self.in1
        depth = self.and_depth
        wcls = self.wire_class
        wreg = self.wire_region
        cur_reg = self._current_region
        for _ in range(width):
            wid = len(ops)
            ops.append(Op.INPUT)
            in0.append(0)
            in1.append(0)
            depth.append(0)
            wcls.append(int(input_class))
            wreg.append(cur_reg)
            wires.append(wid)
            self._input_wires.append(wid)
        self.input_groups.append(WireGroup(name=name, wires=tuple(wires), input_class=input_class))
        return wires

    def add_output(
        self,
        name: str,
        wires: Sequence[int],
        output_class: Optional[InputClass] = None,
    ) -> None:
        w_tuple = tuple(int(w) for w in wires)
        self.output_groups.append(
            WireGroup(name=name, wires=w_tuple, output_class=output_class)
        )
        self._output_wires.extend(w_tuple)

    def _new_wire(self, op: int, a: int, b: int, depth: int, wcls: int) -> int:
        wid = len(self.ops)
        self.ops.append(op)
        self.in0.append(a)
        self.in1.append(b)
        self.and_depth.append(depth)
        self.wire_class.append(wcls)
        self.wire_region.append(self._current_region)
        return wid

    def not_gate(self, a: int) -> int:
        if a == 0:
            return 1
        if a == 1:
            return 0
        if self.ops[a] == Op.NOT:
            return self.in0[a]
        key = _shash_key(Op.NOT, a)
        hit = self._shash.get(key)
        if hit is not None:
            return hit
        wid = self._new_wire(Op.NOT, a, 0, self.and_depth[a], self.wire_class[a])
        self._shash[key] = wid
        self._not_count += 1
        return wid

    def xor_gate(self, a: int, b: int) -> int:
        if a == 0:
            return b
        if b == 0:
            return a
        if a == 1:
            return self.not_gate(b)
        if b == 1:
            return self.not_gate(a)
        if a == b:
            return 0

        # Push NOT outside XOR so (a ^ 1) ^ b == NOT(a ^ b) and (a ^ 1) ^ (b ^ 1) == a ^ b.
        inv = False
        if self.ops[a] == Op.NOT:
            a = self.in0[a]
            inv = not inv
        if self.ops[b] == Op.NOT:
            b = self.in0[b]
            inv = not inv
        if a == b:
            return 1 if inv else 0
        if a > b:
            a, b = b, a

        key = _shash_key(Op.XOR, a, b)
        hit = self._shash.get(key)
        if hit is None:
            d = self.and_depth[a]
            db = self.and_depth[b]
            if db > d:
                d = db
            wcls = _combine_class(self.wire_class[a], self.wire_class[b])
            hit = self._new_wire(Op.XOR, a, b, d, wcls)
            self._shash[key] = hit
            self._xor_count += 1
        return self.not_gate(hit) if inv else hit

    def and_gate(self, a: int, b: int) -> int:
        if a == 0 or b == 0:
            return 0
        if a == 1:
            return b
        if b == 1:
            return a
        if a == b:
            return a
        if self.ops[a] == Op.NOT and self.in0[a] == b:
            return 0
        if self.ops[b] == Op.NOT and self.in0[b] == a:
            return 0
        if a > b:
            a, b = b, a

        key = _shash_key(Op.AND, a, b)
        hit = self._shash.get(key)
        if hit is not None:
            return hit

        c1 = self.wire_class[a]
        c2 = self.wire_class[b]
        wcls = _combine_class(c1, c2)
        if wcls <= InputClass.PUBLIC_CONST:
            d = max(self.and_depth[a], self.and_depth[b])
            self._public_const_and_count += 1
        else:
            d = max(self.and_depth[a], self.and_depth[b]) + 1
            self._and_count += 1
        wid = self._new_wire(Op.AND, a, b, d, wcls)
        self._shash[key] = wid
        return wid

    def or_gate(self, a: int, b: int) -> int:
        return self.not_gate(self.and_gate(self.not_gate(a), self.not_gate(b)))

    def mux(self, sel: int, when_zero: int, when_one: int) -> int:
        """2:1 multiplexer: returns when_one if sel == 1 else when_zero (1 AND gate)."""
        return self.xor_gate(when_zero, self.and_gate(sel, self.xor_gate(when_zero, when_one)))

    def xor_many(self, wires: Sequence[int]) -> int:
        acc = 0
        for w in wires:
            acc = self.xor_gate(acc, w)
        return acc

    def and_tree(self, wires: Sequence[int]) -> int:
        """Balanced binary AND tree (minimum AND depth ceil(log2(len)))."""
        if not wires:
            return 1
        layer = list(wires)
        while len(layer) > 1:
            nxt: List[int] = []
            i = 0
            n = len(layer)
            while i + 1 < n:
                nxt.append(self.and_gate(layer[i], layer[i + 1]))
                i += 2
            if i < n:
                nxt.append(layer[i])
            layer = nxt
        return layer[0]

    def _live_mask(self) -> bytearray:
        """Mark wires reachable backwards from registered outputs."""
        n_wires = len(self.ops)
        live = bytearray(n_wires)
        stack = list(self._output_wires)
        ops = self.ops
        in0 = self.in0
        in1 = self.in1
        while stack:
            w = stack.pop()
            if live[w]:
                continue
            live[w] = 1
            op = ops[w]
            if op == Op.NOT:
                stack.append(in0[w])
            elif op == Op.XOR or op == Op.AND:
                stack.append(in0[w])
                stack.append(in1[w])
        return live

    def and_counts_by_region(self, live_only: bool = True) -> Dict[str, int]:
        """Count non-public-const AND gates grouped by wire_region."""
        n_wires = len(self.ops)
        ops = self.ops
        wcls = self.wire_class
        wreg = self.wire_region
        live = self._live_mask() if (live_only and self._output_wires) else None
        counts: Dict[str, int] = {}
        for w in range(2, n_wires):
            if live is not None and not live[w]:
                continue
            if ops[w] == Op.AND and wcls[w] > InputClass.PUBLIC_CONST:
                reg = wreg[w] or "default"
                counts[reg] = counts.get(reg, 0) + 1
        return counts

    def stats(self, live_only: bool = True) -> CircuitStats:
        """Compute exact gate counts and AND depth.

        If live_only is True (default) and outputs have been registered, only
        gates reachable from outputs are counted.
        """
        n_wires = len(self.ops)
        inputs_by_class: Dict[str, int] = {}
        for grp in self.input_groups:
            cname = INPUT_CLASS_NAMES[grp.input_class] if grp.input_class is not None else "unknown"
            inputs_by_class[cname] = inputs_by_class.get(cname, 0) + len(grp.wires)
        outputs_by_class: Dict[str, int] = {}
        for grp in self.output_groups:
            cname = (
                INPUT_CLASS_NAMES[grp.output_class]
                if grp.output_class is not None
                else "unclassified"
            )
            outputs_by_class[cname] = outputs_by_class.get(cname, 0) + len(grp.wires)

        if not live_only or not self._output_wires:
            max_d = 0
            if self._output_wires:
                for w in self._output_wires:
                    if self.and_depth[w] > max_d:
                        max_d = self.and_depth[w]
            else:
                max_d = max(self.and_depth) if self.and_depth else 0
            return CircuitStats(
                num_wires=n_wires,
                num_inputs=len(self._input_wires),
                num_outputs=len(self._output_wires),
                and_count=self._and_count,
                xor_count=self._xor_count,
                not_count=self._not_count,
                and_depth=max_d,
                inputs_by_class=inputs_by_class,
                public_const_and_count=self._public_const_and_count,
                outputs_by_class=outputs_by_class,
                and_counts_by_region=self.and_counts_by_region(live_only=False),
            )

        live = self._live_mask()
        ops = self.ops
        and_c = 0
        pub_and_c = 0
        xor_c = 0
        not_c = 0
        wcls = self.wire_class
        wreg = self.wire_region
        by_region: Dict[str, int] = {}
        for w in range(2, n_wires):
            if not live[w]:
                continue
            op = ops[w]
            if op == Op.AND:
                if wcls[w] <= InputClass.PUBLIC_CONST:
                    pub_and_c += 1
                else:
                    and_c += 1
                    reg = wreg[w] or "default"
                    by_region[reg] = by_region.get(reg, 0) + 1
            elif op == Op.XOR:
                xor_c += 1
            elif op == Op.NOT:
                not_c += 1

        max_d = 0
        ad = self.and_depth
        for w in self._output_wires:
            if ad[w] > max_d:
                max_d = ad[w]

        return CircuitStats(
            num_wires=n_wires,
            num_inputs=len(self._input_wires),
            num_outputs=len(self._output_wires),
            and_count=and_c,
            xor_count=xor_c,
            not_count=not_c,
            and_depth=max_d,
            inputs_by_class=inputs_by_class,
            public_const_and_count=pub_and_c,
            outputs_by_class=outputs_by_class,
            and_counts_by_region=by_region,
        )

    def eval(self, input_values: Dict[str, Sequence[int]]) -> Dict[str, List[int]]:
        """Evaluate the circuit on single-bit-per-wire inputs."""
        n_wires = len(self.ops)
        vals = bytearray(n_wires)
        vals[0] = 0
        vals[1] = 1
        for grp in self.input_groups:
            if grp.name not in input_values:
                raise KeyError(f"Missing input group {grp.name!r}")
            bits = input_values[grp.name]
            if len(bits) != len(grp.wires):
                raise ValueError(
                    f"Input group {grp.name!r} expects {len(grp.wires)} bits, got {len(bits)}"
                )
            for w, b in zip(grp.wires, bits):
                vals[w] = b & 1

        ops = self.ops
        in0 = self.in0
        in1 = self.in1
        OP_NOT = Op.NOT
        OP_XOR = Op.XOR
        OP_AND = Op.AND
        for w in range(2, n_wires):
            op = ops[w]
            if op == OP_XOR:
                vals[w] = vals[in0[w]] ^ vals[in1[w]]
            elif op == OP_AND:
                vals[w] = vals[in0[w]] & vals[in1[w]]
            elif op == OP_NOT:
                vals[w] = vals[in0[w]] ^ 1

        return {grp.name: [vals[w] for w in grp.wires] for grp in self.output_groups}

    def eval_bitsliced(
        self, input_masks: Dict[str, Sequence[int]], n_lanes: int
    ) -> Dict[str, List[int]]:
        """Evaluate the circuit simultaneously on n_lanes packed bit-vectors."""
        all_ones = (1 << n_lanes) - 1
        n_wires = len(self.ops)
        vals = [0] * n_wires
        vals[0] = 0
        vals[1] = all_ones
        for grp in self.input_groups:
            if grp.name not in input_masks:
                raise KeyError(f"Missing input group {grp.name!r}")
            masks = input_masks[grp.name]
            if len(masks) != len(grp.wires):
                raise ValueError(
                    f"Input group {grp.name!r} expects {len(grp.wires)} masks, got {len(masks)}"
                )
            for w, m in zip(grp.wires, masks):
                vals[w] = m & all_ones

        ops = self.ops
        in0 = self.in0
        in1 = self.in1
        OP_NOT = Op.NOT
        OP_XOR = Op.XOR
        OP_AND = Op.AND
        for w in range(2, n_wires):
            op = ops[w]
            if op == OP_XOR:
                vals[w] = vals[in0[w]] ^ vals[in1[w]]
            elif op == OP_AND:
                vals[w] = vals[in0[w]] & vals[in1[w]]
            elif op == OP_NOT:
                vals[w] = vals[in0[w]] ^ all_ones

        return {grp.name: [vals[w] for w in grp.wires] for grp in self.output_groups}

    def to_bristol_with_layout(self, live_only: bool = True) -> Tuple[str, Dict[str, Any]]:
        """Export Bristol-Fashion text together with a machine-readable wire layout dict.

        Wire numbering places all input wires at 0..(num_inputs - 1), gate wires
        next, and guarantees output wires are the final num_outputs wires (using
        EQW copy gates if an output aliases an input or earlier wire).
        """
        n_wires = len(self.ops)
        ops = self.ops
        in0 = self.in0
        in1 = self.in1

        if live_only and self._output_wires:
            live = bytearray(n_wires)
            stack = list(self._output_wires)
            while stack:
                w = stack.pop()
                if live[w]:
                    continue
                live[w] = 1
                op = ops[w]
                if op == Op.NOT:
                    stack.append(in0[w])
                elif op == Op.XOR or op == Op.AND:
                    stack.append(in0[w])
                    stack.append(in1[w])
        else:
            live = bytearray(b"\x01" * n_wires)

        wmap: Dict[int, int] = {}
        next_wid = 0
        for w in self._input_wires:
            wmap[w] = next_wid
            next_wid += 1

        gate_lines: List[str] = []
        and_emitted = 0

        # Materialize CONST0 / CONST1 lazily using input wire 0 if referenced.
        def ensure_const(val: int) -> int:
            nonlocal next_wid
            if val in wmap:
                return wmap[val]
            if not self._input_wires:
                raise ValueError("Cannot emit Bristol Fashion constants for a circuit with 0 inputs")
            c0 = wmap.get(0)
            if c0 is None:
                c0 = next_wid
                next_wid += 1
                gate_lines.append(f"2 1 0 0 {c0} XOR")
                wmap[0] = c0
            if val == 0:
                return c0
            c1 = next_wid
            next_wid += 1
            gate_lines.append(f"1 1 {c0} {c1} INV")
            wmap[1] = c1
            return c1

        for w in range(2, n_wires):
            if not live[w]:
                continue
            op = ops[w]
            if op == Op.INPUT:
                continue
            if op == Op.NOT:
                a = wmap[in0[w]] if in0[w] >= 2 else ensure_const(in0[w])
                out_w = next_wid
                next_wid += 1
                gate_lines.append(f"1 1 {a} {out_w} INV")
                wmap[w] = out_w
            elif op == Op.XOR:
                a = wmap[in0[w]] if in0[w] >= 2 else ensure_const(in0[w])
                b = wmap[in1[w]] if in1[w] >= 2 else ensure_const(in1[w])
                out_w = next_wid
                next_wid += 1
                gate_lines.append(f"2 1 {a} {b} {out_w} XOR")
                wmap[w] = out_w
            elif op == Op.AND:
                a = wmap[in0[w]] if in0[w] >= 2 else ensure_const(in0[w])
                b = wmap[in1[w]] if in1[w] >= 2 else ensure_const(in1[w])
                out_w = next_wid
                next_wid += 1
                gate_lines.append(f"2 1 {a} {b} {out_w} AND")
                wmap[w] = out_w
                and_emitted += 1

        # Pre-materialize any constants needed by outputs before emitting contiguous trailing outputs.
        for ow in self._output_wires:
            if ow < 2:
                ensure_const(ow)

        # Place outputs on contiguous trailing wires using EQW copies so Bristol readers
        # can read outputs directly from the last num_outputs wires.
        out_wire_base = next_wid
        for ow in self._output_wires:
            src = wmap[ow]
            dst = next_wid
            next_wid += 1
            gate_lines.append(f"1 1 {src} {dst} EQW")

        in_sizes = [len(g.wires) for g in self.input_groups]
        out_sizes = [len(g.wires) for g in self.output_groups]
        header = [
            f"{len(gate_lines)} {next_wid}",
            f"{len(in_sizes)} " + " ".join(str(s) for s in in_sizes) if in_sizes else "0",
            f"{len(out_sizes)} " + " ".join(str(s) for s in out_sizes) if out_sizes else "0",
            "",
        ]
        bristol_text = "\n".join(header + gate_lines) + "\n"

        inputs_layout: List[Dict[str, Any]] = []
        off = 0
        for grp in self.input_groups:
            n = len(grp.wires)
            cname = INPUT_CLASS_NAMES[grp.input_class] if grp.input_class is not None else "unknown"
            inputs_layout.append(
                {
                    "name": grp.name,
                    "start": off,
                    "length": n,
                    "class": cname,
                }
            )
            off += n

        outputs_layout: List[Dict[str, Any]] = []
        off = 0
        for grp in self.output_groups:
            n = len(grp.wires)
            cname = (
                INPUT_CLASS_NAMES[grp.output_class]
                if grp.output_class is not None
                else "unclassified"
            )
            outputs_layout.append(
                {
                    "name": grp.name,
                    "start": off,
                    "length": n,
                    "wire_start": out_wire_base + off,
                    "class": cname,
                }
            )
            off += n

        layout: Dict[str, Any] = {
            "name": self.name,
            "num_wires": next_wid,
            "num_gates": len(gate_lines),
            "num_inputs": len(self._input_wires),
            "num_outputs": len(self._output_wires),
            "and_count": and_emitted,
            "inputs": inputs_layout,
            "outputs": outputs_layout,
            "and_counts_by_region": self.and_counts_by_region(live_only=live_only),
        }
        return bristol_text, layout

    def to_bristol(self, live_only: bool = True) -> str:
        """Export the circuit in Bristol-Fashion-like text format."""
        bristol_text, _ = self.to_bristol_with_layout(live_only=live_only)
        return bristol_text

    def write_bristol_and_layout(self, bristol_path: str, *, live_only: bool = True) -> str:
        """Stream Bristol-Fashion file and sibling JSON layout file, returning layout path."""
        n_wires = len(self.ops)
        ops = self.ops
        in0 = self.in0
        in1 = self.in1
        wcls = self.wire_class
        wreg = self.wire_region
        OP_INPUT = Op.INPUT
        OP_NOT = Op.NOT
        OP_XOR = Op.XOR
        OP_AND = Op.AND
        PUB_CONST = InputClass.PUBLIC_CONST

        live = self._live_mask() if (live_only and self._output_wires) else None

        # Pass 1: count live gates, constant requirements, and per-region AND counts.
        n_gate_ops = 0
        need_c0 = False
        need_c1 = False
        and_emitted = 0
        by_region: Dict[str, int] = {}
        for w in range(2, n_wires):
            if live is not None and not live[w]:
                continue
            op = ops[w]
            if op == OP_INPUT:
                continue
            n_gate_ops += 1
            a = in0[w]
            if a == 0:
                need_c0 = True
            elif a == 1:
                need_c1 = True
            if op == OP_XOR or op == OP_AND:
                b = in1[w]
                if b == 0:
                    need_c0 = True
                elif b == 1:
                    need_c1 = True
                if op == OP_AND:
                    and_emitted += 1
                    if wcls[w] > PUB_CONST:
                        reg = wreg[w] or "default"
                        by_region[reg] = by_region.get(reg, 0) + 1

        for ow in self._output_wires:
            if ow == 0:
                need_c0 = True
            elif ow == 1:
                need_c1 = True
        if need_c1:
            need_c0 = True
        if need_c0 and not self._input_wires:
            raise ValueError("Cannot emit Bristol Fashion constants for a circuit with 0 inputs")

        n_const_gates = (1 if need_c0 else 0) + (1 if need_c1 else 0)
        total_gates = n_gate_ops + n_const_gates + len(self._output_wires)
        total_wires = len(self._input_wires) + total_gates

        wmap = array.array("I", [0]) * n_wires
        next_wid = 0
        for w in self._input_wires:
            wmap[w] = next_wid
            next_wid += 1

        in_sizes = [len(g.wires) for g in self.input_groups]
        out_sizes = [len(g.wires) for g in self.output_groups]
        in_hdr = f"{len(in_sizes)} " + " ".join(str(s) for s in in_sizes) if in_sizes else "0"
        out_hdr = f"{len(out_sizes)} " + " ".join(str(s) for s in out_sizes) if out_sizes else "0"

        c0_wid = -1
        c1_wid = -1
        emitted_gates = 0
        buf: List[str] = []
        CHUNK = 65536

        with open(bristol_path, "w", encoding="ascii", buffering=1 << 20) as f:
            f.write(f"{total_gates} {total_wires}\n{in_hdr}\n{out_hdr}\n\n")

            def emit(line: str) -> None:
                nonlocal emitted_gates
                buf.append(line)
                emitted_gates += 1
                if len(buf) >= CHUNK:
                    f.write("\n".join(buf) + "\n")
                    buf.clear()

            def ensure_const(val: int) -> int:
                nonlocal next_wid, c0_wid, c1_wid
                if val == 0 and c0_wid >= 0:
                    return c0_wid
                if val == 1 and c1_wid >= 0:
                    return c1_wid
                if c0_wid < 0:
                    c0_wid = next_wid
                    next_wid += 1
                    emit(f"2 1 0 0 {c0_wid} XOR")
                if val == 0:
                    return c0_wid
                c1_wid = next_wid
                next_wid += 1
                emit(f"1 1 {c0_wid} {c1_wid} INV")
                return c1_wid

            for w in range(2, n_wires):
                if live is not None and not live[w]:
                    continue
                op = ops[w]
                if op == OP_INPUT:
                    continue
                if op == OP_NOT:
                    a0 = in0[w]
                    a = wmap[a0] if a0 >= 2 else ensure_const(a0)
                    out_w = next_wid
                    next_wid += 1
                    emit(f"1 1 {a} {out_w} INV")
                    wmap[w] = out_w
                elif op == OP_XOR:
                    a0 = in0[w]
                    b0 = in1[w]
                    a = wmap[a0] if a0 >= 2 else ensure_const(a0)
                    b = wmap[b0] if b0 >= 2 else ensure_const(b0)
                    out_w = next_wid
                    next_wid += 1
                    emit(f"2 1 {a} {b} {out_w} XOR")
                    wmap[w] = out_w
                elif op == OP_AND:
                    a0 = in0[w]
                    b0 = in1[w]
                    a = wmap[a0] if a0 >= 2 else ensure_const(a0)
                    b = wmap[b0] if b0 >= 2 else ensure_const(b0)
                    out_w = next_wid
                    next_wid += 1
                    emit(f"2 1 {a} {b} {out_w} AND")
                    wmap[w] = out_w

            for ow in self._output_wires:
                if ow < 2:
                    ensure_const(ow)

            out_wire_base = next_wid
            for ow in self._output_wires:
                src = wmap[ow] if ow >= 2 else (c0_wid if ow == 0 else c1_wid)
                dst = next_wid
                next_wid += 1
                emit(f"1 1 {src} {dst} EQW")

            if buf:
                f.write("\n".join(buf) + "\n")
                buf.clear()

        if emitted_gates != total_gates or next_wid != total_wires:
            raise RuntimeError(
                f"Bristol stream mismatch: gates {emitted_gates}/{total_gates}, "
                f"wires {next_wid}/{total_wires}"
            )

        inputs_layout: List[Dict[str, Any]] = []
        off = 0
        for grp in self.input_groups:
            n = len(grp.wires)
            cname = INPUT_CLASS_NAMES[grp.input_class] if grp.input_class is not None else "unknown"
            inputs_layout.append(
                {
                    "name": grp.name,
                    "start": off,
                    "length": n,
                    "class": cname,
                }
            )
            off += n

        outputs_layout: List[Dict[str, Any]] = []
        off = 0
        for grp in self.output_groups:
            n = len(grp.wires)
            cname = (
                INPUT_CLASS_NAMES[grp.output_class]
                if grp.output_class is not None
                else "unclassified"
            )
            outputs_layout.append(
                {
                    "name": grp.name,
                    "start": off,
                    "length": n,
                    "wire_start": out_wire_base + off,
                    "class": cname,
                }
            )
            off += n

        layout: Dict[str, Any] = {
            "name": self.name,
            "num_wires": next_wid,
            "num_gates": emitted_gates,
            "num_inputs": len(self._input_wires),
            "num_outputs": len(self._output_wires),
            "and_count": and_emitted,
            "inputs": inputs_layout,
            "outputs": outputs_layout,
            "and_counts_by_region": by_region,
        }

        if bristol_path.endswith(".bristol"):
            layout_path = bristol_path[: -len(".bristol")] + ".layout.json"
        else:
            layout_path = bristol_path + ".layout.json"
        with open(layout_path, "w", encoding="ascii") as f:
            json.dump(layout, f, indent=2)
            f.write("\n")
        return layout_path


def eval_bristol(text: str, input_bits: Sequence[int]) -> List[int]:
    """Parse and evaluate a Bristol-Fashion circuit produced by Circuit.to_bristol()."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    num_gates, num_wires = map(int, lines[0].split())
    in_parts = list(map(int, lines[1].split()))
    out_parts = list(map(int, lines[2].split()))
    total_in = sum(in_parts[1:]) if in_parts[0] > 0 else 0
    total_out = sum(out_parts[1:]) if out_parts[0] > 0 else 0
    if len(input_bits) != total_in:
        raise ValueError(f"Expected {total_in} input bits, got {len(input_bits)}")

    vals = bytearray(num_wires)
    for i, b in enumerate(input_bits):
        vals[i] = b & 1

    gate_lines = lines[3:]
    if len(gate_lines) != num_gates:
        raise ValueError(f"Header says {num_gates} gates, found {len(gate_lines)}")
    for ln in gate_lines:
        parts = ln.split()
        gtype = parts[-1]
        if gtype == "AND":
            vals[int(parts[4])] = vals[int(parts[2])] & vals[int(parts[3])]
        elif gtype == "XOR":
            vals[int(parts[4])] = vals[int(parts[2])] ^ vals[int(parts[3])]
        elif gtype == "INV":
            vals[int(parts[3])] = vals[int(parts[2])] ^ 1
        elif gtype == "EQW":
            vals[int(parts[3])] = vals[int(parts[2])]
        else:
            raise ValueError(f"Unsupported Bristol gate type: {gtype!r}")
    return [vals[num_wires - total_out + i] for i in range(total_out)]


def optimize_public_const_and_sharing(
    circuit: Circuit, *, canonicalize_linear: bool = True, max_linear_terms: int = 128
) -> Circuit:
    """Rewrite AND(a ^ c1, b ^ c2) with public-constant parities c1, c2 into
    AND(a, b) ^ c2*a ^ c1*b ^ (c1 & c2) and merge structurally identical AND gates.

    When canonicalize_linear is True, small XOR expressions (up to max_linear_terms
    nonlinear/input basis wires) are additionally canonicalized modulo XOR
    associativity, commutativity, and self-cancellation so equivalent linear
    combinations of shared wires normalize to the exact same operand wire id.
    """
    opt = Circuit(name=f"{circuit.name}_opt")
    n_old = len(circuit.ops)

    # Map old wire id -> (base_wire_in_opt, const_parity_bit)
    # Invariant: base_wire_in_opt is never Op.NOT and never CONST1 (CONST0 = 0).
    base_map: List[int] = [0] * n_old
    par_map: bytearray = bytearray(n_old)
    base_map[0] = 0
    par_map[0] = 0
    base_map[1] = 0
    par_map[1] = 1

    # Optional linear canonicalization: map opt base wire -> frozenset/tuple of basis wire ids
    # (None if support exceeds max_linear_terms).
    lin_basis: Dict[int, Optional[Tuple[int, ...]]] = {0: ()}
    lin_table: Dict[Tuple[int, ...], int] = {(): 0}

    def materialize_linear(terms: Tuple[int, ...]) -> int:
        hit = lin_table.get(terms)
        if hit is not None:
            return hit
        if len(terms) == 1:
            w = terms[0]
            lin_table[terms] = w
            return w
        # Balanced XOR tree to keep depth minimal.
        mid = len(terms) // 2
        left = materialize_linear(terms[:mid])
        right = materialize_linear(terms[mid:])
        w = opt.xor_gate(left, right)
        lin_table[terms] = w
        lin_basis[w] = terms
        return w

    def xor_bases(a: int, b: int) -> int:
        if a == 0:
            return b
        if b == 0:
            return a
        if a == b:
            return 0
        if canonicalize_linear:
            la = lin_basis.get(a)
            lb = lin_basis.get(b)
            if la is not None and lb is not None and len(la) + len(lb) <= max_linear_terms:
                # Symmetric difference of two sorted tuples.
                merged: List[int] = []
                i = j = 0
                na, nb = len(la), len(lb)
                while i < na and j < nb:
                    va, vb = la[i], lb[j]
                    if va < vb:
                        merged.append(va)
                        i += 1
                    elif vb < va:
                        merged.append(vb)
                        j += 1
                    else:
                        i += 1
                        j += 1
                if i < na:
                    merged.extend(la[i:])
                if j < nb:
                    merged.extend(lb[j:])
                terms = tuple(merged)
                return materialize_linear(terms)
        w = opt.xor_gate(a, b)
        if canonicalize_linear and w not in lin_basis:
            lin_basis[w] = None
        return w

    # Recreate inputs identically in opt.
    for grp in circuit.input_groups:
        icls = grp.input_class if grp.input_class is not None else InputClass.PARTY0
        new_wires = opt.add_input(grp.name, len(grp.wires), icls)
        for old_w, new_w in zip(grp.wires, new_wires):
            base_map[old_w] = new_w
            par_map[old_w] = 0
            if canonicalize_linear:
                lin_basis[new_w] = (new_w,)
                lin_table[(new_w,)] = new_w

    ops = circuit.ops
    in0 = circuit.in0
    in1 = circuit.in1
    wreg = circuit.wire_region
    OP_NOT = Op.NOT
    OP_XOR = Op.XOR
    OP_AND = Op.AND

    for w in range(2, n_old):
        op = ops[w]
        if op == Op.INPUT:
            continue
        opt._current_region = wreg[w]
        if op == OP_NOT:
            u = in0[w]
            base_map[w] = base_map[u]
            par_map[w] = par_map[u] ^ 1
        elif op == OP_XOR:
            u = in0[w]
            v = in1[w]
            base_map[w] = xor_bases(base_map[u], base_map[v])
            par_map[w] = par_map[u] ^ par_map[v]
        elif op == OP_AND:
            u = in0[w]
            v = in1[w]
            a, c1 = base_map[u], par_map[u]
            b, c2 = base_map[v], par_map[v]

            # AND(a ^ c1, b ^ c2) = AND(a, b) ^ (c2 * a) ^ (c1 * b) ^ (c1 & c2)
            # Note: if a == 0 or b == 0, AND(a, b) == 0.
            if a == 0:
                res_base = b if c1 else 0
                res_par = c1 & c2
            elif b == 0:
                res_base = a if c2 else 0
                res_par = c1 & c2
            elif a == b:
                # (a ^ c1) & (a ^ c2) = a if c1==c2==0, 0 if c1!=c2, ~a if c1==c2==1
                if c1 == c2:
                    res_base = a
                    res_par = c1
                else:
                    res_base = 0
                    res_par = 0
            else:
                ab = opt.and_gate(a, b)
                if canonicalize_linear and ab not in lin_basis:
                    lin_basis[ab] = (ab,)
                    lin_table[(ab,)] = ab
                res_base = ab
                if c2:
                    res_base = xor_bases(res_base, a)
                if c1:
                    res_base = xor_bases(res_base, b)
                res_par = c1 & c2

            base_map[w] = res_base
            par_map[w] = res_par

    opt._current_region = ""
    for grp in circuit.output_groups:
        out_wires = [
            opt.not_gate(base_map[w]) if par_map[w] else base_map[w] for w in grp.wires
        ]
        opt.add_output(grp.name, out_wires, output_class=grp.output_class)

    return opt
