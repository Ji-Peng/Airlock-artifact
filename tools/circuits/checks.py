"""Mechanical structural checks for Boolean circuits.

Provides three structural invariants checked directly on a Circuit DAG:
1. Every public-input wire and every cross-circuit input wire reaches at least
   one live AND gate through XOR/NOT gates only.
2. Every output wire opened in the clear is the output of an AND gate or an
   XOR/NOT expression whose exact GF(2) support contains an AND-gate output.
3. No constant enters as an input wire and all constants are folded (no live
   gate or output references CONST0/CONST1, and no live AND operates purely on
   constant/public-constant wires).

check_opened_masks_fresh strengthens 2 for masks that are opened during
preprocessing: the AND-output parts of all opened masks must be linearly
independent, so the opened masks are uniform and independent of every input
mask.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, List, Optional, Sequence, Tuple

from tools.circuits.builder import Circuit, InputClass, Op, is_offline_region


@dataclasses.dataclass(frozen=True)
class WireViolation:
    group: str
    index: int
    wire: int
    detail: str


@dataclasses.dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    checked_count: int
    violations: Tuple[WireViolation, ...] = ()


@dataclasses.dataclass(frozen=True)
class CircuitCheckReport:
    circuit_name: str
    checks: Tuple[CheckResult, ...]

    @property
    def passed(self) -> bool:
        return all(chk.passed for chk in self.checks)

    def format_summary(self, max_violations: int = 10) -> str:
        status = "PASS" if self.passed else "FAIL"
        lines = [f"[{status}] {self.circuit_name}"]
        for chk in self.checks:
            cstatus = "ok" if chk.passed else f"FAIL ({len(chk.violations)} violations)"
            lines.append(f"  - {chk.name}: {cstatus} (checked {chk.checked_count} items)")
            for v in chk.violations[:max_violations]:
                lines.append(f"      {v.group}[{v.index}] (wire {v.wire}): {v.detail}")
            if len(chk.violations) > max_violations:
                lines.append(f"      ... and {len(chk.violations) - max_violations} more")
        return "\n".join(lines)


def _compute_live_mask(circuit: Circuit) -> bytearray:
    """Return a byte mask of wires reachable backwards from registered outputs."""
    n = len(circuit.ops)
    if not circuit._output_wires:
        return bytearray(b"\x01" * n)
    live = bytearray(n)
    stack = list(circuit._output_wires)
    ops = circuit.ops
    in0 = circuit.in0
    in1 = circuit.in1
    OP_NOT = Op.NOT
    OP_XOR = Op.XOR
    OP_AND = Op.AND
    while stack:
        w = stack.pop()
        if live[w]:
            continue
        live[w] = 1
        op = ops[w]
        if op == OP_NOT:
            stack.append(in0[w])
        elif op == OP_XOR or op == OP_AND:
            stack.append(in0[w])
            stack.append(in1[w])
    return live


def check_inputs_reach_and(
    circuit: Circuit,
    *,
    input_groups: Optional[Sequence[str]] = None,
    cross_circuit_inputs: Sequence[str] = (),
) -> CheckResult:
    """Check 1: every selected public/cross-circuit input reaches a live AND via XOR/NOT only."""
    groups_by_name = {grp.name: grp for grp in circuit.input_groups}
    if input_groups is not None:
        selected = []
        for gname in input_groups:
            if gname not in groups_by_name:
                raise KeyError(f"Unknown input group {gname!r} in circuit {circuit.name!r}")
            selected.append(groups_by_name[gname])
    else:
        cross_set = set(cross_circuit_inputs)
        for gname in cross_set:
            if gname not in groups_by_name:
                raise KeyError(f"Unknown cross-circuit input group {gname!r} in circuit {circuit.name!r}")
        selected = [
            grp
            for grp in circuit.input_groups
            if grp.input_class in (InputClass.PUBLIC_CONST, InputClass.PUBLIC_ONLINE, InputClass.CROSS)
            or grp.name in cross_set
        ]

    n = len(circuit.ops)
    live = _compute_live_mask(circuit)
    ops = circuit.ops
    in0 = circuit.in0
    in1 = circuit.in1
    OP_NOT = Op.NOT
    OP_XOR = Op.XOR
    OP_AND = Op.AND

    # Reverse-topological propagation: reaches_and[u] == 1 iff u reaches a live AND gate
    # through zero or more live XOR/NOT gates.
    reaches_and = bytearray(n)
    for w in range(n - 1, 1, -1):
        if not live[w]:
            continue
        op = ops[w]
        if op == OP_AND:
            reaches_and[in0[w]] = 1
            reaches_and[in1[w]] = 1
        elif reaches_and[w]:
            if op == OP_NOT:
                reaches_and[in0[w]] = 1
            elif op == OP_XOR:
                reaches_and[in0[w]] = 1
                reaches_and[in1[w]] = 1

    violations: List[WireViolation] = []
    checked = 0
    for grp in selected:
        for idx, w in enumerate(grp.wires):
            checked += 1
            if not reaches_and[w]:
                reason = (
                    "input wire is dead (unreachable from outputs)"
                    if not live[w]
                    else "does not reach any live AND gate through XOR/NOT gates only"
                )
                violations.append(WireViolation(grp.name, idx, w, reason))

    return CheckResult(
        name="inputs_reach_and",
        passed=len(violations) == 0,
        checked_count=checked,
        violations=tuple(violations),
    )


def check_opened_outputs_have_and_support(
    circuit: Circuit,
    *,
    output_groups: Sequence[str] = (),
    online_only: bool = False,
) -> CheckResult:
    """Check 2: every opened output is an AND output or XOR/NOT whose exact GF(2) support contains an AND.

    When online_only is True, only AND-gate outputs outside offline regions count toward support.
    """
    groups_by_name = {grp.name: grp for grp in circuit.output_groups}
    targets: List[Tuple[str, int, int]] = []
    for gname in output_groups:
        if gname not in groups_by_name:
            raise KeyError(f"Unknown output group {gname!r} in circuit {circuit.name!r}")
        grp = groups_by_name[gname]
        for idx, w in enumerate(grp.wires):
            targets.append((grp.name, idx, w))

    if not targets:
        return CheckResult(
            name="opened_outputs_and_support",
            passed=True,
            checked_count=0,
            violations=(),
        )

    ops = circuit.ops
    in0 = circuit.in0
    in1 = circuit.in1
    wreg = circuit.wire_region
    n = len(ops)
    OP_NOT = Op.NOT
    OP_XOR = Op.XOR
    OP_AND = Op.AND

    violations: List[WireViolation] = []
    detail_msg = (
        "XOR/NOT support contains no online-region AND-gate output"
        if online_only
        else "XOR/NOT support contains no AND-gate output"
    )
    chunk_size = 256
    for start in range(0, len(targets), chunk_size):
        batch = targets[start : start + chunk_size]
        # Track exact GF(2) multiplicity of each wire in every output of this batch.
        parity = [0] * n
        for j, (_, _, w) in enumerate(batch):
            parity[w] ^= 1 << j
        full_mask = (1 << len(batch)) - 1
        has_and = 0

        for w in range(n - 1, 1, -1):
            p = parity[w]
            if not p:
                continue
            op = ops[w]
            if op == OP_XOR:
                parity[in0[w]] ^= p
                parity[in1[w]] ^= p
            elif op == OP_NOT:
                parity[in0[w]] ^= p
            elif op == OP_AND:
                if not online_only or not is_offline_region(wreg[w]):
                    has_and |= p
                    if has_and == full_mask:
                        break

        if has_and != full_mask:
            for j, (gname, idx, w) in enumerate(batch):
                if not ((has_and >> j) & 1):
                    violations.append(WireViolation(gname, idx, w, detail_msg))

    return CheckResult(
        name="opened_outputs_and_support",
        passed=len(violations) == 0,
        checked_count=len(targets),
        violations=tuple(violations),
    )


def check_public_output_obligation(
    circuit: Circuit,
    *,
    opened_outputs: Optional[Sequence[str]] = None,
) -> CheckResult:
    """Verify only PUBLIC_OUTPUT wires are opened and each depends (through XOR/NOT)
    on at least one AND-gate output in the online region.
    """
    groups_by_name = {grp.name: grp for grp in circuit.output_groups}
    violations: List[WireViolation] = []

    pub_out_groups = [
        grp.name for grp in circuit.output_groups if grp.output_class == InputClass.PUBLIC_OUTPUT
    ]

    if opened_outputs is not None:
        for gname in opened_outputs:
            if gname not in groups_by_name:
                raise KeyError(f"Unknown output group {gname!r} in circuit {circuit.name!r}")
            grp = groups_by_name[gname]
            if grp.output_class != InputClass.PUBLIC_OUTPUT:
                cls_label = grp.output_class.name if grp.output_class is not None else "None"
                for idx, w in enumerate(grp.wires):
                    violations.append(
                        WireViolation(
                            grp.name,
                            idx,
                            w,
                            f"opened output group has class {cls_label}, expected PUBLIC_OUTPUT",
                        )
                    )
        opened_set = set(opened_outputs)
        for gname in pub_out_groups:
            if gname not in opened_set:
                grp = groups_by_name[gname]
                for idx, w in enumerate(grp.wires):
                    violations.append(
                        WireViolation(
                            grp.name,
                            idx,
                            w,
                            "PUBLIC_OUTPUT group is not listed among opened outputs",
                        )
                    )

    support_res = check_opened_outputs_have_and_support(
        circuit,
        output_groups=pub_out_groups,
        online_only=True,
    )
    violations.extend(support_res.violations)

    return CheckResult(
        name="public_output_obligation",
        passed=len(violations) == 0,
        checked_count=len(circuit._output_wires),
        violations=tuple(violations),
    )


def check_opened_masks_fresh(
    circuit: Circuit,
    *,
    output_groups: Sequence[str],
    online_only: bool = True,
) -> CheckResult:
    """Every opened output mask contains a fresh AND-output mask.

    A wire's mask is the XOR of the input-wire masks and AND-output masks in
    its exact GF(2) support (XOR and NOT propagate masks; every AND output
    carries a fresh uniform mask). The check requires that the AND-output
    parts of the opened masks are linearly independent over GF(2) (the
    output-by-AND incidence matrix has full row rank), and that every opened
    mask has a nonzero AND-output part. Then the opened masks are uniform and
    independent of every input-wire mask (for example of the r masks that
    the opened y_hat values hide). When online_only is True, AND gates of
    offline regions do not count.
    """
    groups_by_name = {grp.name: grp for grp in circuit.output_groups}
    targets: List[Tuple[str, int, int]] = []
    for gname in output_groups:
        if gname not in groups_by_name:
            raise KeyError(f"Unknown output group {gname!r} in circuit {circuit.name!r}")
        for idx, w in enumerate(groups_by_name[gname].wires):
            targets.append((gname, idx, w))

    ops = circuit.ops
    in0 = circuit.in0
    in1 = circuit.in1
    wreg = circuit.wire_region
    n = len(ops)
    m = len(targets)

    # Reverse topological sweep with one GF(2) bit per opened wire: when the
    # sweep reaches wire w, parity[w] holds the set of opened wires whose
    # exact support contains w. Entries are dropped once propagated, so only
    # the frontier is kept in memory.
    parity: Dict[int, int] = {}
    for j, (_, _, w) in enumerate(targets):
        parity[w] = parity.get(w, 0) ^ (1 << j)
    has_and = 0
    fresh = 0
    basis: Dict[int, int] = {}
    rank = 0
    for w in range(n - 1, 1, -1):
        p = parity.pop(w, 0)
        if not p:
            continue
        op = ops[w]
        if op == Op.XOR:
            for x in (in0[w], in1[w]):
                q = parity.get(x, 0) ^ p
                if q:
                    parity[x] = q
                else:
                    parity.pop(x, None)
        elif op == Op.NOT:
            x = in0[w]
            q = parity.get(x, 0) ^ p
            if q:
                parity[x] = q
            else:
                parity.pop(x, None)
        elif op == Op.AND and not (online_only and is_offline_region(wreg[w])):
            has_and |= p
            if p & (p - 1) == 0:
                fresh |= p
            elif rank < m:
                # Column of the output-by-AND incidence matrix; keep a
                # GF(2) basis keyed by leading bit (the sweep meets the AND
                # gates closest to the outputs first, so the rank usually
                # fills early).
                v = p
                while v:
                    lead = v.bit_length() - 1
                    b = basis.get(lead)
                    if b is None:
                        basis[lead] = v
                        rank += 1
                        break
                    v ^= b

    # Unit columns (an AND private to one opened wire) also count towards
    # the rank.
    for j in range(m):
        if (fresh >> j) & 1:
            v = 1 << j
            while v:
                lead = v.bit_length() - 1
                b = basis.get(lead)
                if b is None:
                    basis[lead] = v
                    rank += 1
                    break
                v ^= b
    full_rank = rank == m

    violations: List[WireViolation] = []
    for j, (gname, idx, w) in enumerate(targets):
        if not (has_and >> j) & 1:
            violations.append(WireViolation(gname, idx, w, "mask has no AND-output component"))
    if not full_rank and not violations:
        violations.append(
            WireViolation(
                "*", rank, -1, f"AND-output parts of the opened masks have rank {rank} < {m}"
            )
        )
    return CheckResult(
        name="opened_masks_fresh",
        passed=len(violations) == 0,
        checked_count=len(targets),
        violations=tuple(violations),
    )


def check_no_constant_inputs(circuit: Circuit) -> CheckResult:
    """Check 3: no constant enters as an input wire and all constants are folded."""
    ops = circuit.ops
    in0 = circuit.in0
    in1 = circuit.in1
    wcls = circuit.wire_class
    live = _compute_live_mask(circuit)

    violations: List[WireViolation] = []
    checked = 0

    # 1. No input group / wire may carry InputClass.CONST or a CONST0/CONST1 op.
    for grp in circuit.input_groups:
        for idx, w in enumerate(grp.wires):
            checked += 1
            if grp.input_class == InputClass.CONST or wcls[w] == InputClass.CONST:
                violations.append(
                    WireViolation(grp.name, idx, w, "input wire has InputClass.CONST")
                )
            elif ops[w] in (Op.CONST0, Op.CONST1):
                violations.append(
                    WireViolation(grp.name, idx, w, "input wire is a constant node")
                )

    # 2. No live gate may take CONST0/CONST1 as an operand, and no live AND may be constant-only.
    OP_NOT = Op.NOT
    OP_XOR = Op.XOR
    OP_AND = Op.AND
    for w in range(2, len(ops)):
        if not live[w]:
            continue
        op = ops[w]
        if op == OP_NOT:
            checked += 1
            if ops[in0[w]] in (Op.CONST0, Op.CONST1):
                violations.append(WireViolation("gate", w, w, f"unfolded constant operand {in0[w]} in NOT"))
        elif op == OP_XOR or op == OP_AND:
            checked += 1
            if ops[in0[w]] in (Op.CONST0, Op.CONST1) or ops[in1[w]] in (Op.CONST0, Op.CONST1):
                violations.append(
                    WireViolation("gate", w, w, f"unfolded constant operand in {Op(op).name}")
                )
            if op == OP_AND and wcls[w] <= InputClass.PUBLIC_CONST:
                violations.append(
                    WireViolation("gate", w, w, "live AND gate operates only on constant/public_const wires")
                )

    # 3. No output wire may be a bare constant.
    for grp in circuit.output_groups:
        for idx, w in enumerate(grp.wires):
            checked += 1
            if ops[w] in (Op.CONST0, Op.CONST1):
                violations.append(
                    WireViolation(grp.name, idx, w, "output wire is an unfolded constant")
                )

    return CheckResult(
        name="no_constant_inputs",
        passed=len(violations) == 0,
        checked_count=checked,
        violations=tuple(violations),
    )


def check_circuit(
    circuit: Circuit,
    *,
    cross_circuit_inputs: Sequence[str] = (),
    opened_outputs: Sequence[str] = (),
    input_groups: Optional[Sequence[str]] = None,
) -> CircuitCheckReport:
    """Run all three structural checks on a circuit."""
    c1 = check_inputs_reach_and(
        circuit,
        input_groups=input_groups,
        cross_circuit_inputs=cross_circuit_inputs,
    )
    c2 = check_opened_outputs_have_and_support(
        circuit,
        output_groups=opened_outputs,
    )
    c3 = check_no_constant_inputs(circuit)
    return CircuitCheckReport(circuit_name=circuit.name, checks=(c1, c2, c3))


def check_alpha(circuit: Circuit, *, noise_wires: bool = False) -> CircuitCheckReport:
    """Run structural checks configured for circuit alpha."""
    out_names = {grp.name for grp in circuit.output_groups}
    if noise_wires or "y_masked" in out_names:
        opened = ("y_masked",)
    else:
        opened = tuple(g for g in ("y", "e1", "e2", "m_prime") if g in out_names)
    return check_circuit(circuit, cross_circuit_inputs=(), opened_outputs=opened)


def check_beta(circuit: Circuit, *, noise_wires: bool = False) -> CircuitCheckReport:
    """Run structural checks configured for circuit beta."""
    in_names = {grp.name for grp in circuit.input_groups}
    if noise_wires or "e1" in in_names:
        cross = ("e1", "e2", "m_prime", "K_prime")
    else:
        cross = ("K_prime",)
    return check_circuit(circuit, cross_circuit_inputs=cross, opened_outputs=())


def check_v2_circuit(
    circuit: Circuit,
    *,
    opened_outputs: Optional[Sequence[str]] = None,
) -> CircuitCheckReport:
    """Run structural and PUBLIC_OUTPUT obligation checks on a v2 protocol circuit."""
    c1 = check_inputs_reach_and(circuit)
    c2 = check_public_output_obligation(circuit, opened_outputs=opened_outputs)
    c3 = check_no_constant_inputs(circuit)
    return CircuitCheckReport(circuit_name=circuit.name, checks=(c1, c2, c3))


def check_alpha_v2(circuit: Circuit) -> CircuitCheckReport:
    """Run v2 structural and PUBLIC_OUTPUT obligation checks on circuit_alpha_v2."""
    return check_v2_circuit(circuit, opened_outputs=("y_hat",))


def check_beta_v2(circuit: Circuit) -> CircuitCheckReport:
    """Run v2 structural and PUBLIC_OUTPUT obligation checks on circuit_beta_v2."""
    return check_v2_circuit(circuit, opened_outputs=())
