"""Parse consensus and policy constants out of the vendored Bitcoin Core headers.

The numbers are not typed in here. They are read from the files pinned in
the registry, and the parser records the line it matched.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from auditor.util import ROOT

CORE = ROOT / "sources" / "upstream" / "bitcoin-core" / "v32.1"

# A named integer constant, either `NAME = 520` or `NAME{4'000'000}`.
_ASSIGN = re.compile(
    r"\b(?P<name>[A-Z][A-Z0-9_]*)\s*(?:=\s*\{|=\s*|\{)\s*(?P<rhs>[0-9][0-9_']*)\s*\}?"
)


def _parse_int(token: str) -> int:
    return int(token.replace("'", "").replace("_", ""), 10)


@dataclass(frozen=True)
class Constant:
    name: str
    value: int
    file: str
    line: int
    text: str


def _scan(path: Path) -> dict[str, Constant]:
    found: dict[str, Constant] = {}
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        # Skip the expression form (NAME = OTHER + ...). Integer literals only.
        if any(op in line for op in ("+", "-", "*", "/")):
            continue
        m = _ASSIGN.search(line)
        if not m:
            continue
        name = m.group("name")
        found[name] = Constant(name, _parse_int(m.group("rhs")), str(path.relative_to(ROOT)), i, line.strip())
    return found


def load_core_limits() -> dict[str, Constant]:
    limits: dict[str, Constant] = {}
    for name in ("consensus.h", "script.h", "policy.h", "interpreter.h"):
        limits.update(_scan(CORE / name))
    required = [
        "MAX_BLOCK_WEIGHT",
        "WITNESS_SCALE_FACTOR",
        "MAX_SCRIPT_ELEMENT_SIZE",
        "MAX_SCRIPT_SIZE",
        "MAX_STACK_SIZE",
        "MAX_STANDARD_TX_WEIGHT",
        "MAX_STANDARD_P2WSH_STACK_ITEM_SIZE",
        "MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE",
        "MAX_STANDARD_P2WSH_SCRIPT_SIZE",
        "MAX_STANDARD_P2WSH_STACK_ITEMS",
        "MIN_STANDARD_TX_NONWITNESS_SIZE",
        "TAPROOT_CONTROL_BASE_SIZE",
        "TAPROOT_CONTROL_NODE_SIZE",
        "TAPROOT_CONTROL_MAX_NODE_COUNT",
        "COINBASE_MATURITY",
    ]
    missing = [n for n in required if n not in limits]
    if missing:
        raise RuntimeError(f"failed to parse Bitcoin Core constants: {missing}")
    return limits


def witness_stack_limit_lines() -> dict[str, int | str]:
    """Line numbers of the initial-witness-element size check in interpreter.cpp."""
    path = CORE / "interpreter.cpp"
    lines = path.read_text(encoding="utf-8").splitlines()
    comment = "Disallow stack item size > MAX_SCRIPT_ELEMENT_SIZE in witness stack"
    hits = [i for i, line in enumerate(lines, start=1) if comment in line]
    if len(hits) != 1:
        raise RuntimeError(f"expected one witness-element size check, found {hits}")
    start = hits[0]
    window = "\n".join(lines[start - 1 : start + 3])
    if "MAX_SCRIPT_ELEMENT_SIZE" not in window:
        raise RuntimeError("size check comment is not followed by the comparison")
    # OP_SUCCESS returns before this loop. Record that line too.
    success = [
        i
        for i, line in enumerate(lines, start=1)
        if "OP_SUCCESSx processing overrides everything, including stack element size limits" in line
    ]
    if len(success) != 1:
        raise RuntimeError(f"expected one OP_SUCCESS override comment, found {success}")
    return {
        "file": str(path.relative_to(ROOT)),
        "push_size_comment_line": start,
        "op_success_overrides_line": success[0],
        "excerpt": window,
    }


def target_spacing_seconds() -> dict[str, int | str]:
    path = CORE / "chainparams.cpp"
    lines = path.read_text(encoding="utf-8").splitlines()
    hits = []
    for i, line in enumerate(lines, start=1):
        if "nPowTargetSpacing" in line and "10 * 60" in line:
            hits.append(i)
    if len(hits) < 1:
        raise RuntimeError("nPowTargetSpacing = 10 * 60 not found")
    return {
        "file": str(path.relative_to(ROOT)),
        "seconds": 600,
        "expression": "10 * 60",
        "lines": hits,
        "note": "Protocol retarget target from the vendored chainparams.cpp. Not a measurement of historical block times.",
    }
