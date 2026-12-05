"""Budget arithmetic and the measured validation-cost and Falcon-length runs.

The repeat count is the BIP-342 tapscript budget as stated in the vendored
script.h: each signature check spends VALIDATION_WEIGHT_PER_SIGOP_PASSED
units, and an input may spend witness bytes plus VALIDATION_WEIGHT_OFFSET.
Block input counts use the same omission as the comparison script: no
transaction or output overhead, so the input count is an upper bound.
The verify times are wall-clock measurements of OQS_SIG_verify, not that
count multiplied by a median.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from auditor.bench.run_oqs import _lib_dir, _prefix
from auditor.util import ROOT

BINARY = ROOT / "build" / "claims_run"
SRC = ROOT / "auditor" / "bench" / "claims_run.c"

MAX_BLOCK_WEIGHT = 4_000_000
INPUT_NONWITNESS_WEIGHT = 4 * (36 + 1 + 4)
CONTROL_BLOCK = 33
VALIDATION_WEIGHT_OFFSET = 50
SCHNORR_SIGOP_COST = 50

SCHEMES = (
    ("ML-DSA-44", "ML-DSA-44", 31),
    ("Falcon-512", "Falcon-512", 31),
    ("SLH-DSA-SHA2-128s", "SLH_DSA_PURE_SHA2_128S", 31),
)


def compact_size(n: int) -> int:
    if n < 253:
        return 1
    if n <= 0xFFFF:
        return 3
    return 5


def push_len(n: int) -> int:
    if n <= 75:
        return 1
    if n <= 0xFF:
        return 2
    if n <= 0xFFFF:
        return 3
    return 5


def witness_size(item_lens: list[int]) -> int:
    return compact_size(len(item_lens)) + sum(compact_size(n) + n for n in item_lens)


def repeat_leaf_witness(pk: int, sig: int, n: int) -> int:
    """Script is <pk> (OP_2DUP OP_CHECK) * (n-1) OP_CHECK, plus a 33-byte control block."""
    script = push_len(pk) + pk + 2 * (n - 1) + 1
    return witness_size([sig, script, CONTROL_BLOCK])


def affordable(pk: int, sig: int, n: int, op_cost: int) -> bool:
    return n * op_cost <= repeat_leaf_witness(pk, sig, n) + VALIDATION_WEIGHT_OFFSET


def max_repeats(pk: int, sig: int, op_cost: int) -> int:
    if not affordable(pk, sig, 1, op_cost):
        return 0
    n = 1
    while n < 100_000 and affordable(pk, sig, n + 1, op_cost):
        n += 1
    return n


def block_inputs(witness: int) -> int:
    return MAX_BLOCK_WEIGHT // (INPUT_NONWITNESS_WEIGHT + witness)


def pricing_plan(pk: int, sig: int, op_cost: int) -> dict:
    repeats = max_repeats(pk, sig, op_cost)
    witness = repeat_leaf_witness(pk, sig, repeats) if repeats else 0
    inputs = block_inputs(witness) if repeats else 0
    return {
        "op_cost_units": op_cost,
        "repeats_per_input": repeats,
        "witness_bytes": witness,
        "inputs_per_block": inputs,
        "verifies_per_block": inputs * repeats,
        "input_formula": "MAX_BLOCK_WEIGHT // (4*(36+1+4) + witness_bytes). Transaction and output bytes are omitted, so this input count is an upper bound.",
    }


def ensure_binary(prefix: Path | None = None) -> Path:
    prefix = prefix or _prefix()
    BINARY.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "gcc",
        "-O2",
        "-o",
        str(BINARY),
        str(SRC),
        f"-I{prefix / 'include'}",
        f"-L{_lib_dir(prefix)}",
        "-loqs",
    ]
    subprocess.check_call(cmd)
    return BINARY


def _run(binary: Path, args: list[str], prefix: Path | None = None) -> dict:
    prefix = prefix or _prefix()
    env = os.environ.copy()
    lib = str(_lib_dir(prefix))
    env["LD_LIBRARY_PATH"] = lib + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    raw = subprocess.check_output([str(binary), *args], env=env, text=True)
    return json.loads(raw)


def classify_falcon(row: dict) -> dict:
    """Name the result from the counts. This is not a second-implementation run."""
    signed = int(row["signed"])
    stripped = int(row["strip_all_trailing_zeros_accept"])
    partial = int(row["partial_strip_accept"])
    changed = int(row["changed_message_accept"])
    full = int(row["full_width_accept"])
    gate = int(row["exact_length_gate_would_reject_stripped_raw_accepts"])
    if signed > 0 and full == signed and stripped == signed and partial == 0 and changed == 0 and gate == stripped:
        kind = "encoding_malleability"
        text = (
            "liboqs accepted every full-width Falcon-padded-512 signature and every copy with all trailing zero bytes removed. "
            "Partial strips, a one-byte truncation, an appended zero, and a changed message were rejected. "
            "Two callers of this same verify function agree on those bytes. "
            "A consensus rule that requires the registered length before calling verify rejects the shorter encoding, so the two rules disagree. "
            "This run did not execute a second Falcon implementation, so it did not observe a chain split."
        )
    elif stripped == 0 and full == signed:
        kind = "exact_length_already_enforced"
        text = "liboqs rejected every trailing-zero-stripped signature in this sample."
    else:
        kind = "mixed"
        text = "The accept counts do not match either a uniform strip acceptance or a uniform strip rejection."
    return {"classification": kind, "text": text}


def measure(prefix: Path | None = None, falcon_n: int = 64) -> dict:
    prefix = prefix or _prefix()
    binary = ensure_binary(prefix)
    rows = []
    for label, alg, runs in SCHEMES:
        median = _run(binary, ["median", alg, str(runs)], prefix)
        pk = int(median["public_key_bytes"])
        sig = int(median["signature_bytes"])
        schnorr_priced = pricing_plan(pk, sig, SCHNORR_SIGOP_COST)
        length_priced = pricing_plan(pk, sig, pk + sig)
        measured = {}
        for name, plan in (("schnorr_priced", schnorr_priced), ("length_priced", length_priced)):
            count = int(plan["verifies_per_block"])
            loop = _run(binary, ["loop", alg, str(count)], prefix)
            measured[name] = {
                "verifies": count,
                "elapsed_ns": int(loop["elapsed_ns"]),
                "elapsed_ms": int(loop["elapsed_ns"]) / 1e6,
            }
        attack_ms = measured["schnorr_priced"]["elapsed_ms"]
        honest_ms = measured["length_priced"]["elapsed_ms"]
        rows.append(
            {
                "scheme": label,
                "algorithm": alg,
                "median": median,
                "schnorr_priced": schnorr_priced,
                "length_priced": length_priced,
                "measured_loops": measured,
                "measured_ratio_schnorr_priced_over_length_priced": (attack_ms / honest_ms) if honest_ms else None,
            }
        )
    falcon = _run(binary, ["falcon", str(falcon_n)], prefix)
    return {"schemes": rows, "falcon": falcon, "falcon_classification": classify_falcon(falcon)}
