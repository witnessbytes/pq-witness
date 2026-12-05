"""Run the Winterfell example binary and record what it actually printed.

PROXY, NOT AN SLH-DSA STARK. The circuit is Lamport+ signature aggregation
(hash-based one-time signatures inside a STARK). It is a Lamport+ hash-based
proxy. It is not SLH-DSA (FIPS 205) and not a Bitcoin consensus proof. Any
number derived from it is a proxy estimate, not an SLH-DSA measurement.
The real SLH-DSA proof lives in `auditor/bench/slh_risc0.py`.

Numbers are parsed from the tool's stdout. If a line is missing, that field
stays null.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path

from auditor.bench.run_oqs import _host
from auditor.proxy_label import PROXY_LABEL, PROXY_STATUS, label_fields


def _int_field(text: str, pattern: str) -> int | None:
    match = re.search(pattern, text)
    if not match:
        return None
    return int(match.group(1).replace(",", ""))


def _winterfell_git() -> dict[str, str] | None:
    src = Path("/tmp/winterfell-src")
    if not (src / ".git").exists():
        return None
    commit = subprocess.check_output(["git", "-C", str(src), "rev-parse", "HEAD"], text=True).strip()
    describe = subprocess.run(["git", "-C", str(src), "describe", "--tags", "--always"], text=True, capture_output=True)
    return {"commit": commit, "describe": describe.stdout.strip()}


def _float_field(text: str, pattern: str) -> float | None:
    match = re.search(pattern, text)
    if not match:
        return None
    return float(match.group(1))


def run_winterfell(binary: Path, n_signatures: int, out: Path) -> dict:
    if not binary.is_file():
        raise SystemExit(f"winterfell binary not found: {binary}")
    cmd = [str(binary), "lamport-a", "-n", str(n_signatures)]
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    text = proc.stdout + "\n" + proc.stderr
    if proc.returncode != 0:
        raise SystemExit(f"winterfell exited {proc.returncode}\n{text}")
    proof_kb = _float_field(text, r"Proof size:\s*([0-9.]+)\s*KB")
    # The example prints kibibytes as a float. Also accept an exact byte line if present.
    proof_bytes = _int_field(text, r"Proof bytes:\s*([0-9]+)")
    if proof_bytes is None and proof_kb is not None:
        # The binary prints a one-decimal KB figure. Keep the printed figure
        # and also the integer bytes only when the tool emits them.
        proof_bytes_from_print = None
    else:
        proof_bytes_from_print = proof_bytes
    verify_ms = _float_field(text, r"Proof verified in\s*([0-9.]+)\s*ms")
    prove_ms = _int_field(text, r"Proof generated in\s*([0-9]+)\s*ms")
    security = _int_field(text, r"Conjectured:\s*([0-9]+)\s*bits")
    payload = {
        "status": PROXY_STATUS if proof_kb is not None and verify_ms is not None else "incomplete",
        **label_fields(),
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "circuit": (
            f"PROXY, NOT an SLH-DSA STARK: Winterfell example lamport-a, one STARK that {n_signatures} Lamport+ "
            "one-time signatures verify. Hash-based, not SLH-DSA, not Schnorr, "
            "and not a Bitcoin block proof."
        ),
        "n_signatures": n_signatures,
        "command": " ".join(cmd),
        "proof_size_kb_printed": proof_kb,
        "proof_size_bytes": proof_bytes_from_print,
        "prove_time_ms": prove_ms,
        "verify_time_ms": verify_ms,
        "verify_time_ns": None if verify_ms is None else int(round(verify_ms * 1_000_000)),
        "conjectured_security_bits": security,
        "exit_code": proc.returncode,
        "stdout": text,
        "winterfell_git": _winterfell_git(),
        "instrumentation": "examples/src/main.rs in the local build also prints 'Proof bytes: <len>' so the size is an integer. That line is not in upstream v0.13.1.",
        "host": _host(),
        "reason": None,
    }
    if payload["proof_size_bytes"] is None:
        payload["reason"] = (
            "The example prints proof size as a one-decimal KB figure and does not "
            "print an integer byte length. proof_size_bytes is null so a rounded "
            "KB value is not stored as an exact size. proof_size_kb_printed is the tool's own figure."
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(PROXY_LABEL)
    print(f"wrote {out}")
    return payload
