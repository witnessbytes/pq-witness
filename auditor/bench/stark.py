"""STARK aggregation row (placeholder writer).

`measurements/stark.json` normally holds the Lamport+ proxy record written by
`auditor stark`. That record is a PROXY: a Lamport+ hash-based proof, NOT an
SLH-DSA STARK, and its numbers are proxy estimates. This module only writes a
`not_measured` placeholder when no such record exists. It never overwrites an
existing record.

An aggregation-sized circuit (one or more SLH-DSA or ML-DSA verifications
inside a STARK) was not executed. A toy AIR would have a proof size, and
writing that size down would be the failure mode this file exists to avoid.
"""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

from auditor.proxy_label import PROXY_LABEL
from auditor.util import ROOT

OUT = ROOT / "measurements" / "stark.json"


def collect() -> dict:
    return {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": "not_measured",
        "proof_size_bytes": None,
        "verify_time_ns": None,
        "prover": None,
        "reason": (
            "No signature-aggregation STARK was proved. winterfell, stwo, and plonky3 "
            "were not run on a circuit that verifies SLH-DSA or ML-DSA signatures. "
            "This machine has no GPU (nvidia-smi is absent) and the repository does not "
            "contain an aggregation circuit. A Fibonacci or hash-chain proof is not an "
            "aggregation measurement, so none was recorded."
        ),
        "checks": {
            "nvidia_smi": shutil.which("nvidia-smi") is not None,
            "aggregation_circuit_in_repo": False,
        },
        "source": "stark-delving",
    }


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    if OUT.is_file():
        print(PROXY_LABEL)
        print(f"{OUT} already exists and was left unchanged")
        return
    OUT.write_text(json.dumps(collect(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
