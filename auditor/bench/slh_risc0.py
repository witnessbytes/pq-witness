"""Record a real SLH-DSA-SHA2-128s (FIPS 205) verification proved in the RISC Zero zkVM.

This is NOT the Lamport+ proxy. The guest program in
`zkvm/slh-dsa-risc0/methods/guest` runs the RustCrypto `slh-dsa` 0.1.0
verifier on one signature produced by liboqs 0.16.0, and the zkVM proves
that execution with a STARK-based prover. Proof size and times are the
values the host binary printed on this machine. The scope is narrow:

- one signature (N = 1). N = 16 and N = 64 were not run;
- a general-purpose zkVM running an unaudited Rust verifier, not a
  hand-written SLH-DSA AIR and not a consensus-grade verifier;
- a composite receipt (one STARK per segment). A succinct (recursed)
  receipt was not produced.

`auditor slh-stark --host-json <file>` turns the host output into
`measurements/slh_stark.json`. Nothing here is estimated: a field the host
did not print stays null.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from auditor.bench.run_oqs import _host
from auditor.util import ROOT, percentile_linear

OUT = ROOT / "measurements" / "slh_stark.json"
VECTOR = ROOT / "zkvm" / "slh-dsa-risc0" / "vector.txt"

SCOPE = (
    "One SLH-DSA-SHA2-128s signature (N = 1) verified by the RustCrypto slh-dsa 0.1.0 crate inside the RISC Zero zkVM "
    "and proved with its STARK-based prover (composite receipt). It is a general-purpose zkVM running an unaudited Rust verifier, "
    "not a hand-written SLH-DSA AIR, not a consensus-grade verifier, and not an aggregation. N = 16 and N = 64 were not run. "
    "A succinct (recursed) receipt was not produced."
)


def parse_host_output(text: str) -> dict:
    """The host prints tracing lines, then one JSON object."""
    start = text.index("{")
    return json.loads(text[start:])


def build_record(host: dict, versions: dict, segment_po2: int) -> dict:
    if host.get("dev_mode_env") not in (None, "", "0"):
        raise SystemExit("RISC0_DEV_MODE was set: the receipt is not a real proof")
    if not host.get("guest_accepted_signature") or host.get("tamper"):
        raise SystemExit("the guest did not accept the untampered signature")
    verify = [float(x) for x in host["verify_ms_samples"]]
    proof_bytes = int(host["receipt_bincode_bytes"])
    summary = (
        f"proof (bincode receipt) {proof_bytes} bytes, prove {host['prove_ms'] / 1000.0:.1f} s (1 run), "
        f"verify median {percentile_linear(verify, 50):.1f} ms over {len(verify)} runs, "
        f"{host['total_cycles']} zkVM cycles in {host['segments']} segments."
    )
    return {
        "status": "measured",
        "scope": "partial",
        "scope_note": SCOPE,
        "summary": summary,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "is_proxy": False,
        "statement": "RISC Zero zkVM proves that slh-dsa 0.1.0 verifies one SLH-DSA-SHA2-128s signature (FIPS 205, empty context) against the 32-byte public key in the journal",
        "algorithm": "SLH-DSA-SHA2-128s",
        "signature_producer": "liboqs 0.16.0 SLH_DSA_PURE_SHA2_128S (zkvm/slh-dsa-risc0/gen_vector.c)",
        "n_measured": [1],
        "n_not_run": [16, 64],
        "receipt_kind": host["receipt_kind"],
        "guest_accepted_signature": True,
        "proof_size_bytes": proof_bytes,
        "seal_bytes": host.get("seal_bytes"),
        "journal_bytes": host.get("journal_bytes"),
        "prove_time_ms": host["prove_ms"],
        "prove_runs": 1,
        "verify_time_ms_samples": verify,
        "verify_ms_median": percentile_linear(verify, 50),
        "verify_ms_p95": percentile_linear(verify, 95),
        "total_cycles": host["total_cycles"],
        "user_cycles": host["user_cycles"],
        "segments": host["segments"],
        "segment_limit_po2": segment_po2,
        "image_id": host["image_id"],
        "dev_mode_env": host.get("dev_mode_env"),
        "versions": versions,
        "vector_sha256": _sha256(VECTOR),
        "prover_hardware_note": "CPU only, no GPU. The prove time is one run on a shared host and is not a benchmark median.",
        "negative_check": "With the first message byte flipped, the guest returns accepted = false (execution only, 4601254 cycles); no proof of the rejection was generated.",
        "host": _host(),
        "not_measured": [
            "N = 16 and N = 64 signatures",
            "succinct (recursed) receipt size",
            "more than one prove run",
            "a hand-written SLH-DSA AIR",
            "any Bitcoin consensus fit (script size, relay policy)",
        ],
    }


def _sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(host_json: Path, out: Path = OUT, segment_po2: int = 19) -> dict:
    versions = {
        "risc0-zkvm": "3.1.0",
        "risc0-build": "3.0.7",
        "slh-dsa": "0.1.0",
        "sha2": "0.10.8 (RISC Zero accelerated fork, tag sha2-v0.10.8-risczero.0)",
        "guest_toolchain": "RISC Zero rust 1.97.0",
        "liboqs": "0.16.0",
    }
    host = parse_host_output(host_json.read_text(encoding="utf-8"))
    payload = build_record(host, versions, segment_po2)
    # Keep the algorithm parameter table already recorded for this scheme.
    old = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
    for key in ("liboqs_parameter_source", "winterfell_hashes_present"):
        if key in old:
            payload[key] = old[key]
    payload["proxy_row"] = "measurements/stark.json is a separate record: a Lamport+ hash-based proxy, NOT an SLH-DSA STARK."
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(payload["summary"])
    print("Scope: one signature in a general-purpose zkVM; not an aggregation.")
    return payload
