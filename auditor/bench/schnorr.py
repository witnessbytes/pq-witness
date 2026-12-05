"""BIP-340 Schnorr timings via coincurve (libsecp256k1).

Same 32-byte message as the liboqs harness. This is not a Bitcoin sighash.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from auditor.bench.run_oqs import _host
from auditor.util import ROOT, message_digest

OUT = ROOT / "measurements" / "schnorr.json"


def run(runs: int = 31, warmup: int = 2) -> dict:
    try:
        from coincurve import PrivateKey
    except ImportError as exc:
        raise SystemExit("coincurve is required for the Schnorr benchmark") from exc
    try:
        os.sched_setaffinity(0, {0})
        pinned = True
    except (AttributeError, OSError):
        pinned = False
    msg = message_digest()
    if len(msg) != 32:
        raise RuntimeError("BIP-340 sign expects 32 bytes")
    keygen_ns: list[int] = []
    sign_ns: list[int] = []
    verify_ns: list[int] = []
    sig_lens: list[int] = []
    pk_len = 0
    for i in range(warmup + runs):
        t0 = time.perf_counter_ns()
        priv = PrivateKey()
        t1 = time.perf_counter_ns()
        sig = priv.sign_schnorr(msg, aux_randomness=b"\x00" * 32)
        t2 = time.perf_counter_ns()
        ok = priv.public_key_xonly.verify(sig, msg)
        t3 = time.perf_counter_ns()
        if not ok:
            raise RuntimeError("Schnorr verify failed")
        if i >= warmup:
            keygen_ns.append(t1 - t0)
            sign_ns.append(t2 - t1)
            verify_ns.append(t3 - t2)
            sig_lens.append(len(sig))
            pk_len = len(priv.public_key_xonly.format())
    import coincurve

    return {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "library": "coincurve",
        "coincurve_version": getattr(coincurve, "__version__", "unknown"),
        "primitive": "BIP-340 Schnorr via libsecp256k1",
        "clock": "time.perf_counter_ns",
        "cpu_pinned_to_0": pinned,
        "runs": runs,
        "warmup_discarded": warmup,
        "message_sha256": msg.hex(),
        "message_note": "Same 32-byte message as the liboqs benchmark. Not a Bitcoin sighash.",
        "public_key_bytes": pk_len,
        "signature_bytes": sig_lens,
        "keygen_ns": keygen_ns,
        "sign_ns": sign_ns,
        "verify_ns": verify_ns,
        "all_verified": True,
        "host": _host(),
        "spec_width_note": "BIP-341 specifies a 64-byte default signature and a 32-byte x-only key. The lengths above are what this library produced.",
    }


def main() -> None:
    payload = run()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
