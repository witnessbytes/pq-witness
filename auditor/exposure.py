"""Quantum-exposed supply.

A UTXO scan of P2PK outputs and reused P2PKH/P2TR public keys was not run.
This module refuses to emit a BTC figure.
"""

from __future__ import annotations

import json
from pathlib import Path

from auditor.util import ROOT

OUT = ROOT / "measurements" / "exposure.json"


def collect() -> dict:
    return {
        "status": "not_measured",
        "btc": None,
        "reason": (
            "No chain dataset was downloaded. Counting P2PK outputs plus reused "
            "P2PKH and P2TR keys needs a UTXO or block corpus. Publishing a number "
            "from memory or from an unpinned blog would violate the no-invented-numbers rule."
        ),
        "definitions_if_measured": {
            "p2pk": "scriptPubKey is a pushed public key followed by OP_CHECKSIG or OP_CHECKSIGVERIFY",
            "reused_p2pkh": "a HASH160 that appears in more than one output, or an output whose public key was revealed by an earlier spend of the same hash",
            "reused_p2tr": "a Taproot output key that has already been used on a key-path spend, or a script-path public key that appears again",
        },
        "source": None,
    }


def main() -> None:
    if OUT.is_file():
        current = json.loads(OUT.read_text(encoding="utf-8"))
        if current.get("status") == "measured":
            print(f"{OUT} is a measurement. Refusing to overwrite it with the not-measured stub.")
            return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(collect(), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
