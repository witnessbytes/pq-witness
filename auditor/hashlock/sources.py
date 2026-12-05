"""Check the hash-lock pins in sources/hashlock.json: mainnet files by SHA-256 and txid, and (optionally) local clones
of the QSB and PQSB repositories by commit and paper SHA-256."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from auditor.hashlock.txscan import parse_tx
from auditor.util import ROOT

PINS = ROOT / "sources" / "hashlock.json"


def load() -> dict:
    return json.loads(PINS.read_text())


def verify_mainnet() -> list[str]:
    errors = []
    for name, e in load()["mainnet"].items():
        path = ROOT / e["file"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != e["sha256_hex_file"]:
            errors.append(f"{name}: file SHA-256 differs")
        if parse_tx(bytes.fromhex(path.read_text().strip())).txid != e["txid"]:
            errors.append(f"{name}: txid differs")
    return errors


def verify_clone(key: str, clone: Path) -> list[str]:
    repo = load()["repositories"][key]
    errors = []
    head = subprocess.run(["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != repo["commit"]:
        errors.append(f"{key}: HEAD {head or '?'} is not the pinned {repo['commit']}")
    pdf = clone / repo["paper"]["path"]
    if not pdf.exists() or hashlib.sha256(pdf.read_bytes()).hexdigest() != repo["paper"]["sha256"]:
        errors.append(f"{key}: {repo['paper']['path']} does not match its SHA-256")
    return errors


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qsb", type=Path)
    ap.add_argument("--pqsb", type=Path)
    a = ap.parse_args(argv)
    errors = verify_mainnet()
    if a.qsb:
        errors += verify_clone("qsb", a.qsb)
    if a.pqsb:
        errors += verify_clone("pqsb", a.pqsb)
    for e in errors:
        print("MISMATCH", e)
    print("ok" if not errors else f"{len(errors)} mismatch(es)")
    raise SystemExit(1 if errors else 0)


if __name__ == "__main__":
    main()
