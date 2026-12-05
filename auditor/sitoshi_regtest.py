"""Stock Bitcoin Core 32.1 regtest cases behind the newer sitoshi catalog checks.

1. Tapscript hash types (SIT-BIP-0413). A BIP-342 leaf (version 0xc0) with
   `<32-byte key> OP_CHECKSIG` is spent with a 65-byte signature whose last byte
   is 0x40 or 0x41, the one-time hash types the draft defines, and 0x01 as a
   control. Core checks the hash type before the signature, so a random 64-byte
   signature is enough to see which rule rejects it. `generateblock` applies
   consensus rules only, which separates "invalid" from "non-standard".
2. Unknown leaf version. The same output shape with leaf version 0xc2: BIP-341
   leaves unknown versions unexecuted, so the spend is consensus-valid and only
   relay policy refuses it. This is the soft-fork route the draft names (new
   leaf or key version) and doubles as a control that the Taproot commitment and
   control block built here are correct.
3. TRUC size limits (SIT-BIP-0413 R3 uses them). A version-3 transaction at
   exactly 10,000 vB and at 10,001 vB, built with an OP_RETURN output of the
   right length.

Every case records the node's own verdict and reject reason.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from auditor.hashlock.regtest import Node, _fund, _verdict, bitcoind_path, p2wsh, serialize
from auditor.hashlock.txscan import parse_tx
from auditor.util import ROOT

OUT = ROOT / "measurements" / "sitoshi_regtest.json"
NUMS_X = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")  # BIP-341 H
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def tagged(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def _cs(n: int) -> bytes:
    return bytes([n]) if n < 0xFD else b"\xfd" + n.to_bytes(2, "little")


def taproot_single_leaf(script: bytes, leaf_version: int, internal_x: bytes = NUMS_X) -> tuple[bytes, bytes]:
    """(scriptPubKey, control block) for an x-only internal key (default H, the BIP-341 NUMS point) and one leaf."""
    import coincurve

    leaf = tagged("TapLeaf", bytes([leaf_version]) + _cs(len(script)) + script)
    t = int.from_bytes(tagged("TapTweak", internal_x + leaf), "big")
    assert t < ORDER
    P = coincurve.PublicKey(b"\x02" + internal_x)
    Q = P.add(t.to_bytes(32, "big")).format(compressed=True)
    parity = Q[0] & 1
    return b"\x51\x20" + Q[1:], bytes([leaf_version | parity]) + internal_x


def _taproot_case(node: Node, name: str, script: bytes, leaf_version: int, stack: list[bytes]) -> dict:
    spk, control = taproot_single_leaf(script, leaf_version)
    txid, vout, sats, fund = _fund(node, spk)
    pay = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
    raw = serialize([(txid, vout, b"", 0xFFFFFFFF)], [(sats - 20_000, pay)], witness=[stack + [script, control]])
    return {"case": name, "leaf_version": f"0x{leaf_version:02x}", "script_hex": script.hex(), "stack_item_bytes": [len(x) for x in stack],
            "funding_mined": fund["mined"], "spend": _verdict(node, raw)}


def _truc_case(node: Node, target_vsize: int) -> dict:
    true_script = bytes([0x51])
    txid, vout, sats, _ = _fund(node, p2wsh(true_script))
    pay = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
    fee = 200_000

    def build(n: int) -> bytes:
        data = b"\x6a" + (b"\x4d" + n.to_bytes(2, "little") if n > 255 else (b"\x4c" + bytes([n]) if n > 75 else bytes([n]))) + b"\x00" * n
        return serialize([(txid, vout, b"", 0xFFFFFFFF)], [(sats - fee, pay), (0, data)], version=3, witness=[[true_script]])

    n = None
    for k in range(target_vsize - 200, target_vsize):
        if parse_tx(build(k)).vsize == target_vsize:
            n = k
            break
    if n is None:
        raise RuntimeError(f"no OP_RETURN length gives {target_vsize} vB")
    raw = build(n)
    v = node.call("testmempoolaccept", [raw.hex()])[0]
    tx = parse_tx(raw)
    return {"case": f"version-3 transaction of {target_vsize:,} vB", "version": 3, "vsize": tx.vsize, "weight": tx.weight,
            "allowed": v["allowed"], "reject_reason": v.get("reject-reason")}


def run_cases(binary: str) -> dict:
    node = Node(binary)
    try:
        version = node.call("getnetworkinfo")["subversion"]
        key = hashlib.sha256(b"pq-witness sitoshi regtest key").digest()  # any 32 bytes; only the hash-type rule is exercised
        script = b"\x20" + key + b"\xac"  # <32-byte key> OP_CHECKSIG
        sig64 = hashlib.sha512(b"pq-witness sitoshi regtest sig").digest()
        cases = []
        for ht, label in ((0x40, "OTS-ANY 0x40"), (0x41, "OTS-TRUC 0x41"), (0x01, "SIGHASH_ALL 0x01, random signature (control)")):
            cases.append(_taproot_case(node, f"tapscript leaf 0xc0, 65-byte signature with hash type {label}", script, 0xC0, [sig64 + bytes([ht])]))
        cases.append(_taproot_case(node, "unknown leaf version 0xc2, same script, no signature", script, 0xC2, []))
        truc = [_truc_case(node, 10_000), _truc_case(node, 10_001)]
        return {"bitcoind": version, "cases": cases, "truc": truc}
    finally:
        node.stop()


def verdicts(doc: dict) -> list:
    """The parts that must not change between runs: per case, mempool and block verdicts and reasons; per TRUC case, size and verdict."""
    out = []
    for c in doc.get("cases") or []:
        sp = c["spend"]
        err = sp.get("generateblock_error") or ""
        out.append([c["case"], sp["allowed"], sp["reject_reason"], sp["mined_by_generateblock"], err.split("(")[-1].split(")")[0] if err else None])
    for t in doc.get("truc") or []:
        out.append([t["case"], t["vsize"], t["weight"], t["allowed"], t["reject_reason"]])
    return out


def main(argv: list[str] | None = None) -> None:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="run the cases and compare verdicts with the committed file instead of writing it")
    a = ap.parse_args(argv)
    binary = bitcoind_path()
    if not binary:
        raise SystemExit("bitcoind not found (set BITCOIN_BIN)")
    doc = {"status": "measured", "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "policy": "default relay policy; mining with generateblock (consensus checks only)", **run_cases(binary)}
    for c in doc["cases"]:
        s = c["spend"]
        print(f"{c['case']}: mempool {s['allowed']} {s['reject_reason']}; mined {s['mined_by_generateblock']}")
    for t in doc["truc"]:
        print(f"{t['case']}: {t['allowed']} {t['reject_reason']}")
    if a.check:
        committed = json.loads(OUT.read_text(encoding="utf-8"))
        if verdicts(committed) != verdicts(doc):
            print(json.dumps({"committed": verdicts(committed), "fresh": verdicts(doc)}, indent=1))
            raise SystemExit("verdicts differ from measurements/sitoshi_regtest.json")
        print("verdicts match measurements/sitoshi_regtest.json")
        return
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
