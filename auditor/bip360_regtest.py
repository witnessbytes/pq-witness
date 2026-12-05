"""What stock Bitcoin Core 32.1 does with a BIP-360 P2MR output and spend (regtest, no patches).

BIP-360 is not in Core 32.1, so a P2MR scriptPubKey (`OP_2 <32-byte root>`) is an unknown segwit version to it. The
BIP says what that means for old nodes: "treat these outputs as anyone-can-spend but generally will not relay or mine
such transactions" (Compatibility with BIP 141). This module shows it on a real node, under both policies
(`-acceptnonstdtxn=0`, the mainnet default, and `=1`):

1. Creating a v2 output: a 32-byte program (the P2MR shape) and, as controls, 31- and 33-byte v2 programs and a v3
   program (witness version 3 is where earlier BIP-360 drafts put the output, changelog 0.9.0 moved it to 2).
2. Spending the P2MR output with witnesses of the kinds the BIP defines as valid and as invalid. `testmempoolaccept`
   gives relay policy; `generateblock` applies consensus rules only. Every case is also run through this repository's
   own validator (`auditor.bip360.validate_input`) so the table shows where Core and the BIP agree and where they cannot.
3. A non-empty scriptSig on the same output, which consensus rejects for every witness program.
4. Address handling: a `bcrt1z...` bech32m address for a P2MR root passes `validateaddress`.

Nothing here verifies a P2MR signature: Core 32.1 has no code for it. The cases show only that, before a soft fork,
the output can be created and then taken by anyone at consensus, and cannot be relayed.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from auditor import bip360 as B
from auditor.hashlock.regtest import Node, _fund, bitcoind_path, serialize
from auditor.hashlock.txscan import parse_tx
from auditor.util import ROOT

OUT = ROOT / "measurements" / "bip360_regtest.json"
OP_RETURN = b"\x6a"
OP_SUCCESS187 = 0xBB  # sitoshi's OP_CHECKSIGPQ placeholder; inside BIP-342 OP_SUCCESS range 187..254


def _verdict(node: Node, raw: bytes) -> dict:
    v = node.call("testmempoolaccept", [raw.hex()])[0]
    try:
        blk = node.call("generateblock", node.addr, [raw.hex()])
        mined, err = bool(blk.get("hash")), None
    except RuntimeError as e:
        m = re.search(r"TestBlockValidity failed: (.+?)(?:, input \d+ of |'|$)", str(e))
        mined, err = False, (m.group(1) if m else re.sub(r"[0-9a-f]{16,}", "<id>", str(e))[:200])
    return {"mempool_allowed": v["allowed"], "mempool_reject_reason": v.get("reject-reason"), "mined_by_generateblock": mined, "generateblock_error": err}


def _spend_case(node: Node, name: str, spk: bytes, witness: list[bytes], script_sig: bytes = b"", rules: dict | None = None,
                note: str | None = None) -> dict:
    txid, vout, sats, fund = _fund(node, spk)
    pay = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
    raw = serialize([(txid, vout, script_sig, 0xFFFFFFFF)], [(sats - 20_000, pay)], witness=[witness])
    row = {"case": name, "witness_items": [len(x) for x in witness], "script_sig_bytes": len(script_sig),
           "funding": {"mempool_allowed": fund["allowed"], "mempool_reject_reason": fund["reject_reason"], "mined": fund["mined"]},
           "core": _verdict(node, raw)}
    if rules is not None:
        try:
            ok, why = B.validate_input(spk, witness, rules, None)
            row["bip360"] = {"valid": ok, "reason": why}
        except B.ModelLimit:
            row["bip360"] = {"valid": None, "reason": "script shape outside the modelled leaf; structure checks passed"}
    if note:
        row["note"] = note
    return row


def _tree() -> tuple[bytes, bytes, bytes, bytes, bytes]:
    """A two-leaf tree: leaf A is `<32-byte key> OP_CHECKSIG` (0xc0); leaf B is OP_RETURN at the unknown version 0xfa.

    Returns (root, leaf A hash, leaf B hash, key, script A).
    """
    key = hashlib.sha256(b"pq-witness bip360 regtest key").digest()
    script_a = b"\x20" + key + b"\xac"
    la, lb = B.leaf_hash(script_a, 0xC0), B.leaf_hash(OP_RETURN, 0xFA)
    return B.branch_hash(la, lb), la, lb, key, script_a


def run_cases(binary: str) -> dict:
    ex = B.extract_rules(B.load_text())
    rules = B.rule_values(ex)
    root, la, lb, key, script_a = _tree()
    spk = B.p2mr_spk(root, rules)
    ctrl_a = bytes([0xC1]) + lb  # leaf A, sibling B
    ctrl_b = bytes([0xFB]) + la  # leaf B (version 0xfa | 1)
    sig = hashlib.sha512(b"pq-witness bip360 regtest sig").digest()  # 64 bytes, deliberately not a valid signature
    out: dict = {"policies": {}}
    for label, extra in (("acceptnonstdtxn_0", ("-acceptnonstdtxn=0",)), ("acceptnonstdtxn_1", ("-acceptnonstdtxn=1",))):
        node = Node(binary, extra)
        try:
            version = node.call("getnetworkinfo")["subversion"]
            # 1. output creation
            creation = []
            pay_back = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
            for name, s in (("witness v2, 32-byte program (the P2MR shape)", spk),
                            ("witness v2, 31-byte program", bytes([0x52, 31]) + root[:31]),
                            ("witness v2, 33-byte program", bytes([0x52, 33]) + root + b"\x00"),
                            ("witness v3, 32-byte program (earlier BIP-360 drafts)", bytes([0x53, 32]) + root)):
                txid, vout, sats, fund = _fund(node, s)
                creation.append({"output": name, "spk_hex": s.hex(), "mempool_allowed": fund["allowed"], "mempool_reject_reason": fund["reject_reason"], "mined": fund["mined"]})
            # 4. address
            addr = B.encode_segwit("bcrt", 2, root)
            va = node.call("validateaddress", addr)
            address = {"address": addr, "isvalid": va.get("isvalid"), "witness_version": va.get("witness_version"),
                       "witness_program": va.get("witness_program"), "scriptPubKey": va.get("scriptPubKey"),
                       "matches_p2mr_spk": va.get("scriptPubKey") == spk.hex()}
            cases = []
            c = lambda *a, **k: cases.append(_spend_case(node, *a, rules=rules, **k))  # noqa: E731
            c("valid P2MR script-path spend: leaf 0xc0 `<key> OP_CHECKSIG`, depth 1, control byte 0xc1 (the signature is random, so a real P2MR node would reject it; this case is about structure)",
              spk, [sig, script_a, ctrl_a], note="structure valid; signature not valid")
            c("valid structure through the unknown leaf version 0xfa at depth 1 (script OP_RETURN, never executed): valid under the BIP", spk, [OP_RETURN, ctrl_b])
            c("depth-0 tree: control block is the single byte 0xc1 and the script is not executed: anyone-can-spend under the BIP",
              B.p2mr_spk(B.leaf_hash(b"\x51", 0xC0), rules), [b"\x51", bytes([0xC1])])
            c("sitoshi-shaped leaf: `0x20 <32-byte commitment> 0xbb` (OP_SUCCESS187), leaf version 0xc0, depth 1",
              B.p2mr_spk(B.branch_hash(B.leaf_hash(b"\x20" + key + bytes([OP_SUCCESS187]), 0xC0), lb), rules),
              [sig, b"\x20" + key + bytes([OP_SUCCESS187]), ctrl_a])
            big_sig, big_pk = b"\x07" * 2420, b"\x08" * 1312  # ML-DSA-44 sized items (liboqs 0.16.0: 2,420-byte signature, 1,312-byte key)
            c("INVALID under the BIP: 2,420-byte initial stack item under a 0xc0 `<key> OP_CHECKSIG` leaf (BIP-342 caps initial stack items at 520 bytes)", spk, [big_sig, script_a, ctrl_a])
            leaf_pq = b"\x20" + key + bytes([OP_SUCCESS187])
            c("valid under the BIP: 2,420-byte signature and 1,312-byte key items under a leaf containing OP_SUCCESS187 (BIP-342 runs the OP_SUCCESSx scan before the stack-size check)",
              B.p2mr_spk(B.branch_hash(B.leaf_hash(leaf_pq, 0xC0), lb), rules), [big_sig, big_pk, leaf_pq, ctrl_a])
            c("INVALID under the BIP: control byte low bit 0 (0xc0)", spk, [sig, script_a, bytes([0xC0]) + lb])
            c("INVALID under the BIP: one bit of the Merkle path flipped", spk, [sig, script_a, ctrl_a[:-1] + bytes([ctrl_a[-1] ^ 1])])
            c("INVALID under the BIP: a single witness element", spk, [script_a])
            c("INVALID under the BIP: 34-byte control block (not 1 + 32m)", spk, [sig, script_a, ctrl_a + b"\x00"])
            c("INVALID under the BIP: control block with 129 levels (m > 128)", spk, [sig, script_a, bytes([0xC1]) + lb * 129])
            c("INVALID under the BIP: empty witness", spk, [])
            c("INVALID under the BIP: undefined hash type 0x80 on the signature", spk, [sig + b"\x80", script_a, ctrl_a])
            cases.append(_spend_case(node, "any program, non-empty scriptSig: native witness programs require an empty scriptSig", spk, [sig, script_a, ctrl_a],
                                     script_sig=b"\x51", rules=None, note="consensus rule for every witness program, not specific to P2MR"))
            out["policies"][label] = {"bitcoind": version, "creation": creation, "address": address, "spends": cases}
        finally:
            node.stop()
    return out


def verdicts(doc: dict) -> list:
    """Exact-compared part: for each policy, creation and spend outcomes and reasons."""
    rows: list = []
    for label, p in sorted(doc.get("policies", {}).items()):
        rows.append([label, p["bitcoind"], p["address"]["isvalid"], p["address"]["witness_version"], p["address"]["matches_p2mr_spk"]])
        for c in p["creation"]:
            rows.append([label, "create", c["output"], c["mempool_allowed"], c["mempool_reject_reason"], c["mined"]])
        for s in p["spends"]:
            err = s["core"].get("generateblock_error")
            rows.append([label, "spend", s["case"], s["core"]["mempool_allowed"], s["core"]["mempool_reject_reason"], s["core"]["mined_by_generateblock"], err,
                         (s.get("bip360") or {}).get("valid"), (s.get("bip360") or {}).get("reason")])
    return rows


def main(argv: list[str] | None = None) -> None:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="run the cases and compare outcomes with the committed file instead of writing it")
    a = ap.parse_args(argv)
    binary = bitcoind_path()
    if not binary:
        raise SystemExit("bitcoind not found (set BITCOIN_BIN)")
    doc = {"status": "measured", "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "bip360_commit": B.BIPS_COMMIT, **run_cases(binary)}
    for label, p in doc["policies"].items():
        print(f"== {label} ({p['bitcoind']})")
        for c in p["creation"]:
            print(f"  create {c['output']}: allowed={c['mempool_allowed']} {c['mempool_reject_reason']} mined={c['mined']}")
        for s in p["spends"]:
            print(f"  spend {s['case'][:80]}: mempool={s['core']['mempool_allowed']} ({s['core']['mempool_reject_reason']}); consensus-mined={s['core']['mined_by_generateblock']}; bip360={s.get('bip360')}")
    if a.check:
        committed = json.loads(OUT.read_text(encoding="utf-8"))
        if verdicts(committed) != verdicts(doc):
            print(json.dumps({"committed": verdicts(committed), "fresh": verdicts(doc)}, indent=1))
            raise SystemExit("outcomes differ from measurements/bip360_regtest.json")
        print("outcomes match measurements/bip360_regtest.json")
        return
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
