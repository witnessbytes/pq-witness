"""Rebuild of the SIT-BIP-0412 witness-backed roster and a reference model of its recovery index.

The catalog's assumption for sit-bip-0412: "Base-chain validation authenticates a confirmed native P2WSH sponsor input.
A domain-separated SHA-256 commitment binds an ordered list of existing CR-R4 digests to a typed output marker. The
hypothetical recovery extension requires the confirming witness, indexes each digest at the same active-chain height
and removes those entries on disconnect." Its risks add that one marker can create up to nine index entries.

Spec, read as text from sitoshi's implementation/crypto/dormant_witness_backed_fee_ladder.py (not run):
  - carrier: one native P2WSH input, witnessScript = 4 x OP_2DROP, OP_DROP, <33-byte key>, OP_CHECKSIG (40 bytes);
    witness = [SIGHASH_ALL signature, nine slots, witnessScript]; occupied slots are distinct 32-byte digests in
    ascending order followed by empty slots; 2..9 occupied;
  - outputs: a zero-valued marker OP_RETURN 'SLR1' || root, then positive change to the same P2WSH;
  - root = SHA256(SHA256(DOMAIN) || SHA256(DOMAIN) || count || digests), DOMAIN = 'Sitoshi/0412/CR-R4-roster/v1'.

What runs here (stock Bitcoin Core 32.1 regtest, default policy; written for this repository):
  - the carrier with 2 and with 9 digests is built, signed (BIP-143, coincurve) and mined;
  - a reference index, written from the assumption's wording, follows the node's active chain: on connect it reads
    each carrier from the block with its witness and prevout and records every digest at that block's height; on
    disconnect it removes them. A reorg (invalidateblock, then a competing block without the carrier, then the
    carrier one block later) checks that entries leave with their block and return at the new height;
  - readback controls: a changed digest, a duplicate, a hole, reordered slots, an untyped marker, a wrong prevout;
  - witness malleation: the slots are witness data that the SIGHASH_ALL signature does not cover. A copy with one
    slot changed keeps the txid; we check whether Core accepts it and whether readback refuses it.

Writes measurements/reserve_roster.json.
"""

from __future__ import annotations

import copy
import hashlib
import json
import time

from auditor.util import ROOT

OUT = ROOT / "measurements" / "reserve_roster.json"
SLOTS = 9
DOMAIN = b"Sitoshi/0412/CR-R4-roster/v1"
PREFIX = b"SLR1"
DROP_SLOTS = bytes.fromhex("6d6d6d6d75")
FEE = 1_000


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hash256(b: bytes) -> bytes:
    return sha(sha(b))


def roster_root(leaves: list[bytes]) -> bytes:
    d = sha(DOMAIN)
    return sha(d + d + bytes([len(leaves)]) + b"".join(leaves))


def marker(payload: bytes) -> bytes:
    assert len(payload) <= 75
    return b"\x6a" + bytes([len(payload)]) + payload


def roster_marker(leaves: list[bytes]) -> bytes:
    return marker(PREFIX + roster_root(leaves))


def p2wsh(script: bytes) -> bytes:
    return b"\x00\x20" + sha(script)


def readback(tx: dict) -> list[bytes] | None:
    """Digests a carrier publishes, or None if the transaction is not a well-formed carrier. tx is getblock
    verbosity-3 JSON (witness and prevout included)."""
    if len(tx["vin"]) != 1 or len(tx["vout"]) != 2:
        return None
    vin = tx["vin"][0]
    if vin.get("scriptSig", {}).get("hex", "") != "" or "txinwitness" not in vin:
        return None
    w = [bytes.fromhex(x) for x in vin["txinwitness"]]
    if len(w) != SLOTS + 2:
        return None
    sig, script = w[0], w[-1]
    if sig[-1:] != b"\x01":
        return None
    if not (len(script) == 40 and script.startswith(DROP_SLOTS + b"\x21") and script[6] in (2, 3) and script[-1:] == b"\xac"):
        return None
    prev = bytes.fromhex(vin.get("prevout", {}).get("scriptPubKey", {}).get("hex", ""))
    if prev != p2wsh(script):
        return None
    slots = w[1:-1]
    leaves = [x for x in slots if x]
    if not (2 <= len(leaves) <= SLOTS) or any(len(x) != 32 for x in leaves) or leaves != sorted(set(leaves)):
        return None
    if slots != leaves + [b""] * (SLOTS - len(leaves)):
        return None
    m, change = tx["vout"]
    if round(m["value"] * 1e8) != 0 or m["scriptPubKey"]["hex"] != roster_marker(leaves).hex():
        return None
    if round(change["value"] * 1e8) <= 0 or change["scriptPubKey"]["hex"] != prev.hex():
        return None
    return leaves


class RecoveryIndex:
    """Reference model of the hypothetical extension: digest -> height of the active-chain block that confirmed it."""

    def __init__(self) -> None:
        self.entries: dict[bytes, int] = {}
        self.blocks: list[tuple[str, list[bytes]]] = []   # connected active chain (hash, digests it added)

    def connect(self, block: dict) -> None:
        added = []
        for tx in block["tx"]:
            leaves = readback(tx)
            for leaf in leaves or []:
                if leaf not in self.entries:
                    self.entries[leaf] = block["height"]
                    added.append(leaf)
        self.blocks.append((block["hash"], added))

    def disconnect(self) -> None:
        _, added = self.blocks.pop()
        for leaf in added:
            del self.entries[leaf]

    def sync(self, node) -> dict:
        """Follow the node's active chain from height 0: disconnect what left it, connect what is new."""
        active = [node.call("getblockhash", h) for h in range(node.call("getblockcount") + 1)]
        disconnected = 0
        while self.blocks and (len(self.blocks) > len(active) or active[len(self.blocks) - 1] != self.blocks[-1][0]):
            self.disconnect()
            disconnected += 1
        connected = 0
        for h in range(len(self.blocks), len(active)):
            self.connect(node.call("getblock", active[h], 3))
            connected += 1
        return {"connected": connected, "disconnected": disconnected}


def _sign_carrier(priv, coin: tuple[str, int, int], script: bytes, slots: list[bytes], payload: bytes, fee: int) -> str:
    from auditor.hashlock.regtest import serialize

    txid, vout, value = coin
    seq = 0xFFFFFFFD
    outs = [(0, payload), (value - fee, p2wsh(script))]
    outpoint = bytes.fromhex(txid)[::-1] + vout.to_bytes(4, "little")
    outs_ser = b"".join(a.to_bytes(8, "little") + bytes([len(s)]) + s for a, s in outs)
    preimage = ((2).to_bytes(4, "little") + hash256(outpoint) + hash256(seq.to_bytes(4, "little")) + outpoint
                + bytes([len(script)]) + script + value.to_bytes(8, "little") + seq.to_bytes(4, "little")
                + hash256(outs_ser) + bytes(4) + (1).to_bytes(4, "little"))
    sig = priv.sign(hash256(preimage), hasher=None) + b"\x01"
    return serialize([(txid, vout, b"", seq)], outs, version=2, witness=[[sig, *slots, script]]).hex()


def run(binary: str) -> dict:
    import coincurve

    from auditor.hashlock.regtest import Node, _fund
    from auditor.hashlock.txscan import parse_tx

    priv = coincurve.PrivateKey(sha(b"pq-witness SIT-BIP-0412 roster rebuild key"))
    script = DROP_SLOTS + b"\x21" + priv.public_key.format(compressed=True) + b"\xac"
    node = Node(binary)
    idx = RecoveryIndex()
    try:
        version = node.call("getnetworkinfo")["subversion"]
        idx.sync(node)
        rows = []
        for n in (2, 9):
            leaves = sorted(sha(f"pq-witness synthetic CR-R4 digest {n}/{i}".encode()) for i in range(n))
            txid, vout, sats, _ = _fund(node, p2wsh(script))
            raw = _sign_carrier(priv, (txid, vout, sats), script, leaves + [b""] * (SLOTS - n), roster_marker(leaves), FEE * n)
            mp = node.call("testmempoolaccept", [raw])[0]
            node.call("sendrawtransaction", raw)
            bh = node.call("generatetoaddress", 1, node.addr)[0]
            height = node.call("getblock", bh)["height"]
            s = idx.sync(node)
            tx = parse_tx(bytes.fromhex(raw))
            stripped = bytes.fromhex(node.call("getrawtransaction", tx.txid, False, bh))
            no_wit = serialize_stripped(stripped)
            confirmed = next(t for t in node.call("getblock", bh, 3)["tx"] if t["txid"] == tx.txid)
            # Readback controls on the confirmed JSON.
            controls = {}
            def mutate(title, fn):
                c = copy.deepcopy(confirmed)
                fn(c)
                controls[title] = readback(c) is None
            w = lambda c: c["vin"][0]["txinwitness"]  # noqa: E731
            mutate("different digest", lambda c: w(c).__setitem__(1, sha(b"other digest").hex()))
            mutate("duplicate", lambda c: w(c).__setitem__(2, w(c)[1]))
            mutate("hole", lambda c: w(c).__setitem__(1, ""))
            mutate("reordered", lambda c: (w(c).__setitem__(1, w(c)[2]), w(c).__setitem__(2, confirmed["vin"][0]["txinwitness"][1])))
            mutate("untyped marker", lambda c: c["vout"][0]["scriptPubKey"].__setitem__("hex", marker(leaves[0]).hex()))
            mutate("wrong prevout", lambda c: c["vin"][0]["prevout"]["scriptPubKey"].__setitem__("hex", p2wsh(b"other").hex()))
            rows.append({
                "digests": n, "mempool_allowed": mp["allowed"], "weight_wu": tx.weight, "vsize": tx.vsize,
                "stripped_bytes": len(no_wit), "stripped_contains_any_digest": any(leaf in no_wit for leaf in leaves),
                "stripped_contains_root": roster_root(leaves) in no_wit,
                "readback_digests": len(readback(confirmed) or []),
                "indexed_at_confirming_height": sorted({idx.entries.get(leaf) == height for leaf in leaves}) == [True],
                "index_entries": sum(1 for leaf in leaves if leaf in idx.entries), "blocks_connected_by_sync": s["connected"],
                "readback_controls_refused": controls,
            })
        # Reorg: take the 9-digest block off the active chain, replace it with an empty block, then mine the carrier again.
        nine = [leaf for leaf, h in idx.entries.items()]
        tip = node.call("getbestblockhash")
        tip_h = node.call("getblockcount")
        nine_leaves = [leaf for leaf in nine if idx.entries[leaf] == tip_h]
        node.call("invalidateblock", tip)
        s1 = idx.sync(node)
        after_disconnect = sum(1 for leaf in nine_leaves if leaf in idx.entries)
        node.call("generateblock", node.addr, [])           # competing block at the same height, without the carrier
        node.call("generatetoaddress", 1, node.addr)        # the carrier returned to the mempool and confirms here
        s2 = idx.sync(node)
        heights = sorted({idx.entries.get(leaf) for leaf in nine_leaves}, key=lambda x: (x is None, x))
        node.call("reconsiderblock", tip)                   # the original branch is shorter now; the active chain stays
        s3 = idx.sync(node)
        reorg = {"digests": len(nine_leaves), "original_height": tip_h, "entries_left_after_disconnect": after_disconnect,
                 "disconnected_blocks": s1["disconnected"], "new_heights": heights, "reconnected_blocks": s2["connected"],
                 "after_reconsider": s3}
        # Witness malleation: change one slot of a fresh signed carrier; the txid is unchanged.
        leaves = sorted(sha(f"pq-witness malleation digest {i}".encode()) for i in range(3))
        txid, vout, sats, _ = _fund(node, p2wsh(script))
        raw = _sign_carrier(priv, (txid, vout, sats), script, leaves + [b""] * (SLOTS - 3), roster_marker(leaves), FEE * 3)
        orig = parse_tx(bytes.fromhex(raw))
        mall = raw.replace(leaves[1].hex(), sha(b"third-party slot").hex())
        mtx = parse_tx(bytes.fromhex(mall))
        mv_alone = node.call("testmempoolaccept", [mall])[0]
        node.call("sendrawtransaction", raw)                 # the owner's copy reaches this node's mempool first
        mv = node.call("testmempoolaccept", [mall])[0]
        mined = node.call("generateblock", node.addr, [mall])["hash"]   # a miner that saw the changed copy first
        idx.sync(node)
        mblock = node.call("getblock", mined, 3)
        mconf = next(t for t in mblock["tx"] if t["txid"] == orig.txid)
        malleation = {"same_txid": mtx.txid == orig.txid, "confirmed_wtxid_is_the_owners": mconf["hash"] == hash256(bytes.fromhex(raw))[::-1].hex(),
                      "mempool_allowed_without_original": mv_alone["allowed"],
                      "mempool_allowed_with_original_present": mv["allowed"], "reject_reason_with_original_present": mv.get("reject-reason"),
                      "original_left_mempool_when_mined": orig.txid not in node.call("getrawmempool"),
                      "mined_by_generateblock": bool(mined),
                      "readback_refuses": readback(mconf) is None,
                      "digests_indexed": sum(1 for leaf in leaves if leaf in idx.entries),
                      "funding_coin_spent": node.call("gettxout", txid, vout) is None}
        return {"bitcoind": version, "rows": rows, "reorg": reorg, "malleation": malleation}
    finally:
        node.stop()


def serialize_stripped(raw: bytes) -> bytes:
    """The transaction without witness (what a node that pruned witness data keeps)."""
    from auditor.hashlock.txscan import parse_tx

    tx = parse_tx(raw)
    if raw[4:6] != b"\x00\x01":
        return raw
    # version || body (inputs, outputs) || locktime, skipping marker/flag and witness.
    body_end = tx_body_end(raw)
    return raw[:4] + raw[6:body_end] + raw[-4:]


def tx_body_end(raw: bytes) -> int:
    def cs(i):
        b = raw[i]
        if b < 0xFD:
            return b, i + 1
        if b == 0xFD:
            return int.from_bytes(raw[i + 1:i + 3], "little"), i + 3
        return int.from_bytes(raw[i + 1:i + 5], "little"), i + 5

    i = 6
    n, i = cs(i)
    for _ in range(n):
        i += 36
        k, i = cs(i)
        i += k + 4
    n, i = cs(i)
    for _ in range(n):
        i += 8
        k, i = cs(i)
        i += k
    return i


VOLATILE = ("weight_wu", "vsize", "stripped_bytes")   # a DER signature is 70-72 bytes, so these move by a byte or two


def comparable(doc: dict) -> dict:
    d = {k: v for k, v in doc.items() if k != "generated_at_utc"}
    d = json.loads(json.dumps(d))
    for r in d["regtest"]["rows"]:
        for k in VOLATILE:
            r.pop(k, None)
    return d


def main(argv: list[str] | None = None) -> None:
    import argparse

    from auditor.hashlock.regtest import bitcoind_path

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="rerun and compare with the committed file (sizes within the DER range)")
    a = ap.parse_args(argv)
    binary = bitcoind_path()
    if not binary:
        raise SystemExit("bitcoind not found (set BITCOIN_BIN)")
    doc = {"status": "measured", "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "what": "Independent rebuild of the SIT-BIP-0412 roster carrier from its spec text and a reference model of the hypothetical "
                   "recovery index, on stock Bitcoin Core 32.1 regtest. sitoshi code is read, never run.",
           "volatile": list(VOLATILE), "regtest": run(binary)}
    if a.check:
        committed = json.loads(OUT.read_text(encoding="utf-8"))
        same = comparable(committed) == comparable(doc)
        print("reserve_roster: " + ("match" if same else "differs"))
        if not same:
            print(json.dumps({"committed": comparable(committed), "fresh": comparable(doc)}, indent=1)[:4000])
        raise SystemExit(0 if same else 1)
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(doc["regtest"], indent=1, default=str)[:3500])


if __name__ == "__main__":
    main()
