"""Relay and consensus checks for hash-locked script shapes on a stock Bitcoin Core regtest node.

One node is started from the official v32.1 binary with default relay policy. Each case builds a funding transaction
and a spend with this repository's own serializer, asks `testmempoolaccept` for the node's verdict and reject reason,
and then mines the transaction with `generateblock` (which applies consensus rules only) to separate "nonstandard" from
"invalid". Cases come in pairs at each limit (at the limit, one past it), so each reject reason is pinned to one rule.

These are scripts of the exact size, opcode count, stack shape and legacy features the QSB and PQSB locks use, not
those locks themselves. Their own regtest demos are recorded separately (`auditor.hashlock.pqsb_run`).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
import base64
from pathlib import Path

from auditor.hashlock.txscan import parse_tx

OP_1, OP_DROP, OP_2DROP, OP_NOP, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CODESEPARATOR = 0x51, 0x75, 0x6D, 0x61, 0xAC, 0xAD, 0xAB
OP_HASH160, OP_EQUAL, OP_SWAP = 0xA9, 0x87, 0x7C


def bitcoind_path() -> str | None:
    d = os.environ.get("BITCOIN_BIN")
    if d and (Path(d) / "bitcoind").is_file():
        return str(Path(d) / "bitcoind")
    return shutil.which("bitcoind")


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Node:
    def __init__(self, binary: str, extra: tuple[str, ...] = ()):
        self.dir = Path(tempfile.mkdtemp(prefix="hashlock-regtest-"))
        self.port = _free_port()
        self.proc = subprocess.Popen(
            [binary, "-regtest", f"-datadir={self.dir}", f"-rpcport={self.port}", "-listen=0", "-dnsseed=0",
             "-fallbackfee=0.0002", "-txindex=0", *extra],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cookie = self.dir / "regtest" / ".cookie"
        for _ in range(300):
            if cookie.exists():
                try:
                    self._auth = base64.b64encode(cookie.read_bytes()).decode()
                    self.call("getblockchaininfo")
                    break
                except Exception:
                    pass
            time.sleep(0.1)
        else:
            self.stop()
            raise RuntimeError("bitcoind did not start")
        self.call("createwallet", "w")
        self.addr = self.call("getnewaddress", "", "bech32")
        self.call("generatetoaddress", 110, self.addr)

    def call(self, method, *params):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/",
            data=json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": list(params)}).encode(),
            headers={"Authorization": "Basic " + self._auth, "Content-Type": "application/json"},
        )
        try:
            body = urllib.request.urlopen(req, timeout=300).read()
        except urllib.error.HTTPError as e:
            body = e.read()
        out = json.loads(body)
        if out.get("error"):
            raise RuntimeError(f"{method}: {out['error']}")
        return out["result"]

    def stop(self):
        try:
            self.call("stop")
            self.proc.wait(timeout=30)
        except Exception:
            self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


# ------------------------------------------------------------------ serialization
def _cs(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def push(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + n.to_bytes(2, "little") + data


def serialize(ins, outs, locktime=0, version=2, witness=None) -> bytes:
    """ins: [(txid_hex, vout, scriptSig, sequence)], outs: [(sats, spk)], witness: [list[bytes]] or None."""
    body = _cs(len(ins)) + b"".join(bytes.fromhex(t)[::-1] + v.to_bytes(4, "little") + _cs(len(s)) + s + q.to_bytes(4, "little") for t, v, s, q in ins)
    body += _cs(len(outs)) + b"".join(a.to_bytes(8, "little") + _cs(len(s)) + s for a, s in outs)
    if witness and any(witness):
        w = b"".join(_cs(len(st)) + b"".join(_cs(len(x)) + x for x in st) for st in witness)
        return version.to_bytes(4, "little") + b"\x00\x01" + body + w + locktime.to_bytes(4, "little")
    return version.to_bytes(4, "little") + body + locktime.to_bytes(4, "little")


def p2wsh(script: bytes) -> bytes:
    return b"\x00\x20" + hashlib.sha256(script).digest()


def p2sh(script: bytes) -> bytes:
    return b"\xa9\x14" + hashlib.new("ripemd160", hashlib.sha256(script).digest()).digest() + b"\x87"


def legacy_sighash_all(tx_ins, outs, index, script_code, locktime=0, version=2) -> bytes:
    ins = [(t, v, script_code if i == index else b"", q) for i, (t, v, _, q) in enumerate(tx_ins)]
    raw = serialize(ins, outs, locktime, version) + (1).to_bytes(4, "little")
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()


# ------------------------------------------------------------------ the cases
def _fund(node: Node, spk: bytes, sats: int = 1_000_000) -> tuple[str, int, int, dict]:
    """Pay `spk` from the wallet with a raw transaction; returns (txid, vout, sats, mempool verdict of the funding)."""
    u = next(x for x in node.call("listunspent") if x["amount"] >= 1)
    change = round(u["amount"] * 1e8) - sats - 50_000
    raw = serialize([(u["txid"], u["vout"], b"", 0xFFFFFFFD)], [(sats, spk), (change, bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"]))])
    signed = node.call("signrawtransactionwithwallet", raw.hex())
    assert signed["complete"]
    verdict = node.call("testmempoolaccept", [signed["hex"]])[0]
    blk = node.call("generateblock", node.addr, [signed["hex"]])
    txid = parse_tx(bytes.fromhex(signed["hex"])).txid
    return txid, 0, sats, {"allowed": verdict["allowed"], "reject_reason": verdict.get("reject-reason"), "mined": bool(blk.get("hash")),
                           "vsize": parse_tx(bytes.fromhex(signed["hex"])).vsize}


def _verdict(node: Node, raw: bytes) -> dict:
    v = node.call("testmempoolaccept", [raw.hex()])[0]
    try:
        blk = node.call("generateblock", node.addr, [raw.hex()])
        mined, mine_err = bool(blk.get("hash")), None
    except RuntimeError as e:
        mined, mine_err = False, str(e)[:200]
    tx = parse_tx(raw)
    return {"allowed": v["allowed"], "reject_reason": v.get("reject-reason"), "mined_by_generateblock": mined,
            "generateblock_error": mine_err, "vsize": tx.vsize, "weight": tx.weight}


def _p2wsh_case(node, name, script, items):
    txid, vout, sats, fund = _fund(node, p2wsh(script))
    pay = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
    raw = serialize([(txid, vout, b"", 0xFFFFFFFF)], [(sats - 20_000, pay)], witness=[items + [script]])
    return {"case": name, "lock": "P2WSH", "script_bytes": len(script), "witness_items": len(items), "max_item": max((len(i) for i in items), default=0),
            "funding": fund, "spend": _verdict(node, raw)}


def _bare_case(node, name, script, script_sig_items):
    txid, vout, sats, fund = _fund(node, script)
    pay = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
    ss = b"".join(push(i) for i in script_sig_items)
    raw = serialize([(txid, vout, ss, 0xFFFFFFFF)], [(sats - 20_000, pay)])
    return {"case": name, "lock": "bare scriptPubKey", "script_bytes": len(script), "scriptsig_bytes": len(ss), "funding": fund, "spend": _verdict(node, raw)}


def _p2sh_case(node, name, redeem, items):
    txid, vout, sats, fund = _fund(node, p2sh(redeem))
    pay = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
    ss = b"".join(push(i) for i in items) + push(redeem)
    raw = serialize([(txid, vout, ss, 0xFFFFFFFF)], [(sats - 20_000, pay)])
    return {"case": name, "lock": "P2SH", "redeem_bytes": len(redeem), "scriptsig_bytes": len(ss), "funding": fund, "spend": _verdict(node, raw)}


def _valid_push_len(n: int) -> bool:
    return 1 <= n <= 76 or 78 <= n <= 257 or 259 <= n <= 523


def _split_pushes(total: int, m: int) -> list[int] | None:
    """Encoded lengths for m pushes summing to `total` (each a valid push encoding of at most 520 data bytes)."""
    if m == 0:
        return [] if total == 0 else None
    if not (m <= total <= 523 * m):
        return None
    lens = [total // m] * m
    for i in range(total % m):
        lens[i] += 1
    for i in range(m):  # nudge any length that falls in an encoding gap (77, 258)
        if not _valid_push_len(lens[i]):
            j = (i + 1) % m
            lens[i] -= 1
            lens[j] += 1
    return lens if all(_valid_push_len(x) for x in lens) and sum(lens) == total else None


def _push_of_len(enc: int) -> bytes:
    d = enc - 1 if enc <= 76 else enc - 2 if enc <= 257 else enc - 3
    return push(b"\x01" * d) if d else b"\x00"


def ops_script(n_ops: int, total_bytes: int) -> bytes:
    """A script of exactly `total_bytes` bytes and exactly `n_ops` counted opcodes that leaves one true item:
    m padding pushes (pushes do not count), m/2 OP_2DROP, then OP_NOPs, then OP_1 (OP_1 does not count)."""
    for m in range(0, 2 * n_ops + 1, 2):
        nops = n_ops - m // 2
        rest = total_bytes - nops - m // 2 - 1
        lens = _split_pushes(rest, m)
        if lens is not None:
            s = b"".join(_push_of_len(x) for x in lens) + bytes([OP_2DROP]) * (m // 2) + bytes([OP_NOP]) * nops + bytes([OP_1])
            assert len(s) == total_bytes
            return s
    raise ValueError("no layout")


def _ops_no_count(script: bytes) -> int:
    from auditor.hashlock.txscan import script_stats

    return script_stats(script).op_count_consensus


def findanddelete_case(node) -> dict:
    """P2SH redeem `<sig> OP_SWAP OP_CHECKSIG`: the pushed signature is removed from scriptCode by FindAndDelete
    (the mechanism QSB relies on). The key is recovered from that signature and the legacy sighash."""
    import coincurve

    sig_der = None
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    # Fixed (r, s) so the case, its sizes and its verdict are the same on every run.
    k = coincurve.PrivateKey(hashlib.sha256(b"pq-witness hashlock FindAndDelete r").digest())
    R = k.public_key.format(compressed=True)
    r = int.from_bytes(R[1:], "big") % order
    s = int.from_bytes(hashlib.sha256(b"pq-witness hashlock FindAndDelete s").digest(), "big") % (order // 2) or 1

    def der(x):
        b = x.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
        return b"\x02" + bytes([len(b) + (b[0] >> 7)]) + (b"\x00" if b[0] >> 7 else b"") + b

    body = der(r) + der(s)
    sig_der = b"\x30" + bytes([len(body)]) + body + b"\x01"
    redeem = push(sig_der) + bytes([OP_SWAP, OP_CHECKSIG])
    txid, vout, sats, fund = _fund(node, p2sh(redeem))
    pay = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
    outs = [(sats - 20_000, pay)]
    ins = [(txid, vout, b"", 0xFFFFFFFF)]
    script_code = bytes([OP_SWAP, OP_CHECKSIG])  # redeem after FindAndDelete removed the signature push
    z = legacy_sighash_all(ins, outs, 0, script_code)
    pub = None
    for recid in (0, 1):
        try:
            rec = coincurve.PublicKey.from_signature_and_message(r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recid]), z, hasher=None)
        except Exception:
            continue
        pub = rec.format(compressed=True)
        if R[0] - 2 == recid:
            break
    ss = push(pub) + push(redeem)
    raw = serialize([(txid, vout, ss, 0xFFFFFFFF)], outs)
    return {"case": "FindAndDelete removes a signature pushed by the script (QSB's sig_nonce pattern)", "lock": "P2SH",
            "redeem_bytes": len(redeem), "funding": fund, "spend": _verdict(node, raw)}


P2A = bytes([OP_1, 0x02, 0x4E, 0x73])  # pay-to-anchor, standard since Core 28


def anchor_package_case(node, parent_nonstandard: bool) -> dict:
    """A zero-fee version-3 parent with a pay-to-anchor output, and a child that spends the anchor and pays the fee
    (CPFP), sent with submitpackage. The parent spends either a bare 9,987-byte script (the shape of a legacy hash-lock
    spend) or a standard P2WSH output; nothing else differs."""
    true_script = bytes([OP_1])
    fee_txid, fee_vout, fee_sats, _ = _fund(node, p2wsh(true_script))
    pay = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
    if parent_nonstandard:
        lock = ops_script(199, 9987)
        txid, vout, sats, fund = _fund(node, lock)
        parent = serialize([(txid, vout, b"", 0xFFFFFFFF)], [(sats - 330, pay), (330, P2A)], version=3)
    else:
        txid, vout, sats, fund = _fund(node, p2wsh(true_script))
        parent = serialize([(txid, vout, b"", 0xFFFFFFFF)], [(sats - 330, pay), (330, P2A)], version=3, witness=[[true_script]])
    ptx = parse_tx(parent)
    child = serialize([(ptx.txid, 1, b"", 0xFFFFFFFF), (fee_txid, fee_vout, b"", 0xFFFFFFFF)], [(fee_sats - 50_000, pay)], version=3,
                      witness=[[], [true_script]])
    alone = node.call("testmempoolaccept", [parent.hex()])[0]
    try:
        res = node.call("submitpackage", [parent.hex(), child.hex()])
        msg = res.get("package_msg")
        per = {k: (v.get("error") or "accepted") for k, v in res.get("tx-results", {}).items()}
    except RuntimeError as e:
        msg, per = str(e)[:200], {}
    accepted = msg == "success"
    return {
        "case": f"CPFP through a pay-to-anchor output, parent {'spends a bare nonstandard script' if parent_nonstandard else 'spends a standard P2WSH output'}",
        "parent_alone": {"allowed": alone["allowed"], "reject_reason": alone.get("reject-reason")},
        "package_msg": msg, "package_tx_results": per, "package_accepted": accepted,
        "parent_vsize": ptx.vsize, "child_vsize": parse_tx(child).vsize,
    }


def run_cases(binary: str) -> dict:
    node = Node(binary)
    try:
        version = node.call("getnetworkinfo")["subversion"]
        cases = []
        # P2WSH: script size, op count, item size, item count
        cases.append(_p2wsh_case(node, "P2WSH script 3,600 bytes, 201 ops", ops_script(201, 3600), []))
        cases.append(_p2wsh_case(node, "P2WSH script 3,601 bytes, 201 ops", ops_script(201, 3601), []))
        cases.append(_p2wsh_case(node, "P2WSH script 2,205 bytes, 202 ops", ops_script(202, 2205), []))
        drop = lambda n: bytes([OP_DROP]) * n + bytes([OP_1])
        cases.append(_p2wsh_case(node, "P2WSH 100 items of 80 bytes", drop(100), [b"\x01" * 80] * 100))
        cases.append(_p2wsh_case(node, "P2WSH 101 items of 80 bytes", drop(101), [b"\x01" * 80] * 101))
        cases.append(_p2wsh_case(node, "P2WSH one item of 81 bytes", drop(1), [b"\x01" * 81]))
        # bare (legacy) locks at the size QSB and PQSB-legacy use
        cases.append(_bare_case(node, "bare script 9,987 bytes, 199 ops (PQSB legacy size)", ops_script(199, 9987), []))
        cases.append(_bare_case(node, "bare script 10,001 bytes (over MAX_SCRIPT_SIZE)", ops_script(10, 10001), []))
        # scriptSig size at 1,650 and 1,651 on a standard P2SH input
        redeem = bytes([OP_2DROP, OP_2DROP, OP_1])
        for total in (1650, 1651):
            # four pushes plus the redeem push; tune the last item length to hit the exact size
            base = [b"\x02" * 400] * 3
            used = sum(len(push(i)) for i in base) + len(push(redeem))
            last = total - used - 3  # PUSHDATA2 prefix of the last item is 3 bytes
            items = base + [b"\x02" * last]
            case = _p2sh_case(node, f"P2SH scriptSig {total} bytes", redeem, items)
            cases.append(case)
        cases.append(_p2sh_case(node, "P2SH redeem with OP_CODESEPARATOR (PQSB legacy uses 4)", bytes([OP_CODESEPARATOR, OP_1]), []))
        cases.append(findanddelete_case(node))
        packages = [anchor_package_case(node, False), anchor_package_case(node, True)]
        return {"bitcoind": version, "binary": binary, "cases": cases, "packages": packages}
    finally:
        node.stop()
