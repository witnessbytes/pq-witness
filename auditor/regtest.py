"""Broadcast PQ-sized witnesses on Bitcoin Core regtest.

Bitcoin Core is not modified. Two nodes are started from the stock binary:

- acceptnonstdtxn=0, so standardness is enforced
- acceptnonstdtxn=1, so only consensus rejects

The harness builds a P2WSH spend whose witness items are the measured
signature and public-key lengths (or a binary search for the largest item
the node will accept). testmempoolaccept records the node's own reject
reason. A tapscript OP_SUCCESS80 spend is included because Bitcoin Core's
ExecuteWitnessScript returns success for OP_SUCCESSx before the 520-byte
initial-stack check; whether a given node accepts that is an observation,
not an assumption baked into the pass/fail of the other rows.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
from pathlib import Path

from auditor.bech32 import encode_segwit
from auditor.consensus.tx import TxParts, compact_size, p2wsh_scriptpubkey  # noqa: F401
from auditor.util import ROOT, message_digest

MEASUREMENTS = ROOT / "measurements" / "liboqs.json"
OUT = ROOT / "measurements" / "regtest.json"


def _rpcport(datadir: Path) -> str:
    conf = datadir / "bitcoin.conf"
    if conf.is_file():
        for line in conf.read_text(encoding="utf-8").splitlines():
            if line.startswith("rpcport="):
                return line.split("=", 1)[1].strip()
    return "18443"


def _cli(datadir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["bitcoin-cli", "-regtest", f"-datadir={datadir}", f"-rpcport={_rpcport(datadir)}", *args],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"bitcoin-cli {' '.join(args[:2])} failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout.strip()


def _start(datadir: Path, port: int, rpcport: int, accept_nonstd: int) -> None:
    if datadir.exists():
        shutil.rmtree(datadir)
    datadir.mkdir(parents=True)
    # bitcoin-cli reads the port from this file. The command line repeats it
    # so a quick look at the process list shows the same values.
    (datadir / "bitcoin.conf").write_text(
        "[regtest]\n"
        f"port={port}\n"
        f"rpcport={rpcport}\n"
        "listen=0\n",
        encoding="utf-8",
    )
    cmd = [
        "bitcoind",
        "-regtest",
        f"-datadir={datadir}",
        "-daemonwait",
        f"-port={port}",
        f"-rpcport={rpcport}",
        f"-acceptnonstdtxn={accept_nonstd}",
        "-fallbackfee=0.0002",
        "-minrelaytxfee=0",
        "-listen=0",
        "-dnsseed=0",
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def _stop(datadir: Path) -> None:
    subprocess.run(
        ["bitcoin-cli", "-regtest", f"-datadir={datadir}", "stop"],
        check=False,
        capture_output=True,
        text=True,
    )
    for _ in range(50):
        if not (datadir / "regtest" / "bitcoind.pid").exists():
            return
        time.sleep(0.1)


def _read_compact(raw: bytes, i: int) -> tuple[int, int]:
    prefix = raw[i]
    if prefix < 0xFD:
        return prefix, i + 1
    if prefix == 0xFD:
        return int.from_bytes(raw[i + 1 : i + 3], "little"), i + 3
    if prefix == 0xFE:
        return int.from_bytes(raw[i + 1 : i + 5], "little"), i + 5
    return int.from_bytes(raw[i + 1 : i + 9], "little"), i + 9


def output_value_sats(raw_hex: str, script_pubkey: bytes) -> tuple[str, int, int]:
    """Return (txid, vout, sats) of the output paying script_pubkey."""
    raw = bytes.fromhex(raw_hex)
    txid = hashlib.sha256(hashlib.sha256(raw[:4] + raw[6:] if raw[4] == 0 else raw).digest()).digest()
    # txid excludes witness. Recompute properly below after walking.
    i = 4
    has_witness = False
    if i + 1 < len(raw) and raw[i] == 0 and raw[i + 1] != 0:
        has_witness = True
        i += 2
    base_start_after_version = i
    n_in, i = _read_compact(raw, i)
    for _ in range(n_in):
        i += 36
        script_len, i = _read_compact(raw, i)
        i += script_len + 4
    n_out, i = _read_compact(raw, i)
    found = None
    for n in range(n_out):
        value = int.from_bytes(raw[i : i + 8], "little")
        i += 8
        spk_len, i = _read_compact(raw, i)
        spk = raw[i : i + spk_len]
        i += spk_len
        if spk == script_pubkey:
            found = (n, value)
    if found is None:
        raise RuntimeError("funded output not found")
    # txid is the double-sha256 of the serialization without witness.
    if not has_witness:
        no_wit = raw
    else:
        # version | inputs | outputs | locktime, dropping marker/flag and witness.
        no_wit = raw[:4] + raw[base_start_after_version:i] + raw[-4:]
    txid_hex = hashlib.sha256(hashlib.sha256(no_wit).digest()).digest()[::-1].hex()
    return txid_hex, found[0], found[1]


def _tx_hex(datadir: Path, txid: str) -> str:
    info = json.loads(_cli(datadir, "gettransaction", txid))
    return info["hex"]


def _accept(datadir: Path, raw_hex: str) -> dict:
    # maxfeerate 1 BTC/kvB so a small regtest fee is not "absurdly high".
    # 0.10 BTC/kvB is Bitcoin Core's usual testmempoolaccept ceiling.
    # 1 BTC/kvB is rejected by the RPC itself.
    out = json.loads(_cli(datadir, "testmempoolaccept", json.dumps([raw_hex]), "0.10"))
    return out[0]


def _spend_hex(txid: str, vout: int, value_in: int, witness_items: list[bytes], pay_spk: bytes) -> tuple[str, int, int]:
    fee = 10_000  # sats. Large enough for the weights we build, small enough for the 0.01 BTC input.
    if value_in <= fee:
        raise RuntimeError("input does not cover fee")
    tx = TxParts(
        version=2,
        prev_txid=bytes.fromhex(txid)[::-1],
        prev_index=vout,
        sequence=0xFFFFFFFF,
        outputs=((value_in - fee, pay_spk),),
        witness_items=tuple(witness_items),
    )
    return tx.serialize().hex(), tx.weight(), tx.vsize()


def _p2wsh_case(datadir: Path, pay_spk: bytes, script: bytes, items: list[bytes]) -> dict:
    spk = p2wsh_scriptpubkey(script)
    address = encode_segwit("bcrt", 0, hashlib.sha256(script).digest())
    txid = _cli(datadir, "sendtoaddress", address, "0.01")
    miner = _cli(datadir, "getnewaddress")
    _cli(datadir, "generatetoaddress", "1", miner)
    raw = _tx_hex(datadir, txid)
    prev_txid, vout, value = output_value_sats(raw, spk)
    if prev_txid != txid:
        raise RuntimeError(f"decoded txid {prev_txid} != wallet txid {txid}")
    spend, weight, vsize = _spend_hex(prev_txid, vout, value, items + [script], pay_spk)
    decoded = json.loads(_cli(datadir, "decoderawtransaction", spend))
    if decoded.get("weight") != weight or decoded.get("vsize") != vsize:
        raise RuntimeError(f"weight mismatch local {weight}/{vsize} node {decoded.get('weight')}/{decoded.get('vsize')}")
    result = _accept(datadir, spend)
    result["node_weight"] = decoded["weight"]
    result["node_vsize"] = decoded["vsize"]
    return {
        "allowed": bool(result.get("allowed")),
        "reject_reason": result.get("reject-reason"),
        "vsize": result.get("vsize"),
        "item_lengths": [len(i) for i in items],
        "witness_script_hex": script.hex(),
    }


def _binary_search_max_item(datadir: Path, pay_spk: bytes, cap: int = 200_000) -> dict:
    """Largest single witness item an OP_DROP OP_TRUE P2WSH spend accepts."""
    script = bytes([0x75, 0x51])  # OP_DROP OP_TRUE
    lo, hi = 0, cap
    last_ok = None
    last_bad = None
    # Exponential probe then binary search.
    size = 1
    while size <= cap:
        trial = _p2wsh_case(datadir, pay_spk, script, [b"\xab" * size])
        if trial["allowed"]:
            last_ok = size
            size *= 2
        else:
            last_bad = {"size": size, **trial}
            break
    if last_ok is None:
        return {"max_accepted_bytes": None, "first_reject": last_bad, "search_cap": cap}
    lo = last_ok
    hi = last_bad["size"] if last_bad else cap
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        trial = _p2wsh_case(datadir, pay_spk, script, [b"\xab" * mid])
        if trial["allowed"]:
            lo = mid
        else:
            hi = mid
            last_bad = {"size": mid, **trial}
    return {
        "max_accepted_bytes": lo,
        "first_reject_above": last_bad,
        "search_cap": cap,
        "script": "OP_DROP OP_TRUE",
    }


def _taproot_op_success(item: bytes) -> tuple[bytes, list[bytes]]:
    """P2TR script-path spend of a one-byte OP_SUCCESS80 leaf.

    Returns (scriptPubKey, witness items). coincurve performs the BIP-341 tweak.
    """
    from coincurve import PrivateKey
    from coincurve.keys import PublicKeyXOnly

    priv = PrivateKey()
    internal = PublicKeyXOnly.from_secret(priv.secret)
    internal_x = internal.format()
    script = b"\x50"  # OP_SUCCESS80
    leaf_version = 0xC0
    tapleaf = _tagged(b"TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)
    tweak = _tagged(b"TapTweak", internal_x + tapleaf)
    output_key = PublicKeyXOnly.from_secret(priv.secret)
    output_key.tweak_add(tweak)
    parity = 1 if output_key.parity else 0
    control = bytes([leaf_version | parity]) + internal_x
    spk = bytes([0x51, 0x20]) + output_key.format()
    return spk, [item, script, control]


def _tagged(tag: bytes, data: bytes) -> bytes:
    th = hashlib.sha256(tag).digest()
    return hashlib.sha256(th + th + data).digest()


def _taproot_case(datadir: Path, pay_spk: bytes, item_len: int) -> dict:
    spk, witness = _taproot_op_success(b"\xcd" * item_len)
    address = encode_segwit("bcrt", 1, spk[2:])
    txid = _cli(datadir, "sendtoaddress", address, "0.01")
    miner = _cli(datadir, "getnewaddress")
    _cli(datadir, "generatetoaddress", "1", miner)
    raw = _tx_hex(datadir, txid)
    prev_txid, vout, value = output_value_sats(raw, spk)
    if prev_txid != txid:
        raise RuntimeError(f"decoded txid {prev_txid} != wallet txid {txid}")
    spend, _weight, _vsize = _spend_hex(prev_txid, vout, value, witness, pay_spk)
    decoded = json.loads(_cli(datadir, "decoderawtransaction", spend))
    if decoded.get("weight") != _weight or decoded.get("vsize") != _vsize:
        raise RuntimeError(f"weight mismatch local {_weight}/{_vsize} node {decoded.get('weight')}/{decoded.get('vsize')}")
    result = _accept(datadir, spend)
    return {
        "item_length": item_len,
        "allowed": bool(result.get("allowed")),
        "reject_reason": result.get("reject-reason"),
        "leaf": "OP_SUCCESS80",
    }


def _scheme_rows(datadir: Path, pay_spk: bytes) -> list[dict]:
    if not MEASUREMENTS.is_file():
        return [{"status": "not_measured", "reason": f"{MEASUREMENTS} is missing"}]
    data = json.loads(MEASUREMENTS.read_text(encoding="utf-8"))
    script = bytes([0x6D, 0x51])  # OP_2DROP OP_TRUE
    rows = []
    for row in data["results"]:
        sig_len = max(row["signature_bytes"])
        pk_len = row["length_public_key"]
        # Cap pathological spends at the standard-tx weight neighborhood so a
        # bug cannot ask the node for a multi-megabyte witness. Every scheme
        # we measure is well under this.
        if sig_len > 100_000 or pk_len > 100_000:
            rows.append({"algorithm": row["algorithm"], "status": "skipped", "reason": "length above harness cap"})
            continue
        trial = _p2wsh_case(
            datadir,
            pay_spk,
            script,
            [b"\x11" * sig_len, b"\x22" * pk_len],
        )
        rows.append({"algorithm": row["algorithm"], "signature_bytes": sig_len, "public_key_bytes": pk_len, **trial})
    return rows


def _without_witness(raw: bytes) -> bytes:
    i = 4
    if i + 1 < len(raw) and raw[i] == 0 and raw[i + 1] != 0:
        i += 2
        body_at = i
        n_in, i = _read_compact(raw, i)
        for _ in range(n_in):
            i += 36
            script_len, i = _read_compact(raw, i)
            i += script_len + 4
        n_out, i = _read_compact(raw, i)
        for _ in range(n_out):
            i += 8
            spk_len, i = _read_compact(raw, i)
            i += spk_len
        return raw[:4] + raw[body_at:i] + raw[-4:]
    return raw


def _hash256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _merkle_root(hashes: list[bytes]) -> bytes:
    level = list(hashes)
    if not level:
        raise ValueError("empty merkle")
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [_hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def _compact_target(bits: int) -> int:
    exponent = bits >> 24
    mantissa = bits & 0xFFFFFF
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def _script_num(n: int) -> bytes:
    """CScriptNum push, including the length byte. Matches Bitcoin Core `CScript << n`."""
    if n == 0:
        return b"\x00"
    raw = bytearray()
    value = n
    while value:
        raw.append(value & 0xFF)
        value >>= 8
    if raw[-1] & 0x80:
        raw.append(0x00)
    return bytes([len(raw)]) + bytes(raw)


def _coinbase_with_commitment(height: int, pay_spk: bytes, witness_root: bytes) -> bytes:
    scriptsig = _script_num(height)
    reserved = b"\x00" * 32
    commitment = _hash256(witness_root + reserved)
    commit_script = bytes.fromhex("6a24aa21a9ed") + commitment
    value = (50 * 10**8).to_bytes(8, "little")
    out = bytearray()
    out += (2).to_bytes(4, "little")
    out += b"\x00\x01"
    out += compact_size(1)
    out += b"\x00" * 32 + b"\xff\xff\xff\xff"
    out += compact_size(len(scriptsig)) + scriptsig
    out += b"\xff\xff\xff\xff"
    out += compact_size(2)
    out += value + compact_size(len(pay_spk)) + pay_spk
    out += (0).to_bytes(8, "little") + compact_size(len(commit_script)) + commit_script
    out += compact_size(1) + compact_size(32) + reserved
    out += (0).to_bytes(4, "little")
    return bytes(out)


def _submit_block_with_tx(datadir: Path, spend_hex: str) -> dict:
    """Mine `spend_hex` in a new block, bypassing mempool standardness flags."""
    tip = _cli(datadir, "getbestblockhash")
    header = json.loads(_cli(datadir, "getblockheader", tip))
    prev = bytes.fromhex(tip)[::-1]
    bits = int(header["bits"], 16)
    height = int(header["height"]) + 1
    when = int(header["time"]) + 1
    spend = bytes.fromhex(spend_hex)
    # Witness merkle: the coinbase wtxid is defined as 32 zero bytes.
    witness_root = _merkle_root([b"\x00" * 32, _hash256(spend)])
    pay = bytes.fromhex(json.loads(_cli(datadir, "getaddressinfo", _cli(datadir, "getnewaddress")))["scriptPubKey"])
    coinbase = _coinbase_with_commitment(height, pay, witness_root)
    merkle = _merkle_root([_hash256(_without_witness(coinbase)), _hash256(_without_witness(spend))])
    target = _compact_target(bits)
    nonce = 0
    block_header = b""
    for nonce in range(1_000_000):
        block_header = (
            (0x20000000).to_bytes(4, "little")
            + prev
            + merkle
            + when.to_bytes(4, "little")
            + bits.to_bytes(4, "little")
            + nonce.to_bytes(4, "little")
        )
        if int.from_bytes(_hash256(block_header), "little") <= target:
            break
    else:
        return {"accepted": False, "reject_reason": "failed to grind a regtest nonce"}
    raw_block = block_header + compact_size(2) + coinbase + spend
    proc = subprocess.run(
        ["bitcoin-cli", "-regtest", f"-datadir={datadir}", f"-rpcport={_rpcport(datadir)}", "submitblock", raw_block.hex()],
        capture_output=True,
        text=True,
    )
    reason = proc.stdout.strip() or proc.stderr.strip()
    accepted = proc.returncode == 0 and reason in ("", "null")
    return {"accepted": accepted, "reject_reason": None if accepted else reason, "nonce": nonce}


def _block_probe(datadir: Path, pay_spk: bytes) -> dict:
    """One consensus-block check the mempool discourage flags would hide."""
    spk, witness = _taproot_op_success(b"\xcd" * 2420)
    address = encode_segwit("bcrt", 1, spk[2:])
    txid = _cli(datadir, "sendtoaddress", address, "0.01")
    miner = _cli(datadir, "getnewaddress")
    _cli(datadir, "generatetoaddress", "1", miner)
    raw = _tx_hex(datadir, txid)
    prev_txid, vout, value = output_value_sats(raw, spk)
    spend, _, _ = _spend_hex(prev_txid, vout, value, witness, pay_spk)
    mempool = _accept(datadir, spend)
    block = _submit_block_with_tx(datadir, spend)
    return {
        "leaf": "tapscript OP_SUCCESS80",
        "item_length": 2420,
        "mempool": {"allowed": bool(mempool.get("allowed")), "reject_reason": mempool.get("reject-reason")},
        "submitted_block": block,
        "note": "submitblock bypasses mempool standardness. A discourage-flag reject in the mempool can still be consensus-valid.",
    }


def _one_node(name: str, accept_nonstd: int, port: int, rpcport: int) -> dict:
    datadir = Path(f"/tmp/pq-auditor-regtest-{name}")
    _start(datadir, port, rpcport, accept_nonstd)
    try:
        _cli(datadir, "createwallet", "audit")
        miner = _cli(datadir, "getnewaddress")
        _cli(datadir, "generatetoaddress", "101", miner)
        info = json.loads(_cli(datadir, "getaddressinfo", miner))
        pay_spk = bytes.fromhex(info["scriptPubKey"])
        version = _cli(datadir, "getnetworkinfo")
        version_json = json.loads(version)
        return {
            "acceptnonstdtxn": accept_nonstd,
            "bitcoind_subversion": version_json.get("subversion"),
            "protocol_version": version_json.get("protocolversion"),
            "max_op_drop_item": _binary_search_max_item(datadir, pay_spk),
            "schemes": _scheme_rows(datadir, pay_spk),
            "op_success80": {
                "item_80": _taproot_case(datadir, pay_spk, 80),
                "item_520": _taproot_case(datadir, pay_spk, 520),
                "item_521": _taproot_case(datadir, pay_spk, 521),
                "item_2420": _taproot_case(datadir, pay_spk, 2420),
            },
            "op_success_block": _block_probe(datadir, pay_spk) if accept_nonstd else None,
        }
    finally:
        _stop(datadir)


def run() -> dict:
    if shutil.which("bitcoind") is None or shutil.which("bitcoin-cli") is None:
        return {"status": "not_measured", "reason": "bitcoind or bitcoin-cli is not on PATH"}
    version = subprocess.check_output(["bitcoind", "-version"], text=True).splitlines()[0]
    standard = _one_node("standard", 0, 18444, 18443)
    consensus = _one_node("consensus", 1, 18544, 18543)
    return {
        "status": "measured",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "bitcoind_version_line": version,
        "message_note": "Witness bytes are length-matched to measurements. They are not valid PQ signatures. " + message_digest().hex(),
        "nodes": {"standard_acceptnonstdtxn_0": standard, "consensus_acceptnonstdtxn_1": consensus},
    }


def main() -> None:
    payload = run()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    if payload.get("status") != "measured":
        print(payload.get("reason"))
        raise SystemExit(2)


if __name__ == "__main__":
    main()
