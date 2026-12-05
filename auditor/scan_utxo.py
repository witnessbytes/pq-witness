"""Stream-parse a Bitcoin Core UTXO snapshot (dumptxoutset / assumeutxo).

The format is the one in Bitcoin Core v32.1 `SnapshotMetadata` plus `Coin`
serialization: VARINT(height*2+coinbase), compressed amount, compressed script.
Script bytes are classified here. Hashed outputs (P2PKH, P2WPKH, P2SH, P2WSH)
do not contain a public key, so this scan does not decide whether they were
reused. That gap is recorded rather than filled in.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from auditor.bech32 import encode_segwit

SNAPSHOT_MAGIC = b"utxo\xff"
# Mainnet pchMessageStart, and the v32.1 assumeutxo entry this scanner checks.
MAINNET_MAGIC = bytes.fromhex("f9beb4d9")
CORE_V32_1_HEIGHT = 965_000
CORE_V32_1_BLOCKHASH = "00000000000000000001595977e6000ce56129f5c9b4073e31ccc30b90b97da9"

EXPOSED_TYPES = ("p2pk", "p2tr", "bare_multisig")
HASH_ONLY_TYPES = ("p2pkh", "p2sh", "p2wpkh", "p2wsh")


def sats_to_btc(sats: int) -> str:
    sign = "-" if sats < 0 else ""
    sats = abs(int(sats))
    return f"{sign}{sats // 100_000_000}.{sats % 100_000_000:08d}"


def read_compact(buf: memoryview, i: int) -> tuple[int, int]:
    if i >= len(buf):
        raise EOFError("truncated compact size")
    ch = buf[i]
    if ch < 253:
        return ch, i + 1
    if ch == 253:
        if i + 3 > len(buf):
            raise EOFError("truncated compact size")
        return int.from_bytes(buf[i + 1 : i + 3], "little"), i + 3
    if ch == 254:
        if i + 5 > len(buf):
            raise EOFError("truncated compact size")
        return int.from_bytes(buf[i + 1 : i + 5], "little"), i + 5
    if i + 9 > len(buf):
        raise EOFError("truncated compact size")
    return int.from_bytes(buf[i + 1 : i + 9], "little"), i + 9


def read_varint(buf: memoryview, i: int) -> tuple[int, int]:
    """Bitcoin Core WriteVarInt / ReadVarInt (not CompactSize)."""
    n = 0
    while True:
        if i >= len(buf):
            raise EOFError("truncated varint")
        ch = buf[i]
        i += 1
        n = (n << 7) | (ch & 0x7F)
        if ch & 0x80:
            n += 1
        else:
            return n, i


def write_varint(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative varint")
    tmp = []
    while True:
        tmp.append((n & 0x7F) | (0x80 if tmp else 0x00))
        if n <= 0x7F:
            break
        n = (n >> 7) - 1
    return bytes(reversed(tmp))


def decompress_amount(x: int) -> int:
    """Inverse of Bitcoin Core CompressAmount."""
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = (x % 9) + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    for _ in range(e):
        n *= 10
    return n


def compress_amount(n: int) -> int:
    if n == 0:
        return 0
    e = 0
    while n % 10 == 0 and e < 9:
        n //= 10
        e += 1
    if e < 9:
        d = n % 10
        n //= 10
        return 1 + (n * 9 + d - 1) * 10 + e
    return 1 + (n - 1) * 10 + 9


def _is_bare_multisig(script: bytes) -> bool:
    if len(script) < 4 or script[-1] not in (0xAE, 0xAF):
        return False
    if not 0x51 <= script[0] <= 0x60:
        return False
    required = script[0] - 0x50
    i = 1
    keys = 0
    end = len(script) - 2
    while i < end:
        op = script[i]
        if op == 33 and i + 34 <= end and script[i + 1] in (2, 3):
            i += 34
            keys += 1
            continue
        if op == 65 and i + 66 <= end and script[i + 1] == 4:
            i += 66
            keys += 1
            continue
        break
    if i != end or not 0x51 <= script[i] <= 0x60:
        return False
    n_keys = script[i] - 0x50
    return 1 <= required <= n_keys == keys <= 20


def _is_raw_p2pk(script: bytes) -> bool:
    if len(script) == 35 and script[0] == 33 and script[34] == 0xAC and script[1] in (2, 3):
        return True
    return len(script) == 67 and script[0] == 65 and script[66] == 0xAC and script[1] == 4


def classify_script(special: int | None, script: bytes) -> str:
    """special is the snapshot size code when it was < 6, else None and script is raw."""
    if special == 0:
        return "p2pkh"
    if special == 1:
        return "p2sh"
    if special in (2, 3, 4, 5):
        return "p2pk"
    if len(script) == 22 and script[0] == 0x00 and script[1] == 0x14:
        return "p2wpkh"
    if len(script) == 34 and script[0] == 0x00 and script[1] == 0x20:
        return "p2wsh"
    if len(script) == 34 and script[0] == 0x51 and script[1] == 0x20:
        return "p2tr"
    if len(script) == 34 and script[0] == 0x52 and script[1] == 0x20:
        return "witness_v2"
    if _is_raw_p2pk(script):
        return "p2pk"
    if _is_bare_multisig(script):
        return "bare_multisig"
    if script[:1] == b"\x6a":
        return "op_return"
    return "other"


def identifier(kind: str, special: int | None, script: bytes) -> str:
    if kind == "p2tr" and len(script) == 34:
        return encode_segwit("bc", 1, script[2:])
    if kind == "p2pk" and special in (2, 3) and len(script) == 32:
        return "p2pk:" + bytes([special]).hex() + script.hex()
    if kind == "p2pk" and special in (4, 5) and len(script) == 32:
        return f"p2pk-uncompressed-x-parity{special - 4}:{script.hex()}"
    if kind == "p2pk" and _is_raw_p2pk(script):
        return "p2pk:" + script[1:-1].hex()
    if kind == "bare_multisig":
        return "bare-multisig-sha256:" + hashlib.sha256(script).hexdigest()
    return kind + ":" + script[:16].hex()


class _Reader:
    def __init__(self, path: Path, start: int = 0):
        self._f = path.open("rb")
        if start:
            self._f.seek(start)
        self._buf = bytearray()
        self._off = 0

    def close(self) -> None:
        self._f.close()

    def _fill(self, need: int) -> None:
        while len(self._buf) - self._off < need:
            chunk = self._f.read(1 << 20)
            if not chunk:
                break
            if self._off:
                del self._buf[: self._off]
                self._off = 0
            self._buf += chunk
        if len(self._buf) - self._off < need:
            raise EOFError(f"truncated snapshot, needed {need} more bytes")

    def read(self, n: int) -> bytes:
        self._fill(n)
        start = self._off
        self._off += n
        return bytes(self._buf[start:self._off])

    def _pull(self, parse):
        while True:
            view = memoryview(self._buf)
            try:
                try:
                    n, i = parse(view, self._off)
                except EOFError:
                    need_more = True
                else:
                    need_more = False
            finally:
                view.release()
            if not need_more:
                self._off = i
                return n
            chunk = self._f.read(1 << 20)
            if not chunk:
                raise EOFError("truncated integer")
            if self._off:
                del self._buf[: self._off]
                self._off = 0
            self._buf += chunk

    def varint(self) -> int:
        return self._pull(read_varint)

    def compact(self) -> int:
        return self._pull(read_compact)


def _header(reader: _Reader) -> dict[str, Any]:
    magic = bytes(reader.read(5))
    if magic != SNAPSHOT_MAGIC:
        raise ValueError(f"bad snapshot magic {magic!r}")
    version = int.from_bytes(reader.read(2), "little")
    network = bytes(reader.read(4))
    blockhash_internal = bytes(reader.read(32))
    coins = int.from_bytes(reader.read(8), "little")
    return {
        "version": version,
        "network_magic": network.hex(),
        "base_blockhash": blockhash_internal[::-1].hex(),
        "coins_count_header": coins,
    }


def _coin(reader: _Reader) -> tuple[int, int, int, bool, str, bytes, int | None]:
    vout = reader.compact()
    code = reader.varint()
    height = code // 2
    coinbase = bool(code & 1)
    amount = decompress_amount(reader.varint())
    n_size = reader.varint()
    special: int | None
    if n_size < 6:
        payload = bytes(reader.read(20 if n_size < 2 else 32))
        special = n_size
        script = payload
    else:
        special = None
        script = bytes(reader.read(n_size - 6))
    kind = classify_script(special, script)
    return vout, amount, height, coinbase, kind, script, special


def scan_snapshot(path: Path, top_n: int = 15, progress_every: int = 5_000_000) -> dict[str, Any]:
    reader = _Reader(path)
    try:
        header = _header(reader)
        counts: Counter[str] = Counter()
        sats: Counter[str] = Counter()
        tops: dict[str, list] = {k: [] for k in EXPOSED_TYPES}
        seq = 0
        n = header["coins_count_header"]
        idx = 0
        while idx < n:
            txid_raw = bytes(reader.read(32))
            group = reader.compact()
            for _ in range(group):
                vout, amount, height, coinbase, kind, script, special = _coin(reader)
                idx += 1
                counts[kind] += 1
                sats[kind] += amount
                heap = tops.get(kind)
                if heap is not None and (len(heap) < top_n or amount > heap[0][0]):
                    seq += 1
                    item = (amount, seq, {
                        "txid": txid_raw[::-1].hex(),
                        "vout": vout,
                        "sats": amount,
                        "btc": sats_to_btc(amount),
                        "height": height,
                        "coinbase": coinbase,
                        "type": kind,
                        "id": identifier(kind, special, script),
                    })
                    if len(heap) < top_n:
                        heapq.heappush(heap, item)
                    else:
                        heapq.heapreplace(heap, item)
                if progress_every and idx % progress_every == 0:
                    print(f"scanned {idx}/{n} outputs", flush=True)
    finally:
        reader.close()

    def bucket(kind: str, exposed: bool, reason: str) -> dict[str, Any]:
        return {
            "outputs": counts[kind],
            "sats": sats[kind],
            "btc": sats_to_btc(sats[kind]),
            "pubkey_in_output_script": exposed,
            "reason": reason,
        }

    totals = {
        "p2pk": bucket("p2pk", True, "Output script is a public key plus OP_CHECKSIG (compressed form in the snapshot, or a raw push)."),
        "p2tr": bucket("p2tr", True, "Every P2TR output commits to a 32-byte x-only key (BIP-341 Q), which is a curve point. Includes outputs whose internal key may have been NUMS; the snapshot does not record that."),
        "bare_multisig": bucket("bare_multisig", True, "Bare multisig scriptPubKey contains the public keys."),
        "p2pkh": bucket("p2pkh", False, "Output is a HASH160. The snapshot does not say whether a spend has revealed the public key."),
        "p2wpkh": bucket("p2wpkh", False, "Output is a witness program hash. Reuse is not in the UTXO snapshot."),
        "p2sh": bucket("p2sh", False, "Output is a script hash. A P2SH multisig redeem script is revealed only when spent."),
        "p2wsh": bucket("p2wsh", False, "Output is a SHA256 of a script. The script is not in the UTXO set until spend."),
        "witness_v2": bucket("witness_v2", False, "Witness version 2 program. Not treated as an exposed key."),
        "op_return": bucket("op_return", False, "Unspendable output present in the snapshot, if any."),
        "other": bucket("other", False, "Script was not one of the types above. Not counted as exposed."),
    }
    exposed_sats = sum(sats[k] for k in EXPOSED_TYPES)
    exposed_outputs = sum(counts[k] for k in EXPOSED_TYPES)
    top = {
        kind: [row for _, _, row in sorted(tops[kind], key=lambda item: -item[0])]
        for kind in EXPOSED_TYPES
    }
    return {
        "status": "measured",
        "method": "Stream parse of a Bitcoin Core dumptxoutset/assumeutxo file (v32.1 SnapshotMetadata version 2 and Coin compression).",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "snapshot_path": str(path),
        "snapshot_bytes": path.stat().st_size,
        "header": header,
        "height_if_blockhash_matches_core_v32_1": (
            CORE_V32_1_HEIGHT if header["base_blockhash"] == CORE_V32_1_BLOCKHASH else None
        ),
        "core_v32_1_assumeutxo_blockhash": CORE_V32_1_BLOCKHASH,
        "base_blockhash_matches_core_v32_1": header["base_blockhash"] == CORE_V32_1_BLOCKHASH,
        "network_magic_is_mainnet": header["network_magic"] == MAINNET_MAGIC.hex(),
        "coins_parsed": sum(counts.values()),
        "coins_header_matches_parsed": sum(counts.values()) == header["coins_count_header"],
        "totals": totals,
        "exposed_outputs": exposed_outputs,
        "exposed_sats": exposed_sats,
        "exposed_btc": sats_to_btc(exposed_sats),
        "exposed_definition": (
            "Sum of unspent P2PK, bare multisig, and all P2TR outputs. "
            "Hashed outputs are not included, because reuse cannot be read from the UTXO set."
        ),
        "coverage_gaps": [
            "Reused P2PKH, P2WPKH, and P2SH-multisig stock is not measurable from a UTXO snapshot: the output script is only a hash.",
            "P2TR is counted in full, including any output whose spend path is script-only. The output key is still a curve point.",
            "The snapshot height is the base block of the file, not the chain tip on the day the file is parsed.",
        ],
        "top_exposed": top,
        "reuse_sample": {
            "status": "not_measured",
            "reason": "A UTXO snapshot has no spend history. This run does not scale a block sample up to a chain-wide reused-address total.",
        },
    }


def write_result(result: dict[str, Any], out: Path, sha256: str | None = None) -> None:
    payload = dict(result)
    if sha256:
        payload["snapshot_sha256"] = sha256
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def build_fixture_snapshot(records: list[dict[str, Any]]) -> bytes:
    """Build a version-2 mainnet snapshot for tests. records use raw scripts and sats."""
    out = bytearray()
    out += SNAPSHOT_MAGIC
    out += (2).to_bytes(2, "little")
    out += MAINNET_MAGIC
    out += bytes.fromhex(CORE_V32_1_BLOCKHASH)[::-1]
    out += len(records).to_bytes(8, "little")
    # One transaction group per record. Real snapshots group every output of a txid.
    for rec in records:
        out += bytes.fromhex(rec["txid"])[::-1]
        out += bytes([1])  # compact size: one output
        out += bytes([int(rec["vout"])])
        code = int(rec["height"]) * 2 + (1 if rec.get("coinbase") else 0)
        out += write_varint(code)
        out += write_varint(compress_amount(int(rec["sats"])))
        if "special" in rec:
            code = int(rec["special"])
            payload: bytes = rec["payload"]
            out += write_varint(code)
            out += payload
            continue
        script: bytes = rec["script"]
        out += write_varint(len(script) + 6)
        out += script
    return bytes(out)
