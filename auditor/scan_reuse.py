"""Sample hashed UTXOs and ask a public API whether that script was spent
at or before the snapshot height.

This is not a census. A simple random sample of outputs is drawn from the
snapshot (Vitter's algorithm R). Each address is looked up on mempool.space.
An output is exposed at the snapshot height when some confirmed spend of
that same script has block height <= the snapshot height. Addresses with
no spends, even at the chain tip, are not exposed. Lookups that cannot be
resolved inside a page cap are reported separately and are not treated as
exposed or unexposed.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

from auditor.bech32 import encode_segwit
from auditor.scan_utxo import _Reader, _coin, _header, sats_to_btc

HASHED = ("p2pkh", "p2wpkh", "p2sh", "p2wsh")
API = "https://mempool.space/api"


def _b58encode(data: bytes) -> str:
    alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    zeros = 0
    for byte in data:
        if byte == 0:
            zeros += 1
        else:
            break
    n = int.from_bytes(data, "big")
    out = bytearray()
    while n:
        n, rem = divmod(n, 58)
        out.append(alphabet[rem])
    out.extend(b"1" * zeros)
    return out[::-1].decode()


def base58check(version: int, payload: bytes) -> str:
    raw = bytes([version]) + payload
    checksum = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    return _b58encode(raw + checksum)


def address_of(kind: str, script: bytes) -> str | None:
    if kind == "p2pkh" and len(script) == 20:
        return base58check(0x00, script)
    if kind == "p2sh" and len(script) == 20:
        return base58check(0x05, script)
    if kind == "p2wpkh" and len(script) == 22:
        return encode_segwit("bc", 0, script[2:])
    if kind == "p2wsh" and len(script) == 34:
        return encode_segwit("bc", 0, script[2:])
    return None


def reservoir_sample(path: Path, per_type: int, seed: int) -> dict[str, Any]:
    rng = random.Random(seed)
    buckets: dict[str, list[dict[str, Any]]] = {kind: [] for kind in HASHED}
    seen: Counter[str] = Counter()
    reader = _Reader(path)
    try:
        header = _header(reader)
        n = header["coins_count_header"]
        idx = 0
        while idx < n:
            reader.read(32)
            group = reader.compact()
            for _ in range(group):
                _vout, amount, _height, _cb, kind, script, _special = _coin(reader)
                idx += 1
                if kind not in buckets:
                    continue
                seen[kind] += 1
                bucket = buckets[kind]
                slot = None
                if len(bucket) < per_type:
                    slot = len(bucket)
                else:
                    j = rng.randrange(seen[kind])
                    if j < per_type:
                        slot = j
                if slot is None:
                    continue
                addr = address_of(kind, script)
                if addr is None:
                    seen[kind] -= 1
                    continue
                rec = {"address": addr, "sats": amount}
                if slot == len(bucket):
                    bucket.append(rec)
                else:
                    bucket[slot] = rec
            if idx % 5_000_000 == 0:
                print(f"reservoir {idx}/{n}", flush=True)
    finally:
        reader.close()
    return {"header": header, "population": dict(seen), "samples": buckets, "seed": seed, "per_type": per_type}


def wilson(k: int, n: int, z: float = 1.96) -> dict[str, Any]:
    if n <= 0:
        raise ValueError("empty sample")
    phat = k / n
    z2 = z * z
    denom = 1 + z2 / n
    center = (phat + z2 / (2 * n)) / denom
    margin = z * math.sqrt(phat * (1 - phat) / n + z2 / (4 * n * n)) / denom
    return {
        "k": k,
        "n": n,
        "phat": phat,
        "low": max(0.0, center - margin),
        "high": min(1.0, center + margin),
        "z": z,
        "method": "Wilson score interval",
    }


_RATE_LOCK = __import__("threading").Lock()
_NEXT_REQUEST = 0.0


def _get(url: str, pause: float) -> Any:
    global _NEXT_REQUEST
    req = urllib.request.Request(url, headers={"User-Agent": "pq-witness"})
    delay = 1.0
    for attempt in range(5):
        with _RATE_LOCK:
            now = time.monotonic()
            wait = max(pause, _NEXT_REQUEST - now)
            _NEXT_REQUEST = now + wait + pause
        if wait > 0:
            time.sleep(wait)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            if exc.code != 429 or attempt == 4:
                raise
            time.sleep(delay)
            delay *= 2


def classify_address(addr: str, height: int, pause: float, page_cap: int) -> str:
    """Return exposed, not_exposed, or unresolved."""
    info = _get(f"{API}/address/{addr}", pause)
    spent = int(info["chain_stats"]["spent_txo_count"])
    if spent == 0:
        return "not_exposed"
    last = None
    pages = 0
    while pages < page_cap:
        url = f"{API}/address/{addr}/txs/chain" if last is None else f"{API}/address/{addr}/txs/chain/{last}"
        txs = _get(url, pause)
        pages += 1
        if not txs:
            return "not_exposed"
        oldest = None
        for tx in txs:
            status = tx.get("status") or {}
            bh = status.get("block_height")
            if not status.get("confirmed") or bh is None:
                continue
            oldest = bh if oldest is None else min(oldest, bh)
            for vin in tx.get("vin") or []:
                prev = vin.get("prevout") or {}
                if prev.get("scriptpubkey_address") == addr and bh <= height:
                    return "exposed"
        last = txs[-1]["txid"]
        if oldest is not None and oldest <= height:
            # This page reached the snapshot era and no spend of this script was in it
            # or any newer page. Older pages can still contain one.
            if len(txs) < 25:
                return "not_exposed"
            continue
        if len(txs) < 25:
            return "not_exposed"
    return "unresolved"


def bootstrap_value_share(rows: list[dict[str, Any]], marks: list[str], seed: int, reps: int = 1000) -> dict[str, Any] | None:
    usable = [(int(row["sats"]), mark) for row, mark in zip(rows, marks) if mark != "unresolved"]
    if not usable:
        return None
    total = sum(sats for sats, _ in usable)
    exposed = sum(sats for sats, mark in usable if mark == "exposed")
    rng = random.Random(seed)
    n = len(usable)
    shares = []
    for _ in range(reps):
        draw_total = 0
        draw_exposed = 0
        for _i in range(n):
            sats, mark = usable[rng.randrange(n)]
            draw_total += sats
            if mark == "exposed":
                draw_exposed += sats
        shares.append(draw_exposed / draw_total if draw_total else 0.0)
    shares.sort()

    def pct(p: float) -> float:
        idx = p * (len(shares) - 1)
        lo = int(idx)
        hi = min(lo + 1, len(shares) - 1)
        frac = idx - lo
        return shares[lo] * (1 - frac) + shares[hi] * frac

    return {
        "reps": reps,
        "seed": seed,
        "resolved_outputs": n,
        "sample_sats": total,
        "sample_exposed_sats": exposed,
        "point_share": (exposed / total) if total else None,
        "p2_5": pct(0.025),
        "p97_5": pct(0.975),
        "method": "percentile bootstrap of the simple random sample of outputs; the statistic is the value-weighted exposed share",
    }


def summarize(samples: dict[str, list[dict[str, Any]]], labels: dict[str, list[str]], population: dict[str, int], seed: int) -> dict[str, Any]:
    per_type = {}
    for kind, rows in samples.items():
        marks = labels[kind]
        usable = [(row, mark) for row, mark in zip(rows, marks) if mark != "unresolved"]
        k = sum(1 for _, mark in usable if mark == "exposed")
        n = len(usable)
        interval = wilson(k, n) if n else None
        pop = population.get(kind, 0)
        scaled = None
        if interval is not None:
            scaled = {
                "outputs_low": int(interval["low"] * pop),
                "outputs_high": int(math.ceil(interval["high"] * pop)),
                "outputs_point": k / n * pop,
            }
        per_type[kind] = {
            "population_outputs": pop,
            "sample_size": len(rows),
            "exposed": k,
            "not_exposed": sum(1 for _, mark in usable if mark == "not_exposed"),
            "unresolved_excluded": sum(1 for mark in marks if mark == "unresolved"),
            "wilson95": interval,
            "scaled_outputs": scaled,
            "value_share": bootstrap_value_share(rows, marks, seed=seed + 17),
        }
    return per_type


def build_reuse_record(
    sample_doc: dict[str, Any],
    labels: dict[str, list[str]],
    height: int,
    pause: float,
    page_cap: int,
) -> dict[str, Any]:
    return {
        "status": "sampled",
        "method": (
            "Vitter algorithm R simple random sample of outputs in the UTXO snapshot, "
            "then a mempool.space lookup of whether that scriptPubKey has a confirmed spend "
            "at or before the snapshot height. This is not a census."
        ),
        "snapshot_height": height,
        "seed": sample_doc.get("seed"),
        "per_type_requested": sample_doc.get("per_type"),
        "api": API,
        "pause_seconds": pause,
        "page_cap": page_cap,
        "unresolved_policy": "Excluded from the Wilson interval and the value-share bootstrap. Not counted as exposed or unexposed.",
        "reveal_rule": (
            "A confirmed input whose prevout scriptpubkey_address equals the output is a reveal of the public key "
            "(P2PKH, P2WPKH) or of the redeem/witness script (P2SH, P2WSH). The API does not return the script itself; "
            "the spend is the evidence that the script was revealed on chain."
        ),
        "per_type": summarize(sample_doc["samples"], labels, sample_doc["population"], int(sample_doc.get("seed") or 0)),
    }


def lookup_samples(samples: dict[str, list[dict[str, Any]]], height: int, pause: float, page_cap: int, workers: int = 4) -> dict[str, list[str]]:
    from concurrent.futures import ThreadPoolExecutor

    def one(row: dict[str, Any]) -> str:
        try:
            return classify_address(row["address"], height, pause, page_cap)
        except (urllib.error.URLError, TimeoutError, KeyError, json.JSONDecodeError) as exc:
            row["lookup_error"] = type(exc).__name__
            return "unresolved"

    labels: dict[str, list[str]] = {}
    for kind, rows in samples.items():
        with ThreadPoolExecutor(max_workers=workers) as pool:
            marks = list(pool.map(one, rows))
        labels[kind] = marks
        print(
            f"lookup {kind} done exposed={marks.count('exposed')} not_exposed={marks.count('not_exposed')} unresolved={marks.count('unresolved')}",
            flush=True,
        )
    return labels
