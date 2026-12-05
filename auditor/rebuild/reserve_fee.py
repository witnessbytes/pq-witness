"""Rebuild of the SIT-BIP-0412 R6.1 owner fee bound (catalog: "the worst owner bound was 572/197 = 2.904x, at depth 0 and 1 sat/vB").

Spec, read as text from sitoshi's specs/drafts/sit_bip_0412_r6_depth_indexed_challenge_cap.py and
sit_bip_0412_r6_1_sighash_neutral_sponsor_cap.py (neither is run):
  - bare(d) = 939 WU + 32 WU x (d - 12): the unsponsored challenge with a depth-d HP-1 branch, d = 0..15 (HP-1d);
  - CH-W3.1: a challenge weighs at most bare(d) + 462 WU (two Taproot key-path inputs with 65-byte signatures),
    so the heaviest pin is bare(15) + 462;
  - the owner's honest challenge is bare(d_o) + 230 WU (one key-path sponsor input);
  - to replace a pin with no descendants the owner pays max(f x pin + incremental x owner, f x owner + 1),
    "following Core 28 BIP-125 rules 3, 4 and 6", with an incremental relay fee of 1 sat/vB.

Two parts:
  model   - the arithmetic above, rebuilt here, swept over d_o = 0..15 and integer feerates 1..2000 sat/vB
            (16 x 2,000 = 32,000 fee points, the count the catalog gives);
  regtest - stock Bitcoin Core 32.1 (default relay policy) on regtest: a version-3 pin of the heaviest pin size at
            feerate f, then the smallest fee at which a conflicting version-3 owner transaction of the honest size for
            depth d_o is accepted (testmempoolaccept, confirmed by submitting it). Sizes are hit exactly with an
            OP_RETURN output; only vsize and fees matter to the replacement rules.

Writes measurements/reserve_fee.json.
"""

from __future__ import annotations

import json
import math
import time
from fractions import Fraction

from auditor.util import ROOT

OUT = ROOT / "measurements" / "reserve_fee.json"
BARE_D12, HASH_WU, REF_DEPTH, D_MAX = 939, 32, 12, 15
KEYPATH_IN_WU = 230          # 4 x 41 + 1 + 1 + 64
SPONSOR_CAP_WU = 2 * 231      # R6.1: two key-path inputs with 65-byte signatures
CORE28_INCREMENTAL = 1        # sat/vB
REGTEST_FEERATES = ("0.1", "0.2", "0.5", "1", "2", "5", "10", "100")
REGTEST_DEPTHS = (0, 5, 10, 15)


def vsize(w: int) -> int:
    return -(-w // 4)


def bare(d: int) -> int:
    return BARE_D12 + HASH_WU * (d - REF_DEPTH)


def pin_vsize() -> int:
    return vsize(max(bare(d) + SPONSOR_CAP_WU for d in range(D_MAX + 1)))


def owner_vsize(d: int) -> int:
    return vsize(bare(d) + KEYPATH_IN_WU)


def core28_need(f: int, pin_vs: int, owner_vs: int) -> int:
    return max(f * pin_vs + CORE28_INCREMENTAL * owner_vs, f * owner_vs + 1)


def model() -> dict:
    pv = pin_vsize()
    worst = None
    points = 0
    for d in range(D_MAX + 1):
        ov = owner_vsize(d)
        for f in range(1, 2001):
            points += 1
            need = core28_need(f, pv, ov)
            r = Fraction(need, f * ov)
            if worst is None or r > worst[0]:
                worst = (r, d, f, need, f * ov)
    r, d, f, need, honest = worst
    return {"pin_weight_wu": bare(D_MAX) + SPONSOR_CAP_WU, "pin_vsize": pv,
            "owner_vsize_by_depth": [owner_vsize(d) for d in range(D_MAX + 1)], "fee_points": points,
            "worst": {"owner_depth": d, "feerate_sat_vb": f, "owner_need_sat": need, "owner_honest_fee_sat": honest,
                      "ratio": f"{need}/{honest}", "ratio_decimal": round(need / honest, 4)}}


def _build(txid: str, vout: int, amount: int, keep: int, target_vs: int, spk: bytes):
    from auditor.hashlock.regtest import serialize
    from auditor.hashlock.txscan import parse_tx

    for n in range(0, 600):
        data = b"\x6a" + (b"\x4d" + n.to_bytes(2, "little") if n > 255 else (b"\x4c" + bytes([n]) if n > 75 else bytes([n]))) + b"\x00" * n
        raw = serialize([(txid, vout, b"", 0xFFFFFFFD)], [(keep, spk), (0, data)], version=3, witness=[[b"\x51"]])
        if parse_tx(raw).vsize == target_vs:
            return lambda fee: serialize([(txid, vout, b"", 0xFFFFFFFD)], [(amount - fee, spk), (0, data)], version=3, witness=[[b"\x51"]])
    raise RuntimeError(f"no padding gives {target_vs} vB")


def regtest(binary: str) -> dict:
    from auditor.hashlock.regtest import Node, p2wsh, serialize
    from auditor.hashlock.txscan import parse_tx

    node = Node(binary)
    try:
        version = node.call("getnetworkinfo")["subversion"]
        info = node.call("getmempoolinfo")
        spk = p2wsh(b"\x51")
        cases = [(d, f) for f in REGTEST_FEERATES for d in REGTEST_DEPTHS]
        amount = 1_000_000
        u = next(x for x in node.call("listunspent") if x["amount"] >= 10)
        change = round(u["amount"] * 1e8) - amount * len(cases) - 100_000
        me = bytes.fromhex(node.call("getaddressinfo", node.addr)["scriptPubKey"])
        raw = serialize([(u["txid"], u["vout"], b"", 0xFFFFFFFD)], [(amount, spk)] * len(cases) + [(change, me)])
        signed = node.call("signrawtransactionwithwallet", raw.hex())["hex"]
        node.call("generateblock", node.addr, [signed])
        fund = parse_tx(bytes.fromhex(signed)).txid
        pv = pin_vsize()
        rows = []
        for i, (d, fs) in enumerate(cases):
            f = Fraction(fs)
            ov = owner_vsize(d)
            pin = _build(fund, i, amount, amount - 1000, pv, spk)
            owner = _build(fund, i, amount, amount - 1000, ov, spk)
            pin_fee = math.ceil(pv * f)
            pin_raw = pin(pin_fee)
            node.call("sendrawtransaction", pin_raw.hex())
            lo, hi = pin_fee, pin_fee + 4 * ov + 100   # lo rejected (rule 3 needs more than the pin's fee), hi accepted
            assert not node.call("testmempoolaccept", [owner(lo).hex()])[0]["allowed"]
            assert node.call("testmempoolaccept", [owner(hi).hex()])[0]["allowed"]
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if node.call("testmempoolaccept", [owner(mid).hex()])[0]["allowed"]:
                    hi = mid
                else:
                    lo = mid
            reason = node.call("testmempoolaccept", [owner(hi - 1).hex()])[0].get("reject-reason")
            node.call("sendrawtransaction", owner(hi).hex())
            replaced = pin_raw and parse_tx(pin_raw).txid not in node.call("getrawmempool")
            honest = math.ceil(ov * f)
            rows.append({"owner_depth": d, "feerate_sat_vb": fs, "pin_vsize": parse_tx(pin_raw).vsize, "pin_fee_sat": pin_fee,
                         "owner_vsize": parse_tx(owner(hi)).vsize, "owner_min_fee_sat": hi, "one_less_reject_reason": reason,
                         "pin_evicted": bool(replaced), "owner_honest_fee_sat": honest, "ratio": round(hi / honest, 4)})
        worst = max(rows, key=lambda r: (Fraction(r["owner_min_fee_sat"], r["owner_honest_fee_sat"])))
        return {"bitcoind": version, "minrelaytxfee_btc_kvb": info.get("minrelaytxfee"),
                "incrementalrelayfee_btc_kvb": info.get("incrementalrelayfee"), "cases": rows,
                "worst": {k: worst[k] for k in ("owner_depth", "feerate_sat_vb", "owner_min_fee_sat", "owner_honest_fee_sat", "ratio")}}
    finally:
        node.stop()


def comparable(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k != "generated_at_utc"}


def main(argv: list[str] | None = None) -> None:
    import argparse

    from auditor.hashlock.regtest import bitcoind_path

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="rerun and compare with the committed file exactly")
    a = ap.parse_args(argv)
    binary = bitcoind_path()
    if not binary:
        raise SystemExit("bitcoind not found (set BITCOIN_BIN)")
    doc = {"status": "measured", "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "what": "Independent rebuild of the SIT-BIP-0412 R6.1 owner fee bound from the draft text, plus the same pin and owner sizes "
                   "replayed against stock Bitcoin Core 32.1 replacement policy on regtest. sitoshi code is read, never run.",
           "model": model(), "regtest": regtest(binary)}
    if a.check:
        committed = json.loads(OUT.read_text(encoding="utf-8"))
        same = comparable(committed) == comparable(doc)
        print("reserve_fee: " + ("exact match" if same else "differs"))
        raise SystemExit(0 if same else 1)
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    m, r = doc["model"]["worst"], doc["regtest"]["worst"]
    print(f"model worst {m['ratio']} = {m['ratio_decimal']} at d={m['owner_depth']} f={m['feerate_sat_vb']}; "
          f"Core 32.1 worst {r['owner_min_fee_sat']}/{r['owner_honest_fee_sat']} = {r['ratio']} at d={r['owner_depth']} f={r['feerate_sat_vb']}")


if __name__ == "__main__":
    main()
