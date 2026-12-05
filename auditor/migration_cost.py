"""Block space and fees to move the quantum-exposed UTXO set, and to spend it afterwards.

Two phases, kept apart because they depend on different things:

1. Move. Each exposed output is spent under today's rules into a new
   post-quantum output. The input is the *old* output type (P2PK, P2TR key
   path, ...), so its size depends on that type and not on the PQ scheme.
   A BIP-360 P2MR output is 34 bytes whatever scheme its leaves use. The
   one destination whose size differs is a bare hash-lock script (QSB), whose
   9,923-byte scriptPubKey is measured from a pinned mainnet funding
   transaction.
2. First spend. Spending the new output later carries the PQ witness. That
   is where the scheme matters, and where ML-DSA, SLH-DSA, Falcon and the
   hash-lock constructions differ.

Every count comes from a measurement file:
- outputs and satoshis per output type: measurements/exposure.json (UTXO
  snapshot at height 965,000; P2PK, bare multisig and P2TR are a census;
  reused P2PKH/P2WPKH are a 120-output sample with Wilson 95% bounds)
- ECDSA signature length: measurements/ecdsa_der_lengths.json
- PQ signature and key lengths: measurements/liboqs.json
- hash-lock scripts and witnesses: measurements/hashlock_mainnet.json
- block and standard transaction weight limits: vendored Core v32.1 headers

Scenario inputs, labeled wherever they appear: fee rates (sat/vB), the share
of each block given to migration, batching (one input per transaction, or as
many as fit in a standard transaction), and the 600-second protocol target
used to turn blocks into days.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from auditor.consensus.limits import load_core_limits
from auditor.consensus.tx import compact_size, minimal_witness_coinbase
from auditor.util import ROOT

FEE_RATES = (1, 5, 10, 50, 100)
BLOCK_SHARES = (100, 50, 25, 10)
BLOCK_SECONDS = 600
SAT = 100_000_000
P2MR_SPK = 34  # OP_2 PUSH32 <root>, BIP-360; P2TR and P2WSH outputs are also 34 bytes
OUT_JSON = ROOT / "reports" / "migration_cost.json"
OUT_MD = ROOT / "reports" / "migration_cost.md"


@dataclass(frozen=True)
class InputShape:
    """One input: scriptSig length and witness stack (None = no witness)."""

    scriptsig: int
    witness_items: tuple[int, ...] | None = None
    witness_stack_bytes: int | None = None  # measured total, used when item lengths are not known

    def stack_len(self) -> int:
        if self.witness_stack_bytes is not None:
            return self.witness_stack_bytes
        if self.witness_items is None:
            return 0
        return len(compact_size(len(self.witness_items))) + sum(len(compact_size(n)) + n for n in self.witness_items)

    @property
    def has_witness(self) -> bool:
        return self.witness_items is not None or self.witness_stack_bytes is not None


def tx_weight(n_in: int, shape: InputShape, outputs: list[int]) -> dict[str, int]:
    """Weight of a transaction with n identical inputs and the given scriptPubKey lengths."""
    if n_in < 1 or not outputs:
        raise ValueError("need inputs and outputs")
    one_in = 36 + len(compact_size(shape.scriptsig)) + shape.scriptsig + 4
    base = 4 + len(compact_size(n_in)) + n_in * one_in + len(compact_size(len(outputs)))
    base += sum(8 + len(compact_size(n)) + n for n in outputs) + 4
    witness = (2 + n_in * shape.stack_len()) if shape.has_witness else 0
    weight = base * 4 + witness
    return {"base_bytes": base, "witness_bytes": witness, "weight": weight, "vsize": (weight + 3) // 4}


def max_inputs(shape: InputShape, outputs: list[int], limit: int) -> int:
    if tx_weight(1, shape, outputs)["weight"] > limit:
        return 0
    lo, hi = 1, 2
    while tx_weight(hi, shape, outputs)["weight"] <= limit:
        lo, hi = hi, hi * 2
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if tx_weight(mid, shape, outputs)["weight"] <= limit:
            lo = mid
        else:
            hi = mid
    return lo


def _load(name: str) -> dict:
    return json.loads((ROOT / "measurements" / name).read_text(encoding="utf-8"))


def _push_len(n: int) -> int:
    if n <= 75:
        return 1 + n
    if n <= 255:
        return 2 + n
    return 3 + n


def input_shapes(sig: int) -> dict[str, dict[str, Any]]:
    """Spends of today's exposed output types. `sig` is the ECDSA length including the sighash byte."""
    return {
        "p2pk": {"shape": InputShape(scriptsig=_push_len(sig)), "layout": f"scriptSig <sig {sig}>"},
        "bare_multisig": {"shape": InputShape(scriptsig=1 + _push_len(sig)), "layout": f"scriptSig OP_0 <sig {sig}>; 1 signature, the minimum for any m-of-n"},
        "p2tr": {"shape": InputShape(scriptsig=0, witness_items=(64,)), "layout": "key-path witness <sig 64> (BIP-341 default sighash)"},
        "p2pkh": {"shape": InputShape(scriptsig=_push_len(sig) + _push_len(33)), "layout": f"scriptSig <sig {sig}> <compressed pubkey 33>; an uncompressed key adds 32 bytes"},
        "p2wpkh": {"shape": InputShape(scriptsig=0, witness_items=(sig, 33)), "layout": f"witness <sig {sig}> <pubkey 33>"},
    }


def populations(exposure: dict) -> list[dict[str, Any]]:
    totals = exposure["totals"]
    rows = []
    for key, label in (("p2pk", "P2PK"), ("bare_multisig", "bare multisig"), ("p2tr", "P2TR (every output key)")):
        t = totals[key]
        rows.append({"type": key, "label": label, "basis": "census", "outputs": {"point": t["outputs"]}, "sats": {"point": t["sats"]}})
    sample = exposure["reuse_sample"]["per_type"]
    for key, label in (("p2pkh", "reused P2PKH"), ("p2wpkh", "reused P2WPKH")):
        s = sample[key]
        so, ss = s["scaled_outputs"], s["scaled_sats"]
        rows.append(
            {
                "type": key,
                "label": label,
                "basis": f"sample of {s['wilson95']['n']} resolved outputs, Wilson 95% (outputs) and bootstrap 95% (value)",
                "outputs": {"low": so["outputs_low"], "point": round(so["outputs_point"]), "high": so["outputs_high"]},
                "sats": {"low": ss["low"], "point": ss["point"], "high": ss["high"]},
            }
        )
    return rows


def plan(count: int, shape: InputShape, out_spk: int, per_tx: int, usable: int) -> dict[str, Any]:
    full, rem = divmod(count, per_tx)
    weight = vsize = 0
    if full:
        d = tx_weight(per_tx, shape, [out_spk])
        weight += full * d["weight"]
        vsize += full * d["vsize"]
    if rem:
        d = tx_weight(rem, shape, [out_spk])
        weight += d["weight"]
        vsize += d["vsize"]
    blocks = {}
    days = {}
    for share in BLOCK_SHARES:
        per_block = usable * share // 100
        b = -(-weight // per_block)
        blocks[str(share)] = b
        days[str(share)] = round(b * BLOCK_SECONDS / 86400, 1)
    return {
        "inputs_per_tx": per_tx,
        "transactions": full + (1 if rem else 0),
        "total_weight": weight,
        "total_vsize": vsize,
        "blocks_at_share_percent": blocks,
        "days_at_share_percent": days,
        "fee_btc_at_sat_per_vb": {str(r): round(vsize * r / SAT, 8) for r in FEE_RATES},
    }


def _pq_shapes() -> list[dict[str, Any]]:
    """First spend of the new output, per scheme."""
    liboqs = {row["algorithm"]: row for row in _load("liboqs.json")["results"]}
    rows = [
        {
            "id": "schnorr-keypath",
            "label": "Schnorr key path (reference, not post-quantum)",
            "shape": InputShape(0, (64,)),
            "layout": "witness <sig 64>",
            "status_today": "standard and valid today",
            "source": "BIP-341 signature width",
        }
    ]
    for alg, label in (("Falcon-padded-512", "Falcon-padded-512"), ("ML-DSA-44", "ML-DSA-44"), ("SLH_DSA_PURE_SHA2_128S", "SLH-DSA-SHA2-128s")):
        r = liboqs[alg]
        sig, pk = max(r["signature_bytes"]), r["length_public_key"]
        rows.append(
            {
                "id": alg,
                "label": label + " in a P2MR leaf",
                "shape": InputShape(0, (sig, pk, 1, 33)),
                "layout": f"witness <sig {sig}> <pubkey {pk}> <leaf 1> <control 33>; the 1-byte leaf is a lower bound, BIP-360 does not define a PQ opcode",
                "status_today": "needs a soft fork (no PQ opcode; items over 520 bytes are not valid in tapscript today)" if max(sig, pk) > 520 else "needs a soft fork (no PQ opcode)",
                "source": f"measurements/liboqs.json {alg}, liboqs {_load('liboqs.json').get('oqs_version')}",
            }
        )
    tx = _load("hashlock_mainnet.json")["transactions"]
    pq = tx["pqsb-p2wsh-v1-spend"]
    # 1 input with empty scriptSig, 1 P2WPKH output (22 bytes): base 82 bytes, then marker+flag and one stack.
    base = tx_weight(1, InputShape(0, ()), [22])["base_bytes"]
    stack = pq["weight"] - base * 4 - 2
    check = tx_weight(1, InputShape(0, witness_stack_bytes=stack), [22])
    if check["weight"] != pq["weight"] or check["vsize"] != pq["vsize"]:
        raise RuntimeError("PQSB P2WSH spend does not decompose as 1-in-1-out")
    rows.append(
        {
            "id": "pqsb-p2wsh",
            "label": "PQSB hash-lock in P2WSH",
            "shape": InputShape(0, witness_stack_bytes=stack),
            "layout": f"witness stack {stack} bytes ({pq['inputs'][0]['witness_items']} items), from mainnet tx {pq['txid'][:16]}…",
            "status_today": "standard and valid today",
            "source": "measurements/hashlock_mainnet.json pqsb-p2wsh-v1-spend",
        }
    )
    q = tx["qsb-spend"]
    ss = q["inputs"][1]["scriptsig_bytes"]
    rows.append(
        {
            "id": "qsb-bare",
            "label": "QSB hash-lock (bare script)",
            "shape": InputShape(ss),
            "layout": f"scriptSig {ss} bytes, from mainnet tx {q['txid'][:16]}…",
            "status_today": "valid but non-standard (spends a non-standard output; needs direct submission to a miner)",
            "source": "measurements/hashlock_mainnet.json qsb-spend input 1",
        }
    )
    return rows


def build() -> dict[str, Any]:
    limits = load_core_limits()
    _, _, coinbase_weight = minimal_witness_coinbase()
    usable = limits["MAX_BLOCK_WEIGHT"].value - coinbase_weight
    standard = limits["MAX_STANDARD_TX_WEIGHT"].value
    exposure = _load("exposure.json")
    ecdsa = _load("ecdsa_der_lengths.json")
    sig = ecdsa["all"]["max"]
    sig_low_r = ecdsa["low_r"]["max"]
    shapes = input_shapes(sig)
    shapes_low_r = input_shapes(sig_low_r)
    qsb_spk = _load("hashlock_mainnet.json")["transactions"]["qsb-funding"]["outputs"][0]["bytes"]
    pops = populations(exposure)

    move_rows = []
    for pop in pops:
        sh = shapes[pop["type"]]["shape"]
        one = tx_weight(1, sh, [P2MR_SPK])
        per_std = max_inputs(sh, [P2MR_SPK], standard)
        row = {
            **pop,
            "input_layout": shapes[pop["type"]]["layout"],
            "one_input_tx": one,
            "one_input_tx_low_r_vsize": tx_weight(1, shapes_low_r[pop["type"]]["shape"], [P2MR_SPK])["vsize"],
            "inputs_per_standard_tx": per_std,
            "average_sats_per_output": round(pop["sats"]["point"] / pop["outputs"]["point"]),
            "move_fee_sats_per_output_one_input": {str(r): one["vsize"] * r for r in FEE_RATES},
            "plans": {},
        }
        for bound, n in pop["outputs"].items():
            row["plans"][bound] = {
                "one_input_per_tx": plan(n, sh, P2MR_SPK, 1, usable),
                "standard_tx_batches": plan(n, sh, P2MR_SPK, per_std, usable),
            }
        move_rows.append(row)

    census = [r for r in move_rows if r["basis"] == "census"]
    census_outputs = sum(r["outputs"]["point"] for r in census)
    census_sats = sum(r["sats"]["point"] for r in census)

    def census_total(kind: str) -> dict[str, Any]:
        weight = sum(r["plans"]["point"][kind]["total_weight"] for r in census)
        vsize = sum(r["plans"]["point"][kind]["total_vsize"] for r in census)
        blocks = {str(s): -(-weight // (usable * s // 100)) for s in BLOCK_SHARES}
        return {
            "total_weight": weight,
            "total_vsize": vsize,
            "blocks_at_share_percent": blocks,
            "days_at_share_percent": {k: round(v * BLOCK_SECONDS / 86400, 1) for k, v in blocks.items()},
            "fee_btc_at_sat_per_vb": {str(r): round(vsize * r / SAT, 8) for r in FEE_RATES},
            "fee_percent_of_value_at_sat_per_vb": {str(r): round(100 * vsize * r / census_sats, 4) for r in FEE_RATES},
        }

    # Destination comparison for the census, one input per transaction.
    destinations = []
    for dest, spk_len, status in (
        ("P2MR (BIP-360), also P2TR or P2WSH", P2MR_SPK, "34-byte output; P2MR itself needs BIP-360 activation, P2WSH and P2TR are valid today"),
        ("bare QSB hash-lock script", qsb_spk, f"{qsb_spk}-byte output from the pinned QSB funding transaction; non-standard output, needs direct submission to a miner"),
    ):
        weight = vsize = 0
        for r in census:
            p = plan(r["outputs"]["point"], shapes[r["type"]]["shape"], spk_len, 1, usable)
            weight += p["total_weight"]
            vsize += p["total_vsize"]
        blocks = {str(s): -(-weight // (usable * s // 100)) for s in BLOCK_SHARES}
        destinations.append(
            {
                "destination": dest,
                "output_script_bytes": spk_len,
                "status": status,
                "total_weight": weight,
                "total_vsize": vsize,
                "blocks_at_share_percent": blocks,
                "days_at_share_percent": {k: round(v * BLOCK_SECONDS / 86400, 1) for k, v in blocks.items()},
                "fee_btc_at_sat_per_vb": {str(r): round(vsize * r / SAT, 8) for r in FEE_RATES},
            }
        )

    spend_rows = []
    for s in _pq_shapes():
        sh = s.pop("shape")
        one = tx_weight(1, sh, [P2MR_SPK])
        per_std = max_inputs(sh, [P2MR_SPK], standard)
        spend_rows.append(
            {
                **s,
                "one_input_tx": one,
                "inputs_per_standard_tx": per_std,
                "census_one_input_per_tx": plan(census_outputs, sh, P2MR_SPK, 1, usable),
                "census_standard_tx_batches": plan(census_outputs, sh, P2MR_SPK, per_std, usable) if per_std else None,
            }
        )

    return {
        "schema": 1,
        "snapshot": {
            "height": exposure["height_if_blockhash_matches_core_v32_1"],
            "block_time_utc": exposure.get("snapshot_block_time_utc"),
            "blockhash": exposure["header"]["base_blockhash"],
        },
        "inputs": {
            "usable_block_weight": usable,
            "coinbase_weight": coinbase_weight,
            "max_block_weight": limits["MAX_BLOCK_WEIGHT"].value,
            "max_standard_tx_weight": standard,
            "ecdsa_sig_bytes_with_sighash": sig,
            "ecdsa_sig_bytes_low_r": sig_low_r,
            "destination_spk_bytes": P2MR_SPK,
            "qsb_lock_spk_bytes": qsb_spk,
        },
        "scenarios": {
            "fee_rates_sat_per_vb": list(FEE_RATES),
            "block_share_percent": list(BLOCK_SHARES),
            "block_seconds": BLOCK_SECONDS,
            "batching": "one_input_per_tx: every output moved by its own transaction (one owner per coin). standard_tx_batches: as many inputs as fit in one standard transaction, which only an owner of many coins can do; a lower bound on space.",
            "labels": "Fee rates, block shares and batching are scenarios, not forecasts. Days use the 600 s protocol target, not a measured interval.",
        },
        "census_outputs": census_outputs,
        "census_sats": census_sats,
        "move": move_rows,
        "move_census_total": {"one_input_per_tx": census_total("one_input_per_tx"), "standard_tx_batches": census_total("standard_tx_batches")},
        "move_destinations": destinations,
        "first_spend": spend_rows,
    }


def _n(x: int | float) -> str:
    return f"{x:,}" if isinstance(x, int) else f"{x:,.1f}"


def _btc(x: float) -> str:
    return f"{x:,.2f}" if x >= 1 else f"{x:.4f}"


def render(doc: dict) -> str:
    inp, snap = doc["inputs"], doc["snapshot"]
    L = [
        "# Migration cost: block space and fees to move exposed coins",
        "",
        f"UTXO snapshot at height {snap['height']:,} ({snap['block_time_utc']}). Generated by `auditor migration-cost` from files in `measurements/`. Method and arithmetic: [`docs/migration-cost.md`](../docs/migration-cost.md).",
        "",
        "**Fee rates, block shares and batching are scenarios, not forecasts.** Days use the 600-second protocol target.",
        "",
        "## Finding",
        "",
    ]
    tot = doc["move_census_total"]["one_input_per_tx"]
    dest = {d["output_script_bytes"]: d for d in doc["move_destinations"]}
    qsb = dest[inp["qsb_lock_spk_bytes"]]
    L += [
        f"- Moving the {doc['census_outputs']:,} census-exposed outputs (P2PK, bare multisig, every P2TR output; {_btc(doc['census_sats'] / SAT)} BTC) into 34-byte outputs, one input per transaction, takes {tot['total_vsize']:,} vB: {tot['blocks_at_share_percent']['100']:,} full blocks, or {tot['days_at_share_percent']['25']:,} days at 25% of every block. At 10 sat/vB that is {_btc(tot['fee_btc_at_sat_per_vb']['10'])} BTC in fees ({tot['fee_percent_of_value_at_sat_per_vb']['10']}% of the value moved).",
        "- The move does not depend on the post-quantum scheme. Its input is the old output type, and a P2MR output is 34 bytes whatever its leaves hold. The scheme's size shows up when the new output is spent (table 3).",
        f"- P2TR dominates the count: {next(r for r in doc['move'] if r['type'] == 'p2tr')['outputs']['point']:,} of the census outputs hold {_btc(next(r for r in doc['move'] if r['type'] == 'p2tr')['sats']['point'] / SAT)} BTC. P2PK is {next(r for r in doc['move'] if r['type'] == 'p2pk')['outputs']['point']:,} outputs holding {_btc(next(r for r in doc['move'] if r['type'] == 'p2pk')['sats']['point'] / SAT)} BTC.",
        f"- Moving the same outputs into a bare QSB hash-lock script ({inp['qsb_lock_spk_bytes']:,}-byte output, measured) takes {qsb['blocks_at_share_percent']['100']:,} full blocks ({qsb['days_at_share_percent']['100']:,} days at 100%), {qsb['total_vsize'] / tot['total_vsize']:.0f}x the space, and the outputs are non-standard.",
        "",
        "## 1. Move each output type into a 34-byte output",
        "",
        f"ECDSA signatures are {inp['ecdsa_sig_bytes_with_sighash']} bytes with the sighash byte, the largest length measured in `measurements/ecdsa_der_lengths.json` ({inp['ecdsa_sig_bytes_low_r']} for a wallet that grinds low R). Sampled rows give the point estimate; low and high bounds are in the JSON.",
        "",
        "| Outputs | Basis | Count | BTC | Average per output (sats) | Input | vB per 1-in tx | Fee per output at 10 sat/vB (sats) | Blocks (100%) | Days at 25% | Fee at 10 sat/vB (BTC) | Inputs per standard tx | Blocks, batched |",
        "| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in doc["move"]:
        p1 = r["plans"]["point"]["one_input_per_tx"]
        pb = r["plans"]["point"]["standard_tx_batches"]
        basis = "census" if r["basis"] == "census" else "sample"
        L.append(
            f"| {r['label']} | {basis} | {r['outputs']['point']:,} | {_btc(r['sats']['point'] / SAT)} | {r['average_sats_per_output']:,} | {r['input_layout'].split(';')[0]} | {r['one_input_tx']['vsize']} | {r['move_fee_sats_per_output_one_input']['10']:,} | {p1['blocks_at_share_percent']['100']:,} | {p1['days_at_share_percent']['25']:,} | {_btc(p1['fee_btc_at_sat_per_vb']['10'])} | {r['inputs_per_standard_tx']:,} | {pb['blocks_at_share_percent']['100']:,} |"
        )
    L += [
        "",
        "Census total (P2PK + bare multisig + P2TR), one input per transaction:",
        "",
        "| Block share | Blocks | Days |",
        "| ---: | ---: | ---: |",
        *[f"| {s}% | {tot['blocks_at_share_percent'][s]:,} | {tot['days_at_share_percent'][s]:,} |" for s in map(str, doc["scenarios"]["block_share_percent"])],
        "",
        "| Fee rate (sat/vB) | Fees (BTC) | Share of value moved |",
        "| ---: | ---: | ---: |",
        *[f"| {r} | {_btc(tot['fee_btc_at_sat_per_vb'][r])} | {tot['fee_percent_of_value_at_sat_per_vb'][r]}% |" for r in map(str, doc["scenarios"]["fee_rates_sat_per_vb"])],
        "",
        "## 2. Destination: 34-byte output or bare hash-lock script",
        "",
        "| Destination | Output bytes | Blocks (100%) | Days at 100% | Days at 25% | Fee at 10 sat/vB (BTC) | Status |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for d in doc["move_destinations"]:
        L.append(f"| {d['destination']} | {d['output_script_bytes']:,} | {d['blocks_at_share_percent']['100']:,} | {d['days_at_share_percent']['100']:,} | {d['days_at_share_percent']['25']:,} | {_btc(d['fee_btc_at_sat_per_vb']['10'])} | {d['status']} |")
    L += [
        "",
        f"## 3. Spending the new outputs later ({doc['census_outputs']:,} census outputs, one input per transaction)",
        "",
        "| Witness | vB per 1-in tx | Inputs per standard tx | Blocks (100%) | Days at 25% | Fee at 10 sat/vB (BTC) | Status today | Source |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |",
    ]
    for s in doc["first_spend"]:
        p = s["census_one_input_per_tx"]
        L.append(f"| {s['label']} | {s['one_input_tx']['vsize']:,} | {s['inputs_per_standard_tx']:,} | {p['blocks_at_share_percent']['100']:,} | {p['days_at_share_percent']['25']:,} | {_btc(p['fee_btc_at_sat_per_vb']['10'])} | {s['status_today']} | {s['source']} |")
    L += [
        "",
        "## What this does not cover",
        "",
        "- Reused P2SH and P2WSH outputs: their scripts are unknown until spent, so the input size cannot be computed. The exposure sample counts them (`measurements/exposure.json`).",
        "- Coins whose owners do not move them. A commit-reveal or deadline rule changes who can move them, not how many bytes a move takes.",
        "- Fee-market feedback: the fee columns multiply size by a fixed rate.",
        "- Per-output value: the snapshot gives totals per type, not a distribution, so the averages above cannot say how many outputs are worth less than their move fee. Bare multisig is the one type whose average (a few thousand sats) is close to its move fee.",
        "",
    ]
    return "\n".join(L)


def write() -> dict:
    doc = build()
    OUT_JSON.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    OUT_MD.write_text(render(doc), encoding="utf-8")
    return doc


def main() -> None:
    doc = write()
    t = doc["move_census_total"]["one_input_per_tx"]
    print(f"census {doc['census_outputs']:,} outputs: {t['total_vsize']:,} vB, {t['blocks_at_share_percent']['100']:,} blocks at 100%, {t['days_at_share_percent']['25']} days at 25%")
    print(f"wrote {OUT_MD} and {OUT_JSON}")


if __name__ == "__main__":
    main()
