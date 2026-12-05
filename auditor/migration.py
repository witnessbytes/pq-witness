"""Block-space and fee cost of moving outputs under each measured witness.

Assumption, stated on every row: each input carries that scheme's measured
spend witness, and each transaction creates one 34-byte P2MR output
(OP_2 PUSH32, BIP-360). This is not the cost of a legacy ECDSA scriptSig.
The 1-byte leaf and 33-byte control block are the same lower-bound layout
as the block-weight model. Schnorr uses one 64-byte witness item, the
width BIP-341 specifies and this host's library produced.

Batching:
- one input, one output
- as many inputs as fit in a standard transaction (MAX_STANDARD_TX_WEIGHT)
- as many inputs as fit in the usable block weight

Block days use the protocol target spacing of 600 seconds from the vendored
chainparams, not a measured interval.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from auditor.consensus.limits import load_core_limits
from auditor.consensus.tx import minimal_witness_coinbase, p2mr_scriptpubkey, sized_tx
from auditor.consensus.weight import build_model
from auditor.util import ROOT

FEE_RATES = (5, 10, 50)
FILL_PERCENT = (100, 50, 25)
SCHEMES = ("bip340-schnorr-keypath", "falcon-padded-512", "ml-dsa-44", "slh-dsa-sha2-128s")


def tx_dimensions(n_in: int, n_out: int, witness_items: list[bytes], spk: bytes) -> dict[str, int]:
    return sized_tx(n_in, n_out, witness_items, spk)


def max_inputs(witness_items: list[bytes], spk: bytes, weight_limit: int) -> int:
    """Largest n such that an n-in-1-out tx has weight <= weight_limit."""
    if tx_dimensions(1, 1, witness_items, spk)["weight"] > weight_limit:
        return 0
    lo, hi = 1, 2
    while tx_dimensions(hi, 1, witness_items, spk)["weight"] <= weight_limit:
        lo = hi
        hi *= 2
        if hi > 10_000_000:
            break
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if tx_dimensions(mid, 1, witness_items, spk)["weight"] <= weight_limit:
            lo = mid
        else:
            hi = mid
    return lo


def _items_for_row(row: dict[str, Any]) -> list[bytes]:
    if row["id"] == "bip340-schnorr-keypath":
        return [b"\x11" * 64]
    measured = row["measured"]
    sig = int(measured["signature_bytes_max"])
    pk = int(measured["public_key_bytes"])
    return [b"\x11" * sig, b"\x22" * pk, b"\x50", bytes([0xC1]) + (b"\x44" * 32)]


def _move(count: int, items: list[bytes], spk: bytes, per_tx_inputs: int, usable: int, fill_percent: int, rates: tuple[int, ...]) -> dict[str, Any]:
    if count < 0:
        raise ValueError("negative count")
    if per_tx_inputs < 1:
        return {"feasible": False, "reason": "one input does not fit in the weight budget"}
    n_full, rem = divmod(count, per_tx_inputs)
    txs = []
    if n_full:
        txs.append((n_full, per_tx_inputs))
    if rem:
        txs.append((1, rem))
    total_weight = 0
    total_vsize = 0
    for n_tx, n_in in txs:
        dim = tx_dimensions(n_in, 1, items, spk)
        total_weight += n_tx * dim["weight"]
        total_vsize += n_tx * dim["vsize"]
    available = (usable * fill_percent) // 100
    if available < 1:
        blocks = None
    else:
        blocks = (total_weight + available - 1) // available if total_weight else 0
    days = None if blocks is None else (blocks * 600) / 86400
    one = tx_dimensions(1, 1, items, spk)
    full = tx_dimensions(per_tx_inputs, 1, items, spk)
    return {
        "feasible": True,
        "outputs_to_move": count,
        "inputs_per_tx": per_tx_inputs,
        "full_txs": n_full,
        "remainder_inputs": rem,
        "one_input_weight": one["weight"],
        "one_input_vsize": one["vsize"],
        "full_tx_weight": full["weight"],
        "full_tx_vsize": full["vsize"],
        "total_weight": total_weight,
        "total_vsize": total_vsize,
        "fill_percent": fill_percent,
        "weight_per_block": available,
        "blocks": blocks,
        "days_at_600s_target": days,
        "fees_sat": {str(rate): total_vsize * rate for rate in rates},
    }


def build_migration(exposure: dict[str, Any], model: dict[str, Any], rates: tuple[int, ...] = FEE_RATES) -> dict[str, Any]:
    limits = load_core_limits()
    _, _, coinbase_weight = minimal_witness_coinbase()
    usable = limits["MAX_BLOCK_WEIGHT"].value - coinbase_weight
    standard = limits["MAX_STANDARD_TX_WEIGHT"].value
    spk = p2mr_scriptpubkey(b"\x11" * 32)
    spk_len = len(spk)
    by_id = {row["id"]: row for row in model["rows"]}
    populations = {
        "exposed_snapshot": {
            "outputs": exposure.get("exposed_outputs"),
            "note": "Census of P2PK + bare-multisig-with-pubkey-pushes + every P2TR output. Reused hashed outputs are not included.",
        },
        "all_utxos": {
            "outputs": exposure.get("coins_parsed"),
            "note": "Every output in the snapshot, including hashed outputs whose keys are not known to be exposed.",
        },
    }
    rows = []
    for sid in SCHEMES:
        row = by_id[sid]
        items = _items_for_row(row)
        per_standard = max_inputs(items, spk, standard)
        per_block = max_inputs(items, spk, usable)
        batches = {
            "one_in": 1,
            "standard_tx": per_standard,
            "full_block": per_block,
        }
        plans = {}
        for pop_name, pop in populations.items():
            count = pop["outputs"]
            if count is None:
                plans[pop_name] = None
                continue
            plans[pop_name] = {
                batch_name: {
                    str(fill): _move(int(count), items, spk, n_in, usable, fill, rates)
                    for fill in FILL_PERCENT
                }
                for batch_name, n_in in batches.items()
            }
        current = (row.get("current_rules") or {}).get("txs_per_block")
        rows.append(
            {
                "id": sid,
                "inputs_per_standard_tx": per_standard,
                "inputs_per_block": per_block,
                "current_rules_txs_per_block": current,
                "plans": plans,
            }
        )
    return {
        "assumptions": {
            "output_script_bytes": spk_len,
            "output_script": "P2MR OP_2 PUSH32, BIP-360",
            "outputs_per_tx": 1,
            "usable_block_weight": usable,
            "coinbase_weight": coinbase_weight,
            "standard_tx_weight": standard,
            "block_interval_seconds": 600,
            "block_interval_note": "Protocol target nPowTargetSpacing = 10 * 60 from vendored chainparams.cpp. Not a measured block time.",
            "fee_rates_sat_per_vb": list(rates),
            "fee_note": "Scenario rates, not a fee-market measurement. Fee satoshis = sum of transaction vsizes times the rate.",
            "witness_note": "PQ witnesses use measured signature and public-key lengths, a 1-byte leaf lower bound, and a 33-byte depth-1 control block. Schnorr uses one 64-byte item.",
            "consensus_note": "Rows whose current_rules_txs_per_block is 0 are not admitted by the vendored 520-byte initial-stack check. Their block counts are the capacity after a consensus change that accepts those witness items. Schnorr key-path spends are counted under current rules.",
        },
        "populations": populations,
        "rows": rows,
    }


def load_and_build(exposure_path: Path | None = None) -> dict[str, Any]:
    exposure_path = exposure_path or (ROOT / "measurements" / "exposure.json")
    exposure = json.loads(exposure_path.read_text(encoding="utf-8"))
    model = build_model(
        ROOT / "measurements" / "liboqs.json",
        ROOT / "measurements" / "schnorr.json",
        ROOT / "measurements" / "stark.json",
    )
    return build_migration(exposure, model)
