"""Block-weight model.

Signature and public-key lengths are read from measurement files.
Layout bytes that come from a pinned BIP (Schnorr signature width,
P2MR control-block width, the 135-byte worked example) are cited.
The one-byte PQ leaf script is an explicit lower bound, not a measurement
and not a specified opcode: BIP-360 defers post-quantum opcodes to a
future document.

Current-rule throughput is zero when an initial witness element exceeds
the stack-element limit parsed from Bitcoin Core. A second column reports
the weight those bytes would have if a consensus change admitted them.
That column is labeled conditional. It is not a claim about today's chain.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from auditor.consensus.limits import load_core_limits, target_spacing_seconds, witness_stack_limit_lines
from auditor.consensus.tx import minimal_witness_coinbase, one_in_two_out, p2mr_scriptpubkey, p2tr_scriptpubkey
from auditor.util import ROOT, median, percentile_linear

ZERO32 = b"\x22" * 32


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def summarize_alg(row: dict[str, Any]) -> dict[str, Any]:
    sigs = row["signature_bytes"]
    return {
        "algorithm": row["algorithm"],
        "runs": row["runs"],
        "public_key_bytes": row["length_public_key"],
        "signature_bytes_min": min(sigs),
        "signature_bytes_max": max(sigs),
        "signature_bytes_median": median(sigs),
        "length_signature_max": row["length_signature_max"],
        "verify_ns_median": median(row["verify_ns"]),
        "verify_ns_p95": percentile_linear(row["verify_ns"], 95),
        "sign_ns_median": median(row["sign_ns"]),
        "sign_ns_p95": percentile_linear(row["sign_ns"], 95),
        "keygen_ns_median": median(row["keygen_ns"]),
        "keygen_ns_p95": percentile_linear(row["keygen_ns"], 95),
        "all_verified": row["all_verified"],
    }


def _alg_map(measurement: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["algorithm"]: summarize_alg(row) for row in measurement["results"]}


def _item_flags(size: int, limits: dict[str, Any]) -> dict[str, Any]:
    cons = limits["MAX_SCRIPT_ELEMENT_SIZE"].value
    p2wsh = limits["MAX_STANDARD_P2WSH_STACK_ITEM_SIZE"].value
    tap = limits["MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE"].value
    return {
        "bytes": size,
        "exceeds_consensus_witness_element": size > cons,
        "exceeds_standard_p2wsh_item": size > p2wsh,
        "exceeds_standard_tapscript_item": size > tap,
        "consensus_limit": cons,
        "standard_p2wsh_limit": p2wsh,
        "standard_tapscript_limit": tap,
    }


def _economics(tx_weight: int, limits: dict[str, Any], coinbase_weight: int, fee_rates: list[int]) -> dict[str, Any]:
    max_block = limits["MAX_BLOCK_WEIGHT"].value
    max_std = limits["MAX_STANDARD_TX_WEIGHT"].value
    scale = limits["WITNESS_SCALE_FACTOR"].value
    vsize = (tx_weight + scale - 1) // scale
    usable = max_block - coinbase_weight
    fits_block = tx_weight <= usable
    txs = usable // tx_weight if fits_block and tx_weight > 0 else 0
    spacing = target_spacing_seconds()
    return {
        "tx_weight_wu": tx_weight,
        "tx_vsize": vsize,
        "fits_standard_tx_weight": tx_weight <= max_std,
        "standard_tx_weight_limit": max_std,
        "fits_block_weight": fits_block,
        "txs_per_block_if_admitted": txs,
        "fee_sat_at_scenario_sat_per_vb": {str(rate): vsize * rate for rate in fee_rates},
        "fee_rates_are": "scenario inputs, not a fee-market measurement",
        "block_interval_seconds": spacing["seconds"],
        "block_interval_source": spacing,
    }


def _stack_ok(flags: list[dict[str, Any]], key: str) -> bool:
    return all(not f[key] for f in flags)


def build_model(
    liboqs_path: Path,
    schnorr_path: Path,
    stark_path: Path,
    fee_rates: list[int] | None = None,
) -> dict[str, Any]:
    fee_rates = fee_rates or [1, 10, 100]
    limits = load_core_limits()
    witness_limit = witness_stack_limit_lines()
    liboqs = _load_json(liboqs_path)
    schnorr = _load_json(schnorr_path)
    stark = _load_json(stark_path)
    algs = _alg_map(liboqs)
    _, _, coinbase_weight = minimal_witness_coinbase()

    # BIP-341: a default Taproot signature is 64 bytes. BIP-360's worked
    # example uses that width. These are specification widths, cited, not
    # timings and not estimates.
    schnorr_sig = 64
    schnorr_pk = 32
    rows = []

    def add_row(row: dict[str, Any]) -> None:
        rows.append(row)

    # --- P2TR key-path baseline (BIP-341), signature width cited ---
    keypath_items = [b"\x11" * schnorr_sig]
    keypath = one_in_two_out(len(p2tr_scriptpubkey(ZERO32)), keypath_items)
    key_flags = [_item_flags(schnorr_sig, limits)]
    econ = _economics(keypath.weight(), limits, coinbase_weight, fee_rates)
    admitted = _stack_ok(key_flags, "exceeds_consensus_witness_element")
    add_row(
        {
            "id": "bip340-schnorr-keypath",
            "proposal": "baseline",
            "layout": "P2TR key-path: one 64-byte witness item. Width is BIP-341's default Schnorr signature, not a measurement.",
            "size_sources": ["citation:bip-341-64-byte-signature"],
            "witness_items": key_flags,
            "leaf_script_bytes": None,
            "control_block_bytes": None,
            "conditional_economics": econ,
            "current_rules": {
                "initial_stack_within_consensus_limit": admitted,
                "initial_stack_within_standard_tapscript_limit": _stack_ok(key_flags, "exceeds_standard_tapscript_item"),
                "txs_per_block": econ["txs_per_block_if_admitted"] if admitted else 0,
            },
            "verify": {
                "status": "measured",
                "source": "measurements/schnorr.json",
                "verify_ns_median": median(schnorr["verify_ns"]),
                "verify_ns_p95": percentile_linear(schnorr["verify_ns"], 95),
                "sign_ns_median": median(schnorr["sign_ns"]),
                "runs": schnorr["runs"],
                "note": "BIP-340 verify of the same 32-byte message the PQ benchmarks sign. Not a full sighash.",
            },
        }
    )

    # --- BIP-360 depth-1 Schnorr leaf, the document's own 135-byte example ---
    leaf = bytes([0x20]) + (b"\x33" * 32) + bytes([0xAC])  # PUSH32 pk OP_CHECKSIG
    if len(leaf) != 34:
        raise RuntimeError("BIP-360 example leaf must be 34 bytes")
    control = bytes([0xC1]) + (b"\x44" * 32)  # 33 bytes: control byte || one merkle node
    if len(control) != 33:
        raise RuntimeError("depth-1 P2MR control block must be 33 bytes")
    items = [b"\x11" * schnorr_sig, leaf, control]
    stack_only = witness_item_len(items)
    if stack_only != 135:
        raise RuntimeError(f"BIP-360 depth-1 example must serialize to 135 bytes, got {stack_only}")
    p2mr = one_in_two_out(len(p2mr_scriptpubkey(ZERO32)), items)
    # The signature is an initial stack element. The leaf script and control
    # block are popped before ExecuteWitnessScript's 520-byte check.
    sig_flags = [_item_flags(schnorr_sig, limits)]
    econ = _economics(p2mr.weight(), limits, coinbase_weight, fee_rates)
    admitted = _stack_ok(sig_flags, "exceeds_consensus_witness_element")
    add_row(
        {
            "id": "bip360-p2mr-schnorr-leaf",
            "proposal": "bip-360-p2mr",
            "layout": "BIP-360 depth-1 Schnorr leaf worked example (signature, 34-byte leaf, 33-byte control).",
            "size_sources": ["citation:bip-360-depth1-example", "citation:bip-341-64-byte-signature"],
            "input_witness_stack_bytes": stack_only,
            "witness_items_initial_stack": sig_flags,
            "leaf_script_bytes": {"bytes": 34, "source": "citation:bip-360-depth1-example"},
            "control_block_bytes": {"bytes": 33, "source": "citation:bip-360-control-1-plus-32m", "m": 1},
            "conditional_economics": econ,
            "current_rules": {
                "initial_stack_within_consensus_limit": admitted,
                "initial_stack_within_standard_tapscript_limit": _stack_ok(sig_flags, "exceeds_standard_tapscript_item"),
                "txs_per_block": econ["txs_per_block_if_admitted"] if admitted else 0,
                "note": "A 0xc0 tapscript leaf is executed under BIP-342. This Schnorr witness fits the 520-byte initial-stack check.",
            },
            "verify": {
                "status": "measured",
                "source": "measurements/schnorr.json",
                "verify_ns_median": median(schnorr["verify_ns"]),
                "verify_ns_p95": percentile_linear(schnorr["verify_ns"], 95),
                "runs": schnorr["runs"],
            },
        }
    )

    # PQ layouts. Public key and signature lengths are measured.
    # Leaf script is a 1-byte lower bound (no opcode is specified).
    pq_specs = [
        ("ml-dsa-44", "ML-DSA-44", "lattice-ml-dsa"),
        ("ml-dsa-65", "ML-DSA-65", "lattice-ml-dsa"),
        ("ml-dsa-87", "ML-DSA-87", "lattice-ml-dsa"),
        ("falcon-512", "Falcon-512", "lattice-fn-dsa"),
        ("falcon-1024", "Falcon-1024", "lattice-fn-dsa"),
        ("falcon-padded-512", "Falcon-padded-512", "lattice-fn-dsa"),
        ("falcon-padded-1024", "Falcon-padded-1024", "lattice-fn-dsa"),
        ("slh-dsa-sha2-128s", "SLH_DSA_PURE_SHA2_128S", "hash-slh-dsa"),
        ("slh-dsa-sha2-128f", "SLH_DSA_PURE_SHA2_128F", "hash-slh-dsa"),
        ("slh-dsa-sha2-192s", "SLH_DSA_PURE_SHA2_192S", "hash-slh-dsa"),
        ("slh-dsa-sha2-256s", "SLH_DSA_PURE_SHA2_256S", "hash-slh-dsa"),
    ]
    for sid, alg, proposal in pq_specs:
        if alg not in algs:
            add_row({"id": sid, "proposal": proposal, "status": "not_measured", "reason": f"{alg} missing from measurement file"})
            continue
        info = algs[alg]
        # Falcon signatures vary. Weight uses the measured maximum so the
        # block bound covers every signature produced in the sample.
        sig_len = int(info["signature_bytes_max"])
        pk_len = int(info["public_key_bytes"])
        leaf_b = b"\x50"  # one byte; not a claim that OP_SUCCESS80 is the opcode
        control_b = bytes([0xC1]) + (b"\x44" * 32)
        items = [b"\x11" * sig_len, b"\x22" * pk_len, leaf_b, control_b]
        tx = one_in_two_out(len(p2mr_scriptpubkey(ZERO32)), items)
        initial = [_item_flags(sig_len, limits), _item_flags(pk_len, limits)]
        econ = _economics(tx.weight(), limits, coinbase_weight, fee_rates)
        admitted = _stack_ok(initial, "exceeds_consensus_witness_element")
        add_row(
            {
                "id": sid,
                "proposal": proposal,
                "algorithm": alg,
                "status": "measured_sizes",
                "layout": (
                    "Model lower bound, not a specified script: witness items are the measured "
                    "signature and public key, then a 1-byte leaf placeholder and a depth-1 "
                    "P2MR control block (1+32 bytes, from the pinned BIP-360 text). "
                    "A real opcode and leaf would be at least this large."
                ),
                "size_sources": [f"measurement:{liboqs_path.name}#{alg}", "citation:bip-360-control-1-plus-32m", "model:1-byte-leaf-lower-bound"],
                "measured": info,
                "witness_items_initial_stack": initial,
                "leaf_script_bytes": {
                    "bytes": 1,
                    "source": "model-lower-bound",
                    "note": "BIP-360 does not specify a PQ opcode. One byte is a lower bound on a non-empty leaf, not an estimate of a real script.",
                },
                "control_block_bytes": {"bytes": 33, "source": "citation:bip-360-control-1-plus-32m", "m": 1},
                "conditional_economics": econ,
                "current_rules": {
                    "initial_stack_within_consensus_limit": admitted,
                    "initial_stack_within_standard_tapscript_limit": _stack_ok(initial, "exceeds_standard_tapscript_item"),
                    "txs_per_block": econ["txs_per_block_if_admitted"] if admitted else 0,
                    "reason_if_rejected": None
                    if admitted
                    else "At least one of the measured signature or public key exceeds MAX_SCRIPT_ELEMENT_SIZE as an initial witness element (Bitcoin Core ExecuteWitnessScript).",
                },
                "verify": {
                    "status": "measured",
                    "source": f"measurement:{liboqs_path.name}#{alg}",
                    "verify_ns_median": info["verify_ns_median"],
                    "verify_ns_p95": info["verify_ns_p95"],
                    "sign_ns_median": info["sign_ns_median"],
                    "sign_ns_p95": info["sign_ns_p95"],
                    "keygen_ns_median": info["keygen_ns_median"],
                    "runs": info["runs"],
                },
            }
        )

    # STARK aggregation: the only recorded proof is the Lamport+ proxy (not an SLH-DSA
    # STARK), so there is no weight and no fee, and its numbers are proxy estimates.
    stark_measured = stark.get("status") in ("measured", "proxy_measured") and stark.get("proof_size_bytes") is not None
    add_row(
        {
            "id": "stark-aggregation",
            "proposal": "stark-aggregation",
            "status": stark.get("status", "not_measured"),
            "proof_size_bytes": stark.get("proof_size_bytes"),
            "n_signatures": stark.get("n_signatures"),
            "circuit": stark.get("circuit"),
            "proxy": bool(stark.get("proxy")),
            "label": stark.get("label"),
            "conditional_economics": None,
            "current_rules": {
                "txs_per_block": None,
                "note": "A STARK proof (here only the Lamport+ proxy) is one proof for N signatures, not a per-input Bitcoin witness. tx/block is not derived from it.",
            },
            "verify": {
                "status": (
                    ("proxy_measured" if stark.get("proxy") else "measured")
                    if stark_measured and (stark.get("verify_time_ns") is not None or stark.get("verify_ms_median") is not None)
                    else "not_measured"
                ),
                "source": str(stark_path.name),
                "verify_ns_median": stark.get("verify_time_ns"),
                "verify_ms_median": stark.get("verify_ms_median"),
                "verify_ms_p95": stark.get("verify_ms_p95"),
                "verify_time_note": stark.get("verify_time_note"),
            },
            "reason": stark.get("reason") or stark.get("circuit"),
        }
    )

    return {
        "limits": {k: {"value": v.value, "file": v.file, "line": v.line, "text": v.text} for k, v in limits.items() if k.startswith("MAX_") or k.startswith("WITNESS") or k.startswith("TAPROOT") or k.startswith("MIN_") or k == "COINBASE_MATURITY"},
        "witness_element_check": witness_limit,
        "coinbase_weight_wu": coinbase_weight,
        "coinbase_note": "Minimum-width BIP-141 witness coinbase. See minimal_witness_coinbase().",
        "fee_rates_sat_per_vb": fee_rates,
        "rows": rows,
    }


def witness_item_len(items: list[bytes]) -> int:
    from auditor.consensus.tx import witness_stack_bytes

    return len(witness_stack_bytes(items))
