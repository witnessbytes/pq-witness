"""Header parsing, BIP-360's own byte example, and the weight model."""

import json
from pathlib import Path

from auditor.consensus.limits import load_core_limits
from auditor.consensus.tx import minimal_witness_coinbase, witness_stack_bytes
from auditor.consensus.weight import build_model
from auditor.util import ROOT


def test_parsed_limits_match_the_vendored_headers():
    limits = load_core_limits()
    assert limits["MAX_BLOCK_WEIGHT"].value == 4_000_000
    assert limits["MAX_SCRIPT_ELEMENT_SIZE"].value == 520
    assert limits["MAX_STANDARD_TX_WEIGHT"].value == 400_000
    assert limits["MAX_STANDARD_P2WSH_STACK_ITEM_SIZE"].value == 80
    assert limits["MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE"].value == 80
    assert limits["WITNESS_SCALE_FACTOR"].value == 4
    # The assertion above is the parser's output, re-read from the file so a
    # header edit cannot pass by someone also editing this test's literals
    # without the file changing. Both sides read the same pin.
    text = (ROOT / limits["MAX_SCRIPT_ELEMENT_SIZE"].file).read_text(encoding="utf-8")
    assert "MAX_SCRIPT_ELEMENT_SIZE = 520" in text


def test_bip360_depth1_example_is_135_bytes():
    leaf = bytes([0x20]) + (b"\x33" * 32) + bytes([0xAC])
    control = bytes([0xC1]) + (b"\x44" * 32)
    items = [b"\x11" * 64, leaf, control]
    assert len(witness_stack_bytes(items)) == 135


def test_witness_serialization_puts_locktime_last():
    from auditor.consensus.tx import one_in_two_out

    tx = one_in_two_out(34, [b"\x11" * 64])
    raw = tx.serialize()
    assert raw[-4:] == (0).to_bytes(4, "little")
    assert raw[4:6] == b"\x00\x01"


def test_coinbase_weight_is_the_sum_of_its_parts():
    base, witness, weight = minimal_witness_coinbase()
    # version+nin+prevout+scriptsig len+4 byte scriptsig+seq+nout
    # + p2wpkh output (8+1+22) + commitment output (8+1+38) + locktime
    expected_base = 4 + 1 + 36 + 1 + 4 + 4 + 1 + (8 + 1 + 22) + (8 + 1 + 38) + 4
    assert len(base) == expected_base == 133
    assert len(witness) == 1 + 1 + 1 + 1 + 32
    assert weight == expected_base * 4 + len(witness)


def _write_fixture(dirpath: Path) -> tuple[Path, Path, Path]:
    def samples(n, value):
        return [value] * n

    results = [
        {
            "algorithm": "ML-DSA-44",
            "runs": 3,
            "length_public_key": 1312,
            "length_secret_key": 2560,
            "length_signature_max": 2420,
            "signature_bytes": [2420, 2420, 2420],
            "keygen_ns": samples(3, 1000),
            "sign_ns": samples(3, 2000),
            "verify_ns": samples(3, 3000),
            "all_verified": True,
        }
    ]
    for alg in (
        "ML-DSA-65",
        "ML-DSA-87",
        "Falcon-512",
        "Falcon-1024",
        "Falcon-padded-512",
        "Falcon-padded-1024",
        "SLH_DSA_PURE_SHA2_128S",
        "SLH_DSA_PURE_SHA2_128F",
        "SLH_DSA_PURE_SHA2_192S",
        "SLH_DSA_PURE_SHA2_256S",
    ):
        results.append(
            {
                "algorithm": alg,
                "runs": 3,
                "length_public_key": 32,
                "length_secret_key": 64,
                "length_signature_max": 64,
                "signature_bytes": [64, 64, 64],
                "keygen_ns": samples(3, 1),
                "sign_ns": samples(3, 1),
                "verify_ns": samples(3, 1),
                "all_verified": True,
            }
        )
    liboqs = {"results": results}
    # Give Falcon and SLH distinct measured sizes so the limit logic is real.
    by_alg = {row["algorithm"]: row for row in liboqs["results"]}
    by_alg["Falcon-padded-512"]["length_public_key"] = 897
    by_alg["Falcon-padded-512"]["signature_bytes"] = [666, 666, 666]
    by_alg["Falcon-padded-512"]["length_signature_max"] = 666
    by_alg["SLH_DSA_PURE_SHA2_128S"]["signature_bytes"] = [7856, 7856, 7856]
    by_alg["SLH_DSA_PURE_SHA2_128S"]["length_signature_max"] = 7856
    schnorr = {
        "runs": 3,
        "sign_ns": [100, 100, 100],
        "verify_ns": [50, 50, 50],
        "keygen_ns": [10, 10, 10],
        "public_key_bytes": 32,
        "signature_bytes": [64, 64, 64],
    }
    stark = {"status": "not_measured", "reason": "fixture"}
    lp = dirpath / "liboqs.json"
    sp = dirpath / "schnorr.json"
    tp = dirpath / "stark.json"
    lp.write_text(json.dumps(liboqs), encoding="utf-8")
    sp.write_text(json.dumps(schnorr), encoding="utf-8")
    tp.write_text(json.dumps(stark), encoding="utf-8")
    return lp, sp, tp


def test_oversized_measured_signatures_have_zero_current_throughput(tmp_path: Path):
    model = build_model(*_write_fixture(tmp_path))
    by_id = {row["id"]: row for row in model["rows"]}
    ml = by_id["ml-dsa-44"]
    assert ml["measured"]["public_key_bytes"] == 1312
    assert ml["measured"]["signature_bytes_max"] == 2420
    assert ml["current_rules"]["txs_per_block"] == 0
    assert ml["current_rules"]["initial_stack_within_consensus_limit"] is False
    # Conditional weight is still computed, and it is labeled by living under conditional_economics.
    assert ml["conditional_economics"]["txs_per_block_if_admitted"] > 0
    assert ml["conditional_economics"]["fee_sat_at_scenario_sat_per_vb"]["10"] == ml["conditional_economics"]["tx_vsize"] * 10
    stark = by_id["stark-aggregation"]
    assert stark["proof_size_bytes"] is None
    assert stark["conditional_economics"] is None
    schnorr = by_id["bip340-schnorr-keypath"]
    assert schnorr["current_rules"]["txs_per_block"] > 0
    p2mr = by_id["bip360-p2mr-schnorr-leaf"]
    assert p2mr["input_witness_stack_bytes"] == 135
    assert p2mr["current_rules"]["txs_per_block"] > 0
