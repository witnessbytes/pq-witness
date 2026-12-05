import json

import pytest

from auditor.consensus.tx import sized_tx
from auditor.migration_cost import (
    BLOCK_SHARES,
    FEE_RATES,
    OUT_JSON,
    OUT_MD,
    InputShape,
    build,
    input_shapes,
    max_inputs,
    plan,
    render,
    tx_weight,
)

P2MR = 34


def test_known_transaction_sizes():
    shapes = input_shapes(72)
    # 1-in-1-out P2TR key path is the familiar 111 vB.
    assert tx_weight(1, shapes["p2tr"]["shape"], [P2MR])["vsize"] == 111
    # A P2PKH input with a 72-byte signature and a compressed key is 148 bytes.
    p2pkh = tx_weight(1, shapes["p2pkh"]["shape"], [P2MR])
    assert p2pkh["base_bytes"] == 4 + 1 + 148 + 1 + (8 + 1 + 34) + 4
    assert p2pkh["witness_bytes"] == 0 and p2pkh["vsize"] == 201
    # P2WPKH: 94 base bytes, witness = marker/flag + 1 + (1+72) + (1+33).
    w = tx_weight(1, shapes["p2wpkh"]["shape"], [P2MR])
    assert w["weight"] == 94 * 4 + 2 + 1 + 73 + 34 == 486
    # P2PK: scriptSig is one 72-byte push.
    assert tx_weight(1, shapes["p2pk"]["shape"], [P2MR])["vsize"] == 4 + 1 + (36 + 1 + 73 + 4) + 1 + 43 + 4


@pytest.mark.parametrize("n", [1, 7, 300])
@pytest.mark.parametrize("items", [(64,), (72, 33), (666, 897, 1, 33), (7856, 32, 1, 33)])
def test_agrees_with_the_consensus_serializer(n, items):
    ours = tx_weight(n, InputShape(0, items), [P2MR])
    ref = sized_tx(n, 1, [b"\x00" * k for k in items], b"\x00" * P2MR)
    assert ours["weight"] == ref["weight"] and ours["vsize"] == ref["vsize"]


def test_max_inputs_is_the_boundary():
    for shape in (InputShape(0, (64,)), InputShape(73), InputShape(0, (7856, 32, 1, 33))):
        n = max_inputs(shape, [P2MR], 400_000)
        assert tx_weight(n, shape, [P2MR])["weight"] <= 400_000 < tx_weight(n + 1, shape, [P2MR])["weight"]


def test_plan_arithmetic():
    shape = InputShape(0, (64,))
    usable = 3_999_000
    p = plan(1000, shape, P2MR, 1, usable)
    assert p["transactions"] == 1000 and p["total_vsize"] == 111_000
    for s in BLOCK_SHARES:
        per_block = usable * s // 100
        assert p["blocks_at_share_percent"][str(s)] == -(-p["total_weight"] // per_block)
    for r in FEE_RATES:
        assert p["fee_btc_at_sat_per_vb"][str(r)] == round(111_000 * r / 1e8, 8)
    b = plan(1000, shape, P2MR, 300, usable)
    assert b["transactions"] == 4 and b["total_vsize"] < p["total_vsize"]


def test_move_cost_does_not_depend_on_the_pq_scheme_and_totals_add_up():
    doc = build()
    census = [r for r in doc["move"] if r["basis"] == "census"]
    total = doc["move_census_total"]["one_input_per_tx"]
    assert total["total_weight"] == sum(r["plans"]["point"]["one_input_per_tx"]["total_weight"] for r in census)
    assert doc["census_outputs"] == sum(r["outputs"]["point"] for r in census)
    p2mr = next(d for d in doc["move_destinations"] if d["output_script_bytes"] == 34)
    assert p2mr["total_weight"] == total["total_weight"]
    qsb = next(d for d in doc["move_destinations"] if d["output_script_bytes"] != 34)
    assert qsb["total_weight"] > 50 * p2mr["total_weight"]
    # First spend: PQ witnesses are larger than the Schnorr reference, in the measured order.
    v = {s["id"]: s["one_input_tx"]["vsize"] for s in doc["first_spend"]}
    assert v["schnorr-keypath"] < v["Falcon-padded-512"] < v["ML-DSA-44"] < v["SLH_DSA_PURE_SHA2_128S"]
    # Sampled rows carry their bounds.
    for r in doc["move"]:
        if r["basis"] != "census":
            assert r["outputs"]["low"] <= r["outputs"]["point"] <= r["outputs"]["high"]
            assert set(r["plans"]) == {"low", "point", "high"}


def test_committed_report_matches_a_fresh_build():
    doc = build()
    assert json.loads(OUT_JSON.read_text(encoding="utf-8")) == json.loads(json.dumps(doc))
    assert OUT_MD.read_text(encoding="utf-8") == render(json.loads(json.dumps(doc)))


def test_ecdsa_lengths_are_deterministic_and_bounded():
    from auditor.bench.ecdsa_len import OUT, run

    a, b = run(400), run(400)
    assert a["all"] == b["all"] and a["low_r"] == b["low_r"]
    assert a["high_s_signatures"] == 0
    assert a["all"]["max"] <= 73 and a["low_r"]["max"] <= 72
    committed = json.loads(OUT.read_text(encoding="utf-8"))
    assert committed["n"] == 20_000 and committed["all"]["max"] == 72 and committed["low_r"]["max"] == 71
