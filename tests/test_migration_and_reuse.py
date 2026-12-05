from auditor.consensus.tx import one_in_two_out, p2mr_scriptpubkey, sized_tx
from auditor.migration import load_and_build, max_inputs, tx_dimensions
from auditor.scan_reuse import base58check, bootstrap_value_share, wilson


def test_genesis_p2pkh_address():
    assert base58check(0x00, bytes.fromhex("62e907b15cbf27d5425399ebf6f0fb50ebb88f18")) == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


def test_wilson_is_inside_zero_one_and_covers_the_point():
    interval = wilson(20, 100)
    assert 0 <= interval["low"] <= 0.2 <= interval["high"] <= 1


def test_batch_weight_matches_the_one_input_serializer():
    items = [b"\x11" * 64]
    spk = p2mr_scriptpubkey(b"\x11" * 32)
    one = tx_dimensions(1, 2, items, spk)
    tx = one_in_two_out(len(spk), items)
    assert one["weight"] == tx.weight()
    assert one["vsize"] == tx.vsize()
    assert sized_tx(1, 1, items, spk)["weight"] < one["weight"]


def test_batch_weight_grows_and_respects_the_limit():
    items = [b"\x11" * 64]
    spk = p2mr_scriptpubkey(b"\x11" * 32)
    one = tx_dimensions(1, 1, items, spk)
    two = tx_dimensions(2, 1, items, spk)
    assert two["weight"] > one["weight"]
    cap = 400_000
    n = max_inputs(items, spk, cap)
    assert n >= 1
    assert tx_dimensions(n, 1, items, spk)["weight"] <= cap
    assert tx_dimensions(n + 1, 1, items, spk)["weight"] > cap


def test_migration_table_uses_the_snapshot_counts():
    table = load_and_build()
    by_id = {row["id"]: row for row in table["rows"]}
    slh = by_id["slh-dsa-sha2-128s"]["plans"]["exposed_snapshot"]["one_in"]["100"]
    schnorr = by_id["bip340-schnorr-keypath"]["plans"]["exposed_snapshot"]["one_in"]["100"]
    assert slh["blocks"] > schnorr["blocks"]
    assert slh["fees_sat"]["10"] == slh["total_vsize"] * 10
    assert by_id["slh-dsa-sha2-128s"]["current_rules_txs_per_block"] == 0
    assert by_id["bip340-schnorr-keypath"]["current_rules_txs_per_block"] > 0


def test_bootstrap_share_stays_inside_the_unit_interval():
    rows = [{"sats": 10}, {"sats": 30}, {"sats": 5}]
    marks = ["exposed", "not_exposed", "unresolved"]
    out = bootstrap_value_share(rows, marks, seed=1, reps=40)
    assert out["sample_sats"] == 40
    assert 0 <= out["p2_5"] <= out["p97_5"] <= 1
    assert out["point_share"] == 0.25
