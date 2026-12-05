import itertools
from pathlib import Path

from auditor.formal.closed_form import verdict
from auditor.formal.z3model import Scenario, scenarios, solve_case
from auditor.scan_utxo import (
    build_fixture_snapshot,
    compress_amount,
    decompress_amount,
    sats_to_btc,
    scan_snapshot,
    write_varint,
    read_varint,
)


def test_varint_and_amount_roundtrip():
    for n in (0, 1, 127, 128, 255, 300, 10**9, 21 * 10**14):
        blob = write_varint(n)
        got, end = read_varint(memoryview(blob), 0)
        assert end == len(blob)
        assert got == n
    for sats in (0, 1, 10, 100_000_000, 50 * 10**8, 21_000_000 * 10**8):
        assert decompress_amount(compress_amount(sats)) == sats


def test_fixture_snapshot_classifies_exposed_types(tmp_path: Path):
    tx = "11" * 32
    records = [
        {
            "txid": tx,
            "vout": 0,
            "height": 100,
            "sats": 100_000_000,
            "special": 2,
            "payload": b"\x22" * 32,
        },
        {
            "txid": tx,
            "vout": 1,
            "height": 200,
            "coinbase": True,
            "sats": 50 * 10**8,
            "script": bytes([0x51, 0x20]) + b"\x33" * 32,
        },
        {
            "txid": tx,
            "vout": 2,
            "height": 300,
            "sats": 3,
            "script": bytes([0x51, 33, 0x02]) + b"\x44" * 32 + bytes([0x51, 0xAE]),
        },
        {
            "txid": tx,
            "vout": 3,
            "height": 400,
            "sats": 9,
            "script": bytes([0x00, 0x14]) + b"\x55" * 20,
        },
    ]
    path = tmp_path / "mini.dat"
    path.write_bytes(build_fixture_snapshot(records))
    result = scan_snapshot(path, progress_every=0)
    assert result["coins_header_matches_parsed"] is True
    assert result["base_blockhash_matches_core_v32_1"] is True
    assert result["totals"]["p2pk"]["outputs"] == 1
    assert result["totals"]["p2pk"]["sats"] == 100_000_000
    assert result["totals"]["p2tr"]["sats"] == 50 * 10**8
    assert result["totals"]["bare_multisig"]["outputs"] == 1
    assert result["totals"]["p2wpkh"]["pubkey_in_output_script"] is False
    assert result["exposed_sats"] == 100_000_000 + 50 * 10**8 + 3
    assert result["exposed_btc"] == sats_to_btc(result["exposed_sats"])
    assert result["top_exposed"]["p2tr"][0]["height"] == 200
    assert result["top_exposed"]["p2tr"][0]["coinbase"] is True
    assert result["coverage_gaps"]


def test_closed_form_matches_z3_on_the_suite_and_a_grid():
    kinds = (
        "no_ecc",
        "commit_reveal",
        "commit_reveal_unbound",
        "naked_fresh",
        "naked_exposed",
        "naked_exposed_freeze",
        "frozen_owner",
    )
    for scenario in scenarios():
        for kind in kinds:
            if kind in ("naked_exposed_freeze", "frozen_owner") and scenario.freeze_at is None:
                continue
            assert verdict(kind, scenario) == solve_case(kind, scenario)["verdict"]

    grid = []
    for t_q, b_max, k, r_max, m_max, age in itertools.product(
        (0, 30, 599, 600, 5000),
        (1, 600),
        (1, 6),
        (0, 6),
        (0, 600),
        (0, 10_000),
    ):
        grid.append(
            Scenario(
                "g",
                T_q=t_q,
                M_min=0,
                M_max=m_max,
                B_min=1,
                B_max=b_max,
                k=k,
                R_max=r_max,
                exposure_age=age,
                freeze_at=1000,
            )
        )
    for scenario in grid:
        for kind in ("commit_reveal", "commit_reveal_unbound", "naked_fresh", "naked_exposed", "no_ecc"):
            assert verdict(kind, scenario) == solve_case(kind, scenario)["verdict"], (kind, scenario)
