"""MAYO, CROSS, SQIsign block-space report: rebuilt exactly from the committed measurement, and consistent with migration_cost."""

import json

from auditor import additional_cost
from auditor.util import ROOT


def _rows():
    return {r["algorithm"]: r for r in additional_cost.build()["rows"]}


def test_report_is_reproducible_from_committed_measurement():
    committed = json.loads((ROOT / "reports" / "additional_sigs.json").read_text())
    assert additional_cost.build() == committed
    assert (ROOT / "reports" / "additional_sigs.md").read_text() == additional_cost.render(committed)


def test_candidates_are_labelled_not_standards():
    rows = _rows()
    for name, r in rows.items():
        if r["family"] in ("MAYO", "CROSS", "SQIsign"):
            assert "not a standard" in r["nist_status"], name
        if r["family"] in ("MAYO", "SQIsign"):
            assert "round 3 (NIST IR 8610)" in r["nist_status"], name
        if r["family"] == "CROSS":
            assert r["nist_status"].startswith("eliminated by NIST after round 2"), name
    assert "not a standard" not in rows["ML-DSA-44"]["nist_status"]
    label = json.loads((ROOT / "measurements" / "additional_sigs.json").read_text())["label"]
    assert "None of these is a NIST standard" in label and "CROSS was eliminated" in label


def test_sitoshi_sqisign_set_sizes_reproduce():
    """sitoshi's code names SQIsign-p324-3; its fixture reports an 83 B key and a 200 B signature."""
    r = _rows()["SQIsign-p324-3"]
    assert (r["pk"], r["sig"], r["nist_level"]) == (83, 200, 1)
    assert "unreleased" in r["source"]


def test_sizes_match_specs():
    rows = _rows()
    expect = {"MAYO-1": (1420, 454), "MAYO-2": (4912, 186), "MAYO-3": (2986, 681), "MAYO-5": (5554, 964),
              "cross-rsdp-128-small": (77, 12432), "cross-rsdpg-128-small": (54, 8960),
              "ML-DSA-44": (1312, 2420), "Falcon-padded-512": (897, 666),
              "SQIsign_lvl1": (65, 148), "SQIsign_lvl3": (97, 224), "SQIsign_lvl5": (129, 292),
              "SQIsign-p324-3": (83, 200), "SQIsign-p500-27": (129, 306), "SQIsign-p664-17": (169, 406)}
    for name, (pk, sig) in expect.items():
        assert (rows[name]["pk"], rows[name]["sig"]) == (pk, sig), name


def test_reference_rows_agree_with_migration_cost():
    rows = _rows()
    assert rows["ML-DSA-44"]["layouts"]["leaf"]["census_respend_one_input_per_tx"]["days_at_share_percent"]["25"] == 1635.6
    assert rows["Falcon-padded-512"]["layouts"]["leaf"]["census_respend_one_input_per_tx"]["days_at_share_percent"]["25"] == 781.4


def test_no_candidate_fits_p2wsh_today():
    for name, r in _rows().items():
        p = r["layouts"]["p2wsh"]
        assert p["fits_today"] is False, name
        assert any("80 B stack-item limit" in x for x in p["problems"]), name


def test_sqisign_is_smallest_on_chain_but_slowest_to_sign():
    rows = _rows()
    sq = rows["SQIsign_lvl1"]
    assert sq["layouts"]["leaf"]["one_input_tx"]["vsize"] == 158
    assert rows["SQIsign-p324-3"]["layouts"]["leaf"]["one_input_tx"]["vsize"] == 175
    assert all(sq["layouts"]["leaf"]["one_input_tx"]["vsize"] <= r["layouts"]["leaf"]["one_input_tx"]["vsize"] for r in rows.values())
    assert sq["sign_ms"] > 100 * rows["MAYO-1"]["sign_ms"]


def test_sqisign_tamper_check_rejected_every_flip():
    m = json.loads((ROOT / "measurements" / "additional_sigs.json").read_text())
    for r in m["sqisign"]["results"]:
        assert r["tampered_signatures_rejected"] == r["tampered_signatures_tried"] > 0
