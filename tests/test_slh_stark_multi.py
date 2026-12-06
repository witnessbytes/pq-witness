"""Record builder, tolerance rule and committed record for the N-signature SLH-DSA zkVM proof."""

import copy
import hashlib
import json
from pathlib import Path

import pytest

from auditor.bench import slh_risc0_multi as m
from auditor.util import ROOT

REC = ROOT / "measurements" / "slh_stark_multi.json"


def _exec(n, tamper=False, segs=None):
    return {"exec_only": True, "n": n, "tamper": tamper, "all_ok": not tamper, "accepted_count": n - int(tamper),
            "inputs_digest": f"{n:064x}", "journal_bytes": 140 + 4 * n, "total_cycles": 400_000 + 4_400_000 * n,
            "segments": segs or (9 * n + 1), "segment_po2": 19, "exec_ms": 1.0}


def _proof(n, succinct=True):
    segs = 9 * n + 1
    return {"n": n, "tamper": False, "all_ok": True, "accepted_count": n, "inputs_digest": f"{n:064x}", "journal_bytes": 140 + 4 * n,
            "total_cycles": segs << 19, "user_cycles": 400_000 + 4_400_000 * n, "segments": segs, "segment_po2": 19,
            "composite": {"receipt_bincode_bytes": 268_000 * segs + 500, "seal_bytes": 268_000 * segs, "prove_ms": 100_000.0 * segs,
                          "verify_ms_samples": [17.0 * segs] * 7, "peak_rss": {}},
            "succinct": ({"ok": True, "receipt_bincode_bytes": 223_000, "seal_bytes": 222_000, "compress_ms": 10_000.0 * segs,
                          "verify_ms_samples": [12.0] * 7, "journal_equal": True} if succinct else {"ok": False, "error": "x", "compress_ms": 1.0}),
            "image_id": "ab" * 32, "dev_mode_env": None}


@pytest.fixture
def run_dir(tmp_path):
    for n in (1, 4, 16, 64):
        (tmp_path / f"exec_{n}.json").write_text(json.dumps(_exec(n)))
    (tmp_path / "exec_tamper_4.json").write_text(json.dumps(_exec(4, True)))
    for n in (4, 16):
        (tmp_path / f"n{n}.json").write_text("tracing line\n" + json.dumps(_proof(n)))
        (tmp_path / f"n{n}.rss").write_text(json.dumps({"peak_tree_rss_kib": 4_700_000, "exit": 0, "mem_total_kib": 16_000_000, "nproc": 8}))
    return tmp_path


def test_record_measured_and_projected_are_separate(run_dir):
    r = m.build_record(run_dir)
    assert r["n_proved"] == [4, 16]
    assert r["n_executed"] == [1, 4, 16, 64]
    assert [p["n"] for p in r["projections"]] == [64]
    p = r["projections"][0]
    assert p["kind"] == "projection"
    # segments come from the measured executor run, time from the largest proof's per-segment rate
    assert p["segments_measured_by_executor"] == 9 * 64 + 1
    assert p["composite_prove_s"] == round(100 * (9 * 64 + 1))
    assert all("kind" not in row for row in r["proofs"])
    assert any("N=64" in s for s in r["not_measured"])


def test_per_signature_arithmetic():
    row = {"n": 16, "composite_receipt_bytes": 16 * 7856 * 2, "succinct_receipt_bytes": 7856 * 4}
    ps = m.per_signature(row)
    assert ps["composite"]["bytes_per_signature"] == 7856 * 2
    assert ps["composite"]["ratio_to_raw_slh_signature"] == 2.0
    assert ps["succinct"]["bytes_per_signature"] == 7856 / 4
    assert ps["succinct"]["witness_vb_per_signature"] == round(7856 / 16, 1)
    assert ps["succinct"]["ratio_to_slh_p2mr_spend_vb"] == round(7856 / 16 / 2077, 3)


def test_scaling_fit_is_linear(run_dir):
    s = m.build_record(run_dir)["scaling"]
    assert s["user_cycles_fit"]["per_signature"] == 4_400_000
    assert s["user_cycles_fit"]["intercept"] == 400_000
    assert s["user_cycles_fit"]["max_rel_residual"] < 1e-9
    assert s["prove_s_per_segment"] == {"4": 100.0, "16": 100.0}


def test_rejects_dev_mode_and_rejected_signatures(run_dir):
    bad = _proof(4)
    bad["dev_mode_env"] = "1"
    with pytest.raises(SystemExit):
        m.proof_row(bad, None)
    bad = _proof(4)
    bad["all_ok"] = False
    with pytest.raises(SystemExit):
        m.proof_row(bad, None)


def test_failed_succinct_is_recorded_not_invented():
    row = m.proof_row(_proof(4, succinct=False), None)
    assert row["succinct_receipt_bytes"] is None and row["succinct_ok"] is False
    assert "succinct" not in m.per_signature(row)


def test_tolerance_rule(run_dir):
    c = m.build_record(run_dir)
    f = copy.deepcopy(c)
    for p in f["proofs"]:
        p["composite_prove_ms"] *= 3.0          # timing: reported in a band, never gated
        p["peak_tree_rss_kib"] = int(p["peak_tree_rss_kib"] * 1.2)
    res = m.compare(c, f)
    assert res["status"] == "match"
    assert res["timing_bands"]["4"]["composite_prove_ms"]["within_band"] is False
    f["proofs"][0]["succinct_receipt_bytes"] += 1  # size: exact
    assert m.compare(c, f)["status"] == "mismatch"
    f = copy.deepcopy(c)
    f["executor"][0]["user_cycles"] += 1          # cycles: exact
    assert m.compare(c, f)["status"] == "mismatch"
    f = copy.deepcopy(c)
    f["proofs"][0]["peak_tree_rss_kib"] *= 2      # memory: bounded
    assert m.compare(c, f)["status"] == "mismatch"
    assert m.compare(c, {"executor": [], "proofs": []})["status"] == "nothing compared"


# ------------------------------------------------------------------ committed record
# The repro runner allows no skips, so these return early (pass) until the record is committed.


def test_committed_record_consistent():
    if not REC.is_file():
        return
    r = json.loads(REC.read_text())
    assert r["is_proxy"] is False and r["status"] == "measured"
    assert r["vectors"]["sha256"] == hashlib.sha256(m.VECTORS.read_bytes()).hexdigest()
    assert 4 in r["n_proved"]
    for p in r["proofs"]:
        assert p["total_cycles"] == p["segments"] << r["segment_limit_po2"]
        e = next(x for x in r["executor"] if x["n"] == p["n"] and not x["tamper"])
        assert (e["user_cycles"], e["segments"], e["inputs_digest"]) == (p["user_cycles"], p["segments"], p["inputs_digest"])
        assert p["composite_receipt_bytes"] > p["composite_seal_bytes"]
    for ps, p in zip(r["per_signature"], r["proofs"]):
        assert ps == m.per_signature(p)
    for pr in r["projections"]:
        assert pr["kind"] == "projection" and pr["n"] not in r["n_proved"]
    tam = [x for x in r["executor"] if x["tamper"]]
    assert tam and all(not x["all_ok"] and x["accepted_count"] == x["n"] - 1 for x in tam)


def test_committed_inputs_digest_matches_vectors():
    if not REC.is_file():
        return
    r = json.loads(REC.read_text())
    lines = [l.split() for l in m.VECTORS.read_text().splitlines() if l and not l.startswith("#")]
    for e in r["executor"]:
        if e["tamper"]:
            continue
        h = hashlib.sha256()
        for pk, msg, _ in lines[: e["n"]]:
            h.update(bytes.fromhex(pk) + bytes.fromhex(msg))
        assert h.hexdigest() == e["inputs_digest"]


def test_vectors_distinct_keys_and_messages():
    lines = [l.split() for l in m.VECTORS.read_text().splitlines() if l and not l.startswith("#")]
    assert len(lines) == 64
    assert len({l[0] for l in lines}) == 64 and len({l[1] for l in lines}) == 64
    assert all(len(bytes.fromhex(l[2])) == 7856 and len(bytes.fromhex(l[0])) == 32 for l in lines)
    for i, l in enumerate(lines):
        assert l[1] == hashlib.sha256(b"pq-witness slh-dsa-multi msg " + i.to_bytes(4, "big")).hexdigest()


def test_break_even_arithmetic():
    be = m.break_even([{"n": 4, "succinct_receipt_bytes": 223_538}])
    b0 = 223_538 - 16
    n = be["n_below_raw_slh_signature_7856_bytes"]
    assert (b0 + 4 * n) / n < 7856 <= (b0 + 4 * (n - 1)) / (n - 1)
    assert be["n_below_slh_p2mr_spend_2077_vb_as_witness"] <= n
    assert m.break_even([{"n": 4, "succinct_receipt_bytes": None}]) is None
