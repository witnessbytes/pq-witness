"""Pins and the generated scorecard do not invent the quantities they quote."""

import json

from auditor.report import build_markdown
from auditor.registry import verify_registry
from auditor.util import ROOT, median


def test_registry_matches_vendored_bytes():
    assert verify_registry() == []


def test_scorecard_traces_measurements_and_refuses_stark_constants():
    text = build_markdown()
    assert "not measured" in text
    # Sitoshi's made-up STARK constants must not reappear as results.
    assert "48000" not in text
    assert "0.008" not in text
    assert "estimated" not in text.lower()
    liboqs = __import__("json").loads((ROOT / "measurements" / "liboqs.json").read_text(encoding="utf-8"))
    row = next(r for r in liboqs["results"] if r["algorithm"] == "ML-DSA-44")
    median_us = f"{median(row['verify_ns']) / 1000.0:.1f} us"
    assert median_us in text
    assert "ax_T_q" in text or "T_q=599" in text
    assert "no_ecc_pubkey" in text
    # The boundary flip is visible.
    assert "boundary_tq_599" in text
    assert "boundary_tq_600" in text
    stark = json.loads((ROOT / "measurements" / "stark.json").read_text(encoding="utf-8"))
    # The Lamport+ proof is a proxy: its status says so and it is not counted as measured.
    assert stark["status"] == "proxy_measured"
    assert stark["proof_size_bytes"] == 59529
    assert "59529" in text
    assert "Lamport" in text
    from auditor.util import median as med
    assert stark["verify_ms_median"] == med(stark["verify_time_ms_samples"])
