"""Lattice-estimator reruns: report rebuilt exactly from the committed measurement; NIST comparison; claim scanner."""

import json
from pathlib import Path

from auditor.lattice import claims, report, run
from auditor.util import ROOT


def test_report_reproducible_from_measurement():
    committed = json.loads((ROOT / "reports" / "lattice_estimates.json").read_text())
    assert report.build(sitoshi=committed["sitoshi"]) == committed
    assert (ROOT / "reports" / "lattice_estimates.md").read_text() == report.render(committed)


def test_pins():
    m = json.loads(report.MEAS.read_text())
    assert m["estimator"]["git_commit"] == run.ESTIMATOR_COMMIT == "67e4e7d7f658b572128c22698a0fb6226e1e8358"
    assert m["sage"]["digest"] == run.SAGE_DIGEST and m["sage"]["version"] == "10.10"
    reg = {e["id"]: e for e in json.loads((ROOT / "sources" / "registry.json").read_text())["sources"]}
    assert reg["lattice-estimator"]["git_commit"] == run.ESTIMATOR_COMMIT
    assert reg["sagemath-10.10-image"]["image_digest"] == run.SAGE_DIGEST


def test_measured_values_and_indicative_verdicts():
    rows = {(r["scheme"], r["problem"]): r for r in report.build(sitoshi=None)["rows"]}
    assert rows[("ML-DSA-44", "key recovery (MLWE)")]["min_log2_rop"] == 148.0
    assert rows[("ML-DSA-44", "forgery, strong unforgeability (MSIS)")]["min_log2_rop"] == 149.3
    assert rows[("Falcon-512", "forgery (SIS)")]["min_log2_rop"] == 146.3
    assert rows[("Falcon-512", "key recovery (NTRU)")]["min_log2_rop"] == 160.6
    for r in rows.values():
        assert r["margin_log2"] >= 0 and "indicative" in r["indicative_verdict"]
    assert all(r["category_log2_gates"] == {"ML-DSA-44": 146, "Falcon-512": 143}[r["scheme"]] for r in rows.values())


def test_last_json_line():
    assert run.last_json_line('progress...\n{"a": 1}\n') == {"a": 1}


def test_claim_scanner(tmp_path: Path):
    (tmp_path / "a.md").write_text("We claim 128-bit security, core-SVP 120, and NIST level 1.\n")
    (tmp_path / "b.py").write_text("from estimator import LWE\nLWE.estimate(params)\n")
    (tmp_path / "c.md").write_text("No PQ security estimate is made.\n")
    s = claims.scan(tmp_path)
    assert s["counts"] == {"estimator use": 2, "core-SVP / BKZ figure": 1, "N-bit security": 1, "NIST level/category": 1}
    assert not any(h["file"] == "c.md" for h in s["hits"])
