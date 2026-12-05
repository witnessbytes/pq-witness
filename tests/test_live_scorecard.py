import json
import subprocess
from pathlib import Path

import pytest

from auditor.live_scorecard import ExtractionError, read_catalog, run

ENTRY = {
    "id": "ml-dsa-44",
    "name": "ML-DSA-44",
    "pubkey_bytes": 1312,
    "sig_bytes": 2420,
    "verify_ms_est": 0.05,
    "soft_fork": True,
    "status": "UNDER_REVIEW",
    "verdict_summary": "fixture",
}


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def _commit(repo: Path, msg: str) -> str:
    subprocess.check_call(["git", "-C", str(repo), "add", "-A"])
    subprocess.check_call(["git", "-C", str(repo), "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", msg])
    return _git(repo, "rev-parse", "HEAD")


def _write_catalog(repo: Path, catalog) -> None:
    p = repo / "specs" / "proposals" / "catalog.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(catalog), encoding="utf-8")


@pytest.fixture()
def sitoshi(tmp_path: Path) -> Path:
    repo = tmp_path / "sitoshi"
    repo.mkdir()
    subprocess.check_call(["git", "init", "-q", str(repo)])
    (repo / "specs" / "drafts").mkdir(parents=True)
    (repo / "specs" / "drafts" / "SIT-BIP-0001.typ").write_text("draft", encoding="utf-8")
    _write_catalog(repo, [ENTRY, {"id": "other-entry", "name": "x"}])
    _commit(repo, "Turn #1 (Fixture): start")
    return repo


def _files(out: Path) -> dict:
    return {str(p.relative_to(out)): p.read_bytes() for p in sorted(out.rglob("*")) if p.is_file()}


def test_first_record_then_unchanged(sitoshi: Path, tmp_path: Path):
    out = tmp_path / "live"
    assert run(sitoshi, out, now="2026-12-05T00:00:00Z") == 0
    series = json.loads((out / "series.json").read_text())
    rec = series["records"][0]
    assert rec["sitoshi_commit"] == _git(sitoshi, "rev-parse", "HEAD")
    assert rec["sitoshi_turn"] == "Turn #1"
    assert rec["counts"]["holds"] >= 1
    assert rec["unchecked_catalog_ids"] == ["other-entry"]
    assert json.loads((out / "status.json").read_text())["state"] == "ok"
    before = _files(out)
    # Same commit again: nothing written.
    assert run(sitoshi, out, now="2026-12-05T06:00:00Z") == 0
    assert _files(out) == before
    # A new upstream commit that touches no input: still nothing written.
    (sitoshi / "README.md").write_text("unrelated", encoding="utf-8")
    _commit(sitoshi, "Turn #2 (Fixture): unrelated")
    assert run(sitoshi, out, now="2026-12-05T12:00:00Z") == 0
    assert _files(out) == before


def test_changed_field_flips_a_verdict_and_says_why(sitoshi: Path, tmp_path: Path):
    out = tmp_path / "live"
    run(sitoshi, out, now="2026-12-05T00:00:00Z")
    changed = dict(ENTRY, sig_bytes=2421)
    _write_catalog(sitoshi, [changed, {"id": "other-entry", "name": "x"}])
    sha = _commit(sitoshi, "Turn #3 (Fixture): new size")
    assert run(sitoshi, out, now="2026-12-05T06:00:00Z") == 0
    latest = json.loads((out / "latest.json").read_text())
    assert latest["record"]["sitoshi_commit"] == sha
    flips = [c for c in latest["changes"]["verdict_changes"] if c["verdict_before"] != c["verdict_after"]]
    assert any(c["check"] == "ml-dsa-44 | public key and signature length" and c["verdict_after"] == "breaks" and c["catalog_text_changed"] for c in flips)
    assert {"id": "ml-dsa-44", "field": "sig_bytes", "before": 2420, "after": 2421} in latest["changes"]["catalog_field_changes"]
    assert latest["record"]["previous_commit_in_history"] is True
    assert len(json.loads((out / "series.json").read_text())["records"]) == 2
    assert len(list((out / "history").glob("*.md"))) == 2
    assert "2420 → 2421" in (out / "latest.md").read_text() or "2420 \u2192 2421" in (out / "latest.md").read_text()


@pytest.mark.parametrize(
    "catalog,code",
    [
        ({"proposals": [ENTRY]}, "catalog_shape"),
        ([{"name": "no id"}], "catalog_shape"),
        ([{"id": "renamed-scheme"}], "catalog_no_known_ids"),
        ([dict(ENTRY, sig_bytes="2420 B")], "catalog_field_type"),
        ([ENTRY, ENTRY], "catalog_duplicate_ids"),
    ],
)
def test_format_change_fails_loudly_and_keeps_last_good(sitoshi: Path, tmp_path: Path, catalog, code):
    out = tmp_path / "live"
    run(sitoshi, out, now="2026-12-05T00:00:00Z")
    good_latest = (out / "latest.json").read_bytes()
    good_series = (out / "series.json").read_bytes()
    _write_catalog(sitoshi, catalog)
    sha = _commit(sitoshi, "Turn #4 (Fixture): new format")
    assert run(sitoshi, out, now="2026-12-05T06:00:00Z") == 2
    status = json.loads((out / "status.json").read_text())
    assert status["state"] == "error" and status["code"] == code and status["sitoshi_commit"] == sha
    assert status["last_good"]["counts"] == json.loads(good_latest)["record"]["counts"]
    assert json.loads((out / "badge.json").read_text())["color"] == "red"
    assert (out / "latest.json").read_bytes() == good_latest
    assert (out / "series.json").read_bytes() == good_series
    # The same failure on a later run does not rewrite anything.
    snapshot = _files(out)
    (sitoshi / "README.md").write_text("later", encoding="utf-8")
    _commit(sitoshi, "Turn #5 (Fixture): later")
    assert run(sitoshi, out, now="2026-12-05T12:00:00Z") == 2
    assert _files(out) == snapshot


def test_missing_catalog_is_an_error(tmp_path: Path):
    repo = tmp_path / "empty"
    repo.mkdir()
    with pytest.raises(ExtractionError) as err:
        read_catalog(repo)
    assert err.value.code == "catalog_missing"


def test_recovery_after_error_and_history_rewrite(sitoshi: Path, tmp_path: Path):
    out = tmp_path / "live"
    run(sitoshi, out, now="2026-12-05T00:00:00Z")
    first = _git(sitoshi, "rev-parse", "HEAD")
    _write_catalog(sitoshi, {"bad": True})
    _commit(sitoshi, "Turn #6 (Fixture): bad")
    assert run(sitoshi, out, now="2026-12-05T06:00:00Z") == 2
    # Rewrite history: a new root commit with a valid catalog, unrelated to the recorded one.
    subprocess.check_call(["git", "-C", str(sitoshi), "checkout", "-q", "--orphan", "rewritten"])
    _write_catalog(sitoshi, [dict(ENTRY, status="ADOPTED"), {"id": "other-entry", "name": "x"}])
    sha = _commit(sitoshi, "Turn #7 (Fixture): rewritten root")
    assert run(sitoshi, out, now="2026-12-05T12:00:00Z") == 0
    status = json.loads((out / "status.json").read_text())
    assert status["state"] == "ok" and status["sitoshi_commit"] == sha
    latest = json.loads((out / "latest.json").read_text())
    assert latest["record"]["previous_commit_in_history"] is False
    assert {"id": "ml-dsa-44", "field": "status", "before": "UNDER_REVIEW", "after": "ADOPTED"} in latest["changes"]["catalog_field_changes"]
    assert first != sha


def test_same_sitoshi_commit_with_new_checks_here_is_a_new_record(sitoshi: Path, tmp_path: Path, monkeypatch):
    import auditor.live_scorecard as ls

    ours = tmp_path / "ours"
    (ours / "auditor").mkdir(parents=True)
    (ours / "auditor" / "check.py").write_text("v1", encoding="utf-8")
    monkeypatch.setattr(ls, "ROOT", ours)
    monkeypatch.setattr(ls, "OUR_FILES", ("auditor/check.py",))
    out = tmp_path / "live"
    assert run(sitoshi, out, now="2026-12-05T00:00:00Z") == 0
    assert run(sitoshi, out, now="2026-12-05T01:00:00Z") == 0
    assert len(json.loads((out / "series.json").read_text())["records"]) == 1
    (ours / "auditor" / "check.py").write_text("v2", encoding="utf-8")
    assert run(sitoshi, out, now="2026-12-05T02:00:00Z") == 0
    series = json.loads((out / "series.json").read_text())
    assert len(series["records"]) == 2
    assert series["records"][1]["change_summary"]["inputs_changed"] == 1
    latest = (out / "latest.md").read_text()
    assert "only this repository changed" in latest and "pq-witness `auditor/check.py`: changed" in latest


def test_new_catalog_ids_are_checked():
    from auditor.live_scorecard import CHECKED_IDS

    for pid in ("sit-bip-0103-distinct-schnorr-shared-mldsa", "sit-bip-0303-floored-reference-debit", "sit-bip-0401-exposed-key-rate-limit",
                "sit-bip-0412-witness-backed-reserve-ladder", "sit-bip-0413-position-free-ots-sighash", "sit-bip-0501-scalar-public-seed-recovery",
                "sit-bip-0304-falcon-evaluation-committed-key"):
        assert pid in CHECKED_IDS


def test_math_lab_section_appears_and_tracks_lean_files(sitoshi: Path, tmp_path: Path):
    out = tmp_path / "live"
    assert run(sitoshi, out, now="2026-12-05T00:00:00Z") == 0
    md = (out / "latest.md").read_text()
    assert "## Math lab" in md and "no `.lean` files" in md
    rec = json.loads((out / "series.json").read_text())["records"][-1]
    assert rec["math_lab"]["lean_files"] == 0 and rec["math_lab"]["lattice_claims"] == 0
    # sitoshi adds a Lean project with a sorry and a security-bit claim: a new record, and the section reports both.
    (sitoshi / "proofs").mkdir()
    (sitoshi / "proofs" / "lakefile.toml").write_text('name = "p"\n[[lean_lib]]\nname = "P"\n')
    (sitoshi / "proofs" / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n")
    (sitoshi / "proofs" / "P.lean").write_text("theorem weight_ok (n : Nat) : n ≤ n + 1 := by sorry\naxiom cheap : True\n")
    (sitoshi / "NOTES.md").write_text("`weight_ok` proves blocks fit. This gives 128-bit security.\n")
    (sitoshi / "x.py").write_text("ALG = 'SQIsign-p324-3'\n")
    _commit(sitoshi, "Turn #2 (Fixture): Lean")
    assert run(sitoshi, out, now="2026-12-05T01:00:00Z") == 0
    rec = json.loads((out / "series.json").read_text())["records"][-1]
    assert rec["math_lab"] == {"lean_files": 1, "lean_theorems": 1, "lean_flags": {"sorry": 1}, "lattice_claims": 1, "candidate_mechanisms": ["SQIsign-p324-3"]}
    md = (out / "latest.md").read_text()
    assert "1 files, 1 theorems" in md and "sorry 1" in md and "`cheap`" in md and "128-bit security" in md
    hist = sorted((out / "history").glob("*.md"))[-1].read_text()
    assert "math lab scan" in hist


def test_math_lab_never_runs_sitoshi_code(sitoshi: Path, tmp_path: Path):
    """A lakefile that would write a file if executed is only read."""
    (sitoshi / "lakefile.lean").write_text('import Lake\nopen Lake DSL\n#eval IO.FS.writeFile "/tmp/pqw-pwned" "x"\npackage p\n')
    (sitoshi / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n")
    _commit(sitoshi, "Turn #2 (Fixture): lakefile")
    marker = Path("/tmp/pqw-pwned")
    marker.unlink(missing_ok=True)
    assert run(sitoshi, tmp_path / "live", now="2026-12-05T00:00:00Z") == 0
    assert not marker.exists()



def test_readme_live_coverage_is_not_a_stale_copy():
    """The README live-scorecard row must point at reports/live/latest.md and must not embed counts that can go stale."""
    import re
    from auditor.util import ROOT

    rows = [l for l in (ROOT / "README.md").read_text().splitlines() if "sitoshi catalog at its latest" in l]
    assert len(rows) == 1
    row = rows[0]
    assert "reports/live/latest.md" in row
    assert "cannot go stale" in row
    # No copied totals or "N of N" coverage that would drift when the live record moves.
    assert re.search(r"\d+ of \d+", row) is None
    assert re.search(r"\d+ hold, \d+ break, \d+ unverifiable", row) is None
