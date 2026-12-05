import json
import subprocess
from pathlib import Path

from auditor.claims import classify_falcon, max_repeats
from auditor.compare_sitoshi import write_scorecard
from auditor.sitoshi_pin import SITOSHI_COMMIT


def test_slh_budget_repeat_count():
    assert max_repeats(32, 7856, 50) == 166
    assert max_repeats(32, 7856, 32 + 7856) == 1


def test_falcon_strip_classification_is_not_a_measured_split():
    row = {
        "signed": 64,
        "full_width_accept": 64,
        "strip_all_trailing_zeros_accept": 64,
        "partial_strip_accept": 0,
        "changed_message_accept": 0,
        "exact_length_gate_would_reject_stripped_raw_accepts": 64,
    }
    result = classify_falcon(row)
    assert result["classification"] == "encoding_malleability"
    assert "did not execute a second Falcon implementation" in result["text"]


def test_compare_refuses_a_different_commit(tmp_path: Path):
    repo = tmp_path / "sitoshi"
    repo.mkdir()
    (repo / "specs" / "proposals").mkdir(parents=True)
    (repo / "specs" / "proposals" / "catalog.json").write_text("[]", encoding="utf-8")
    (repo / "specs" / "drafts").mkdir()
    subprocess.check_call(["git", "init"], cwd=repo)
    subprocess.check_call(["git", "add", "."], cwd=repo)
    subprocess.check_call(
        ["git", "-c", "user.email=test@example.com", "-c", "user.name=test", "commit", "-m", "fixture"],
        cwd=repo,
    )
    try:
        write_scorecard(repo, tmp_path / "out")
    except SystemExit as exc:
        assert SITOSHI_COMMIT in str(exc)
    else:
        raise AssertionError("other commit was accepted")


def test_pinned_scorecard_counts_are_stable():
    pin = Path("/tmp/sitoshi-pin")
    if not pin.is_dir():
        return
    head = subprocess.check_output(["git", "-C", str(pin), "rev-parse", "HEAD"], text=True).strip()
    if head != SITOSHI_COMMIT:
        return
    payload = write_scorecard(pin, Path("/tmp/sitoshi-scorecard-test"))
    assert payload["counts"]["holds"] > 0
    assert payload["counts"]["breaks"] > 0
    assert payload["sitoshi_commit"] == SITOSHI_COMMIT
    text = Path("/tmp/sitoshi-scorecard-test/sitoshi_scorecard.md").read_text(encoding="utf-8")
    assert "166" in text
    assert "encoding" in json.dumps(payload)
