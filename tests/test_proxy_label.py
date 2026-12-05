"""The Lamport+ proxy is labeled everywhere it appears and never counts as measured."""

import json
import stat
import subprocess
from pathlib import Path

from auditor import cli
from auditor.bench import stark_run
from auditor.compare_sitoshi import write_scorecard
from auditor.proxy_label import PROXY_LABEL, PROXY_STATUS
from auditor.report import build_markdown
from auditor.util import ROOT

NOT_SLH = "NOT an SLH-DSA STARK"


def test_label_text_is_explicit():
    assert "Lamport+ hash-based proxy" in PROXY_LABEL
    assert NOT_SLH in PROXY_LABEL
    assert "proxy estimates" in PROXY_LABEL


def test_proxy_measurement_file_is_labeled_and_not_status_measured():
    stark = json.loads((ROOT / "measurements" / "stark.json").read_text(encoding="utf-8"))
    assert stark["status"] == PROXY_STATUS
    assert stark["label"] == PROXY_LABEL
    assert stark["proxy"] is True
    assert stark["is_slh_dsa_stark"] is False
    assert stark["numbers_are"] == "proxy estimates"
    assert stark["circuit"].startswith("PROXY")


def test_scorecard_markdown_labels_the_proxy_rows():
    text = build_markdown()
    assert PROXY_LABEL in text
    assert "PROXY: Lamport+, NOT an SLH-DSA STARK" in text
    assert "(proxy estimate)" in text


def _fake_winterfell(path: Path) -> Path:
    path.write_text(
        "#!/bin/sh\n"
        "echo 'Proof generated in 10 ms'\n"
        "echo 'Proof size: 1.0 KB'\n"
        "echo 'Proof bytes: 1024'\n"
        "echo 'Proof verified in 0.5 ms'\n"
        "echo 'Conjectured: 99 bits'\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def test_stark_command_output_and_record_carry_the_label(tmp_path: Path, capsys):
    binary = _fake_winterfell(tmp_path / "fake-winterfell")
    out = tmp_path / "stark.json"
    cli.main(["stark", "--bin", str(binary), "--signatures", "2", "--out", str(out)])
    printed = capsys.readouterr().out
    assert PROXY_LABEL in printed
    assert NOT_SLH in printed
    record = json.loads(out.read_text(encoding="utf-8"))
    assert record["status"] == PROXY_STATUS
    assert record["label"] == PROXY_LABEL
    assert NOT_SLH in record["circuit"]
    doc = stark_run.__doc__
    assert "Lamport+ hash-based" in doc
    assert "NOT AN SLH-DSA STARK" in " ".join(doc.upper().split())


def _fixture_sitoshi(tmp_path: Path) -> Path:
    repo = tmp_path / "sitoshi"
    (repo / "specs" / "proposals").mkdir(parents=True)
    catalog = [
        {
            "id": "stark-sig-aggregation",
            "sig_bytes": 45000,
            "verify_ms_est": 8.5,
        }
    ]
    (repo / "specs" / "proposals" / "catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
    (repo / "specs" / "drafts").mkdir()
    subprocess.check_call(["git", "init", "-q"], cwd=repo)
    subprocess.check_call(["git", "add", "."], cwd=repo)
    subprocess.check_call(
        ["git", "-c", "user.email=test@example.com", "-c", "user.name=test", "commit", "-q", "-m", "fixture"],
        cwd=repo,
    )
    return repo


def test_sitoshi_scorecard_labels_proxy_and_does_not_count_it_as_a_break(tmp_path: Path):
    repo = _fixture_sitoshi(tmp_path)
    payload = write_scorecard(repo, tmp_path / "out", allow_other_commit=True)
    text = (tmp_path / "out" / "sitoshi_scorecard.md").read_text(encoding="utf-8")
    assert PROXY_LABEL in text
    assert payload["proxy_notice"] == PROXY_LABEL
    row = next(r for r in payload["checks"] if r["proposal_id"] == "stark-sig-aggregation")
    assert PROXY_LABEL in row["our_result"]
    assert "proxy estimates" in row["our_result"]
    # A proxy figure cannot refute a statement about an SLH-DSA STARK.
    assert row["verdict"] == "unverifiable"
    assert payload["counts"]["breaks"] == 0


def test_real_slh_dsa_record_is_separate_and_not_a_proxy():
    slh = json.loads((ROOT / "measurements" / "slh_stark.json").read_text(encoding="utf-8"))
    assert slh["status"] == "measured"
    assert slh["is_proxy"] is False
    assert slh["scope"] == "partial"
    assert slh["n_measured"] == [1]
    assert slh["guest_accepted_signature"] is True
    assert slh["dev_mode_env"] in (None, "", "0")
    assert slh["proof_size_bytes"] == 2681836
    assert slh["verify_ms_median"] == sorted(slh["verify_time_ms_samples"])[len(slh["verify_time_ms_samples"]) // 2]
    host_run = (ROOT / "measurements" / "slh_stark_host_run.txt").read_text(encoding="utf-8")
    assert '"receipt_bincode_bytes": 2681836' in host_run
    assert "not a hand-written SLH-DSA AIR" in slh["scope_note"]
    text = build_markdown()
    assert "SLH-DSA verification in a STARK (partial, measured)" in text
    assert "2681836" in text
