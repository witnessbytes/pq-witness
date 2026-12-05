"""Lean proof audit: static scan of the fixture project and parsing of `#print axioms` output."""

from pathlib import Path

from auditor import lean_audit as la
from auditor.util import ROOT

FIX = ROOT / "tests" / "fixtures" / "lean_fixture"


def _scan():
    return la.scan(FIX)


def test_project_and_toolchain():
    s = _scan()
    assert s["lean_files"] == 2
    assert s["projects"] == [{"path": ".", "toolchain": "leanprover/lean4:v4.36.0", "toolchain_pinned": True, "lakefile": "lakefile.toml", "packages": []}]


def test_flags_ignore_comments_and_strings():
    c = _scan()["flag_counts"]
    assert c["sorry"] == 1  # the comment and the string mentions do not count
    assert c["native_decide"] == 1
    assert c["admit"] == 0 and c["#exit"] == 0 and c["unsafe"] == 0


def test_theorems_with_qualified_names_and_statements():
    s = _scan()
    thms = {t["name"]: t for f in s["files"] for t in f["theorems"]}
    assert set(thms) == {"Fixture.add_comm'", "Fixture.em'", "Fixture.block_weight_bound", "Fixture.uses_axiom", "Fixture.by_native", "Fixture.Deep.nested"}
    assert thms["Fixture.block_weight_bound"]["statement"] == "(n : Nat) (h : n ≤ 4000000) : n ≤ 4000001"
    assert thms["Fixture.block_weight_bound"]["static_flags_in_body"] == ["sorry"]
    assert thms["Fixture.by_native"]["static_flags_in_body"] == ["native_decide"]
    assert thms["Fixture.add_comm'"]["module"] == "Fixture.Basic"
    assert [c["file"] for c in thms["Fixture.block_weight_bound"]["claims"]] == ["CLAIMS.md"]
    assert thms["Fixture.em'"]["claims"] == []


def test_custom_axiom_found():
    ax = _scan()["custom_axioms"]
    assert [a["name"] for a in ax] == ["Fixture.pq_check_cost"]
    assert ax[0]["statement"] == ": ∀ n : Nat, n * 50 ≤ n * 3256"


def test_strip_handles_nested_block_comments_and_char_literals():
    src = "/- outer /- inner sorry -/ still comment sorry -/ theorem t : 'a' = 'a' := rfl -- sorry\n"
    out = la.strip_comments_and_strings(src)
    assert "sorry" not in out and "theorem t" in out and len(out) == len(src)


def test_parse_print_axioms():
    text = (
        "'Fixture.add_comm'' does not depend on any axioms\n"
        "'Fixture.em'' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
        "'Fixture.block_weight_bound' depends on axioms: [sorryAx]\n"
        "'Fixture.by_native' depends on axioms: [propext,\n Lean.ofReduceBool]\n"
        "PqwAxioms.lean:3:0: warning: declaration uses 'sorry'\n"
    )
    p = la.parse_print_axioms(text)
    assert p["Fixture.add_comm'"] == []
    assert p["Fixture.em'"] == ["propext", "Classical.choice", "Quot.sound"]
    assert p["Fixture.by_native"] == ["propext", "Lean.ofReduceBool"]
    assert la.classify(p["Fixture.em'"], True) == "kernel-checked, standard axioms only"
    assert la.classify(p["Fixture.block_weight_bound"], True) == "incomplete: depends on sorryAx"
    assert la.classify(p["Fixture.by_native"], True) == "trusts compiled code (native_decide)"
    assert la.classify(["Fixture.pq_check_cost"], True) == "relies on custom axiom(s): Fixture.pq_check_cost"
    assert la.classify(None, False) == "not built"
    # Lean 4.36: native_decide shows up as an auxiliary axiom, not Lean.ofReduceBool
    assert la.classify(["Fixture.by_native._native.native_decide.ax_1_1"], True) == "trusts compiled code (native_decide)"


def test_committed_fixture_build_record():
    """measurements/lean_fixture_audit.json: the fixture built with Lean v4.36.0 in the container."""
    import json

    doc = json.loads((ROOT / "measurements" / "lean_fixture_audit.json").read_text())
    b = doc["builds"][0]
    assert b["built"] and b["build_exit"] == 0 and b["toolchain"] == "leanprover/lean4:v4.36.0"
    assert b["lean_version"].startswith("Lean (version 4.36.0")
    res = {t["name"]: t["result"] for f in doc["scan"]["files"] for t in f["theorems"]}
    assert res == {
        "Fixture.add_comm'": "kernel-checked, standard axioms only",
        "Fixture.em'": "kernel-checked, standard axioms only",
        "Fixture.block_weight_bound": "incomplete: depends on sorryAx",
        "Fixture.uses_axiom": "relies on custom axiom(s): Fixture.pq_check_cost",
        "Fixture.by_native": "trusts compiled code (native_decide)",
        "Fixture.Deep.nested": "kernel-checked, standard axioms only",
    }
    assert la.parse_print_axioms(b["axioms_output"]) == b["axioms"]


def test_toolchain_pin_regex():
    assert la.TOOLCHAIN_RE.match("leanprover/lean4:v4.36.0")
    assert la.TOOLCHAIN_RE.match("leanprover/lean4:nightly-2026-11-30")
    for bad in ("stable", "leanprover/lean4:stable", "leanprover/lean4:v4.36.0; rm -rf /", "leanprover/lean4:v4"):
        assert not la.TOOLCHAIN_RE.match(bad)


def test_empty_repo_reports_nothing(tmp_path: Path):
    (tmp_path / "README.md").write_text("no proofs here\n")
    doc = la.audit(tmp_path)
    assert doc["summary"]["lean_files"] == 0 and doc["summary"]["theorems"] == 0
    assert "No Lean files" in la.render(doc, "empty")
