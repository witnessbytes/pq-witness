"""Math-lab section of the live scorecard: what of sitoshi's math tooling shows up in its tree, read as text only.

- Lean: the static half of auditor/lean_audit.py (projects, toolchain pin, theorems, sorry/axiom/native_decide).
  The containerized build is never run here, because building runs the project's code.
- Lattice security-bit claims: auditor/lattice/claims.py. Our own estimator reruns are in reports/lattice_estimates.*.
- Additional-signature candidates: which MAYO, CROSS and SQIsign mechanism names sitoshi's Python code passes as
  string literals, and whether this repository measured that exact parameter set (reports/additional_sigs.*).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from auditor import lean_audit
from auditor.lattice import claims
from auditor.util import ROOT

MECH_RE = re.compile(r"""['"](MAYO-[1-5]|SQIsign[-A-Za-z0-9_]*|cross-rsdpg?-\d+-[a-z]+)['"]""")
SKIP = {".git", "node_modules", ".lake", "__pycache__"}


def _measured() -> dict[str, dict[str, Any]]:
    p = ROOT / "reports" / "additional_sigs.json"
    if not p.is_file():
        return {}
    out = {}
    for r in json.loads(p.read_text(encoding="utf-8"))["rows"]:
        out[r["algorithm"]] = {"pk": r["pk"], "sig": r["sig"], "leaf_vsize": r["layouts"]["leaf"]["one_input_tx"]["vsize"]}
    return out


def candidate_mechanisms(repo: Path) -> list[dict[str, Any]]:
    names: dict[str, set[str]] = {}
    for p in sorted(repo.rglob("*.py")):
        rel = p.relative_to(repo)
        if any(part in SKIP for part in rel.parts):
            continue
        for m in MECH_RE.finditer(p.read_text(encoding="utf-8", errors="replace")):
            names.setdefault(m.group(1), set()).add(str(rel))
    measured = _measured()
    alias = {f"SQIsign-lvl{i}": f"SQIsign_lvl{i}" for i in (1, 3, 5)}
    rows = []
    for n in sorted(names):
        key = alias.get(n, n)
        mrow = measured.get(key)
        rows.append({
            "mechanism": n, "files": len(names[n]), "example_file": sorted(names[n])[0],
            "measured_here": bool(mrow), "measured": mrow,
            "note": None if mrow else ("not a liboqs 0.16.0 mechanism and not the SQIsign nist-v2 parameter sets measured here" if n.startswith("SQIsign") else "not measured here"),
        })
    return rows


def scan(repo: Path) -> dict[str, Any]:
    repo = repo.resolve()
    lean = lean_audit.scan(repo)
    est = claims.scan(repo, max_hits=10)
    doc = {
        "lean": {
            "lean_files": lean["lean_files"], "projects": [{"path": p["path"], "toolchain": p["toolchain"], "toolchain_pinned": p["toolchain_pinned"]} for p in lean["projects"]],
            "theorems": lean["theorem_count"], "flag_counts": {k: v for k, v in lean["flag_counts"].items() if v},
            "custom_axioms": [a["name"] for a in lean["custom_axioms"]], "lean_tree_sha256": lean["lean_tree_sha256"],
        },
        "lattice_claims": {"files_scanned": est["files_scanned"], "counts": est["counts"], "claims_found": est["claims_found"], "hits": est["hits"]},
        "candidate_mechanisms": candidate_mechanisms(repo),
    }
    return doc


def digest(doc: dict[str, Any]) -> str:
    """Digest of the findings (Lean tree, claim counts and hits, mechanism names and file counts), for the live inputs.
    The number of files scanned is left out, so an unrelated new file does not create a record."""
    d = json.loads(json.dumps(doc))
    d.get("lattice_claims", {}).pop("files_scanned", None)
    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()


def summary(doc: dict[str, Any]) -> dict[str, Any]:
    return {"lean_files": doc["lean"]["lean_files"], "lean_theorems": doc["lean"]["theorems"], "lean_flags": doc["lean"]["flag_counts"],
            "lattice_claims": doc["lattice_claims"]["claims_found"],
            "candidate_mechanisms": [m["mechanism"] for m in doc["candidate_mechanisms"]]}


def _lattice_line() -> str:
    p = ROOT / "reports" / "lattice_estimates.json"
    if not p.is_file():
        return "No lattice reruns committed."
    d = json.loads(p.read_text(encoding="utf-8"))
    parts = [f"{r['scheme']} {r['problem']} 2^{r['min_log2_rop']} (category {r['nist_stated_category']} reference 2^{r['category_log2_gates']})" for r in d["rows"]]
    return ("Our reruns (malb/lattice-estimator " + d["estimator"]["git_commit"][:7] + ", indicative): " + "; ".join(parts)
            + ". Details: `reports/lattice_estimates.md`.")


def render(doc: dict[str, Any]) -> list[str]:
    lean, lc = doc["lean"], doc["lattice_claims"]
    L = ["## Math lab", "",
         "Read as text from sitoshi's tree; nothing there is built or run by this workflow. Not counted in the hold/break/unverifiable totals above.", ""]
    if lean["lean_files"] == 0:
        L.append("- **Lean proofs:** no `.lean` files, lakefile or `lean-toolchain` at this commit. Nothing to audit. When Lean files appear, this "
                 "line lists their theorems, sorry, axiom and native_decide counts; the kernel check (`auditor lean-audit --build`, in a container "
                 "with the pinned toolchain) is then run by hand.")
    else:
        proj = ", ".join(f"`{p['path']}` ({p['toolchain'] or 'no lean-toolchain'}{'' if p['toolchain_pinned'] else ', not an exact pin'})" for p in lean["projects"]) or "no lakefile"
        flags = ", ".join(f"{k} {v}" for k, v in lean["flag_counts"].items()) or "no sorry, admit, axiom or native_decide"
        L.append(f"- **Lean proofs:** {lean['lean_files']} files, {lean['theorems']} theorems, projects: {proj}. Static findings: {flags}."
                 + (f" Custom axioms: {', '.join('`' + a + '`' for a in lean['custom_axioms'])}." if lean["custom_axioms"] else "")
                 + " Kernel check (`#print axioms`) not run by this workflow: unverifiable until `auditor lean-audit --build` is run.")
    if lc["claims_found"] == 0:
        L.append(f"- **Lattice security-bit claims:** none found ({lc['files_scanned']} text files: estimator use, core-SVP/BKZ figures, "
                 "\"N-bit security\", NIST level/category). Nothing of sitoshi's to rerun: unverifiable. " + _lattice_line())
    else:
        L.append(f"- **Lattice security-bit claims:** {lc['claims_found']} candidates (" + ", ".join(f"{k} {v}" for k, v in lc["counts"].items() if v)
                 + "); listed below for a manual estimator rerun. " + _lattice_line())
        L += [f"  - `{h['file']}:{h['line']}` ({h['kind']}): {h['text']}" for h in lc["hits"]]
    mechs = doc["candidate_mechanisms"]
    if mechs:
        L.append("- **NIST additional-signature schemes named in sitoshi code** (MAYO and SQIsign are NIST round-3 candidates, not standards):")
        for m in mechs:
            if m["measured_here"]:
                x = m["measured"]
                L.append(f"  - `{m['mechanism']}` ({m['files']} files, e.g. `{m['example_file']}`): measured here, {x['pk']} B key, {x['sig']} B signature, {x['leaf_vsize']} vB per one-input spend.")
            else:
                L.append(f"  - `{m['mechanism']}` ({m['files']} files, e.g. `{m['example_file']}`): {m['note']}.")
        L.append("  Our sizes, timings and block space for MAYO, CROSS and SQIsign: `reports/additional_sigs.md`.")
    else:
        L.append("- **NIST additional-signature schemes named in sitoshi code:** none.")
    L.append("")
    return L
