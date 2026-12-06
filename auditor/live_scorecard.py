"""Living scorecard: sitoshi's latest catalog against this repository's measurements.

Each run reads a clone of legendarymath/sitoshi at whatever commit is checked
out, rebuilds the checks with `auditor.compare_sitoshi.build_checks`, and
appends one record to `reports/live/series.json` when an input to those checks
changed. Inputs are sitoshi's catalog, the files the checks read from the
sitoshi tree, and this repository's measurement files. A sitoshi commit that
changes none of them adds nothing, so frequent upstream commits do not create
commits here.

Every record names the exact sitoshi commit SHA. sitoshi has rewritten its
history before; a record whose predecessor commit is no longer in the fetched
history is marked `previous_commit_in_history: false` and is still compared
by content, not by ancestry.

If the catalog cannot be read in the shape the checks expect, the run writes
`status.json` with state "error" and a reason, leaves `latest.*` and the series
at the last good result, and exits with code 2.

Exit codes: 0 recorded or unchanged, 2 extraction failed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from auditor import bip360_sitoshi, math_lab
from auditor.compare_sitoshi import build_checks
from auditor.sitoshi_pin import SITOSHI_URL
from auditor.sitoshi_sr1 import SITOSHI_SR1_FILES
from auditor.util import ROOT

LIVE_DIR = ROOT / "reports" / "live"
SCHEMA = 1

# Catalog ids that build_checks reads. A catalog with none of them means the
# format changed under us, not that every proposal was withdrawn.
CHECKED_IDS = (
    "bip-360-p2qrh",
    "commit-reveal-migration",
    "fn-dsa-512",
    "hybrid-ecdsa-pqc",
    "ml-dsa-44",
    "sit-bip-0002-committed-key-pq-tapleaf",
    "sit-bip-0002-tx-key-references",
    "sit-bip-0002-typed-pq-operands",
    "sit-bip-0101-salted-mldsa-sweep",
    "sit-bip-0102-tree-opened-mldsa-sweep",
    "sit-bip-0301-first-use-ml-dsa-key",
    "sit-bip-0302-pq-block-work-meter",
    "slh-dsa-128s",
    "stark-sig-aggregation",
    "xmss-stateful-hash",
    "sit-bip-0103-distinct-schnorr-shared-mldsa",
    "sit-bip-0303-floored-reference-debit",
    "sit-bip-0401-exposed-key-rate-limit",
    "sit-bip-0412-witness-backed-reserve-ladder",
    "sit-bip-0413-position-free-ots-sighash",
    "sit-bip-0501-scalar-public-seed-recovery",
    "sit-bip-0304-falcon-evaluation-committed-key",
)
NUMERIC_IDS = ("slh-dsa-128s", "ml-dsa-44", "fn-dsa-512")
NUMERIC_FIELDS = ("pubkey_bytes", "sig_bytes", "verify_ms_est")
TRACKED_FIELDS = ("pubkey_bytes", "sig_bytes", "verify_ms_est", "soft_fork", "status", "standard_status")

CATALOG = Path("specs/proposals/catalog.json")
SITOSHI_FILES = (
    CATALOG,
    Path("implementation/formal/migration_race_z3.py"),
    Path("benchmarks/block_weight_baseline.json"),
    # Read as text by auditor/sitoshi_new.py (never imported or executed).
    Path("specs/drafts/sit_bip_0002_r68_static_charge.py"),
    Path("specs/drafts/sit_bip_0413_r3_truc_bound_hashtype.py"),
    Path("specs/drafts/sit_bip_0501_r3_charged_reference_records.py"),
    # Read as text by auditor/sitoshi_sr1.py (never imported or executed).
    *SITOSHI_SR1_FILES,
)
OUR_FILES = (
    "measurements/liboqs.json",
    "measurements/regtest.json",
    "measurements/exposure.json",
    "measurements/validation_budget.json",
    "measurements/falcon_length.json",
    "measurements/stark.json",
    "measurements/slh_stark.json",
    "report/z3-results.json",
    "measurements/sitoshi_regtest.json",
    "measurements/ecdsa_der_lengths.json",
    "measurements/sqisign_restore.json",
    "measurements/reserve_fee.json",
    "measurements/reserve_roster.json",
    "measurements/falcon_fe1.json",
    "measurements/honest_baseline.json",
    "measurements/sr1_floors.json",
    "measurements/falcon_rounding.json",
    "auditor/sitoshi_sr1.py",
    "sources/upstream/bitcoin-core/v32.1/policy.h",
    "sources/upstream/bitcoin-core/v32.1/truc_policy.h",
    "sources/upstream/liboqs/0.16.0/sig.h",
    # The checks themselves: a change in wording or logic is a new record too.
    "auditor/compare_sitoshi.py",
    "auditor/sitoshi_new.py",
    "auditor/proxy_label.py",
    # Math lab section: the scanners and the reports it quotes.
    "auditor/math_lab.py",
    "auditor/lean_audit.py",
    "auditor/lattice/claims.py",
    "reports/additional_sigs.json",
    "reports/lattice_estimates.json",
    # BIP-360 conformance section: the extractor, the vendored spec and the measurements it quotes.
    "auditor/bip360.py",
    "auditor/bip360_sitoshi.py",
    "reports/bip360.json",
    "measurements/bip360_regtest.json",
)
MATH_LAB_INPUT = "math lab scan (Lean files, lattice claims, candidate mechanism names)"
_MATH_LAB_CACHE: dict[str, dict] = {}


def math_lab_scan(repo: Path) -> dict:
    """Text-only scan of sitoshi's tree for the Math lab section; never raises (an error is reported in the section)."""
    key = f"{repo.resolve()}@{_git(repo, 'rev-parse', 'HEAD')}"
    if key not in _MATH_LAB_CACHE:
        try:
            _MATH_LAB_CACHE[key] = math_lab.scan(repo)
        except Exception as exc:  # noqa: BLE001 - the main scorecard must not depend on this section
            _MATH_LAB_CACHE[key] = {"error": f"{type(exc).__name__}: {exc}"}
    return _MATH_LAB_CACHE[key]


BIP360_INPUT = "BIP-360 conformance scan (catalog, carrier, R6.14, receive policy, classifier, leaf drafts)"
_BIP360_CACHE: dict[str, dict] = {}


def bip360_scan(repo: Path) -> dict:
    """Text-only BIP-360 conformance scan of sitoshi's tree; never raises (an error is reported in the section)."""
    key = f"{repo.resolve()}@{_git(repo, 'rev-parse', 'HEAD')}"
    if key not in _BIP360_CACHE:
        try:
            _BIP360_CACHE[key] = bip360_sitoshi.scan(repo)
        except Exception as exc:  # noqa: BLE001 - the main scorecard must not depend on this section
            _BIP360_CACHE[key] = {"error": f"{type(exc).__name__}: {exc}"}
    return _BIP360_CACHE[key]


class ExtractionError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc(iso: str) -> str:
    return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_catalog(repo: Path) -> list[dict]:
    path = repo / CATALOG
    if not path.is_file():
        raise ExtractionError("catalog_missing", f"{CATALOG} is not in the sitoshi tree")
    try:
        catalog = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExtractionError("catalog_not_json", f"{CATALOG} is not valid JSON: {exc}") from exc
    if not isinstance(catalog, list) or not catalog:
        raise ExtractionError("catalog_shape", f"{CATALOG} is not a non-empty JSON array (got {type(catalog).__name__})")
    ids = []
    for i, row in enumerate(catalog):
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]:
            raise ExtractionError("catalog_shape", f"{CATALOG} entry {i} is not an object with a string id")
        ids.append(row["id"])
    dupes = sorted({x for x in ids if ids.count(x) > 1})
    if dupes:
        raise ExtractionError("catalog_duplicate_ids", f"{CATALOG} repeats ids {dupes}")
    present = set(ids) & set(CHECKED_IDS)
    if not present:
        raise ExtractionError("catalog_no_known_ids", f"none of the {len(CHECKED_IDS)} proposal ids the checks read is in {CATALOG}; the id scheme probably changed")
    by_id = {row["id"]: row for row in catalog}
    for pid in NUMERIC_IDS:
        entry = by_id.get(pid)
        if entry is None:
            continue
        for field in NUMERIC_FIELDS:
            value = entry.get(field)
            try:
                if isinstance(value, bool) or value is None:
                    raise ValueError
                float(value)
                if field != "verify_ms_est" and int(value) != float(value):
                    raise ValueError
            except (TypeError, ValueError):
                raise ExtractionError("catalog_field_type", f"{CATALOG} {pid}.{field} = {value!r} is not a number") from None
    return catalog


def input_digests(repo: Path) -> dict:
    sitoshi = {}
    for rel in SITOSHI_FILES:
        p = repo / rel
        sitoshi[str(rel)] = _sha256(p.read_bytes()) if p.is_file() else None
    drafts = sorted(p.name for p in (repo / "specs" / "drafts").glob("*") if p.is_file()) if (repo / "specs" / "drafts").is_dir() else []
    sitoshi["specs/drafts/ (file names)"] = _sha256("\n".join(drafts).encode())
    sitoshi[MATH_LAB_INPUT] = math_lab.digest(math_lab_scan(repo))
    sitoshi[BIP360_INPUT] = bip360_sitoshi.digest(bip360_scan(repo))
    ours = {}
    for rel in OUR_FILES:
        p = ROOT / rel
        ours[rel] = _sha256(p.read_bytes()) if p.is_file() else None
    combined = _sha256(json.dumps({"sitoshi": sitoshi, "ours": ours}, sort_keys=True).encode())
    return {"sitoshi_inputs": sitoshi, "our_inputs": ours, "combined": combined}


def _key(row: dict) -> str:
    return f"{row['proposal_id']} | {row['check']}"


def _catalog_fields(catalog: list[dict]) -> dict:
    return {row["id"]: {f: row.get(f) for f in TRACKED_FIELDS} for row in catalog}


def changed_inputs(prev_digests: dict | None, digests: dict | None) -> list[dict]:
    """Which recorded inputs differ from the previous record, labelled by side (sitoshi or pq-witness)."""
    if not prev_digests or not digests:
        return []
    out = []
    for side, key in (("sitoshi", "sitoshi_inputs"), ("pq-witness", "our_inputs")):
        a, b = prev_digests.get(key) or {}, digests.get(key) or {}
        for name in sorted(set(a) | set(b)):
            if a.get(name) != b.get(name):
                state = "newly tracked" if name not in a else "no longer tracked" if name not in b else "removed" if b.get(name) is None else "added" if a.get(name) is None else "changed"
                out.append({"side": side, "file": name, "state": state})
    return out


def diff(prev: dict | None, checks: list[dict], catalog: list[dict], digests: dict | None = None) -> dict:
    """Which verdicts changed between the last good result and this one, the text behind each, and which inputs moved."""
    now = {_key(r): r for r in checks}
    cat_now = _catalog_fields(catalog)
    if prev is None:
        return {"first_record": True, "inputs_changed": [], "verdict_changes": [], "checks_added": sorted(now), "checks_removed": [], "catalog_ids_added": sorted(cat_now), "catalog_ids_removed": [], "catalog_field_changes": []}
    before = {_key(r): r for r in prev.get("checks") or []}
    cat_before = prev.get("catalog_fields") or {}
    changes = []
    for k in sorted(set(now) & set(before)):
        a, b = before[k], now[k]
        if a["verdict"] != b["verdict"] or a["their_statement"] != b["their_statement"] or a["our_result"] != b["our_result"]:
            changes.append(
                {
                    "check": k,
                    "verdict_before": a["verdict"],
                    "verdict_after": b["verdict"],
                    "catalog_text_changed": a["their_statement"] != b["their_statement"],
                    "our_result_changed": a["our_result"] != b["our_result"],
                    "catalog_before": a["their_statement"],
                    "catalog_after": b["their_statement"],
                    "ours_before": a["our_result"],
                    "ours_after": b["our_result"],
                }
            )
    field_changes = []
    for pid in sorted(set(cat_now) & set(cat_before)):
        for f in TRACKED_FIELDS:
            if cat_before[pid].get(f) != cat_now[pid].get(f):
                field_changes.append({"id": pid, "field": f, "before": cat_before[pid].get(f), "after": cat_now[pid].get(f)})
    return {
        "first_record": False,
        "inputs_changed": changed_inputs(prev.get("digests"), digests),
        "verdict_changes": changes,
        "checks_added": sorted(set(now) - set(before)),
        "checks_removed": sorted(set(before) - set(now)),
        "catalog_ids_added": sorted(set(cat_now) - set(cat_before)),
        "catalog_ids_removed": sorted(set(cat_before) - set(cat_now)),
        "catalog_field_changes": field_changes,
    }


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _write_json(path: Path, doc) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _counts_text(c: dict) -> str:
    return f"{c['holds']} hold, {c['breaks']} break, {c['unverifiable']} unverifiable"


def _badge(state: str, counts: dict | None, sha: str | None) -> dict:
    if state == "ok" and counts:
        return {"schemaVersion": 1, "label": "sitoshi live", "message": f"{counts['holds']} hold · {counts['breaks']} break · {counts['unverifiable']} unverifiable", "color": "blue"}
    return {"schemaVersion": 1, "label": "sitoshi live", "message": f"extraction failed at {sha[:7] if sha else '?'}", "color": "red"}


def _render_changes(d: dict) -> list[str]:
    out: list[str] = []
    if d.get("first_record"):
        out.append("First record in this series. Nothing to compare against.")
        return out
    moved = d.get("inputs_changed") or []
    if moved:
        theirs = [m for m in moved if m["side"] == "sitoshi"]
        ours = [m for m in moved if m["side"] == "pq-witness"]
        cause = "sitoshi's tree and this repository both changed" if theirs and ours else "only sitoshi's tree changed" if theirs else "only this repository changed (checks or measurements); sitoshi's tracked files did not"
        out.append(f"Why this record exists: {cause}.")
        for m in moved:
            out.append(f"- {m['side']} `{m['file']}`: {m['state']}")
        out.append("")
    if not any(d[k] for k in ("verdict_changes", "checks_added", "checks_removed", "catalog_ids_added", "catalog_ids_removed", "catalog_field_changes")):
        out.append("No check, verdict or tracked catalog field changed. A recorded input changed in a way the checks do not read.")
        return out
    for c in d["verdict_changes"]:
        head = f"- `{c['check']}`: {c['verdict_before']} → {c['verdict_after']}" if c["verdict_before"] != c["verdict_after"] else f"- `{c['check']}`: still {c['verdict_after']}, text changed"
        out.append(head)
        if c["catalog_text_changed"]:
            out.append(f"  - catalog before: {c['catalog_before']}")
            out.append(f"  - catalog after: {c['catalog_after']}")
        if c["our_result_changed"]:
            out.append(f"  - this repository before: {c['ours_before']}")
            out.append(f"  - this repository after: {c['ours_after']}")
    for k in d["checks_added"]:
        out.append(f"- check added: `{k}`")
    for k in d["checks_removed"]:
        out.append(f"- check removed: `{k}`")
    for pid in d["catalog_ids_added"]:
        out.append(f"- catalog entry added: `{pid}`")
    for pid in d["catalog_ids_removed"]:
        out.append(f"- catalog entry removed: `{pid}`")
    for f in d["catalog_field_changes"]:
        out.append(f"- catalog `{f['id']}.{f['field']}`: {f['before']!r} → {f['after']!r}")
    return out


def render_math_lab(lab: dict | None) -> list[str]:
    if not lab:
        return []
    if "error" in lab:
        return ["## Math lab", "", f"The text scan failed: {lab['error']}. The checks above are unaffected.", ""]
    return math_lab.render(lab)


def render_bip360(doc: dict | None) -> list[str]:
    if not doc:
        return []
    if "error" in doc:
        return ["## BIP-360 conformance", "", f"The text scan failed: {doc['error']}. The checks above are unaffected.", ""]
    return bip360_sitoshi.render(doc)


def render_latest(rec: dict, checks: list[dict], d: dict, unchecked: list[str], lab: dict | None = None, b360: dict | None = None) -> str:
    L = [
        "# Live sitoshi scorecard",
        "",
        f"sitoshi commit [`{rec['sitoshi_commit'][:12]}`]({SITOSHI_URL}/tree/{rec['sitoshi_commit']}) ({rec['sitoshi_commit_time_utc']}"
        + (f", {rec['sitoshi_turn']}" if rec.get("sitoshi_turn") else "")
        + f"). Recorded {rec['recorded_at_utc']} by `.github/workflows/live-scorecard.yml`.",
        "",
        f"**{_counts_text(rec['counts'])}** ({rec['checks_total']} checks over {rec['catalog_entries'] - len(unchecked)} of {rec['catalog_entries']} catalog entries).",
        "",
        "A check holds when the catalog statement and a measurement in this repository agree, breaks when they disagree, and is unverifiable when this repository did not measure that statement. The checks and their wording are the ones in `auditor/compare_sitoshi.py`; this page reruns them on sitoshi's latest `main`. Our measurements do not change between runs unless this repository commits new ones.",
        "",
        "## What changed since the previous record",
        "",
        *_render_changes(d),
        "",
        "## Checks",
        "",
        "| Proposal | Check | Verdict |",
        "| --- | --- | --- |",
        *[f"| `{r['proposal_id']}` | {r['check']} | {r['verdict']} |" for r in checks],
        "",
        "## Catalog entries without a check here",
        "",
        "These entries are in sitoshi's catalog but no check in this repository reads them yet. They are not counted as hold, break or unverifiable.",
        "",
        *([f"- `{pid}`" for pid in unchecked] or ["None."]),
        "",
        *render_math_lab(lab),
        *render_bip360(b360),
        "## Details",
        "",
    ]
    for r in checks:
        L += [f"### `{r['proposal_id']}` — {r['check']}", "", f"Catalog: {r['their_statement']}", "", f"This repository: {r['our_result']}", "", f"Verdict: {r['verdict']}.", ""]
    L += ["## Files", "", "- `series.json`: one record per change, with counts, the sitoshi SHA and input digests.", "- `history/`: what changed at each record.", "- `status.json`: whether the last run could read the catalog.", ""]
    return "\n".join(L)


def run(repo: Path, out_dir: Path = LIVE_DIR, now: str | None = None, commit_message_file: Path | None = None) -> int:
    repo = repo.resolve()
    now = now or _now()
    sha = _git(repo, "rev-parse", "HEAD")
    series_path = out_dir / "series.json"
    status_path = out_dir / "status.json"
    latest_json = out_dir / "latest.json"
    series = _load(series_path) or {"schema": SCHEMA, "source": SITOSHI_URL, "records": []}
    status = _load(status_path) or {}
    prev = _load(latest_json)
    records = series["records"]
    last = records[-1] if records else None

    early = input_digests(repo)
    # Skip only when neither side moved: the same sitoshi commit with new checks or measurements here is a new record.
    if status.get("state") in (None, "ok") and last and last["sitoshi_commit"] == sha and last.get("inputs_sha256") == early["combined"]:
        print(f"unchanged: sitoshi {sha[:12]} is already the latest record")
        return 0
    if status.get("state") == "error" and status.get("sitoshi_commit") == sha and status.get("inputs_sha256") == early["combined"]:
        print(f"unchanged: sitoshi {sha[:12]} already recorded as failing ({status.get('code')})")
        return 2

    commit_time = _utc(_git(repo, "show", "-s", "--format=%cI", sha))
    subject = _git(repo, "show", "-s", "--format=%s", sha)
    m = re.match(r"(Turn #\d+)", subject)
    turn = m.group(1) if m else None

    try:
        catalog = read_catalog(repo)
        try:
            checks = build_checks(catalog, repo)
        except Exception as exc:  # noqa: BLE001 - every failure must become a visible status
            raise ExtractionError("check_failed", f"{type(exc).__name__}: {exc}") from exc
        if not checks:
            raise ExtractionError("no_checks", "the catalog parsed but produced no checks")
    except ExtractionError as err:
        last_good = {"sitoshi_commit": last["sitoshi_commit"], "counts": last["counts"], "recorded_at_utc": last["recorded_at_utc"]} if last else None
        new_status = {"state": "error", "code": err.code, "message": err.message, "sitoshi_commit": sha, "sitoshi_commit_time_utc": commit_time, "first_seen_utc": now, "last_good": last_good, "inputs_sha256": early["combined"]}
        same = status.get("state") == "error" and status.get("code") == err.code and status.get("message") == err.message and status.get("inputs_sha256") == early["combined"]
        if not same:
            _write_json(status_path, new_status)
            _write_json(out_dir / "badge.json", _badge("error", None, sha))
            if commit_message_file:
                commit_message_file.write_text(f"Live scorecard: extraction failed at sitoshi {sha[:12]} ({err.code})\n\n{err.message}\n\nThe last good report is kept.\n", encoding="utf-8")
        print(f"ERROR {err.code}: {err.message}", file=sys.stderr)
        print(f"kept last good result: {last_good}", file=sys.stderr)
        return 2

    digests = input_digests(repo)
    lab = math_lab_scan(repo)
    b360 = bip360_scan(repo)
    counts = {k: sum(1 for r in checks if r["verdict"] == k) for k in ("holds", "breaks", "unverifiable")}
    ids = [row["id"] for row in catalog]
    unchecked = sorted(set(ids) - {r["proposal_id"] for r in checks})

    if last and last.get("inputs_sha256") == digests["combined"] and status.get("state") in (None, "ok"):
        print(f"unchanged: sitoshi {sha[:12]} has the same inputs as recorded commit {last['sitoshi_commit'][:12]}; {_counts_text(counts)}")
        return 0

    in_history = None
    if last:
        in_history = subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", last["sitoshi_commit"], sha], capture_output=True).returncode == 0

    d = diff(prev, checks, catalog, digests)
    rec = {
        "recorded_at_utc": now,
        "sitoshi_commit": sha,
        "sitoshi_commit_time_utc": commit_time,
        "sitoshi_turn": turn,
        "previous_commit_in_history": in_history,
        "catalog_entries": len(ids),
        "checks_total": len(checks),
        "counts": counts,
        "verdicts": {_key(r): r["verdict"] for r in checks},
        "unchecked_catalog_ids": unchecked,
        "inputs_sha256": digests["combined"],
        "catalog_sha256": digests["sitoshi_inputs"][str(CATALOG)],
        "math_lab": math_lab.summary(lab) if "error" not in lab else {"error": lab["error"]},
        "bip360": bip360_sitoshi.summary(b360) if "error" not in b360 else {"error": b360["error"]},
        "change_summary": {
            "verdict_changes": sum(1 for c in d["verdict_changes"] if c["verdict_before"] != c["verdict_after"]),
            "text_changes": sum(1 for c in d["verdict_changes"] if c["verdict_before"] == c["verdict_after"]),
            "checks_added": len(d["checks_added"]),
            "checks_removed": len(d["checks_removed"]),
            "catalog_ids_added": len(d["catalog_ids_added"]),
            "catalog_ids_removed": len(d["catalog_ids_removed"]),
            "catalog_field_changes": len(d["catalog_field_changes"]),
            "inputs_changed": len(d["inputs_changed"]),
        },
    }
    records.append(rec)
    stamp = now.replace("-", "").replace(":", "")[:13] + "Z"
    hist_name = f"{stamp}_{sha[:12]}.md"
    hist = [
        f"# sitoshi {sha[:12]} — {now}",
        "",
        f"Commit time {commit_time}" + (f", {turn}" if turn else "") + f". {_counts_text(counts)} ({len(checks)} checks).",
        "",
        "Previous commit still in sitoshi's history: " + ("n/a (first record)" if in_history is None else ("yes" if in_history else "no (history was rewritten or the branch was reset; compared by content)")) + ".",
        "",
        "## Changes",
        "",
        *_render_changes(d),
        "",
        "## Input digests (SHA-256)",
        "",
        *[f"- sitoshi `{k}`: `{v}`" for k, v in digests["sitoshi_inputs"].items()],
        *[f"- pq-witness `{k}`: `{v}`" for k, v in digests["our_inputs"].items()],
        "",
    ]
    (out_dir / "history").mkdir(parents=True, exist_ok=True)
    (out_dir / "history" / hist_name).write_text("\n".join(hist), encoding="utf-8")
    _write_json(series_path, series)
    _write_json(latest_json, {"record": rec, "changes": d, "catalog_fields": _catalog_fields(catalog), "digests": digests, "checks": checks, "math_lab": lab, "bip360": b360})
    (out_dir / "latest.md").write_text(render_latest(rec, checks, d, unchecked, lab, b360), encoding="utf-8")
    _write_json(status_path, {"state": "ok", "sitoshi_commit": sha, "sitoshi_commit_time_utc": commit_time, "recorded_at_utc": now, "counts": counts})
    _write_json(out_dir / "badge.json", _badge("ok", counts, sha))
    msg = f"Live scorecard: sitoshi {sha[:12]}, {_counts_text(counts)}"
    s = rec["change_summary"]
    detail = ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in s.items() if v)
    if commit_message_file:
        commit_message_file.write_text(msg + "\n\n" + (detail or "first record" if d.get("first_record") else detail or "inputs changed; no check changed") + "\n", encoding="utf-8")
    print(msg)
    print("changes: " + (detail or ("first record" if d.get("first_record") else "none in checks")))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="auditor live-scorecard", description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True, help="clone of legendarymath/sitoshi with the commit to read checked out")
    ap.add_argument("--out-dir", default=str(LIVE_DIR))
    ap.add_argument("--commit-message-file")
    args = ap.parse_args(argv)
    return run(Path(args.repo), Path(args.out_dir), commit_message_file=Path(args.commit_message_file) if args.commit_message_file else None)


if __name__ == "__main__":
    sys.exit(main())
