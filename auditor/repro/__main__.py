"""Run inside the reproduction container (repro/entrypoint.sh): `python -m auditor.repro --ref /ref --work W --out O`.

Every item regenerates one committed output in the scratch work tree and compares it with the committed copy in
/ref under the policy in auditor/repro/compare.py. Writes O/repro_report.json, O/repro_report.md and the fresh
files under O/fresh/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import traceback
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from auditor.repro.compare import BAND_HIGH, BAND_LOW, VOLATILE, band, diff, strip

REF = Path("/ref")
WORK = Path.cwd()
OUT = Path("/out")


def _load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _run(cmd: list[str], timeout: int = 3600, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=WORK, capture_output=True, text=True, timeout=timeout, env=env)


def _keep(rel: str) -> None:
    src = WORK / rel
    if src.exists():
        dst = OUT / "fresh" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _exact(item: str, title: str, committed, fresh, files: list[str]) -> dict:
    d = diff(strip(committed), strip(fresh))
    return {"id": item, "title": title, "policy": "exact", "status": "match" if not d else "mismatch", "files": files,
            "differences": d}


_HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
_HEXRUN = re.compile(r"[0-9a-f]{16,}")


def _txid_free(obj):
    """Regtest wallets use fresh keys, so txids differ per run: replace 64-hex ids with a marker and key-by-txid maps
    with their sorted values. Verdicts, reject reasons and sizes stay compared."""
    if isinstance(obj, dict):
        if obj and all(isinstance(k, str) and _HEX64.fullmatch(k) for k in obj):
            return sorted(_txid_free(v) for v in obj.values())
        return {k: _txid_free(v) for k, v in obj.items() if k not in VOLATILE}
    if isinstance(obj, list):
        return [_txid_free(v) for v in obj]
    if isinstance(obj, str):
        return _HEXRUN.sub("<txid>", obj)
    return obj


def _ok(item, title, policy, status, **kw):
    return {"id": item, "title": title, "policy": policy, "status": status, **kw}


# ------------------------------------------------------------------------------------------------ gates and suites
def item_registry():
    r = _run([sys.executable, "-m", "auditor.registry"])
    return _ok("registry", "Vendored upstream bytes match sources/registry.json", "exact", "match" if r.returncode == 0 else "mismatch",
               output_tail=(r.stdout + r.stderr)[-600:])


def item_hashlock_pins():
    r = _run([sys.executable, "-m", "auditor.hashlock.sources"])
    return _ok("hashlock_pins", "Mainnet transaction files match sources/hashlock.json", "exact", "match" if r.returncode == 0 else "mismatch",
               output_tail=(r.stdout + r.stderr)[-600:])


def item_pytest():
    xml = OUT / "pytest.xml"
    r = _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}"], timeout=3600)
    root = ET.parse(xml).getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    tests, failures, errors, skipped = (int(suite.get(k, 0)) for k in ("tests", "failures", "errors", "skipped"))
    passed = tests - failures - errors - skipped
    ok = r.returncode == 0 and failures == 0 and errors == 0 and skipped == 0
    return _ok("pytest", "Full test suite (no skips allowed: every dependency is in the image)", "exact", "match" if ok else "mismatch",
               counts={"collected": tests, "passed": passed, "failed": failures, "errors": errors, "skipped": skipped},
               output_tail=r.stdout[-1500:])


# ------------------------------------------------------------------------------------------------ pure regeneration
def item_z3():
    r = _run([sys.executable, "-m", "auditor.cli", "prove"])
    rel = "report/z3-results.json"
    _keep(rel)
    res = _exact("z3_results", "Z3 migration model results (auditor prove)", _load(REF / rel), _load(WORK / rel), [rel])
    res["exit_code"] = r.returncode
    return res


def item_scorecard():
    r = _run([sys.executable, "-m", "auditor.report"])
    rel = "report/SCORECARD.md"
    _keep(rel)
    same = (REF / rel).read_bytes() == (WORK / rel).read_bytes()
    out = _ok("scorecard", "report/SCORECARD.md regenerated from the committed measurements", "exact", "match" if same else "mismatch",
              files=[rel], exit_code=r.returncode,
              sha256={"committed": hashlib.sha256((REF / rel).read_bytes()).hexdigest(), "fresh": hashlib.sha256((WORK / rel).read_bytes()).hexdigest()})
    if not same:
        import difflib

        out["unified_diff_head"] = "".join(list(difflib.unified_diff(
            (REF / rel).read_text().splitlines(True), (WORK / rel).read_text().splitlines(True), "committed", "fresh"))[:60])
    return out


def item_sitoshi():
    pin = Path("/tmp/sitoshi-pin")
    if not pin.is_dir():
        return _ok("sitoshi", "sitoshi comparison scorecard", "exact", "skipped", reason="pinned sitoshi checkout not in the image")
    r = _run([sys.executable, "-m", "auditor.cli", "compare-sitoshi", "--repo", str(pin), "--out-dir", str(WORK / "reports")])
    rels = ["reports/sitoshi_scorecard.md", "reports/sitoshi_scorecard.json"]
    for rel in rels:
        _keep(rel)
    same = all((REF / rel).read_bytes() == (WORK / rel).read_bytes() for rel in rels)
    res = _ok("sitoshi", "sitoshi comparison scorecard at the pinned commit", "exact", "match" if same else "mismatch", files=rels, exit_code=r.returncode)
    if not same:
        res["differences"] = diff(_load(REF / rels[1]), _load(WORK / rels[1]))
    return res


def item_census():
    """The census figures that do not need the 9.5 GB snapshot: per-type sums, the exposed total, the subsidy check, the
    BTC renderings and every Wilson interval and scaled count of the reuse sample, recomputed from the committed counts."""
    from auditor.scan_reuse import wilson
    from auditor.scan_utxo import sats_to_btc

    e = _load(REF / "measurements" / "exposure.json")
    checks, bad = [], []

    def check(name, committed, fresh):
        ok = committed == fresh
        checks.append({"check": name, "committed": committed, "fresh": fresh, "match": ok})
        if not ok:
            bad.append(name)

    totals = e["totals"]
    exposed_types = [k for k, v in totals.items() if v.get("pubkey_in_output_script")]
    check("exposed_sats = sum of types with a key in the output script", e["exposed_sats"], sum(totals[k]["sats"] for k in exposed_types))
    check("exposed_outputs", e["exposed_outputs"], sum(totals[k]["outputs"] for k in exposed_types))
    check("exposed_btc rendering", e["exposed_btc"], sats_to_btc(e["exposed_sats"]))
    check("parsed_sats = sum over all types", e["parser_check"]["parsed_sats"], sum(v["sats"] for v in totals.values()))
    check("coins parsed = sum of outputs over all types", e["coins_parsed"], sum(v["outputs"] for v in totals.values()))
    h = e["height_if_blockhash_matches_core_v32_1"]
    subsidy = sum(min(210_000, max(0, h - era * 210_000)) * ((50 * 100_000_000) >> era) for era in range(64))
    check("subsidy through height (consensus schedule)", e["parser_check"]["subsidy_sats_through_height"], subsidy)
    check("sats not in the UTXO set", e["parser_check"]["sats_not_in_utxo_set"], subsidy - e["parser_check"]["parsed_sats"])
    for k, v in totals.items():
        check(f"{k} btc rendering", v["btc"], sats_to_btc(v["sats"]))
    for kind, row in e["reuse_sample"]["per_type"].items():
        w = wilson(row["exposed"], row["exposed"] + row["not_exposed"])
        check(f"reuse {kind} Wilson 95% interval", row["wilson95"], w)
        pop = row["population_outputs"]
        check(f"reuse {kind} scaled outputs", row["scaled_outputs"],
              {"outputs_low": int(w["low"] * pop), "outputs_high": int(math.ceil(w["high"] * pop)), "outputs_point": w["k"] / w["n"] * pop})
    return _ok("census", "Census-derived figures recomputed from the committed counts (snapshot not re-read)", "exact",
               "match" if not bad else "mismatch", checks=len(checks), failed_checks=bad,
               note="Re-reading the 9.5 GB snapshot is optional: scripts/repro.sh --snapshot FILE mounts it and runs auditor scan.")


def item_census_rescan(snapshot: Path):
    from auditor.scan_utxo import scan_snapshot

    t0 = time.time()
    fresh = scan_snapshot(snapshot)
    ref = _load(REF / "measurements" / "exposure.json")
    keys = ["coins_parsed", "exposed_outputs", "exposed_sats", "totals", "parser_check", "top_exposed"]
    res = _exact("census_rescan", "Full UTXO snapshot rescan", {k: ref.get(k) for k in keys}, {k: fresh.get(k) for k in keys}, ["measurements/exposure.json"])
    res["seconds"] = round(time.time() - t0, 1)
    return res


# ------------------------------------------------------------------------------------------------ liboqs-backed
def item_liboqs(timing: bool):
    from auditor.bench import run_oqs

    algs = run_oqs.FULL_ALGS if timing else [(a, 5) for a, _ in run_oqs.FULL_ALGS]
    payload = run_oqs.run(algs)
    out = WORK / "build" / "repro-liboqs.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload) + "\n")
    _keep("build/repro-liboqs.json")
    ref = {r["algorithm"]: r for r in _load(REF / "measurements" / "liboqs.json")["results"]}
    sizes_ref, sizes_new, timings = {}, {}, {}
    from auditor.util import percentile_linear

    for r in payload["results"]:
        a = r["algorithm"]
        keys = ("length_public_key", "length_secret_key", "length_signature_max", "claimed_nist_level", "euf_cma")
        sizes_ref[a] = {k: ref[a].get(k) for k in keys}
        sizes_new[a] = {k: r.get(k) for k in keys}
        if timing:
            timings[a] = {op: band(percentile_linear(ref[a][f"{op}_ns"], 50), percentile_linear(r[f"{op}_ns"], 50)) for op in ("keygen", "sign", "verify")}
    res = _exact("liboqs_sizes", f"liboqs {payload.get('oqs_version')} key and signature sizes, {len(sizes_new)} schemes", sizes_ref, sizes_new,
                 ["measurements/liboqs.json"])
    res["oqs_version"] = {"committed": _load(REF / "measurements" / "liboqs.json")["oqs_version"], "fresh": payload.get("oqs_version")}
    if res["oqs_version"]["committed"] != res["oqs_version"]["fresh"]:
        res["status"] = "mismatch"
    items = [res]
    if timing:
        items.append(_ok("liboqs_timing", "liboqs median keygen/sign/verify (ns)", "band", "reported", bands=timings))
    return items


def item_budget_falcon(timing: bool):
    from auditor import claims

    fresh = claims.measure()
    (WORK / "build").mkdir(exist_ok=True)
    (WORK / "build" / "repro-claims.json").write_text(json.dumps(fresh, indent=1) + "\n")
    _keep("build/repro-claims.json")
    vb = _load(REF / "measurements" / "validation_budget.json")
    ref_rows = {s["scheme"]: s for s in vb["schemes"]}
    det_ref, det_new, bands, randomized = {}, {}, {}, {}
    for s in fresh["schemes"]:
        name = s["scheme"]
        r = ref_rows[name]
        pk, sig = r["median"]["public_key_bytes"], r["median"]["signature_bytes"]
        registered = r["median"].get("length_signature_registered")
        # Plans are pure functions of the key and signature sizes, so they are recomputed from the committed sizes.
        det_ref[name] = {"public_key_bytes": pk, "schnorr_priced": r["schnorr_priced"], "length_priced": r["length_priced"],
                         "loop_verifies": {k: v["verifies"] for k, v in r["measured_loops"].items()}}
        sp, lp = claims.pricing_plan(pk, sig, claims.SCHNORR_SIGOP_COST), claims.pricing_plan(pk, sig, pk + sig)
        det_new[name] = {"public_key_bytes": s["median"]["public_key_bytes"], "schnorr_priced": sp, "length_priced": lp,
                         "loop_verifies": {"schnorr_priced": sp["verifies_per_block"], "length_priced": lp["verifies_per_block"]}}
        if sig == registered:
            # Fixed-length encoding: the fresh signature must have the same size, and the fresh plans must equal them.
            det_ref[name]["signature_bytes"], det_new[name]["signature_bytes"] = sig, s["median"]["signature_bytes"]
            det_ref[name]["fresh_plans_equal"], det_new[name]["fresh_plans_equal"] = True, (
                s["schnorr_priced"] == r["schnorr_priced"] and s["length_priced"] == r["length_priced"])
        else:
            # Variable-length encoding (Falcon-512 compressed): the measured size is that of a random signature.
            randomized[name] = {"signature_bytes": {"committed": sig, "fresh": s["median"]["signature_bytes"], "registered_max": registered},
                                "fresh_inputs_per_block_length_priced": s["length_priced"]["inputs_per_block"]}
            det_ref[name]["fresh_signature_within_registered_max"] = True
            det_new[name]["fresh_signature_within_registered_max"] = s["median"]["signature_bytes"] <= (registered or 0)
        bands[name] = {
            "ratio_schnorr_priced_over_length_priced": band(r["measured_ratio_schnorr_priced_over_length_priced"], s["measured_ratio_schnorr_priced_over_length_priced"]),
            "verify_ns_median": band(r["median"]["verify_ns_median"], s["median"]["verify_ns_median"]),
        }
    budget = _exact("budget_ratios", "Validation-budget plans: repeats per input, witness bytes, inputs and verifies per block", det_ref, det_new,
                    ["measurements/validation_budget.json"])
    budget["randomized_not_compared"] = randomized
    fl = _load(REF / "measurements" / "falcon_length.json")
    fk = ("algorithm", "registered_signature_bytes", "signed", "full_width_accept", "with_trailing_zero_bytes", "strip_all_trailing_zeros_accept",
          "partial_strip_accept", "truncate_one_accept", "append_zero_accept", "changed_message_accept", "exact_length_gate_would_reject_stripped_raw_accepts")
    falcon = _exact("falcon_strip", "Falcon-padded-512 trailing-zero strip: accept counts and classification",
                    {**{k: fl["liboqs"][k] for k in fk}, "classification": fl["classification"]["classification"]},
                    {**{k: fresh["falcon"][k] for k in fk}, "classification": fresh["falcon_classification"]["classification"]},
                    ["measurements/falcon_length.json"])
    falcon["headline"] = f"{fresh['falcon']['strip_all_trailing_zeros_accept']}/{fresh['falcon']['signed']} stripped signatures accepted"
    falcon["randomized_not_compared"] = {k: {"committed": fl["liboqs"][k], "fresh": fresh["falcon"][k]} for k in ("partial_strip_tried", "max_trailing_zero_bytes")}
    out = [budget, falcon]
    out.append(_ok("budget_timing", "Validation loops: attack/honest time ratio and verify median", "band", "reported", bands=bands))
    return out


def item_schnorr():
    from auditor.bench import schnorr

    r = _run([sys.executable, "-m", "auditor.bench.schnorr"])
    _keep("measurements/schnorr.json")
    ref, new = _load(REF / "measurements" / "schnorr.json"), _load(WORK / "measurements" / "schnorr.json")
    from auditor.util import percentile_linear

    det = _exact("schnorr_sizes", "BIP-340 Schnorr key and signature sizes", {k: ref[k] for k in ("public_key_bytes", "signature_bytes", "all_verified")},
                 {k: new[k] for k in ("public_key_bytes", "signature_bytes", "all_verified")}, ["measurements/schnorr.json"])
    tim = _ok("schnorr_timing", "Schnorr sign/verify medians (ns)", "band", "reported",
              bands={op: band(percentile_linear(ref[f"{op}_ns"], 50), percentile_linear(new[f"{op}_ns"], 50)) for op in ("sign", "verify")})
    return [det, tim]


def item_ecdsa_len():
    r = _run([sys.executable, "-m", "auditor.bench.ecdsa_len"])
    rel = "measurements/ecdsa_der_lengths.json"
    _keep(rel)
    res = _exact("ecdsa_len", "ECDSA DER signature lengths, 20,000 deterministic RFC 6979 signatures", _load(REF / rel), _load(WORK / rel), [rel])
    res["exit_code"] = r.returncode
    return res


def item_migration_cost():
    r = _run([sys.executable, "-m", "auditor.migration_cost"])
    rels = ["reports/migration_cost.json", "reports/migration_cost.md"]
    for rel in rels:
        _keep(rel)
    res = _exact("migration_cost", "Migration block space and fees (reports/migration_cost.*)", _load(REF / rels[0]), _load(WORK / rels[0]), rels)
    if (REF / rels[1]).read_bytes() != (WORK / rels[1]).read_bytes():
        res["status"] = "mismatch"
        res.setdefault("differences", []).append({"path": rels[1], "committed": "bytes differ", "fresh": "bytes differ"})
    res["exit_code"] = r.returncode
    return res


def item_additional_sigs():
    """MAYO, CROSS, SQIsign block-space report: rebuilt from the committed measurement (exact). Fresh sizes and
    timings need the builds from scripts/build_additional.sh; without them the measurement is not re-run (skipped)."""
    r = _run([sys.executable, "-m", "auditor.additional_cost"])
    rels = ["reports/additional_sigs.json", "reports/additional_sigs.md"]
    for rel in rels:
        _keep(rel)
    res = _exact("additional_sigs", "MAYO, CROSS, SQIsign block space (NIST additional-signature candidates, not standards)",
                 _load(REF / rels[0]), _load(WORK / rels[0]), rels)
    if (REF / rels[1]).read_bytes() != (WORK / rels[1]).read_bytes():
        res["status"] = "mismatch"
        res.setdefault("differences", []).append({"path": rels[1], "committed": "bytes differ", "fresh": "bytes differ"})
    res["exit_code"] = r.returncode
    items = [res]
    have_builds = (WORK / ".deps" / "liboqs-ext" / "lib").exists() and (WORK / ".deps" / "sqisign-bld").exists()
    if not have_builds:
        items.append(_ok("additional_sigs_sizes", "MAYO, CROSS, SQIsign sizes from fresh builds", "exact", "skipped",
                         reason="builds from scripts/build_additional.sh are not in this image"))
    return items


def item_rebuilds():
    """Independent rebuilds of sitoshi models (auditor/rebuild/). Each reruns from its spec and must equal the
    committed measurement (exactly, apart from fields the module marks volatile). They need the liboqs builds from
    scripts/build_additional.sh or bitcoind 32.1."""
    from auditor.hashlock.regtest import bitcoind_path

    have_bitcoind = bool(bitcoind_path())
    mods = [
        ("rebuild_sqisign_restore", "SIT-BIP-0413 SQIsign indexed-seed restoration", "auditor.rebuild.sqisign_restore",
         (WORK / ".deps" / "liboqs-main" / "lib").exists(), ".deps/liboqs-main from scripts/build_additional.sh"),
        ("rebuild_falcon_fe1", "SIT-BIP-0304 FE-1 operand weights and verifier controls (sizes exact; timing reported)",
         "auditor.rebuild.falcon_fe1", (WORK / ".deps" / "liboqs-ext" / "lib").exists(), ".deps/liboqs-ext from scripts/build_additional.sh"),
        ("rebuild_honest_baseline", "SIT-BIP-0303 honest baseline H and the 1.2x bound (exact; key-reuse timing reported)",
         "auditor.rebuild.honest_baseline", (WORK / ".deps" / "liboqs-ext" / "lib").exists(), ".deps/liboqs-ext from scripts/build_additional.sh"),
        ("rebuild_sr1_floors", "SIT-BIP-0501 SR-1 column and query floors, round-8 inversion, out-of-domain gate (exact)", "auditor.rebuild.sr1_floors",
         True, ""),
        ("rebuild_falcon_rounding", "Falcon keys and signatures under four rounding modes, native and emulated builds (exact)",
         "auditor.rebuild.falcon_rounding", (WORK / ".deps" / "liboqs-falcon-native" / "lib").exists() and (WORK / ".deps" / "liboqs-falcon-emu" / "lib").exists(),
         ".deps/liboqs-falcon-native and -emu from scripts/build_falcon_modes.sh"),
        ("rebuild_reserve_fee", "SIT-BIP-0412 R6.1 owner fee bound: model and Core 32.1 replacement", "auditor.rebuild.reserve_fee",
         have_bitcoind, "bitcoind"),
        ("rebuild_reserve_roster", "SIT-BIP-0412 roster carrier and reference recovery index on Core 32.1", "auditor.rebuild.reserve_roster",
         have_bitcoind, "bitcoind"),
    ]
    items = []
    for item, title, mod, available, dep in mods:
        if not available:
            items.append(_ok(item, title, "exact", "skipped", reason=f"{dep} is not in this image"))
            continue
        r = _run([sys.executable, "-m", mod, "--check"], timeout=900)
        items.append(_ok(item, title, "exact", "match" if r.returncode == 0 else "mismatch", exit_code=r.returncode,
                         output=(r.stdout + r.stderr)[-600:]))
    return items


def item_lattice():
    """Lattice report rebuilt from the committed estimator run (exact). The estimator itself needs the SageMath image,
    which this image does not contain, so the rerun is reported as skipped here and run by the CI lattice job."""
    from auditor.lattice import report

    committed = _load(REF / "reports" / "lattice_estimates.json")
    fresh = report.build(meas=_load(REF / "measurements" / "lattice_estimates.json"), sitoshi=committed.get("sitoshi"))
    res = _exact("lattice_report", "Lattice-estimator comparison with NIST categories (reports/lattice_estimates.json)", committed, fresh,
                 ["reports/lattice_estimates.json"])
    if report.render(fresh) != (REF / "reports" / "lattice_estimates.md").read_text(encoding="utf-8"):
        res["status"] = "mismatch"
        res.setdefault("differences", []).append({"path": "reports/lattice_estimates.md", "committed": "bytes differ", "fresh": "bytes differ"})
    return [res, _ok("lattice_rerun", "lattice-estimator rerun in SageMath", "exact", "skipped", reason="SageMath image not in the reproduction image; see the CI lattice job")]


def item_lean_fixture():
    """Static Lean scan of the fixture (exact). The container build is the CI lean job."""
    from auditor import lean_audit

    committed = lean_audit.comparable(_load(REF / "measurements" / "lean_fixture_audit.json"))["scan"]
    fresh = lean_audit.comparable(lean_audit.audit(WORK / "tests" / "fixtures" / "lean_fixture"))["scan"]
    return _exact("lean_fixture_static", "Lean audit static scan of tests/fixtures/lean_fixture", committed, fresh, ["measurements/lean_fixture_audit.json"])


# ------------------------------------------------------------------------------------------------ bitcoind-backed
def item_regtest():
    r = _run([sys.executable, "-m", "auditor.regtest"], timeout=1800)
    rel = "measurements/regtest.json"
    _keep(rel)
    ref, new = _load(REF / rel), _load(WORK / rel)
    drop = {"nonce", "generated_at_utc"}
    res = _exact("regtest", "Stock bitcoind 32.1: testmempoolaccept verdicts and reject reasons for PQ-sized witnesses",
                 strip(ref, drop), strip(new, drop), [rel])
    res["exit_code"] = r.returncode
    return res


def item_sitoshi_regtest():
    from auditor.sitoshi_regtest import verdicts

    r = _run([sys.executable, "-m", "auditor.sitoshi_regtest"], timeout=900)
    rel = "measurements/sitoshi_regtest.json"
    _keep(rel)
    ref, new = _load(REF / rel), _load(WORK / rel)
    res = _exact("sitoshi_regtest", "Stock bitcoind 32.1: hash types 0x40/0x41, unknown leaf version, TRUC 10,000/10,001 vB (sitoshi SIT-BIP-0413 checks)",
                 _txid_free(strip(ref, {"generated_at_utc"})), _txid_free(strip(new, {"generated_at_utc"})), [rel])
    res["verdicts_match"] = verdicts(ref) == verdicts(new)
    res["exit_code"] = r.returncode
    return res


def item_bip360():
    """auditor bip360: rules extracted from the pinned BIP-360 text, vector replay and own-assumption checks. Exact, byte for byte."""
    r = _run([sys.executable, "-m", "auditor.cli", "bip360"])
    rels = ["reports/bip360.json", "reports/bip360.md"]
    for rel in rels:
        _keep(rel)
    same = all((REF / rel).read_bytes() == (WORK / rel).read_bytes() for rel in rels)
    res = _ok("bip360", "BIP-360 rules, 38 vectors and own-assumption checks at the pinned bips commit", "exact", "match" if same else "mismatch", files=rels, exit_code=r.returncode)
    if not same:
        res["differences"] = diff(_load(REF / rels[0]), _load(WORK / rels[0]))
    return res


def item_bip360_regtest():
    from auditor.bip360_regtest import verdicts

    r = _run([sys.executable, "-m", "auditor.bip360_regtest"], timeout=900)
    rel = "measurements/bip360_regtest.json"
    _keep(rel)
    ref, new = _load(REF / rel), _load(WORK / rel)
    res = _exact("bip360_regtest", "Stock bitcoind 32.1: creation and spend of a P2MR (witness v2) output, standard and consensus outcomes",
                 _txid_free(strip(ref, {"generated_at_utc"})), _txid_free(strip(new, {"generated_at_utc"})), [rel])
    res["verdicts_match"] = verdicts(ref) == verdicts(new)
    res["exit_code"] = r.returncode
    return res


def item_hashlock():
    from auditor.hashlock import claims, run

    items = []
    for name, fn in (("hashlock_model", run.model_record), ("hashlock_mainnet", run.mainnet_record)):
        rel = f"measurements/{name}.json"
        fresh = fn()
        (WORK / rel).write_text(json.dumps(fresh, indent=1) + "\n")
        _keep(rel)
        items.append(_exact(name, {"hashlock_model": "Hash-lock security model (QSB, PQSB tables, capacity)",
                                   "hashlock_mainnet": "Static policy scan of the 14 pinned mainnet transactions"}[name], _load(REF / rel), fresh, [rel]))
    rel = "measurements/hashlock_regtest.json"
    fresh = run.regtest_record(os.environ.get("BITCOIN_BIN", "") + "/bitcoind")
    (WORK / rel).write_text(json.dumps(fresh, indent=1) + "\n")
    _keep(rel)
    def no_funding_vsize(doc):
        # The funding transactions are signed by the regtest wallet with fresh keys; their ECDSA signature length,
        # and so the funding vsize, varies by a byte between runs. The cases' own spends are fixed bytes.
        doc = _txid_free(doc)
        vs = []
        for c in doc.get("cases", []):
            if isinstance(c.get("funding"), dict):
                vs.append(c["funding"].pop("vsize", None))
        return doc, vs

    (ref_doc, ref_vs), (new_doc, new_vs) = no_funding_vsize(_load(REF / rel)), no_funding_vsize(fresh)
    res = _exact("hashlock_regtest", "Stock bitcoind 32.1 at each limit the hash locks sit on (cases and anchor packages)", ref_doc, new_doc, [rel])
    res["not_compared"] = {"funding_vsize": {"committed": ref_vs, "fresh": new_vs,
                                             "reason": "wallet-signed funding transactions; ECDSA signature length varies by run"}}
    items.append(res)
    card = claims.build()
    claims.write(card)
    for p in ("reports/hashlock_scorecard.json", "reports/hashlock_scorecard.md"):
        _keep(p)
    items.append(_exact("hashlock_scorecard", "Hash-lock claims scorecard (14 verdicts and key numbers)",
                        _load(REF / "reports/hashlock_scorecard.json"), card, ["reports/hashlock_scorecard.json"]))
    return items


def item_grind():
    from auditor.hashlock import grind

    g = grind.measure(seconds_per_step=1.0)
    ref = _load(REF / "measurements" / "hashlock_grind.json")
    return _ok("hashlock_grind_timing", "QSB inner loop on this CPU (candidates per second, all cores)", "band", "reported",
               bands={"candidates_per_s_all_cores": band(ref["candidate_loop"]["per_s_all_cores"], g["candidate_loop"]["per_s_all_cores"]),
                      "ecdsa_recover_per_s_one_core": band(ref["single_core_per_s"]["ecdsa_recover"]["per_s"], g["single_core_per_s"]["ecdsa_recover"]["per_s"])},
               workers={"committed": ref.get("workers"), "fresh": g["workers"]})


# ------------------------------------------------------------------------------------------------ RISC Zero
def item_risc0(prove: bool):
    """Executor cycles are deterministic for a fixed guest image, input and segment size; the risc0 image target
    prebuilds the host and guest in RISC0_ZK_DIR so this runs with the network disabled."""
    zk = Path(os.environ.get("RISC0_ZK_DIR") or WORK / "zkvm" / "slh-dsa-risc0")
    env = dict(os.environ)
    home = Path(os.environ.get("HOME", "/home/repro"))
    rust = os.environ.get("RISC0_RUST", "1.97.0")
    env["PATH"] = f"{home}/.risc0/toolchains/v{rust}-rust-x86_64-unknown-linux-gnu/bin:{home}/.risc0/bin:{env['PATH']}"
    ref = _load(REF / "measurements" / "slh_stark.json")
    env["SEGMENT_PO2"] = str(ref.get("segment_limit_po2") or 19)
    env.pop("RISC0_DEV_MODE", None)
    host = zk / "target" / "release" / "host"
    if not host.exists():
        b = subprocess.run(["cargo", "build", "--release", "--locked"], cwd=zk, env=env, capture_output=True, text=True, timeout=7200)
        if b.returncode != 0:
            return [_ok("risc0_cycles", "RISC Zero zkVM: SLH-DSA verification cycles", "exact", "mismatch", build_error=b.stderr[-2000:])]
    vec = WORK / "zkvm" / "slh-dsa-risc0" / "vector.txt"

    def run_json(mode: str, timeout: int) -> dict:
        p = subprocess.run([str(host), str(vec), mode], cwd=zk, env=env, capture_output=True, text=True, timeout=timeout)
        try:
            return json.loads(p.stdout[p.stdout.index("{"):])
        except ValueError:
            return {"raw": p.stdout[-800:], "stderr": p.stderr[-800:], "exit_code": p.returncode}

    fresh = run_json("exec", 3600)
    tampered = subprocess.run([str(host), str(vec), "exec", "tamper"], cwd=zk, env=env, capture_output=True, text=True, timeout=3600)
    try:
        tam = json.loads(tampered.stdout[tampered.stdout.index("{"):])
    except ValueError:
        tam = {}
    po2 = int(env["SEGMENT_PO2"])
    m = re.search(r"([0-9]+) cycles", ref.get("negative_check", ""))
    # The executor's cycle count (SessionInfo::cycles) is the guest's user cycles; the proof record's total_cycles
    # is the padded count, segments x 2^po2.
    committed = {"user_cycles": ref.get("user_cycles"), "segments": ref.get("segments"), "padded_total_cycles": ref.get("total_cycles"),
                 "guest_accepted_signature": ref.get("guest_accepted_signature"),
                 "tampered_message_user_cycles": int(m.group(1)) if m else None, "tampered_message_accepted": False}
    seg = fresh.get("segments")
    new = {"user_cycles": fresh.get("total_cycles"), "segments": seg, "padded_total_cycles": seg * (1 << po2) if isinstance(seg, int) else None,
           "guest_accepted_signature": fresh.get("guest_accepted_signature"),
           "tampered_message_user_cycles": tam.get("total_cycles"), "tampered_message_accepted": tam.get("guest_accepted_signature")}
    items = [_exact("risc0_cycles", f"RISC Zero zkVM executor: one SLH-DSA-SHA2-128s verification and the tampered-message run (segment po2 {po2})",
                    committed, new, ["measurements/slh_stark.json"])]
    if "exec_ms" in fresh:
        items.append(_ok("risc0_exec_timing", "RISC Zero executor wall time (not in the committed record)", "info", "reported", value_ms=fresh["exec_ms"]))
    if prove:
        pj = run_json("composite", 14400)
        from auditor.util import percentile_linear

        vms = pj.get("verify_ms_samples") or []
        fresh_p = {"proof_size_bytes": pj.get("receipt_bincode_bytes"), "seal_bytes": pj.get("seal_bytes"), "journal_bytes": pj.get("journal_bytes"),
                   "total_cycles": pj.get("total_cycles"), "user_cycles": pj.get("user_cycles"), "segments": pj.get("segments"),
                   "guest_accepted_signature": pj.get("guest_accepted_signature"), "receipt_kind": pj.get("receipt_kind")}
        items.append(_exact("risc0_proof", "RISC Zero composite receipt: size, seal, journal and cycles", {k: ref.get(k) for k in fresh_p}, fresh_p,
                            ["measurements/slh_stark.json"]))
        # The guest image id is a hash of the guest ELF. risc0-build only promises the same ELF from its own Docker
        # build; a guest compiled in this image (different paths and environment) gets its own id. Recorded, not gated.
        items.append(_ok("risc0_image_id", "RISC Zero guest image id (depends on the guest build environment)", "info", "reported",
                         committed=ref.get("image_id"), fresh=pj.get("image_id"), equal=ref.get("image_id") == pj.get("image_id")))
        items.append(_ok("risc0_prove_timing", "RISC Zero prove and verify time", "band", "reported",
                         bands={"prove_time_ms": band(ref.get("prove_time_ms"), pj.get("prove_ms")),
                                "verify_ms_median": band(ref.get("verify_ms_median"), percentile_linear(vms, 50) if vms else None)}))
    return items


def item_risc0_multi(prove: bool):
    """N-signature SLH-DSA zkVM run (measurements/slh_stark_multi.json). Executor cycles, segments, journal and
    input digest for every recorded N are exact; with prove, the N=4 composite and succinct receipts are rerun:
    cycles and receipt sizes exact, peak memory bounded, times in a band. Rule: auditor.bench.slh_risc0_multi.compare."""
    from auditor.bench import slh_risc0_multi as mm

    zk = Path(os.environ.get("RISC0_MULTI_DIR") or WORK / "zkvm" / "slh-dsa-risc0-multi")
    env = dict(os.environ)
    home = Path(os.environ.get("HOME", "/home/repro"))
    rust = os.environ.get("RISC0_RUST", "1.97.0")
    env["PATH"] = f"{home}/.risc0/toolchains/v{rust}-rust-x86_64-unknown-linux-gnu/bin:{home}/.risc0/bin:{env['PATH']}"
    if not (REF / "measurements" / "slh_stark_multi.json").is_file():
        return [_ok("risc0_multi", "RISC Zero zkVM: N SLH-DSA verifications", "exact", "skipped", reason="measurements/slh_stark_multi.json not committed yet")]
    ref = _load(REF / "measurements" / "slh_stark_multi.json")
    env["SEGMENT_PO2"] = str(ref.get("segment_limit_po2") or 19)
    env.pop("RISC0_DEV_MODE", None)
    host = zk / "target" / "release" / "host"
    if not host.exists():
        b = subprocess.run(["cargo", "build", "--release", "--locked"], cwd=zk, env=env, capture_output=True, text=True, timeout=7200)
        if b.returncode != 0:
            return [_ok("risc0_multi", "RISC Zero zkVM: N SLH-DSA verifications", "exact", "mismatch", build_error=b.stderr[-2000:])]
    vec = WORK / "zkvm" / "slh-dsa-risc0-multi" / "vectors.txt"
    run_dir = OUT / "risc0_multi"
    run_dir.mkdir(parents=True, exist_ok=True)
    for e in ref["executor"]:
        args = [str(host), str(vec), str(e["n"]), "exec"] + (["tamper"] if e["tamper"] else [])
        p = subprocess.run(args, cwd=zk, env=env, capture_output=True, text=True, timeout=3600)
        (run_dir / f"exec_{'tamper_' if e['tamper'] else ''}{e['n']}.json").write_text(p.stdout)
    if prove:
        subprocess.run([str(zk / "run_prove.sh"), "4", str(run_dir / "n4")], cwd=zk, env=env, capture_output=True, text=True, timeout=4 * 3600)
    try:
        fresh = {"executor": [mm.exec_row(mm.parse_host_output(q.read_text())) for q in sorted(run_dir.glob("exec_*.json"))],
                 "proofs": []}
        if prove:
            rss = run_dir / "n4.rss"
            fresh["proofs"] = [mm.proof_row(mm.parse_host_output((run_dir / "n4.json").read_text()),
                                            json.loads(rss.read_text()) if rss.is_file() else None)]
    except (ValueError, KeyError, SystemExit) as exc:
        return [_ok("risc0_multi", "RISC Zero zkVM: N SLH-DSA verifications", "exact", "mismatch", error=str(exc)[:600])]
    res = mm.compare(ref, fresh)
    items = [_ok("risc0_multi_cycles", f"RISC Zero zkVM executor: N SLH-DSA-SHA2-128s verifications, N in {ref['n_executed']}, and tampered runs",
                 "exact", "match" if not res["exact_mismatches"] and res["compared_rows"] else "mismatch",
                 files=["measurements/slh_stark_multi.json"], differences=res["exact_mismatches"][:25])]
    if prove:
        items.append(_ok("risc0_multi_memory", "RISC Zero N=4 proof: peak resident memory (bounded)", "bounded",
                         "match" if not res["bounded_violations"] else "mismatch", violations=res["bounded_violations"]))
        items.append(_ok("risc0_multi_timing", "RISC Zero N=4 prove, compress and verify time", "band", "reported",
                         bands=res["timing_bands"].get("4", {})))
    return items


# ------------------------------------------------------------------------------------------------ report
def host_info() -> dict:
    cpu = ""
    flags = []
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name") and not cpu:
                cpu = line.split(":", 1)[1].strip()
            if line.startswith("flags") and not flags:
                fl = line.split(":", 1)[1].split()
                flags = [f for f in ("sha_ni", "avx2", "avx512f", "bmi2", "adx", "aes") if f in fl]
    except OSError:
        pass
    mem = None
    try:
        mem = int(next(l for l in Path("/proc/meminfo").read_text().splitlines() if l.startswith("MemTotal")).split()[1]) // 1024
    except Exception:
        pass
    return {"cpu_model": cpu, "isa_flags": flags, "logical_cpus": os.cpu_count(), "mem_total_mib": mem, "kernel": platform.release(),
            "machine": platform.machine(), "python": platform.python_version()}


def image_pins() -> dict:
    pins = {}
    for name, p in (("bitcoin_verification", "/opt/bitcoin/VERIFICATION.json"), ("liboqs_build", "/opt/liboqs/BUILD-INFO.json")):
        if Path(p).exists():
            pins[name] = _load(Path(p))
    for name, p in (("pip_freeze", "/etc/repro-pip.txt"), ("dpkg_list", "/etc/repro-dpkg.txt")):
        if Path(p).exists():
            b = Path(p).read_bytes()
            pins[name + "_sha256"] = hashlib.sha256(b).hexdigest()
            if name == "pip_freeze":
                pins["pip_freeze"] = b.decode().split()
    if Path("/tmp/sitoshi-pin/.git").exists():
        pins["sitoshi_commit"] = subprocess.run(["git", "-C", "/tmp/sitoshi-pin", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    return pins


def markdown(rep: dict) -> str:
    s = rep["summary"]
    L = ["# Reproduction report", "",
         f"- Repository commit: `{rep['repo_commit']}`",
         f"- Image: `{rep.get('image', {}).get('id', 'n/a')}` (digest `{rep.get('image', {}).get('digest', 'n/a')}`), runtime {rep.get('image', {}).get('runtime', 'n/a')}",
         f"- Network inside the container: {rep.get('image', {}).get('network', 'n/a')}",
         f"- Host: {rep['host']['cpu_model']}, {rep['host']['logical_cpus']} logical CPUs, {rep['host']['mem_total_mib']} MiB, kernel {rep['host']['kernel']}",
         f"- Started {rep['started_utc']}, {rep['seconds']} s, mode `{rep['mode']}`", "",
         f"**{s['exact_match']} of {s['exact_total']} exact items match; {s['exact_mismatch']} mismatch; {s['skipped']} skipped. "
         f"{s['band_items']} timing item(s) reported (not gated). Overall: {s['overall']}.**", "",
         f"Tolerance policy: exact items must be equal after dropping time stamps, host records, paths and proof-of-work nonces; "
         f"timings are reported as fresh/committed ratios against the band [{BAND_LOW}, {BAND_HIGH}] and never fail the run. See docs/REPRODUCE.md.", "",
         "| Item | Policy | Status | Detail |", "| --- | --- | --- | --- |"]
    for it in rep["items"]:
        detail = ""
        if it["policy"] == "exact":
            if it.get("counts"):
                detail = ", ".join(f"{k} {v}" for k, v in it["counts"].items())
            elif it.get("headline"):
                detail = it["headline"]
            elif it.get("checks"):
                detail = f"{it['checks']} checks"
            if it.get("differences"):
                detail += f"; {len(it['differences'])} difference(s), first at `{it['differences'][0]['path']}`"
        elif it["policy"] == "band":
            parts = []
            for k, v in (it.get("bands") or {}).items():
                if isinstance(v, dict) and "ratio" in v:
                    parts.append(f"{k} x{v['ratio']}")
                elif isinstance(v, dict):
                    parts.append(f"{k}: " + ", ".join(f"{kk} x{vv['ratio']}" for kk, vv in v.items() if isinstance(vv, dict)))
            detail = "; ".join(parts)[:300]
        elif it["policy"] == "info":
            detail = ", ".join(f"{k} {it[k]}" for k in ("value_ms", "equal", "committed", "fresh") if k in it)[:300]
        L.append(f"| {it['id']}: {it['title']} | {it['policy']} | {it['status']} | {detail} |")
    L.append("")
    return "\n".join(L)


def _named(name, fn):
    fn.__name__ = name
    return fn


def main(argv=None) -> None:
    global REF, WORK, OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", type=Path, default=REF)
    ap.add_argument("--work", type=Path, default=WORK)
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--timing", action="store_true", help="also run the timing benchmarks (reported, not gated)")
    ap.add_argument("--risc0", action="store_true", help="RISC Zero executor cycles (needs the risc0 image target)")
    ap.add_argument("--risc0-prove", action="store_true", help="also the composite proof (about 17 min and 4.5 GB at po2 19)")
    ap.add_argument("--risc0-multi", action="store_true", help="N-signature SLH-DSA executor cycles (needs the risc0 image target)")
    ap.add_argument("--risc0-multi-prove", action="store_true", help="also the N=4 composite and succinct proof (about 1 h, 4.5 GB at po2 19)")
    ap.add_argument("--snapshot", type=Path, default=None, help="re-read a mounted UTXO snapshot")
    ap.add_argument("--skip-tests", action="store_true")
    a = ap.parse_args(argv)
    REF, WORK, OUT = a.ref, a.work, a.out
    OUT.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)
    t0 = time.time()
    steps = [item_registry, item_hashlock_pins]
    if not a.skip_tests:
        steps.append(item_pytest)
    steps += [item_z3, item_scorecard, item_sitoshi, item_census, item_ecdsa_len, item_migration_cost, item_additional_sigs, item_rebuilds, item_lattice, item_lean_fixture, item_hashlock, item_regtest, item_sitoshi_regtest, item_bip360, item_bip360_regtest,
              _named("liboqs", lambda: item_liboqs(a.timing)), _named("budget_falcon", lambda: item_budget_falcon(a.timing))]
    if a.timing:
        steps += [item_schnorr, item_grind]
    if a.snapshot:
        steps.append(_named("census_rescan", lambda: item_census_rescan(a.snapshot)))
    if a.risc0 or a.risc0_prove:
        steps.append(_named("risc0", lambda: item_risc0(a.risc0_prove)))
    if a.risc0_multi or a.risc0_multi_prove:
        steps.append(_named("risc0_multi", lambda: item_risc0_multi(a.risc0_multi_prove)))
    items = []
    for step in steps:
        name = getattr(step, "__name__", "step").removeprefix("item_")
        s0 = time.time()
        try:
            res = step()
        except (Exception, SystemExit) as exc:  # a crash or sys.exit is a mismatch, with the traceback kept
            res = _ok(name, name, "exact", "mismatch", error=f"{type(exc).__name__}: {exc}", traceback=traceback.format_exc()[-2000:])
        for r in res if isinstance(res, list) else [res]:
            r.setdefault("seconds", round(time.time() - s0, 1))
            items.append(r)
            print(f"[{r['status']:>9}] {r['id']}", flush=True)
    exact = [i for i in items if i["policy"] == "exact"]
    summary = {
        "exact_total": len([i for i in exact if i["status"] != "skipped"]),
        "exact_match": sum(1 for i in exact if i["status"] == "match"),
        "exact_mismatch": sum(1 for i in exact if i["status"] == "mismatch"),
        "skipped": sum(1 for i in items if i["status"] == "skipped"),
        "band_items": sum(1 for i in items if i["policy"] == "band"),
    }
    summary["overall"] = "PASS" if summary["exact_mismatch"] == 0 else "FAIL"
    commit = os.environ.get("REPRO_COMMIT") or ""
    rep = {
        "schema": "pq-witness/repro-report/1",
        "repo_commit": commit,
        "mode": "+".join(m for m, on in (("fast", True), ("timing", a.timing), ("risc0", a.risc0 or a.risc0_prove), ("risc0-multi", a.risc0_multi or a.risc0_multi_prove), ("snapshot", bool(a.snapshot))) if on),
        "started_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seconds": round(time.time() - t0, 1),
        "image": json.loads(os.environ["REPRO_IMAGE_JSON"]) if os.environ.get("REPRO_IMAGE_JSON") else {},
        "host": host_info(),
        "pins": image_pins(),
        "tolerance_policy": {"exact": "equal after dropping time stamps, host records, absolute paths and proof-of-work nonces",
                             "band": [BAND_LOW, BAND_HIGH], "band_gated": False},
        "summary": summary,
        "items": items,
    }
    (OUT / "repro_report.json").write_text(json.dumps(rep, indent=1) + "\n")
    (OUT / "repro_report.md").write_text(markdown(rep))
    print(json.dumps(summary))
    raise SystemExit(0 if summary["overall"] == "PASS" else 1)


if __name__ == "__main__":
    main()
