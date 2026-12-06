"""Side-by-side of the pinned sitoshi catalog and this repository's measurements.

The command reads the catalog and draft filenames from a local clone. It does
not re-run liboqs or Bitcoin Core. Those results come from the measurement
files already in this tree.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from auditor import sitoshi_new, sitoshi_sr1
from auditor.proxy_label import PROXY_LABEL, PROXY_SHORT
from auditor.sitoshi_pin import SITOSHI_COMMIT, SITOSHI_URL
from auditor.util import ROOT, percentile_linear

OUT_DIR = ROOT / "reports"


def repo_commit(path: Path) -> str:
    return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()


def _load(path: Path) -> dict | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _median_us(liboqs: dict, algorithm: str) -> float | None:
    for row in liboqs.get("results") or []:
        if row.get("algorithm") == algorithm:
            return percentile_linear(row["verify_ns"], 50) / 1000.0
    return None


def _alg_row(liboqs: dict, algorithm: str) -> dict | None:
    for row in liboqs.get("results") or []:
        if row.get("algorithm") == algorithm:
            return row
    return None


def _regtest_scheme(regtest: dict, algorithm: str) -> dict | None:
    nodes = (regtest or {}).get("nodes") or {}
    for node in nodes.values():
        for row in node.get("schemes") or []:
            if row.get("algorithm") == algorithm:
                return row
    return None


def _z3(path: Path, case: str, scenario: str) -> str | None:
    doc = _load(path)
    if not doc:
        return None
    for row in doc.get("results") or []:
        if row.get("case") == case and row.get("scenario") == scenario:
            return row.get("verdict")
    return None


def _check(proposal_id: str, name: str, theirs: str, ours: str, verdict: str) -> dict:
    if verdict not in ("holds", "breaks", "unverifiable"):
        raise ValueError(verdict)
    return {
        "proposal_id": proposal_id,
        "check": name,
        "their_statement": theirs,
        "our_result": ours,
        "verdict": verdict,
    }


def _ms(us: float | None) -> str:
    if us is None:
        return "not measured"
    return f"{us / 1000.0:.4f} ms"


def build_checks(catalog: list[dict], repo: Path) -> list[dict]:
    liboqs = _load(ROOT / "measurements" / "liboqs.json") or {}
    regtest = _load(ROOT / "measurements" / "regtest.json") or {}
    exposure = _load(ROOT / "measurements" / "exposure.json") or {}
    budget = _load(ROOT / "measurements" / "validation_budget.json") or {}
    falcon = _load(ROOT / "measurements" / "falcon_length.json") or {}
    stark = _load(ROOT / "measurements" / "stark.json") or {}
    slh_stark = _load(ROOT / "measurements" / "slh_stark.json") or {}
    z3_path = ROOT / "report" / "z3-results.json"
    checks: list[dict] = []

    def size_check(pid: str, algorithm: str, their_pk: int, their_sig: int) -> None:
        row = _alg_row(liboqs, algorithm)
        if row is None:
            checks.append(_check(pid, "public key and signature length", f"catalog pubkey_bytes {their_pk}, sig_bytes {their_sig}", "no liboqs row for this algorithm", "unverifiable"))
            return
        sigs = row.get("signature_bytes") or []
        pk = row.get("length_public_key")
        same_pk = pk == their_pk
        same_sig = bool(sigs) and set(sigs) == {their_sig}
        verdict = "holds" if same_pk and same_sig else "breaks"
        checks.append(
            _check(
                pid,
                "public key and signature length",
                f"catalog pubkey_bytes {their_pk}, sig_bytes {their_sig}",
                f"liboqs {liboqs.get('oqs_version')} {algorithm}: public key {pk} bytes, signature bytes {sorted(set(sigs))}",
                verdict,
            )
        )

    def time_check(pid: str, algorithm: str, their_ms: float) -> None:
        us = _median_us(liboqs, algorithm)
        if us is None:
            checks.append(_check(pid, "verify time", f"catalog verify_ms_est {their_ms}", "no liboqs verify samples", "unverifiable"))
            return
        measured_ms = us / 1000.0
        # The catalog field is a single number. It matches only if it rounds to the same 0.01 ms.
        verdict = "holds" if round(measured_ms, 2) == round(float(their_ms), 2) else "breaks"
        checks.append(
            _check(
                pid,
                "verify time",
                f"catalog verify_ms_est {their_ms}",
                f"liboqs {liboqs.get('oqs_version')} median verify {_ms(us)} on this host (CLOCK_MONOTONIC, CPU 0)",
                verdict,
            )
        )

    def consensus_check(pid: str, algorithm: str) -> None:
        row = _regtest_scheme(regtest, algorithm)
        if row is None:
            checks.append(_check(pid, "Core 32.1 standardness", "soft fork required for a new spend rule", "no regtest row", "unverifiable"))
            return
        checks.append(
            _check(
                pid,
                "Core 32.1 standardness",
                "catalog soft_fork true: the spend is not claimed to be valid under current rules",
                f"bitcoind {regtest.get('bitcoind_version_line')}: acceptnonstdtxn=0 rejected a length-matched witness, reason {row.get('reject_reason')}",
                "holds" if row.get("allowed") is False else "breaks",
            )
        )

    by_id = {row["id"]: row for row in catalog}

    # Headline validation budget, attached to the SIT-BIP-0002 pricing proposal.
    slh_budget = None
    for row in budget.get("schemes") or []:
        if row.get("scheme") == "SLH-DSA-SHA2-128s":
            slh_budget = row
    if slh_budget is None:
        checks.append(_check("sit-bip-0002-committed-key-pq-tapleaf", "50-unit repeat count", "about 166 verifies per SLH-DSA-128s input", "validation budget file absent", "unverifiable"))
        checks.append(_check("sit-bip-0002-committed-key-pq-tapleaf", "block verify time", "projection about 35 s versus about 0.22 s", "validation budget file absent", "unverifiable"))
    else:
        repeats = slh_budget["schnorr_priced"]["repeats_per_input"]
        length_repeats = slh_budget["length_priced"]["repeats_per_input"]
        schnorr_ms = slh_budget["measured_loops"]["schnorr_priced"]["elapsed_ms"]
        length_ms = slh_budget["measured_loops"]["length_priced"]["elapsed_ms"]
        ratio = slh_budget["measured_ratio_schnorr_priced_over_length_priced"]
        checks.append(
            _check(
                "sit-bip-0002-committed-key-pq-tapleaf",
                "50-unit repeat count",
                "A PQ check priced at 50 units lets one SLH-DSA-128s key and signature be verified about 166 times per input.",
                f"Same budget rule, measured lengths {slh_budget['median']['public_key_bytes']} and {slh_budget['median']['signature_bytes']}: {repeats} repeats. Length pricing ({slh_budget['median']['public_key_bytes']}+{slh_budget['median']['signature_bytes']} units) allows {length_repeats}.",
                "holds" if repeats == 166 and length_repeats == 1 else "breaks",
            )
        )
        checks.append(
            _check(
                "sit-bip-0002-committed-key-pq-tapleaf",
                "block verify time",
                "Projected single-thread block time about 35 s versus about 0.22 s, from other-host timings multiplied by the check count.",
                (
                    f"This host timed OQS_SIG_verify in a loop. Schnorr-priced block: {slh_budget['schnorr_priced']['verifies_per_block']} verifies, "
                    f"{schnorr_ms:.1f} ms. Length-priced block: {slh_budget['length_priced']['verifies_per_block']} verifies, {length_ms:.1f} ms. "
                    f"Measured ratio {ratio:.2f}. The 35 s and 0.22 s figures were not reproduced on this host."
                ),
                "unverifiable",
            )
        )

    falcon_row = (falcon.get("liboqs") or {})
    if not falcon_row:
        checks.append(_check("fn-dsa-512", "trailing-zero encodings", "64/64 stripped Falcon-padded signatures accepted", "falcon length file absent", "unverifiable"))
    else:
        signed = falcon_row.get("signed")
        accepted = falcon_row.get("strip_all_trailing_zeros_accept")
        newer = falcon.get("liboqs_0_18_0_dev") or {}
        newer_row = newer.get("result") or {}
        newer_text = ""
        if newer_row:
            newer_text = (
                f" liboqs {newer_row.get('oqs_version')} ({newer.get('git_commit')}): "
                f"{newer_row.get('strip_all_trailing_zeros_accept')} of {newer_row.get('signed')} fully stripped signatures accepted; "
                f"partial strips accepted {newer_row.get('partial_strip_accept')}."
            )
        checks.append(
            _check(
                "fn-dsa-512",
                "trailing-zero encodings",
                "liboqs accepted 64 of 64 Falcon-padded-512 signatures after trailing zero bytes were removed.",
                f"liboqs {falcon_row.get('oqs_version')}: {accepted} of {signed} fully stripped signatures accepted; partial strips accepted {falcon_row.get('partial_strip_accept')} of {falcon_row.get('partial_strip_tried')}.{newer_text}",
                "holds" if signed == 64 and accepted == 64 else "breaks",
            )
        )
        kind = (falcon.get("classification") or {}).get("classification")
        checks.append(
            _check(
                "fn-dsa-512",
                "chain split",
                "A strict length check and a liboqs verifier can disagree on the same block, which is a chain-split risk.",
                (falcon.get("classification") or {}).get("text") or "",
                "holds" if kind == "encoding_malleability" else "unverifiable",
            )
        )

    # Per-catalog numeric fields where we have a matching liboqs algorithm.
    numeric = {
        "slh-dsa-128s": "SLH_DSA_PURE_SHA2_128S",
        "ml-dsa-44": "ML-DSA-44",
    }
    for pid, alg in numeric.items():
        entry = by_id.get(pid)
        if not entry:
            continue
        size_check(pid, alg, int(entry["pubkey_bytes"]), int(entry["sig_bytes"]))
        time_check(pid, alg, float(entry["verify_ms_est"]))
        consensus_check(pid, alg)

    falcon_entry = by_id.get("fn-dsa-512")
    if falcon_entry:
        # The catalog names Falcon-512 and lists 666, which is the padded width.
        padded = _alg_row(liboqs, "Falcon-padded-512")
        variable = _alg_row(liboqs, "Falcon-512")
        if padded and variable:
            var_set = sorted(set(variable.get("signature_bytes") or []))
            pad_set = sorted(set(padded.get("signature_bytes") or []))
            holds_pad = pad_set == [666] and padded.get("length_public_key") == 897
            checks.append(
                _check(
                    "fn-dsa-512",
                    "public key and signature length",
                    f"catalog pubkey_bytes {falcon_entry['pubkey_bytes']}, sig_bytes {falcon_entry['sig_bytes']} under the name FN-DSA-512 (Falcon-512)",
                    f"Falcon-padded-512 signatures {pad_set}, public key {padded.get('length_public_key')}. Falcon-512 signatures in the same file {var_set}.",
                    "holds" if holds_pad and int(falcon_entry["sig_bytes"]) == 666 else "breaks",
                )
            )
            time_check("fn-dsa-512", "Falcon-padded-512", float(falcon_entry["verify_ms_est"]))
            consensus_check("fn-dsa-512", "Falcon-padded-512")
        else:
            checks.append(_check("fn-dsa-512", "public key and signature length", "catalog sig_bytes 666", "falcon rows missing", "unverifiable"))

    stark_entry = by_id.get("stark-sig-aggregation")
    if stark_entry:
        proof = stark.get("proof_size_bytes")
        verify = stark.get("verify_ms_median")
        proxy = bool(stark.get("proxy"))
        slh_measured = slh_stark.get("status") in ("measured", "measured_partial")
        if slh_measured:
            slh_text = (
                f"measurements/slh_stark.json status {slh_stark.get('status')}: {slh_stark.get('summary')} "
                "That is a separate result for one signature in a general-purpose zkVM. It is not a proof over ordered input authorizations or an aggregation of 1,000+ signatures."
            )
        else:
            slh_text = f"measurements/slh_stark.json status {slh_stark.get('status')}: {slh_stark.get('reason')}"
        checks.append(
            _check(
                "stark-sig-aggregation",
                "proof size and verify time",
                (
                    (f"Catalog status {stark_entry['status']}. " if stark_entry.get("status") else "")
                    + f"catalog sig_bytes {stark_entry.get('sig_bytes')}, verify_ms_est {stark_entry.get('verify_ms_est')}. "
                    + "The catalog verdict text itself labels the 45,000-byte case a scenario and says a verdict needs an actual proof over ordered input authorizations, "
                    "a verifying implementation, soundness parameters, and prover-resource measurements. That caution is correct."
                ),
                (
                    (f"{PROXY_LABEL} " if proxy else "")
                    + f"measurements/stark.json status {stark.get('status')}: Lamport+ proxy proof {proof} bytes, verify median {verify} ms, {stark.get('n_signatures')} signatures (proxy estimates, not SLH-DSA measurements). "
                    + f"{slh_text} "
                    + "A proxy figure cannot confirm or refute a statement about an SLH-DSA STARK, so this row is unverifiable here."
                ),
                "unverifiable",
            )
        )

    xmss = by_id.get("xmss-stateful-hash")
    if xmss:
        checks.append(
            _check(
                "xmss-stateful-hash",
                "key and signature length",
                f"catalog pubkey_bytes {xmss.get('pubkey_bytes')}, sig_bytes {xmss.get('sig_bytes')}. The verdict text also says a Turn 6 LMS fixture measured 56-byte keys and 1,292-byte signatures.",
                "This repository has no LMS or XMSS measurement.",
                "unverifiable",
            )
        )

    bip = by_id.get("bip-360-p2qrh")
    if bip:
        p2pk = (exposure.get("totals") or {}).get("p2pk") or {}
        p2tr = (exposure.get("totals") or {}).get("p2tr") or {}
        checks.append(
            _check(
                "bip-360-p2qrh",
                "already-exposed outputs",
                "The proposal does not by itself resolve already-exposed P2PK outputs or reused P2PKH outputs.",
                (
                    f"Snapshot height {exposure.get('height_if_blockhash_matches_core_v32_1')}: "
                    f"P2PK {p2pk.get('outputs')} outputs, {p2pk.get('btc')} BTC. "
                    f"P2TR {p2tr.get('outputs')} outputs, {p2tr.get('btc')} BTC, every output key. "
                    "Reused P2PKH is a sample in reuse_sample, not part of that census."
                ),
                "holds" if p2pk.get("outputs") else "unverifiable",
            )
        )
        checks.append(
            _check(
                "bip-360-p2qrh",
                "P2MR spend on Core 32.1",
                "Pay-to-Merkle-Root removes the Taproot key path.",
                "BIP-360 v0.12.1 removes the key path (\"P2MR outputs ... omit the Taproot internal key\"), and its vector p2mr_misuse_v2_witness_version_with_pubkey_error rejects a key-bearing construction (reports/bip360.md). Stock Core 32.1 has no P2MR rules: on regtest the output is standard to create, every spend is refused by relay and any witness is accepted by consensus, so it executes no P2MR spend (measurements/bip360_regtest.json).",
                "holds",
            )
        )

    commit = by_id.get("commit-reveal-migration")
    if commit:
        low = _z3(z3_path, "commit-reveal-unexposed", "boundary_tq_599")
        high = _z3(z3_path, "commit-reveal-unexposed", "boundary_tq_600")
        script = (repo / "implementation" / "formal" / "migration_race_z3.py").read_text(encoding="utf-8")
        solver_add_uses_tq = any(("s.add" in line and "T_q" in line) for line in script.splitlines())
        checks.append(
            _check(
                "commit-reveal-migration",
                "T_q in the migration race",
                "The catalog says the protocol needs a proof of commit depth against quantum recovery time and reorg depth.",
                (
                    f"Pinned migration_race_z3.py names T_q. A solver add that contains T_q: {solver_add_uses_tq}. "
                    f"This repository's Z3 verdicts: boundary_tq_599 {low}, boundary_tq_600 {high}."
                ),
                "holds" if low == "attack" and high == "no_attack" and not solver_add_uses_tq else "unverifiable",
            )
        )

    hybrid = by_id.get("hybrid-ecdsa-pqc")
    if hybrid:
        checks.append(
            _check(
                "hybrid-ecdsa-pqc",
                "combined sizes",
                f"catalog pubkey_bytes {hybrid.get('pubkey_bytes')}, sig_bytes {hybrid.get('sig_bytes')}, verify_ms_est {hybrid.get('verify_ms_est')}",
                "No hybrid Schnorr-plus-PQ signature was timed. 897+32=929 and 666+64=730 match the catalog fields as addition of the catalog's Falcon-padded width and a 32/64 Schnorr pair. That addition is not a measurement.",
                "unverifiable",
            )
        )

    for pid in (
        "sit-bip-0301-first-use-ml-dsa-key",
        "sit-bip-0101-salted-mldsa-sweep",
        "sit-bip-0102-tree-opened-mldsa-sweep",
        "sit-bip-0002-tx-key-references",
        "sit-bip-0302-pq-block-work-meter",
    ):
        entry = by_id.get(pid)
        if not entry:
            continue
        checks.append(
            _check(
                pid,
                "fixture result named in the catalog",
                (f"Catalog status {entry['status']}. " if entry.get("status") else "") + (entry.get("verdict_summary") or "")[:400],
                "This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.",
                "unverifiable",
            )
        )

    typed = by_id.get("sit-bip-0002-typed-pq-operands")
    if typed:
        checks.append(
            _check(
                "sit-bip-0002-typed-pq-operands",
                "fixed Falcon width",
                "Fixed-length typing needs a fixed width such as Falcon-padded at 666 bytes, not a variable-length Falcon encoding.",
                (falcon.get("classification") or {}).get("text") or "falcon length file absent",
                "holds" if (falcon.get("classification") or {}).get("classification") == "encoding_malleability" else "unverifiable",
            )
        )

    # Entries added to the catalog after the pinned commit. See auditor/sitoshi_new.py.
    shared = by_id.get("sit-bip-0103-distinct-schnorr-shared-mldsa")
    if shared:
        pid = shared["id"]
        size_check(pid, "ML-DSA-44", int(shared["pubkey_bytes"]), int(shared["sig_bytes"]))
        time_check(pid, "ML-DSA-44", float(shared["verify_ms_est"]))
        consensus_check(pid, "ML-DSA-44")
    sizes = {}
    for row in liboqs.get("results") or []:
        sigs = row.get("signature_bytes") or []
        if row.get("algorithm") and row.get("length_public_key") and sigs:
            sizes[row["algorithm"]] = (max(sigs), row["length_public_key"])
    sit_regtest = _load(ROOT / "measurements" / "sitoshi_regtest.json") or {}
    if "sit-bip-0303-floored-reference-debit" in by_id:
        checks.extend(sitoshi_new.checks_0303(by_id["sit-bip-0303-floored-reference-debit"], _check, sizes, repo,
                                                  _load(ROOT / "measurements" / "honest_baseline.json")))
    if "sit-bip-0401-exposed-key-rate-limit" in by_id:
        entry = by_id["sit-bip-0401-exposed-key-rate-limit"]
        checks.extend(sitoshi_new.checks_0401(entry, _check, exposure))
        ecdsa = _load(ROOT / "measurements" / "ecdsa_der_lengths.json") or {}
        top = (ecdsa.get("all") or {}).get("max")
        if top is not None:
            checks.append(_check(
                entry["id"], "secp256k1 key and signature length",
                f"catalog pubkey_bytes {entry.get('pubkey_bytes')}, sig_bytes {entry.get('sig_bytes')}",
                f"measurements/ecdsa_der_lengths.json: {ecdsa.get('n'):,} low-S libsecp256k1 signatures, longest DER encoding plus hash-type byte {top} bytes "
                f"({(ecdsa.get('low_r') or {}).get('max')} for a wallet that grinds low R); a compressed public key is 33 bytes.",
                "holds" if entry.get("pubkey_bytes") == 33 and entry.get("sig_bytes") == top else "breaks"))
    if "sit-bip-0412-witness-backed-reserve-ladder" in by_id:
        checks.extend(sitoshi_new.checks_0412(by_id["sit-bip-0412-witness-backed-reserve-ladder"], _check,
                                                  _load(ROOT / "measurements" / "reserve_fee.json"), _load(ROOT / "measurements" / "reserve_roster.json")))
    if "sit-bip-0413-position-free-ots-sighash" in by_id:
        checks.extend(sitoshi_new.checks_0413(by_id["sit-bip-0413-position-free-ots-sighash"], _check, sit_regtest, repo,
                                                  _load(ROOT / "measurements" / "sqisign_restore.json")))
    if "sit-bip-0501-scalar-public-seed-recovery" in by_id:
        checks.extend(sitoshi_new.checks_0501(by_id["sit-bip-0501-scalar-public-seed-recovery"], _check, 400_000, repo))
        checks.extend(sitoshi_sr1.checks_sr1_claims(by_id["sit-bip-0501-scalar-public-seed-recovery"]["id"], _check, repo,
                                                    _load(ROOT / "measurements" / "sr1_floors.json"), _load(ROOT / "measurements" / "falcon_rounding.json"),
                                                    sitoshi_new._text(by_id["sit-bip-0501-scalar-public-seed-recovery"])))
    if "sit-bip-0304-falcon-evaluation-committed-key" in by_id:
        checks.extend(sitoshi_new.checks_0304(by_id["sit-bip-0304-falcon-evaluation-committed-key"], _check, liboqs, falcon, sit_regtest,
                                                  _load(ROOT / "measurements" / "falcon_fe1.json")))

    return checks


def _baseline(repo: Path) -> dict:
    note = ""
    bench = repo / "benchmarks" / "block_weight_baseline.json"
    if bench.is_file():
        data = json.loads(bench.read_text(encoding="utf-8"))
        note = ((data.get("assumptions") or {}).get("note")) or ""
    return {
        "sitoshi_commit": SITOSHI_COMMIT,
        "sitoshi_url": SITOSHI_URL,
        "sitoshi_block_weight_note": note,
        "sitoshi_debate_bootstrap": "site/data/debates.json describes a host with Bitcoin Core v28.0.0 and liboqs 0.18 with timings taken on an AMD EPYC machine. liboqs main checked out for the Falcon rerun identifies itself as 0.18.0-dev. There is no 0.18.0 tag in the public liboqs repository; the newest release tag found was 0.16.0.",
        "this_repository": "Bitcoin Core 32.1.0 regtest and liboqs 0.16.0. VALIDATION_WEIGHT_PER_SIGOP_PASSED, VALIDATION_WEIGHT_OFFSET, and MAX_SCRIPT_ELEMENT_SIZE are 50, 50, and 520 in both the v28.0 script.h fetched for this note and the vendored v32.1 header. ConnectBlock in both trees sets fCacheResults from fJustCheck and does not store script results while a block is being connected.",
        "what_changes": "The budget arithmetic does not change between those Core versions. Verify times do change with the host and the liboqs build. Figures below use this host and liboqs 0.16.0. They are not adjusted to the EPYC or 0.18 numbers.",
    }


def render(checks: list[dict], baseline: dict, commit: str) -> tuple[str, dict]:
    counts = {k: sum(1 for row in checks if row["verdict"] == k) for k in ("holds", "breaks", "unverifiable")}
    payload = {
        "sitoshi_commit": commit,
        "sitoshi_commit_matches_pin": commit == SITOSHI_COMMIT,
        "baseline": baseline,
        "counts": counts,
        "proxy_notice": PROXY_LABEL,
        "checks": checks,
    }
    lines = [
        "# Sitoshi catalog against this repository's measurements",
        "",
        f"Pinned commit `{SITOSHI_COMMIT}` of {SITOSHI_URL}. Tree read: `{commit}`.",
        "",
        f"Checks: {counts['holds']} hold, {counts['breaks']} break, {counts['unverifiable']} unverifiable.",
        "",
        f"Proxy notice: {PROXY_LABEL} A proxy figure is never counted as a measured result in this scorecard; a check that would rest on one is marked unverifiable.",
        "",
        "A check holds when the catalog statement and a measurement in this repository agree. It breaks when they disagree. It is unverifiable when this repository did not measure that statement. Projections made on another host are unverifiable here even when a local measurement of the same kind exists.",
        "",
        "## Baselines",
        "",
        baseline["sitoshi_debate_bootstrap"],
        "",
        f"Their block-weight file says: {baseline['sitoshi_block_weight_note']}",
        "",
        baseline["this_repository"],
        "",
        baseline["what_changes"],
        "",
        "## Checks",
        "",
        "| Proposal | Check | Verdict |",
        "| --- | --- | --- |",
    ]
    for row in checks:
        lines.append(f"| `{row['proposal_id']}` | {row['check']} | {row['verdict']} |")
    lines.append("")
    for row in checks:
        lines.append(f"### `{row['proposal_id']}` — {row['check']}")
        lines.append("")
        lines.append(f"Catalog: {row['their_statement']}")
        lines.append("")
        lines.append(f"This repository: {row['our_result']}")
        lines.append("")
        lines.append(f"Verdict: {row['verdict']}.")
        lines.append("")
    text = "\n".join(lines)
    return text, payload


def write_scorecard(repo: Path, out_dir: Path | None = None, allow_other_commit: bool = False) -> dict:
    repo = repo.resolve()
    if not (repo / "specs" / "proposals" / "catalog.json").is_file():
        raise SystemExit(f"no catalog.json under {repo}")
    commit = repo_commit(repo)
    if commit != SITOSHI_COMMIT and not allow_other_commit:
        raise SystemExit(f"sitoshi checkout {commit} is not the pinned commit {SITOSHI_COMMIT}")
    catalog = json.loads((repo / "specs" / "proposals" / "catalog.json").read_text(encoding="utf-8"))
    checks = build_checks(catalog, repo)
    text, payload = render(checks, _baseline(repo), commit)
    drafts = sorted(p.name for p in (repo / "specs" / "drafts").glob("*") if p.is_file())
    payload["draft_files"] = drafts
    text = text.rstrip() + "\n\n## Draft files read\n\n" + "\n".join(f"- `specs/drafts/{name}`" for name in drafts) + "\n"
    out_dir = out_dir or OUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sitoshi_scorecard.md").write_text(text, encoding="utf-8")
    (out_dir / "sitoshi_scorecard.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload
