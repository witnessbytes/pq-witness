"""Sizes, timings and Bitcoin block-space cost of MAYO, CROSS and SQIsign.

None of MAYO, CROSS and SQIsign is a NIST standard. NIST IR 8610 (May 2026) advanced MAYO and SQIsign to the third
round of the additional digital-signature process and eliminated CROSS. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are
standards, and FN-DSA (Falcon) is selected but not final. Every table says so.

Inputs:
- measurements/additional_sigs.json (auditor.bench.additional): liboqs 0.16.0 MAYO and CROSS, the official SQIsign
  reference implementation (tag nist-v2, round 2), the round-3 SQIsign sets from liboqs main (unreleased, pinned commit),
  and ML-DSA-44 / Falcon-padded-512 timed in the same run.
- Core v32.1 limits from the vendored headers: MAX_STANDARD_P2WSH_STACK_ITEM_SIZE (80), MAX_STANDARD_P2WSH_SCRIPT_SIZE
  (3,600), MAX_SCRIPT_ELEMENT_SIZE (520), MAX_STANDARD_TX_WEIGHT, MAX_BLOCK_WEIGHT.
- The census of quantum-exposed outputs from reports/migration_cost (P2PK, bare multisig, P2TR at height 965,000).

Two spend layouts per scheme, the same as reports/migration_cost.md uses for ML-DSA, Falcon and SLH-DSA:
- leaf: witness <sig> <pubkey> <leaf 1> <control 33>, a P2MR/tapscript-style leaf. The 1-byte leaf is a lower bound:
  no PQ opcode exists, so every row needs a soft fork.
- p2wsh: witness <sig> <witnessScript = push(pubkey) OP_PQCHECKSIG>, the key inside a P2WSH script. OP_PQCHECKSIG
  is hypothetical (1 byte). This layout is here only to test the bytes against today's P2WSH relay limits: each
  stack item at most 80 bytes, the witnessScript at most 3,600 bytes, and a push at most 520 bytes (consensus).
"""

from __future__ import annotations

import json
import statistics
from typing import Any

from auditor.consensus.limits import load_core_limits
from auditor.consensus.tx import minimal_witness_coinbase
from auditor.migration_cost import BLOCK_SECONDS, P2MR_SPK, InputShape, _push_len, max_inputs, plan, populations, tx_weight
from auditor.util import ROOT

SRC = ROOT / "measurements" / "additional_sigs.json"
OUT_JSON = ROOT / "reports" / "additional_sigs.json"
OUT_MD = ROOT / "reports" / "additional_sigs.md"
ROUND3 = "NIST additional-signature candidate, round 3 (NIST IR 8610), not a standard"
ELIMINATED = "eliminated by NIST after round 2 (NIST IR 8610), not a standard"

FAMILY = {
    "MAYO": ("MAYO", "multivariate (oil and vinegar)", ROUND3),
    "cross": ("CROSS", "code-based (restricted syndrome decoding)", ELIMINATED),
    "SQIsign": ("SQIsign", "isogeny-based", ROUND3),
    "ML-DSA": ("ML-DSA", "module lattice", "NIST standard (FIPS 204); reference row timed in the same run"),
    "Falcon": ("Falcon", "NTRU lattice", "selected by NIST for standardization as FN-DSA; reference row timed in the same run"),
}
NIST_LEVEL = {"SQIsign_lvl1": 1, "SQIsign_lvl3": 3, "SQIsign_lvl5": 5}


def _family(alg: str) -> tuple[str, str, str]:
    for k, v in FAMILY.items():
        if alg.startswith(k):
            return v
    raise KeyError(alg)


def _ms(ns: list[int]) -> float:
    return round(statistics.median(ns) / 1e6, 4)


def rows_from(doc: dict) -> list[dict[str, Any]]:
    out = []
    for r in doc["liboqs"]["results"]:
        sigs = r.get("signature_bytes") or [r["length_signature_max"]]
        out.append({"algorithm": r["algorithm"], "source": f"liboqs {doc['liboqs']['oqs_version']}", "pk": r["length_public_key"], "sig": max(sigs),
                    "sig_fixed": len(set(sigs)) == 1, "nist_level": r.get("claimed_nist_level"), "runs": r["runs"],
                    "keygen_ms": _ms(r["keygen_ns"]), "sign_ms": _ms(r["sign_ns"]), "verify_ms": _ms(r["verify_ns"])})
    s = doc["sqisign"]
    for r in s["results"]:
        out.append({"algorithm": r["algorithm"], "source": f"SQIsign reference {s['tag']} ({s['git_commit'][:7]}), ref build", "pk": r["length_public_key"],
                    "sig": r["length_signature"], "sig_fixed": True, "nist_level": NIST_LEVEL.get(r["algorithm"]), "runs": r["runs"],
                    "keygen_ms": _ms(r["keygen_ns"]), "sign_ms": _ms(r["sign_ns"]), "verify_ms": _ms(r["verify_ns"]),
                    "tampered_rejected": f"{r['tampered_signatures_rejected']}/{r['tampered_signatures_tried']}"})
    m = doc.get("liboqs_main")
    if m:
        for r in m["results"]:
            sigs = r.get("signature_bytes") or [r["length_signature_max"]]
            out.append({"algorithm": r["algorithm"], "source": f"liboqs {m['oqs_version']} (main {m['git_commit'][:7]}, unreleased)", "pk": r["length_public_key"],
                        "sig": max(sigs), "sig_fixed": len(set(sigs)) == 1, "nist_level": r.get("claimed_nist_level"), "runs": r["runs"],
                        "keygen_ms": _ms(r["keygen_ns"]), "sign_ms": _ms(r["sign_ns"]), "verify_ms": _ms(r["verify_ns"])})
    for row in out:
        row["family"], row["math"], row["nist_status"] = _family(row["algorithm"])
    return out


def layouts(sig: int, pk: int, limits: dict) -> dict[str, dict[str, Any]]:
    item_max = limits["MAX_STANDARD_P2WSH_STACK_ITEM_SIZE"].value
    script_max = limits["MAX_STANDARD_P2WSH_SCRIPT_SIZE"].value
    elem_max = limits["MAX_SCRIPT_ELEMENT_SIZE"].value
    wscript = _push_len(pk) + 1
    p2wsh_problems = []
    if sig > item_max:
        p2wsh_problems.append(f"signature item {sig:,} B > {item_max} B stack-item limit (policy)")
    if wscript > script_max:
        p2wsh_problems.append(f"witnessScript {wscript:,} B > {script_max:,} B (policy)")
    if pk > elem_max:
        p2wsh_problems.append(f"public-key push {pk:,} B > {elem_max} B element limit (consensus)")
    leaf_problems = [f"{n} {v:,} B > {elem_max} B initial-stack element limit (consensus)" for n, v in (("signature", sig), ("public key", pk)) if v > elem_max]
    return {
        "leaf": {"shape": InputShape(0, (sig, pk, 1, 33)), "layout": f"<sig {sig}> <pubkey {pk}> <leaf 1> <control 33>",
                 "fits_today": not leaf_problems, "problems": leaf_problems or ["no PQ opcode: needs a soft fork"]},
        "p2wsh": {"shape": InputShape(0, (sig, wscript)), "layout": f"<sig {sig}> <witnessScript {wscript}: push(pubkey) OP_PQCHECKSIG>",
                  "witness_script_bytes": wscript, "fits_today": not p2wsh_problems,
                  "problems": p2wsh_problems or ["within P2WSH size limits; still no PQ opcode"]},
    }


def build() -> dict[str, Any]:
    doc = json.loads(SRC.read_text(encoding="utf-8"))
    limits = load_core_limits()
    _, _, coinbase_weight = minimal_witness_coinbase()
    usable = limits["MAX_BLOCK_WEIGHT"].value - coinbase_weight
    standard = limits["MAX_STANDARD_TX_WEIGHT"].value
    exposure = json.loads((ROOT / "measurements" / "exposure.json").read_text(encoding="utf-8"))
    census = sum(p["outputs"]["point"] for p in populations(exposure) if p["basis"] == "census")
    rows = []
    for r in rows_from(doc):
        lay = layouts(r["sig"], r["pk"], limits)
        for name, l in lay.items():
            sh = l.pop("shape")
            one = tx_weight(1, sh, [P2MR_SPK])
            l["witness_stack_bytes"] = sh.stack_len()
            l["one_input_tx"] = one
            l["inputs_per_standard_tx"] = max_inputs(sh, [P2MR_SPK], standard)
            p = plan(census, sh, P2MR_SPK, 1, usable)
            l["census_respend_one_input_per_tx"] = {k: p[k] for k in ("total_vsize", "blocks_at_share_percent", "days_at_share_percent", "fee_btc_at_sat_per_vb")}
        r["layouts"] = lay
        rows.append(r)
    sch = {"shape": InputShape(0, (64,))}
    sp = plan(census, sch["shape"], P2MR_SPK, 1, usable)
    return {
        "schema": 1,
        "label": doc["label"],
        "inputs": {"census_outputs": census, "usable_block_weight": usable, "max_standard_tx_weight": standard,
                   "p2wsh_stack_item_max": limits["MAX_STANDARD_P2WSH_STACK_ITEM_SIZE"].value,
                   "p2wsh_script_max": limits["MAX_STANDARD_P2WSH_SCRIPT_SIZE"].value,
                   "script_element_max": limits["MAX_SCRIPT_ELEMENT_SIZE"].value, "destination_spk_bytes": P2MR_SPK,
                   "block_seconds": BLOCK_SECONDS, "measurement_file": "measurements/additional_sigs.json",
                   "host_cpu": doc["host"]["cpu"].get("model_name")},
        "schnorr_reference": {"one_input_tx": tx_weight(1, sch["shape"], [P2MR_SPK]), "census_days_at_25": sp["days_at_share_percent"]["25"]},
        "rows": rows,
    }


def _n(x) -> str:
    return f"{x:,}"


def render(d: dict) -> str:
    i = d["inputs"]
    L = [
        "# MAYO, CROSS and SQIsign: sizes, timings and block space",
        "",
        f"**{d['label']}** ML-DSA-44 and Falcon-padded-512 are timed in the same run as reference rows.",
        "",
        f"Source: `{i['measurement_file']}` (host CPU: {i['host_cpu']}). Generated by `auditor additional-sigs`; method in "
        "[`docs/additional-sigs.md`](../docs/additional-sigs.md).",
        "",
        "## Sizes and timings (medians, milliseconds)",
        "",
        "| Scheme | Status | Math | NIST level | Public key B | Signature B | keygen | sign | verify | runs | Source |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for r in d["rows"]:
        L.append(f"| {r['algorithm']} | {r['nist_status'].split(';')[0]} | {r['math']} | {r['nist_level'] or '?'} | {_n(r['pk'])} | {_n(r['sig'])} | "
                 f"{r['keygen_ms']} | {r['sign_ms']} | {r['verify_ms']} | {r['runs']} | {r['source']} |")
    L += [
        "",
        "SQIsign_lvl1/3/5 are the round-2 submission (tag nist-v2) in its plain reference build (`SQISIGN_BUILD_TYPE=ref`, bundled mini-gmp); "
        "its optimized builds were not timed. Each of those rows also flipped one bit of each signature and checked that verification failed "
        f"({', '.join(r['algorithm'] + ' ' + r['tampered_rejected'] for r in d['rows'] if 'tampered_rejected' in r)}). "
        "SQIsign-p324-3/p500-27/p664-17 are the round-3 parameter sets (larger keys and signatures than round 2) from unreleased liboqs main; "
        "that build selects SQIsign's broadwell code at run time on CPUs with ADX and BMI2, which this host has, so its timings are for "
        "optimized code and are not comparable with the reference-build rows. SQIsign-p324-3 is the set sitoshi's code names.",
        "",
        f"## Block space for the first spend of each exposed output (census of {_n(i['census_outputs'])} outputs, one input per transaction, 34-byte output)",
        "",
        f"Respend days use {i['usable_block_weight']:,} WU per block (4,000,000 less a minimal coinbase) at 25% of each block and the 600-second target, the same scenario as "
        f"`reports/migration_cost.md`. A Schnorr key-path spend takes {d['schnorr_reference']['one_input_tx']['vsize']} vB and {d['schnorr_reference']['census_days_at_25']:,} days on the same basis.",
        "",
        "| Scheme | Leaf witness B | Leaf 1-in-1-out vB | Leaf days at 25% | P2WSH witness B | P2WSH vB | P2WSH days at 25% | P2WSH limits today (80 B item, 3,600 B script, 520 B push) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for r in d["rows"]:
        a, b = r["layouts"]["leaf"], r["layouts"]["p2wsh"]
        L.append(f"| {r['algorithm']} | {_n(a['witness_stack_bytes'])} | {_n(a['one_input_tx']['vsize'])} | {_n(a['census_respend_one_input_per_tx']['days_at_share_percent']['25'])} | "
                 f"{_n(b['witness_stack_bytes'])} | {_n(b['one_input_tx']['vsize'])} | {_n(b['census_respend_one_input_per_tx']['days_at_share_percent']['25'])} | "
                 f"{'fits' if b['fits_today'] else 'exceeds: ' + '; '.join(b['problems'])} |")
    L += [
        "",
        "No row is spendable today: Bitcoin has no post-quantum signature opcode, so each needs a soft fork. The P2WSH column asks only whether the bytes would pass "
        "today's P2WSH relay limits if such an opcode existed. In the leaf layout, items over 520 bytes are also invalid in tapscript today "
        f"({', '.join(r['algorithm'] for r in d['rows'] if not r['layouts']['leaf']['fits_today']) or 'none'}).",
        "",
    ]
    return "\n".join(L)


def write() -> dict:
    d = build()
    OUT_JSON.write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
    OUT_MD.write_text(render(d), encoding="utf-8")
    return d


def main() -> None:
    d = write()
    for r in d["rows"]:
        print(r["algorithm"], r["layouts"]["leaf"]["one_input_tx"]["vsize"], r["layouts"]["p2wsh"]["fits_today"])


if __name__ == "__main__":
    main()
