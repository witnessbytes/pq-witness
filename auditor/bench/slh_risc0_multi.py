"""N SLH-DSA-SHA2-128s signatures (distinct keys and messages) verified in one RISC Zero zkVM proof.

The guest in `zkvm/slh-dsa-risc0-multi` runs the RustCrypto `slh-dsa` 0.1.0 verifier N times and commits
(N, SHA-256 over pk_i || msg_i, all_ok, accepted[]) to the journal. The host proves the execution with a
composite receipt (one STARK per segment) and then compresses that receipt to a succinct receipt with RISC
Zero's recursion (lift and join). Both are verified.

`build_record` turns the host outputs in a run directory into `measurements/slh_stark_multi.json`.
Measured values come only from host output. Projections are computed here from measured points, kept
under the `projections` key and labeled `"kind": "projection"`; nothing else in the record is projected.

Run directory layout (all written by the host binary or run_prove.sh):
    exec_<N>.json        executor only, for every N in the vectors file sweep
    exec_tamper_<N>.json executor only, last message byte flipped
    n<N>.json, n<N>.rss  proof run and its sampled peak memory
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from pathlib import Path

from auditor.util import ROOT, percentile_linear

OUT = ROOT / "measurements" / "slh_stark_multi.json"
CRATE = ROOT / "zkvm" / "slh-dsa-risc0-multi"
VECTORS = CRATE / "vectors.txt"

SLH_SIG_BYTES = 7856           # measurements/liboqs.json, SLH-DSA-SHA2-128s
SLH_P2MR_SPEND_VB = 2077       # reports/migration_cost.json, one-input SLH-DSA P2MR spend
SLH_P2MR_WITNESS_BYTES = 7931  # same row, witness bytes
P2TR_KEYPATH_SPEND_VB = 111    # reports/migration_cost.json / docs/migration-cost.md, P2TR key path
STANDARD_TX_WEIGHT = 400_000   # Bitcoin Core 32.1 MAX_STANDARD_TX_WEIGHT
BLOCK_WEIGHT = 4_000_000

VERSIONS = {
    "risc0-zkvm": "3.1.0",
    "risc0-build": "3.0.7",
    "r0vm": "3.1.0",
    "slh-dsa": "0.1.0",
    "sha2": "0.10.8 (RISC Zero accelerated fork, tag sha2-v0.10.8-risczero.0)",
    "guest_toolchain": "RISC Zero rust 1.97.0",
    "liboqs": "0.16.0 (vectors)",
}

# Fields a fresh rerun must reproduce exactly (deterministic for a fixed guest, input and segment size).
EXACT_EXEC = ("n", "user_cycles", "segments", "padded_total_cycles", "journal_bytes", "inputs_digest", "all_ok", "accepted_count")
EXACT_PROOF = ("total_cycles", "user_cycles", "segments", "journal_bytes", "composite_receipt_bytes", "composite_seal_bytes",
               "succinct_receipt_bytes", "succinct_seal_bytes")
# Peak memory depends on the host and its other load: bounded, not exact.
RSS_BOUND = 1.5


def parse_host_output(text: str) -> dict:
    return json.loads(text[text.index("{"):])


def exec_row(h: dict) -> dict:
    po2 = int(h["segment_po2"])
    return {"n": h["n"], "tamper": bool(h.get("tamper")), "user_cycles": h["total_cycles"], "segments": h["segments"],
            "padded_total_cycles": h["segments"] * (1 << po2), "journal_bytes": h["journal_bytes"],
            "inputs_digest": h["inputs_digest"], "all_ok": h["all_ok"], "accepted_count": h["accepted_count"]}


def proof_row(h: dict, rss: dict | None) -> dict:
    if h.get("dev_mode_env") not in (None, "", "0"):
        raise SystemExit("RISC0_DEV_MODE was set: the receipt is not a real proof")
    if not h.get("all_ok") or h.get("tamper") or h["accepted_count"] != h["n"]:
        raise SystemExit(f"N={h.get('n')}: the guest did not accept every signature")
    n = int(h["n"])
    c, s = h["composite"], h["succinct"]
    cv = [float(x) for x in c["verify_ms_samples"]]
    row = {
        "n": n, "total_cycles": h["total_cycles"], "user_cycles": h["user_cycles"], "segments": h["segments"],
        "journal_bytes": h["journal_bytes"], "inputs_digest": h["inputs_digest"],
        "composite_receipt_bytes": c["receipt_bincode_bytes"], "composite_seal_bytes": c["seal_bytes"],
        "composite_prove_ms": c["prove_ms"], "composite_verify_ms_samples": cv,
        "composite_verify_ms_median": percentile_linear(cv, 50),
        "succinct_ok": bool(s.get("ok")),
        "peak_tree_rss_kib": (rss or {}).get("peak_tree_rss_kib"),
        "prove_runs": 1,
        "image_id": h["image_id"],
    }
    if s.get("ok"):
        sv = [float(x) for x in s["verify_ms_samples"]]
        row.update({"succinct_receipt_bytes": s["receipt_bincode_bytes"], "succinct_seal_bytes": s["seal_bytes"],
                    "succinct_compress_ms": s["compress_ms"], "succinct_verify_ms_samples": sv,
                    "succinct_verify_ms_median": percentile_linear(sv, 50), "succinct_journal_equal": s.get("journal_equal")})
    else:
        row.update({"succinct_receipt_bytes": None, "succinct_seal_bytes": None, "succinct_error": s.get("error")})
    return row


def per_signature(row: dict) -> dict:
    """Bytes and vB per signature, if the receipt were carried as witness data (1 WU per byte, 4 WU per vB).

    No Bitcoin rule accepts such a proof today; this is size arithmetic against the repository's references."""
    n = row["n"]
    out = {"n": n}
    for kind in ("composite", "succinct"):
        b = row.get(f"{kind}_receipt_bytes")
        if b is None:
            continue
        bps = b / n
        out[kind] = {
            "receipt_bytes": b,
            "bytes_per_signature": round(bps, 1),
            "witness_vb_per_signature": round(bps / 4, 1),
            "ratio_to_raw_slh_signature": round(bps / SLH_SIG_BYTES, 3),
            "ratio_to_slh_p2mr_spend_vb": round(bps / 4 / SLH_P2MR_SPEND_VB, 3),
            "ratio_to_p2tr_keypath_spend_vb": round(bps / 4 / P2TR_KEYPATH_SPEND_VB, 2),
            "fits_standard_tx_weight": b <= STANDARD_TX_WEIGHT,
            "fits_block_weight": b <= BLOCK_WEIGHT,
        }
    return out


def linear_fit(xs: list[float], ys: list[float]) -> tuple[float, float]:
    """Least squares y = a + b x."""
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    return my - b * mx, b


def scaling(execs: list[dict], proofs: list[dict]) -> dict:
    ex = sorted((e for e in execs if not e["tamper"]), key=lambda e: e["n"])
    a, b = linear_fit([e["n"] for e in ex], [e["user_cycles"] for e in ex])
    out = {"user_cycles_fit": {"intercept": round(a), "per_signature": round(b), "points_n": [e["n"] for e in ex],
                               "max_rel_residual": max(abs(a + b * e["n"] - e["user_cycles"]) / e["user_cycles"] for e in ex)},
           "segments_by_n": {str(e["n"]): e["segments"] for e in ex}}
    if proofs:
        out["prove_s_per_segment"] = {str(p["n"]): round(p["composite_prove_ms"] / 1000 / p["segments"], 2) for p in proofs}
        out["composite_bytes_per_segment"] = {str(p["n"]): round(p["composite_receipt_bytes"] / p["segments"], 1) for p in proofs}
        ok = [p for p in proofs if p.get("succinct_receipt_bytes")]
        if ok:
            out["succinct_compress_s_per_segment"] = {str(p["n"]): round(p["succinct_compress_ms"] / 1000 / p["segments"], 2) for p in ok}
    return out


def projections(execs: list[dict], proofs: list[dict], ns: list[int]) -> list[dict]:
    """For each N in `ns` with no proof run: segments and cycles come from the measured executor run (exact),
    prove time, composite size and memory are projected from the largest measured proof."""
    if not proofs:
        return []
    by_n = {e["n"]: e for e in execs if not e["tamper"]}
    ref = max(proofs, key=lambda p: p["n"])
    s_per_seg = ref["composite_prove_ms"] / 1000 / ref["segments"]
    seg_bytes = ref["composite_seal_bytes"] / ref["segments"]
    overhead = ref["composite_receipt_bytes"] - ref["composite_seal_bytes"] - ref["journal_bytes"]
    out = []
    for n in ns:
        e = by_n.get(n)
        if e is None or any(p["n"] == n for p in proofs):
            continue
        comp_bytes = round(e["segments"] * seg_bytes + overhead * e["segments"] / ref["segments"] + e["journal_bytes"])
        row = {"n": n, "kind": "projection",
               "basis": f"segments and cycles from the measured executor run at N={n}; per-segment prove time, seal size and "
                        f"receipt overhead from the measured N={ref['n']} proof, scaled linearly by segment count",
               "segments_measured_by_executor": e["segments"], "padded_total_cycles_measured_by_executor": e["padded_total_cycles"],
               "composite_prove_s": round(s_per_seg * e["segments"]),
               "composite_prove_hours": round(s_per_seg * e["segments"] / 3600, 1),
               "composite_receipt_bytes": comp_bytes,
               "peak_tree_rss_kib": ref.get("peak_tree_rss_kib"),
               "peak_rss_note": "segments are proved one at a time at a fixed po2, so peak memory is set by the segment size, not by N"}
        if ref.get("succinct_receipt_bytes"):
            c_per_seg = ref["succinct_compress_ms"] / 1000 / ref["segments"]
            row["succinct_receipt_bytes"] = ref["succinct_receipt_bytes"] + (e["journal_bytes"] - ref["journal_bytes"])
            row["succinct_note"] = (f"the succinct seal is one recursion receipt whose size does not depend on N; projected as the measured "
                                    f"N={ref['n']} receipt plus the journal growth ({e['journal_bytes'] - ref['journal_bytes']} bytes)")
            row["succinct_compress_s"] = round(c_per_seg * e["segments"])
        row["per_signature"] = per_signature({"n": n, "composite_receipt_bytes": comp_bytes,
                                              "succinct_receipt_bytes": row.get("succinct_receipt_bytes")})
        out.append(row)
    return out


def break_even(proofs: list[dict]) -> dict | None:
    """Smallest N at which a succinct receipt of the measured size is smaller per signature than each reference.
    Arithmetic on the measured size; treats the size as constant in N (the journal grows by 4 bytes per signature)."""
    ok = [p for p in proofs if p.get("succinct_receipt_bytes")]
    if not ok:
        return None
    ref = max(ok, key=lambda p: p["n"])
    b0 = ref["succinct_receipt_bytes"] - 4 * ref["n"]  # size with the per-signature journal entries removed

    def first(limit_bytes_per_sig: float) -> int:
        n = 1
        while (b0 + 4 * n) / n >= limit_bytes_per_sig:
            n += 1
        return n

    return {"kind": "arithmetic on measured sizes", "succinct_receipt_bytes_basis": ref["succinct_receipt_bytes"], "basis_n": ref["n"],
            "n_below_raw_slh_signature_7856_bytes": first(SLH_SIG_BYTES),
            "n_below_slh_p2mr_spend_2077_vb_as_witness": first(SLH_P2MR_SPEND_VB * 4),
            "n_below_p2tr_keypath_spend_111_vb_as_witness": first(P2TR_KEYPATH_SPEND_VB * 4),
            "note": "the keys and messages still have to be carried and hashed on chain; only the signatures are replaced"}


def machine(rss: dict | None) -> dict:
    from auditor.bench.run_oqs import _host

    h = _host()
    m = {"cpu_model": (h.get("cpu") or {}).get("model_name"), "platform": h.get("platform"), "logical_cpus": (rss or {}).get("nproc"),
         "mem_total_kib": (rss or {}).get("mem_total_kib"), "gpu": "none (CPU proving only)",
         "note": "shared host; other jobs were running, so prove times are single runs and not benchmark medians"}
    return m


def build_record(run_dir: Path, segment_po2: int = 19, project_ns: tuple[int, ...] = (64,)) -> dict:
    execs = [exec_row(parse_host_output(p.read_text())) for p in sorted(run_dir.glob("exec_*.json"))]
    proofs, rss_any = [], None
    for p in sorted(run_dir.glob("n*.json"), key=lambda q: int(q.stem[1:])):
        rp = p.with_suffix(".rss")
        rss = json.loads(rp.read_text()) if rp.is_file() and rp.read_text().lstrip().startswith("{") else None
        rss_any = rss or rss_any
        proofs.append(proof_row(parse_host_output(p.read_text()), rss))
    proofs.sort(key=lambda r: r["n"])
    measured_ns = [p["n"] for p in proofs]
    proj = projections(execs, proofs, list(project_ns))
    return {
        "status": "measured",
        "scope": "partial",
        "is_proxy": False,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "statement": "RISC Zero zkVM proves that slh-dsa 0.1.0 verifies N SLH-DSA-SHA2-128s signatures (FIPS 205, empty context), "
                     "each under its own 32-byte public key and 32-byte message, in one execution; the journal carries N, "
                     "SHA-256(pk_0 || msg_0 || ... || pk_{N-1} || msg_{N-1}), all_ok and the per-signature results",
        "scope_note": "A general-purpose zkVM running an unaudited Rust verifier: not a hand-written SLH-DSA AIR, not a "
                      "consensus-grade verifier, and not a Bitcoin script. Proving cost grows linearly with N; only the "
                      "succinct receipt is constant-size. Every value under `projections` is a projection, not a measurement.",
        "algorithm": "SLH-DSA-SHA2-128s",
        "vectors": {"file": "zkvm/slh-dsa-risc0-multi/vectors.txt", "sha256": hashlib.sha256(VECTORS.read_bytes()).hexdigest(),
                    "signatures": sum(1 for l in VECTORS.read_text().splitlines() if l and not l.startswith("#")),
                    "producer": "liboqs 0.16.0 SLH_DSA_PURE_SHA2_128S (gen_vectors.c, make_vectors.py), one key pair per signature"},
        "segment_limit_po2": segment_po2,
        "versions": VERSIONS,
        "machine": machine(rss_any),
        "n_proved": measured_ns,
        "n_executed": sorted({e["n"] for e in execs}),
        "executor": sorted(execs, key=lambda e: (e["n"], e["tamper"])),
        "proofs": proofs,
        "per_signature": [per_signature(p) for p in proofs],
        "references": {"slh_dsa_signature_bytes": SLH_SIG_BYTES, "slh_dsa_p2mr_one_input_spend_vb": SLH_P2MR_SPEND_VB,
                       "slh_dsa_p2mr_witness_bytes": SLH_P2MR_WITNESS_BYTES, "p2tr_keypath_one_input_spend_vb": P2TR_KEYPATH_SPEND_VB,
                       "standard_tx_weight": STANDARD_TX_WEIGHT, "block_weight": BLOCK_WEIGHT,
                       "sources": ["measurements/liboqs.json", "reports/migration_cost.json", "docs/migration-cost.md"]},
        "scaling": scaling(execs, proofs),
        "projections": proj,
        "break_even": break_even(proofs),
        "not_measured": [f"a proof at N={r['n']} (see projections)" for r in proj] + [
            "more than one prove run per N", "a proof of the tampered input (executor only)",
            "a Groth16/STARK-to-SNARK wrap (needs the x86 Docker or GPU path; not attempted)",
            "any Bitcoin consensus fit: no rule today accepts a zkVM receipt in place of signatures"],
    }


def compare(committed: dict, fresh: dict) -> dict:
    """Tolerance rule for a rerun. Exact: executor cycles, segments, journal and digest for every N; proof cycles,
    segments and receipt/seal sizes. Bounded: peak memory within RSS_BOUND x. Band (reported, never gated): prove,
    compress and verify times (auditor.repro.compare.band)."""
    from auditor.repro.compare import band

    def key(rows, fields):
        return {(r["n"], r.get("tamper", False)): {f: r.get(f) for f in fields} for r in rows}

    mism = []
    ce, fe = key(committed["executor"], EXACT_EXEC), key(fresh.get("executor", []), EXACT_EXEC)
    for k, v in fe.items():
        if k in ce and ce[k] != v:
            mism.append({"what": f"executor N={k[0]} tamper={k[1]}", "committed": ce[k], "fresh": v})
    cp, fp = key(committed["proofs"], EXACT_PROOF), key(fresh.get("proofs", []), EXACT_PROOF)
    bands, bounded = {}, []
    for k, v in fp.items():
        if k not in cp:
            continue
        if cp[k] != v:
            mism.append({"what": f"proof N={k[0]}", "committed": cp[k], "fresh": v})
        c = next(r for r in committed["proofs"] if r["n"] == k[0])
        f = next(r for r in fresh["proofs"] if r["n"] == k[0])
        bands[str(k[0])] = {m: band(c.get(m), f.get(m)) for m in
                            ("composite_prove_ms", "composite_verify_ms_median", "succinct_compress_ms", "succinct_verify_ms_median")}
        cr, fr = c.get("peak_tree_rss_kib"), f.get("peak_tree_rss_kib")
        if cr and fr and not (cr / RSS_BOUND <= fr <= cr * RSS_BOUND):
            bounded.append({"what": f"peak RSS N={k[0]}", "committed": cr, "fresh": fr, "bound": RSS_BOUND})
    compared = len([k for k in fe if k in ce]) + len([k for k in fp if k in cp])
    return {"status": "match" if not mism and not bounded and compared else ("nothing compared" if not compared else "mismatch"),
            "exact_mismatches": mism, "bounded_violations": bounded, "timing_bands": bands, "compared_rows": compared}


def record(run_dir: Path, out: Path = OUT, segment_po2: int = 19) -> dict:
    payload = build_record(run_dir, segment_po2)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return payload
