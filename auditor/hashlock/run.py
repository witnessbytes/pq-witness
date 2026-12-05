"""`auditor hashlock`: recompute the model, scan the pinned mainnet transactions, query a stock bitcoind, time the QSB
inner loop, parse the PQSB demo logs, and write measurements/hashlock_*.json plus reports/hashlock_scorecard.{md,json}."""

from __future__ import annotations

import json
import math
import platform
from datetime import datetime, timezone
from pathlib import Path

from auditor.hashlock import limits as limits_mod
from auditor.hashlock import model
from auditor.hashlock.txscan import parse_tx, policy_findings
from auditor.util import ROOT

MEAS = ROOT / "measurements"
MAINNET = ROOT / "sources/upstream/hashlock/mainnet"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _host() -> dict:
    try:
        from auditor.bench.run_oqs import _host as h

        return h()
    except Exception:
        return {"machine": platform.machine(), "system": platform.system()}


def model_record() -> dict:
    lg = math.log2
    seg = {}
    for level, (lengths, n, k) in sorted(model.PQSB_SEGWIT_LEVELS.items()):
        seg[str(level)] = {"lengths": list(lengths), "commitments": n, "positions": len(lengths), "pins": k,
                           "signer_log2_tries": round(lg(model.pins_signer_tries(n, lengths, k)), 3),
                           "forgery_target_bits": round(-lg(model.pins_forgery_bound(lengths, k)), 3),
                           "kept_fraction": model.PINS_KEPT[(n, len(lengths), k)]}
    leg = {}
    for level, v in sorted(model.PQSB_LEGACY_LEVELS.items()):
        leg[str(level)] = {"lengths": list(v[0]), "subset_sizes": list(v[1]), "list_entries": v[2], "vectors": list(v[3]),
                           "signer_log2_tries": round(lg(model.legacy_signer_tries(*v)), 3),
                           "forgery_target_bits": round(-lg(model.legacy_forgery_bound(v[0])), 3)}
    qsb = {}
    for name, (n, rounds) in model.QSB_CONFIGS.items():
        for pb in (46.0, 46.4):
            f = model.qsb_figures(n, rounds, puzzle_bits=pb)
            qsb[f"{name}@puzzle{pb}"] = {k: (round(v, 3) if isinstance(v, float) else v) for k, v in f.items()
                                         if not isinstance(v, list)} | {"rounds": [list(r) for r in rounds], "n": n}
    lim = limits_mod.load()
    c = lim["constants"]
    cap = model.p2wsh_capacity(c["MAX_OPS_PER_SCRIPT"]["value"], c["MAX_STANDARD_P2WSH_SCRIPT_SIZE"]["value"],
                               c["MAX_STANDARD_P2WSH_STACK_ITEMS"]["value"])
    return {
        "status": "computed",
        "generated_at_utc": _now(),
        "short_r_hex": format(model.half_r(), "x"),
        "short_r_bytes": model.der_int_len(model.half_r()),
        "der_puzzle_log2": {"20_bytes": round(lg(model.der_valid_fraction(20)), 3), "32_bytes": round(lg(model.der_valid_fraction(32)), 3)},
        "pqsb_segwit_levels": seg,
        "pqsb_legacy_levels": leg,
        "qsb_configs": qsb,
        "p2wsh_capacity_no_pins": [{k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()} for r in cap],
        "capacity_note": "Free bits = forger bits minus signer bits = log2 C(n, h) for the no-pins layout. The 201-op limit binds from h = 8; the 3,600-byte policy limit binds only for h <= 7. Pins raise the factor to about 2^48.3 (79/9/4) and 2^48.8 (110/8/4), per the PQSB paper §6.4.",
        "limits": lim,
    }


def mainnet_record() -> dict:
    idx = json.loads((MAINNET / "index.json").read_text())
    txs = {n: parse_tx(bytes.fromhex((MAINNET / f"{n}.hex").read_text().strip())) for n in idx}
    byid = {t.txid: t for t in txs.values()}
    lim = limits_mod.load()["constants"]
    rows = {}
    for name, t in txs.items():
        prev = {i: byid[x.prev_txid].outputs[x.prev_vout] for i, x in enumerate(t.inputs) if x.prev_txid in byid}
        f = policy_findings(t, prev, lim)
        rows[name] = {"txid": t.txid, "block_height": idx[name]["block_height"], "block_hash": idx[name]["block_hash"],
                      "file_sha256": idx[name]["sha256_hex_file"], **f}
    return {"status": "measured", "generated_at_utc": _now(), "method": "Static policy and consensus checks of the pinned raw transactions against the v32.1 limits; prevouts are taken from the pinned funding transactions.", "transactions": rows}


def regtest_record(binary: str | None) -> dict:
    from auditor.hashlock import regtest

    binary = binary or regtest.bitcoind_path()
    if not binary:
        return {"status": "not_run", "reason": "bitcoind not found (set BITCOIN_BIN or put it on PATH)"}
    out = regtest.run_cases(binary)
    import hashlib

    b = Path(binary).resolve()
    out["binary"] = str(b.relative_to(ROOT)) if b.is_relative_to(ROOT) else b.name
    out["binary_sha256"] = hashlib.sha256(b.read_bytes()).hexdigest()
    return {"status": "measured", "generated_at_utc": _now(), "policy": "default relay policy; mining with generateblock (consensus checks only)", **out}


def grind_record(seconds: float) -> dict:
    from auditor.hashlock import grind

    return {"status": "measured", "generated_at_utc": _now(), "host": _host(), **grind.measure(seconds_per_step=seconds)}


def pqsb_record(pqsb: Path | None, bitcoin_bin: str | None) -> dict:
    from auditor.hashlock import pqsb_run

    rerun = False
    if pqsb is not None:
        if not bitcoin_bin:
            raise SystemExit("--pqsb needs bitcoind (BITCOIN_BIN)")
        pqsb_run.run_demos(pqsb, str(Path(bitcoin_bin).parent))
        rerun = True
    parsed = pqsb_run.parse_raw()
    if not parsed["legacy124"]["runs"] and not parsed["p2wsh"]:
        return {"status": "not_run", "reason": "no PQSB demo logs under measurements/hashlock_raw/; pass --pqsb CLONE"}
    return {"status": "measured", "generated_at_utc": _now(), "rerun_this_invocation": rerun, "host": _host(),
            "commands": {"legacy": "python3 -m qsb2 legacy demo --level 124 --D 56", "p2wsh": "python3 -m qsb2 p2wsh demo --level L --real",
                         "rate": "python3 -m qsb2 p2wsh rate", "cwd": "pqai-btc-everything/implementation-app"},
            **parsed}


def _write(name: str, doc: dict) -> Path:
    path = MEAS / name
    path.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    return path


def main(bitcoin_bin: str | None = None, pqsb: Path | None = None, skip_regtest: bool = False, skip_grind: bool = False,
         grind_seconds: float = 2.0) -> dict:
    from auditor.hashlock import claims

    from auditor.hashlock import regtest

    MEAS.mkdir(exist_ok=True)
    bitcoin_bin = bitcoin_bin or regtest.bitcoind_path()
    written = [_write("hashlock_model.json", model_record()), _write("hashlock_mainnet.json", mainnet_record())]
    if not skip_regtest:
        if bitcoin_bin:
            written.append(_write("hashlock_regtest.json", regtest_record(bitcoin_bin)))
        else:
            print("bitcoind not found: keeping the committed measurements/hashlock_regtest.json (set BITCOIN_BIN to re-measure)")
    if not skip_grind:
        written.append(_write("hashlock_grind.json", grind_record(grind_seconds)))
    written.append(_write("hashlock_pqsb_runs.json", pqsb_record(pqsb, bitcoin_bin)))
    card = claims.build()
    out = claims.write(card)
    for p in written + out:
        print(f"wrote {p.relative_to(ROOT)}")
    counts = {v: sum(1 for r in card["rows"] if r["verdict"] == v) for v in ("holds", "breaks", "unverifiable")}
    print("hashlock claims:", ", ".join(f"{k} {v}" for k, v in counts.items()))
    return card
