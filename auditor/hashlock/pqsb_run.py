"""Run the authors' own PQSB regtest demos from a local clone, keep the raw logs, and parse them into one record.

The PQSB repository has no licence file at the pinned commit, so none of its code is copied here. Point
`--pqsb` at a clone of https://github.com/EspressoSystems/PQSB checked out at the commit in `sources/hashlock.json`,
with its solver built (`make -C pqai-btc-everything/implementation-app/solver`). The demos fund a lock, search for a
spend with the CPU solver, ask bitcoind's mempool, and mine with generateblock.
"""

from __future__ import annotations

import os
import re
import statistics
import subprocess
from pathlib import Path

from auditor.util import ROOT

RAW = ROOT / "measurements" / "hashlock_raw"
APP = Path("pqai-btc-everything/implementation-app")


def _num(s: str) -> float:
    return float(s.replace(",", ""))


def run_demos(pqsb: Path, bitcoin_bin: str, legacy_runs: int = 5, p2wsh_levels=((64, 1), (72, 1), (80, 3))) -> list[Path]:
    """Re-run the demos and add their output under measurements/hashlock_raw/ (runs are numbered after earlier ones)."""
    app = pqsb / APP
    env = dict(os.environ, BITCOIN_BIN=bitcoin_bin)
    out = []

    def nxt(stem: str, n: int) -> list[str]:
        have = [int(m.group(1)) for p in RAW.glob(f"{stem}_run*.txt") if (m := re.search(r"_run(\d+)\.txt$", p.name))]
        start = max(have, default=0) + 1
        return [f"{stem}_run{i}.txt" for i in range(start, start + n)]

    RAW.mkdir(parents=True, exist_ok=True)
    jobs = [(name, ["legacy", "demo", "--level", "124", "--D", "56"]) for name in nxt("pqsb_legacy124_D56", legacy_runs)]
    for level, n in p2wsh_levels:
        jobs += [(name, ["p2wsh", "demo", "--level", str(level), "--real"]) for name in nxt(f"pqsb_p2wsh_L{level}", n)]
    jobs += [("pqsb_p2wsh_rate.txt", ["p2wsh", "rate"]), ("pqsb_legacy_rate.txt", ["legacy", "rate"])]
    for name, args in jobs:
        res = subprocess.run(["python3", "-m", "qsb2", *args], cwd=app, env=env, capture_output=True, text=True, timeout=3600)
        (RAW / name).write_text(res.stdout + (("\n[stderr]\n" + res.stderr) if res.returncode else ""), encoding="utf-8")
        out.append(RAW / name)
    return out


def parse_legacy(text: str) -> dict:
    m = re.search(r"found by (\S+) in ([\d.]+) s", text)
    sp = re.search(r"spend: ([\d,]+) bytes, (\d+) items", text)
    return {
        "solver": m.group(1) if m else None,
        "search_s": float(m.group(2)) if m else None,
        "tries": int(_num(re.search(r"search [\d.]+ s, ([\d,]+) tries", text).group(1))) if "tries" in text else None,
        "funding_mempool": re.search(r"funding, mempool under default relay rules: (.*)", text).group(1).strip(),
        "spend_mempool": re.search(r"spend, mempool under default relay rules: (.*)", text).group(1).strip(),
        "spend_bytes": int(_num(sp.group(1))) if sp else None,
        "spend_items": int(sp.group(2)) if sp else None,
        "mined": "spend mined with generateblock: True" in text,
        "one_sat_less_refused_by_consensus_library": "consensus library REFUSED" in text,
    }


def parse_p2wsh(text: str) -> dict:
    lock = re.search(r"lock: level (\d+), (\d+) commitments, (\d+) positions, (\d+) pinned.*?([\d,]+) bytes, (\d+) operations", text)
    m = re.search(r"found by (\S+): ([\d,]+) tries in (\d+) s", text)
    sp = re.search(r"spend: (\d+) witness items, vsize ([\d,]+)", text)
    return {
        "level": int(lock.group(1)), "commitments": int(lock.group(2)), "positions": int(lock.group(3)), "pins": int(lock.group(4)),
        "script_bytes": int(_num(lock.group(5))), "ops": int(lock.group(6)),
        "solver": m.group(1) if m else None, "tries": int(_num(m.group(2))) if m else None, "search_s": int(m.group(3)) if m else None,
        "witness_items": int(sp.group(1)) if sp else None, "vsize": int(_num(sp.group(2))) if sp else None,
        "mempool": re.search(r"^mempool under default relay rules: (.*)$", text, re.M).group(1).strip(),
        "mined": "mined: True" in text,
        "one_sat_less_refused_by_consensus_library": "consensus library REFUSED" in text,
    }


def _key(p: Path):
    m = re.search(r"(.*)_run(\d+)\.txt$", p.name)
    return (m.group(1), int(m.group(2))) if m else (p.name, 0)


def parse_raw(raw: Path = RAW) -> dict:
    legacy = [dict(parse_legacy(p.read_text()), log=p.name) for p in sorted(raw.glob("pqsb_legacy124_D56_run*.txt"), key=_key)]
    p2wsh = [dict(parse_p2wsh(p.read_text()), log=p.name) for p in sorted(raw.glob("pqsb_p2wsh_L*_run*.txt"), key=_key)]
    rates = {}
    for p in sorted(raw.glob("pqsb_p2wsh_rate*.txt")):
        m = re.search(r"([\d,]+) tries a second", p.read_text())
        if m:
            rates[p.name] = int(_num(m.group(1)))
    rate = rates.get("pqsb_p2wsh_rate.txt")
    times = [r["search_s"] for r in legacy if r["search_s"] is not None]
    return {
        "legacy124": {
            "runs": legacy,
            "search_s_mean": round(statistics.mean(times), 2) if times else None,
            "search_s_median": round(statistics.median(times), 2) if times else None,
            "search_s_min_max": [min(times), max(times)] if times else None,
            "note": "Solver search time only, as the authors' 17.1 s figure. Funding, assembly and mining are outside it.",
        },
        "p2wsh": p2wsh,
        "p2wsh_rate_tries_per_s": rate,
        "p2wsh_rate_logs": rates,
        "legacy_rate_log": "pqsb_legacy_rate.txt (Python search path only; the C solver is what the demos use)",
    }
