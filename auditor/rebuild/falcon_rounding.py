"""Falcon-512 and Falcon-padded-512 under the four C rounding modes: do keys and signatures stay byte-identical?

Our own test of the question sitoshi's Surveyor asked in Turn 1294 (and answered for the padded variant on liboqs
0.18.0-dev: with directed rounding, 12 of 12 non-default key generations did not finish in the time limit and 12 of 12
signatures from the archived key were rejected). Nothing of sitoshi's is run here.

Builds (scripts/build_falcon_modes.sh, liboqs 0.16.0, commit 5a1a854):
  native: AVX2 on. liboqs picks the PQClean AVX2 code on a CPU with AVX2; it uses hardware doubles.
  emu:    AVX2 off. Only the PQClean "clean" code is built; it does floating point with integer arithmetic (fpr.c).
Runs: one fresh process per run (auditor/rebuild/falcon_rounding.c), the library's randomness from fixed SHAKE256
streams (key generation and signing have separate streams), verification always at round-to-nearest.
For each build, algorithm and seed:
  keygen in mode m and sign in mode m  (m = nearest, downward, upward, toward zero)  - the full wallet flow;
  keygen at nearest and sign in mode m                                              - signing from an archived key.
Writes measurements/falcon_rounding.json. `--check` reruns and compares every outcome and hash exactly (no timings).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from auditor.util import ROOT

OUT = ROOT / "measurements" / "falcon_rounding.json"
SRC = ROOT / "auditor" / "rebuild" / "falcon_rounding.c"
BUILDS = ("native", "emu")
ALGS = ("Falcon-512", "Falcon-padded-512")
MODES = ("nearest", "downward", "upward", "toward_zero")
SEEDS = tuple(range(8))
TIMEOUT_S = 6
STREAM = 65536
# What sitoshi's Surveyor published in Turn 1294 (debates/transcripts/turns_1201_1300.md): Falcon-padded-512, liboqs
# 0.18.0-dev, 4 seeds x 4 modes, one process per operation, 4 s limit.
THEIR_TURN_1294 = {"algorithm": "Falcon-padded-512", "liboqs": "0.18.0-dev", "seeds": 4, "modes": 4, "limit_seconds": 4,
                   "directed_keygen_timeouts": 12, "directed_archived_signatures_rejected": 12, "nearest_ok": 4}


def stream(seed: int, domain: int) -> bytes:
    return hashlib.shake_256(b"pq-witness/falcon-rounding/v1" + bytes([domain, seed])).digest(STREAM)


def compile_harness(tmp: Path) -> dict[str, Path]:
    bins = {}
    for b in BUILDS:
        lib = ROOT / ".deps" / f"liboqs-falcon-{b}"
        exe = tmp / f"falcon_rounding_{b}"
        subprocess.run(["gcc", "-O1", "-I", str(lib / "include"), "-o", str(exe), str(SRC), "-L", str(lib / "lib"), "-loqs", "-lm",
                        f"-Wl,-rpath,{lib / 'lib'}"], check=True)
        bins[b] = exe
    return bins


def one_run(exe: Path, alg: str, km: int, sm: int, files: tuple[Path, Path]) -> dict:
    try:
        r = subprocess.run([str(exe), alg, str(km), str(sm), str(files[0]), str(files[1])], capture_output=True, text=True, timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {"outcome": "timeout"}
    if r.returncode != 0 or not r.stdout.strip():
        return {"outcome": "error", "exit_code": r.returncode}
    d = json.loads(r.stdout)
    if d.get("keypair_rc") != 0:
        return {"outcome": "keygen_failed", "keypair_rc": d.get("keypair_rc")}
    h = lambda k: hashlib.sha256(bytes.fromhex(d[k])).hexdigest()
    ok = bool(d["verifies_at_nearest"])
    # A signature that does not verify is whatever the hardware computed under the directed mode (and how many random bytes the
    # rejection loop drew); it is not reproducible across CPUs, so only its absence from the "verifies" column is recorded.
    return {"outcome": "completed", "pk": h("pk"), "sk": h("sk"), "sig": h("sig") if ok else None, "sig_len": d["sig_len"] if ok else None,
            "sign_rc": d["sign_rc"], "verifies_at_nearest": ok, "keygen_rng_bytes": d["keygen_rng_bytes"],
            "sign_rng_bytes": d["sign_rng_bytes"] if ok else None, "mode_restored_by_library": bool(d["mode_after_sign_matches_request"])}


def host() -> dict:
    flags = ""
    try:
        flags = next(l for l in Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("flags"))
    except (OSError, StopIteration):
        pass
    cfg = {}
    for b in BUILDS:
        text = (ROOT / ".deps" / f"liboqs-falcon-{b}" / "include" / "oqs" / "oqsconfig.h").read_text()
        cfg[b] = {k: bool(re.search(rf"^#define OQS_ENABLE_SIG_{k} 1", text, re.M)) for k in ("falcon_512", "falcon_512_avx2", "falcon_padded_512", "falcon_padded_512_avx2")}
    return {"cpu_has_avx2": " avx2" in flags, "oqsconfig": cfg}


def run(long_probe: bool = False) -> dict:
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        bins = compile_harness(tmp)
        files = {}
        for s in SEEDS:
            for d in (0, 1):
                p = tmp / f"s{s}_{d}"
                p.write_bytes(stream(s, d))
                files[(s, d)] = p
        jobs = []
        for b in BUILDS:
            for a in ALGS:
                for s in SEEDS:
                    for m in range(4):
                        jobs.append((b, a, s, "full", m, m, m))
                        if m:
                            jobs.append((b, a, s, "archived", m, 0, m))
        with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
            res = list(pool.map(lambda j: one_run(bins[j[0]], j[1], j[5], j[6], (files[(j[2], 0)], files[(j[2], 1)])), jobs))
        probe = None
        if long_probe:
            t0 = time.monotonic()
            try:
                subprocess.run([str(bins["native"]), "Falcon-512", "1", "0", str(files[(0, 0)]), str(files[(0, 1)])], capture_output=True, timeout=60)
                probe = {"finished": True}
            except subprocess.TimeoutExpired:
                probe = {"finished": False, "waited_seconds": round(time.monotonic() - t0)}
    runs = {}
    for j, r in zip(jobs, res):
        b, a, s, kind, m, km, sm = j
        runs.setdefault(f"{b}/{a}", {}).setdefault(str(s), {})[f"{kind}:{MODES[m]}"] = r
    summary = {key: summarise(per_seed) for key, per_seed in runs.items()}
    cross = {}
    for a in ALGS:
        n, e = runs[f"native/{a}"], runs[f"emu/{a}"]
        cross[a] = {"nearest_keys_and_signatures_equal_across_builds": all(
            all(n[str(s)]["full:nearest"].get(k) == e[str(s)]["full:nearest"].get(k) for k in ("pk", "sk", "sig")) and n[str(s)]["full:nearest"]["outcome"] == "completed" for s in SEEDS)}
    return {"liboqs": "0.16.0", "liboqs_commit": "5a1a854b0dc9f2141bdc771c555ee60c37950183", "seeds": len(SEEDS), "modes": list(MODES),
            "timeout_seconds": TIMEOUT_S, "host": host(), "runs": runs, "summary": summary, "cross_build": cross,
            "native_keygen_probe_60s": probe, "their_turn_1294": THEIR_TURN_1294,
            "scope": "liboqs 0.16.0 on this x86_64 host; public fixture streams; one fixed 32-byte message; four seeds are not a distribution test. "
                     "The emulated build never touches the FPU for Falcon arithmetic; the native build is the AVX2 code. Not covered: other compilers, "
                     "other CPUs, aarch64 NEON, liboqs 0.18.0-dev (the version sitoshi measured), signing under x87 precision modes."}


def summarise(per_seed: dict) -> dict:
    n = len(per_seed)
    out = {"seeds": n}
    base = {s: per_seed[s]["full:nearest"] for s in per_seed}
    out["nearest_completed"] = sum(base[s]["outcome"] == "completed" and base[s]["verifies_at_nearest"] for s in per_seed)
    for m in MODES[1:]:
        kg = {"completed": 0, "timeout": 0, "other": 0, "same_keys_as_nearest": 0, "same_signature_as_nearest": 0, "verifies": 0}
        ar = {"completed": 0, "same_signature_as_nearest": 0, "verifies": 0, "other": 0}
        for s in per_seed:
            f, a = per_seed[s][f"full:{m}"], per_seed[s][f"archived:{m}"]
            if f["outcome"] == "completed":
                kg["completed"] += 1
                kg["same_keys_as_nearest"] += f["pk"] == base[s]["pk"] and f["sk"] == base[s]["sk"]
                kg["same_signature_as_nearest"] += f["sig"] is not None and f["sig"] == base[s]["sig"]
                kg["verifies"] += f["verifies_at_nearest"]
            elif f["outcome"] == "timeout":
                kg["timeout"] += 1
            else:
                kg["other"] += 1
            if a["outcome"] == "completed":
                ar["completed"] += 1
                ar["same_signature_as_nearest"] += a["sig"] is not None and a["sig"] == base[s]["sig"]
                ar["verifies"] += a["verifies_at_nearest"]
            else:
                ar["other"] += 1
        out[m] = {"keygen_and_sign_in_mode": kg, "sign_from_nearest_key_in_mode": ar}
    out["all_byte_identical_in_every_mode"] = all(
        out[m]["keygen_and_sign_in_mode"]["same_keys_as_nearest"] == n and out[m]["keygen_and_sign_in_mode"]["same_signature_as_nearest"] == n
        and out[m]["sign_from_nearest_key_in_mode"]["same_signature_as_nearest"] == n for m in MODES[1:])
    return out


def main() -> None:
    for b in BUILDS:
        if not (ROOT / ".deps" / f"liboqs-falcon-{b}" / "lib").exists():
            raise SystemExit("run scripts/build_falcon_modes.sh first")
    if "--check" in sys.argv:
        committed = json.loads(OUT.read_text(encoding="utf-8"))
        fresh = run()
        exact = ("runs", "summary", "cross_build", "liboqs", "seeds", "modes")
        diffs = [k for k in exact if committed[k] != fresh[k]]
        for k in diffs:
            if k == "runs":
                bad = [(key, seed, case) for key, ps in fresh["runs"].items() for seed, cs in ps.items() for case, r in cs.items()
                       if committed["runs"].get(key, {}).get(seed, {}).get(case) != r]
                print(f"  {len(bad)} runs differ, first: {bad[:5]}")
                if bad:
                    key, seed, case = bad[0]
                    print("  committed:", committed["runs"][key][seed][case], "\n  fresh:    ", fresh["runs"][key][seed][case])
        host_same = committed["host"] == fresh["host"]
        print("falcon_rounding: " + ("exact match" if not diffs else f"differs in {diffs}") + ("" if host_same else f"; host differs: {fresh['host']}"))
        raise SystemExit(1 if diffs else 0)
    doc = run(long_probe=True)
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({"summary": doc["summary"], "cross_build": doc["cross_build"], "probe": doc["native_keygen_probe_60s"]}, indent=1))


if __name__ == "__main__":
    main()
