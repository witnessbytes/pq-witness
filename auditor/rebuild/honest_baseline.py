"""Rebuild of the SIT-BIP-0303 / R6.8.3 honest baseline H and a timing test of per-check cost under key reuse.

R6.8.3 (sitoshi specs/drafts/sit_bip_0002_r68_static_charge.py, read as text) defines
C[alg] = ceil(5 x 4,000,000 / (6 x H[alg])) with "H = honest full-key checks per block (Turn 33: 1,024 ML-DSA-44 /
2,306 Falcon-padded-512 / 496 SLH-DSA-128s)". The catalog's 1.2x bound is relative to H. This module:

  1. recomputes H under input models built from liboqs 0.16.0 lengths, to see which model the stated values are;
  2. checks the 1.2x bound in checks per block against that H;
  3. times the assumption the bound rests on ("per-check verification cost is independent of whether the key was
     carried by the same input"): liboqs verification of 32 signatures under 32 distinct keys against 32 signatures
     under one reused key, interleaved, for ML-DSA-44 and Falcon-padded-512 (the liboqs-ext build has no SLH-DSA).

Writes measurements/honest_baseline.json.
"""

from __future__ import annotations

import ctypes as ct
import hashlib
import json
import os
import statistics
import sys
import time
from fractions import Fraction
from pathlib import Path

from auditor.rebuild.sqisign_restore import _Sig
from auditor.util import ROOT

OUT = ROOT / "measurements" / "honest_baseline.json"
MAX_BLOCK_WU = 4_000_000
STRIPPED_INPUT_WU = 4 * (36 + 1 + 4)
LENGTHS = {"ML-DSA-44": (2420, 1312), "Falcon-padded-512": (666, 897), "SLH-DSA-SHA2-128s": (7856, 32)}   # (sig, pk), liboqs 0.16.0
STATED_H = {"ML-DSA-44": 1024, "Falcon-padded-512": 2306, "SLH-DSA-SHA2-128s": 496}
TIMED = ("ML-DSA-44", "Falcon-padded-512")


def cs(n: int) -> int:
    return 1 if n < 253 else 3 if n <= 0xFFFF else 5


def input_wu(items: list[int]) -> int:
    return STRIPPED_INPUT_WU + cs(len(items)) + sum(cs(n) + n for n in items)


MODELS = {
    "bare [signature, public key]": lambda sig, pk: [sig, pk],
    "with R6.8 35-byte leaf and 33-byte control block": lambda sig, pk: [sig, pk, 35, 33],
}


def models() -> dict:
    out = {}
    for name, f in MODELS.items():
        row = {}
        for alg, (sig, pk) in LENGTHS.items():
            w = input_wu(f(sig, pk))
            row[alg] = {"input_wu": w, "checks_per_block": MAX_BLOCK_WU // w}
        row["equals_stated_H"] = all(row[a]["checks_per_block"] == STATED_H[a] for a in LENGTHS)
        out[name] = row
    return out


def bound() -> dict:
    out = {}
    for alg, h in STATED_H.items():
        c = -(-5 * MAX_BLOCK_WU // (6 * h))
        n = MAX_BLOCK_WU // c
        n_less = MAX_BLOCK_WU // (c - 1)
        out[alg] = {"H": h, "C": c, "worst_case_checks": n, "ratio": str(Fraction(n, h)), "ratio_decimal": round(n / h, 4),
                    "within_1_2": Fraction(n, h) <= Fraction(6, 5), "one_less_exceeds": Fraction(n_less, h) > Fraction(6, 5)}
    return out


def timing(rounds: int = 41, keys: int = 32) -> dict:
    prefix = Path(os.environ.get("LIBOQS_EXT_PREFIX", ROOT / ".deps" / "liboqs-ext"))
    lib = ct.CDLL(str(next(p / "liboqs.so" for p in (prefix / "lib", prefix / "lib64") if (p / "liboqs.so").exists())))
    lib.OQS_SIG_new.restype = ct.POINTER(_Sig)
    lib.OQS_SIG_new.argtypes = [ct.c_char_p]
    if hasattr(os, "sched_setaffinity"):
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    out = {}
    for alg in TIMED:
        a = lib.OQS_SIG_new(alg.encode())
        s = a.contents
        verify = lib.OQS_SIG_verify

        def keypair():
            pk, sk = ct.create_string_buffer(s.length_public_key), ct.create_string_buffer(s.length_secret_key)
            assert lib.OQS_SIG_keypair(a, pk, sk) == 0
            return pk, sk

        def sign(sk, msg):
            sig, n = ct.create_string_buffer(s.length_signature), ct.c_size_t(0)
            assert lib.OQS_SIG_sign(a, sig, ct.byref(n), msg, len(msg), sk) == 0
            return sig, n.value

        msgs = [hashlib.sha256(b"pq-witness honest-baseline timing" + i.to_bytes(4, "big")).digest() for i in range(keys)]
        distinct = []
        for m in msgs:
            pk, sk = keypair()
            sig, n = sign(sk, m)
            distinct.append((m, sig, n, pk))
        pk0, sk0 = keypair()
        reused = [(m, *sign(sk0, m), pk0) for m in msgs]
        for batch in (distinct, reused):
            assert all(verify(a, m, len(m), sig, n, pk) == 0 for m, sig, n, pk in batch)
        td, tr = [], []
        for _ in range(rounds):
            for batch, acc in ((distinct, td), (reused, tr)):
                t0 = time.perf_counter_ns()
                for m, sig, n, pk in batch:
                    verify(a, m, 32, sig, n, pk)
                acc.append((time.perf_counter_ns() - t0) / len(batch))
        lib.OQS_SIG_free(a)
        md, mr = statistics.median(td), statistics.median(tr)
        out[alg] = {"keys": keys, "rounds": rounds, "median_ns_per_verify_distinct_keys": round(md), "median_ns_per_verify_one_reused_key": round(mr),
                    "reused_over_distinct": round(mr / md, 4)}
    return out


def run() -> dict:
    return {"status": "measured", "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "what": "Rebuild of R6.8.3's honest baseline H from liboqs 0.16.0 lengths, the 1.2x bound in checks per block, and a liboqs timing "
                    "of per-check cost with distinct keys against one reused key. sitoshi code is read, never run.",
            "stated_H": STATED_H, "models": models(), "bound": bound(), "timing": timing(),
            "timing_tolerance": "per-check cost counts as independent of key reuse if reused/distinct is within 3% (timing on one shared host)"}


EXACT = ("stated_H", "models", "bound")


def main() -> None:
    if "--check" in sys.argv:
        committed = json.loads(OUT.read_text(encoding="utf-8"))
        fresh = run()
        diffs = [k for k in EXACT if committed[k] != fresh[k]]
        print("honest_baseline: " + ("exact match" if not diffs else f"differs in {diffs}") + "; timing " +
              ", ".join(f"{a} {v['reused_over_distinct']}" for a, v in fresh["timing"].items()) + " (reported, not compared)")
        raise SystemExit(1 if diffs else 0)
    doc = run()
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: doc[k] for k in ("bound", "timing")}, indent=1))
    print({k: v["equals_stated_H"] for k, v in doc["models"].items()})


if __name__ == "__main__":
    main()
