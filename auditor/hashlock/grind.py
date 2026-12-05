"""Measured cost of the QSB inner loop on this CPU, and what it implies (labelled estimate) for one 2^46.4 search.

One QSB candidate (paper §3.1.5 and §3.2): change a free field, recompute the legacy sighash z (with the long
scriptCode hashed up to a fixed midstate, only the tail changes), recover key_nonce = Recover(sig_nonce, z), hash it
with RIPEMD-160 and test whether the 20 bytes parse as a DER signature. Here each step is timed separately on one
core, then the full candidate loop is timed on every core. The sighash tail is modelled as SHA-256 over the last
64-byte block plus the outer SHA-256 (the midstate trick the QSB GPU code uses), measured with hashlib over 64+32 bytes.
"""

from __future__ import annotations

import hashlib
import math
import multiprocessing as mp
import os
import struct
import time

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def is_der_sig(b: bytes) -> bool:
    """BIP66 strict DER signature check as Core's IsValidSignatureEncoding (interpreter.cpp), with the hashtype byte last."""
    n = len(b)
    if n < 9 or n > 73 or b[0] != 0x30 or b[1] != n - 3:
        return False
    lr = b[3]
    if 5 + lr >= n:
        return False
    ls = b[5 + lr]
    if lr + ls + 7 != n or b[2] != 0x02 or lr == 0 or b[4] & 0x80 or (lr > 1 and b[4] == 0 and not b[5] & 0x80):
        return False
    if b[lr + 4] != 0x02 or ls == 0 or b[lr + 6] & 0x80 or (ls > 1 and b[lr + 6] == 0 and not b[lr + 7] & 0x80):
        return False
    return True


def _fixed_sig():
    import coincurve

    k = coincurve.PrivateKey(b"\x11" * 32)
    r = int.from_bytes(k.public_key.format()[1:], "big") % ORDER
    s = 0x2468ACE % ORDER
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _candidate_loop(args):
    start, count = args
    import coincurve

    rs = _fixed_sig()
    tail = bytearray(os.urandom(64))
    hits = 0
    t0 = time.perf_counter()
    for i in range(start, start + count):
        struct.pack_into("<Q", tail, 0, i)
        z = hashlib.sha256(hashlib.sha256(tail).digest()).digest()
        try:
            pub = coincurve.PublicKey.from_signature_and_message(rs + b"\x00", z, hasher=None).format(compressed=True)
        except Exception:
            continue
        if is_der_sig(hashlib.new("ripemd160", pub).digest()):
            hits += 1
    return count, time.perf_counter() - t0, hits


def _rate(fn, n):
    t0 = time.perf_counter()
    fn(n)
    return n / (time.perf_counter() - t0)


def measure(seconds_per_step: float = 2.0, workers: int | None = None) -> dict:
    import coincurve

    rs = _fixed_sig()
    pub = coincurve.PrivateKey(b"\x22" * 32).public_key.format()
    z = hashlib.sha256(b"z").digest()

    def recover(n):
        for i in range(n):
            coincurve.PublicKey.from_signature_and_message(rs + b"\x00", z[:-4] + i.to_bytes(4, "little"), hasher=None)

    def ripemd(n):
        for _ in range(n):
            hashlib.new("ripemd160", pub).digest()

    def sighash_tail(n):
        blk = b"\x00" * 64
        for _ in range(n):
            hashlib.sha256(hashlib.sha256(blk).digest()).digest()

    def calibrate(fn):
        n = 1000
        while True:
            t0 = time.perf_counter()
            fn(n)
            dt = time.perf_counter() - t0
            if dt > seconds_per_step / 4:
                return int(n * seconds_per_step / dt)
            n *= 4

    long_msg = b"\x00" * (102 * 64)

    def sha_blocks(n):
        for _ in range(n):
            hashlib.sha256(long_msg).digest()

    single = {}
    for name, fn in (("ecdsa_recover", recover), ("ripemd160_33B", ripemd), ("sighash_tail_sha256d", sighash_tail),
                     ("sha256_6528B", sha_blocks)):
        n = calibrate(fn)
        single[name] = {"ops": n, "per_s": round(_rate(fn, n))}

    workers = workers or os.cpu_count() or 1
    per = max(20_000, int(single["ecdsa_recover"]["per_s"] * seconds_per_step * 2))
    with mp.Pool(workers) as pool:
        t0 = time.perf_counter()
        res = pool.map(_candidate_loop, [(i * per, per) for i in range(workers)])
        wall = time.perf_counter() - t0
    total = sum(r[0] for r in res)
    hits = sum(r[2] for r in res)
    rate_all = total / wall
    rate_one = res[0][0] / res[0][1]
    out = {
        "workers": workers,
        "single_core_per_s": single,
        "candidate_loop": {
            "candidates": total, "wall_s": round(wall, 3), "per_s_all_cores": round(rate_all), "per_s_one_core": round(rate_one),
            "der_hits_observed": hits,
        },
    }
    # Per-candidate cost of each QSB phase on one core, from the measured parts and the SHA-256 block counts of QSB
    # paper §4.6 (pinning 1 block, round 1 about 102, round 2 about 27, each plus one recovery and one RIPEMD-160).
    us_recover = 1e6 / single["ecdsa_recover"]["per_s"]
    us_ripemd = 1e6 / single["ripemd160_33B"]["per_s"]
    us_block = 1e6 / (single["sha256_6528B"]["per_s"] * 102)
    phases = {}
    for phase, blocks in (("pinning", 1), ("round1", 102), ("round2", 27)):
        us = us_recover + us_ripemd + (blocks + 1) * us_block
        phases[phase] = {"sha256_blocks": blocks, "us_per_candidate_one_core": round(us, 2),
                         "expected_candidates_log2": 46.4,
                         "core_years_estimate": round(2 ** 46.4 * us / 1e6 / 3.156e7, 1)}
    out["qsb_phases_one_core"] = {
        "phases": phases,
        "total_core_years_estimate": round(sum(v["core_years_estimate"] for v in phases.values()), 1),
        "note": "estimate: 2^46.4 expected candidates per phase (QSB paper: about 2^47.7 in total) times the per-candidate time built from parts measured here; the paper's own figure is about 10 us per recovery on CPU",
    }
    for label, bits in (("qsb_puzzle_20B_paper_2^46.4", 46.4), ("pinning_plus_two_rounds_3x2^46.4", 46.4 + math.log2(3))):
        exp = 2.0 ** bits
        out.setdefault("estimates", {})[label] = {
            "expected_candidates_log2": round(bits, 3),
            "cpu_core_years_at_measured_rate": round(exp / rate_one / 3.156e7, 2),
            "this_host_days_at_measured_rate": round(exp / rate_all / 86400, 1),
            "label": "estimate: expected work divided by the rate measured here",
        }
    out["published_gpu_rates_not_measured_here"] = {
        "QSB README (RTX PRO 6000, pinning search)": {"per_s": 238e6, "source": "https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions/blob/b22f81c093488d09b9cd59c171c79b6c40812cf1/README.md"},
        "QSB README (RTX 4070 SUPER, pinning search)": {"per_s": 88e6, "source": "same README, benchmark table"},
    }
    return out


if __name__ == "__main__":
    import json

    print(json.dumps(measure(), indent=1))
