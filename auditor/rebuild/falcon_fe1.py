"""Rebuild of SIT-BIP-0304 FE-1 operand weights and verification cost from the normative text (FE-1.1, FE-1.2 V1-V5).

The catalog says FE-1 is "~259 WU smaller than FD-1 for each Falcon first disclosure, with a CPU ratio below 1x".
sitoshi's draft takes the median over its own 16 liboqs keys plus three operand lengths printed by Turn 1069; the
keys are random and the benchmark files it reads are not in the repository, so their sample cannot be re-encoded.
This rebuilds the same quantity on a larger, reproducible sample instead:

  - Falcon-padded-512 keys and signatures from this repository's liboqs 0.16.0 build, drawing randomness from a
    SHAKE256 stream per key (so the sample is fixed: liboqs 0.16.0 Falcon is deterministic given its randomness);
  - s1 = c - s2*h mod (q, x^512+1), centered, with c = HashToPoint(salt || msg) (SHAKE256, Falcon spec);
  - the first-disclosure operand 0xd1 || enc(s1) || tail, with enc the canonical sign/low-7/unary coding and one
    2-byte tail entry per slot where NTT(s2) is zero;
  - K_E = SHA256(0xe1 || pack14(E)), E_j = h(psi^(2j+1));
  - the FE-1 input weight 164 + 1 + cs(666) + 666 + cs(n) + n + 1 + 34 + 1 + 33 against FD-1's 1,780 WU.

Timing: auditor/rebuild/fe1_verify.c implements the FE-1 verifier and a stock Falcon verifier on the same NTT,
Keccak and SHA-256 code, and times them interleaved on every sample (liboqs OQS_SIG_verify is timed alongside as a
reference). That ratio measures this repository's implementations, not sitoshi's T1069 C code.

Writes measurements/falcon_fe1.json.
"""

from __future__ import annotations

import ctypes as ct
import hashlib
import json
import os
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

from auditor.rebuild.sqisign_restore import _Sig
from auditor.util import ROOT

OUT = ROOT / "measurements" / "falcon_fe1.json"
Q, N = 12289, 512
KEYS = 1024
STREAM_TAG = b"pq-witness FE-1 sample v1\x00"
FD1_INPUT_WU = 1780
NORM_BOUND = 34034726
PSI = next(x for x in range(2, Q) if pow(x, N, Q) == Q - 1)
_W = PSI * PSI % Q


def cs_len(n: int) -> int:
    return 1 if n < 253 else 3


def fe1_input_wu(n: int) -> int:
    """FE-1 first-disclosure input: 41 stripped bytes, then witness [sig(666), operand(n), script(34), control(33)]."""
    return 164 + 1 + cs_len(666) + 666 + cs_len(n) + n + 1 + 34 + 1 + 33

_PSI_POW = [pow(PSI, i, Q) for i in range(N)]
_PSI_INV_POW = [pow(PSI, -i, Q) for i in range(N)]
_REV = [int(format(i, "09b")[::-1], 2) for i in range(N)]


def _dft(a: list[int], w: int) -> list[int]:
    out = [0] * N
    for i in range(N):
        out[_REV[i]] = a[i]
    length = 2
    while length <= N:
        step = N // length
        tw = [pow(w, k * step, Q) for k in range(length // 2)]
        for s0 in range(0, N, length):
            for k in range(length // 2):
                u, v = out[s0 + k], out[s0 + k + length // 2] * tw[k] % Q
                out[s0 + k], out[s0 + k + length // 2] = (u + v) % Q, (u - v) % Q
        length <<= 1
    return out


def evals(poly) -> list[int]:
    """E_j = poly(psi^(2j+1)), j = 0..511 (FE-1.1 order)."""
    return _dft([(x % Q) * _PSI_POW[i] % Q for i, x in enumerate(poly)], _W)


def from_evals(E) -> list[int]:
    n_inv = pow(N, -1, Q)
    t = _dft(list(E), pow(_W, -1, Q))
    return [t[i] * n_inv % Q * _PSI_INV_POW[i] % Q for i in range(N)]


def pack14(vals) -> bytes:
    return int("".join(format(v, "014b") for v in vals), 2).to_bytes(896, "big")


def decode_signed(data: bytes, bound: int) -> tuple[list[int], int]:
    bits = "".join(format(b, "08b") for b in data)
    pos, vals = 0, []
    for _ in range(N):
        sign, mag = bits[pos] == "1", int(bits[pos + 1:pos + 8], 2)
        pos += 8
        while bits[pos] == "0":
            mag += 128
            pos += 1
            assert mag <= bound
        pos += 1
        assert not (sign and mag == 0)
        vals.append(-mag if sign else mag)
    n = (pos + 7) // 8
    assert "1" not in bits[pos:n * 8]
    return vals, n


def encode_signed(vals) -> bytes:
    bits = "".join(format((128 if v < 0 else 0) | (abs(v) % 128), "08b") + "0" * (abs(v) // 128) + "1" for v in vals)
    bits += "0" * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def hash_to_point(salt: bytes, msg: bytes) -> list[int]:
    size = 1280
    while True:
        data = hashlib.shake_256(salt + msg).digest(size)
        out = []
        for i in range(0, size, 2):
            w = int.from_bytes(data[i:i + 2], "big")
            if w < 5 * Q:
                out.append(w % Q)
                if len(out) == N:
                    return out
        size *= 2


def negacyclic_mul(a, b) -> list[int]:
    return from_evals([x * y % Q for x, y in zip(evals(a), evals(b))])


def operand(pk: bytes, msg: bytes, sig: bytes) -> dict:
    packed = int.from_bytes(pk[1:], "big")
    h = [(packed >> (14 * (N - 1 - j))) & 16383 for j in range(N)]
    s2, _ = decode_signed(sig[41:], 2047)
    c = hash_to_point(sig[1:41], msg)
    t = negacyclic_mul(s2, h)
    s1 = [((ci - ti) % Q) for ci, ti in zip(c, t)]
    s1 = [v - Q if v > Q // 2 else v for v in s1]
    norm = sum(v * v for v in s1) + sum(v * v for v in s2)
    E = evals(h)
    S2 = evals(s2)
    zero = [j for j in range(N) if S2[j] == 0]
    op = bytes([0xD1]) + encode_signed(s1) + b"".join(E[j].to_bytes(2, "big") for j in zero)
    return {"op": op, "ke": hashlib.sha256(b"\xe1" + pack14(E)).digest(), "norm": norm, "zero_slots": len(zero),
            "enc_bits": sum(9 + abs(v) // 128 for v in s1)}


class _Stream:
    def __init__(self, i: int) -> None:
        self.prefix, self.buf, self.ctr, self.used = STREAM_TAG + i.to_bytes(4, "big"), b"", 0, 0

    def read(self, n: int) -> bytes:
        while len(self.buf) < n:
            self.buf += hashlib.shake_256(self.prefix + self.ctr.to_bytes(8, "big")).digest(1024)
            self.ctr += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        self.used += n
        return out


def _prefix() -> Path:
    return Path(os.environ.get("LIBOQS_EXT_PREFIX", ROOT / ".deps" / "liboqs-ext"))


def generate(keys: int = KEYS) -> list[dict]:
    lib = ct.CDLL(str(next(p / "liboqs.so" for p in (_prefix() / "lib", _prefix() / "lib64") if (p / "liboqs.so").exists())))
    lib.OQS_SIG_new.restype = ct.POINTER(_Sig)
    lib.OQS_SIG_new.argtypes = [ct.c_char_p]
    alg = lib.OQS_SIG_new(b"Falcon-padded-512")
    s = alg.contents
    cb_type = ct.CFUNCTYPE(None, ct.c_void_p, ct.c_size_t)
    cur = [None]

    @cb_type
    def fill(addr, count):
        ct.memmove(addr, cur[0].read(count), count)

    lib.OQS_randombytes_custom_algorithm(fill)
    out = []
    try:
        for i in range(keys):
            cur[0] = _Stream(i)
            pk, sk = ct.create_string_buffer(s.length_public_key), ct.create_string_buffer(s.length_secret_key)
            assert lib.OQS_SIG_keypair(alg, pk, sk) == 0
            msg = hashlib.sha256(b"pq-witness FE-1 stand-in sighash" + i.to_bytes(4, "big")).digest()
            sig, n = ct.create_string_buffer(s.length_signature), ct.c_size_t(0)
            assert lib.OQS_SIG_sign(alg, sig, ct.byref(n), msg, len(msg), sk) == 0
            assert n.value == 666
            out.append({"pk": pk.raw, "msg": msg, "sig": sig.raw[:666]})
    finally:
        lib.OQS_randombytes_switch_algorithm(b"system")
        lib.OQS_SIG_free(alg)
    return out


def time_c(samples: list[dict], rounds: int) -> dict:
    lib = next(p for p in (_prefix() / "lib", _prefix() / "lib64") if (p / "liboqs.so").exists())
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "fe1_verify"
        subprocess.check_call(["gcc", "-O2", "-o", str(exe), str(ROOT / "auditor" / "rebuild" / "fe1_verify.c"),
                               f"-I{_prefix() / 'include'}", f"-L{lib}", "-loqs"])
        lines = "".join(f"{x['ke'].hex()} {x['pk'].hex()} {x['msg'].hex()} {x['sig'].hex()} {x['op'].hex()}\n" for x in samples)
        cmd = [str(exe), str(rounds)]
        if hasattr(os, "sched_setaffinity"):
            cmd = ["taskset", "-c", str(min(os.sched_getaffinity(0))), *cmd]
        r = subprocess.run(cmd, input=lines, capture_output=True, text=True, check=True,
                           env=dict(os.environ, LD_LIBRARY_PATH=str(lib)))
    return json.loads(r.stdout)


def run(keys: int = KEYS, rounds: int = 9) -> dict:
    gen = generate(keys)
    samples = []
    for g in gen:
        o = operand(g["pk"], g["msg"], g["sig"])
        samples.append({**g, **o})
    lens = sorted(len(x["op"]) for x in samples)
    weights = [fe1_input_wu(n) for n in lens]
    savings = [FD1_INPUT_WU - w for w in weights]
    sig_digest = hashlib.sha256(b"".join(x["pk"] + x["sig"] for x in samples)).hexdigest()
    timing = time_c(samples, rounds)
    return {
        "status": "measured",
        "what": "Independent rebuild of SIT-BIP-0304 FE-1 operand weights and verification from the normative text; sitoshi code is read, never run.",
        "liboqs": "0.16.0 (.deps/liboqs-ext, scripts/build_additional.sh)",
        "sample": {"keys": keys, "signatures_per_key": 1, "randomness": "SHAKE256(tag || key index) stream via OQS_randombytes_custom_algorithm",
                   "public_keys_and_signatures_sha256": sig_digest,
                   "all_within_norm_bound": all(x["norm"] <= NORM_BOUND for x in samples),
                   "keys_with_zero_ntt_s2_slots": sum(1 for x in samples if x["zero_slots"])},
        "operand_bytes": {"min": lens[0], "median": statistics.median(lens), "max": lens[-1],
                          "histogram": {str(n): lens.count(n) for n in sorted(set(lens))}},
        "fe1_input_wu": {"min": weights[0], "median": statistics.median(weights), "max": weights[-1]},
        "fd1_input_wu": FD1_INPUT_WU,
        "saving_vs_fd1_wu": {"min": min(savings), "median": statistics.median(savings), "max": max(savings)},
        "min_legal_operand": {"bytes": 1 + (N * 9 + 7) // 8, "input_wu": fe1_input_wu(1 + (N * 9 + 7) // 8)},
        "verify": timing,
        "scope": "Sizes are exact for this sample. Timing compares this repository's own FE-1 and stock verifiers (same primitives, unoptimised "
                 "C) on one host; it is not sitoshi's T1069 implementation. Adversarially chosen keys and signatures are not covered.",
    }


SIZE_KEYS = ("sample", "operand_bytes", "fe1_input_wu", "saving_vs_fd1_wu", "min_legal_operand", "fd1_input_wu")


def main() -> None:
    if "--check" in sys.argv:
        committed = json.loads(OUT.read_text(encoding="utf-8"))
        fresh = run(committed["sample"]["keys"], rounds=3)
        diffs = [k for k in SIZE_KEYS if committed.get(k) != fresh.get(k)]
        v = fresh["verify"]
        ok_v = all(v[k] == v["samples"] for k in ("fe1_accepts", "own_stock_accepts", "liboqs_accepts", "operand_bit_flip_rejected",
                                                    "wrong_commitment_rejected", "changed_message_rejected", "cross_sample_rejected"))
        print("falcon_fe1: sizes " + ("exact match" if not diffs else f"differ in {diffs}") + "; verifier controls " + ("pass" if ok_v else "FAIL")
              + f"; this run's FE-1/own-stock median ratio {v['median_ns']['fe1'] / v['median_ns']['own_stock']:.3f} (timing is reported, not compared)")
        raise SystemExit(0 if not diffs and ok_v else 1)
    doc = run()
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: doc[k] for k in ("operand_bytes", "fe1_input_wu", "saving_vs_fd1_wu", "verify")}, indent=1))


if __name__ == "__main__":
    main()
