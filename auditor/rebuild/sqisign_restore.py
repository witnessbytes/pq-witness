"""Rebuild of the SIT-BIP-0413 indexed SQIsign restoration (sitoshi Turn 1034) from its written spec.

Spec, read as text from sitoshi's implementation/crypto/sqisign_indexed_recovery_seed_receipt.py (profile v1):
  - fixture seed for wallet w: SHA256(b'PUBLIC SQIsign recovery fixture\\x00' || w as 4-byte big-endian);
  - liboqs key generation for SQIsign-p324-3 draws its randomness from the stream
    SHAKE256(PROFILE || seed || index (4 B BE) || counter (8 B BE)), 1,024 bytes per block, counter from 0,
    with PROFILE = b'Sitoshi/SQIsign-p324-3/recovery-keygen/v1\\x00';
  - enrollment = SHA256(b'Sitoshi/SQIsign/enrollment/v1\\x00' || pk);
  - fixture keys are wallets 0..1 x indexes 0..1; the published receipt digest is SHA256 of the four public keys
    concatenated in (wallet, index) order.
  - restore = regenerate from (seed, index) and sign only if the enrollment matches; a wrong seed (wallet ^ 1) or
    wrong index (index ^ 1) must stop before signing.

This file is written from that text. It loads this repository's own liboqs main build (.deps/liboqs-main, commit
pinned in auditor/bench/additional.py) through ctypes; every key generation runs in a fresh child process, like the
spec's worker. The spend message follows the spec's message() text.

Writes measurements/sqisign_restore.json.
"""

from __future__ import annotations

import ctypes as ct
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from auditor.util import ROOT

OUT = ROOT / "measurements" / "sqisign_restore.json"
MECH = "SQIsign-p324-3"
PROFILE = b"Sitoshi/SQIsign-p324-3/recovery-keygen/v1\x00"
BLOCK = 1024
# Published in sitoshi's Turn 1034 receipt (debates/transcripts/turns_1001_1100.md), liboqs 0.18.0-dev, x86_64.
THEIR_ORDERED_PK_SHA256 = "82ae8cb4b3ad5d85a42f0eb6a3da942c19bb45164b83ce17653ec56cef9182d8"
THEIR_ENTROPY_BYTES = 48
THEIR_SIG_BYTES = 200


def fixture_seed(wallet: int) -> bytes:
    return hashlib.sha256(b"PUBLIC SQIsign recovery fixture\x00" + wallet.to_bytes(4, "big")).digest()


def stream_bytes(seed: bytes, index: int, n: int) -> bytes:
    """The first n bytes of the profile-v1 stream. Reads are a prefix of one stream, so request boundaries do not matter."""
    prefix = PROFILE + seed + index.to_bytes(4, "big")
    out = b""
    counter = 0
    while len(out) < n:
        out += hashlib.shake_256(prefix + counter.to_bytes(8, "big")).digest(BLOCK)
        counter += 1
    return out[:n]


def enrollment(pk: bytes) -> str:
    return hashlib.sha256(b"Sitoshi/SQIsign/enrollment/v1\x00" + pk).hexdigest()


def message(index: int, branch: str) -> bytes:
    txid = hashlib.sha256(b"public funding fixture/" + branch.encode("ascii")).digest()
    payee = hashlib.sha256(b"public recovery destination").digest()
    return hashlib.sha256(b"Sitoshi/recovery-fixture/v1\x00" + index.to_bytes(4, "big") + txid + bytes(4)
                          + (100000).to_bytes(8, "little") + payee).digest()


class _Sig(ct.Structure):
    _fields_ = [("method_name", ct.c_char_p), ("alg_version", ct.c_char_p), ("claimed_nist_level", ct.c_uint8),
                ("euf_cma", ct.c_bool), ("suf_cma", ct.c_bool), ("sig_with_ctx_support", ct.c_bool),
                ("length_public_key", ct.c_size_t), ("length_secret_key", ct.c_size_t), ("length_signature", ct.c_size_t)]


def _lib_path() -> Path:
    prefix = Path(os.environ.get("LIBOQS_MAIN_PREFIX", ROOT / ".deps" / "liboqs-main"))
    return next(p / "liboqs.so" for p in (prefix / "lib", prefix / "lib64") if (p / "liboqs.so").exists())


class Oqs:
    def __init__(self) -> None:
        self.path = _lib_path()
        lib = ct.CDLL(str(self.path))
        lib.OQS_SIG_new.restype = ct.POINTER(_Sig)
        lib.OQS_SIG_new.argtypes = [ct.c_char_p]
        lib.OQS_version.restype = ct.c_char_p
        self.lib = lib
        self.sig = lib.OQS_SIG_new(MECH.encode())
        if not self.sig:
            raise SystemExit(f"{MECH} is not enabled in {self.path}")
        s = self.sig.contents
        self.pk_len, self.sk_len, self.sig_len = s.length_public_key, s.length_secret_key, s.length_signature

    def keypair(self, stream: bytes | None) -> tuple[bytes, bytes, int]:
        used = [0]
        cb_type = ct.CFUNCTYPE(None, ct.c_void_p, ct.c_size_t)

        @cb_type
        def fill(addr, count):
            if used[0] + count > len(stream):
                os._exit(71)
            ct.memmove(addr, stream[used[0]:used[0] + count], count)
            used[0] += count

        if stream is not None:
            self.lib.OQS_randombytes_custom_algorithm(fill)
        pk, sk = ct.create_string_buffer(self.pk_len), ct.create_string_buffer(self.sk_len)
        try:
            if self.lib.OQS_SIG_keypair(self.sig, pk, sk) != 0:
                raise RuntimeError("keypair failed")
        finally:
            if stream is not None and self.lib.OQS_randombytes_switch_algorithm(b"system") != 0:
                raise RuntimeError("could not restore the system RNG")
        return pk.raw, sk.raw, used[0]

    def sign(self, msg: bytes, sk: bytes) -> bytes:
        out, n = ct.create_string_buffer(self.sig_len), ct.c_size_t(0)
        if self.lib.OQS_SIG_sign(self.sig, out, ct.byref(n), msg, len(msg), sk) != 0:
            raise RuntimeError("sign failed")
        return out.raw[:n.value]

    def verify(self, msg: bytes, sig: bytes, pk: bytes) -> bool:
        return self.lib.OQS_SIG_verify(self.sig, msg, len(msg), sig, len(sig), pk) == 0


def worker(job: dict) -> dict:
    """One fresh-process key generation (and, when the enrollment matches, one signature)."""
    oqs = Oqs()
    seed, index = fixture_seed(job["wallet"]), job["index"]
    stream = stream_bytes(seed, index, 1 << 16)
    t0 = time.process_time_ns()
    pk, sk, used = oqs.keypair(stream)
    elapsed = time.process_time_ns() - t0
    r = {"pk": pk.hex(), "enrollment": enrollment(pk), "entropy_bytes": used, "keygen_cpu_ns": elapsed}
    if job.get("expected") is None:
        r["result"] = "enrolled"
    elif r["enrollment"] != job["expected"]:
        r["result"] = "stopped_before_signing"
    else:
        msg = message(index, job["branch"])
        sig = oqs.sign(msg, sk)
        if not oqs.verify(msg, sig, pk):
            raise RuntimeError("restored signer self-check failed")
        r.update(result="signed", signature=sig.hex())
    return r


def _fresh(wallet: int, index: int, expected: str | None = None, branch: str = "old") -> dict:
    job = {"wallet": wallet, "index": index, "expected": expected, "branch": branch}
    run = subprocess.run([sys.executable, "-m", "auditor.rebuild.sqisign_restore", "--worker"], input=json.dumps(job),
                         capture_output=True, text=True, timeout=300, cwd=ROOT)
    if run.returncode != 0:
        raise RuntimeError("worker failed: " + run.stderr[-800:])
    return json.loads(run.stdout.strip().splitlines()[-1])


def run() -> dict:
    oqs = Oqs()
    pairs = [(w, i) for w in range(2) for i in range(2)]
    enrolled = {p: _fresh(*p) for p in pairs}
    ordered = hashlib.sha256(b"".join(bytes.fromhex(enrolled[p]["pk"]) for p in pairs)).hexdigest()
    restores, wrong_seed, wrong_index, failures = [], 0, 0, []
    for wallet, index in pairs:
        orig = enrolled[(wallet, index)]
        pk = bytes.fromhex(orig["pk"])
        for branch, other in (("old", "reissued"), ("reissued", "old")):
            r = _fresh(wallet, index, orig["enrollment"], branch)
            ok = r["result"] == "signed" and r["pk"] == orig["pk"]
            sig = bytes.fromhex(r.get("signature", ""))
            checks = {
                "same_key": ok,
                "verifies": ok and oqs.verify(message(index, branch), sig, pk),
                "rejected_on_other_funding": ok and not oqs.verify(message(index, other), sig, pk),
                "rejected_under_other_wallet_key": ok and not oqs.verify(message(index, branch), sig,
                                                                         bytes.fromhex(enrolled[(wallet ^ 1, index)]["pk"])),
            }
            if not all(checks.values()):
                failures.append({"wallet": wallet, "index": index, "branch": branch, **checks})
            restores.append({"wallet": wallet, "index": index, "branch": branch, "signature_bytes": len(sig),
                             "keygen_entropy_bytes": r["entropy_bytes"], **checks})
        for ww, wi in ((wallet ^ 1, index), (wallet, index ^ 1)):
            r = _fresh(ww, wi, orig["enrollment"], "reissued")
            stopped = r["result"] == "stopped_before_signing" and "signature" not in r
            if ww != wallet:
                wrong_seed += stopped
            else:
                wrong_index += stopped
    # Control: the same key generation without the custom stream (system RNG) must give a different key each time.
    sys_keys = {oqs.keypair(None)[0] for _ in range(2)}
    src = ROOT / ".deps" / "liboqs-main-src"
    commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() or None
    return {
        "status": "measured",
        "what": "Independent rebuild of sitoshi's SQIsign indexed-seed restoration (SIT-BIP-0413, Turn 1034) from the spec text in "
                "implementation/crypto/sqisign_indexed_recovery_seed_receipt.py. sitoshi code is read, never run.",
        "mechanism": MECH,
        "liboqs": {"version": oqs.lib.OQS_version().decode(), "commit": commit,
                   "build": "scripts/build_additional.sh (liboqs main, OQS_DIST_BUILD=OFF)"},
        "lengths": {"public_key": oqs.pk_len, "signature_max": oqs.sig_len},
        "enrollments": len(enrolled),
        "ordered_public_keys_sha256": ordered,
        "their_ordered_public_keys_sha256": THEIR_ORDERED_PK_SHA256,
        "matches_their_published_keys": ordered == THEIR_ORDERED_PK_SHA256,
        "entropy_bytes_per_keygen": sorted({r["entropy_bytes"] for r in enrolled.values()}),
        "restores": restores,
        "verified_restores": sum(1 for r in restores if r["same_key"] and r["verifies"] and r["rejected_on_other_funding"]
                                 and r["rejected_under_other_wallet_key"]),
        "wrong_seed_stops": wrong_seed,
        "wrong_index_stops": wrong_index,
        "failures": failures,
        "system_rng_control_distinct_keys": len(sys_keys),
        "scope": "One x86_64 Linux host, this repository's liboqs main build (not the build sitoshi used). Fixture seeds are public. "
                 "Key timing is not recorded as a claim. This tests determinism of the stated stream-to-key mapping and the enrollment gate, "
                 "not SQIsign security or wallet backup.",
    }


def check() -> int:
    """Rerun and compare with the committed file exactly."""
    committed = json.loads(OUT.read_text(encoding="utf-8"))
    fresh = run()
    diffs = sorted(k for k in set(committed) | set(fresh) if committed.get(k) != fresh.get(k))
    print("sqisign_restore: " + ("exact match" if not diffs else f"differs in {diffs}"))
    return 1 if diffs else 0


def main() -> None:
    if "--worker" in sys.argv:
        print(json.dumps(worker(json.loads(sys.stdin.read()))))
        return
    if "--check" in sys.argv:
        raise SystemExit(check())
    doc = run()
    OUT.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{OUT.relative_to(ROOT)}: match={doc['matches_their_published_keys']} restores={doc['verified_restores']}/8 "
          f"wrong_seed={doc['wrong_seed_stops']} wrong_index={doc['wrong_index_stops']}")


if __name__ == "__main__":
    main()
