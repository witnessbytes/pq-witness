"""Measure MAYO, CROSS and SQIsign: NIST additional-signature round-2 candidates, not standards.

- MAYO and CROSS come from liboqs 0.16.0 (the same release as measurements/liboqs.json), built with
  scripts/build_additional.sh into .deps/liboqs-ext and timed by the same C harness (oqs_bench.c).
  ML-DSA-44 and Falcon-padded-512 are timed again in the same run so the rows share one host and one build.
- liboqs 0.16.0 has no SQIsign, so SQIsign comes from the official reference implementation
  (github.com/SQISign/the-sqisign, tag nist-v2), SQISIGN_BUILD_TYPE=ref with the bundled mini-gmp,
  timed by auditor/bench/sqisign_bench.c through its NIST API.

Writes measurements/additional_sigs.json with every sample.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

from auditor.bench.run_oqs import _host
from auditor.util import ROOT, message_digest

OUT = ROOT / "measurements" / "additional_sigs.json"
DEPS = ROOT / ".deps"
OQS_COMMIT = "5a1a854b0dc9f2141bdc771c555ee60c37950183"
SQI_COMMIT = "91e9e464fe5400192d13e1f9240cbf180200a103"
SQI_TAG = "nist-v2"

LIBOQS_ALGS = [
    ("MAYO-1", 31), ("MAYO-2", 31), ("MAYO-3", 21), ("MAYO-5", 15),
    ("cross-rsdp-128-small", 15), ("cross-rsdp-128-balanced", 15), ("cross-rsdp-128-fast", 15),
    ("cross-rsdpg-128-small", 15), ("cross-rsdpg-128-balanced", 15), ("cross-rsdpg-128-fast", 15),
    ("ML-DSA-44", 31), ("Falcon-padded-512", 31),
]
SQI_LEVELS = [("lvl1", 15), ("lvl3", 9), ("lvl5", 7)]


def _git(path: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(path), *args], text=True).strip()


def run_liboqs() -> dict:
    prefix = Path(os.environ.get("LIBOQS_EXT_PREFIX", DEPS / "liboqs-ext"))
    lib = next(p for p in (prefix / "lib", prefix / "lib64") if (p / "liboqs.so").exists())
    binary = ROOT / "build" / "oqs_bench_ext"
    binary.parent.mkdir(parents=True, exist_ok=True)
    subprocess.check_call(["gcc", "-O2", "-o", str(binary), str(ROOT / "auditor" / "bench" / "oqs_bench.c"), f"-I{prefix / 'include'}", f"-L{lib}", "-loqs"])
    cmd = [str(binary), "--message-hex", message_digest().hex(), "--warmup", "2"]
    for name, runs in LIBOQS_ALGS:
        cmd += ["--alg", name, str(runs)]
    env = dict(os.environ, LD_LIBRARY_PATH=str(lib))
    doc = json.loads(subprocess.run(cmd, check=True, capture_output=True, env=env).stdout)
    src = DEPS / "liboqs-ext-src"
    doc["git_commit"] = _git(src, "rev-parse", "HEAD") if (src / ".git").exists() else None
    if doc["git_commit"] not in (None, OQS_COMMIT):
        raise SystemExit(f"liboqs checkout {doc['git_commit']} is not 0.16.0 ({OQS_COMMIT})")
    doc["build"] = "scripts/build_additional.sh: CMAKE_BUILD_TYPE=Release, OQS_DIST_BUILD=OFF, OQS_USE_OPENSSL=OFF, OQS_MINIMAL_BUILD of the timed algorithms"
    return doc


SQI_LIBS = [
    "src/libsqisign_{v}_nistapi.a", "src/libsqisign_{v}.a", "src/signature/ref/{v}/libsqisign_signature_{v}.a",
    "src/verification/ref/{v}/libsqisign_verification_{v}.a", "src/id2iso/ref/{v}/libsqisign_id2iso_{v}.a",
    "src/quaternion/ref/generic/libsqisign_quaternion_generic.a", "src/hd/ref/{v}/libsqisign_hd_{v}.a",
    "src/ec/ref/{v}/libsqisign_ec_{v}.a", "src/gf/ref/{v}/libsqisign_gf_{v}.a", "src/mp/ref/generic/libsqisign_mp_generic.a",
    "src/precomp/ref/{v}/libsqisign_precomp_{v}.a", "libGMP.a", "src/common/generic/libsqisign_common_sys.a",
]
SQI_DEFINES = ["-DENABLE_SIGN", "-DGMP_LIMB_BITS=64", "-DHAVE_UINT128", "-DMINI_GMP", "-DRADIX_64", "-DSQISIGN_BUILD_TYPE_REF",
               "-DSQISIGN_GF_IMPL_REF", "-DTARGET_AMD64", "-DTARGET_OS_UNIX", "-DNDEBUG"]


def run_sqisign() -> dict:
    src, bld = DEPS / "sqisign-src", DEPS / "sqisign-bld"
    commit = _git(src, "rev-parse", "HEAD")
    if commit != SQI_COMMIT:
        raise SystemExit(f"SQIsign checkout {commit} is not {SQI_TAG} ({SQI_COMMIT})")
    rows = []
    for v, runs in SQI_LEVELS:
        binary = ROOT / "build" / f"sqisign_bench_{v}"
        cmd = ["gcc", "-O3", "-std=gnu11", "-flto=auto", *SQI_DEFINES, f"-DSQISIGN_VARIANT={v}", f"-I{src / 'include'}",
               f"-I{src / 'src' / 'nistapi' / v}", "-o", str(binary), str(ROOT / "auditor" / "bench" / "sqisign_bench.c"),
               *[str(bld / p.format(v=v)) for p in SQI_LIBS], "-lm"]
        subprocess.run(cmd, check=True, capture_output=True)
        rows.append(json.loads(subprocess.run([str(binary), str(runs), "1"], check=True, capture_output=True).stdout))
    return {"implementation": "official SQIsign reference implementation (NIST round 2 submission)", "repository": "https://github.com/SQISign/the-sqisign",
            "tag": SQI_TAG, "git_commit": commit, "build": "SQISIGN_BUILD_TYPE=ref, CMAKE_BUILD_TYPE=Release, GMP_LIBRARY=MINI (bundled mini-gmp); "
            "the optimized and broadwell builds were not timed", "clock": "CLOCK_MONOTONIC", "results": rows}


def main() -> None:
    doc = {
        "status": "measured",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "label": "MAYO, CROSS and SQIsign are candidates in NIST's additional digital-signature process; the implementations measured here are their round-2 versions. They are not NIST standards.",
        "message_sha256": message_digest().hex(),
        "host": _host(),
        "liboqs": run_liboqs(),
        "sqisign": run_sqisign(),
    }
    OUT.write_text(json.dumps(doc) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
