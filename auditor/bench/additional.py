"""Measure MAYO, CROSS and SQIsign (none a NIST standard; MAYO and SQIsign are round-3 candidates, CROSS was eliminated after round 2).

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
LABEL = ("None of these is a NIST standard. MAYO and SQIsign are third-round candidates in NIST's additional digital-signature process "
         "(NIST IR 8610, May 2026); CROSS was eliminated after the second round. The MAYO (liboqs 0.16.0), CROSS (liboqs 0.16.0) and "
         "SQIsign nist-v2 code measured here are second-round versions; SQIsign-p324-3/p500-27/p664-17 (liboqs main) are the round-3 parameter sets.")

LIBOQS_ALGS = [
    ("MAYO-1", 31), ("MAYO-2", 31), ("MAYO-3", 21), ("MAYO-5", 15),
    ("cross-rsdp-128-small", 15), ("cross-rsdp-128-balanced", 15), ("cross-rsdp-128-fast", 15),
    ("cross-rsdpg-128-small", 15), ("cross-rsdpg-128-balanced", 15), ("cross-rsdpg-128-fast", 15),
    ("ML-DSA-44", 31), ("Falcon-padded-512", 31),
]
SQI_LEVELS = [("lvl1", 15), ("lvl3", 9), ("lvl5", 7)]
# SQIsign round 3 (spec v3.0, new primes) exists only on liboqs main, not in any liboqs release yet. It is the parameter
# set sitoshi's code names ("SQIsign-p324-3"). Pinned to one main commit; built by scripts/build_additional.sh.
OQS_MAIN_COMMIT = "c6afe364978323eedd045038c94035ecb00cec38"
OQS_MAIN_ALGS = [("SQIsign-p324-3", 15), ("SQIsign-p500-27", 9), ("SQIsign-p664-17", 7)]


def _git(path: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(path), *args], text=True).strip()


def run_liboqs(runs_override: int | None = None, prefix: Path | None = None, algs: list | None = None, src: Path | None = None,
               commit: str = OQS_COMMIT, binary_name: str = "oqs_bench_ext") -> dict:
    prefix = prefix or Path(os.environ.get("LIBOQS_EXT_PREFIX", DEPS / "liboqs-ext"))
    lib = next(p for p in (prefix / "lib", prefix / "lib64") if (p / "liboqs.so").exists())
    binary = ROOT / "build" / binary_name
    binary.parent.mkdir(parents=True, exist_ok=True)
    subprocess.check_call(["gcc", "-O2", "-o", str(binary), str(ROOT / "auditor" / "bench" / "oqs_bench.c"), f"-I{prefix / 'include'}", f"-L{lib}", "-loqs"])
    cmd = [str(binary), "--message-hex", message_digest().hex(), "--warmup", "2"]
    for name, runs in algs or LIBOQS_ALGS:
        cmd += ["--alg", name, str(runs_override or runs)]
    env = dict(os.environ, LD_LIBRARY_PATH=str(lib))
    doc = json.loads(subprocess.run(cmd, check=True, capture_output=True, env=env).stdout)
    src = src or DEPS / "liboqs-ext-src"
    doc["git_commit"] = _git(src, "rev-parse", "HEAD") if (src / ".git").exists() else None
    if doc["git_commit"] not in (None, commit):
        raise SystemExit(f"liboqs checkout {doc['git_commit']} is not the pinned {commit}")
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


def run_sqisign(runs_override: int | None = None) -> dict:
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
        rows.append(json.loads(subprocess.run([str(binary), str(runs_override or runs), "1"], check=True, capture_output=True).stdout))
    return {"implementation": "official SQIsign reference implementation (NIST round 2 submission)", "repository": "https://github.com/SQISign/the-sqisign",
            "tag": SQI_TAG, "git_commit": commit, "build": "SQISIGN_BUILD_TYPE=ref, CMAKE_BUILD_TYPE=Release, GMP_LIBRARY=MINI (bundled mini-gmp); "
            "the optimized and broadwell builds were not timed", "clock": "CLOCK_MONOTONIC", "results": rows}


def run_liboqs_main(runs_override: int | None = None) -> dict:
    doc = run_liboqs(runs_override, prefix=Path(os.environ.get("LIBOQS_MAIN_PREFIX", DEPS / "liboqs-main")), algs=OQS_MAIN_ALGS,
                     src=DEPS / "liboqs-main-src", commit=OQS_MAIN_COMMIT, binary_name="oqs_bench_main")
    doc["build"] = ("scripts/build_additional.sh: liboqs main (unreleased) at the pinned commit, CMAKE_BUILD_TYPE=Release, OQS_DIST_BUILD=OFF "
                    "(so the broadwell SQIsign code is used when the CPU has the flags), OQS_MINIMAL_BUILD of the three SQIsign sets")
    return doc


SIZE_KEYS = ("length_public_key", "length_secret_key", "length_signature", "length_signature_max")


def sizes(doc: dict) -> dict:
    out = {}
    for r in doc["liboqs"]["results"] + doc["sqisign"]["results"] + (doc.get("liboqs_main") or {}).get("results", []):
        out[r["algorithm"]] = {k: r[k] for k in SIZE_KEYS if k in r}
        if "tampered_signatures_tried" in r:
            out[r["algorithm"]]["tamper_all_rejected"] = r["tampered_signatures_rejected"] == r["tampered_signatures_tried"] > 0
    return out


def check() -> int:
    """Rebuild-and-compare for CI: three runs per scheme, compare sizes (and SQIsign tamper rejection) exactly."""
    fresh = {"liboqs": run_liboqs(3), "sqisign": run_sqisign(2), "liboqs_main": run_liboqs_main(2)}
    ref = json.loads(OUT.read_text(encoding="utf-8"))
    a, b = sizes(ref), sizes(fresh)
    if a != b:
        print(json.dumps({"committed": a, "fresh": b}, indent=1))
        print("additional-sigs: size MISMATCH")
        return 1
    print(f"additional-sigs: sizes of {len(b)} schemes match measurements/additional_sigs.json")
    return 0


def main() -> None:
    import sys

    if "--check" in sys.argv[1:]:
        raise SystemExit(check())
    if "--only-main" in sys.argv[1:]:
        # Add or replace only the liboqs-main SQIsign section, leaving the other committed samples untouched.
        doc = json.loads(OUT.read_text(encoding="utf-8"))
        doc["liboqs_main"] = run_liboqs_main()
        doc["liboqs_main"]["generated_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        doc["label"] = LABEL
        OUT.write_text(json.dumps(doc) + "\n", encoding="utf-8")
        print(f"wrote {OUT} (liboqs_main only)")
        return
    doc = {
        "status": "measured",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "label": LABEL,
        "message_sha256": message_digest().hex(),
        "host": _host(),
        "liboqs": run_liboqs(),
        "sqisign": run_sqisign(),
        "liboqs_main": run_liboqs_main(),
    }
    OUT.write_text(json.dumps(doc) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
