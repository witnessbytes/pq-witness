"""Drive the C liboqs harness and write measurements/liboqs.json.

The JSON stores every sample. Medians and p95 values are derived later
with auditor.util.percentile_linear so the report cannot drift from the
samples.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path

from auditor.util import ROOT, message_digest

MEASUREMENT = ROOT / "measurements" / "liboqs.json"
BINARY = ROOT / "build" / "oqs_bench"

# Full run. SLH-DSA parameter sets with multi-hundred-millisecond signing
# get fewer iterations; the file records the count.
FULL_ALGS = [
    ("ML-DSA-44", 31),
    ("ML-DSA-65", 31),
    ("ML-DSA-87", 31),
    ("Falcon-512", 31),
    ("Falcon-1024", 21),
    ("Falcon-padded-512", 31),
    ("Falcon-padded-1024", 21),
    ("SLH_DSA_PURE_SHA2_128F", 21),
    ("SLH_DSA_PURE_SHA2_128S", 15),
    ("SLH_DSA_PURE_SHA2_192S", 9),
    ("SLH_DSA_PURE_SHA2_256S", 7),
]


def _prefix() -> Path:
    env = os.environ.get("LIBOQS_PREFIX")
    if env:
        return Path(env)
    for candidate in (Path("/opt/liboqs"), ROOT / ".deps" / "liboqs"):
        if (candidate / "lib" / "liboqs.so").exists() or (candidate / "lib64" / "liboqs.so").exists():
            return candidate
    raise SystemExit("liboqs not found. Build it with scripts/build_liboqs.sh or set LIBOQS_PREFIX.")


def _lib_dir(prefix: Path) -> Path:
    for name in ("lib", "lib64"):
        if (prefix / name / "liboqs.so").exists():
            return prefix / name
    raise SystemExit(f"liboqs.so not under {prefix}")


def ensure_binary(prefix: Path) -> Path:
    BINARY.parent.mkdir(parents=True, exist_ok=True)
    src = ROOT / "auditor" / "bench" / "oqs_bench.c"
    cmd = [
        "gcc",
        "-O2",
        "-o",
        str(BINARY),
        str(src),
        f"-I{prefix / 'include'}",
        f"-L{_lib_dir(prefix)}",
        "-loqs",
    ]
    subprocess.check_call(cmd)
    return BINARY


def _host() -> dict:
    cpu = {}
    cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
    for line in cpuinfo.splitlines():
        if line.startswith("model name"):
            cpu["model_name"] = line.split(":", 1)[1].strip()
            break
    flags = []
    for line in cpuinfo.splitlines():
        if line.startswith("flags"):
            have = set(line.split(":", 1)[1].split())
            flags = sorted(have & {"avx2", "avx512f", "sha_ni", "aes"})
            break
    lscpu = ""
    if shutil.which("lscpu"):
        lscpu = subprocess.check_output(["lscpu"], text=True, errors="replace")
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu": cpu,
        "isa_flags_of_interest": flags,
        "lscpu": lscpu,
    }


def _liboqs_git() -> dict[str, str]:
    import subprocess as sp

    for src in (Path("/tmp/liboqs"), ROOT / ".deps" / "liboqs-src"):
        if (src / ".git").exists():
            commit = sp.check_output(["git", "-C", str(src), "rev-parse", "HEAD"], text=True).strip()
            tag_run = sp.run(
                ["git", "-C", str(src), "describe", "--tags", "--exact-match"],
                text=True,
                capture_output=True,
            )
            tag = tag_run.stdout.strip() if tag_run.returncode == 0 else None
            return {"liboqs_git_commit": commit, "liboqs_git_tag": tag, "liboqs_git_dir": str(src)}
    return {
        "liboqs_git_commit": None,
        "liboqs_git_note": "Source checkout not present next to this run; trust OQS_version() in this file.",
    }


def _cmake_flags(prefix: Path) -> dict[str, str]:
    # The install prefix does not keep CMakeCache. Record the flags the
    # rebuild script uses; if a cache is next to a known build dir, prefer it.
    cache_candidates = [Path("/tmp/liboqs/build/CMakeCache.txt"), ROOT / ".deps" / "liboqs-build" / "CMakeCache.txt"]
    interesting = [
        "CMAKE_BUILD_TYPE",
        "OQS_DIST_BUILD",
        "OQS_USE_OPENSSL",
        "OQS_ENABLE_SIG_ML_DSA",
        "OQS_ENABLE_SIG_FALCON",
        "OQS_ENABLE_SIG_SLH_DSA",
    ]
    found: dict[str, str] = {}
    for cache in cache_candidates:
        if not cache.is_file():
            continue
        for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
            for key in interesting:
                if line.startswith(key + ":"):
                    found[key] = line.split("=", 1)[-1]
        if found:
            found["cache"] = str(cache)
            break
    found["install_prefix"] = str(prefix)
    return found


def run(algs: list[tuple[str, int]], warmup: int = 2) -> dict:
    prefix = _prefix()
    binary = ensure_binary(prefix)
    msg = message_digest()
    cmd = [str(binary), "--message-hex", msg.hex(), "--warmup", str(warmup)]
    for name, runs in algs:
        cmd.extend(["--alg", name, str(runs)])
    env = os.environ.copy()
    lib = str(_lib_dir(prefix))
    env["LD_LIBRARY_PATH"] = lib + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
    proc = subprocess.run(cmd, check=True, capture_output=True, env=env)
    # The harness writes progress to stderr and JSON to stdout.
    if proc.stderr:
        print(proc.stderr.decode("utf-8", errors="replace"), end="")
    payload = json.loads(proc.stdout.decode("utf-8"))
    payload.update(
        {
            "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "message_sha256": msg.hex(),
            "message_note": "SHA-256 of the ASCII label in auditor.util.message_digest. Not a Bitcoin sighash.",
            "percentile_method": "linear interpolation on rank p*(n-1); see auditor.util.percentile_linear",
            "host": _host(),
            "build": _cmake_flags(prefix),
            **_liboqs_git(),
        }
    )
    return payload


def adopt(raw_path: Path, out: Path) -> None:
    """Attach host metadata to a JSON document the C harness already wrote."""
    payload = json.loads(raw_path.read_text(encoding="utf-8"))
    prefix = _prefix()
    msg = message_digest()
    payload.update(
        {
            "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "message_sha256": msg.hex(),
            "message_note": "SHA-256 of the ASCII label in auditor.util.message_digest. Not a Bitcoin sighash.",
            "percentile_method": "linear interpolation on rank p*(n-1); see auditor.util.percentile_linear",
            "host": _host(),
            "build": _cmake_flags(prefix),
            **_liboqs_git(),
        }
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    print(f"wrote {out}")


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--ci", action="store_true", help="ML-DSA-44 only, 3 measured runs")
    parser.add_argument("--adopt", type=Path, default=None, help="Wrap an existing harness JSON instead of re-running")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    if args.adopt is not None:
        adopt(args.adopt, args.out or MEASUREMENT)
        return
    if args.ci:
        algs = [("ML-DSA-44", 3)]
        out = args.out or (ROOT / "build" / "ci-oqs.json")
    else:
        algs = FULL_ALGS
        out = args.out or MEASUREMENT
    payload = run(algs)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
