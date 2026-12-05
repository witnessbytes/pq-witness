"""Host driver: run auditor/lattice/sage_estimate.py inside the pinned SageMath image against the pinned
malb/lattice-estimator checkout, and write measurements/lattice_estimates.json.

    python -m auditor.lattice.run [--estimator .deps/lattice-estimator] [--engine podman|docker]

The container runs with --network=none and read-only mounts. The estimator checkout must be at ESTIMATOR_COMMIT.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from auditor.util import ROOT

ESTIMATOR_REPO = "https://github.com/malb/lattice-estimator"
ESTIMATOR_COMMIT = "67e4e7d7f658b572128c22698a0fb6226e1e8358"
SAGE_IMAGE = "docker.io/sagemath/sagemath:10.10"
SAGE_DIGEST = "sha256:4562582e9da21605ce1507932effb548d44888ed9e35ec768616049e6776391d"
OUT = ROOT / "measurements" / "lattice_estimates.json"


def image_ref() -> str:
    return f"docker.io/sagemath/sagemath@{SAGE_DIGEST}"


def ensure_estimator(path: Path) -> str:
    if not path.exists():
        subprocess.run(["git", "clone", "-q", ESTIMATOR_REPO, str(path)], check=True)
        subprocess.run(["git", "-C", str(path), "checkout", "-q", ESTIMATOR_COMMIT], check=True)
    head = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
    if head != ESTIMATOR_COMMIT:
        raise SystemExit(f"lattice-estimator is at {head}, expected {ESTIMATOR_COMMIT}")
    if subprocess.run(["git", "-C", str(path), "status", "--porcelain"], capture_output=True, text=True).stdout.strip():
        raise SystemExit("lattice-estimator checkout has local changes")
    return head


def last_json_line(stdout: str) -> dict:
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise ValueError("no JSON line in estimator output")


def run(estimator: Path, engine: str, schemes: list[str]) -> dict:
    commit = ensure_estimator(estimator)
    harness = ROOT / "auditor" / "lattice"
    cmd = [engine, "run", "--rm", "--network=none", "-v", f"{estimator.resolve()}:/est:ro,Z", "-v", f"{harness}:/h:ro,Z", image_ref(),
           "sage -python /h/sage_estimate.py /est " + " ".join(f"'{s}'" for s in schemes)]
    t0 = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=4 * 3600)
    if proc.returncode != 0:
        raise SystemExit(f"sage run failed ({proc.returncode}):\n{proc.stderr[-3000:]}")
    res = last_json_line(proc.stdout)
    return {
        "status": "measured",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "estimator": {"repo": ESTIMATOR_REPO, "git_commit": commit},
        "sage": {"image": SAGE_IMAGE, "digest": SAGE_DIGEST, "version": res.get("sage_version")},
        "cost_model": "estimator defaults (rop = estimated ring operations under its default reduction cost model); jobs=1",
        "wall_seconds": round(time.time() - t0, 1),
        "results": res["results"],
    }


def comparable(doc: dict) -> dict:
    """Everything except wall-clock fields."""
    return {"estimator": doc["estimator"], "sage": doc["sage"],
            "results": [{k: v for k, v in r.items() if k != "seconds"} for r in doc["results"]]}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--estimator", default=str(ROOT / ".deps" / "lattice-estimator"))
    ap.add_argument("--engine", default=os.environ.get("PQW_CONTAINER_ENGINE") or shutil.which("podman") or shutil.which("docker") or "docker")
    ap.add_argument("--check", action="store_true", help="compare with the committed measurement instead of writing it; exit 1 on any difference")
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("schemes", nargs="*", help="limit to these schemes (ML-DSA-44, Falcon-512)")
    a = ap.parse_args(argv)
    doc = run(Path(a.estimator), a.engine, a.schemes)
    if a.check:
        ref = json.loads(OUT.read_text(encoding="utf-8"))
        if comparable(ref) != comparable(doc):
            print(json.dumps({"committed": comparable(ref), "fresh": comparable(doc)}, indent=1))
            raise SystemExit("lattice: MISMATCH against measurements/lattice_estimates.json")
        print(f"lattice: {len(doc['results'])} estimates match measurements/lattice_estimates.json exactly")
        return
    Path(a.out).write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
