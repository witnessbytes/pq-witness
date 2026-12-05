"""Run inside SageMath with malb/lattice-estimator on sys.path. Prints one JSON object.

Parameter sets:
- the estimator's own `schemes` module (Dilithium2_MSIS_StrUnf, Dilithium2_MSIS_WkUnf, Falcon512_Unf, Falcon512_SKR);
- ML-DSA-44 key recovery as MLWE, built here from FIPS 204 Table 1 (k = l = 4, eta = 2, q = 8380417):
  n = 256*4, secret and error uniform on [-2, 2], m = 256*4 samples.

Every attack the estimator returns is kept, with log2 of its `rop` cost. This file is run by
auditor/lattice/run.py; it is not imported by the auditor package.
"""
import json
import math
import sys
import time

sys.path.insert(0, sys.argv[1])

from sage.all import oo  # noqa: E402
from estimator import LWE, NTRU, SIS, ND, schemes  # noqa: E402
from estimator.lwe_parameters import LWEParameters  # noqa: E402

MLDSA44_LWE = LWEParameters(n=256 * 4, q=8380417, Xs=ND.Uniform(-2, 2), Xe=ND.Uniform(-2, 2), m=256 * 4, tag="ML-DSA-44 key recovery (MLWE, k=l=4, eta=2)")

JOBS = [
    ("ML-DSA-44", "forgery, strong unforgeability (MSIS)", "SIS", schemes.Dilithium2_MSIS_StrUnf),
    ("ML-DSA-44", "forgery, weak unforgeability (MSIS)", "SIS", schemes.Dilithium2_MSIS_WkUnf),
    ("ML-DSA-44", "key recovery (MLWE)", "LWE", MLDSA44_LWE),
    ("Falcon-512", "forgery (SIS)", "SIS", schemes.Falcon512_Unf),
    ("Falcon-512", "key recovery (NTRU)", "NTRU", schemes.Falcon512_SKR),
]


def _log2(x):
    try:
        x = float(x)
    except Exception:
        return None
    if x == float("inf"):
        return None
    return round(math.log2(x), 1) if x > 0 else None


def run(which):
    out = []
    for scheme, problem, kind, params in JOBS:
        if which and scheme not in which:
            continue
        t0 = time.time()
        est = {"LWE": LWE, "SIS": SIS, "NTRU": NTRU}[kind].estimate(params, jobs=1)
        attacks = {}
        for name, cost in est.items():
            d = dict(cost)
            attacks[name] = {"log2_rop": _log2(d.get("rop")), "beta": int(d["beta"]) if "beta" in d and d["beta"] is not None and d["beta"] != oo else None}
        finite = [a["log2_rop"] for a in attacks.values() if a["log2_rop"] is not None]
        out.append({"scheme": scheme, "problem": problem, "estimator_call": f"{kind}.estimate", "params_tag": str(getattr(params, "tag", "")), "params": repr(params),
                    "attacks": attacks, "min_log2_rop": min(finite) if finite else None,
                    "cheapest_attack": min(((a["log2_rop"], n) for n, a in attacks.items() if a["log2_rop"] is not None), default=(None, None))[1],
                    "seconds": round(time.time() - t0, 1)})
    return out


if __name__ == "__main__":
    from sage.version import version

    print(json.dumps({"sage_version": version, "results": run(sys.argv[2:])}))
