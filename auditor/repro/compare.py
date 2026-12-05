"""Comparison helpers and the tolerance policy for the reproduction run.

Policy (docs/REPRODUCE.md, "Tolerance policy"):

- exact: deterministic values must be equal after removing fields named in VOLATILE (time stamps, host records,
  absolute paths, proof-of-work nonces). JSON numbers compare with ==, strings byte for byte. A mismatch fails.
- band: wall-clock timings. The ratio fresh / committed is reported with the band [BAND_LOW, BAND_HIGH]. Timings
  are never gated: a value outside the band is reported as "outside band", not as a failure, because they depend on
  the host.
- info: recorded for the reader (pins, versions, counts), not compared.
"""

from __future__ import annotations

from typing import Any

BAND_LOW = 0.5
BAND_HIGH = 2.0

VOLATILE = {
    "generated_at_utc", "host", "lscpu", "platform", "python", "liboqs_git_dir", "liboqs_git_note", "cache", "install_prefix",
    "binary", "binary_sha256", "snapshot_path",
}


def strip(obj: Any, drop: set[str] = VOLATILE) -> Any:
    if isinstance(obj, dict):
        return {k: strip(v, drop) for k, v in obj.items() if k not in drop}
    if isinstance(obj, list):
        return [strip(v, drop) for v in obj]
    return obj


def diff(a: Any, b: Any, path: str = "$", limit: int = 25) -> list[dict]:
    """Structural differences between committed (a) and fresh (b); at most `limit` entries."""
    out: list[dict] = []

    def walk(x, y, p):
        if len(out) >= limit:
            return
        if type(x) is not type(y) and not (isinstance(x, (int, float)) and isinstance(y, (int, float)) and not isinstance(x, bool)):
            out.append({"path": p, "committed": _short(x), "fresh": _short(y)})
        elif isinstance(x, dict):
            for k in sorted(set(x) | set(y)):
                if k not in x or k not in y:
                    out.append({"path": f"{p}.{k}", "committed": _short(x.get(k, "<absent>")), "fresh": _short(y.get(k, "<absent>"))})
                else:
                    walk(x[k], y[k], f"{p}.{k}")
        elif isinstance(x, list):
            if len(x) != len(y):
                out.append({"path": p, "committed": f"list of {len(x)}", "fresh": f"list of {len(y)}"})
            for i, (u, v) in enumerate(zip(x, y)):
                walk(u, v, f"{p}[{i}]")
        elif x != y:
            out.append({"path": p, "committed": _short(x), "fresh": _short(y)})

    walk(a, b, path)
    return out


def _short(v: Any) -> Any:
    s = repr(v)
    return v if len(s) <= 120 else s[:117] + "..."


def band(committed: float | None, fresh: float | None) -> dict:
    if not committed or fresh is None:
        return {"committed": committed, "fresh": fresh, "ratio": None, "within_band": None}
    ratio = fresh / committed
    return {"committed": committed, "fresh": fresh, "ratio": round(ratio, 3), "within_band": BAND_LOW <= ratio <= BAND_HIGH}
