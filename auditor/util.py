"""Small shared helpers. No measured constants live here."""

from __future__ import annotations

import hashlib
import math
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def percentile_linear(samples: list[int] | list[float], p: float) -> float:
    """Linear interpolation on rank p*(n-1). p is in [0, 100].

    This is the same rank convention as NumPy's default percentile
    (linear, inclusive). The measurement files store raw samples; medians
    and p95 values in the report are recomputed with this function.
    """
    if not samples:
        raise ValueError("percentile of empty sample")
    if not 0 <= p <= 100:
        raise ValueError("p out of range")
    xs = sorted(samples)
    if len(xs) == 1:
        return float(xs[0])
    rank = (p / 100.0) * (len(xs) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return float(xs[lo])
    w = rank - lo
    return float(xs[lo]) * (1.0 - w) + float(xs[hi]) * w


def median(samples: list[int] | list[float]) -> float:
    return percentile_linear(samples, 50)


def message_digest() -> bytes:
    """Fixed 32-byte message used by every signature benchmark.

    This is a fixed SHA-256 digest, kept unchanged so recorded signature
    measurements stay bound to the same 32-byte message. It is not a
    Bitcoin sighash: no transaction is serialized, and no BIP-341 epoch
    byte is applied.
    """
    return bytes.fromhex("bd921e9db745151125114294a206e4985fc2b446a8cceb486c56e1fe994ba387")
