"""ECDSA DER signature lengths from libsecp256k1 (coincurve).

Legacy and segwit-v0 inputs carry a DER-encoded ECDSA signature plus one
sighash byte. Its length depends on the leading bits of r and s. This
script signs N deterministic (key, message) pairs with RFC 6979 nonces and
counts the lengths. libsecp256k1 always returns low-s signatures (BIP-62/146
policy). The low-R subset is the distribution a wallet gets when it re-signs
until r < 2^255, as Bitcoin Core's wallet does; rejection sampling and
filtering give the same distribution.

Deterministic: the same N and seed give the same counts on any host.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections import Counter

from auditor.util import ROOT

OUT = ROOT / "measurements" / "ecdsa_der_lengths.json"
N = 20_000
SEED = b"pq-witness ecdsa length v1"
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _parse_der(sig: bytes) -> tuple[int, int]:
    assert sig[0] == 0x30 and sig[2] == 0x02
    rlen = sig[3]
    r = int.from_bytes(sig[4 : 4 + rlen], "big")
    assert sig[4 + rlen] == 0x02
    slen = sig[5 + rlen]
    s = int.from_bytes(sig[6 + rlen : 6 + rlen + slen], "big")
    return r, s


def run(n: int = N) -> dict:
    import coincurve
    from coincurve import PrivateKey

    all_lens: Counter[int] = Counter()
    low_r: Counter[int] = Counter()
    high_s = 0
    for i in range(n):
        k = hashlib.sha256(SEED + b"key" + i.to_bytes(4, "big")).digest()
        msg = hashlib.sha256(SEED + b"msg" + i.to_bytes(4, "big")).digest()
        priv = PrivateKey(k)
        der = priv.sign(msg, hasher=None)
        if not priv.public_key.verify(der, msg, hasher=None):
            raise RuntimeError("verify failed")
        r, s = _parse_der(der)
        if s > ORDER // 2:
            high_s += 1
        length = len(der) + 1  # plus the sighash byte carried in the script or witness
        all_lens[length] += 1
        if r < 2**255:
            low_r[length] += 1

    def summary(c: Counter[int]) -> dict:
        total = sum(c.values())
        return {
            "count": total,
            "lengths_with_sighash": {str(k): c[k] for k in sorted(c)},
            "min": min(c),
            "max": max(c),
            "mean": round(sum(k * v for k, v in c.items()) / total, 4),
        }

    return {
        "status": "measured",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "library": "coincurve (libsecp256k1)",
        "coincurve_version": getattr(coincurve, "__version__", "unknown"),
        "method": "sign N deterministic (key, message) pairs with RFC 6979 nonces; count DER length plus 1 sighash byte",
        "n": n,
        "seed": SEED.decode(),
        "high_s_signatures": high_s,
        "all": summary(all_lens),
        "low_r": summary(low_r),
        "note": "low_r is the subset with r < 2^255, the distribution of a wallet that grinds R as Bitcoin Core's wallet does.",
    }


def main() -> None:
    doc = run()
    OUT.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}: all {doc['all']['lengths_with_sighash']}, low-R {doc['low_r']['lengths_with_sighash']}")


if __name__ == "__main__":
    main()
