"""Security-versus-work model for the hash-locked constructions.

Independent re-derivation, in this repository's own code, of the figures in

- PQSB, "Practical Quantum Safe Bitcoin" (EspressoSystems/PQSB, pinned in
  sources/hashlock.json): the short-distance predicate on a DER signature
  T = (r, t) with the public r = X((q+1)/2 * G), SegWit (P2WSH, with pins)
  and Legacy (four components) locks;
- QSB, "Quantum-Safe Bitcoin Transactions Without Softforks" (Levy, pinned
  the same way): the RIPEMD-160 hash-to-signature puzzle and the HORS-style
  digest rounds.

Nothing here runs Script or a solver. The functions are closed-form counts;
`tests/test_hashlock_model.py` checks them against the tables the authors
publish, and `auditor hashlock` records both side by side.
"""

from __future__ import annotations

import functools
import math

# secp256k1 group order and field prime (SEC 2, v2, section 2.4.1).
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def _mul(k: int, pt=G):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def der_int_len(x: int) -> int:
    """Bytes of a positive integer in DER: minimal big-endian plus a 0x00 if the top bit is set."""
    n = max(1, (x.bit_length() + 7) // 8)
    return n + 1 if (x >> (8 * n - 1)) & 1 else n


@functools.lru_cache(maxsize=1)
def half_r() -> int:
    """r = X(kG) mod q for k = (q + 1) / 2, the public first number both PQSB locks fix."""
    return _mul((Q + 1) // 2)[0] % Q


def sig_len(r_len: int, s_len: int) -> int:
    """Total bytes of a DER signature with its sighash byte: 0x30 len 0x02 rl r 0x02 sl s + type."""
    return 6 + r_len + s_len + 1


def t_bounds(D: int) -> tuple[int, int]:
    """(a, L): T = (r, u) has exactly D bytes when a <= u <= L. r is 21 bytes, so u has D - 28 bytes."""
    b = D - sig_len(der_int_len(half_r()), 0)
    if b < 2:
        raise ValueError("D too small")
    return 1 << (8 * b - 9), (1 << (8 * b - 1)) - 1


def p_exact(D: int) -> float:
    """Signer's chance one secret opening passes one position at exactly D bytes (four windows: +-s, u and q-u)."""
    a, L = t_bounds(D)
    return 4 * (L - a + 1) / Q


def p_upto(D: int) -> float:
    """Forger's distance term: T within D bytes with first number r."""
    _, L = t_bounds(D)
    return 4 * L / Q


def _count_len(l: int) -> int:
    if l < 1:
        return 0
    lo = 1 if l == 1 else 1 << (8 * l - 9)
    hi = min((1 << (8 * l - 1)) - 1, Q - 1)
    return max(0, hi - lo + 1)


@functools.lru_cache(maxsize=None)
def delta(D: int) -> float:
    """Correction for a forger's T with another first number or hash type (PQSB paper, appendix; security.md)."""
    c = D - 7 - der_int_len(Q - half_r())
    lc = (1 << (8 * c - 1)) - 1 if c >= 1 else 0
    pq = P - Q
    kd = jd = 0
    for lx in range(1, 34):
        for lt in range(1, 34):
            if lx + lt > D - 7:
                continue
            nt = _count_len(lt)
            kd += _count_len(lx) * nt
            lo = 1 if lx == 1 else 1 << (8 * lx - 9)
            hi = min((1 << (8 * lx - 1)) - 1, pq - 1)
            jd += max(0, hi - lo + 1) * nt
    return 4 * lc / Q + 256 * (16 * kd + 48 * jd) / Q**2


def falling(n: int, k: int) -> int:
    return math.prod(range(n - k + 1, n + 1))


# --------------------------------------------------------------------- PQSB SegWit (P2WSH, no pins)
def p2wsh_signer_tries(n: int, lengths: tuple[int, ...]) -> float:
    """Expected transactions: theta = (n)_h prod p_exact(D_i)."""
    return 1 / (falling(n, len(lengths)) * math.prod(p_exact(D) for D in lengths))


def p2wsh_forgery_bound(lengths: tuple[int, ...], arrangements: int | None = None) -> float:
    """alpha <= A prod p_i + sum_l (h)_l prod_{j<l} p_j Delta_l, A = h! (no pins) or the arrangements a pinned spend leaves."""
    h = len(lengths)
    p = [p_upto(D) for D in lengths]
    first = (math.factorial(h) if arrangements is None else arrangements) * math.prod(p)
    second = sum(falling(h, l) * math.prod(p[: l - 1]) * delta(lengths[l - 1]) for l in range(1, h + 1))
    return first + second


# --------------------------------------------------------------------- PQSB SegWit with pins
# The part of the signer's solutions that leave (h - k)! arrangements, sampled by the authors over 20,000 solutions
# (qsb2/p2wsh_pins.py KEPT at the pinned commit). An upstream sampled constant, not recomputed here.
PINS_KEPT = {(79, 9, 4): 0.952, (88, 8, 6): 0.947, (110, 8, 4): 0.98}
# (110, 8, 4) is not in the upstream KEPT table; 0.98 is the paper's own estimate of f for the 91-bit lock (PQSB paper §6.4).


def pins_signer_tries(n: int, lengths: tuple[int, ...], k: int) -> float:
    ways, m = 1.0, n
    for i, D in enumerate(lengths):
        ways *= (m - (i + 1 if i < k else 0)) * p_exact(D)
        m -= 2 if i < k else 1
    return 1 / (ways * PINS_KEPT[(n, len(lengths), k)])


def pins_forgery_bound(lengths: tuple[int, ...], k: int) -> float:
    return p2wsh_forgery_bound(lengths, arrangements=math.factorial(len(lengths) - k))


PQSB_SEGWIT_LEVELS = {
    64: ((58,) + (59,) * 8, 79, 4),
    72: ((57,) + (59,) * 8, 79, 4),
    80: ((56,) + (59,) * 8, 79, 4),
    87: ((55,) + (59,) * 7, 88, 6),
    88: ((55,) + (59,) * 8, 79, 4),
    95: ((55, 58) + (59,) * 6, 88, 6),
    91: ((54,) + (59,) * 7, 110, 4),  # paper Table 1 last row; spent on mainnet in block 978,653
}

# --------------------------------------------------------------------- PQSB Legacy (four components)
PQSB_LEGACY_LEVELS = {
    92: ((57, 57, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    100: ((56, 57, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    108: ((56, 56, 57, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    116: ((56, 56, 56, 57), (4, 4, 4), 206, (30, 37, 40, 43)),
    124: ((56, 56, 56, 56), (4, 4, 4), 206, (30, 37, 40, 43)),
    132: ((55, 56, 56, 56), (4, 4, 4), 222, (48, 26, 26, 27)),
    140: ((56, 56, 55, 55), (3, 4, 5), 230, (28, 29, 30, 28)),
}


def legacy_forgery_bound(lengths: tuple[int, ...]) -> float:
    """Four independent digest pairs: alpha <= prod (p_upto(D) + Delta(D))."""
    return math.prod(p_upto(D) + delta(D) for D in lengths)


def legacy_signer_tries(lengths, t, K, Ns) -> float:
    """Expected tries: nonce component, then three subset components over C(K - used, t_i) subsets."""
    p = [n * p_exact(D) for n, D in zip(Ns, lengths)]
    used = [0, t[0], t[0] + t[1]]
    m = [math.comb(K - g, ti) for g, ti in zip(used, t)]
    th = [-math.expm1(mi * math.log1p(-pi)) for mi, pi in zip(m, p[1:])]
    tries = [1 / (p[0] * th[0] * th[1] * th[2])] + [1 / (p[i] * math.prod(th[i:])) for i in (1, 2, 3)]
    return sum(tries)


# --------------------------------------------------------------------- QSB
# RIPEMD-160 output parsed as a DER signature: the QSB paper (section 3.1.3) gives 2^-46.4. We recompute it.
def der_valid_fraction(nbytes: int, strict_low_s: bool = False) -> float:
    """Chance a uniform nbytes string is a strict-DER ECDSA signature with trailing hash-type byte (any value).

    Strict DER per BIP 66 (IsValidSignatureEncoding): 0x30, total-length byte = nbytes - 3, 0x02 rlen r 0x02 slen s,
    lengths consistent, r and s non-negative (top bit clear), no needless leading 0x00, rlen, slen >= 1. Values of r and s
    are not range-checked at the encoding level (that happens in the signature check)."""
    total = 0.0
    body = nbytes - 1  # without hash type
    for rlen in range(1, body):
        slen = body - 6 - rlen
        if slen < 1:
            continue
        # fixed bytes: 0x30, len, 0x02, rlen, 0x02, slen -> 6 bytes, each 1/256
        fixed = 256.0**-6
        total += fixed * _int_ok(rlen) * _int_ok(slen)
    return total


def _int_ok(n: int) -> float:
    """Chance n uniform bytes form a minimal non-negative DER integer."""
    if n == 1:
        return 128 / 256  # top bit clear (0x00 allowed as a single byte)
    # first byte 0x01..0x7f, or 0x00 followed by a byte with top bit set
    return (127 / 256) + (1 / 256) * (128 / 256)


QSB_CONFIGS = {
    # name: (n, rounds as (t_signed, t_bonus))
    "baseline": (150, ((8, 0), (8, 0))),
    "B": (150, ((8, 1), (8, 0))),
    "A": (150, ((8, 1), (7, 2))),
}


def qsb_figures(n: int, rounds, puzzle_bits: float = 46.0) -> dict:
    """QSB paper section 4: digest bits, ops, second-preimage and collision work (log2), with the paper's rounding."""
    digest = sum(math.log2(math.comb(n, ts)) for ts, _ in rounds)
    bonus_loss = sum(math.log2(math.comb(n - ts, tb)) for ts, tb in rounds if tb)
    choice = sum(math.log2(math.comb(ts + tb, ts)) for ts, tb in rounds if tb)
    ops = 5 + sum(9 * ts + 3 * tb + 2 * (ts + tb) + 8 for ts, tb in rounds)
    preimage = puzzle_bits + len(rounds) * puzzle_bits - bonus_loss
    collision = puzzle_bits + digest / 2 - choice
    total_subsets = [math.log2(math.comb(n, ts + tb)) for ts, tb in rounds]
    grinds = [max(0.0, puzzle_bits - s) for s in total_subsets]
    return {
        "digest_bits": digest,
        "ops": ops,
        "second_preimage_bits": preimage,
        "collision_bits": collision,
        "subset_space_bits_per_round": total_subsets,
        "tx_grind_bits_per_round": grinds,
        "bytes_estimate_dominant_term": 62 * n,
    }


# --------------------------------------------------------------------- capacity under the P2WSH op budget
def _num_push_len(v: int) -> int:
    """Bytes of a minimal script-number push: OP_0..OP_16 are one byte, otherwise a length byte plus the number."""
    if 0 <= v <= 16:
        return 1
    n = (v.bit_length() + 8) // 8  # sign bit
    return 1 + n


def p2wsh_layout_ops(n: int, h: int) -> int:
    """Non-push ops of the no-pins P2WSH script (PQSB p2wsh.md): 5 per selection, 11 per check block, the drops, OP_CHECKSIG."""
    rest = n - h
    return 16 * h + rest // 2 + rest % 2 + 1


def p2wsh_layout_bytes(n: int, h: int) -> int:
    """Exact script bytes of that layout: 21 per commitment, the index pushes, 15 per check block, drops, key and OP_CHECKSIG."""
    rest = n - h
    sel = sum(_num_push_len(n + 3 * i) + 2 + _num_push_len(n + 1 + 3 * i) + 3 for i in range(h))
    return 21 * n + sel + 15 * h + rest // 2 + rest % 2 + 35


def free_bits(n: int, h: int) -> float:
    """Forger bits minus signer bits, ignoring Delta: log2((n)_h / h!) = log2 C(n, h)."""
    return math.log2(math.comb(n, h))


def p2wsh_capacity(max_ops: int, max_bytes: int, max_items: int, h_range=range(4, 14)) -> list[dict]:
    """For each position count h, the most commitments the op and byte budgets allow, and the free bits that buys."""
    rows = []
    for h in h_range:
        best = None
        for n in range(h, 400):
            ops, size, items = p2wsh_layout_ops(n, h), p2wsh_layout_bytes(n, h), 5 * h + 2
            if ops > max_ops or size > max_bytes or items > max_items:
                break
            best = (n, ops, size, items)
        if best is None:
            continue
        n, ops, size, items = best
        nxt_ops, nxt_size = p2wsh_layout_ops(n + 1, h), p2wsh_layout_bytes(n + 1, h)
        binding = "ops" if nxt_ops > max_ops else ("bytes" if nxt_size > max_bytes else "items")
        rows.append({"h": h, "n": n, "ops": ops, "bytes": size, "witness_items": items, "free_bits": free_bits(n, h), "binding": binding})
    return rows
