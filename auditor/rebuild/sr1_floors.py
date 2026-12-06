"""Rebuild of the SIT-BIP-0501 SR-1 arithmetic that sitoshi's Red-Team stated in SR1-F18 (Turn 1295), F19 (Turn 1300),
F21 (Turn 1306) and that R7.13 (Turn 1316) answers. Written from the stated parameters; sitoshi code is not run.

  columns  the least number of BabyBear cells that can hold 512 bits, exactly (integers), and what the "a row must hold
           the whole 512-bit state" step rests on (a vertex-separator argument about the constraint window), tested on
           small constraint graphs;
  queries  121 radix-4 queries x 512 bits, the single-point 7,744 B figure, the Merkle-path cost of 121 random openings
           in a 2^19-row tree (closed form and Monte Carlo), and the batch size that fits 30,720 B;
  hmac     round-8 inversion of HMAC-SHA512("Bitcoin seed", seed), with our own SHA-512, 2,048 real seeds and 512
           arbitrary states, and a control showing the digest alone does not give the round-8 state;
  ood      the R7.11 mask gate h >= |S|(4q + 10k) and R7.13's strict schema gate, reimplemented from their text and
           attacked with negative, NaN, infinite, boolean and float counts.

Writes measurements/sr1_floors.json. `--check` reruns and compares exactly.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import json
import math
import random
import struct
import sys
from fractions import Fraction
from pathlib import Path

from auditor.util import ROOT

OUT = ROOT / "measurements" / "sr1_floors.json"
P = 2**31 - 2**27 + 1
STATE_BITS = 512
BUDGET_KIB = 30 * 1024
BUDGET_KB = 30_000
Q = 121
RADIX = 4
ROW_B = 64
HASH_B = 32
LEAVES = 1 << 19
# Stated by sitoshi (read as text): Turn 1295 / 1306 / 1310 / 1311 / 1315.
THEIR = {
    "babybear_16_col_bits": 494.5, "min_cells": 17, "radix4_floor_bytes": 30_976, "single_point_floor_bytes": 7_744,
    "merkle_expected_hashes": 1355.02, "turn_1299_measured_hashes": 1351, "turn_1299_measured_bytes": 43_232,
    "hmac_inversions": 2_560, "r7_11_gate_k1": 988, "negative_gate_k49": -12, "negative_gate_k1": 948,
    "turn_1310_measured_total_bytes_by_batch_size": {"2": 244_136, "3": 252_808, "4": 259_928, "8": 290_112, "16": 352_208},
    "per_recovery_bytes": 7_744, "n_min": 10, "turn_1310_bytes_per_statement_at_16": 22_013,
}


# ---------------------------------------------------------------- columns
def columns() -> dict:
    two512 = 1 << STATE_BITS
    c_min = next(c for c in range(1, 64) if P**c >= two512)
    bits16 = 16 * math.log2(P)
    out = {
        "p": P, "p_is_2_31_minus_2_27_plus_1": P == 2**31 - 2**27 + 1, "log2_p": round(math.log2(P), 9),
        "sixteen_cells_bits": round(bits16, 4), "sixteen_cells_bits_floor": int(bits16),
        "p16_less_than_2_512": P**16 < two512, "p17_at_least_2_512": P**17 >= two512, "min_cells": c_min,
        "shortfall_bits_at_16": round(STATE_BITS - bits16, 3), "values_missing_factor_log2": round(math.log2(two512 / P**16), 3),
        "seventeen_cells_bits": round(17 * math.log2(P), 3), "eight_cells_bits": round(8 * math.log2(P), 3),
    }
    # The 512-bit-per-row step. Rows are linked by constraints that read `window` consecutive rows. The state that
    # crosses a boundary must be carried by a vertex separator of that graph; its size is window - 1 rows.
    n = 12
    table = {}
    for window in (2, 3, 4, 5):
        edges = {(i, j) for i in range(n) for j in range(i + 1, n) if j - i <= window - 1}
        best = None
        for size in range(0, 5):
            for cut in itertools.combinations(range(2, n - 2), size):
                if separates(n, edges, set(cut), 0, n - 1):
                    best = size
                    break
            if best is not None:
                break
        rows = best
        table[str(window)] = {"min_separator_rows": rows, "cells_per_row_needed": -(-c_min // rows)}
    out["constraint_window_to_cells_per_row"] = table
    out["assumption"] = ("The 17-cell floor needs two things: (1) the row at the round-8 boundary carries the whole 512-bit state, and "
                         "(2) the constraints read only rows x and g*x (a window of 2), so that one row separates earlier from later rows. "
                         "Both are properties of the layout (sitoshi's assumption A1), not of SHA-512 or of the 512-bit secret. "
                         "A window of 3 rows needs 9 cells per row; the information floor is only that the separator as a whole holds 512 bits.")
    return out


def separates(n: int, edges: set, cut: set, a: int, b: int) -> bool:
    seen, stack = {a}, [a]
    adj = {i: [] for i in range(n)}
    for i, j in edges:
        adj[i].append(j)
        adj[j].append(i)
    while stack:
        v = stack.pop()
        for w in adj[v]:
            if w not in seen and w not in cut:
                seen.add(w)
                stack.append(w)
    return b not in seen


# ---------------------------------------------------------------- queries
def merkle_expected_hashes(q: int = Q, leaves: int = LEAVES) -> Fraction:
    """Expected number of sibling hashes that authenticate q distinct uniformly random leaves of a binary tree (root included)."""
    levels = leaves.bit_length() - 1

    def occupied(level: int) -> Fraction:
        b = 1 << level
        empty = Fraction(1)
        for i in range(q):
            empty *= Fraction(leaves - b - i, leaves - i)
        return Fraction(leaves // b) * (1 - empty)

    occ = [Fraction(q)] + [occupied(j) for j in range(1, levels + 1)]
    return sum(2 * occ[j + 1] - occ[j] for j in range(levels))


def merkle_monte_carlo(draws: int = 2000, q: int = Q, leaves: int = LEAVES) -> dict:
    rng = random.Random(0x5121)
    levels = leaves.bit_length() - 1
    counts = []
    for _ in range(draws):
        nodes = set(rng.sample(range(leaves), q))
        c = 0
        for _ in range(levels):
            parents = {v >> 1 for v in nodes}
            c += 2 * len(parents) - len(nodes)
            nodes = parents
        counts.append(c)
    return {"draws": draws, "mean": round(sum(counts) / draws, 3), "min": min(counts), "max": max(counts)}


def queries() -> dict:
    out = {"budget_kib_bytes": BUDGET_KIB, "budget_kb_bytes": BUDGET_KB}
    openings = RADIX * Q
    floor = openings * STATE_BITS // 8
    out["radix4"] = {"queries": Q, "openings_per_column": openings, "bits": openings * STATE_BITS, "floor_bytes": floor,
                     "over_30_KiB": floor > BUDGET_KIB, "over_30_KB": floor > BUDGET_KB, "ratio_to_30_KiB": round(floor / BUDGET_KIB, 4),
                     "max_queries_that_fit_30_KiB": BUDGET_KIB * 8 // (RADIX * STATE_BITS),
                     "max_queries_that_fit_30_KB": BUDGET_KB * 8 // (RADIX * STATE_BITS),
                     "two_offset_floor_bytes": 2 * floor, "seventeen_cells_31_bit_packed_bytes": (17 * openings * 31 + 7) // 8}
    single = Q * ROW_B
    exp = merkle_expected_hashes()
    mc = merkle_monte_carlo()
    out["single_point"] = {"floor_bytes": single, "is": "a lower bound on opened trace rows only (121 x 64 B); no Merkle paths, FRI layers, out-of-domain values or masks",
                           "is_a_measured_proof": False, "fraction_of_30_KiB": round(single / BUDGET_KIB, 4),
                           "merkle_tree_leaves": LEAVES, "merkle_expected_hashes": round(float(exp), 3), "merkle_monte_carlo": mc,
                           "merkle_bytes_expected": round(float(exp) * HASH_B, 1),
                           "rows_plus_merkle_expected_bytes": round(single + float(exp) * HASH_B, 1),
                           "rows_plus_merkle_over_30_KiB": single + float(exp) * HASH_B > BUDGET_KIB,
                           "turn_1299_wire_hashes_within_mc_range": mc["min"] <= THEIR["turn_1299_measured_hashes"] <= mc["max"],
                           "turn_1299_measured_bytes_is_hashes_times_32": THEIR["turn_1299_measured_hashes"] * HASH_B == THEIR["turn_1299_measured_bytes"],
                           "hash_bytes_that_would_fit_with_rows": round((BUDGET_KIB - single) / float(exp), 2)}
    totals = {int(n): b for n, b in THEIR["turn_1310_measured_total_bytes_by_batch_size"].items()}
    per = THEIR["per_recovery_bytes"]
    shared = {n: b - per * n for n, b in totals.items()}
    lo, hi = min(shared.values()), max(shared.values())
    room = BUDGET_KIB - per
    n_lo, n_hi = -(-lo // room), -(-hi // room)
    ns = sorted(totals)
    mx, my = sum(ns) / len(ns), sum(totals[n] for n in ns) / len(ns)
    slope = sum((n - mx) * (totals[n] - my) for n in ns) / sum((n - mx) ** 2 for n in ns)
    out["batch"] = {"stated_total_bytes_by_batch_size": totals, "shared_bytes_by_batch_size": shared, "shared_bytes_range": [lo, hi],
                    "fitted_marginal_bytes_per_statement": round(slope, 1), "marginal_equals_rows_per_recovery_within": round(abs(slope - per), 1),
                    "n_min_from_stated_bytes": [n_lo, n_hi], "spare_bytes_at_n_min_worst_panel": BUDGET_KIB * n_hi - (hi + per * n_hi),
                    "per_recovery_bytes_at_n_min_worst_panel": round(hi / n_hi + per, 1),
                    "bytes_per_statement_at_16": round(totals[16] / 16), "bytes_per_statement_at_n_min_minus_1_worst": round(hi / (n_hi - 1) + per, 1)}
    out["catalog_figure_for_comparison"] = {"catalog_sig_bytes": 3_073_567,
                                            "over_30_KiB": round(3_073_567 / BUDGET_KIB, 2), "over_30_KB": round(3_073_567 / BUDGET_KB, 2),
                                            "over_single_point_floor": round(3_073_567 / single, 1),
                                            "note": "the catalog's figure for the Turn 1019 MPC-in-the-head prover; this repository does arithmetic on it and has not measured it"}
    return out


# ---------------------------------------------------------------- HMAC-SHA512 round 8
M64 = (1 << 64) - 1


def _primes(n):
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out if p * p <= k):
            out.append(k)
        k += 1
    return out


def _icbrt(n):
    lo, hi = 0, 1 << ((n.bit_length() + 2) // 3 + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


PR = _primes(80)
K = [_icbrt(p << 192) & M64 for p in PR]
IV = [math.isqrt(p << 128) & M64 for p in PR[:8]]


def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & M64


def big_s0(x): return rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39)
def big_s1(x): return rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41)
def sml_s0(x): return rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7)
def sml_s1(x): return rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6)
def ch(e, f, g): return (e & f) ^ (~e & M64 & g)
def maj(a, b, c): return (a & b) ^ (a & c) ^ (b & c)
def t2(a, b, c): return (big_s0(a) + maj(a, b, c)) & M64


def schedule(block: bytes):
    w = list(struct.unpack(">16Q", block))
    for t in range(16, 80):
        w.append((sml_s1(w[t - 2]) + w[t - 7] + sml_s0(w[t - 15]) + w[t - 16]) & M64)
    return w


def run_rounds(state, w, count):
    a, b, c, d, e, f, g, h = state
    for t in range(count):
        t1 = (h + big_s1(e) + ch(e, f, g) + K[t] + w[t]) & M64
        a, b, c, d, e, f, g, h = (t1 + t2(a, b, c)) & M64, a, b, c, (d + t1) & M64, e, f, g
    return [a, b, c, d, e, f, g, h]


def compress(state, block):
    out = run_rounds(state, schedule(block), 80)
    return [(x + y) & M64 for x, y in zip(state, out)]


def sha512(msg: bytes) -> bytes:
    pad = b"\x80" + b"\0" * ((111 - len(msg)) % 128) + (8 * len(msg)).to_bytes(16, "big")
    data, state = msg + pad, IV[:]
    for i in range(0, len(data), 128):
        state = compress(state, data[i:i + 128])
    return struct.pack(">8Q", *state)


def invert_eight_rounds(s0, s8):
    """Seed words W0..W7 from the public state before round 0 and the state after round 8.
    State t is (a_t, a_{t-1}, a_{t-2}, a_{t-3}, e_t, e_{t-1}, e_{t-2}, e_{t-3}); e_{t+1} = a_{t-3} + a_{t+1} - T2(a_t, a_{t-1}, a_{t-2})."""
    a = {0: s0[0], -1: s0[1], -2: s0[2], -3: s0[3], 8: s8[0], 7: s8[1], 6: s8[2], 5: s8[3]}
    e = {0: s0[4], -1: s0[5], -2: s0[6], -3: s0[7], 8: s8[4], 7: s8[5], 6: s8[6], 5: s8[7]}
    for t in (7, 6, 5, 4):
        a[t - 3] = (e[t + 1] - a[t + 1] + t2(a[t], a[t - 1], a[t - 2])) & M64
    for t in (0, 1, 2, 3):
        e[t + 1] = (a[t - 3] + a[t + 1] - t2(a[t], a[t - 1], a[t - 2])) & M64
    for t in (4, 5, 6, 7):   # consistency of the recovered words with the given e_5..e_8
        assert e[t + 1] == (a[t - 3] + a[t + 1] - t2(a[t], a[t - 1], a[t - 2])) & M64
    w = []
    for t in range(8):
        t1 = (a[t + 1] - t2(a[t], a[t - 1], a[t - 2])) & M64
        w.append((t1 - e[t - 3] - big_s1(e[t]) - ch(e[t], e[t - 1], e[t - 2]) - K[t]) & M64)
    return w


def pad64(m: bytes) -> bytes:
    return m + b"\x80" + b"\0" * 47 + (1536).to_bytes(16, "big")


def hmac_inversion(n_seeds: int = 2048, n_states: int = 512) -> dict:
    rng = random.Random(0x4D41)
    for msg in (b"", b"abc", b"a" * 111, b"b" * 112, b"c" * 300):
        assert sha512(msg) == hashlib.sha512(msg).digest()
    key = b"Bitcoin seed".ljust(128, b"\0")
    cv_in = compress(IV, bytes(x ^ 0x36 for x in key))
    cv_out = compress(IV, bytes(x ^ 0x5C for x in key))
    seeds_ok = 0
    wrong_cv = wrong_final = 0
    for i in range(n_seeds):
        seed = rng.randbytes(64)
        block = pad64(seed)
        w = schedule(block)
        s8 = run_rounds(cv_in, w, 8)
        inner = compress(cv_in, block)
        outer = compress(cv_out, pad64(struct.pack(">8Q", *inner)))
        assert struct.pack(">8Q", *outer) == hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
        got = struct.pack(">8Q", *invert_eight_rounds(cv_in, s8))
        seeds_ok += got == seed
        if i < 64:   # controls
            wrong_cv += struct.pack(">8Q", *invert_eight_rounds(IV, s8)) != seed
            fake = [(x - y) & M64 for x, y in zip(outer, cv_out)]   # what is visible after the whole outer hash, treated as a round-8 state
            wrong_final += struct.pack(">8Q", *invert_eight_rounds(cv_in, fake)) != seed
    states_ok = 0
    for _ in range(n_states):
        s = [rng.getrandbits(64) for _ in range(8)]
        seed = struct.pack(">8Q", *invert_eight_rounds(cv_in, s))
        states_ok += run_rounds(cv_in, schedule(pad64(seed)), 8) == s
    return {"own_sha512_matches_hashlib": True, "inversions": n_seeds + n_states, "real_seeds_recovered": seeds_ok, "of_real_seeds": n_seeds,
            "arbitrary_states_round_trip": states_ok, "of_arbitrary_states": n_states, "control_wrong_chaining_value_differs": wrong_cv,
            "control_digest_treated_as_round8_state_differs": wrong_final, "controls": 64,
            "rounds_with_unknown_message_word_between_round8_and_digest": 72,
            "of_which_schedule_words_not_equal_to_seed_or_padding": 64,
            "reading": ("Given the public chaining value and the 512-bit state after round 8, the 64-byte seed is the unique solution: the map "
                        "seed -> state is a bijection of 512-bit values. The inversion needs that internal state. From the HMAC output alone "
                        "an attacker would also have to undo 72 more rounds whose message words (from round 16 on, schedule words that depend on the whole seed) "
                        "are unknown, so this is not a preimage attack on HMAC-SHA512. It is what makes the round-8 row of a trace carry 512 bits.")}


# ---------------------------------------------------------------- OOD gate
N, BLOW, D, HMAX = 32768, 16, 49152, 8192
S = (0, 1)
EDEG = 10
REF11 = dict(offsets=list(S), ood_points=0, ood_field_degree=EDEG, trace_masks=HMAX, queries=Q, mask_field="E", degree_bound=D, blowup=BLOW,
             field_degree=EDEG, grind_bits=20, leaf_order="natural")
REF12 = dict(REF11, quotient_chunks=1, mask_ood_open=False, max_constraint_degree=2, nonlinear_selector_degree=0, linear_selector_degree=N - 1,
             divisor_exclusions=0)
INT_KEYS = ("trace_masks", "ood_points", "ood_field_degree", "queries", "degree_bound", "blowup", "field_degree", "grind_bits", "quotient_chunks",
            "max_constraint_degree", "nonlinear_selector_degree", "linear_selector_degree", "divisor_exclusions")
STR_KEYS = ("mask_field", "leaf_order")
KEYS12 = set(INT_KEYS) | set(STR_KEYS) | {"offsets", "mask_ood_open"}
REF13 = dict(REF12, trace_row_bytes=64, hash_bytes=32, statements=1)
INT_KEYS13 = INT_KEYS + ("trace_row_bytes", "hash_bytes", "statements")
KEYS13 = KEYS12 | {"trace_row_bytes", "hash_bytes", "statements"}


def gate(n_offsets, q, k):
    return n_offsets * (RADIX * q + EDEG * k)


def conforms_r711(d):
    if set(d["offsets"]) - set(S) or 0 not in d["offsets"]:
        return "offset"
    if d["leaf_order"] != "natural":
        return "leaf_order"
    if d["mask_field"] != "E":
        return "mask_field"
    if (d["queries"], d["degree_bound"], d["blowup"], d["field_degree"], d["grind_bits"]) != (Q, D, BLOW, EDEG, 20):
        return "profile"
    if d["ood_field_degree"] != d["field_degree"]:
        return "ood_field"
    if d["trace_masks"] > HMAX:
        return "geometry"
    if d["trace_masks"] < gate(len(set(d["offsets"])), d["queries"], d["ood_points"]):
        return "mask"
    return "ok"


def degree_ok(d):
    h, e = d["trace_masks"], d["divisor_exclusions"]
    classes = [(1, d["linear_selector_degree"])]
    if d["max_constraint_degree"] >= 2:
        classes.append((d["max_constraint_degree"], d["nonlinear_selector_degree"]))
    return all(sel + deg * (N + h - 1) - (N - e) <= D - 1 for deg, sel in classes)


def conforms_r712(d):
    base = conforms_r711(d)
    if base != "ok":
        return base
    if d["quotient_chunks"] != 1:
        return "quotient_split"
    if d["mask_ood_open"]:
        return "mask_ood"
    if d["divisor_exclusions"] < 0 or not degree_ok(d):
        return "degree"
    return "ok"


def conforms_r713(d):
    if not isinstance(d, dict) or set(d) != KEYS13:
        return "schema"
    for k in INT_KEYS13:
        if type(d[k]) is not int or d[k] < 0:
            return "type"
    if type(d["mask_ood_open"]) is not bool:
        return "type"
    if any(type(d[k]) is not str for k in STR_KEYS):
        return "type"
    offs = d["offsets"]
    if type(offs) is not list or not offs or any(type(o) is not int or o < 0 for o in offs):
        return "type"
    if offs != sorted(set(offs)):
        return "canonical"
    if d["max_constraint_degree"] < 1:
        return "type"
    if d["linear_selector_degree"] >= N or d["nonlinear_selector_degree"] >= N:
        return "degree"
    if d["hash_bytes"] != 32:
        return "hash"
    if d["trace_row_bytes"] < 64:
        return "row"
    if not 1 <= d["statements"] <= 64:
        return "statements"
    return conforms_r712({k: d[k] for k in KEYS12})


def real_need(d):
    """What a verifier that samples max(k, 0) out-of-domain points really needs: the number of private combinations the openings expose."""
    k = d["ood_points"]
    k = k if isinstance(k, (int, float)) and k == k and k not in (float("inf"), float("-inf")) else 0
    return gate(len(set(d["offsets"])), d["queries"], max(int(k), 0))


def variant(base, **chg):
    d = dict(base)
    d["offsets"] = list(base["offsets"])
    d.update(chg)
    return d


def ood() -> dict:
    out = {"gate_formula": "h >= |S| * (4q + 10k), |S| = 2, q = 121", "gate_k0": gate(2, Q, 0), "gate_k1": gate(2, Q, 1)}
    assert (out["gate_k0"], out["gate_k1"]) == (968, THEIR["r7_11_gate_k1"])
    attacks = {
        "k=-49, masks=0": dict(ood_points=-49, trace_masks=0),
        "k=-1, masks=948": dict(ood_points=-1, trace_masks=948),
        "k=NaN, masks=0": dict(ood_points=float("nan"), trace_masks=0),
        "k=-inf, masks=0": dict(ood_points=float("-inf"), trace_masks=0),
        "masks=NaN": dict(trace_masks=float("nan")),
        "k=True (a bool), masks=988": dict(ood_points=True, trace_masks=988),
        "k=1.0 (a float), masks=988": dict(ood_points=1.0, trace_masks=988),
        "k='1' (a string), masks=988": dict(ood_points="1", trace_masks=988),
        "k=1, masks=987 (honest gate miss)": dict(ood_points=1, trace_masks=987),
    }
    rows = {}
    for label, chg in attacks.items():
        d11, d12, d13 = variant(REF11, **chg), variant(REF12, **chg), variant(REF13, **chg)
        row = {}
        for name, f, d in (("r711", conforms_r711, d11), ("r712", conforms_r712, d12), ("r713", conforms_r713, d13)):
            try:
                row[name] = f(d)
            except TypeError as exc:
                row[name] = f"TypeError({type(exc).__name__})"
        rows[label] = {**row, "gate_in_r711": _safe_gate(d11), "real_need": real_need(d12),
                       "leaks_if_accepted_by_r712": row["r712"] == "ok" and real_need(d12) > _num(chg.get("trace_masks", HMAX))}
    out["attacks"] = rows
    # Agreement on every non-negative exact-integer descriptor in a grid, and soundness under a random type fuzz.
    agree = total = 0
    mism = []
    for k in range(0, 8):
        g = gate(2, Q, k)
        for h in sorted({0, 1, g - 2, g - 1, g, g + 1, g + 2, HMAX - 1, HMAX, HMAX + 1}):
            if h < 0:
                continue
            total += 1
            a, b = conforms_r712(variant(REF12, ood_points=k, trace_masks=h)), conforms_r713(variant(REF13, ood_points=k, trace_masks=h))
            if a == b:
                agree += 1
            else:
                mism.append([k, h, a, b])
    out["agreement_with_r712_on_nonnegative_integers"] = {"descriptors": total, "same_verdict": agree, "differences": mism}
    rng = random.Random(0x0D0D)
    pool = [-100, -49, -1, 0, 1, 2, 3, 967, 968, 969, 987, 988, 989, 4096, 8191, 8192, 8193, 1e9, True, False, 0.0, 1.0, 1.5, float("nan"),
            float("inf"), float("-inf"), None, "1", [1], (1,), 10**30]
    accepted = leaks = 0
    for _ in range(40_000):
        chg = {k: rng.choice(pool) for k in rng.sample(INT_KEYS13, rng.randrange(1, 5))}
        d = variant(REF13, **chg)
        try:
            v = conforms_r713(d)
        except Exception:   # noqa: BLE001 - a crash would be a finding; none is expected
            out["fuzz_crash"] = repr(chg)
            continue
        if v == "ok":
            accepted += 1
            leaks += real_need(d) > d["trace_masks"] or any(type(d[k]) is not int or d[k] < 0 for k in INT_KEYS13)
    out["fuzz"] = {"descriptors": 40_000, "accepted_by_r713": accepted, "accepted_but_leaking_or_not_a_nonnegative_int": leaks}
    out["r713_accepts_none_of_the_listed_descriptors"] = all(r["r713"] != "ok" for lbl, r in rows.items())
    out["r711_r712_accept_every_negative_nan_attack"] = all(rows[l]["r711"] == "ok" and rows[l]["r712"] == "ok" for l in
                                                            ("k=-49, masks=0", "k=-1, masks=948", "k=NaN, masks=0", "k=-inf, masks=0"))
    return out


def _num(x):
    return x if isinstance(x, (int, float)) and not isinstance(x, bool) else 0


def _safe_gate(d):
    try:
        g = gate(len(set(d["offsets"])), d["queries"], d["ood_points"])
        return g if isinstance(g, int) or g == g else "NaN"
    except TypeError:
        return "TypeError"


# ---------------------------------------------------------------- driver
def run() -> dict:
    return {"columns": columns(), "queries": queries(), "hmac": hmac_inversion(), "ood": ood(), "their": {k: list(v) if isinstance(v, tuple) else v for k, v in THEIR.items()}}


def main() -> None:
    doc = run()
    if "--check" in sys.argv:
        committed = json.loads(OUT.read_text(encoding="utf-8"))
        diffs = [k for k in doc if committed.get(k) != json.loads(json.dumps(doc[k]))]
        print("sr1_floors: " + ("exact match" if not diffs else f"differs in {diffs}"))
        raise SystemExit(1 if diffs else 0)
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: doc[k] for k in ("columns", "queries")}, indent=1)[:3500])
    print(json.dumps(doc["hmac"], indent=1)[:1200])
    print(json.dumps({k: v for k, v in doc["ood"].items() if k != "attacks"}, indent=1))
    print(json.dumps(doc["ood"]["attacks"], indent=1)[:3000])


if __name__ == "__main__":
    main()
