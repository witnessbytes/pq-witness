"""SR-1 floors, query sizes, round-8 inversion and the out-of-domain gate (auditor/rebuild/sr1_floors.py, auditor/sitoshi_sr1.py)."""

import copy
import json
import math

import pytest

from auditor import sitoshi_sr1 as sr
from auditor.compare_sitoshi import _check
from auditor.rebuild import sr1_floors as f
from auditor.util import ROOT

M = json.loads((ROOT / "measurements" / "sr1_floors.json").read_text())
FALCON = json.loads((ROOT / "measurements" / "falcon_rounding.json").read_text())


def test_column_arithmetic_is_exact():
    assert f.P == 2013265921
    assert f.P**16 < 2**512 <= f.P**17
    assert math.isclose(16 * math.log2(f.P), 494.5102, abs_tol=1e-4)
    c = f.columns()
    assert c["min_cells"] == 17 and c["sixteen_cells_bits_floor"] == 494
    assert c["constraint_window_to_cells_per_row"]["2"] == {"min_separator_rows": 1, "cells_per_row_needed": 17}
    assert c["constraint_window_to_cells_per_row"]["3"]["cells_per_row_needed"] == 9


def test_separator_search_finds_window_minus_one():
    n = 10
    edges = {(i, j) for i in range(n) for j in range(i + 1, n) if j - i <= 2}
    assert not f.separates(n, edges, {4}, 0, n - 1)
    assert f.separates(n, edges, {4, 5}, 0, n - 1)


def test_query_bounds():
    q = f.queries()
    assert q["radix4"]["floor_bytes"] == 30_976 > 30_720 > 30_000
    assert q["radix4"]["max_queries_that_fit_30_KiB"] == 120 and q["radix4"]["max_queries_that_fit_30_KB"] == 117
    assert q["single_point"]["floor_bytes"] == 7_744 and not q["single_point"]["is_a_measured_proof"]
    assert q["single_point"]["rows_plus_merkle_over_30_KiB"]
    assert round(q["single_point"]["merkle_expected_hashes"], 2) == 1355.02
    assert q["batch"]["n_min_from_stated_bytes"] == [10, 10]


def test_merkle_expectation_edge_cases():
    # One leaf needs a sibling at every level; all leaves need none.
    assert f.merkle_expected_hashes(1, 1 << 5) == 5
    assert f.merkle_expected_hashes(8, 8) == 0
    assert f.merkle_expected_hashes(2, 4) == Fraction_two_leaf_expectation()


def Fraction_two_leaf_expectation():
    # leaves {a, b} of 4 uniformly: adjacent pair (prob 2/6) needs 1 sibling hash at level 1 (the other subtree root); otherwise 2 + 2... count by enumeration
    from fractions import Fraction
    import itertools
    total = 0
    pairs = list(itertools.combinations(range(4), 2))
    for a, b in pairs:
        nodes, c = {a, b}, 0
        for _ in range(2):
            par = {v >> 1 for v in nodes}
            c += 2 * len(par) - len(nodes)
            nodes = par
        total += c
    return Fraction(total, len(pairs))


def test_own_sha512_and_inverse():
    import hashlib
    for msg in (b"", b"abc", b"x" * 200):
        assert f.sha512(msg) == hashlib.sha512(msg).digest()
    key = b"Bitcoin seed".ljust(128, b"\0")
    cv = f.compress(f.IV, bytes(x ^ 0x36 for x in key))
    seed = bytes(range(64))
    w = f.schedule(f.pad64(seed))
    s8 = f.run_rounds(cv, w, 8)
    assert f.invert_eight_rounds(cv, s8) == w[:8]
    s8b = list(s8)
    s8b[3] ^= 1
    assert f.invert_eight_rounds(cv, s8b) != w[:8]


def test_committed_hmac_counts():
    h = M["hmac"]
    assert (h["real_seeds_recovered"], h["arbitrary_states_round_trip"], h["inversions"]) == (2048, 512, 2560)
    assert h["control_wrong_chaining_value_differs"] == h["control_digest_treated_as_round8_state_differs"] == 64


@pytest.mark.parametrize("chg,r711", [
    (dict(ood_points=-49, trace_masks=0), "ok"),
    (dict(ood_points=-1, trace_masks=948), "ok"),
    (dict(ood_points=float("nan"), trace_masks=0), "ok"),
    (dict(ood_points=float("-inf"), trace_masks=0), "ok"),
])
def test_negative_counts_pass_the_old_gate_and_stop_at_the_new_one(chg, r711):
    assert f.conforms_r711(f.variant(f.REF11, **chg)) == r711
    assert f.conforms_r712(f.variant(f.REF12, **chg)) == "ok"
    assert f.conforms_r713(f.variant(f.REF13, **chg)) == "type"


def test_gate_boundaries_and_types():
    assert (f.gate(2, 121, 0), f.gate(2, 121, 1)) == (968, 988)
    assert f.conforms_r713(f.variant(f.REF13, ood_points=1, trace_masks=988)) == "ok"
    assert f.conforms_r713(f.variant(f.REF13, ood_points=1, trace_masks=987)) == "mask"
    for bad in (True, 1.0, "1", None, [1], -1):
        assert f.conforms_r713(f.variant(f.REF13, ood_points=bad, trace_masks=988)) == "type"
    assert f.conforms_r713(f.variant(f.REF13, statements=65)) == "statements"
    assert f.conforms_r713(f.variant(f.REF13, hash_bytes=17)) == "hash"
    assert f.conforms_r713(f.variant(f.REF13, trace_row_bytes=63)) == "row"
    assert f.conforms_r713(f.variant(f.REF13, offsets=[1, 0])) == "canonical"
    assert f.conforms_r713({}) == "schema"


def test_committed_measurement_matches_a_fresh_run():
    fresh = json.loads(json.dumps(f.run()))
    assert all(M[k] == fresh[k] for k in fresh)


# ---- scorecard rows on a minimal fake sitoshi tree
def tree(tmp_path, override=None):
    files = {
        sr.F18: "assert c_min == 17 and P ** 16 < 2 ** STATE_BITS\nassert rows['DEEP_single_point_trace_opening']['info_floor_bytes'] == 7744 < BUDGET\n"
                "print('PASS: 121 radix-4 queries need >=30,976 B of trace openings (>30,720); single-point opening floor 7,744 B')\n",
        sr.VOLUME: 'p^16 = 2^494.5 < 2^512 ... inverted 2,048 + 512 times ... "recovery_outcomes": {"archive": {"funding_key_accepted": 4, "funding_key_rejected": 12}, '
                   '"regenerated": {"funding_key_accepted": 4, "keygen_timeout": 12}}',
        sr.F19: "# (b) ood_points = -49 gives a gate of -12, so trace_masks = 0 conforms and all\n",
        sr.F21: "# SR1-F21: SR1-F18's fix ignored\n# Merkle authentication.\n",
        sr.F22: "F21_A2_CAP1 = 1355.02\n",
        sr.F23: "T1310 = {2: 244136, 3: 252808, 4: 259928, 8: 290112, 16: 352208}\ndef n_min(shared): pass\n",
        sr.R711: "def h_min(): pass\n",
        sr.R713: "        if type(d[k]) is not int or d[k] < 0:\n n_min\n",
        sr.T1294: "",
    }
    files.update(override or {})
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return tmp_path


def verdicts(repo, sr1=M, falcon=FALCON, text=""):
    return {r["check"]: r["verdict"] for r in sr.checks_sr1_claims("sit-bip-0501-scalar-public-seed-recovery", _check, repo, sr1, falcon, text)}


def test_all_rows_hold_on_a_complete_tree(tmp_path):
    v = verdicts(tree(tmp_path))
    assert len(v) == 7 and set(v.values()) == {"holds"}


def test_no_rows_for_a_sitoshi_tree_older_than_the_claims(tmp_path):
    assert verdicts(tmp_path) == {}
    assert sr.checks_sr1_claims("x", _check, None, M, FALCON) == []


def test_rows_are_unverifiable_without_the_measurements(tmp_path):
    v = verdicts(tree(tmp_path), sr1=None, falcon=None)
    assert len(v) == 7 and set(v.values()) == {"unverifiable"}


def test_a_changed_claim_in_their_file_breaks_the_row(tmp_path):
    repo = tree(tmp_path, {sr.F18: "assert c_min == 17 and P ** 16 < 2 ** STATE_BITS\nassert rows['DEEP_single_point_trace_opening']['info_floor_bytes'] == 7744 < BUDGET\n"
                                    "print('PASS: 121 radix-4 queries need >=31,000 B of trace openings (>30,720)')\n"})
    v = verdicts(repo)
    assert v["121 radix-4 queries cannot fit under 30 KB (Turn 1295)"] == "breaks"


def test_a_missing_patch_is_reported(tmp_path):
    v = verdicts(tree(tmp_path, {sr.R713: "nothing here\n"}))
    assert v["negative out-of-domain count in the mask gate (Turn 1300, R7.13)"] == "breaks"


def test_falcon_row_breaks_if_the_emulated_build_were_not_identical(tmp_path):
    bad = copy.deepcopy(FALCON)
    bad["summary"]["emu/Falcon-512"]["all_byte_identical_in_every_mode"] = False
    v = verdicts(tree(tmp_path), falcon=bad)
    assert v["Falcon keys and signatures under the four rounding modes (Turn 1294)"] == "breaks"


def test_committed_falcon_measurement_shape():
    assert FALCON["seeds"] == 8 and FALCON["liboqs"] == "0.16.0"
    for a in ("Falcon-512", "Falcon-padded-512"):
        n, e = FALCON["summary"][f"native/{a}"], FALCON["summary"][f"emu/{a}"]
        assert e["all_byte_identical_in_every_mode"] and not n["all_byte_identical_in_every_mode"]
        assert all(n[m]["keygen_and_sign_in_mode"]["timeout"] == 8 for m in ("downward", "upward", "toward_zero"))
        assert all(n[m]["sign_from_nearest_key_in_mode"]["verifies"] == 0 for m in ("downward", "upward", "toward_zero"))
        assert FALCON["cross_build"][a]["nearest_keys_and_signatures_equal_across_builds"]


def test_falcon_summary_logic():
    ok = {"outcome": "completed", "pk": "p", "sk": "s", "sig": "g", "verifies_at_nearest": True}
    bad = {"outcome": "timeout"}
    per_seed = {"0": {"full:nearest": ok, **{f"full:{m}": ok for m in ("downward", "upward", "toward_zero")},
                      **{f"archived:{m}": ok for m in ("downward", "upward", "toward_zero")}}}
    assert fr_summarise(per_seed)["all_byte_identical_in_every_mode"]
    per_seed["0"]["full:upward"] = bad
    assert not fr_summarise(per_seed)["all_byte_identical_in_every_mode"]


def fr_summarise(x):
    from auditor.rebuild import falcon_rounding as fr
    return fr.summarise(x)
