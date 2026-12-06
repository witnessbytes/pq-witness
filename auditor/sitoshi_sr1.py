"""Scorecard rows for the SIT-BIP-0501 SR-1 claims of Turns 1294-1316 and the Falcon rounding-mode claim of Turn 1294.

Each row reads sitoshi's own files as text (never imports or runs them) to confirm what they state, and compares that with
this repository's measurements: measurements/sr1_floors.json (auditor/rebuild/sr1_floors.py) and
measurements/falcon_rounding.json (auditor/rebuild/falcon_rounding.py).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable

CheckFn = Callable[[str, str, str, str, str], dict]

F18 = Path("implementation/redteam/sit_bip_0501_sr1_f18_sha512_row_state_floor_audit.py")
F19 = Path("implementation/redteam/sit_bip_0501_sr1_f19_ood_count_sign_audit.py")
F21 = Path("implementation/redteam/sit_bip_0501_sr1_f21_merkle_authenticated_floor_audit.py")
F22 = Path("implementation/redteam/sit_bip_0501_sr1_f22_full_fri_authenticated_floor_audit.py")
F23 = Path("implementation/redteam/sit_bip_0501_sr1_f23_batch_window_domain_audit.py")
R711 = Path("specs/drafts/sit_bip_0501_r7_11_extension_weighted_ood_gate.py")
R713 = Path("specs/drafts/sit_bip_0501_r7_13_strict_descriptor_batch_ledger.py")
T1294 = Path("implementation/crypto/falcon_padded_rounding_restore.py")
VOLUME = Path("debates/transcripts/turns_1201_1300.md")   # Turns 1294, 1295 and 1300 (a closed volume)
SITOSHI_SR1_FILES = (F18, F19, F21, F22, F23, R711, R713, T1294, VOLUME)

FIX_COMMIT, FOUND_COMMIT = "4ec18c84", "78b6aff0"


def _read(repo: Path | None, rel: Path) -> str | None:
    if repo is None:
        return None
    p = repo / rel
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None


def _missing(pid: str, check: CheckFn, name: str, what: str, hint: str) -> dict:
    return check(pid, name, what, hint, "unverifiable")


def checks_sr1_claims(pid: str, check: CheckFn, repo: Path | None, sr1: dict | None, falcon: dict | None, catalog_text: str = "") -> list[dict]:
    if repo is None or not (repo / F18).is_file():
        return []   # a sitoshi tree older than Turn 1295 states none of these claims
    rows = []
    rerun = "run python -m auditor.rebuild.sr1_floors"
    vol, f18, f19, f21, f22, f23, r711, r713 = (_read(repo, p) for p in (VOLUME, F18, F19, F21, F22, F23, R711, R713))
    if not sr1 or "columns" not in sr1:
        for name in ("SR-1 trace row needs at least 17 BabyBear columns (Turn 1295)", "121 radix-4 queries cannot fit under 30 KB (Turn 1295)",
                     "single-point opening floor of 7,744 B (Turn 1295, F21)", "shared-position batches fit 30 KiB from n = 10 (Turns 1306-1316)",
                     "round-8 SHA-512 state inversion of the 64-byte seed (Turn 1295)", "negative out-of-domain count in the mask gate (Turn 1300, R7.13)"):
            rows.append(check(pid, name, "claimed by sitoshi's Red-Team", f"measurements/sr1_floors.json absent ({rerun}).", "unverifiable"))
    else:
        rows += [_columns_row(pid, check, sr1, vol, f18), _queries_row(pid, check, sr1, f18), _single_point_row(pid, check, sr1, f18, f21, f22),
                 _batch_row(pid, check, sr1, f23, r713, catalog_text), _hmac_row(pid, check, sr1, vol, f18), _ood_row(pid, check, sr1, f19, r711, r713)]
    rows.append(_falcon_row(pid, check, falcon, vol, repo))
    return rows


def _columns_row(pid, check, sr1, vol, f18) -> dict:
    name = "SR-1 trace row needs at least 17 BabyBear columns (Turn 1295)"
    said = re.search(r"p\^16 = 2\^([\d.]+) < 2\^512", vol or "")
    if not (said and f18 and re.search(r"c_min == 17", f18)):
        return check(pid, name, "the 17-column floor is not stated in the files this check reads", "nothing to compare", "unverifiable")
    c = sr1["columns"]
    theirs = f"p^16 = 2^{said.group(1)} < 2^512, so at least 17 cells per row (Turn 1295; the F18 audit asserts c_min == 17)"
    w = c["constraint_window_to_cells_per_row"]
    ours = (f"Exact integer check with p = 2^31 - 2^27 + 1 = {c['p']:,}: log2 p = {c['log2_p']}, 16 log2 p = {c['sixteen_cells_bits']} bits, "
            f"p^16 < 2^512 is {c['p16_less_than_2_512']} and p^17 >= 2^512 is {c['p17_at_least_2_512']}, so the least number of cells is {c['min_cells']} "
            f"(16 cells are {c['shortfall_bits_at_16']} bits short). The arithmetic is exact. What it rests on is not an information-theoretic floor on the secret: "
            f"it is the step that the row at the round-8 boundary must hold the whole 512-bit state. That follows from their layout, in which constraints read only "
            f"rows x and gx, so a single row separates earlier from later rows (their assumption A1). On small constraint graphs a window of 2 rows needs a "
            f"separator of {w['2']['min_separator_rows']} row ({w['2']['cells_per_row_needed']} cells each), a window of 3 needs {w['3']['min_separator_rows']} rows "
            f"({w['3']['cells_per_row_needed']} cells each), a window of 4 needs {w['4']['min_separator_rows']} ({w['4']['cells_per_row_needed']} each). The floor is a property "
            f"of the layout they chose, and it holds for that layout.")
    ok = c["min_cells"] == 17 and abs(float(said.group(1)) - c["sixteen_cells_bits"]) < 0.06 and c["p16_less_than_2_512"] and c["p17_at_least_2_512"]
    return check(pid, name, theirs, ours, "holds" if ok else "breaks")


def _queries_row(pid, check, sr1, f18) -> dict:
    name = "121 radix-4 queries cannot fit under 30 KB (Turn 1295)"
    m = re.search(r"121 radix-4 queries need >=([\d,]+) B of trace openings \(>([\d,]+)\)", f18 or "")
    if not m:
        return check(pid, name, "the radix-4 floor is not stated in the F18 audit", "nothing to compare", "unverifiable")
    r = sr1["queries"]["radix4"]
    theirs = f"121 radix-4 queries need at least {m.group(1)} B of trace openings, over {m.group(2)} B (Turn 1295, F18 audit)"
    ours = (f"121 queries x 4 points per coset = {r['openings_per_column']} openings; at 512 bits each that is {r['bits']:,} bits = {r['floor_bytes']:,} B, "
            f"{r['ratio_to_30_KiB']:.4f}x of 30 KiB (30,720 B) and over 30 KB (30,000 B) too. At most {r['max_queries_that_fit_30_KiB']} radix-4 queries fit 30 KiB "
            f"({r['max_queries_that_fit_30_KB']} fit 30,000 B). With the two-offset layout (R7.10a) the floor doubles to {r['two_offset_floor_bytes']:,} B. "
            f"The bound counts only opened trace rows, so it is a lower bound, and it holds under the same 512-bit-row layout assumption as the column floor. "
            f"The margin is thin: {r['floor_bytes'] - 30720} B over 30 KiB.")
    ok = r["floor_bytes"] == int(m.group(1).replace(",", "")) and r["over_30_KiB"] and r["over_30_KB"]
    return check(pid, name, theirs, ours, "holds" if ok else "breaks")


def _single_point_row(pid, check, sr1, f18, f21, f22) -> dict:
    name = "single-point opening floor of 7,744 B (Turn 1295, F21)"
    if not (f18 and re.search(r"info_floor_bytes'\] == 7744", f18)):
        return check(pid, name, "the 7,744 B floor is not stated in the F18 audit", "nothing to compare", "unverifiable")
    sp, cat = sr1["queries"]["single_point"], sr1["queries"]["catalog_figure_for_comparison"]
    f21_hashes = re.search(r"F21_A2_CAP1 = ([\d.]+)", f22 or "")
    retracted = bool(f21 and re.search(r"ignored\s+Merkle authentication", f21))
    theirs = ("opening the trace at a single point per query lowers the trace-data floor to 7,744 B (121 x 64 B); Turn 1306 (F21) then says this holds only before Merkle paths"
              if retracted else "opening the trace at a single point per query lowers the trace-data floor to 7,744 B (121 x 64 B)")
    mc = sp["merkle_monte_carlo"]
    ours = (f"121 x 64 B = {sp['floor_bytes']:,} B = {sp['fraction_of_30_KiB'] * 100:.1f}% of 30 KiB. It is a lower bound on opened trace rows, not a measured proof: "
            f"no Merkle paths, FRI layers, out-of-domain values or masks. Adding only the Merkle paths for 121 random openings in a 2^19-row binary tree, our closed form "
            f"gives {sp['merkle_expected_hashes']} expected 32-byte hashes (Monte Carlo of {mc['draws']:,} draws: mean {mc['mean']}, range {mc['min']}-{mc['max']}"
            + (f"; they state {f21_hashes.group(1)}" if f21_hashes else "") + f"; their Turn 1299 wire has 1,351), so rows plus paths are about {sp['rows_plus_merkle_expected_bytes']:,.0f} B, "
            f"{sp['rows_plus_merkle_expected_bytes'] / 30720:.2f}x of 30 KiB, before any FRI layer. Fitting 30 KiB with 7,744 B of rows would need hashes of about "
            f"{sp['hash_bytes_that_would_fit_with_rows']} B. For scale, the catalog's {cat['catalog_sig_bytes']:,} B figure (the Turn 1019 MPC-in-the-head prover; arithmetic on "
            f"the catalog, not a measurement of ours) is {cat['over_30_KiB']}x of 30 KiB and {cat['over_single_point_floor']}x of 7,744 B. So 7,744 B is correct as a floor, "
            f"and sitoshi's own F21 says it is not a proof size. The FRI layers (their F22 sweep, which we did not rebuild) come on top.")
    ok = (sp["floor_bytes"] == 7744 and not sp["is_a_measured_proof"] and sp["rows_plus_merkle_over_30_KiB"]
          and sp["turn_1299_wire_hashes_within_mc_range"] and sp["turn_1299_measured_bytes_is_hashes_times_32"])
    return check(pid, name, theirs, ours, "holds" if ok else "breaks")


def _batch_row(pid, check, sr1, f23, r713, catalog_text) -> dict:
    name = "shared-position batches fit 30 KiB from n = 10 (Turns 1306-1316)"
    m = re.search(r"T1310 = (\{[^}]*\})", f23 or "")
    if not (m and r713 and "n_min" in r713):
        return check(pid, name, "the batch table or R7.13d is not in the files this check reads", "nothing to compare", "unverifiable")
    table = {int(k): int(v) for k, v in re.findall(r"(\d+): (\d+)", m.group(1))}
    est = re.search(r"n\s*[≥>]=?\s*~(\d+)", catalog_text)
    b = sr1["queries"]["batch"]
    mine = {int(k): v for k, v in b["stated_total_bytes_by_batch_size"].items()}
    shared = {n: t - 7744 * n for n, t in table.items()}
    lo, hi = min(shared.values()), max(shared.values())
    n_min = max(-(-lo // (30720 - 7744)), -(-hi // (30720 - 7744)))
    theirs = (f"R7.13d: the 30,720 B per-recovery target applies only to shared-position batches with n >= n_min; Turn 1310 measured totals {table}; "
              "the F23 audit asserts n_min = 10")
    ours = (f"From their measured totals (read from the F23 audit; the Rust wire that produced them was not run here), shared bytes are {lo:,}-{hi:,} B and each added statement "
            f"costs {b['fitted_marginal_bytes_per_statement']:,} B on a least-squares fit, {b['marginal_equals_rows_per_recovery_within']} B from the 7,744 B of rows. "
            f"Solving shared/n + 7,744 <= 30,720 gives n >= {lo / 22976:.2f} to {hi / 22976:.2f}, so n_min = {n_min}; at n = {n_min} the worst panel is "
            f"{b['per_recovery_bytes_at_n_min_worst_panel']:,} B per recovery ({b['spare_bytes_at_n_min_worst_panel']} B spare in total) and at n = {n_min - 1} it is "
            f"{b['bytes_per_statement_at_n_min_minus_1_worst']:,} B. "
            + (f"The catalog's wording, 'n >= ~{est.group(1)}', is a pre-run estimate and the measured figure is {n_min}. " if est and int(est.group(1)) != n_min else "")
            + "The floor excludes masks, quotient and DEEP openings, so 10 is a lower bound; their bytes are measured by them, only the arithmetic is rebuilt here.")
    ok = table == mine and n_min == 10 and b["n_min_from_stated_bytes"] == [10, 10]
    return check(pid, name, theirs, ours, "holds" if ok else "breaks")


def _hmac_row(pid, check, sr1, vol, f18) -> dict:
    name = "round-8 SHA-512 state inversion of the 64-byte seed (Turn 1295)"
    m = re.search(r"inverted ([\d,]+) \+ ([\d,]+) times", vol or "")
    if not (m and f18):
        return check(pid, name, "the inversion count is not stated in the files this check reads", "nothing to compare", "unverifiable")
    h = sr1["hmac"]
    theirs = (f"HMAC-SHA512('Bitcoin seed', seed): the state after round 8 is a bijection of the seed, inverted {m.group(1)} + {m.group(2)} times "
              "(2,048 real HMACs matched against hashlib, then 512 random states checked by running the rounds forward)")
    ours = (f"Own SHA-512 (matches hashlib on test messages) and own inverse, from the shift-register relation e(t+1) = a(t-3) + a(t+1) - T2(a(t), a(t-1), a(t-2)): "
            f"{h['real_seeds_recovered']} of {h['of_real_seeds']} real seeds recovered from the round-8 state and the public chaining value, "
            f"{h['arbitrary_states_round_trip']} of {h['of_arbitrary_states']} arbitrary 512-bit states round-trip (so every state is reachable); controls: "
            f"{h['control_wrong_chaining_value_differs']} of {h['controls']} wrong chaining values and {h['control_digest_treated_as_round8_state_differs']} of {h['controls']} "
            f"digest-as-state inputs give a different seed. The total is {h['inversions']:,} inversions. What this shows is that seed -> round-8 state is a bijection of 512-bit "
            f"values, which is what makes the round-8 row carry 512 bits. It is expected for a round function and not a preimage attack on HMAC-SHA512: the inversion is "
            f"given the internal state and the public chaining value, while the HMAC output leaves {h['rounds_with_unknown_message_word_between_round8_and_digest']} further rounds "
            f"to undo with message words ({h['of_which_schedule_words_not_equal_to_seed_or_padding']} schedule words from round 16 on) that depend on the whole seed. "
            "Their own text frames it the same way: it is used for the row floor.")
    ok = (h["real_seeds_recovered"] == h["of_real_seeds"] and h["arbitrary_states_round_trip"] == h["of_arbitrary_states"]
          and h["inversions"] == int(m.group(1).replace(",", "")) + int(m.group(2).replace(",", "")))
    return check(pid, name, theirs, ours, "holds" if ok else "breaks")


def _ood_row(pid, check, sr1, f19, r711, r713) -> dict:
    name = "negative out-of-domain count in the mask gate (Turn 1300, R7.13)"
    gate_text = re.search(r"ood_points = -49 gives a gate of (-?\d+)", f19 or "")
    patched = bool(r713 and re.search(r"type\(d\[k\]\) is not int or d\[k\] < 0", r713))
    if not (gate_text and r711):
        return check(pid, name, "the F19 audit or R7.11 is not in the files this check reads", "nothing to compare", "unverifiable")
    o = sr1["ood"]
    a = o["attacks"]
    theirs = (f"Red-Team SR1-F19 (Turn 1300): R7.11 conforms() takes ood_points = -49 as a gate of {gate_text.group(1)}, so trace_masks = 0 conforms; "
              f"R7.13 (Turn 1316) adds a strict gate in front: exact non-negative integers only ({'present in the R7.13 file' if patched else 'not found in the R7.13 file'})")
    ours = (f"Reimplemented from their text: gate h >= 2 x (4 x 121 + 10 k) is {o['gate_k0']} at k = 0 and {o['gate_k1']} at k = 1. The R7.11 and R7.12 reimplementations accept "
            f"k = -49 with 0 masks (gate {a['k=-49, masks=0']['gate_in_r711']}, real need {a['k=-49, masks=0']['real_need']}), k = -1 with 948 masks (gate 948, real need 968, "
            f"20 private combinations leak), NaN and -inf; the R7.13 reimplementation rejects all of these and also booleans, floats and strings as counts. On {o['agreement_with_r712_on_nonnegative_integers']['descriptors']} "
            f"non-negative integer descriptors around every gate boundary it gives the same verdict as R7.12 ({o['agreement_with_r712_on_nonnegative_integers']['same_verdict']} of "
            f"{o['agreement_with_r712_on_nonnegative_integers']['descriptors']}), and in a {o['fuzz']['descriptors']:,}-descriptor fuzz over odd types it accepted "
            f"{o['fuzz']['accepted_by_r713']} and none of them leaks or has a non-integer field. Credit: the Red-Team found it in commit {FOUND_COMMIT} and the Architect fixed it in "
            f"commit {FIX_COMMIT}, 19 minutes later by the commit times (also closing F20). R7.11 and R7.12 are left as published; the fix is the R7.13 schema gate that runs before "
            "R7.12's check. This is checked by our reimplementation and by reading their code, not by running theirs.")
    ok = (patched and o["r713_accepts_none_of_the_listed_descriptors"] and o["r711_r712_accept_every_negative_nan_attack"]
          and o["fuzz"]["accepted_but_leaking_or_not_a_nonnegative_int"] == 0 and not o["agreement_with_r712_on_nonnegative_integers"]["differences"]
          and gate_text.group(1) == str(a["k=-49, masks=0"]["gate_in_r711"]))
    return check(pid, name, theirs, ours, "holds" if ok else "breaks")


def _falcon_row(pid, check, falcon, vol, repo) -> dict:
    name = "Falcon keys and signatures under the four rounding modes (Turn 1294)"
    m = re.search(r'"recovery_outcomes": \{"archive": \{"funding_key_accepted": (\d+), "funding_key_rejected": (\d+)\}, "regenerated": \{"funding_key_accepted": (\d+), "keygen_timeout": (\d+)\}\}',
                  vol or "")
    if not m:
        return check(pid, name, "the Turn 1294 outcome counts are not in the files this check reads", "nothing to compare", "unverifiable")
    theirs = (f"Falcon-padded-512, liboqs 0.18.0-dev, 4 seeds x 4 rounding modes: signing from the archived key was rejected {m.group(2)} times and key generation "
              f"did not finish {m.group(4)} times, all in the directed modes; round-to-nearest worked ({m.group(1)} of 4)")
    if not falcon or "summary" not in falcon:
        return check(pid, name, theirs, "measurements/falcon_rounding.json absent (run scripts/build_falcon_modes.sh, then python -m auditor.rebuild.falcon_rounding).", "unverifiable")
    s = falcon["summary"]
    nat = [s[f"native/{a}"] for a in ("Falcon-512", "Falcon-padded-512")]
    emu = [s[f"emu/{a}"] for a in ("Falcon-512", "Falcon-padded-512")]
    directed = ("downward", "upward", "toward_zero")
    n = nat[0]["seeds"]
    nat_timeouts = [sum(x[mo]["keygen_and_sign_in_mode"]["timeout"] for mo in directed) for x in nat]
    nat_bad_sigs = [sum(n - x[mo]["sign_from_nearest_key_in_mode"]["verifies"] for mo in directed) for x in nat]
    nat_nearest = [x["nearest_completed"] for x in nat]
    emu_ident = [x["all_byte_identical_in_every_mode"] for x in emu]
    probe = falcon.get("native_keygen_probe_60s") or {}
    ours = (f"Our own test, liboqs 0.16.0 (not their version), {n} seeds, one fresh process per run, fixed random streams, verification at round-to-nearest, two builds. "
            f"Native-double build (AVX2 code on this CPU): Falcon-512 and Falcon-padded-512 both generate and sign correctly at round-to-nearest ({nat_nearest[0]} and {nat_nearest[1]} of {n}); "
            f"in the {len(directed)} directed modes key generation did not finish in {falcon['timeout_seconds']} s in {nat_timeouts[0]} and {nat_timeouts[1]} of {n * len(directed)} runs "
            f"(a 60 s probe{'' if probe.get('finished') is False else ' (finished)'} also did not finish), and signing from the round-to-nearest key gave a signature that does not verify in "
            f"{nat_bad_sigs[0]} and {nat_bad_sigs[1]} of {n * len(directed)} runs, so keys and signatures are not byte-identical across modes. Integer-emulated build "
            f"(PQClean clean code): keys, signatures and signing from archived keys are byte-identical to round-to-nearest in every directed mode for both algorithms "
            f"({'all' if all(emu_ident) else 'not all'} {n} seeds x 3 modes x 2 paths), and the native and emulated builds agree byte for byte at round-to-nearest. "
            "So their observation reproduces on a second liboqs version and on Falcon-512 as well as the padded variant, and it is a property of the native floating-point code path "
            "rather than of Falcon: the emulated reference code does not depend on the rounding mode. Their later scoped-rounding fix (Turn 1301) is not rebuilt here; "
            "a timeout is 'did not finish', not a proof of non-termination.")
    ok = (int(m.group(4)) > 0 and int(m.group(2)) > 0 and all(t == n * len(directed) for t in nat_timeouts) and all(b == n * len(directed) for b in nat_bad_sigs)
          and all(emu_ident) and all(v == n for v in nat_nearest) and all(c["nearest_keys_and_signatures_equal_across_builds"] for c in falcon["cross_build"].values()))
    return check(pid, name, theirs, ours, "holds" if ok else "breaks")
