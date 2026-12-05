"""Checks for the catalog entries added after the pinned sitoshi commit (auditor/sitoshi_new.py)."""

import hashlib
import hmac
from pathlib import Path

import pytest

from auditor import sitoshi_new as sn
from auditor.compare_sitoshi import _check
from auditor.sitoshi_regtest import NUMS_X, taproot_single_leaf


def test_sha512_compression_counts_match_a_real_run():
    for n in (0, 1, 111, 112, 239, 240, 500):
        digest, count = sn._sha512_counted(b"\x00" * n)
        assert digest == hashlib.sha512(b"\x00" * n).digest()
        assert count == sn.sha512_compressions(n)


def test_bip32_master_key_needs_two_secret_compressions_for_bip32_seed_lengths():
    assert [sn.bip32_master_secret_compressions(n)["total_secret"] for n in (16, 32, 64, 111)] == [2, 2, 2, 2]
    assert sn.bip32_master_secret_compressions(112)["total_secret"] == 3


def test_point_multiplication_counts_for_b3():
    assert sn.point_multiplications([False] * 8) == 10
    assert sn.point_multiplications([True, True, True, False, False]) == 4  # m/86'/0'/0'/0/i
    assert sn.point_multiplications([False, False]) == 4  # from the account scalar
    with pytest.raises(ValueError):
        sn.point_multiplications([False, True])


def test_input_weights():
    assert sn.p2tr_keypath_input_wu(65) == 231 and sn.p2tr_keypath_input_wu(64) == 230
    # R6.8's honest H values are exactly the [sig, pk]-only input with liboqs lengths.
    assert sn.honest_checks_per_block(2420, 1312) == (3903, 1024)
    assert sn.honest_checks_per_block(666, 897) == (1734, 2306)
    assert sn.honest_checks_per_block(7856, 32) == (8057, 496)
    # With R6.8's leaf (35 B) and control block (33 B).
    assert sn.honest_checks_per_block(2420, 1312, (35, 33)) == (3973, 1006)


def test_taproot_commitment_matches_bip341_wallet_vector():
    script = bytes.fromhex("20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac")
    internal = bytes.fromhex("187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27")
    spk, control = taproot_single_leaf(script, 0xC0, internal)
    assert spk.hex() == "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"
    assert control.hex() == "c1" + internal.hex()
    assert taproot_single_leaf(script, 0xC0)[1][1:] == NUMS_X


T0412 = ("In 9,616 padding cases across 16 depths, the largest accepted challenge was exactly bare(d)+462 WU (1,017 to 1,497 WU), "
         "so a pin is capped at 375 vB. Across 32,000 fee points, the worst owner bound was 572/197 = 2.904×, at depth 0.")


def _verdicts(rows):
    return {r["check"]: r["verdict"] for r in rows}


def test_0412_holds_breaks_and_missing_text():
    v = _verdicts(sn.checks_0412({"id": "x", "verdict_summary": T0412}, _check))
    assert v["challenge weight cap arithmetic"] == "holds" and v["owner bound ratio"] == "holds"
    assert v["witness-indexed recovery extension"] == "unverifiable"
    v = _verdicts(sn.checks_0412({"id": "x", "verdict_summary": T0412.replace("375 vB", "374 vB").replace("2.904", "2.95")}, _check))
    assert v["challenge weight cap arithmetic"] == "breaks" and v["owner bound ratio"] == "breaks"
    v = _verdicts(sn.checks_0412({"id": "x", "verdict_summary": "rewritten"}, _check))
    assert v["challenge weight cap arithmetic"] == "unverifiable"


T0501 = {
    "id": "x", "sig_bytes": 3073567,
    "verdict_summary": "Each reference input then costs 10 secp256k1 multiplications for 202 WU, against 4 for 190 WU on the costliest honest BIP-86 reference. That is about 2.35×, above the 1.2× bound.",
    "pros": ["reduces to the minimum of 2 secret compressions at r=0"],
    "risks": ["The proof is about 100× over the 30 KB target with the prover"],
}


def test_0501_rows():
    v = _verdicts(sn.checks_0501(T0501, _check, 400_000))
    assert set(v.values()) == {"holds"} and len(v) == 3
    bad = dict(T0501, verdict_summary=T0501["verdict_summary"].replace("2.35×", "2.50×"), sig_bytes=1_000_000)
    v = _verdicts(sn.checks_0501(bad, _check, 400_000))
    assert v["reference-record secp256k1 work per charged WU"] == "breaks" and v["proof size against the 30 KB target"] == "breaks"
    v = _verdicts(sn.checks_0501({"id": "x"}, _check, 400_000))
    assert set(v.values()) == {"unverifiable"}


def test_0303_reads_draft_as_text_and_never_forces_the_bound(tmp_path: Path):
    d = tmp_path / "specs" / "drafts"
    d.mkdir(parents=True)
    (d / "sit_bip_0002_r68_static_charge.py").write_text(
        "raise SystemExit('must not run')\nALGS = {\n    0x01: {'name': 'ML-DSA-44', 'pk': 1312, 'sig': 2420, 'honest': 1024},\n"
        "    0x02: {'name': 'Falcon-padded-512', 'pk': 897, 'sig': 666, 'honest': 2306},\n"
        "    0x03: {'name': 'SLH-DSA-SHA2-128s', 'pk': 32, 'sig': 7856, 'honest': 496},\n}\n", encoding="utf-8")
    entry = {"id": "x", "assumption": "liboqs exposes no expanded-key cache. At most 1.2x.",
             "verdict_summary": "The ceiling formula C = ⌈5·4,000,000/(6·H)⌉ gives 3,256 / 1,446 / 6,721 WU."}
    sizes = {"ML-DSA-44": (2420, 1312), "Falcon-padded-512": (666, 897), "SLH_DSA_PURE_SHA2_128S": (7856, 32)}
    v = _verdicts(sn.checks_0303(entry, _check, sizes, tmp_path))
    assert v == {"check-charge floor arithmetic": "holds", "1.2x worst-case bound": "unverifiable", "no expanded-key API in liboqs": "holds"}
    entry["verdict_summary"] = entry["verdict_summary"].replace("1,446", "1,445")
    assert _verdicts(sn.checks_0303(entry, _check, sizes, tmp_path))["check-charge floor arithmetic"] == "breaks"


def test_0401_rows_from_exposure_file():
    import json

    exposure = json.loads((Path(__file__).resolve().parents[1] / "measurements" / "exposure.json").read_text())
    entry = {"id": "x", "assumption": "recoverable from a v1 output key, including NUMS internal keys, but",
             "risks": ["Keys exposed only by earlier spends (reused P2PKH/P2WPKH/P2SH/P2WSH, revealed P2TR leaves) are invisible to a prevout classifier",
                       "One exposed input per block throttles the entire non-migrated Taproot set after activation"]}
    rows = sn.checks_0401(entry, _check, exposure)
    assert _verdicts(rows) == {"keys exposed by earlier spends": "holds", "Taproot throttle": "holds", "NUMS internal keys are exposed": "holds"}
    assert "54,193,784 blocks" in rows[1]["our_result"]


def test_0413_regtest_rows():
    reg = {
        "bitcoind": "/Satoshi:32.1.0/",
        "cases": [
            {"case": "tapscript leaf 0xc0, hash type OTS-ANY 0x40", "spend": {"allowed": False, "reject_reason": "x (Invalid Schnorr signature hash type)", "mined_by_generateblock": False, "generateblock_error": "Invalid Schnorr signature hash type"}},
            {"case": "tapscript leaf 0xc0, SIGHASH_ALL 0x01", "spend": {"allowed": False, "reject_reason": "x (Invalid Schnorr signature)", "mined_by_generateblock": False, "generateblock_error": "Invalid Schnorr signature"}},
            {"case": "unknown leaf version 0xc2", "spend": {"allowed": False, "reject_reason": "x (Taproot version reserved for soft-fork upgrades)", "mined_by_generateblock": True, "generateblock_error": None}},
        ],
    }
    v = _verdicts(sn.checks_0413({"id": "x"}, _check, reg, None))
    assert v["hash types 0x40/0x41 need a new leaf or key version"] == "holds"
    reg["cases"][0]["spend"]["mined_by_generateblock"] = True
    reg["cases"][0]["spend"]["generateblock_error"] = None
    assert _verdicts(sn.checks_0413({"id": "x"}, _check, reg, None))["hash types 0x40/0x41 need a new leaf or key version"] == "breaks"
    assert _verdicts(sn.checks_0413({"id": "x"}, _check, {}, None))["hash types 0x40/0x41 need a new leaf or key version"] == "unverifiable"


def test_vendored_truc_constants():
    root = Path(__file__).resolve().parents[1] / "sources" / "upstream" / "bitcoin-core" / "v32.1"
    t = (root / "truc_policy.h").read_text()
    assert "TRUC_MAX_VSIZE{10'000}" in t and "TRUC_CHILD_MAX_VSIZE{1000}" in t


T0501_R3 = ("R3 (SR-3) targets Turn 1047 blocker B3. It retires the 0x02 reference record and adopts the Red-Team's 12-byte BIP-86 record (0x03) "
            "with a required per-transaction chain-node cache and a 119 WU charge per cache miss. A new 0x04 general-path record costs 68 WU per "
            "non-hardened step, and every primary is charged at least 742 WU. The verify_cmd asks Z3 to prove these are the smallest constants that "
            "keep secp256k1 work per charged WU within 1.2× of a 2-multiplication, 178 WU honest input.")


def test_0501_r3_constants_are_the_minimal_ones():
    c = sn.r3_minimal_constants()
    assert (c["hit_wu"], c["hit_pmul"], c["miss_pmul"], c["D"], c["S"], c["F"]) == (178, 2, 4, 119, 68, 742)
    assert c["one_less_breaks"]
    v = _verdicts(sn.checks_0501(dict(T0501, verdict_summary=T0501_R3), _check, 400_000))
    assert v["reference-record secp256k1 work per charged WU"] == "holds"
    v = _verdicts(sn.checks_0501(dict(T0501, verdict_summary=T0501_R3.replace("68 WU", "60 WU")), _check, 400_000))
    assert v["reference-record secp256k1 work per charged WU"] == "breaks"


def test_0501_constants_with_baseline_only_in_the_draft(tmp_path: Path):
    text = ("Turn 1057 verified the R3 charges of 119 WU per cache miss, 68 WU per general-path step and a 742 WU primary floor "
            "in its scalar-multiplication model.")
    entry = dict(T0501, verdict_summary=text)
    v = _verdicts(sn.checks_0501(entry, _check, 400_000, tmp_path))
    assert v["reference-record secp256k1 work per charged WU"] == "unverifiable"
    d = tmp_path / "specs" / "drafts"
    d.mkdir(parents=True)
    (d / "sit_bip_0501_r3_charged_reference_records.py").write_text(
        "raise SystemExit('never run')\n# Each constant ... pmul per charged WU <= 1.2x the cheapest honest reference input\n"
        "BASE_PMUL, BASE_WU = 2, 178\n", encoding="utf-8")
    v = _verdicts(sn.checks_0501(entry, _check, 400_000, tmp_path))
    assert v["reference-record secp256k1 work per charged WU"] == "holds"


T0304 = {
    "id": "sit-bip-0304-falcon-evaluation-committed-key",
    "pubkey_bytes": 32, "sig_bytes": 666, "verify_ms_est": 0.024, "soft_fork": True,
    "verdict_summary": "Keep the Turn 1085 compatibility veto open. Across 4,368 modeled transactions, the naive shared reference table admitted 26 transactions rejected by the older validator. The typed and commitment-recomputing models each had zero violations.",
    "pros": ["~259 WU smaller than FD-1 for each Falcon first disclosure, with a CPU ratio below 1×"],
    "risks": ["Worst-case CPU for adversarially generated keys and signatures has not been measured (only honest samples)"],
}


def test_0304_weight_formula():
    assert sn.FE1_MIN_OPERAND_B == 577
    assert sn.tapscript_first_disclosure_wu(sn.FD1_FRAME_B) == 1780
    assert sn.tapscript_first_disclosure_wu(577) == 1483
    assert sn.tapscript_first_disclosure_wu(615) == 1521  # 259 WU smaller than 1780


def test_0304_rows_use_measurements():
    import json
    from auditor.util import ROOT

    liboqs = json.loads((ROOT / "measurements" / "liboqs.json").read_text())
    falcon = json.loads((ROOT / "measurements" / "falcon_length.json").read_text())
    reg = json.loads((ROOT / "measurements" / "sitoshi_regtest.json").read_text())
    rows = {r["check"]: r for r in sn.checks_0304(T0304, _check, liboqs, falcon, reg)}
    assert rows["evaluation-commitment length"]["verdict"] == "holds"
    assert rows["signature width"]["verdict"] == "holds" and "666" in rows["signature width"]["our_result"]
    assert rows["0xc4 is a soft fork"]["verdict"] == "holds"
    assert rows["first-disclosure weight vs FD-1"]["verdict"] == "unverifiable"
    assert "1,483" in rows["first-disclosure weight vs FD-1"]["our_result"] and "615-byte" in rows["first-disclosure weight vs FD-1"]["our_result"]
    assert rows["CPU ratio below 1×"]["verdict"] == "unverifiable"
    assert rows["verify time"]["verdict"] == "unverifiable"
    assert rows["Turn 1085 compatibility model (4,368 transactions)"]["verdict"] == "unverifiable"
    assert "4,368" in rows["Turn 1085 compatibility model (4,368 transactions)"]["their_statement"]
    # A catalog that drops the free-text claims stays unverifiable, and a wrong commitment size breaks.
    empty = sn.checks_0304({"id": T0304["id"], "soft_fork": True}, _check, liboqs, falcon, reg)
    ev = _verdicts(empty)
    assert ev["evaluation-commitment length"] == "unverifiable" and ev["first-disclosure weight vs FD-1"] == "unverifiable"
    bad = _verdicts(sn.checks_0304(dict(T0304, pubkey_bytes=897, sig_bytes=665), _check, liboqs, falcon, reg))
    assert bad["evaluation-commitment length"] == "breaks" and bad["signature width"] == "breaks"


def test_0501_r2_record_weights_rebuilt():
    assert (sn.r2_reference_record_bytes(8), sn.r2_reference_input_wu(8)) == (36, 202)
    assert (sn.r2_reference_record_bytes(5), sn.r2_reference_input_wu(5)) == (24, 190)
    assert sn.r2_reference_input_wu(8, root=True) == 234
    wrong = dict(T0501, verdict_summary=T0501["verdict_summary"].replace("for 202 WU", "for 201 WU").replace("2.35×", "2.36×"))
    row = next(r for r in sn.checks_0501(wrong, _check, 400_000) if r["check"].startswith("reference-record"))
    assert row["verdict"] == "breaks"
    row = next(r for r in sn.checks_0501(T0501, _check, 400_000) if r["check"].startswith("reference-record"))
    assert row["verdict"] == "holds" and "202 WU" in row["our_result"]
