"""BIP-360 conformance: pinned text, rule extraction, independent construction and validation, vectors, sitoshi checks.

The regtest cases that need bitcoind are in tests/test_bip360_regtest.py (skipped when no 32.1 binary is present).
"""
import hashlib
import json
import re
from pathlib import Path

import pytest

from auditor import bip360 as B
from auditor import bip360_sitoshi as S

ROOT = Path(__file__).resolve().parents[1]
RULES = B.rule_values(B.extract_rules(B.load_text()))


# ---- pin -------------------------------------------------------------------------------------------------------------
def test_pinned_files_match_the_registry_hashes():
    reg = json.loads((ROOT / "sources" / "registry.json").read_text())
    blob = json.dumps(reg)
    for p in (B.BIP360_PATH, B.BIP342_PATH, *sorted(B.VEC_DIR.glob("*.json"))):
        assert hashlib.sha256(p.read_bytes()).hexdigest() in blob, p.name
    assert B.BIPS_COMMIT in B.BIP_DIR.parts


def test_extraction_finds_every_rule_and_the_pinned_values():
    ex = B.extract_rules(B.load_text())
    assert ex["rules_found"] == ex["rules_total"] == 34 and not ex["missing"]
    assert (RULES["version"], RULES["status"], RULES["witness_version"]) == ("0.12.1", "Draft", 2)
    assert RULES["spk_form"] == {"opcode": 2, "push": 32}
    assert RULES["control_block_length"] == {"base": 1, "m_max": 128, "m_min": 0, "per_level": 32}
    assert (RULES["leaf_0xc0"], RULES["leaf_version"]["mask"], RULES["control_low_bit"]) == (0xC0, 0xFE, 1)
    assert (RULES["witness_depth1"], RULES["witness_general"]) == (135, {"constant": 103, "per_level": 32})


def test_extraction_reports_a_missing_sentence_instead_of_defaulting():
    text = B.load_text().replace("succeed immediately", "REDACTED")
    ex = B.extract_rules(text)
    assert "depth_zero" in ex["missing"] and ex["rules_found"] < ex["rules_total"]


def test_op_success_set_from_bip342_text():
    s = B.op_success_set()
    assert {80, 98, 126, 129, 131, 134, 137, 138, 141, 142, 149, 153, 187, 254} <= s
    assert 0xC0 in s and 254 in s  # the range is 187-254, so the 0xc0 byte is an opcode here
    assert 0xAC not in s and 255 not in s and 0x61 not in s  # OP_CHECKSIG, 0xff and OP_NOP are not OP_SUCCESS


# ---- construction ----------------------------------------------------------------------------------------------------
def test_spk_is_34_bytes_and_bech32m_round_trips():
    root = bytes(range(32))
    spk = B.p2mr_spk(root, RULES)
    assert len(spk) == 34 and spk[:2] == bytes([0x52, 0x20]) and spk[2:] == root
    addr = B.encode_segwit("bc", 2, root)
    assert addr.startswith("bc1z") and B.decode_segwit(addr) == ("bc", 2, root, "bech32m")


def test_leaf_and_branch_hash_order():
    a, b = B.leaf_hash(b"\x51", 0xC0), B.leaf_hash(b"\x52", 0xC0)
    assert B.branch_hash(a, b) == B.branch_hash(b, a) == B.tagged("TapBranch", min(a, b) + max(a, b))
    assert B.leaf_hash(b"\x51", 0xC0) == B.tagged("TapLeaf", b"\xc0" + B.compact(1) + b"\x51")


def test_witness_arithmetic_matches_the_bip():
    assert B.witness_bytes([64, 34, 33]) == B.p2mr_leaf_witness(1) == RULES["witness_depth1"]
    for m in (1, 2, 5, 7):  # the control block is 1 + 32m <= 252 bytes, one compact-size byte
        assert B.p2mr_leaf_witness(m) == RULES["witness_general"]["constant"] + 32 * m
    assert B.p2mr_leaf_witness(8) == RULES["witness_general"]["constant"] + 32 * 8 + 2  # 257-byte control block: 3-byte compact size
    for m in (1, 2, 5, 6, 8):
        assert B.p2tr_script_path_witness(m) - B.p2mr_leaf_witness(m) == 32
    assert B.p2tr_script_path_witness(7) - B.p2mr_leaf_witness(7) == RULES["vs_p2tr_script_path"]["saving_at_exception"] == 34


def test_compact_size_boundaries():
    assert [B.compact(n) for n in (0, 252, 253, 65535, 65536)] == [b"\x00", b"\xfc", b"\xfd\xfd\x00", b"\xfd\xff\xff", b"\xfe\x00\x00\x01\x00"]


# ---- vectors ---------------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def vectors():
    return B.check_vectors(RULES)


def test_all_bip_vectors_replay_with_no_mismatch(vectors):
    assert vectors["mismatches"] == []
    assert (len(vectors["construction"]), len(vectors["spending_valid"]), len(vectors["spending_invalid"])) == (16, 12, 10)


def test_a_wrong_rule_value_is_caught_by_the_vectors():
    broken = dict(RULES, control_low_bit=0)
    res = B.check_vectors(broken)
    assert res["mismatches"], "flipping the control-byte low bit must break at least one vector"


# ---- validator -------------------------------------------------------------------------------------------------------
def _tree():
    key = bytes(range(1, 33))
    leaf = b"\x20" + key + b"\xac"
    other = B.leaf_hash(b"\x51", 0xC0)
    lh = B.leaf_hash(leaf, 0xC0)
    root = B.branch_hash(lh, other)
    cb = bytes([0xC1]) + other
    return key, leaf, root, cb


def test_depth_zero_succeeds_without_executing():
    spk = B.p2mr_spk(B.leaf_hash(b"\x00", 0xC0), RULES)
    assert B.validate_input(spk, [b"\x00", bytes([0xC1])], RULES) == (True, None)


def test_depth_zero_with_wrong_root_fails():
    spk = B.p2mr_spk(bytes(32), RULES)
    ok, why = B.validate_input(spk, [b"\x00", bytes([0xC1])], RULES)
    assert not ok and why


def test_control_byte_low_bit_zero_is_rejected():
    key, leaf, root, cb = _tree()
    spk = B.p2mr_spk(root, RULES)
    ok, why = B.validate_input(spk, [b"\x00" * 64, leaf, bytes([0xC0]) + cb[1:]], RULES)
    assert not ok and "control" in why.lower()


def test_wrong_control_length_and_depth_over_128():
    key, leaf, root, cb = _tree()
    spk = B.p2mr_spk(root, RULES)
    assert not B.validate_input(spk, [b"\x00" * 64, leaf, cb[:-1]], RULES)[0]
    assert not B.validate_input(spk, [b"\x00" * 64, leaf, bytes([0xC1]) + bytes(32 * 129)], RULES)[0]


def test_unknown_leaf_version_succeeds_without_execution():
    leaf = b"\x6a"
    other = B.leaf_hash(b"\x51", 0xC0)
    root = B.branch_hash(B.leaf_hash(leaf, 0xC2), other)
    assert B.validate_input(B.p2mr_spk(root, RULES), [b"junk", leaf, bytes([0xC3]) + other], RULES) == (True, None)


def test_op_success_leaf_skips_the_520_byte_check_and_plain_leaf_does_not():
    key, leaf, root, cb = _tree()
    big = b"\x07" * 2420
    assert B.validate_input(B.p2mr_spk(root, RULES), [big, leaf, cb], RULES) == (False, "initial stack item over 520 bytes")
    pq = b"\x20" + key + b"\xbb"
    other = B.leaf_hash(b"\x51", 0xC0)
    root2 = B.branch_hash(B.leaf_hash(pq, 0xC0), other)
    assert B.script_has_op_success(pq) and not B.script_has_op_success(leaf)
    assert B.validate_input(B.p2mr_spk(root2, RULES), [big, b"\x08" * 1312, pq, cb], RULES) == (True, None)


def test_op_success_scan_skips_push_data():
    assert not B.script_has_op_success(b"\x01\xbb\xac")          # 0xbb as pushed data
    assert not B.script_has_op_success(b"\x4c\x01\xbb\xac")      # via OP_PUSHDATA1
    assert B.script_has_op_success(b"\x4c\x01\x00\xbb")


def test_annex_with_two_elements_is_rejected():
    key, leaf, root, cb = _tree()
    ok, why = B.validate_input(B.p2mr_spk(root, RULES), [cb, bytes([0x50]) + b"a"], RULES)
    assert not ok and "annex" in why


def test_other_0xc0_scripts_are_a_model_limit_not_a_verdict():
    other = B.leaf_hash(b"\x51", 0xC0)
    leaf = b"\x51"
    root = B.branch_hash(B.leaf_hash(leaf, 0xC0), other)
    with pytest.raises(B.ModelLimit):
        B.validate_input(B.p2mr_spk(root, RULES), [leaf, bytes([0xC1]) + other], RULES)


# ---- own assumptions -------------------------------------------------------------------------------------------------
def test_own_checks_have_a_verdict_each_and_one_known_wording_break():
    doc = B.build_report()
    got = {c["id"]: c["verdict"] for c in doc["own_checks"]}
    assert len(got) == 12 and set(got.values()) <= {"holds", "breaks", "unverifiable"}
    assert got["own-current-column"] == "breaks" and got["own-core-p2mr"] == "holds"
    assert [k for k, v in got.items() if v == "breaks"] == ["own-current-column"]


def test_committed_reports_are_current():
    doc = B.build_report()
    assert json.loads(B.OUT_JSON.read_text()) == json.loads(json.dumps(doc))
    assert B.OUT_MD.read_text().rstrip() == B.render_md(doc).rstrip()


def test_migration_cost_uses_the_34_byte_output():
    from auditor import migration_cost as mc
    assert mc.P2MR_SPK == B.p2mr_spk(bytes(32), RULES).__len__() == 34


# ---- sitoshi conformance (text only) ---------------------------------------------------------------------------------
def _fixture_repo(tmp_path: Path, **files: str) -> Path:
    repo = tmp_path / "s"
    (repo / "specs" / "proposals").mkdir(parents=True)
    (repo / "specs" / "drafts").mkdir(parents=True)
    (repo / "implementation" / "crypto").mkdir(parents=True)
    (repo / "specs" / "proposals" / "catalog.json").write_text(json.dumps([{"id": "bip-360-p2qrh", "name": "BIP-360 P2QRH", "soft_fork": True, "status": "DRAFT"}]))
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return repo


def test_sitoshi_scan_of_an_empty_tree_never_invents_a_verdict(tmp_path):
    res = S.scan(_fixture_repo(tmp_path))
    assert res["counts"]["holds"] == 0 or all(c["verdict"] != "holds" or c["id"].startswith("catalog") for c in res["checks"])
    assert all(c["verdict"] in ("holds", "breaks", "unverifiable") for c in res["checks"])


R614 = "specs/drafts/sit_bip_0002_r614_spend_bundle.py"


def test_sitoshi_r614_control_bound_and_mask_are_compared_with_the_bip(tmp_path):
    good = ("LEAF_VER = 0xc0\nOP_CHECKSIGPQ = 0xbb\nALG_ID, PK_LEN, SIG_LEN = 0x01, 1312, 2420\n"
            "if len(spk) != 34 or spk[:2] != bytes([0x52, 0x20]): pass\n"
            "if (len(cb) - 1) % 32 or (len(cb) - 1) // 32 > 128: pass\n"
            "if cb[0] & 0xfe != LEAF_VER: pass\nif cb[0] & 1 != 1: pass\nif h != spk[2:]: pass\n")
    bad = good.replace("> 128", "> 127")
    ok = {c["id"]: c["verdict"] for c in S.scan(_fixture_repo(tmp_path / "a", **{R614: good}))["checks"]}
    no = {c["id"]: c["verdict"] for c in S.scan(_fixture_repo(tmp_path / "b", **{R614: bad}))["checks"]}
    assert ok["r614-control-size"] == "holds" and no["r614-control-size"] != "holds"
    assert ok["r614-spk"] == "holds" and ok["r614-oversized-items"] == "holds" and ok["r614-op-success"] == "holds"


def test_sitoshi_op_success_check_breaks_for_a_non_success_opcode(tmp_path):
    txt = "LEAF_VER = 0xc0\nOP_CHECKSIGPQ = 0xac\nALG_ID, PK_LEN, SIG_LEN = 0x01, 1312, 2420\n"
    got = {c["id"]: c["verdict"] for c in S.scan(_fixture_repo(tmp_path, **{R614: txt}))["checks"]}
    assert got["r614-op-success"] == "breaks" and got["r614-oversized-items"] == "breaks"


def test_sitoshi_summary_and_digest_are_stable(tmp_path):
    repo = _fixture_repo(tmp_path)
    a, b = S.scan(repo), S.scan(repo)
    assert S.digest(a) == S.digest(b) and S.summary(a)["counts"] == a["counts"]
    assert re.search(r"BIP-360 conformance", "\n".join(S.render(a)))


def test_sitoshi_scan_at_the_pinned_clone_when_present():
    pin = Path("/tmp/sitoshi-pin")
    if not (pin / "specs").is_dir():
        pytest.skip("pinned sitoshi checkout not present")
    res = S.scan(pin)
    assert res["bip360_commit"] == B.BIPS_COMMIT and len(res["checks"]) >= 8
