"""Relay and consensus verdicts of a stock bitcoind at each limit the hash locks sit on. Skips without bitcoind."""

import pytest

from auditor.hashlock import regtest

BIN = regtest.bitcoind_path()
pytestmark = pytest.mark.skipif(BIN is None, reason="bitcoind not found (set BITCOIN_BIN or put it on PATH)")

EXPECTED = {
    "P2WSH script 3,600 bytes, 201 ops": (True, None, True),
    "P2WSH script 3,601 bytes, 201 ops": (False, "bad-witness-nonstandard", True),
    "P2WSH script 2,205 bytes, 202 ops": (False, "Operation limit exceeded", False),
    "P2WSH 100 items of 80 bytes": (True, None, True),
    "P2WSH 101 items of 80 bytes": (False, "bad-witness-nonstandard", True),
    "P2WSH one item of 81 bytes": (False, "bad-witness-nonstandard", True),
    "bare script 9,987 bytes, 199 ops (PQSB legacy size)": (False, "bad-txns-nonstandard-inputs", True),
    "bare script 10,001 bytes (over MAX_SCRIPT_SIZE)": (False, "missing-inputs", False),
    "P2SH scriptSig 1650 bytes": (True, None, True),
    "P2SH scriptSig 1651 bytes": (False, "scriptsig-size", True),
    "P2SH redeem with OP_CODESEPARATOR (PQSB legacy uses 4)": (False, "Using OP_CODESEPARATOR in non-witness script", True),
    "FindAndDelete removes a signature pushed by the script (QSB's sig_nonce pattern)": (False, "Signature is found in scriptCode", True),
}


def test_boundary_cases():
    pytest.importorskip("coincurve")
    out = regtest.run_cases(BIN)
    got = {c["case"]: c for c in out["cases"]}
    assert set(got) == set(EXPECTED)
    for name, (allowed, reason, mined) in EXPECTED.items():
        s = got[name]["spend"]
        assert s["allowed"] is allowed, name
        if reason:
            assert reason in (s["reject_reason"] or ""), (name, s["reject_reason"])
        assert s["mined_by_generateblock"] is mined, name
    for name in ("bare script 9,987 bytes, 199 ops (PQSB legacy size)", "bare script 10,001 bytes (over MAX_SCRIPT_SIZE)"):
        f = got[name]["funding"]
        assert (f["allowed"], f["reject_reason"], f["mined"]) == (False, "scriptpubkey", True)


def test_anchor_package_needs_a_standard_parent():
    out = regtest.run_cases(BIN)
    pk = {("nonstandard" in p["case"]): p for p in out["packages"]}
    assert pk[False]["package_accepted"] and pk[False]["parent_alone"]["reject_reason"] == "min relay fee not met"
    assert not pk[True]["package_accepted"] and pk[True]["parent_alone"]["reject_reason"] == "bad-txns-nonstandard-inputs"
