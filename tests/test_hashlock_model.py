"""The hash-lock model reproduces the QSB and PQSB papers' tables, and the parsers read the pinned mainnet transactions."""

import hashlib
import json
import math

import pytest

from auditor.hashlock import limits, model
from auditor.hashlock.grind import is_der_sig
from auditor.hashlock.txscan import parse_tx, policy_findings, script_stats
from auditor.util import ROOT

MAINNET = ROOT / "sources/upstream/hashlock/mainnet"


def lg(x):
    return math.log2(x)


# PQSB paper Table 1 and the upstream builder's levels: (signer log2 tries, forgery target bits)
PQSB_SEGWIT = {64: (15.79, 64.09), 72: (23.79, 72.09), 80: (31.79, 80.09), 87: (37.79, 87.00),
               88: (39.79, 88.09), 91: (42.64, 91.42), 95: (45.79, 95.00)}


@pytest.mark.parametrize("level", sorted(PQSB_SEGWIT))
def test_pqsb_segwit_levels_match_the_paper(level):
    lengths, n, k = model.PQSB_SEGWIT_LEVELS[level]
    signer, target = PQSB_SEGWIT[level]
    assert lg(model.pins_signer_tries(n, lengths, k)) == pytest.approx(signer, abs=0.01)
    assert -lg(model.pins_forgery_bound(lengths, k)) == pytest.approx(target, abs=0.01)


def test_pqsb_legacy_124_matches_the_paper():
    v = model.PQSB_LEGACY_LEVELS[124]
    assert -lg(model.legacy_forgery_bound(v[0])) == pytest.approx(124.0, abs=0.01)
    assert lg(model.legacy_signer_tries(*v)) == pytest.approx(28.71, abs=0.01)  # paper §7: about 2^28.71 trials


def test_short_r_is_21_bytes():
    assert model.der_int_len(model.half_r()) == 21


def test_der_puzzle_probability_matches_qsb_paper():
    assert lg(model.der_valid_fraction(20)) == pytest.approx(-46.4, abs=0.05)  # QSB §3.1.3: about 2^-46.4


def test_qsb_configs_ops_and_bits():
    base, b, a = (model.qsb_figures(*model.QSB_CONFIGS[k]) for k in ("baseline", "B", "A"))
    assert (base["ops"], b["ops"], a["ops"]) == (197, 202, 201)  # B breaks the 201-op limit; A fits exactly
    assert a["digest_bits"] == pytest.approx(80.35, abs=0.01)
    assert a["collision_bits"] == pytest.approx(78, abs=0.5)  # QSB §4.5: ~78
    assert a["second_preimage_bits"] == pytest.approx(118, abs=0.6)  # QSB §4.5: ~118
    assert a["tx_grind_bits_per_round"] == [0.0, 0.0]


def test_capacity_op_limit_binds_from_eight_positions():
    rows = {r["h"]: r for r in model.p2wsh_capacity(201, 3600, 100)}
    assert rows[9]["n"] == 121 and rows[9]["binding"] == "ops"
    assert rows[9]["free_bits"] == pytest.approx(43.36, abs=0.01)  # paper §6.4: C(121, 9) ~ 2^43.4
    assert rows[7]["binding"] == "bytes"
    assert max(r["free_bits"] for r in rows.values()) == rows[9]["free_bits"]
    assert model.p2wsh_layout_bytes(90, 10) == 2205


def test_limits_are_parsed_with_locations():
    d = limits.load()
    c = d["constants"]
    assert c["MAX_OPS_PER_SCRIPT"]["value"] == 201
    assert c["MAX_STANDARD_P2WSH_SCRIPT_SIZE"]["value"] == 3600
    assert c["MAX_STANDARD_SCRIPTSIG_SIZE"]["value"] == 1650
    assert c["MAX_SCRIPT_SIZE"]["value"] == 10000
    for name, loc in list(d["code"].items()) + list(c.items()):
        line = (ROOT / loc["file"]).read_text(encoding="utf-8").splitlines()[loc["line"] - 1]
        assert loc["text"].strip() in line.strip() or line.strip() in loc["text"], name


def test_is_der_sig():
    coincurve = pytest.importorskip("coincurve")
    sig = coincurve.PrivateKey(b"\x07" * 32).sign(b"\x01" * 32, hasher=None) + b"\x01"
    assert is_der_sig(sig)
    assert not is_der_sig(b"\x31" + sig[1:])
    assert not is_der_sig(sig[:-2] + sig[-1:])


def _index():
    return json.loads((MAINNET / "index.json").read_text())


def test_mainnet_files_match_their_pins():
    for name, e in _index().items():
        path = MAINNET / f"{name}.hex"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == e["sha256_hex_file"], name
        assert parse_tx(bytes.fromhex(path.read_text().strip())).txid == e["txid"], name


def test_mainnet_script_shapes():
    tx = {n: parse_tx(bytes.fromhex((MAINNET / f"{n}.hex").read_text().strip())) for n in _index()}
    qsb = tx["qsb-funding"].outputs[0][1]
    s = script_stats(qsb)
    assert (len(qsb), s.non_push_ops, s.op_count_consensus) == (9923, 181, 201)
    legacy = script_stats(tx["pqsb-legacy124-funding"].outputs[0][1])
    assert (legacy.bytes, legacy.op_count_consensus, legacy.codeseparators) == (9987, 199, 4)
    w = tx["pqsb-pins91-spend"].inputs[0].witness
    assert (len(w) - 1, len(w[-1]), script_stats(w[-1]).op_count_consensus) == (45, 2629, 201)
    w = tx["pqsb-pins88-spend"].inputs[0].witness
    assert (len(w) - 1, len(w[-1]), script_stats(w[-1]).op_count_consensus) == (50, 1985, 201)


def test_mainnet_policy_findings():
    tx = {n: parse_tx(bytes.fromhex((MAINNET / f"{n}.hex").read_text().strip())) for n in _index()}
    byid = {t.txid: t for t in tx.values()}
    lim = limits.load()["constants"]

    def findings(name):
        t = tx[name]
        prev = {i: byid[x.prev_txid].outputs[x.prev_vout] for i, x in enumerate(t.inputs) if x.prev_txid in byid}
        return policy_findings(t, prev, lim)

    for name in tx:
        f = findings(name)
        rules = {v["rule"] for v in f["violations"]}
        if name.startswith("pqsb-p2wsh") or name.startswith("pqsb-pins"):
            assert f["standard"], name
        elif name in ("qsb-funding", "pqsb-legacy124-funding"):
            assert rules == {"IsStandard output type"}, name
        elif name == "qsb-spend":
            assert rules == {"AreInputsStandard"}
        elif name == "pqsb-legacy124-spend":
            assert rules == {"MAX_STANDARD_SCRIPTSIG_SIZE", "AreInputsStandard", "SCRIPT_VERIFY_CONST_SCRIPTCODE"}
