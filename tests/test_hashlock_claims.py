"""The committed hash-lock measurements, pins and claims scorecard agree with each other."""

import json

from auditor.hashlock import claims, sources
from auditor.hashlock.pqsb_run import parse_legacy, parse_p2wsh
from auditor.util import ROOT

EXPECTED = {"A1": "holds", "A2": "holds", "A3a": "holds", "A3b": "holds", "B1": "holds", "B2": "holds", "B3": "unverifiable",
            "C1": "holds", "C2": "holds", "C3": "breaks", "C4": "holds", "C5": "breaks", "C6": "breaks", "C7": "unverifiable"}


def test_scorecard_verdicts_from_committed_measurements():
    card = claims.build()
    assert {r["id"]: r["verdict"] for r in card["rows"]} == EXPECTED
    for r in card["rows"]:
        assert r["sources"] and r["reproduce"] and r["key_number"]


def test_committed_scorecard_is_current():
    card = claims.build()
    assert json.loads((ROOT / "reports" / "hashlock_scorecard.json").read_text()) == json.loads(json.dumps(card))


def test_claims_stay_on_the_technical_design():
    text = claims.markdown(claims.build()).lower()
    for word in ("token", "airdrop", "presale"):
        assert word not in text


def test_pins_verify():
    assert sources.verify_mainnet() == []
    pins = sources.load()
    assert pins["repositories"]["qsb"]["commit"] == "b22f81c093488d09b9cd59c171c79b6c40812cf1"
    assert pins["repositories"]["pqsb"]["commit"] == "944bc932151ea61bfd4774b6855a36a2b96b62bb"


def test_pqsb_log_parsers():
    raw = ROOT / "measurements" / "hashlock_raw"
    leg = parse_legacy((raw / "pqsb_legacy124_D56_run1.txt").read_text())
    assert leg["funding_mempool"] == "refused, scriptpubkey" and leg["spend_mempool"] == "refused, scriptsig-size" and leg["mined"]
    seg = parse_p2wsh((raw / "pqsb_p2wsh_L80_run1.txt").read_text())
    assert (seg["level"], seg["ops"], seg["script_bytes"], seg["mempool"], seg["mined"]) == (80, 201, 1985, "accepted", True)
