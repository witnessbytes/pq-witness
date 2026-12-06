"""SIT-BIP-0303 honest baseline rebuild: which input model gives R6.8.3's H, the 1.2x bound, and the verdict logic."""

import json

from auditor import sitoshi_new as sn
from auditor.compare_sitoshi import _check
from auditor.rebuild import honest_baseline as hb
from auditor.util import ROOT

BASE = json.loads((ROOT / "measurements" / "honest_baseline.json").read_text())
ENTRY = {"id": "sit-bip-0303-floored-reference-debit",
         "assumption": "Per-check verification cost is independent of whether the key was carried by the same input, because liboqs exposes no "
                       "expanded-key cache. A worst-case block may force at most 1.2x honest validation work.",
         "verdict_summary": "The ceiling formula C = ⌈5·4,000,000/(6·H)⌉ gives 3,256 / 1,446 / 6,721 WU.", "pros": [], "risks": []}
SIZES = {"ML-DSA-44": (1312, 2420), "Falcon-padded-512": (897, 666), "SLH_DSA_PURE_SHA2_128S": (32, 7856)}


def test_only_the_bare_model_gives_the_stated_H():
    m = hb.models()
    assert m["bare [signature, public key]"]["equals_stated_H"]
    assert not m["with R6.8 35-byte leaf and 33-byte control block"]["equals_stated_H"]
    assert [m["bare [signature, public key]"][a]["input_wu"] for a in hb.LENGTHS] == [3903, 1734, 8057]


def test_bound_in_checks():
    b = hb.bound()
    assert [b[a]["C"] for a in hb.STATED_H] == [3256, 1446, 6721]
    assert [b[a]["worst_case_checks"] for a in hb.STATED_H] == [1228, 2766, 595]
    assert all(b[a]["within_1_2"] for a in b)
    assert b["Falcon-padded-512"]["one_less_exceeds"]   # 1,445 WU would allow 2,768 > 2,767.2


def test_committed_timing_within_tolerance():
    assert set(BASE["timing"]) == set(hb.TIMED)
    assert all(abs(v["reused_over_distinct"] - 1) <= 0.03 for v in BASE["timing"].values())


def test_verdicts(monkeypatch):
    monkeypatch.setattr(sn, "_honest_from_draft", lambda repo: (1024, 2306, 496))
    v = {r["check"]: r["verdict"] for r in sn.checks_0303(ENTRY, _check, SIZES, None, BASE)}
    assert v["1.2x worst-case bound"] == "holds"
    slow = json.loads(json.dumps(BASE))
    slow["timing"]["ML-DSA-44"]["reused_over_distinct"] = 1.10
    assert {r["check"]: r["verdict"] for r in sn.checks_0303(ENTRY, _check, SIZES, None, slow)}["1.2x worst-case bound"] == "breaks"
    assert {r["check"]: r["verdict"] for r in sn.checks_0303(ENTRY, _check, SIZES, None, None)}["1.2x worst-case bound"] == "unverifiable"
