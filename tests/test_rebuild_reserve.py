"""SIT-BIP-0412 rebuilds: the R6.1 fee model, the roster commitment and the reference recovery index."""

import json
import re

from auditor import sitoshi_new
from auditor.compare_sitoshi import _check
from auditor.rebuild import reserve_fee as rf
from auditor.rebuild import reserve_roster as rr
from auditor.util import ROOT

FEE = json.loads((ROOT / "measurements" / "reserve_fee.json").read_text())
ROSTER = json.loads((ROOT / "measurements" / "reserve_roster.json").read_text())
SAID_FEE = "Across 32,000 fee points, the worst owner bound was 572/197 = 2.904×, at depth 0 and 1 sat/vB. Z3 reported"
SAID_IDX = ("Base-chain validation authenticates a confirmed native P2WSH sponsor input. The hypothetical recovery extension requires the "
            "confirming witness, indexes each digest at the same active-chain height and removes those entries on disconnect.")


def test_fee_model_from_the_draft_text():
    assert rf.bare(12) == 939 and rf.bare(0) == 555 and rf.bare(15) + rf.SPONSOR_CAP_WU == 1497
    assert rf.pin_vsize() == 375 and rf.owner_vsize(0) == 197
    assert rf.core28_need(1, 375, 197) == 572
    w = rf.model()["worst"]
    assert (w["ratio"], w["owner_depth"], w["feerate_sat_vb"]) == ("572/197", 0, 1)
    assert rf.model()["fee_points"] == 32_000


def test_core_32_1_replacement_measurement():
    rt = FEE["regtest"]
    assert rt["bitcoind"] == "/Satoshi:32.1.0/"
    for c in rt["cases"]:
        # Core 32.1: the owner pays the pin's fee plus 0.1 sat/vB on its own size, rounded up.
        assert c["owner_min_fee_sat"] == c["pin_fee_sat"] + -(-c["owner_vsize"] // 10)
        assert c["pin_evicted"] and c["one_less_reject_reason"] == "insufficient fee"
    assert rt["worst"]["owner_min_fee_sat"] * 197 <= 572 * rt["worst"]["owner_honest_fee_sat"]


def _owner(fee, said=SAID_FEE):
    m = re.search(r"worst owner bound was (\d+)/(\d+) = ([\d.]+)×?,? at depth (\d+) and (\d+) sat/vB", said)
    return sitoshi_new._owner_bound_check("p", m, _check, fee)


def test_owner_bound_verdicts():
    assert _owner(FEE)["verdict"] == "holds"
    assert "395 sat" in _owner(FEE)["our_result"]
    bad = json.loads(json.dumps(FEE))
    bad["regtest"]["worst"].update(owner_min_fee_sat=600, owner_honest_fee_sat=197)
    assert _owner(bad)["verdict"] == "breaks"
    assert _owner(FEE, said=SAID_FEE.replace("572/197", "571/197"))["verdict"] == "breaks"


def test_roster_root_matches_the_spec_text():
    import hashlib
    leaves = sorted(hashlib.sha256(bytes([i])).digest() for i in range(3))
    d = hashlib.sha256(b"Sitoshi/0412/CR-R4-roster/v1").digest()
    assert rr.roster_root(leaves) == hashlib.sha256(d + d + b"\x03" + b"".join(leaves)).digest()
    assert rr.roster_marker(leaves)[:6] == b"\x6a\x24SLR1"


def test_index_disconnect_removes_entries():
    idx = rr.RecoveryIndex()
    idx.blocks.append(("a", []))
    idx.entries[b"x" * 32] = 7
    idx.blocks.append(("b", [b"x" * 32]))
    idx.disconnect()
    assert idx.entries == {} and idx.blocks == [("a", [])]


def test_recovery_index_verdicts():
    row = sitoshi_new._recovery_index_check("p", {"assumption": SAID_IDX}, _check, ROSTER)
    assert row["verdict"] == "holds" and "txn-same-nonwitness-data-in-mempool" in row["our_result"]
    bad = json.loads(json.dumps(ROSTER))
    bad["regtest"]["reorg"]["entries_left_after_disconnect"] = 1
    assert sitoshi_new._recovery_index_check("p", {"assumption": SAID_IDX}, _check, bad)["verdict"] == "breaks"
    assert sitoshi_new._recovery_index_check("p", {"assumption": SAID_IDX}, _check, None)["verdict"] == "unverifiable"
    assert sitoshi_new._recovery_index_check("p", {"assumption": "other"}, _check, ROSTER)["verdict"] == "unverifiable"
    m = ROSTER["regtest"]["malleation"]
    assert m["same_txid"] and not m["confirmed_wtxid_is_the_owners"] and m["readback_refuses"] and m["digests_indexed"] == 0
