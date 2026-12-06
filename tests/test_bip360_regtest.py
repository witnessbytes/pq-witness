"""Stock Core 32.1 regtest behavior for P2MR outputs; skipped without the 32.1 binaries."""
import json
from pathlib import Path

import pytest

from auditor import bip360_regtest as R

ROOT = Path(__file__).resolve().parents[1]
DOC = json.loads((ROOT / "measurements" / "bip360_regtest.json").read_text())


def _bitcoind():
    from auditor.hashlock.regtest import bitcoind_path

    return bitcoind_path()


def test_committed_measurement_shape():
    p0, p1 = DOC["policies"]["acceptnonstdtxn_0"], DOC["policies"]["acceptnonstdtxn_1"]
    assert p0["creation"][0]["mempool_allowed"] is True
    for pol in (p0, p1):
        assert all(not x["core"]["mempool_allowed"] for x in pol["spends"]), "stock Core relays no P2MR spend"
        assert all(x["core"]["mined_by_generateblock"] for x in pol["spends"] if "scriptSig" not in x["case"]), "consensus accepts any witness for an unknown version"
    assert [x["core"]["mempool_reject_reason"] for x in p0["spends"]][0] == "bad-txns-nonstandard-inputs"
    assert "Witness version reserved for soft-fork upgrades" in p1["spends"][0]["core"]["mempool_reject_reason"]


def test_validator_and_core_disagree_exactly_where_the_bip_says_invalid():
    p0 = DOC["policies"]["acceptnonstdtxn_0"]
    invalid = [x for x in p0["spends"] if (x.get("bip360") or {}).get("valid") is False]
    assert len(invalid) >= 8 and all(x["core"]["mined_by_generateblock"] for x in invalid if "scriptSig" not in x["case"])
    assert any("2,420-byte initial stack item" in x["case"] for x in invalid)


@pytest.mark.skipif(_bitcoind() is None, reason="no bitcoind 32.1 binary")
def test_rerun_matches_committed_outcomes():
    fresh = R.run_cases(_bitcoind())
    assert R.verdicts(fresh) == R.verdicts(DOC)
