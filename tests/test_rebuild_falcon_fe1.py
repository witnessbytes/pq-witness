"""SIT-BIP-0304 FE-1 rebuild: encoding, transforms, weights, the committed measurement and the verdict logic."""

import json
import random

from auditor import sitoshi_new as sn
from auditor.compare_sitoshi import _check
from auditor.rebuild import falcon_fe1 as f
from auditor.util import ROOT

FE1 = json.loads((ROOT / "measurements" / "falcon_fe1.json").read_text())
ENTRY = {"id": "sit-bip-0304-falcon-evaluation-committed-key", "pubkey_bytes": 32, "sig_bytes": 666, "verify_ms_est": 0.024, "soft_fork": True,
         "assumption": "", "verdict_summary": "",
         "pros": ["~259 WU smaller than FD-1 for each Falcon first disclosure, with a CPU ratio below 1×"], "risks": []}


def _rows(entry=ENTRY, fe1=FE1):
    return {r["check"]: r for r in sn.checks_0304(entry, _check, {}, {}, {}, fe1)}


def test_evaluation_order_and_inverse():
    rng = random.Random(1)
    a = [rng.randrange(f.Q) for _ in range(f.N)]
    E = f.evals(a)
    for j in (0, 7, 511):
        r = pow(f.PSI, 2 * j + 1, f.Q)
        assert E[j] == sum(x * pow(r, i, f.Q) for i, x in enumerate(a)) % f.Q
    assert f.from_evals(E) == a and f.PSI == 49


def test_negacyclic_product():
    rng = random.Random(2)
    a = [rng.randrange(f.Q) for _ in range(f.N)]
    b = [rng.randrange(-3, 4) for _ in range(f.N)]
    want = [0] * f.N
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if i + j < f.N:
                want[i + j] += x * y
            else:
                want[i + j - f.N] -= x * y
    assert f.negacyclic_mul(a, b) == [w % f.Q for w in want]


def test_canonical_coding_round_trip():
    vals = [0, 1, -1, 127, -128, 300, -6144] + [5] * (f.N - 7)
    enc = f.encode_signed(vals)
    assert f.decode_signed(enc, f.Q // 2) == (vals, len(enc))
    assert len(f.encode_signed([0] * f.N)) == 576   # 9 bits each: the 577-byte minimum operand with its tag


def test_weights():
    assert f.fe1_input_wu(577) == 1483 and f.fe1_input_wu(874) == 1780 and f.fe1_input_wu(615) == 1521


def test_committed_measurement():
    assert FE1["saving_vs_fd1_wu"]["median"] == 259 and FE1["operand_bytes"]["median"] == 615
    assert FE1["sample"]["keys"] == 1024 and FE1["sample"]["all_within_norm_bound"]
    v = FE1["verify"]
    for k in ("fe1_accepts", "own_stock_accepts", "liboqs_accepts", "operand_bit_flip_rejected", "wrong_commitment_rejected",
              "changed_message_rejected", "cross_sample_rejected"):
        assert v[k] == v["samples"], k
    assert sum(FE1["operand_bytes"]["histogram"].values()) == 1024


def test_verdicts():
    r = _rows()
    assert r["first-disclosure weight vs FD-1"]["verdict"] == "holds"
    assert r["CPU ratio below 1×"]["verdict"] == "unverifiable" and r["verify time"]["verdict"] == "unverifiable"
    far = dict(ENTRY, pros=["~300 WU smaller than FD-1 for each Falcon first disclosure"])
    assert _rows(far)["first-disclosure weight vs FD-1"]["verdict"] == "breaks"
    assert _rows(fe1=None)["first-disclosure weight vs FD-1"]["verdict"] == "unverifiable"
