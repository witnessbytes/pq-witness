"""SIT-BIP-0413 restoration rebuild: the stream spec, the committed measurement and the verdict logic."""

import hashlib
import json

from auditor import sitoshi_new
from auditor.compare_sitoshi import _check
from auditor.rebuild import sqisign_restore as sr
from auditor.util import ROOT

SAID = ("Turn 1034 restored all eight SQIsign authorizations on one Linux host from indexed 32-byte wallet seeds. "
        "All four wrong-seed and four wrong-index controls stopped. This closes same-build restoration for the tested descriptors.")


def test_stream_matches_the_written_profile():
    seed, index = bytes(range(32)), 0x01020304
    prefix = sr.PROFILE + seed + bytes.fromhex("01020304")
    want = b"".join(hashlib.shake_256(prefix + i.to_bytes(8, "big")).digest(1024) for i in range(4))
    assert sr.stream_bytes(seed, index, 4096) == want
    assert sr.stream_bytes(seed, index, 1500) == want[:1500]
    assert sr.fixture_seed(1) == hashlib.sha256(b"PUBLIC SQIsign recovery fixture\x00\x00\x00\x00\x01").digest()


def test_committed_measurement_reproduces_their_keys():
    d = json.loads((ROOT / "measurements" / "sqisign_restore.json").read_text())
    assert d["matches_their_published_keys"] and d["ordered_public_keys_sha256"] == sr.THEIR_ORDERED_PK_SHA256
    assert (d["verified_restores"], d["wrong_seed_stops"], d["wrong_index_stops"]) == (8, 4, 4)
    assert d["entropy_bytes_per_keygen"] == [sr.THEIR_ENTROPY_BYTES]
    assert {r["signature_bytes"] for r in d["restores"]} == {sr.THEIR_SIG_BYTES}
    assert d["system_rng_control_distinct_keys"] == 2 and not d["failures"]


def _row(restore, said=SAID):
    return sitoshi_new._restoration_check("p", {"verdict_summary": said}, _check, restore)


def test_restoration_verdicts():
    d = json.loads((ROOT / "measurements" / "sqisign_restore.json").read_text())
    assert _row(d)["verdict"] == "holds"
    assert _row(dict(d, wrong_index_stops=3))["verdict"] == "breaks"
    assert _row(dict(d, matches_their_published_keys=False))["verdict"] == "breaks"
    assert _row(None)["verdict"] == "unverifiable"
    assert _row(d, said="Something else.")["verdict"] == "unverifiable"


SHORT = ("Turn 1034 restored eight same-build SQIsign authorizations. Turn 1323 ran zero cross-build archive cases because the pinned 0.16.0 header lacked "
         "the exact algorithm identifier. Its 200-byte figure is buffer capacity. Cross-build funded-key recovery remains open.")


def test_the_shorter_catalog_wording_is_checked_against_the_restore_count():
    d = json.loads((ROOT / "measurements" / "sqisign_restore.json").read_text())
    r = _row(d, said=SHORT)
    assert r["verdict"] == "holds" and "ran no cross-build archive cases" in r["our_result"]
    assert _row(dict(d, verified_restores=7), said=SHORT)["verdict"] == "breaks"
    assert _row(d, said=SHORT.replace("eight", "nine"))["verdict"] == "breaks"
    assert _row(d, said="Turn 1034 restored some authorizations.")["verdict"] == "unverifiable"
