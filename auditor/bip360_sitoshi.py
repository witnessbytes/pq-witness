"""sitoshi's P2MR / BIP-360 claims against the pinned BIP-360 rules (text only: no sitoshi code is imported or run).

Reads, as data, the `bip-360-p2qrh` catalog entry and the sitoshi files that build or rely on a P2MR output:
`specs/drafts/sit_bip_0002_carrier_p2mr.py`, `sit_bip_0002_r614_spend_bundle.py`, `implementation/crypto/p2mr_receive_policy.py`
and `specs/drafts/sit_bip_0401_exposed_key_classifier.py`, plus the catalog's SIT-BIP-0002 and SIT-BIP-0304 entries for what
they say about leaf versions. Each check gives sitoshi's statement, the BIP-360 clause with its numbers, what this
repository found, and one verdict: holds, breaks or unverifiable (a pattern that is no longer in the file, or a number
that needs sitoshi's fixture, is unverifiable, never a guess).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from auditor import bip360 as B
from auditor.util import ROOT

CATALOG = "specs/proposals/catalog.json"
CARRIER = "specs/drafts/sit_bip_0002_carrier_p2mr.py"
R614 = "specs/drafts/sit_bip_0002_r614_spend_bundle.py"
RECEIVE = "implementation/crypto/p2mr_receive_policy.py"
C0401 = "specs/drafts/sit_bip_0401_exposed_key_classifier.py"
TAPLEAF = "specs/drafts/sit_bip_0002_pq_tapleaf.py"
TEMPLATE = "specs/drafts/SIT-BIP-0001.typ"
SOURCES = (CATALOG, CARRIER, R614, RECEIVE, C0401, TAPLEAF, TEMPLATE)


def _read(repo: Path, rel: str) -> str | None:
    p = repo / rel
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None


def _entry(repo: Path, pid: str) -> dict | None:
    t = _read(repo, CATALOG)
    if t is None:
        return None
    try:
        for e in json.loads(t):
            if isinstance(e, dict) and e.get("id") == pid:
                return e
    except json.JSONDecodeError:
        return None
    return None


def _regtest() -> dict | None:
    p = ROOT / "measurements" / "bip360_regtest.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None


class _Ctx:
    def __init__(self, repo: Path, rules: dict[str, Any], ex: dict[str, Any]):
        self.repo, self.r, self.ex = repo, rules, ex
        self.checks: list[dict[str, Any]] = []
        self.notes: list[dict[str, str]] = []

    def add(self, cid: str, subject: str, where: str, theirs: str, clause: str, bip: str, ours: str, verdict: str) -> None:
        if verdict not in ("holds", "breaks", "unverifiable"):
            raise ValueError(verdict)
        self.checks.append({"id": cid, "subject": subject, "where": where, "their_statement": theirs, "bip_clause": clause, "bip_says": bip,
                            "our_result": ours, "verdict": verdict})

    def gone(self, cid: str, subject: str, where: str, what: str) -> None:
        self.add(cid, subject, where, f"(not found: {what})", "-", "-", f"{where} no longer contains {what}; nothing to compare.", "unverifiable")


def _catalog_checks(c: _Ctx) -> None:
    r = c.r
    e = _entry(c.repo, "bip-360-p2qrh")
    if e is None:
        c.gone("catalog-entry", "bip-360-p2qrh", CATALOG, "the bip-360-p2qrh entry")
        return
    sub, where = "bip-360-p2qrh", f"{CATALOG} bip-360-p2qrh"
    prog = r["program_commitment"]
    c.add("catalog-program-bytes", sub, where, f"pubkey_bytes = {e.get('pubkey_bytes')}", "Specification / ScriptPubKey",
          f"<hash> is the {prog}-byte Merkle root of the script tree", f"program is {prog} bytes; catalog says {e.get('pubkey_bytes')}",
          "holds" if e.get("pubkey_bytes") == prog else "breaks")
    pq = c.ex["scan"]["post_quantum_opcodes_named"]
    c.add("catalog-sig-bytes", sub, where, f"sig_bytes = {e.get('sig_bytes')}", "Security Considerations for Post-Quantum Signature Schemes",
          "this proposal does not include the introduction of post-quantum signature schemes",
          f"the BIP defines no signature or PQ opcode (PQ opcodes named in the text: {pq or 'none'}); the output itself carries no signature",
          "holds" if e.get("sig_bytes") == 0 and not pq and "no_pq_scheme" not in c.ex["missing"] else "breaks")
    layer = r["layer"]
    c.add("catalog-soft-fork", sub, where, f"soft_fork = {e.get('soft_fork')}", "Preamble: Layer", layer, f"Layer is `{layer}`",
          "holds" if (e.get("soft_fork") is True) == ("soft fork" in layer.lower()) else "breaks")
    c.add("catalog-status", sub, where, f"standard_status = {e.get('standard_status')!r}", "Preamble: Status", f"Status: {r['status']}",
          f"BIP status is {r['status']}", "holds" if r["status"].lower() in str(e.get("standard_status", "")).lower() else "breaks")
    name = str(e.get("name", ""))
    t = r["title"]
    stale = "P2QRH" in name and "P2QRH" not in t
    c.add("catalog-name", sub, where, f"name = {name!r}", "Preamble: Title; changelog 0.10.0 and 0.11.0",
          f"Title is {t!r}; renamed from P2QRH to P2TSH in {r['rename_p2tsh']['version']} ({r['rename_p2tsh']['date']}), then to P2MR in {r['rename_p2mr']['version']} ({r['rename_p2mr']['date']})",
          "the catalog name still carries the retired P2QRH name and its expansion; the same entry's verdict_summary says P2MR. This is a naming difference with no effect on any number"
          if stale else "the catalog name matches the BIP title", "breaks" if stale else "holds")
    rt = _regtest()
    pros = " ".join(e.get("pros") or [])
    if "witness version" in pros.lower() and rt:
        p0 = rt["policies"]["acceptnonstdtxn_0"]
        p2mr = p0["creation"][0]
        spend = next(s for s in p0["spends"] if s["case"].startswith("valid P2MR script-path spend"))
        c.add("catalog-soft-fork-path", sub, where, "pros: " + next((x for x in e["pros"] if "witness version" in x.lower()), ""), "Compatibility with BIP 141",
              f"witness version {r['witness_version']}; nodes that do not recognize it treat the output as anyone-can-spend but generally will not relay or mine such transactions",
              f"stock Core 32.1 regtest: creating the v{r['witness_version']} 32-byte output is standard (allowed={p2mr['mempool_allowed']}); spending it is refused by relay "
              f"({spend['core']['mempool_reject_reason']}) and accepted in a block by consensus (mined={spend['core']['mined_by_generateblock']}), so the path is an ordinary witness-version soft fork",
              "holds" if p2mr["mempool_allowed"] and not spend["core"]["mempool_allowed"] and spend["core"]["mined_by_generateblock"] else "breaks")
    vs = str(e.get("verdict_summary", ""))
    m = re.search(r"(\d+) B script at depth (\w+) from a (\d+) B branch backup", vs)
    words = {"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8}
    if m and m.group(2) in words:
        n, d, claimed = int(m.group(1)), words[m.group(2)], int(m.group(3))
        calc = 1 + len(B.compact(n)) + n + 32 * d
        c.add("catalog-branch-backup", sub, where, f"{n} B script at depth {d}: {claimed} B branch backup", "Script Validation (leaf version, script, 32-byte path hashes)",
              f"leaf version 1 B + compact_size({n}) {len(B.compact(n))} B + script {n} B + {d} x 32 B sibling hashes",
              f"1 + {len(B.compact(n))} + {n} + {32 * d} = {calc}; catalog says {claimed}", "holds" if calc == claimed else "breaks")
    else:
        c.gone("catalog-branch-backup", sub, where, "the 'script at depth ... branch backup' sentence")
    m2 = re.search(r"compared with (\d+) B for the full fixture tree", vs)
    if m2:
        c.add("catalog-full-tree", sub, where, f"{m2.group(1)} B for the full fixture tree", "-", "not a BIP-360 rule",
              "the fixture tree is defined in sitoshi's experiment code, not in the BIP; this repository did not rebuild it", "unverifiable")


def _carrier_checks(c: _Ctx) -> None:
    t = _read(c.repo, CARRIER)
    r = c.r
    w = CARRIER
    if t is None:
        c.gone("carrier-file", "SIT-BIP-0002 carrier", w, "the file")
        return
    sub = "SIT-BIP-0002 carrier profile"
    spk_ok = re.search(r"spk_mr\s*=\s*bytes\(\[0x52,\s*0x20\]\)\s*\+\s*root", t) and "P2MR (witness v2)" in t
    c.add("carrier-spk", sub, w, "P2MR output = `bytes([0x52, 0x20]) + root`, described as witness v2", "Specification / ScriptPubKey",
          f"OP_{r['spk_form']['opcode']} OP_PUSHBYTES_{r['spk_form']['push']} <hash>: bytes 0x{0x50 + r['witness_version']:02x} 0x{r['spk_form']['push']:02x} then the root",
          "same two prefix bytes and a 32-byte root" if spk_ok else "the construction was not found in that form",
          "holds" if spk_ok else "unverifiable")
    m = re.search(r"cb_mr\s*=\s*bytes\(\[(0x[0-9a-fA-F]{2})\]\)", t)
    fn = re.search(r"def check_p2mr_leaf\(.*?\n\n\n", t, re.S)
    bit_checked = bool(fn and re.search(r"cb\[0\]\s*&\s*1", fn.group(0)))
    if m:
        cb = int(m.group(1), 16)
        low = cb & 1
        c.add("carrier-control-byte", sub, w, f"P2MR control block is built as `bytes([{m.group(1)}]) + path`; check_p2mr_leaf tests bit 0: {bit_checked}",
              "Script Validation", f"the last bit of c[0] is unused and must be {r['control_low_bit']}; leaf version v = c[0] & 0x{r['leaf_version']['mask']:02x}",
              f"control byte {m.group(1)} has low bit {low}; a BIP-360 node fails this spend with 'invalid control byte' (BIP vector p2mr_spend_control_byte_low_bit_zero). "
              "The same project's R6.14 file pins 0xc1 (its docstring cites Turn 317), so this file predates that fix",
              "holds" if low == r["control_low_bit"] else "breaks")
    else:
        c.gone("carrier-control-byte", sub, w, "the cb_mr control-byte construction")
    if re.search(r"output_bytes_p2mr.*?8 \+ len\(cs\(34\)\) \+ len\(spk_mr\)", t, re.S) and "!= 43" in t:
        n = 8 + len(B.compact(2 + r["program_commitment"])) + 2 + r["program_commitment"]
        c.add("carrier-output-43", sub, w, "a P2MR output serializes to 43 bytes (`8 + len(cs(34)) + len(spk_mr)`, asserted == 43)", "Transaction Size and Fees",
              "All P2MR and P2TR outputs are always the same size", f"8 value + 1 length + {2 + r['program_commitment']} script = {n}", "holds" if n == 43 else "breaks")
    else:
        c.gone("carrier-output-43", sub, w, "the 43-byte output assertion")
    sv = r["vs_p2tr_script_path"]
    if re.search(r"\(34 if d == 7 else 32\)", t):
        saved = {d: B.p2tr_script_path_witness(d) - B.p2mr_leaf_witness(d) for d in range(0, 9)}
        ok = all(saved[d] == (sv["saving_at_exception"] if d == sv["m_exception"] else sv["saving"]) for d in range(0, 9))
        c.add("carrier-saving", sub, w, "P2MR saves 32 WU against a P2TR script path, 34 at depth 7 (asserted for depths 0..8)", "Comparison with P2TR script path spend",
              f"{sv['saving']} bytes smaller, except {sv['saving_at_exception']} at m = {sv['m_exception']}", f"recomputed for depths 0..8: {[saved[d] for d in range(9)]}", "holds" if ok else "breaks")
    else:
        c.gone("carrier-saving", sub, w, "the (34 if d == 7 else 32) assertion")
    kp = r["vs_p2tr_key_path"]
    if re.search(r"rows\[0\]\['p2mr_wu'\]\s*-\s*direct\s*!=\s*37", t):
        delta0 = B.p2mr_leaf_witness(0) - B.witness_bytes([64])
        c.add("carrier-overhead-37", sub, w, "a depth-0 P2MR witness is 37 bytes larger than a direct key-path-style witness (asserted)", "Comparison with P2TR key path spend",
              f"P2MR is {kp['delta'] - 32} + 32*m bytes larger than a key-path witness (69 at m = 1)", f"at m = 0: {B.p2mr_leaf_witness(0)} - {B.witness_bytes([64])} = {delta0}; the BIP constant is {kp['delta'] - 32}",
              "holds" if delta0 == kp["delta"] - 32 else "breaks")
    else:
        c.gone("carrier-overhead-37", sub, w, "the 37-byte overhead assertion")
    if re.search(r"rows\[0\]", t):
        c.notes.append({"where": w, "note": "The headline PASS line quotes the depth-0 row (`ML d0 ... WU`). The arithmetic is right, but BIP-360 v%s makes a depth-0 tree anyone-can-spend (`If m = 0, succeed immediately`), so no wallet should fund one; depth 1 is the smallest safe tree." % r["version"]})


def _r614_checks(c: _Ctx) -> None:
    t = _read(c.repo, R614)
    r = c.r
    w = R614
    sub = "SIT-BIP-0002 R6.14 spend bundle"
    if t is None:
        c.gone("r614-file", sub, w, "the file")
        return
    cbl = r["control_block_length"]
    pats = [
        ("r614-spk", "scriptPubKey must be 34 bytes starting 0x52 0x20", r"len\(spk\) != 34 or spk\[:2\] != bytes\(\[0x52, 0x20\]\)",
         "Specification / ScriptPubKey", f"OP_{r['spk_form']['opcode']} OP_PUSHBYTES_{r['spk_form']['push']} <hash> = {2 + r['program_commitment']} bytes", "same length and prefix"),
        ("r614-control-size", "control block length is 1 + 32m with m <= 128 (`(len(cb) - 1) % 32 or (len(cb) - 1) // 32 > 128`)",
         r"\(len\(cb\) - 1\) % 32 or \(len\(cb\) - 1\) // 32 > " + str(cbl["m_max"]), "Script Validation",
         f"length 1 + 32*m, m between {cbl['m_min']} and {cbl['m_max']} inclusive", f"same form, bound {cbl['m_max']}"),
        ("r614-leaf-version", "leaf version is `cb[0] & 0xfe`, compared with LEAF_VER 0xc0", r"cb\[0\] & 0xfe != LEAF_VER", "Script Validation",
         f"v = c[0] & 0x{r['leaf_version']['mask']:02x}", "same mask"),
        ("r614-control-bit0", "control byte bit 0 must be 1 (`cb[0] & 1 != 1` rejects)", r"cb\[0\] & 1 != 1", "Script Validation",
         f"the last bit of c[0] must be {r['control_low_bit']}", "same rule"),
        ("r614-root-compare", "the recomputed root must equal `spk[2:]`", r"h != spk\[2:\]", "Script Validation", "If q != r, fail", "same comparison"),
    ]
    for cid, theirs, pat, clause, bip, ours in pats:
        found = re.search(pat, t)
        c.add(cid, sub, w, theirs, clause, bip, ours if found else "the pattern was not found in verify_spend", "holds" if found else "unverifiable")
    m = re.search(r"CONTROL_BYTE\s*=\s*(0x[0-9a-fA-F]{2})", t)
    if m:
        cb = int(m.group(1), 16)
        c.add("r614-control-byte-value", sub, w, f"CONTROL_BYTE = {m.group(1)}", "Script Validation",
              f"leaf version 0xc0 with the low bit set to {r['control_low_bit']} gives 0x{0xC0 | r['control_low_bit']:02x}", f"{m.group(1)} has low bit {cb & 1}",
              "holds" if cb == (0xC0 | r["control_low_bit"]) else "breaks")
    else:
        c.gone("r614-control-byte-value", sub, w, "CONTROL_BYTE")
    if re.search(r"def branch\(a, b\):\s*return tagged\('TapBranch', min\(a, b\) \+ max\(a, b\)\)", t):
        c.add("r614-merkle-order", sub, w, "branch(a, b) = TapBranch(min(a, b) + max(a, b))", "Script Validation", r["merkle_order"],
              "same ordering (the vector files' roots are reproduced with it in auditor/bip360.py)", "holds")
    else:
        c.gone("r614-merkle-order", sub, w, "the branch() definition")
    # annex handling
    if re.search(r"len\(st\) >= 2 and st\[-1\]\[:1\] == bytes\(\[0x50\]\)", t) and "len(st) != 4" in t:
        c.add("r614-annex", sub, w, "an annex is popped when len(st) >= 2 and the last item starts 0x50; the remaining witness must have exactly 4 items", "Script Validation",
              "exactly two elements with a last item starting 0x50 fail; with at least three, that item is the annex and is removed",
              "the two rules accept the same spends: R6.14 rejects every two- or three-element witness through its own arity rule (reason `witness_arity` instead of the BIP's annex message), "
              "and handles four or more elements as the BIP does", "holds")
    else:
        c.gone("r614-annex", sub, w, "the annex handling lines")
    # leaf script op
    m = re.search(r"OP_CHECKSIGPQ\s*=\s*(0x[0-9a-fA-F]{2})", t)
    lv = re.search(r"LEAF_VER\s*=\s*(0x[0-9a-fA-F]{2})", t)
    if m and lv:
        op = int(m.group(1), 16)
        succ = B.op_success_set()
        c.add("r614-op-success", sub, w, f"leaf version {lv.group(1)} with OP_CHECKSIGPQ = {m.group(1)} ({op}), a placeholder", "Script Validation; BIP-342 OP_SUCCESSx",
              f"leaf version 0xc0 runs under BIP-342; BIP-342: opcodes numbered 80, 98, 126-129, 131-134, 137-138, 141-142, 149-153 and 187-254 make the script succeed",
              f"{op} is in the OP_SUCCESS set: {op in succ}. A node without the soft fork therefore accepts any spend of this leaf; a node with it can give 0x{op:02x} a meaning",
              "holds" if int(lv.group(1), 16) == r["leaf_0xc0"] and op in succ else "breaks")
    else:
        c.gone("r614-op-success", sub, w, "LEAF_VER and OP_CHECKSIGPQ")
    opm = re.search(r"OP_CHECKSIGPQ\s*=\s*(0x[0-9a-fA-F]{2})", t)
    m = re.search(r"ALG_ID, PK_LEN, SIG_LEN = 0x[0-9a-fA-F]+, (\d+), (\d+)", t)
    if m and lv and opm:
        pk, sig = int(m.group(1)), int(m.group(2))
        cap = B.MAX_SCRIPT_ELEMENT_SIZE
        in_set = int(opm.group(1), 16) in B.op_success_set()
        c.add("r614-oversized-items", sub, w, f"witness items of {pk} B (key) and {sig} B (signature) in a 0xc0 leaf", "Script Validation; BIP-342 (initial stack limit, OP_SUCCESSx)",
              f"BIP-342 fails a leaf whose initial stack has an item over {cap} bytes, but runs the OP_SUCCESSx scan first; an OP_SUCCESSx-derived opcode may lift the limit by soft fork",
              f"both items exceed {cap} B, so the spend is only possible through the OP_SUCCESS route: the leaf holds opcode {opm.group(1)} (OP_SUCCESS set: {in_set}). "
              "Stock Core 32.1 regtest mines such a spend (the `valid under the BIP: 2,420-byte` case in measurements/bip360_regtest.json) and this repository's validator, which follows BIP-342, accepts it; "
              "the same items under a plain `<key> OP_CHECKSIG` leaf are rejected by the validator (`initial stack item over 520 bytes`)",
              "holds" if in_set and pk > cap and sig > cap else "breaks")
    m = re.search(r"witness_bytes\(w00\) == (\d+), 'depth-1 P2MR ML-DSA witness should be", t)
    if m:
        calc = B.witness_bytes([2420, 1312, 34, 33])
        c.add("r614-witness-3808", sub, w, f"a depth-1 P2MR ML-DSA-44 witness is {m.group(1)} WU", "Transaction Size and Fees (witness layout)",
              "witness = item count + length-prefixed items; control block 1 + 32m = 33 at m = 1",
              f"1 + (3+2420) + (3+1312) + (1+34) + (1+33) = {calc}", "holds" if calc == int(m.group(1)) else "breaks")
    else:
        c.gone("r614-witness-3808", sub, w, "the 3,808 WU assertion")
    if not re.search(r"//\s*32\s*==\s*0|\bm\s*==\s*0|depth.zero", t):
        c.notes.append({"where": w, "note": "verify_spend has no m = 0 branch. BIP-360 v%s says `If m = 0, succeed immediately`, so on a BIP-360 node a depth-0 spend is valid for anyone, "
                        "while verify_spend would still demand a PQ signature. Sitoshi's p2mr_receive_policy.py rejects depth-zero deposits, which is the wallet-side answer; "
                        "the spend rules themselves do not say that a single-leaf tree must not be funded." % r["version"]})


def _spec_claims(c: _Ctx) -> None:
    r = c.r
    e2 = _entry(c.repo, "sit-bip-0002-committed-key-pq-tapleaf")
    r614 = _read(c.repo, R614) or ""
    if e2 and "anyone-can-spend" in str(e2.get("assumption", "")):
        lv = re.search(r"LEAF_VER\s*=\s*(0x[0-9a-fA-F]{2})", r614)
        op = re.search(r"OP_CHECKSIGPQ\s*=\s*(0x[0-9a-fA-F]{2})", r614)
        succ = B.op_success_set()
        mech = (f"frozen R6.14 profile: leaf version {lv.group(1)} with OP_SUCCESS{int(op.group(1), 16)}" if lv and op else "frozen profile not found")
        ok = bool(lv and op and int(lv.group(1), 16) == r["leaf_0xc0"] and int(op.group(1), 16) in succ)
        c.add("cat-0002-anyone-can-spend", "sit-bip-0002-committed-key-pq-tapleaf", f"{CATALOG} sit-bip-0002", "Unupgraded nodes treat the new tapleaf version as anyone-can-spend.",
              "Script Validation (future leaf versions succeed); BIP-342 OP_SUCCESSx",
              "leaf versions other than 0xc0 must succeed; an OP_SUCCESSx anywhere in a 0xc0 leaf makes it succeed",
              f"the consequence holds on stock Core 32.1 (see catalog-soft-fork-path). The catalog says 'new tapleaf version'; the {mech}, which reaches the same result "
              "through BIP-342 instead of an unknown leaf version, while the 0xc2 drafts use a new leaf version (see the leaf-version checks)", "holds" if ok else "unverifiable")
    tl = _read(c.repo, TAPLEAF)
    m = re.search(r"LEAF_VERSION_PQ\s*=\s*(0x[0-9a-fA-F]{2})", tl or "")
    e4 = _entry(c.repo, "sit-bip-0304-falcon-evaluation-committed-key")
    m4 = re.search(r"tapleaf (0x[0-9a-fA-F]{2})", json.dumps(e4)) if e4 else None
    for label, mm, where in (("0002-pq-tapleaf", m, TAPLEAF), ("0304-fe1", m4, f"{CATALOG} sit-bip-0304")):
        if not mm:
            c.gone(f"leaf-version-{label}", label, where, "the leaf version constant")
            continue
        lvs = int(mm.group(1), 16)
        even = lvs % 2 == 0 and lvs != r["leaf_0xc0"]
        c.add(f"leaf-version-{label}", label, where, f"uses leaf version {mm.group(1)} as an upgrade path (unknown leaf version)", "Script Validation",
              f"v = c[0] & 0x{r['leaf_version']['mask']:02x} is even; non-0xc0 leaf versions: execution must succeed; control byte low bit must be {r['control_low_bit']}",
              f"{mm.group(1)} is even and not 0xc0; as a P2MR leaf its control byte is 0x{lvs | 1:02x}; the BIP vector p2mr_different_version_leaves (0xfa) shows an unknown version is accepted",
              "holds" if even else "breaks")


def _receive_checks(c: _Ctx) -> None:
    t = _read(c.repo, RECEIVE)
    r = c.r
    w = RECEIVE
    sub = "p2mr_receive_policy.py"
    if t is None:
        c.gone("receive-file", sub, w, "the file")
        return
    m = re.search(r"BIP 360 v([\d.]+)", t)
    if m:
        c.add("receive-target-version", sub, w, f"targets BIP 360 v{m.group(1)}", "Preamble: Version", f"pinned text is version {r['version']}", f"{m.group(1)} == {r['version']}",
              "holds" if m.group(1) == r["version"] else "breaks")
    else:
        c.gone("receive-target-version", sub, w, "the BIP 360 version it targets")
    if re.search(r"P2MR_PREFIX\s*=\s*bytes\.fromhex\('5220'\)", t):
        c.add("receive-prefix", sub, w, "P2MR_PREFIX = 0x5220", "Specification / ScriptPubKey", f"OP_{r['spk_form']['opcode']} then a {r['spk_form']['push']}-byte push", "0x52 0x20", "holds")
    else:
        c.gone("receive-prefix", sub, w, "P2MR_PREFIX")
    if re.search(r"'depth_zero':\s*P2MR_PREFIX", t):
        c.add("receive-depth-zero", sub, w, "a depth-zero program is in the rejected deposit variants", "Script Validation; Design / P2MR Trade-Offs",
              "If m = 0, succeed immediately; depth-zero trees are anyone-can-spend", "the wallet policy refuses to show an address for the depth-zero program, which is the right call under that rule", "holds")
    else:
        c.gone("receive-depth-zero", sub, w, "the depth_zero rejected variant")
    bad = [("b'\\xc0' + bytes(32)", r"b'\\xc0' \+ bytes\(32\)", f"control byte with low bit 0 (must be {r['control_low_bit']})"),
           ("b'\\xc1' + bytes(129 * 32)", r"b'\\xc1' \+ bytes\(129 \* 32\)", f"129 levels (m_max is {r['control_block_length']['m_max']})"),
           ("b'\\xc1\\x00'", r"b'\\xc1\\x00'", "a control block that is not 1 + 32m bytes")]
    miss = [x[0] for x in bad if not re.search(x[1], t)]
    if not miss:
        c.add("receive-malformed-controls", sub, w, "rejects malformed control blocks: " + "; ".join(x[2] for x in bad), "Script Validation",
              "control block length 1 + 32m, m in 0..128; low bit of c[0] must be 1", "each is a rule of the clause", "holds")
    else:
        c.gone("receive-malformed-controls", sub, w, "all three malformed-control tests (missing: " + ", ".join(miss) + ")")
    consts = sorted(set(re.findall(r"decode\('([0-9a-f]{14,})'\)", t)))
    if consts:
        blob = "".join((B.VEC_DIR / f).read_text(encoding="utf-8") for f in ("p2mr_construction.json", "p2mr_spending.json")).lower()
        found = [h for h in consts if h in blob]
        c.add("receive-vector-constants", sub, w, f"{len(consts)} hex constants (roots, scripts, control blocks) copied from the BIP vectors p2mr_single_leaf_script_tree and p2mr_different_version_leaves", "Test Vectors and Reference Code",
              "p2mr_construction.json at the pinned commit", f"{len(found)} of {len(consts)} appear in the vendored vector files" + ("" if len(found) == len(consts) else "; missing: " + ", ".join(h[:16] + "…" for h in consts if h not in found)), "holds" if len(found) == len(consts) else "breaks")
    else:
        c.gone("receive-vector-constants", sub, w, "the decoded vector constants")


def _classifier_check(c: _Ctx) -> None:
    t = _read(c.repo, C0401)
    w = C0401
    sub = "SIT-BIP-0401 classifier"
    if t is None:
        c.gone("classifier-file", sub, w, "the file")
        return
    m = re.search(r"'v2_32B_p2mr_shaped':\s*\(bytes\(\[0x52,\s*32\]\)\s*\+\s*X,\s*0,\s*0,\s*0\)", t)
    c.add("classifier-p2mr-shape", sub, w, "a 0x52 0x20 <32-byte> output is classified with zero exposed-key counts (`v2_32B_p2mr_shaped`)", "Long Exposure vs Short Exposure Attacks (table: P2MR 'No*')",
          "P2MR does not put a public key in the output script; it becomes exposed only when a spend reveals one", "same treatment as this repository's census (`witness_v2`: 0 outputs counted at height 965,000)",
          "holds" if m else "unverifiable")


def scan(repo: Path, doc: dict | None = None) -> dict[str, Any]:
    """Run every check on a sitoshi clone; never raises for a missing or reworded file (those are unverifiable)."""
    repo = Path(repo).resolve()
    ex = (doc or {}).get("rules_extracted") or B.extract_rules(B.load_text())
    c = _Ctx(repo, B.rule_values(ex), ex)
    for fn in (_catalog_checks, _carrier_checks, _r614_checks, _spec_claims, _receive_checks, _classifier_check):
        try:
            fn(c)
        except Exception as exc:  # noqa: BLE001 - one broken reader must not hide the others
            c.checks.append({"id": f"error-{fn.__name__}", "subject": "scan", "where": fn.__name__, "their_statement": "-", "bip_clause": "-", "bip_says": "-",
                             "our_result": f"{type(exc).__name__}: {exc}", "verdict": "unverifiable"})
    tt = _read(repo, TEMPLATE)
    if tt and re.search(r"witness-v2/v3 P2QRH", tt):
        c.notes.append({"where": TEMPLATE, "note": "The roadmap line says `witness-v2/v3 P2QRH script-tree structure`. BIP-360 changed the witness version from 3 to 2 in %s (%s), and the output is called P2MR since %s. "
                        "Template text, not a rule check." % (c.r["rename_history"]["version"], c.r["rename_history"]["date"], c.r["rename_p2mr"]["version"])})
    counts = {k: sum(1 for x in c.checks if x["verdict"] == k) for k in ("holds", "breaks", "unverifiable")}
    return {"bip360_commit": B.BIPS_COMMIT, "bip360_sha256": hashlib.sha256(B.BIP360_PATH.read_bytes()).hexdigest(), "bip_version": c.r["version"],
            "counts": counts, "checks": c.checks, "notes": c.notes}


def digest(res: dict) -> str:
    return hashlib.sha256(json.dumps({"c": res["checks"], "n": res["notes"]}, sort_keys=True).encode()).hexdigest()


def summary(res: dict) -> dict:
    return {"bip360_commit": res["bip360_commit"], "bip_version": res["bip_version"], "counts": res["counts"], "checks": len(res["checks"]),
            "verdicts": {x["id"]: x["verdict"] for x in res["checks"]}}


def render(res: dict) -> list[str]:
    cn = res["counts"]
    L = ["## BIP-360 conformance of sitoshi's P2MR claims", "",
         f"Pinned BIP-360 {res['bip_version']} (`bitcoin/bips` `{res['bip360_commit'][:12]}`, SHA-256 `{res['bip360_sha256'][:16]}…`). "
         f"**{cn['holds']} hold, {cn['breaks']} break, {cn['unverifiable']} unverifiable** over {len(res['checks'])} checks. "
         "These are counted here and are not part of the totals above. Rules and method: [`docs/bip360.md`](../../docs/bip360.md); rules table and vectors: [`reports/bip360.md`](../bip360.md).",
         "", "| Check | Subject | Verdict |", "| --- | --- | --- |"]
    L += [f"| `{x['id']}` | {x['subject']} | {x['verdict']} |" for x in res["checks"]]
    L.append("")
    for x in res["checks"]:
        L += [f"- **`{x['id']}`** ({x['where']}), {x['verdict']}. sitoshi: {x['their_statement']} BIP clause *{x['bip_clause']}*: {x['bip_says']}. This repository: {x['our_result']}."]
    if res["notes"]:
        L += ["", "Observations without a verdict:", ""] + [f"- `{n['where']}`: {n['note']}" for n in res["notes"]]
    L.append("")
    return L


def render_md(res: dict) -> str:
    return "\n".join(render(res))
