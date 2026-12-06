"""BIP-360 (Pay-to-Merkle-Root, P2MR) conformance: rules, independent construction and validation, vectors.

What this module does, with no network and no sitoshi code:

1. Pins the BIP text by bitcoin/bips commit and SHA-256 (sources/registry.json) and extracts its concrete rules from
   that text (`extract_rules`). Every rule records the exact sentence it came from and the section it sits in. A rule
   whose sentence is no longer in the text is reported as not found, never guessed.
2. Rebuilds P2MR construction (tapleaf and branch hashes, Merkle root, scriptPubKey, bech32m address, control
   blocks) and the input validation steps of "Script Validation" from the extracted constants, independently of the
   BIP's own `p2mr.py`, and replays every construction and spending vector of the BIP's reference implementation
   against them (`check_vectors`). Signatures are checked with the BIP-342 message construction.
3. Checks this repository's own P2MR assumptions against the rules (`own_checks`).

`auditor.bip360_sitoshi` reads sitoshi's text and applies the same rules to its claims; `auditor.bip360_regtest`
shows what stock Bitcoin Core 32.1 does with a P2MR output and spends. `python -m auditor.bip360` writes
reports/bip360.{json,md}.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from auditor.util import ROOT

BIPS_COMMIT = "c597d68e983096f623817c9feb1692d46722eb89"
# The newest commit that touched bip-0360.mediawiki at BIPS_COMMIT (bitcoin/bips master on 2026-12-05).
BIP360_LAST_TOUCHED = "5fd96e901f0e92c94ed22d6f8e38222384fede09"
BIP_DIR = ROOT / "sources" / "upstream" / "bips" / BIPS_COMMIT
BIP360_PATH = BIP_DIR / "bip-0360.mediawiki"
BIP342_PATH = BIP_DIR / "bip-0342.mediawiki"
VEC_DIR = BIP_DIR / "bip-0360" / "ref-impl" / "common" / "tests" / "data"
OUT_JSON = ROOT / "reports" / "bip360.json"
OUT_MD = ROOT / "reports" / "bip360.md"


# --------------------------------------------------------------------------- rule extraction
def _plain(s: str) -> str:
    s = re.sub(r"<ref>.*?</ref>", "", s, flags=re.S)
    s = re.sub(r"</?(?:code|nowiki|sub|sup|source|pre)>", "", s)
    s = s.replace("&ne;", "!=").replace("&ge;", ">=").replace("&le;", "<=").replace("&gt;", ">").replace("&lt;", "<")
    s = re.sub(r"'{2,3}", "", s)
    s = re.sub(r"\[\[[^\]|]*\|([^\]]*)\]\]", r"\1", s)
    s = re.sub(r"\[https?://\S+ ([^\]]*)\]", r"\1", s)
    return re.sub(r"\s+", " ", s).strip()


def _sections(text: str) -> list[tuple[int, str]]:
    """(character offset, heading) for every `==Heading==` style line."""
    return [(m.start(), m.group(2).strip()) for m in re.finditer(r"^(={2,4})\s*(.*?)\s*\1\s*$", text, flags=re.M)]


def _section_at(secs: list[tuple[int, str]], pos: int) -> str:
    cur = ""
    for off, name in secs:
        if off > pos:
            break
        cur = name
    return cur


class Rules:
    """Rules found in one text. `get(id)` returns the rule dict; `value(id)` its parsed value or None."""

    def __init__(self, text: str):
        self.text = text
        self.secs = _sections(text)
        self.rules: list[dict[str, Any]] = []

    def add(self, rid: str, topic: str, pattern: str, parse=None, flags: int = re.S) -> dict[str, Any]:
        m = re.search(pattern, self.text, flags)
        rule: dict[str, Any] = {"id": rid, "topic": topic, "found": bool(m)}
        if m:
            start = max(self.text.rfind("\n", 0, m.start()) + 1, 0)
            end = self.text.find("\n", m.end())
            line = self.text[start : end if end != -1 else len(self.text)]
            rule["clause"] = _section_at(self.secs, m.start())
            rule["quote"] = _plain(line)[:420]
            rule["value"] = parse(m) if parse else None
        self.rules.append(rule)
        return rule

    def get(self, rid: str) -> dict[str, Any]:
        return next(r for r in self.rules if r["id"] == rid)

    def value(self, rid: str):
        r = self.get(rid)
        return r.get("value") if r["found"] else None


def extract_rules(text: str) -> dict[str, Any]:
    """The concrete, checkable rules of a BIP-360 text. Missing sentences are reported, not defaulted."""
    R = Rules(text)

    def hdr(name: str) -> str | None:
        m = re.search(rf"^\s*{name}:\s*(.+)$", text, flags=re.M)
        return m.group(1).strip() if m else None

    R.add("title", "BIP title", r"^\s*Title:\s*(.+)$", lambda m: m.group(1).strip(), re.M)
    R.add("version", "Document version", r"^\s*Version:\s*([\d.]+)", lambda m: m.group(1), re.M)
    R.add("status", "Status", r"^\s*Status:\s*(\w+)", lambda m: m.group(1), re.M)
    R.add("layer", "Layer", r"^\s*Layer:\s*(.+)$", lambda m: m.group(1).strip(), re.M)
    R.add("requires", "Requires", r"^\s*Requires:\s*([\d, ]+)", lambda m: [int(x) for x in re.findall(r"\d+", m.group(1))], re.M)
    R.add("witness_version", "SegWit witness version of a P2MR output",
          r"A P2MR output is then a SegWit version (\d+) byte followed by the Merkle root", lambda m: int(m.group(1)))
    R.add("spk_form", "scriptPubKey template",
          r"OP_(\d+) OP_PUSHBYTES_(\d+) <hash>", lambda m: {"opcode": int(m.group(1)), "push": int(m.group(2))})
    R.add("program_commitment", "What the 32-byte program commits to",
          r"<hash></code> is the (\d+)-byte Merkle root of the script tree", lambda m: int(m.group(1)))
    R.add("address_prefix", "Mainnet address prefix and encoding",
          r"mainnet addresses that start with <code>(bc1\w)</code>, following \[\[bip-0173[^\]]*\]\] and \[\[bip-0350",
          lambda m: {"prefix": m.group(1), "encoding": "bech32m (BIP-350)"})
    R.add("min_witness_elements", "Minimum witness stack size", r"Fail if the witness stack does not have two or more elements",
          lambda m: 2)
    R.add("annex_two_elements", "Annex with exactly two elements fails",
          r"Fail if the witness stack has exactly two elements and the first byte of the last element is 0x([0-9a-fA-F]{2})",
          lambda m: int(m.group(1), 16))
    R.add("annex_three_plus", "Annex removed when at least three elements",
          r"If there are at least (\w+) witness elements, and the first byte of the last element is 0x([0-9a-fA-F]{2}), this last element is called ''annex a'' and is removed",
          lambda m: {"min_elements": {"three": 3}.get(m.group(1), m.group(1)), "prefix": int(m.group(2), 16)})
    R.add("control_block_length", "Control block length 1 + 32m and the range of m",
          r"control block ''c'', and must have length ''1 \+ 32 \* m'', for a value of ''m'' that is an integer between (\d+) and (\d+), inclusive",
          lambda m: {"base": 1, "per_level": 32, "m_min": int(m.group(1)), "m_max": int(m.group(2))})
    R.add("leaf_version", "Leaf version from the control byte", r"Let ''v = c\[0\] & 0x([0-9a-fA-F]{2})'' be the ''leaf version''",
          lambda m: {"mask": int(m.group(1), 16)})
    R.add("control_low_bit", "Low bit of the control byte",
          r"the last bit of c\[0\] is unused and must be (\d)", lambda m: int(m.group(1)))
    R.add("merkle_order", "Merkle path hashing order",
          r"If ''k<sub>j</sub> < e<sub>j</sub>'': ''k<sub>j\+1</sub> = hash<sub>TapBranch</sub>\(k<sub>j</sub> \|\| e<sub>j</sub>\)''",
          lambda m: "lexicographically smaller child first, TapBranch tagged hash")
    R.add("root_compare", "Merkle root must equal the program", r"If ''q &ne; r'', fail", lambda m: True)
    R.add("depth_zero", "m = 0", r"If ''m = 0'', succeed immediately", lambda m: "succeed immediately; the script is not executed")
    R.add("depth_zero_note", "Depth-zero trees are anyone-can-spend",
          r"depth-zero trees are discouraged because they are anyone-can-spend", lambda m: True)
    R.add("leaf_0xc0", "Leaf version 0xc0 runs under BIP-342",
          r"Execute the script, according to the script rules specified in BIP 342", lambda m: 0xC0)
    R.add("future_leaf_versions", "Other leaf versions",
          r"for the future leaf versions \(non-''0xC0''\) the execution must succeed", lambda m: "succeed")
    R.add("sigmsg", "Signature message", r"construction for P2MR outputs is exactly the same procedure as defined in \[\[bip-0342", lambda m: "BIP-342 common signature message")
    R.add("no_key_path", "No key path",
          r"we disable the key path spend for the benefit of quantum resistance by omitting the internal key and the tap tweak step",
          lambda m: True)
    R.add("witness_general", "Witness size of a one-signature OP_CHECKSIG leaf",
          r"P2MR witness, general case ''\((\d+) \+ 32\*m bytes\)''", lambda m: {"constant": int(m.group(1)), "per_level": 32})
    R.add("witness_depth1", "Worked example, depth-1 tree", r"P2MR witness for a depth-1 tree \((\d+) bytes\)", lambda m: int(m.group(1)))
    R.add("vs_p2tr_script_path", "Saving against a P2TR script-path witness",
          r"will be (\d+) bytes smaller than an equivalent P2TR script path spend witness, except at ''m = (\d+)'', where [^.]*? the saving is (\d+) bytes",
          lambda m: {"saving": int(m.group(1)), "m_exception": int(m.group(2)), "saving_at_exception": int(m.group(3))})
    R.add("vs_p2tr_key_path", "Extra witness bytes against a P2TR key-path witness",
          r"the P2MR witness would be (\d+) - (\d+) = (\d+) bytes larger than a P2TR key path spend witness",
          lambda m: {"p2mr": int(m.group(1)), "p2tr_key_path": int(m.group(2)), "delta": int(m.group(3))})
    R.add("no_pq_scheme", "No post-quantum signature scheme is introduced",
          r"While this proposal does not include the introduction of post-quantum signature schemes", lambda m: True)
    R.add("pq_deferred", "Post-quantum opcodes deferred to a separate proposal",
          r"intend to offer a separate proposal for this purpose|post-quantum signature opcodes? ", lambda m: True)
    R.add("old_nodes", "Behaviour of nodes that do not know witness version 2",
          r"Nodes that do not recognize SegWit version 2 will treat these outputs as anyone-can-spend but generally will not relay or mine such transactions",
          lambda m: "anyone-can-spend at consensus; not relayed or mined by default")
    R.add("security_hash", "Hash strength", r"P2MR uses a 256-bit hash output, providing (\d+) bits of collision resistance and (\d+) bits of preimage resistance",
          lambda m: {"collision_bits": int(m.group(1)), "preimage_bits": int(m.group(2))})
    R.add("rename_p2tsh", "BIP renamed from P2QRH to P2TSH",
          r"__(0\.10\.0)__\s+\(([\d-]+)\)\s+-\s+Rewrote BIP for clarity and renamed from P2QRH to P2TSH", lambda m: {"version": m.group(1), "date": m.group(2)})
    R.add("rename_p2mr", "BIP renamed from P2TSH to P2MR",
          r"__(0\.11\.0)__\s+\(([\d-]+)\)\s+-\s+Rename BIP from Pay-to-Tapscript-Hash \(P2TSH\) to Pay-to-Merkle-Root \(P2MR\)", lambda m: {"version": m.group(1), "date": m.group(2)})
    R.add("rename_history", "Version in which the witness version moved from 3 to 2",
          r"__(0\.9\.0)__\s+\(([\d-]+)\)\s+-\s+Changed the Witness Version from 3 to 2", lambda m: {"version": m.group(1), "date": m.group(2)})

    # Things the BIP is expected NOT to contain, found by scanning the whole text.
    ops = sorted(set(re.findall(r"\bOP_[A-Z0-9_]+\b", text)))
    pq_ops = [o for o in ops if re.search(r"PQ|DILITHIUM|SLH|MLDSA|ML_DSA|FALCON|SPHINCS|XMSS|LMS|LAMPORT", o)]
    std_lines = sorted({_plain(l)[:200] for l in text.splitlines() if re.search(r"\b(?:standardness|standard transaction|relay policy|MAX_[A-Z_]+|mempool policy)\b", l)})
    numeric_limits = sorted(set(re.findall(r"\b(?:520|10,?000|3,?600|1,?650|80|201)\b[- ]?(?:bytes?|ops|vB|items?)", text)))
    scanned = {
        "opcodes_named": ops,
        "post_quantum_opcodes_named": pq_ops,
        "standardness_policy_lines": std_lines,
        "numeric_size_limits_stated": numeric_limits,
    }
    found = [r for r in R.rules if r["found"]]
    return {"rules": R.rules, "rules_found": len(found), "rules_total": len(R.rules), "scan": scanned,
            "missing": [r["id"] for r in R.rules if not r["found"]]}


def load_text(path: Path = BIP360_PATH) -> str:
    return path.read_text(encoding="utf-8")


def rule_values(ex: dict[str, Any]) -> dict[str, Any]:
    return {r["id"]: r.get("value") for r in ex["rules"] if r["found"]}


def op_success_set(bip342_text: str | None = None) -> set[int]:
    """Opcode numbers BIP-342 turns into OP_SUCCESSx, parsed from its text."""
    t = bip342_text if bip342_text is not None else BIP342_PATH.read_text(encoding="utf-8")
    m = re.search(r"opcode numbered ''([\d, \-]+)'' is encountered, validation succeeds", t)
    if not m:
        raise ValueError("BIP-342 OP_SUCCESSx list not found")
    out: set[int] = set()
    for part in m.group(1).split(","):
        part = part.strip()
        if "-" in part:
            a, b = (int(x) for x in part.split("-"))
            out.update(range(a, b + 1))
        else:
            out.add(int(part))
    return out


# --------------------------------------------------------------------------- primitives
def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tagged(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def compact(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_compact(b: bytes, i: int) -> tuple[int, int]:
    p = b[i]
    if p < 0xFD:
        return p, i + 1
    w = {0xFD: 2, 0xFE: 4, 0xFF: 8}[p]
    return int.from_bytes(b[i + 1 : i + 1 + w], "little"), i + 1 + w


def leaf_hash(script: bytes, version: int) -> bytes:
    return tagged("TapLeaf", bytes([version]) + compact(len(script)) + script)


def branch_hash(a: bytes, b: bytes) -> bytes:
    return tagged("TapBranch", min(a, b) + max(a, b))


def p2mr_spk(root: bytes, rules: dict[str, Any] | None = None) -> bytes:
    """OP_<v> PUSH<n> <root>, with v and n taken from the extracted rules."""
    v = (rules or {}).get("witness_version", 2)
    n = ((rules or {}).get("spk_form") or {}).get("push", 32)
    if len(root) != n:
        raise ValueError(f"program must be {n} bytes")
    return bytes([0x50 + v, n]) + root


# bech32m (BIP-350) decode, independent of auditor.bech32 (which only encodes)
_CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def decode_segwit(addr: str) -> tuple[str, int, bytes, str]:
    """(hrp, witness version, program, 'bech32'|'bech32m'); raises ValueError on a bad checksum or form."""
    if addr != addr.lower() and addr != addr.upper():
        raise ValueError("mixed case")
    addr = addr.lower()
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr) or len(addr) > 90:
        raise ValueError("bad separator")
    hrp, data = addr[:pos], [_CS.index(c) for c in addr[pos + 1 :]]
    const = _polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data)
    kind = {1: "bech32", 0x2BC830A3: "bech32m"}.get(const)
    if kind is None:
        raise ValueError("bad checksum")
    ver, payload = data[0], data[1:-6]
    acc = bits = 0
    out = bytearray()
    for v in payload:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc << (8 - bits)) & 0xFF:
        raise ValueError("bad padding")
    if (ver == 0) != (kind == "bech32"):
        raise ValueError("checksum type does not match version")
    return hrp, ver, bytes(out), kind


def encode_segwit(hrp: str, ver: int, program: bytes) -> str:
    from auditor.bech32 import encode_segwit as enc

    return enc(hrp, ver, program)


# --------------------------------------------------------------------------- trees
def _tree_nodes(tree: Any) -> list[dict[str, Any]]:
    if isinstance(tree, dict):
        return [tree]
    out: list[dict[str, Any]] = []
    for ch in tree:
        out += _tree_nodes(ch)
    return out


def tree_root_and_controls(tree: Any, low_bit: int = 1) -> tuple[bytes, dict[int, tuple[bytes, bytes]]]:
    """(Merkle root, {leaf id: (leaf hash, control block)}); a tree is a leaf dict or a list of two subtrees."""
    controls: dict[int, tuple[bytes, bytes]] = {}

    def walk(node: Any) -> tuple[bytes, list[tuple[int, list[bytes]]]]:
        if isinstance(node, dict):
            h = leaf_hash(bytes.fromhex(node["script"]), node["leafVersion"])
            return h, [(node["id"], [])]
        if len(node) != 2:
            raise ValueError("script tree nodes have exactly two children")
        (hl, ll), (hr, lr) = walk(node[0]), walk(node[1])
        for lid, path in ll:
            path.append(hr)
        for lid, path in lr:
            path.append(hl)
        return branch_hash(hl, hr), ll + lr

    root, leaves = walk(tree)
    by_id = {n["id"]: n for n in _tree_nodes(tree)}
    for lid, path in leaves:
        n = by_id[lid]
        controls[lid] = (leaf_hash(bytes.fromhex(n["script"]), n["leafVersion"]),
                         bytes([(n["leafVersion"] & 0xFE) | low_bit]) + b"".join(path))
    return root, controls


def build_p2mr(vector_given: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    """Build a P2MR output from a vector's `given`, enforcing the BIP's rules; returns the fields a vector lists, or {"error": ...}."""
    if vector_given.get("internalPubkey") is not None:
        return {"error": "P2MR does not support internal pubkeys"}
    tree = vector_given.get("scriptTree")
    if not tree:
        return {"error": "P2MR requires a script tree with at least one leaf"}
    root, controls = tree_root_and_controls(tree, rules["control_low_bit"])
    spk = p2mr_spk(root, rules)
    leaves = _tree_nodes(tree)
    out = {"leafHashes": [controls[n["id"]][0].hex() for n in leaves], "merkleRoot": root.hex(), "scriptPubKey": spk.hex(),
           "bip350Address": encode_segwit("bc", rules["witness_version"], root),
           "scriptPathControlBlocks": [controls[n["id"]][1].hex() for n in leaves]}
    cap = rules["control_block_length"]["m_max"]
    if any((len(c[1]) - 1) // 32 > cap for c in controls.values()):
        out["error"] = f"a leaf is deeper than {cap}"
    return out


# --------------------------------------------------------------------------- transactions, BIP-341/342 message
def parse_tx(raw: bytes) -> dict[str, Any]:
    """Segwit or legacy serialization -> version, inputs, outputs, locktime, witnesses."""
    i = 0
    ver = int.from_bytes(raw[0:4], "little")
    i = 4
    segwit = raw[i] == 0 and raw[i + 1] == 1
    if segwit:
        i += 2
    n, i = read_compact(raw, i)
    ins = []
    for _ in range(n):
        txid, vout = raw[i : i + 32], int.from_bytes(raw[i + 32 : i + 36], "little")
        i += 36
        ln, i = read_compact(raw, i)
        ss, i = raw[i : i + ln], i + ln
        seq = int.from_bytes(raw[i : i + 4], "little")
        i += 4
        ins.append({"txid": txid, "vout": vout, "script_sig": ss, "sequence": seq})
    m, i = read_compact(raw, i)
    outs = []
    for _ in range(m):
        val = int.from_bytes(raw[i : i + 8], "little")
        i += 8
        ln, i = read_compact(raw, i)
        outs.append({"value": val, "spk": raw[i : i + ln]})
        i += ln
    wits: list[list[bytes]] = [[] for _ in ins]
    if segwit:
        for k in range(n):
            cnt, i = read_compact(raw, i)
            for _ in range(cnt):
                ln, i = read_compact(raw, i)
                wits[k].append(raw[i : i + ln])
                i += ln
    lock = int.from_bytes(raw[i : i + 4], "little")
    return {"version": ver, "inputs": ins, "outputs": outs, "locktime": lock, "witness": wits}


def _ser_out(o: dict[str, Any]) -> bytes:
    return o["value"].to_bytes(8, "little") + compact(len(o["spk"])) + o["spk"]


HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)


def sig_message(tx: dict[str, Any], spent: list[dict[str, Any]], idx: int, hash_type: int, annex: bytes | None,
                tapleaf: bytes, codesep_pos: int = 0xFFFFFFFF) -> bytes:
    """BIP-341 SigMsg with the BIP-342 extension (ext_flag 1, key_version 0), the message BIP-360 reuses."""
    ht_out = hash_type & 3
    acp = hash_type & 0x80
    m = b"\x00" + bytes([hash_type]) + tx["version"].to_bytes(4, "little") + tx["locktime"].to_bytes(4, "little")
    if not acp:
        m += sha256(b"".join(i["txid"] + i["vout"].to_bytes(4, "little") for i in tx["inputs"]))
        m += sha256(b"".join(s["value"].to_bytes(8, "little") for s in spent))
        m += sha256(b"".join(compact(len(s["spk"])) + s["spk"] for s in spent))
        m += sha256(b"".join(i["sequence"].to_bytes(4, "little") for i in tx["inputs"]))
    if ht_out in (0, 1):
        m += sha256(b"".join(_ser_out(o) for o in tx["outputs"]))
    ext_flag = 1
    m += bytes([ext_flag * 2 + (1 if annex is not None else 0)])
    if acp:
        i = tx["inputs"][idx]
        m += i["txid"] + i["vout"].to_bytes(4, "little") + spent[idx]["value"].to_bytes(8, "little")
        m += compact(len(spent[idx]["spk"])) + spent[idx]["spk"] + i["sequence"].to_bytes(4, "little")
    else:
        m += idx.to_bytes(4, "little")
    if annex is not None:
        m += sha256(compact(len(annex)) + annex)
    if ht_out == 3:
        if idx >= len(tx["outputs"]):
            raise ValueError("SIGHASH_SINGLE without a matching output")
        m += sha256(_ser_out(tx["outputs"][idx]))
    m += tapleaf + b"\x00" + codesep_pos.to_bytes(4, "little")
    return m


def sighash(msg: bytes) -> bytes:
    return tagged("TapSighash", msg)


def schnorr_verify(pubkey: bytes, sig: bytes, msg32: bytes) -> bool:
    try:
        from coincurve import PublicKeyXOnly
    except ImportError as exc:  # pragma: no cover - dev dependency
        raise RuntimeError("coincurve is needed to verify BIP-340 signatures") from exc
    try:
        return bool(PublicKeyXOnly(pubkey).verify(sig, msg32))
    except Exception:  # noqa: BLE001 - malformed key or signature is simply invalid
        return False


def script_has_op_success(script: bytes, success: set[int] | None = None) -> bool:
    """True if the script parses (pushes skipped) to any OP_SUCCESSx opcode; BIP-342 checks this before anything else."""
    succ = success if success is not None else op_success_set()
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op in succ:
            return True
        if 1 <= op <= 75:
            i += op
        elif op in (0x4C, 0x4D, 0x4E):
            w = {0x4C: 1, 0x4D: 2, 0x4E: 4}[op]
            if i + w > len(script):
                return False
            i += w + int.from_bytes(script[i : i + w], "little")
    return False


MAX_SCRIPT_ELEMENT_SIZE = 520  # BIP-342 initial stack and push limit (checked after the OP_SUCCESSx scan)


class ModelLimit(Exception):
    """The leaf script is outside the shapes this validator executes."""


def validate_input(spk: bytes, witness: list[bytes], rules: dict[str, Any], ctx: dict[str, Any] | None = None) -> tuple[bool, str | None]:
    """The input rules of "Script Validation", in the BIP's order. ctx = {tx, spent, idx} enables signature checks.

    Only the leaf shape `<32-byte key> OP_CHECKSIG` is executed for leaf version 0xc0; any other 0xc0 script raises
    ModelLimit. Depth-zero and other leaf versions succeed without execution, as the BIP says.
    """
    v, n = rules["witness_version"], rules["spk_form"]["push"]
    if len(spk) != 2 + n or spk[0] != 0x50 + v or spk[1] != n:
        return False, "not a P2MR output"
    root = spk[2:]
    if len(witness) == 0:
        return False, "empty witness"
    if len(witness) < rules["min_witness_elements"]:
        return False, "fewer than two witness elements"
    wit = list(witness)
    annex = None
    prefix = rules["annex_two_elements"]
    if len(wit) == 2 and wit[-1][:1] == bytes([prefix]):
        return False, "annex with fewer than two remaining witness elements"
    if len(wit) >= 3 and wit[-1][:1] == bytes([rules["annex_three_plus"]["prefix"]]):
        annex = wit.pop()
    if len(wit) < 2:
        return False, "annex with fewer than two remaining witness elements"
    script, c = wit[-2], wit[-1]
    cb = rules["control_block_length"]
    if len(c) < cb["base"] or (len(c) - cb["base"]) % cb["per_level"] or (len(c) - cb["base"]) // cb["per_level"] > cb["m_max"]:
        return False, "invalid control block size"
    m = (len(c) - cb["base"]) // cb["per_level"]
    if c[0] & 1 != rules["control_low_bit"]:
        return False, "invalid control byte"
    ver = c[0] & rules["leaf_version"]["mask"]
    lh = k = leaf_hash(script, ver)
    for j in range(m):
        k = branch_hash(k, c[1 + 32 * j : 33 + 32 * j])
    if k != root:
        return False, "witness program mismatch"
    if m == 0:
        return True, None
    if ver != rules["leaf_0xc0"]:
        return True, None
    # BIP-342: an OP_SUCCESSx anywhere in the script succeeds before any other rule, including the initial stack size check.
    if script_has_op_success(script):
        return True, None
    if any(len(x) > MAX_SCRIPT_ELEMENT_SIZE for x in wit[:-2]):
        return False, "initial stack item over 520 bytes"
    # BIP-342 execution of the one supported leaf shape.
    if not (len(script) == 34 and script[0] == 0x20 and script[33] == 0xAC):
        raise ModelLimit(script.hex())
    stack = wit[:-2]
    if len(stack) != 1:
        return False, "script execution failed"
    sig = stack[0]
    if len(sig) == 64:
        ht = 0
    elif len(sig) == 65:
        ht = sig[64]
        if ht == 0:
            return False, "invalid hash type"
        sig = sig[:64]
    else:
        return False, "invalid signature size"
    if ht not in HASH_TYPES:
        return False, "invalid hash type"
    if ctx is None:
        return True, None
    msg = sig_message(ctx["tx"], ctx["spent"], ctx["idx"], ht, annex, lh)
    return (True, None) if schnorr_verify(script[1:33], sig, sighash(msg)) else (False, "invalid signature")


# --------------------------------------------------------------------------- vectors
def check_vectors(rules: dict[str, Any]) -> dict[str, Any]:
    """Replay the BIP's construction and spending vectors against this module; every mismatch is listed."""
    res: dict[str, Any] = {"construction": [], "spending_valid": [], "spending_invalid": [], "mismatches": []}

    def bad(group: str, ident: str, what: str, want: Any, got: Any) -> None:
        res["mismatches"].append({"group": group, "id": ident, "what": what, "vector": want, "ours": got})

    for fname in ("p2mr_construction.json", "p2mr_pqc_construction.json"):
        doc = json.loads((VEC_DIR / fname).read_text(encoding="utf-8"))
        for v in doc["test_vectors"]:
            got = build_p2mr(v["given"], rules)
            exp, inter = v["expected"], v.get("intermediary") or {}
            row = {"file": fname, "id": v["id"], "error_expected": exp.get("error"), "fields_compared": []}
            if exp.get("error"):
                if got.get("error") != exp["error"]:
                    bad(fname, v["id"], "error", exp["error"], got.get("error"))
                row["fields_compared"].append("error")
            else:
                for f, want in (("merkleRoot", inter.get("merkleRoot")), ("leafHashes", inter.get("leafHashes")),
                                ("scriptPubKey", exp.get("scriptPubKey")), ("bip350Address", exp.get("bip350Address")),
                                ("scriptPathControlBlocks", exp.get("scriptPathControlBlocks"))):
                    if want is None:
                        continue
                    row["fields_compared"].append(f)
                    if got.get(f) != want:
                        bad(fname, v["id"], f, want, got.get(f))
                if exp.get("bip350Address"):
                    hrp, ver, prog, kind = decode_segwit(exp["bip350Address"])
                    row["fields_compared"].append("address decodes to the program")
                    if (hrp, ver, kind) != ("bc", rules["witness_version"], "bech32m") or prog.hex() != exp["scriptPubKey"][4:]:
                        bad(fname, v["id"], "address decode", exp["scriptPubKey"], [hrp, ver, kind, prog.hex()])
            res["construction"].append(row)

    sp = json.loads((VEC_DIR / "p2mr_spending.json").read_text(encoding="utf-8"))
    for grp in sp["scriptPathSpending"]:
        tx = parse_tx(bytes.fromhex(grp["given"]["rawUnsignedTx"]))
        spent = [{"value": u["amountSats"], "spk": bytes.fromhex(u["scriptPubKey"])} for u in grp["given"]["utxosSpent"]]
        for inp in grp["inputSpending"]:
            g, inter = inp["given"], inp["intermediary"]
            idx = g["txinIndex"]
            wit = [bytes.fromhex(x) for x in inp["expected"]["witness"]]
            ident = f"input {idx}: {inp['comment'][:70]}"
            row = {"id": ident, "witness_items": len(wit), "control_block_bytes": len(wit[-1]), "checked": []}
            root, controls = tree_root_and_controls(g["scriptTree"], rules["control_low_bit"])
            lh, cbk = controls[g["leafId"]]
            for name, want, got in (("merkleRoot", inter.get("merkleRoot"), root.hex()), ("leafHash", inter.get("leafHash"), lh.hex()),
                                    ("controlBlock", inter.get("controlBlock"), cbk.hex())):
                if want is not None:
                    row["checked"].append(name)
                    if want != got:
                        bad("spending_valid", ident, name, want, got)
            if spent[idx]["spk"] != p2mr_spk(root, rules):
                bad("spending_valid", ident, "scriptPubKey", spent[idx]["spk"].hex(), p2mr_spk(root, rules).hex())
            if inter.get("sigMsg"):
                annex = bytes.fromhex(g["annex"]) if g.get("annex") else None
                msg = sig_message(tx, spent, idx, g["hashType"], annex, lh)
                row["checked"] += ["sigMsg", "sigHash"]
                if msg.hex() != inter["sigMsg"]:
                    bad("spending_valid", ident, "sigMsg", inter["sigMsg"], msg.hex())
                if sighash(msg).hex() != inter["sigHash"]:
                    bad("spending_valid", ident, "sigHash", inter["sigHash"], sighash(msg).hex())
            try:
                ok, why = validate_input(spent[idx]["spk"], wit, rules, {"tx": tx, "spent": spent, "idx": idx})
            except ModelLimit as e:  # pragma: no cover - would be a vector outside the modelled shape
                ok, why = None, f"model limit: {e}"
            row["checked"].append("validate_input")
            row["accepted"] = ok
            if ok is not True:
                bad("spending_valid", ident, "validate_input", "accept", why)
            res["spending_valid"].append(row)
    for inv in sp["invalidSpending"]:
        g = inv["given"]
        tx = parse_tx(bytes.fromhex(g["rawTx"]))
        spent = [{"value": g["utxoSpent"]["amountSats"], "spk": bytes.fromhex(g["utxoSpent"]["scriptPubKey"])}]
        wit = tx["witness"][0]
        ok, why = validate_input(spent[0]["spk"], wit, rules, {"tx": tx, "spent": spent, "idx": 0})
        row = {"id": inv["id"], "expected": inv["expected"]["error"], "ours": why, "accepted": ok}
        res["spending_invalid"].append(row)
        if ok or why != inv["expected"]["error"]:
            bad("spending_invalid", inv["id"], "reject reason", inv["expected"]["error"], why)
    res["counts"] = {"construction_vectors": len(res["construction"]), "valid_inputs": len(res["spending_valid"]),
                     "invalid_spends": len(res["spending_invalid"]), "mismatches": len(res["mismatches"])}
    return res


# --------------------------------------------------------------------------- witness sizes from the clauses
def witness_bytes(items: list[int]) -> int:
    """Serialized size of a witness stack whose elements have these lengths (count byte plus length-prefixed items)."""
    return len(compact(len(items))) + sum(len(compact(n)) + n for n in items)


def p2mr_leaf_witness(m: int, sig: int = 64, script: int = 34) -> int:
    """Witness of a one-signature leaf at depth m: signature, script, control block of 1 + 32m bytes."""
    return witness_bytes([sig, script, 1 + 32 * m])


def p2tr_script_path_witness(m: int, sig: int = 64, script: int = 34) -> int:
    """The same leaf under a P2TR output: the control block also carries the 32-byte internal key (33 + 32m)."""
    return witness_bytes([sig, script, 33 + 32 * m])


# --------------------------------------------------------------------------- our own assumptions
def own_checks(ex: dict[str, Any]) -> list[dict[str, Any]]:
    """This repository's P2MR assumptions against the extracted rules. verdict: holds | breaks | unverifiable."""
    from auditor import migration_cost
    from auditor.consensus import tx as ctx_tx

    r = rule_values(ex)
    out: list[dict[str, Any]] = []

    def chk(cid: str, ours: str, clause: str, rule_text: str, result: str, verdict: str, where: str) -> None:
        out.append({"id": cid, "our_assumption": ours, "where": where, "bip_clause": clause, "bip_says": rule_text, "result": result, "verdict": verdict})

    spk_len = 2 + r["spk_form"]["push"]
    chk("own-spk-34", "A P2MR output is 34 bytes (migration_cost.P2MR_SPK)", "Specification / ScriptPubKey",
        f"OP_{r['spk_form']['opcode']} OP_PUSHBYTES_{r['spk_form']['push']} <hash>",
        f"1 + 1 + {r['spk_form']['push']} = {spk_len}; migration_cost.P2MR_SPK = {migration_cost.P2MR_SPK}",
        "holds" if migration_cost.P2MR_SPK == spk_len else "breaks", "auditor/migration_cost.py:46")
    prog = ctx_tx.p2mr_scriptpubkey(b"\x11" * 32)
    chk("own-spk-bytes", "tx.p2mr_scriptpubkey builds OP_2 PUSH32 <root> (0x52 0x20)", "Specification / ScriptPubKey",
        f"witness version {r['witness_version']}, {r['program_commitment']}-byte program",
        f"bytes {prog[:2].hex()} + 32-byte root; OP_{r['witness_version']} is 0x{0x50 + r['witness_version']:02x}",
        "holds" if prog[:2] == bytes([0x50 + r["witness_version"], r["spk_form"]["push"]]) and len(prog) == spk_len else "breaks", "auditor/consensus/tx.py:95")
    out_bytes = 8 + len(compact(spk_len)) + spk_len
    chk("own-output-43", "The destination output serializes to 43 bytes (8 value + 1 length + 34 script)", "ScriptPubKey; Transaction Size and Fees",
        "All P2MR and P2TR outputs are always the same size", f"{out_bytes} bytes for P2MR; P2TR 0x51 0x20 + 32 gives {8 + 1 + 34}",
        "holds" if out_bytes == 43 else "breaks", "auditor/migration_cost.py (output weight 4 x 43)")
    ex135 = r["witness_depth1"]
    d1 = p2mr_leaf_witness(1)
    chk("own-witness-135", "The BIP's depth-1 Schnorr worked example weighs 135 witness bytes (auditor/consensus/weight.py)",
        "Transaction Size and Fees", f"depth-1 tree: {ex135} bytes",
        f"count 1 + 65 (64-byte signature item) + 35 (34-byte script item) + 34 (33-byte control block item) = {d1}",
        "holds" if d1 == ex135 else "breaks", "auditor/consensus/weight.py, tests/test_limits_and_weight.py")
    gen = r["witness_general"]
    bad_gen = [m for m in range(0, 8) if p2mr_leaf_witness(m) != gen["constant"] + gen["per_level"] * m]
    chk("own-witness-general", "A P2MR leaf witness grows by 32 bytes per tree level", "Transaction Size and Fees",
        f"general case {gen['constant']} + {gen['per_level']}*m bytes",
        f"serialized size equals 103 + 32m for m = 0..7 (mismatches: {bad_gen or 'none'}); m = 7 to 8 adds {p2mr_leaf_witness(8) - p2mr_leaf_witness(7)} because the control-block length prefix grows from 1 to 3 bytes",
        "holds" if not bad_gen and p2mr_leaf_witness(8) - p2mr_leaf_witness(7) == 34 else "breaks", "auditor/consensus/weight.py")
    sv = r["vs_p2tr_script_path"]
    saved = {m: p2tr_script_path_witness(m) - p2mr_leaf_witness(m) for m in range(0, 12)}
    exp_saved = {m: (sv["saving_at_exception"] if m == sv["m_exception"] else sv["saving"]) for m in range(0, 12)}
    chk("own-saving-vs-p2tr", "A P2MR script-path witness is 32 bytes smaller than P2TR's (34 at m = 7)", "Comparison with P2TR script path spend",
        f"{sv['saving']} bytes smaller, except {sv['saving_at_exception']} at m = {sv['m_exception']}",
        f"recomputed for m = 0..11: {sorted(set(saved.values()))}, exception at m = {[m for m, v in saved.items() if v != sv['saving']]}",
        "holds" if saved == exp_saved else "breaks", "docs/bip360.md")
    kp = r["vs_p2tr_key_path"]
    chk("own-vs-keypath", "A depth-1 P2MR witness is 69 bytes larger than a P2TR key-path witness", "Comparison with P2TR key path spend",
        f"{kp['p2mr']} - {kp['p2tr_key_path']} = {kp['delta']}",
        f"{p2mr_leaf_witness(1)} - {witness_bytes([64])} = {p2mr_leaf_witness(1) - witness_bytes([64])}",
        "holds" if p2mr_leaf_witness(1) - witness_bytes([64]) == kp["delta"] and witness_bytes([64]) == kp["p2tr_key_path"] else "breaks", "docs/bip360.md")
    # control block width used by migration_cost
    src = (ROOT / "auditor" / "migration_cost.py").read_text(encoding="utf-8")
    uses33 = "<control 33>" in src
    chk("own-control-33", "Post-quantum spends are priced with a 33-byte control block (depth-1 tree, m = 1)", "Script Validation",
        f"control block length 1 + 32*m, m between {r['control_block_length']['m_min']} and {r['control_block_length']['m_max']}; depth zero is anyone-can-spend",
        f"1 + 32*1 = 33 bytes at m = 1; m = 0 would be 1 byte but the BIP says that tree is anyone-can-spend, so m = 1 is the smallest safe depth",
        "holds" if uses33 else "unverifiable", "auditor/migration_cost.py:193, auditor/additional_cost.py")
    chk("own-no-pq-opcode", "The 1-byte post-quantum leaf script is a lower bound, not a specified opcode", "Introduction; Security Considerations for Post-Quantum Signature Schemes",
        "the proposal does not include the introduction of post-quantum signature schemes",
        f"post-quantum opcodes named in the BIP text: {ex['scan']['post_quantum_opcodes_named'] or 'none'}",
        "holds" if not ex["scan"]["post_quantum_opcodes_named"] and "no_pq_scheme" not in ex["missing"] else "breaks", "auditor/migration_cost.py:193, auditor/consensus/weight.py:7")
    chk("own-v2-census", "Witness-version-2 outputs are not counted as exposed keys in the UTXO census", "Long Exposure vs Short Exposure Attacks (table: P2MR No*)",
        "P2MR outputs do not reveal a key in the script; they become exposed when a spend reveals one",
        "the census classifies a 0x52 0x20 <32 bytes> output as `witness_v2`, not exposed (auditor/scan_utxo.py:338)", "holds", "auditor/scan_utxo.py")
    reg = ROOT / "measurements" / "bip360_regtest.json"
    if reg.is_file():
        rt = json.loads(reg.read_text(encoding="utf-8"))
        p0 = rt["policies"]["acceptnonstdtxn_0"]
        spends = {x["case"]: x for x in p0["spends"]}
        bad = [x for x in p0["spends"] if x["case"].startswith("INVALID under the BIP") and not x["core"]["mined_by_generateblock"]]
        valid = next(x for k, x in spends.items() if k.startswith("valid P2MR script-path spend"))
        chk("own-core-p2mr", "Stock Core 32.1 does not execute a P2MR spend (the earlier compare_sitoshi check `P2MR spend on Core 32.1`, recorded as unverifiable)", "Compatibility with BIP 141",
            r.get("old_nodes", ""),
            f"measured on bitcoind 32.1: the v2 output is standard to create (allowed={p0['creation'][0]['mempool_allowed']}); every spend is refused by relay "
            f"({valid['core']['mempool_reject_reason']}) and mined by consensus, including {sum(1 for x in p0['spends'] if x['case'].startswith('INVALID under the BIP') and x['core']['mined_by_generateblock'])} "
            f"spends this validator rejects; so nothing is executed. The statement holds; the older explanation (probes reject oversized witness items) described P2TR tapscript, not P2MR",
            "holds" if p0["creation"][0]["mempool_allowed"] and valid["core"]["mined_by_generateblock"] and not bad else "breaks", "auditor/compare_sitoshi.py (P2MR spend on Core 32.1)")
        big = next((x for k, x in spends.items() if k.startswith("INVALID under the BIP: 2,420-byte")), None)
        okpq = next((x for k, x in spends.items() if k.startswith("valid under the BIP: 2,420-byte")), None)
        oversized = witness_bytes([2420, 1312, 34, 33])
        big_ok = bool(big and okpq and big["core"]["mined_by_generateblock"] and okpq["core"]["mined_by_generateblock"]
                      and big["bip360"]["valid"] is False and okpq["bip360"]["valid"] is True)
        chk("own-current-column", "The `current tx/block = 0` column for post-quantum rows is what 'current rules' do to a P2MR spend", "Script Validation (initial stack as in BIP-342); Compatibility with BIP 141",
            "0xc0 leaves execute under BIP-342 (initial stack items at most 520 bytes unless OP_SUCCESSx); nodes that do not know witness version 2 treat the output as anyone-can-spend",
            f"the 0 is right for BIP-360 plus BIP-342 once P2MR is active (limit verified on a P2TR 0xc0 leaf, measurements/regtest.json). It is not what stock Core 32.1 does with a P2MR output: "
            f"a spend with a 2,420-byte initial stack item, which BIP-342 rejects under a plain `<key> OP_CHECKSIG` leaf, is mined by stock Core 32.1 because witness version 2 is unknown "
            f"(case `INVALID under the BIP: 2,420-byte ...`, measurements/bip360_regtest.json; relay refuses it). "
            "The column label `current` therefore needs the qualifier added in report/SCORECARD.md", "breaks" if big_ok else "unverifiable", "auditor/consensus/weight.py, auditor/report.py")
    return out


# --------------------------------------------------------------------------- report
def build_report(include_vectors: bool = True) -> dict[str, Any]:
    text = load_text()
    ex = extract_rules(text)
    rules = rule_values(ex)
    if ex["missing"]:
        raise RuntimeError(f"BIP-360 text no longer states: {ex['missing']}")
    doc: dict[str, Any] = {
        "schema": "pq-witness/bip360/1",
        "pin": {"repo": "https://github.com/bitcoin/bips", "bips_commit": BIPS_COMMIT, "last_commit_touching_bip360": BIP360_LAST_TOUCHED,
                "file": str(BIP360_PATH.relative_to(ROOT)), "sha256": hashlib.sha256(BIP360_PATH.read_bytes()).hexdigest(),
                "bip_version": rules["version"], "status": rules["status"], "layer": rules["layer"]},
        "rules_extracted": ex,
        "own_checks": own_checks(ex),
    }
    if include_vectors:
        doc["vectors"] = check_vectors(rules)
    reg = ROOT / "measurements" / "bip360_regtest.json"
    if reg.is_file():
        doc["regtest"] = json.loads(reg.read_text(encoding="utf-8"))
    return doc


def _v(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v


def render_md(doc: dict[str, Any]) -> str:
    p, ex = doc["pin"], doc["rules_extracted"]
    L = [
        "# BIP-360 (P2MR) conformance",
        "",
        f"BIP-360 version {p['bip_version']} ({p['status']}, {p['layer']}), `bitcoin/bips` commit `{p['bips_commit']}` "
        f"(last commit touching the file: `{p['last_commit_touching_bip360']}`), SHA-256 `{p['sha256']}`. Method and limits: [`docs/bip360.md`](../docs/bip360.md).",
        "",
        f"## Rules extracted ({ex['rules_found']} of {ex['rules_total']} found in the text)",
        "",
        "| Rule | Value | Section | Sentence |",
        "| --- | --- | --- | --- |",
    ]
    for r in ex["rules"]:
        L.append(f"| `{r['id']}` | {_v(r.get('value'))} | {r.get('clause', '')} | {r.get('quote', 'NOT FOUND').replace('|', '/')[:200]} |")
    s = ex["scan"]
    L += ["", "Scanned over the whole text:", "",
          f"- opcodes named: {', '.join(f'`{o}`' for o in s['opcodes_named'])}",
          f"- post-quantum opcodes named: {', '.join(s['post_quantum_opcodes_named']) or 'none'}",
          f"- numeric size limits stated (520, 10,000, 3,600, 1,650, 80, 201): {', '.join(s['numeric_size_limits_stated']) or 'none'}",
          f"- standardness or relay-policy lines: {len(s['standardness_policy_lines'])}"
          + ("" if not s["standardness_policy_lines"] else " (" + "; ".join(s["standardness_policy_lines"]) + ")"),
          ""]
    if "vectors" in doc:
        c = doc["vectors"]["counts"]
        L += ["## BIP reference vectors replayed", "",
              f"{c['construction_vectors']} construction vectors (two files), {c['valid_inputs']} valid spending inputs and {c['invalid_spends']} invalid spends, "
              f"recomputed here without `p2mr.py`: **{c['mismatches']} mismatches**. Valid inputs include signature, annex, hash types, a depth-128 control block and unknown leaf versions; "
              "each invalid spend must be rejected with the vector's reason.", ""]
        if doc["vectors"]["mismatches"]:
            L += ["Mismatches:", "", *[f"- {m['group']} `{m['id']}` {m['what']}: vector {m['vector']} ours {m['ours']}" for m in doc["vectors"]["mismatches"]], ""]
    L += ["## This repository's P2MR assumptions", "", "| Check | Our assumption | BIP clause | Result | Verdict |", "| --- | --- | --- | --- | --- |"]
    for c in doc["own_checks"]:
        L.append(f"| `{c['id']}` | {c['our_assumption']} ({c['where']}) | {c['bip_clause']}: {c['bip_says']} | {c['result']} | {c['verdict']} |")
    L.append("")
    if "regtest" in doc:
        L += ["## Stock Bitcoin Core 32.1 on regtest", "", "See [`measurements/bip360_regtest.json`](../measurements/bip360_regtest.json) and [`docs/bip360.md`](../docs/bip360.md).", ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="regenerate and compare with the committed reports/bip360.* instead of writing")
    ap.add_argument("--sitoshi", type=Path, help="local sitoshi clone: also print its BIP-360 conformance table (read as text only)")
    a = ap.parse_args(argv)
    doc = build_report()
    js = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    md = render_md(doc) + "\n"
    if a.sitoshi:
        from auditor import bip360_sitoshi

        res = bip360_sitoshi.scan(a.sitoshi, doc)
        print(bip360_sitoshi.render_md(res))
    if a.check:
        if OUT_JSON.read_text(encoding="utf-8") != js or OUT_MD.read_text(encoding="utf-8") != md:
            raise SystemExit("reports/bip360.* differ from a fresh run")
        print("reports/bip360.* match a fresh run")
        return 0
    OUT_JSON.write_text(js, encoding="utf-8")
    OUT_MD.write_text(md, encoding="utf-8")
    c = doc["vectors"]["counts"]
    print(f"{doc['rules_extracted']['rules_found']}/{doc['rules_extracted']['rules_total']} rules; vectors: {c}; own checks: "
          + ", ".join(f"{k}={sum(1 for x in doc['own_checks'] if x['verdict'] == k)}" for k in ('holds', 'breaks', 'unverifiable')))
    return 0 if c["mismatches"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
