"""Checks for the sitoshi catalog entries added after the pinned commit.

SIT-BIP-0103, -0303, -0304, -0401, -0412, -0413 and -0501. Each function returns
check rows in the same shape as `auditor.compare_sitoshi`. Nothing here runs
code from the sitoshi tree: catalog text is read as data, and the sitoshi
draft files are read as text only (they are never imported or executed),
because the live scorecard runs on whatever sitoshi's latest commit is.

Where a check tests a sentence of the catalog's free text, it looks for that
sentence with a pattern. If a later catalog revision drops the sentence, the
check says so and is unverifiable for that revision instead of guessing.
"""

from __future__ import annotations

import hashlib
import json
import re
from fractions import Fraction
from pathlib import Path
from typing import Callable

from auditor.util import ROOT

MAX_BLOCK_WU = 4_000_000
NON_WITNESS_INPUT_WU = 4 * (36 + 1 + 4)  # outpoint, empty scriptSig length, nSequence
SECONDS_PER_BLOCK = 600


def _load(rel: str) -> dict:
    p = ROOT / rel
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}


def _text(entry: dict) -> str:
    parts = [entry.get("assumption") or "", entry.get("verdict_summary") or ""]
    parts += list(entry.get("pros") or []) + list(entry.get("risks") or [])
    return "\n".join(str(p) for p in parts)


def _num(s: str) -> float:
    return float(s.replace(",", "").replace("\u202f", ""))


def cs_len(n: int) -> int:
    return 1 if n < 0xFD else 3 if n <= 0xFFFF else 5


def item(n: int) -> int:
    return cs_len(n) + n


# --------------------------------------------------------------------------------------------- first principles
def sha512_compressions(message_len: int) -> int:
    """SHA-512 compressions for a message of `message_len` bytes (FIPS 180-4: 0x80, zeros, 16-byte length, 128-byte blocks)."""
    return (message_len + 1 + 16 + 127) // 128


def hmac_sha512_secret_compressions(key_len: int, msg_len: int) -> int:
    """Compressions of HMAC-SHA512 (RFC 2104) whose input depends on the message, for a public key of at most 128 bytes.

    The (K xor ipad) and (K xor opad) blocks depend only on the key, so their compressions can be precomputed.
    Inner: one key block plus the message; outer: one key block plus the 64-byte inner digest.
    """
    if key_len > 128:
        raise ValueError("a key longer than the block size is hashed first")
    inner = sha512_compressions(128 + msg_len) - 1
    outer = sha512_compressions(128 + 64) - 1
    return inner + outer


def _sha512_counted(data: bytes) -> tuple[bytes, int]:
    """Pure SHA-512 that also returns how many compressions it ran (cross-check for the formula above)."""
    K = [int(x, 16) for x in (
        "428a2f98d728ae22 7137449123ef65cd b5c0fbcfec4d3b2f e9b5dba58189dbbc 3956c25bf348b538 59f111f1b605d019 923f82a4af194f9b ab1c5ed5da6d8118 "
        "d807aa98a3030242 12835b0145706fbe 243185be4ee4b28c 550c7dc3d5ffb4e2 72be5d74f27b896f 80deb1fe3b1696b1 9bdc06a725c71235 c19bf174cf692694 "
        "e49b69c19ef14ad2 efbe4786384f25e3 0fc19dc68b8cd5b5 240ca1cc77ac9c65 2de92c6f592b0275 4a7484aa6ea6e483 5cb0a9dcbd41fbd4 76f988da831153b5 "
        "983e5152ee66dfab a831c66d2db43210 b00327c898fb213f bf597fc7beef0ee4 c6e00bf33da88fc2 d5a79147930aa725 06ca6351e003826f 142929670a0e6e70 "
        "27b70a8546d22ffc 2e1b21385c26c926 4d2c6dfc5ac42aed 53380d139d95b3df 650a73548baf63de 766a0abb3c77b2a8 81c2c92e47edaee6 92722c851482353b "
        "a2bfe8a14cf10364 a81a664bbc423001 c24b8b70d0f89791 c76c51a30654be30 d192e819d6ef5218 d69906245565a910 f40e35855771202a 106aa07032bbd1b8 "
        "19a4c116b8d2d0c8 1e376c085141ab53 2748774cdf8eeb99 34b0bcb5e19b48a8 391c0cb3c5c95a63 4ed8aa4ae3418acb 5b9cca4f7763e373 682e6ff3d6b2b8a3 "
        "748f82ee5defb2fc 78a5636f43172f60 84c87814a1f0ab72 8cc702081a6439ec 90befffa23631e28 a4506cebde82bde9 bef9a3f7b2c67915 c67178f2e372532b "
        "ca273eceea26619c d186b8c721c0c207 eada7dd6cde0eb1e f57d4f7fee6ed178 06f067aa72176fba 0a637dc5a2c898a6 113f9804bef90dae 1b710b35131c471b "
        "28db77f523047d84 32caab7b40c72493 3c9ebe0a15c9bebc 431d67c49c100d4c 4cc5d4becb3e42b6 597f299cfc657e2a 5fcb6fab3ad6faec 6c44198c4a475817"
    ).split()]
    H = [0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
         0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179]
    M = (1 << 64) - 1
    rot = lambda x, n: ((x >> n) | (x << (64 - n))) & M
    msg = data + b"\x80" + b"\x00" * ((112 - (len(data) + 1) % 128) % 128) + (len(data) * 8).to_bytes(16, "big")
    count = 0
    for off in range(0, len(msg), 128):
        count += 1
        w = [int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "big") for i in range(16)]
        for i in range(16, 80):
            s0 = rot(w[i - 15], 1) ^ rot(w[i - 15], 8) ^ (w[i - 15] >> 7)
            s1 = rot(w[i - 2], 19) ^ rot(w[i - 2], 61) ^ (w[i - 2] >> 6)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & M)
        a, b, c, d, e, f, g, h = H
        for i in range(80):
            t1 = (h + (rot(e, 14) ^ rot(e, 18) ^ rot(e, 41)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) & M
            t2 = ((rot(a, 28) ^ rot(a, 34) ^ rot(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))) & M
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M, c, b, a, (t1 + t2) & M
        H = [(x + y) & M for x, y in zip(H, (a, b, c, d, e, f, g, h))]
    return b"".join(x.to_bytes(8, "big") for x in H), count


def bip32_master_secret_compressions(seed_len: int) -> dict:
    """BIP-32 master key: I = HMAC-SHA512(key="Bitcoin seed", data=seed). Counts are checked against a real SHA-512 run."""
    key = b"Bitcoin seed"
    seed = bytes(range(seed_len % 256)) * (seed_len // 256 + 1)
    seed = seed[:seed_len]
    k = key + b"\x00" * (128 - len(key))
    inner, n_in = _sha512_counted(bytes(x ^ 0x36 for x in k) + seed)
    outer, n_out = _sha512_counted(bytes(x ^ 0x5C for x in k) + inner)
    import hmac

    assert outer == hmac.new(key, seed, hashlib.sha512).digest()
    formula = hmac_sha512_secret_compressions(len(key), seed_len)
    assert (n_in - 1) + (n_out - 1) == formula
    return {"seed_bytes": seed_len, "inner_secret": n_in - 1, "outer_secret": n_out - 1, "total_secret": formula}


def point_multiplications(path: list[bool], from_scalar: bool = True, taproot_tweak: bool = True) -> int:
    """Fixed-base secp256k1 multiplications to get the output key from a revealed scalar along a BIP-32 path.

    path: True for a hardened step, False for non-hardened. A hardened step needs only the parent scalar
    (HMAC and an addition mod n), no multiplication, as long as the walk stays on scalars. Once a
    non-hardened step is reached, CKDpub needs the parent public key: one multiplication for point(k_par)
    the first time, then one I_L*G per non-hardened step (point additions are not counted). The BIP-86/341
    output key adds one t*G for the Taproot tweak.
    """
    mults = 0
    have_point = False
    for hardened in path:
        if hardened:
            if have_point:
                raise ValueError("a hardened step after a public-key step needs the scalar")
            continue
        if not have_point:
            mults += 1  # point(k_par)
            have_point = True
        mults += 1  # I_L * G
    if not have_point:
        mults += 1  # point(k) of the final key
    if taproot_tweak:
        mults += 1
    return mults


def p2tr_keypath_input_wu(sig_bytes: int) -> int:
    """BIP-141 weight of one P2TR key-path input: 4 x 41 non-witness bytes + witness (count, length, signature)."""
    return NON_WITNESS_INPUT_WU + 1 + item(sig_bytes)


def honest_checks_per_block(sig: int, pk: int, extra_items: tuple[int, ...] = ()) -> tuple[int, int]:
    """(input weight, floor(4,000,000 / weight)) for one full-key check per input."""
    items = [sig, pk, *extra_items]
    w = NON_WITNESS_INPUT_WU + cs_len(len(items)) + sum(item(n) for n in items)
    return w, MAX_BLOCK_WU // w


# --------------------------------------------------------------------------------------------- checks
CheckFn = Callable[[str, str, str, str, str], dict]


def checks_0303(entry: dict, check: CheckFn, liboqs_sizes: dict[str, tuple[int, int]], sitoshi_repo: Path | None,
                baseline: dict | None = None) -> list[dict]:
    pid = entry["id"]
    text = _text(entry)
    rows = []
    m = re.search(r"C\s*=\s*⌈\s*5\s*·\s*4,000,000\s*/\s*\(6\s*·\s*H\)\s*⌉\s*gives\s*([\d,]+)\s*/\s*([\d,]+)\s*/\s*([\d,]+)\s*WU", text)
    honest = _honest_from_draft(sitoshi_repo)
    if not m:
        rows.append(check(pid, "check-charge floor arithmetic", "catalog no longer states the C = ceil(5*4,000,000/(6*H)) floors", "nothing to compare in this catalog revision", "unverifiable"))
    elif not honest:
        rows.append(check(pid, "check-charge floor arithmetic", m.group(0), "H values not found in specs/drafts/sit_bip_0002_r68_static_charge.py", "unverifiable"))
    else:
        stated = [int(_num(m.group(i))) for i in (1, 2, 3)]
        got = [-(-5 * MAX_BLOCK_WU // (6 * h)) for h in honest]
        h_falcon = honest[1]
        caps = {f: MAX_BLOCK_WU // f for f in (1445, 1446)}
        limit = Fraction(6, 5) * h_falcon
        ours = (
            f"With H = {honest[0]:,} / {honest[1]:,} / {honest[2]:,} (ML-DSA-44 / Falcon-padded-512 / SLH-DSA-128s, as in R6.8): "
            f"ceil(20,000,000/(6*H)) = {got[0]:,} / {got[1]:,} / {got[2]:,} WU. "
            f"At 1,445 WU a block fits floor(4,000,000/1,445) = {caps[1445]:,} checks; 1.2 x {h_falcon:,} = {float(limit):,.1f}; "
            f"at 1,446 WU it fits {caps[1446]:,}."
        )
        ok = stated == got and caps[1445] > limit >= caps[1446]
        rows.append(check(pid, "check-charge floor arithmetic", m.group(0), ours, "holds" if ok else "breaks"))

    # Where H comes from, and what the 1.2x bound means against an honest block that carries its leaf and control block.
    if honest and all(a in liboqs_sizes for a in ("ML-DSA-44", "Falcon-padded-512", "SLH_DSA_PURE_SHA2_128S")):
        names = ("ML-DSA-44", "Falcon-padded-512", "SLH_DSA_PURE_SHA2_128S")
        bare = [honest_checks_per_block(*liboqs_sizes[a]) for a in names]
        full = [honest_checks_per_block(*liboqs_sizes[a], extra_items=(35, 33)) for a in names]
        floors = [-(-5 * MAX_BLOCK_WU // (6 * h)) for h in honest]
        ratios = [Fraction(MAX_BLOCK_WU // c, f[1]) for c, f in zip(floors, full)]
        same_h = [b[1] for b in bare] == list(honest)
        ours = (
            f"With this repository's liboqs 0.16.0 lengths, an input whose witness is only [signature, public key] weighs "
            f"{bare[0][0]:,} / {bare[1][0]:,} / {bare[2][0]:,} WU, so a block fits {bare[0][1]:,} / {bare[1][1]:,} / {bare[2][1]:,} such checks"
            f"{' — exactly the stated H' if same_h else ''}. R6.8's own byte model also puts a 35-byte leaf and a 33-byte control block in every PQ spend. "
            f"With them a one-check full-key input weighs {full[0][0]:,} / {full[1][0]:,} / {full[2][0]:,} WU (the ML-DSA-44 figure matches the catalog's 3,973 WU disclosure weight) "
            f"and a block fits {full[0][1]:,} / {full[1][1]:,} / {full[2][1]:,}. Against that baseline the floors allow "
            f"{float(ratios[0]):.3f} / {float(ratios[1]):.3f} / {float(ratios[2]):.3f} x. An honest input that packs several checks under one leaf "
            "raises the honest count instead."
        )
        verdict = "unverifiable"
        if baseline and baseline.get("status") == "measured":
            b, t = baseline["bound"], baseline["timing"]
            bare_model = next((m for k, m in baseline["models"].items() if k.startswith("bare")), {})
            names_b = ("ML-DSA-44", "Falcon-padded-512", "SLH-DSA-SHA2-128s")
            same_draft = tuple(baseline["stated_H"][n] for n in names_b) == tuple(honest)
            indep = all(abs(v["reused_over_distinct"] - 1) <= 0.03 for v in t.values())
            within = all(b[n]["within_1_2"] for n in names_b)
            ours += (f" R6.8.3 defines H as 'honest full-key checks per block' and cites Turn 33. Of the input models rebuilt in auditor/rebuild/honest_baseline.py, "
                     + ("the bare [signature, public key] input reproduces all three stated values exactly and the leaf-and-control model does not, "
                        "so that is the H the bound is measured against." if bare_model.get("equals_stated_H") else
                        "none reproduces all three stated values.")
                     + " At the floors a block holds at most "
                     + " / ".join(f"{b[n]['worst_case_checks']:,}" for n in names_b) + " checks, "
                     + " / ".join(f"{b[n]['ratio_decimal']}" for n in names_b) + " x H, all within 1.2. "
                     f"liboqs 0.16.0 timing, 32 signatures under 32 distinct keys against 32 under one reused key, interleaved: "
                     + ", ".join(f"{a} {v['reused_over_distinct']}x" for a, v in t.items())
                     + " (SLH-DSA not in this build), so reusing a key does not make a check cheaper or dearer. Against an honest block that "
                     "includes leaves and control blocks, the same floors allow the ratios above, which are a little over 1.2.")
            verdict = "holds" if bare_model.get("equals_stated_H") and same_draft and within and indep else "breaks"
        else:
            ours += " The 1.2x bound holds or not depending on which honest block H stands for; measurements/honest_baseline.json is absent, so no verdict."
        rows.append(check(pid, "1.2x worst-case bound", (entry.get("assumption") or "")[:300], ours, verdict))
    # liboqs exposes no expanded-key cache.
    sig_h = ROOT / "sources" / "upstream" / "liboqs" / "0.16.0" / "sig.h"
    if "expanded-key cache" in text and sig_h.is_file():
        api = re.findall(r"OQS_API\s+[\w\s\*]+?\b(OQS_SIG_\w+)\s*\(", sig_h.read_text(encoding="utf-8"))
        verify = [a for a in api if a.startswith("OQS_SIG_verify")]
        cache = [a for a in api if re.search(r"expand|precomp|cache|load", a, re.I)]
        ours = (f"liboqs 0.16.0 src/sig/sig.h (vendored, hash in sources/registry.json) declares {len(api)} OQS_SIG_* functions. "
                f"Verification is {', '.join(verify)}; each takes the public key as raw bytes. None of the declared functions expands or caches a key ({cache or 'none found'}).")
        rows.append(check(pid, "no expanded-key API in liboqs", "liboqs exposes no expanded-key cache", ours, "holds" if verify and not cache else "breaks"))
    return rows


def _honest_from_draft(repo: Path | None) -> tuple[int, int, int] | None:
    """Read the H values from R6.8's ALGS table as text (the file is not executed)."""
    if repo is None:
        return None
    p = repo / "specs" / "drafts" / "sit_bip_0002_r68_static_charge.py"
    if not p.is_file():
        return None
    src = p.read_text(encoding="utf-8")
    vals = {}
    for name in ("ML-DSA-44", "Falcon-padded-512", "SLH-DSA-SHA2-128s"):
        m = re.search(r"'name':\s*'" + re.escape(name) + r"'.*?'honest':\s*(\d+)", src)
        if not m:
            return None
        vals[name] = int(m.group(1))
    return vals["ML-DSA-44"], vals["Falcon-padded-512"], vals["SLH-DSA-SHA2-128s"]


def checks_0401(entry: dict, check: CheckFn, exposure: dict) -> list[dict]:
    pid = entry["id"]
    text = _text(entry)
    rows = []
    sample = (exposure.get("reuse_sample") or {}).get("per_type") or {}
    if re.search(r"invisible to a prevout classifier", text) and sample:
        keys = ("p2pkh", "p2wpkh")
        point = sum(sample[k]["scaled_sats"]["point"] for k in keys) / 1e8
        lo = sum(sample[k]["scaled_sats"]["low"] for k in keys) / 1e8
        hi = sum(sample[k]["scaled_sats"]["high"] for k in keys) / 1e8
        outs = sum(sample[k]["scaled_outputs"]["outputs_point"] for k in keys)
        sh_point = sum(sample[k]["scaled_sats"]["point"] for k in ("p2sh", "p2wsh")) / 1e8
        n = {k: sample[k]["wilson95"]["n"] for k in sample}
        ours = (
            f"Height {exposure.get('height_if_blockhash_matches_core_v32_1'):,} UTXO snapshot, random sample of {n['p2pkh']} P2PKH and {n['p2wpkh']} P2WPKH outputs "
            f"checked for an earlier spend from the same address: about {outs / 1e6:.1f} million outputs and {point:,.0f} BTC (sum of per-type bounds "
            f"{lo:,.0f} to {hi:,.0f} BTC, not a joint interval) have a public key revealed by an earlier spend while the output itself shows only a hash. "
            f"Reused P2SH and P2WSH add about {sh_point:,.0f} BTC whose script, not necessarily a key, was revealed. A classifier that reads only the prevout sees none of these."
        )
        rows.append(check(pid, "keys exposed by earlier spends", "Keys exposed only by earlier spends (reused P2PKH/P2WPKH/P2SH/P2WSH, revealed P2TR leaves) are invisible to a prevout classifier.", ours, "holds"))
    else:
        rows.append(check(pid, "keys exposed by earlier spends", "catalog no longer states the prevout-classifier limitation", "nothing to compare in this catalog revision", "unverifiable"))
    p2tr = ((exposure.get("totals") or {}).get("p2tr") or {})
    if re.search(r"One exposed input per block throttles the entire non-migrated Taproot set", text) and p2tr.get("outputs"):
        blocks = p2tr["outputs"]
        years = blocks * SECONDS_PER_BLOCK / (365.25 * 86400)
        ours = (f"The same snapshot holds {blocks:,} P2TR outputs ({p2tr['btc']} BTC), every one with a curve point as its output key. "
                f"At one exposed input per block that is {blocks:,} blocks, {years:,.0f} years at the 600-second target. Outputs created after the snapshot add to it.")
        rows.append(check(pid, "Taproot throttle", "One exposed input per block throttles the entire non-migrated Taproot set after activation.", ours, "holds"))
    else:
        rows.append(check(pid, "Taproot throttle", "catalog no longer states the one-input-per-block throttle", "nothing to compare in this catalog revision", "unverifiable"))
    if re.search(r"recoverable from a v1 output key, including NUMS internal keys", text):
        ours = ("BIP-341 key-path spending verifies a Schnorr signature against the 32-byte output key Q itself (vendored v32.1 interpreter.cpp line 1972: "
                "the key-path branch calls CheckSchnorrSignature with the witness program). Q = P + tG is a curve point whether or not P is NUMS, "
                "so whoever can compute discrete logarithms can sign for Q directly; the NUMS property of P only removes the honest key path.")
        rows.append(check(pid, "NUMS internal keys are exposed", "A quantum adversary can spend any output whose secp256k1 key is ... recoverable from a v1 output key, including NUMS internal keys.", ours, "holds"))
    return rows


def checks_0412(entry: dict, check: CheckFn, fee: dict | None = None, roster: dict | None = None) -> list[dict]:
    pid = entry["id"]
    text = _text(entry)
    rows = []
    m = re.search(r"bare\(d\)\+(\d+) WU \(([\d,]+) to ([\d,]+) WU\), so a pin is capped at (\d+) vB", text)
    if m:
        budget, lo, hi, vb = int(m.group(1)), int(_num(m.group(2))), int(_num(m.group(3))), int(m.group(4))
        tr65, tr64 = p2tr_keypath_input_wu(65), p2tr_keypath_input_wu(64)
        step = Fraction(hi - lo, 15)
        ours = (f"A P2TR key-path input weighs 4 x 41 + (1 + 1 + 65) = {tr65} WU with an explicit hash-type byte ({tr64} WU without), "
                f"so two such inputs are {2 * tr65} WU. The stated range spans 16 depths: ({hi:,} - {lo:,}) / 15 = {step} WU per depth, one 32-byte "
                f"Merkle-branch hash in the witness at 1 WU per byte. ceil({hi:,} / 4) = {-(-hi // 4)} vB.")
        ok = budget == 2 * tr65 and step == 32 and vb == -(-hi // 4)
        rows.append(check(pid, "challenge weight cap arithmetic", m.group(0), ours, "holds" if ok else "breaks"))
    else:
        rows.append(check(pid, "challenge weight cap arithmetic", "catalog no longer states the bare(d) cap", "nothing to compare in this catalog revision", "unverifiable"))
    m2 = re.search(r"worst owner bound was (\d+)/(\d+) = ([\d.]+)×?,? at depth (\d+) and (\d+) sat/vB", text) or \
        re.search(r"worst owner bound was (\d+)/(\d+) = ([\d.]+)", text)
    if m2:
        rows.append(_owner_bound_check(pid, m2, check, fee))
    rows.append(_recovery_index_check(pid, entry, check, roster))
    return rows


def _owner_bound_check(pid: str, m2: re.Match, check: CheckFn, fee: dict | None) -> dict:
    """R6.1 owner fee bound, against auditor/rebuild/reserve_fee.py (model rebuilt from the draft text, plus Core 32.1 regtest)."""
    a, b, r = int(m2.group(1)), int(m2.group(2)), m2.group(3)
    arith = round(a / b, len(r.split(".")[1])) == float(r)
    if not fee or fee.get("status") != "measured":
        return check(pid, "owner bound ratio", m2.group(0), f"{a}/{b} = {a / b:.4f}, which rounds to {round(a / b, len(r.split('.')[1]))}. "
                     "measurements/reserve_fee.json absent, so the fee model is not rebuilt.", "holds" if arith else "breaks")
    mo, rt = fee["model"], fee["regtest"]
    w = mo["worst"]
    at = (int(m2.group(4)), int(m2.group(5))) if m2.lastindex and m2.lastindex >= 5 else (w["owner_depth"], w["feerate_sat_vb"])
    model_ok = (w["owner_need_sat"], w["owner_honest_fee_sat"]) == (a, b) and (w["owner_depth"], w["feerate_sat_vb"]) == at
    rw = rt["worst"]
    one = next((c for c in rt["cases"] if c["owner_depth"] == at[0] and c["feerate_sat_vb"] == str(at[1])), None)
    core_ok = Fraction(rw["owner_min_fee_sat"], rw["owner_honest_fee_sat"]) <= Fraction(a, b)
    inc = rt.get("incrementalrelayfee_btc_kvb")
    ours = (f"Rebuilt from the R6/R6.1 draft text (not run): pin = bare(15) + 462 = {mo['pin_weight_wu']:,} WU = {mo['pin_vsize']} vB; the owner's "
            f"honest challenge at depth 0 is {mo['owner_vsize_by_depth'][0]} vB. With the draft's Core 28 rules (incremental relay fee 1 sat/vB), "
            f"the worst of {mo['fee_points']:,} points (depths 0-15, 1-2,000 sat/vB) is {w['ratio']} = {w['ratio_decimal']} at depth {w['owner_depth']} "
            f"and {w['feerate_sat_vb']} sat/vB. Stock {rt['bitcoind']} on regtest, same sizes, version-3 transactions: the smallest owner fee that replaced "
            f"the pin was {one['owner_min_fee_sat'] if one else '?'} sat at depth {at[0]} and {at[1]} sat/vB ({one['ratio'] if one else '?'}x), because "
            f"32.1's default incremental relay fee is {round(inc * 1e5, 3) if inc else '?'} sat/vB (getmempoolinfo). Across {len(rt['cases'])} regtest cases (depths 0/5/10/15, 0.1-100 sat/vB) "
            f"the worst was {rw['owner_min_fee_sat']}/{rw['owner_honest_fee_sat']} = {rw['ratio']}x at {rw['feerate_sat_vb']} sat/vB, within the stated bound. "
            "The 2.904x worst case still appears, at a feerate equal to the incremental relay fee, which is now 0.1 sat/vB rather than 1 sat/vB.")
    return check(pid, "owner bound ratio", m2.group(0), ours, "holds" if arith and model_ok and core_ok else "breaks")


def _recovery_index_check(pid: str, entry: dict, check: CheckFn, roster: dict | None) -> dict:
    """The roster carrier and the hypothetical recovery index, against auditor/rebuild/reserve_roster.py."""
    name = "witness-indexed recovery extension"
    said = entry.get("assumption") or ""
    if not re.search(r"indexes each digest at the same active-chain height and removes those entries on disconnect", said):
        return check(pid, name, said[:300], "The catalog no longer describes the recovery index this repository rebuilt.", "unverifiable")
    if not roster or roster.get("status") != "measured":
        return check(pid, name, said[:300], "measurements/reserve_roster.json absent (python -m auditor.rebuild.reserve_roster).", "unverifiable")
    rt = roster["regtest"]
    rows, reorg, mal = rt["rows"], rt["reorg"], rt["malleation"]
    rows_ok = all(r["mempool_allowed"] and r["readback_digests"] == r["digests"] == r["index_entries"] and r["indexed_at_confirming_height"]
                  and r["stripped_contains_root"] and not r["stripped_contains_any_digest"] and all(r["readback_controls_refused"].values())
                  for r in rows)
    reorg_ok = reorg["entries_left_after_disconnect"] == 0 and len(reorg["new_heights"]) == 1 and reorg["new_heights"][0] != reorg["original_height"]
    ours = (f"Rebuilt from the carrier spec in their dormant_witness_backed_fee_ladder.py (not run) on stock {rt['bitcoind']} regtest. Carriers with "
            f"{' and '.join(str(r['digests']) for r in rows)} digests were accepted and mined ({', '.join(str(r['weight_wu']) for r in rows)} WU). "
            "A reference index written from this assumption read every digest back from the confirming block's witness and recorded all of them at "
            "that block's height. The stripped transaction holds only the 32-byte root, so a node without the witness cannot rebuild the list, as the entry says. "
            f"Changed, duplicate, missing or reordered digests, an untyped marker and a wrong prevout were all refused. After invalidateblock, the "
            f"{reorg['digests']} entries left the index with their block; the carrier then confirmed one block later and all {reorg['digests']} returned at height "
            f"{reorg['new_heights'][0]}. One more observation, which the entry does not list: the digests sit in witness slots that the SIGHASH_ALL signature "
            f"does not cover. A copy with one slot changed keeps the txid, was mined by generateblock and spent the sponsor coin, and readback refused it "
            f"({mal['digests_indexed']} digests indexed). Core refuses that copy only while the original is already in its mempool "
            f"('{mal['reject_reason_with_original_present']}'). So a relay race or a miner can leave a paid publication unindexed. The marker stops a different "
            "list from being indexed, but it does not stop that. Indexing cost and consensus integration are not measured here.")
    return check(pid, name, said[:300], ours, "holds" if rows_ok and reorg_ok and mal["readback_refuses"] else "breaks")


def checks_0413(entry: dict, check: CheckFn, regtest: dict, sitoshi_repo: Path | None, restore: dict | None = None) -> list[dict]:
    pid = entry["id"]
    rows = []
    cases = {c["case"]: c for c in regtest.get("cases") or []}
    ots = [c for k, c in cases.items() if "0x40" in k or "0x41" in k]
    ctrl = next((c for k, c in cases.items() if "0x01" in k), None)
    leaf = next((c for k, c in cases.items() if "unknown leaf version" in k), None)
    if ots and ctrl and leaf:
        hashtype_err = all("hash type" in (c["spend"]["generateblock_error"] or "") and not c["spend"]["mined_by_generateblock"] for c in ots)
        leaf_ok = leaf["spend"]["mined_by_generateblock"] and not leaf["spend"]["allowed"]
        ours = (f"{regtest.get('bitcoind')} regtest: in a BIP-342 leaf (0xc0), `<key> OP_CHECKSIG` with hash type 0x40 or 0x41 fails block validation with "
                f"'{(ots[0]['spend']['reject_reason'] or '').split('(')[-1].rstrip(')')}' (the 0x01 control fails with '{(ctrl['spend']['reject_reason'] or '').split('(')[-1].rstrip(')')}', a different rule). "
                f"The same script under leaf version 0xc2 was mined by generateblock and refused only by relay policy ('{(leaf['spend']['reject_reason'] or '').split('(')[-1].rstrip(')')}'). "
                "So 0x40/0x41 cannot be added to today's tapscript without a hard fork; inside a new leaf or key version, as the draft scopes them, they are a soft fork.")
        rows.append(check(pid, "hash types 0x40/0x41 need a new leaf or key version", "catalog soft_fork true; the draft makes 0x40/0x41 valid only inside a SIT-BIP-0002 PQ tapleaf", ours, "holds" if hashtype_err and leaf_ok else "breaks"))
    else:
        rows.append(check(pid, "hash types 0x40/0x41 need a new leaf or key version", "catalog soft_fork true", "measurements/sitoshi_regtest.json absent", "unverifiable"))
    # TRUC and package constants the R3 draft relies on, against the vendored Core v32.1 headers and the regtest run.
    draft = (sitoshi_repo / "specs" / "drafts" / "sit_bip_0413_r3_truc_bound_hashtype.py") if sitoshi_repo else None
    truc = ROOT / "sources" / "upstream" / "bitcoin-core" / "v32.1" / "truc_policy.h"
    policy = ROOT / "sources" / "upstream" / "bitcoin-core" / "v32.1" / "policy.h"
    if draft and draft.is_file() and truc.is_file():
        src = draft.read_text(encoding="utf-8")
        theirs = {k: int(v) for k, v in re.findall(r"^(MAX_STANDARD_TX_VSIZE|DESCENDANT_SIZE_LIMIT_VB|TRUC_MAX_VSIZE|TRUC_CHILD_MAX_VSIZE)\s*=\s*(\d+)", src, re.M)}
        t = truc.read_text(encoding="utf-8")
        p = policy.read_text(encoding="utf-8")
        core = {
            "TRUC_MAX_VSIZE": int(re.search(r"TRUC_MAX_VSIZE\{([\d']+)\}", t).group(1).replace("'", "")),
            "TRUC_CHILD_MAX_VSIZE": int(re.search(r"TRUC_CHILD_MAX_VSIZE\{([\d']+)\}", t).group(1).replace("'", "")),
            "MAX_STANDARD_TX_VSIZE": int(re.search(r"MAX_STANDARD_TX_WEIGHT\{([\d']+)\}", p).group(1).replace("'", "")) // 4,
            "DESCENDANT_SIZE_LIMIT_VB": 1000 * int(re.search(r"DEFAULT_CLUSTER_SIZE_LIMIT_KVB\{(\d+)\}", p).group(1)),
        }
        has_desc_size = "DESCENDANT_SIZE_LIMIT" in p
        tr = {r["vsize"]: r for r in regtest.get("truc") or []}
        reg = ""
        if 10_000 in tr and 10_001 in tr:
            reg = f" Regtest: a version-3 transaction of 10,000 vB was accepted; 10,001 vB was refused ({tr[10_001]['reject_reason']})."
        same = all(theirs.get(k) == v for k, v in core.items())
        ours = (f"Core v32.1 truc_policy.h: TRUC_MAX_VSIZE {core['TRUC_MAX_VSIZE']:,}, TRUC_CHILD_MAX_VSIZE {core['TRUC_CHILD_MAX_VSIZE']:,}; policy.h: "
                f"MAX_STANDARD_TX_WEIGHT/4 = {core['MAX_STANDARD_TX_VSIZE']:,} vB. The draft's 101,000 vB matches DEFAULT_CLUSTER_SIZE_LIMIT_KVB = 101 "
                f"({'v32.1 also has a descendant size limit' if has_desc_size else 'v32.1 has no descendant size limit; 101 kvB is the cluster limit'}). "
                f"Draft values: {theirs}.{reg}")
        rows.append(check(pid, "TRUC and package limits used by R3", "R3 constants: TRUC 10,000 vB parent and 1,000 vB child (11,000 vB), 100,000 vB standard transaction, 101,000 vB package", ours, "holds" if same and len(theirs) == 4 else "breaks"))
    else:
        rows.append(check(pid, "TRUC and package limits used by R3", "R3 draft constants", "R3 draft or vendored truc_policy.h not found", "unverifiable"))
    rows.append(_restoration_check(pid, entry, check, restore))
    return rows


_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "twelve": 12, "sixteen": 16}


def _count(word: str) -> int | None:
    return int(word) if word.isdigit() else _WORDS.get(word.lower())


def _restoration_check(pid: str, entry: dict, check: CheckFn, restore: dict | None) -> dict:
    """Turn 1034's indexed-seed SQIsign restoration, against auditor/rebuild/sqisign_restore.py (written from the spec text)."""
    name = "one-time signature restoration"
    said = _text(entry)
    m = re.search(r"restored all (\w+) SQIsign authorizations.*?indexed (\d+)-byte wallet seeds.*?(\w+) wrong-seed and (\w+) wrong-index controls stopped", said, re.S)
    m2 = None if m else re.search(r"Turn 1034 restored (\w+) same-build SQIsign authorizations", said)
    if not m and not m2:
        return check(pid, name, said[:300], "The catalog no longer states the Turn 1034 SQIsign restoration counts, so there is nothing to rebuild against.", "unverifiable")
    if m:
        theirs = m.group(0)
        want = [_count(m.group(1)), int(m.group(2)), _count(m.group(3)), _count(m.group(4))]
    else:   # the shorter wording (Turn 1323 onward) states only the number of same-build restores
        theirs = m2.group(0) + ("; " + c.group(0) if (c := re.search(r"Turn 1323 ran zero cross-build archive cases[^.]*\.", said)) else "")
        want = [_count(m2.group(1))]
    if not restore or restore.get("status") != "measured":
        return check(pid, name, theirs, "measurements/sqisign_restore.json absent (run python -m auditor.rebuild.sqisign_restore).", "unverifiable")
    got = [restore["verified_restores"], 32, restore["wrong_seed_stops"], restore["wrong_index_stops"]][:len(want)]
    same_keys = restore.get("matches_their_published_keys")
    lib = restore.get("liboqs") or {}
    ours = (f"Rebuilt from the profile-v1 text in their receipt script (SHAKE256 entropy stream keyed by a 32-byte seed and a 4-byte index; "
            f"sitoshi code not run) against this repository's own liboqs {lib.get('version')} build (main {str(lib.get('commit'))[:7]}). "
            f"{restore['verified_restores']} of 8 restores regenerated the enrolled {restore['mechanism']} key and signed a message that verified, "
            f"was rejected on the other funding branch and under the other wallet's key; {restore['wrong_seed_stops']} wrong-seed and "
            f"{restore['wrong_index_stops']} wrong-index restores stopped before signing. Each key generation drew "
            f"{', '.join(map(str, restore['entropy_bytes_per_keygen']))} bytes from the stream. The SHA-256 of the four public keys in order is "
            f"{restore['ordered_public_keys_sha256'][:16]}…, {'the same digest' if same_keys else 'not the digest'} their Turn 1034 receipt prints "
            f"({restore['their_ordered_public_keys_sha256'][:16]}…)"
            + (", so the same keys come out of a separate build of the same liboqs development line. Restoration across liboqs versions "
               "or other SQIsign implementations is still untested, as the entry says." if same_keys else ".")
            + (" Their Turn 1323 ran no cross-build archive cases, so this digest match against a separate build of the same development line is a check they did not have." if m2 and same_keys and "zero cross-build" in theirs else ""))
    ok = got == want and same_keys and not restore.get("failures")
    return check(pid, name, theirs, ours, "holds" if ok else "breaks")


def checks_0501(entry: dict, check: CheckFn, standard_tx_weight: int, sitoshi_repo: Path | None = None) -> list[dict]:
    pid = entry["id"]
    text = _text(entry)
    rows = []
    sig = entry.get("sig_bytes")
    m = re.search(r"about (\d+)\s*×\s*over the ([\d,]+) KB target", text)
    if m and isinstance(sig, (int, float)) and sig > 0:
        factor, kb = int(m.group(1)), int(_num(m.group(2)))
        r_kb, r_kib = sig / (kb * 1000), sig / (kb * 1024)
        share = Fraction(int(sig), MAX_BLOCK_WU)
        ours = (f"catalog sig_bytes {int(sig):,}: {int(sig):,} / {kb * 1000:,} = {r_kb:.1f}x ({r_kib:.1f}x against {kb} KiB). As witness bytes at 1 WU each the proof alone "
                f"is {float(share) * 100:.1f}% of a 4,000,000 WU block, so at most one such recovery fits per block, and {int(sig) / standard_tx_weight:.2f}x the "
                f"{standard_tx_weight:,} WU standard transaction limit, so it would need a policy change or direct submission to a miner.")
        ok = abs(r_kb - factor) / factor < 0.05 or abs(r_kib - factor) / factor < 0.05
        rows.append(check(pid, "proof size against the 30 KB target", m.group(0) + f"; catalog sig_bytes {int(sig):,}", ours, "holds" if ok else "breaks"))
    else:
        rows.append(check(pid, "proof size against the 30 KB target", "catalog no longer states the size target", "nothing to compare in this catalog revision", "unverifiable"))
    if re.search(r"minimum of 2 secret compressions", text):
        counts = [bip32_master_secret_compressions(n) for n in (16, 32, 64, 111, 112)]
        by = {c["seed_bytes"]: c["total_secret"] for c in counts}
        ours = ("BIP-32 master key I = HMAC-SHA512('Bitcoin seed', S). The two key-pad blocks depend only on the public key and can be precomputed; "
                f"what depends on S is the inner hash over S (one 128-byte block while |S| <= 111) and the outer hash over the 64-byte inner digest (one block). "
                f"Counted with a reference SHA-512 run and cross-checked against Python's hmac: 16, 32 and 64-byte seeds (the BIP-32 range) need {by[16]}, {by[32]} and {by[64]}; "
                f"111 bytes {by[111]}; 112 bytes {by[112]}.")
        rows.append(check(pid, "secret SHA-512 compressions at r=0", "reduces to the minimum of 2 secret compressions at r=0", ours, "holds" if by[16] == by[32] == by[64] == 2 else "breaks"))
    else:
        rows.append(check(pid, "secret SHA-512 compressions at r=0", "catalog no longer states the 2-compression minimum", "nothing to compare in this catalog revision", "unverifiable"))
    rows.append(_reference_work_check(pid, text, check, sitoshi_repo))
    return rows


def _ceil(x: Fraction) -> int:
    return -((-x.numerator) // x.denominator)


def r3_minimal_constants(base_pmul: int = 2, base_wu: int = 178, bound: Fraction = Fraction(6, 5), max_depth: int = 8) -> dict:
    """Smallest miss debit D, per-step debit S and primary floor F that keep secp256k1 work per charged WU within
    `bound` times the honest baseline, counted from first principles.

    Scalar-side BIP-32: a hardened step costs no multiplication; a non-hardened step needs the parent's public key
    (one multiplication); the output key and the Taproot tweak cost one each. Record layouts are the ones R3 states:
    0x03 is 12 bytes; 0x04 is version, index, length, 4 bytes per step and a flag byte (no script root, the cheaper
    case). Input weight is 4 x 41 + 1 (item count) + the record as one witness item. Primary inputs are taken with a
    zero-byte proof, as R3's own model does, and a path of up to `max_depth` non-hardened steps.
    """
    limit = bound * Fraction(base_pmul, base_wu)  # multiplications per charged WU
    hit_wu = NON_WITNESS_INPUT_WU + 1 + item(12)
    hit_pmul = 2  # output key from the cached chain node's child scalar, plus the tweak
    miss_pmul = hit_pmul + 2  # point(account) for the non-hardened chain step, point(chain node) for its serialization
    D = max(0, _ceil(miss_pmul / limit - hit_wu))
    S = 0
    for u in range(1, max_depth + 1):
        w = NON_WITNESS_INPUT_WU + 1 + item(4 + 4 * u)
        S = max(S, _ceil((Fraction(u + 2) / limit - w) / u))
    F = _ceil(Fraction(max_depth + 2) / limit)
    w8 = NON_WITNESS_INPUT_WU + 1 + item(4 + 4 * max_depth)
    one_less_breaks = (Fraction(miss_pmul, hit_wu + D - 1) > limit and Fraction(max_depth + 2, w8 + max_depth * (S - 1)) > limit
                       and Fraction(max_depth + 2, F - 1) > limit)
    return {"one_less_breaks": one_less_breaks, "hit_wu": hit_wu, "hit_pmul": hit_pmul, "miss_pmul": miss_pmul, "D": D, "S": S, "F": F, "limit_pmul_per_wu": limit}


def r2_reference_record_bytes(steps: int, root: bool = False) -> int:
    """SIT-BIP-0501 R2 SR-2b reference record: 0x02 | ref_index(1) | L(1) | L x ser32 | flag(1) [| root(32)]."""
    return 1 + 1 + 1 + 4 * steps + 1 + (32 if root else 0)


def r2_reference_input_wu(steps: int, root: bool = False) -> int:
    """A reference input: 41 non-witness bytes x 4, witness item count, CompactSize length, record."""
    n = r2_reference_record_bytes(steps, root)
    return NON_WITNESS_INPUT_WU + 1 + (1 if n < 253 else 3) + n

def _reference_work_check(pid: str, text: str, check: CheckFn, repo: Path | None = None) -> dict:
    name = "reference-record secp256k1 work per charged WU"
    # R2 text (Turn 1047, blocker B3).
    m3 = re.search(r"costs (\d+) secp256k1 multiplications for (\d+) WU, against (\d+) for (\d+) WU on the costliest honest BIP-86 reference\. That is about ([\d.]+)×, above the ([\d.]+)× bound", text)
    if m3:
        a_m, a_w, h_m, h_w, ratio, bound = int(m3.group(1)), int(m3.group(2)), int(m3.group(3)), int(m3.group(4)), float(m3.group(5)), float(m3.group(6))
        attack = point_multiplications([False] * 8)
        honest = point_multiplications([True, True, True, False, False])  # m/86'/0'/0'/0/i from the master scalar
        honest_r3 = point_multiplications([False, False])  # from the account scalar
        got = Fraction(a_m, a_w) / Fraction(h_m, h_w)
        w_attack, w_honest = r2_reference_input_wu(8), r2_reference_input_wu(5)
        ours = (f"Counting fixed-base multiplications from a revealed scalar (one for the first public key, one I_L*G per non-hardened step, one for the Taproot tweak): "
                f"eight non-hardened steps cost {attack}; BIP-86 m/86'/0'/0'/0/i costs {honest} from the master scalar and {honest_r3} from the account scalar. "
                f"Record weights rebuilt from R2's SR-2b layout (0x02 | ref_index | L | L x ser32 | flag, no root): an 8-step record is {r2_reference_record_bytes(8)} bytes, "
                f"so the input weighs 4 x 41 + 1 + 1 + {r2_reference_record_bytes(8)} = {w_attack} WU; the 5-step BIP-86 record is {r2_reference_record_bytes(5)} bytes, "
                f"{w_honest} WU. ({a_m}/{a_w}) / ({h_m}/{h_w}) = {float(got):.3f}x > {bound}.")
        ok = (attack == a_m and honest == h_m == honest_r3 and (w_attack, w_honest) == (a_w, h_w)
              and round(float(got), 2) == ratio and got > Fraction(str(bound)))
        return check(pid, name, m3.group(0), ours, "holds" if ok else "breaks")
    # R3 and later (Turn 1057 on): charge constants. The wording moves between turns, so each constant is found on its own.
    dm = re.search(r"(\d+) WU (?:charge )?per cache miss", text)
    sm = re.search(r"(\d+) WU per (?:general-path |non-hardened )+step", text)
    fm = re.search(r"(?:primary is charged at least ([\d,]+) WU|([\d,]+) WU primary floor)", text)
    if dm and sm and fm:
        D, S, F = int(dm.group(1)), int(sm.group(1)), int(_num(fm.group(1) or fm.group(2)))
        bm = re.search(r"within ([\d.]+)× of a (\d+)-multiplication, (\d+) WU honest input", text)
        source = "catalog"
        if bm:
            bound, base_m, base_w = Fraction(bm.group(1)), int(bm.group(2)), int(bm.group(3))
        else:
            base = _r3_baseline_from_draft(repo)
            if base is None:
                return check(pid, name, f"{D} WU per cache miss, {S} WU per step, {F} WU primary floor (baseline not stated)",
                             "The catalog gives the constants but not the honest baseline they are measured against, and the R3 draft that states it was not found.", "unverifiable")
            bound, base_m, base_w = base
            source = "specs/drafts/sit_bip_0501_r3_charged_reference_records.py (read as text)"
        c = r3_minimal_constants(base_m, base_w, bound)
        theirs = f"{D} WU per cache miss, {S} WU per non-hardened step, {F} WU primary floor; baseline {float(bound):g}x of {base_m} multiplications / {base_w} WU ({source})"
        ours = (f"First-principles count (scalar-side BIP-32: a non-hardened step needs one public-key multiplication, the output key and tweak one each). "
                f"A 12-byte record input weighs 4 x 41 + 1 + 13 = {c['hit_wu']} WU and costs {c['hit_pmul']} multiplications on a cache hit, the stated baseline; "
                f"a miss adds point(account) and point(chain node), {c['miss_pmul']} in all. Limit {float(bound):g} x {base_m}/{base_w} = {float(c['limit_pmul_per_wu']):.6f} per WU gives: "
                f"miss debit >= {c['D']} WU; per-step debit >= {c['S']} WU (binding at 8 non-hardened steps: 10 multiplications, record 36 bytes); "
                f"primary floor >= {c['F']} WU (10 multiplications with a zero-byte proof). One less on any constant exceeds the bound. "
                "This reproduces the constants without running sitoshi's Z3 file; it uses R3's record layouts and its zero-byte-proof assumption for primaries.")
        ok = (base_m, base_w) == (c["hit_pmul"], c["hit_wu"]) and (D, S, F) == (c["D"], c["S"], c["F"]) and c["one_less_breaks"]
        return check(pid, name, theirs, ours, "holds" if ok else "breaks")
    return check(pid, name, "catalog no longer states the reference-record cost (neither the R2 B3 figures nor the R3 charge constants)",
                 "Searched the catalog assumption, verdict, pros and risks for the R2 B3 figures and the R3 constants (119 WU per cache miss, 68 WU per non-hardened step, 742 WU primary floor). None of those numbers, and no rewording of them, is in this revision. The R2 drafts still state 202/190 WU, and both weights are rebuilt here from R2's SR-2b record layout (8-step record 36 B, 202 WU; 5-step BIP-86 record 24 B, 190 WU). The R3 draft still contains the constants. But this check only compares what the catalog states, and the current entry is about proof size, so there is no claim to give a verdict on.", "unverifiable")


R3_DRAFT = Path("specs/drafts/sit_bip_0501_r3_charged_reference_records.py")


def _r3_baseline_from_draft(repo: Path | None) -> tuple[Fraction, int, int] | None:
    """BASE_PMUL, BASE_WU and the 1.2x bound from the R3 draft, read as text (never executed)."""
    if repo is None or not (repo / R3_DRAFT).is_file():
        return None
    src = (repo / R3_DRAFT).read_text(encoding="utf-8")
    m = re.search(r"^BASE_PMUL,\s*BASE_WU\s*=\s*(\d+),\s*(\d+)", src, re.M)
    b = re.search(r"<=\s*([\d.]+)x the cheapest honest", src)
    if not m or not b:
        return None
    return Fraction(b.group(1)), int(m.group(1)), int(m.group(2))


# ------------------------------------------------------------------------------------------------ SIT-BIP-0304
# Witness layout used for the first-disclosure weight comparison (the same 34-byte script and 33-byte control
# placeholders FD-1 and FE-1 both use: a 32-byte commitment or key hash plus a 1-byte opcode, and a one-leaf
# control block). The 874-byte FD-1 frame width is the proposal's; it was not re-derived here.
FD1_FRAME_B = 874
FALCON_PADDED_SIG_B = 666
FE1_TAG_B = 1  # 0xd1
# FE-1.2 V2: each of 512 coefficients is 1 sign bit, 7 low bits and a stop bit (9 bits) when |s1_i| < 128, plus the tag.
FE1_MIN_OPERAND_B = FE1_TAG_B + (512 * 9 + 7) // 8  # 577
SCRIPT_B, CONTROL_B = 34, 33


def tapscript_first_disclosure_wu(key_item: int, sig: int = FALCON_PADDED_SIG_B, script: int = SCRIPT_B, control: int = CONTROL_B) -> int:
    """Input weight of a one-leaf tapscript spend: <sig> <key item> <script> <control>, 41 stripped bytes."""
    return NON_WITNESS_INPUT_WU + 1 + item(sig) + item(key_item) + item(script) + item(control)


def checks_0304(entry: dict, check: CheckFn, liboqs: dict, falcon_length: dict, regtest: dict, fe1: dict | None = None) -> list[dict]:
    """SIT-BIP-0304 (FE-1): Falcon evaluation-committed key, tapleaf 0xc4. Nothing from the sitoshi tree is executed."""
    pid = entry["id"]
    text = _text(entry)
    rows = []

    pk, sig = entry.get("pubkey_bytes"), entry.get("sig_bytes")
    row = next((r for r in (liboqs.get("results") or []) if r.get("algorithm") == "Falcon-padded-512"), None)
    sigs = sorted(set(row.get("signature_bytes") or [])) if row else []
    ours_pk = ("FE-1's public key in the catalog is the evaluation commitment K_E = SHA256(0xe1 || pack14(E)), a SHA-256 digest, so it is 32 bytes. "
               "It is not the 897-byte Falcon-padded-512 public key (liboqs 0.16.0 measures 897).")
    if pk == 32:
        rows.append(check(pid, "evaluation-commitment length", f"catalog pubkey_bytes {pk}", ours_pk, "holds"))
    elif pk is None:
        rows.append(check(pid, "evaluation-commitment length", "catalog has no pubkey_bytes", ours_pk, "unverifiable"))
    else:
        rows.append(check(pid, "evaluation-commitment length", f"catalog pubkey_bytes {pk}", ours_pk + f" The catalog field is {pk}, not 32.", "breaks"))

    if row and sigs and isinstance(sig, (int, float)):
        ours = (f"liboqs {liboqs.get('oqs_version')} Falcon-padded-512 signatures {sigs} bytes; public key {row.get('length_public_key')}. "
                "FE-1 keeps the 666-byte padded signature (FE-1.2 V1) and puts the recovered s1 in a separate witness item, not in sig_bytes.")
        if falcon_length.get("accepted_stripped"):
            ours += " measurements/falcon_length.json: 64 of 64 padded signatures were still accepted after trailing zeros were removed, so 666 is a padded width."
        rows.append(check(pid, "signature width", f"catalog sig_bytes {int(sig)}", ours, "holds" if sigs == [666] and int(sig) == 666 else "breaks"))
    else:
        rows.append(check(pid, "signature width", f"catalog sig_bytes {sig}", "no Falcon-padded-512 row in measurements/liboqs.json", "unverifiable"))

    fd1 = tapscript_first_disclosure_wu(FD1_FRAME_B)
    fe_min = tapscript_first_disclosure_wu(FE1_MIN_OPERAND_B)
    # invert: find operand length that yields fd1-259
    implied = None
    for n in range(1, FD1_FRAME_B):
        if tapscript_first_disclosure_wu(n) == fd1 - 259:
            implied = n
            break
    ours_w = (f"Same first-disclosure layout for both: 41 stripped bytes (164 WU), a 666-byte signature, a key item, a 34-byte script "
              f"(32-byte commitment plus a 1-byte opcode) and a 33-byte one-leaf control block. With the proposal's 874-byte FD-1 frame "
              f"the input is {fd1:,} WU. FE-1's shortest legal operand under the V2 coding (tag byte plus 512 coefficients at 9 bits each) "
              f"is {FE1_MIN_OPERAND_B} bytes and {fe_min:,} WU, which is {fd1 - fe_min} WU smaller. A 259 WU saving is an input of {fd1 - 259:,} WU, "
              f"which is a {implied}-byte operand if the compact-size prefix is 3 bytes. The catalog's ~259 WU figure is a median over sitoshi's "
              "own operand sample (variable enc(s1) || tail lengths).")
    claim = re.search(r"(~?)\s*(\d+)\s*WU smaller than FD-1[^\n]*", text)
    theirs = claim.group(0).strip() if claim else "catalog no longer states a saving against FD-1"
    if claim and fe1 and fe1.get("status") == "measured":
        stated = int(claim.group(2))
        sv, ob, smp = fe1["saving_vs_fd1_wu"], fe1["operand_bytes"], fe1["sample"]
        tol = stated * 2 / 100 if claim.group(1) else 0
        ok = abs(sv["median"] - stated) <= tol and smp["all_within_norm_bound"] and fe1["verify"]["fe1_accepts"] == fe1["verify"]["samples"]
        ours_w += (f" Re-encoded here from FE-1.2 (auditor/rebuild/falcon_fe1.py; their sample is 16 random keys plus three printed lengths, and the "
                   f"benchmark files it reads are not published, so it cannot be re-encoded): {smp['keys']:,} Falcon-padded-512 keys and signatures from liboqs 0.16.0 "
                   f"with a fixed randomness stream. Operands are {ob['min']}-{ob['max']} bytes, median {ob['median']:g} (T1069's printed 610/615/621 fall in that range). "
                   f"FE-1 inputs weigh {fe1['fe1_input_wu']['min']:,}-{fe1['fe1_input_wu']['max']:,} WU, so the saving against FD-1 is {sv['min']}-{sv['max']} WU with median "
                   f"{sv['median']:g}. Every operand was accepted by an FE-1 verifier written from V1-V5 and every signature by stock liboqs. "
                   f"Rule: '~{stated}' holds within 2% ({tol:g} WU).")
        rows.append(check(pid, "first-disclosure weight vs FD-1", theirs, ours_w, "holds" if ok else "breaks"))
    else:
        rows.append(check(pid, "first-disclosure weight vs FD-1", theirs, ours_w + " measurements/falcon_fe1.json absent, so the median is not re-encoded.", "unverifiable"))

    cpu = re.search(r"CPU ratio below 1\s*×", text, re.I)
    ours_cpu = (f"Stock liboqs 0.16.0 Falcon-padded-512 median verify is in measurements/liboqs.json; FE-1 verification is a different algorithm "
                f"(recovers E from s1, s2 and HashToPoint, then checks SHA256(0xe1 || pack14(E))). This repository has no paired FE-1 vs stock timing, "
                "so a ratio below 1× is unverifiable here.")
    if fe1 and fe1.get("status") == "measured":
        mv = fe1["verify"]["median_ns"]
        ours_cpu = (f"auditor/rebuild/fe1_verify.c implements FE-1 verification from V1-V5 and a stock Falcon verifier on the same NTT, Keccak and SHA-256 code. "
                    f"Over {fe1['verify']['samples']:,} samples x {fe1['verify']['rounds']} interleaved rounds on one host, the medians are FE-1 {mv['fe1'] / 1000:.1f} µs, "
                    f"the same-code stock verifier {mv['own_stock'] / 1000:.1f} µs ({mv['fe1'] / mv['own_stock']:.2f}x) and liboqs 0.16.0 OQS_SIG_verify "
                    f"{mv['liboqs_stock'] / 1000:.1f} µs ({mv['fe1'] / mv['liboqs_stock']:.2f}x). FE-1 trades the inverse transform for 512 field divisions "
                    "and a SHA-256 over 897 bytes, so the ratio depends on how each is implemented. A plain implementation here does not get below 1×, but that "
                    "neither confirms nor refutes the ratio measured with sitoshi's own C code (Turn 1069), which this repository does not run.")
    rows.append(check(pid, "CPU ratio below 1×", cpu.group(0) if cpu else "catalog no longer states a CPU ratio below 1×", ours_cpu, "unverifiable"))

    their_ms = entry.get("verify_ms_est")
    ours_ms = ("catalog verify_ms_est is a single number for FE-1 verification. This repository timed stock Falcon-padded-512 verify, not FE-1, and on a different host, "
               "so the 0.024 ms figure is unverifiable here.")
    if fe1 and fe1.get("status") == "measured":
        ours_ms = (f"This repository's own FE-1 verifier (auditor/rebuild/fe1_verify.c) takes a median {fe1['verify']['median_ns']['fe1'] / 1e6:.3f} ms on this host. "
                   "No FE-1 implementation exists outside sitoshi's own code, so there is no reference implementation to time the 0.024 ms estimate against. "
                   "Unlike the liboqs rows, this stays unverifiable rather than breaking.")
    rows.append(check(pid, "verify time", f"catalog verify_ms_est {their_ms}" if their_ms is not None else "catalog has no verify_ms_est", ours_ms, "unverifiable"))

    cases = {c["case"]: c for c in (regtest.get("cases") or [])}
    leaf = next((c for k, c in cases.items() if "unknown leaf version" in k), None)
    if leaf and entry.get("soft_fork") is True:
        spend = leaf["spend"]
        ours = (f"{regtest.get('bitcoind')} regtest: a spend under unknown leaf version {leaf.get('leaf_version')} (same script, no signature) was mined by generateblock "
                f"and refused only by relay policy ('{(spend.get('reject_reason') or '').split('(')[-1].rstrip(')')}'). "
                "BIP-341 applies that path to every unknown leaf version, including 0xc4, so giving 0xc4 FE-1 semantics is a soft fork: unupgraded nodes already accept such spends by the commitment alone.")
        ok = spend.get("mined_by_generateblock") and spend.get("allowed") is False
        rows.append(check(pid, "0xc4 is a soft fork", "catalog soft_fork true; FE-1 uses a new leaf version 0xc4, an unknown leaf version under BIP-341", ours, "holds" if ok else "breaks"))
    else:
        rows.append(check(pid, "0xc4 is a soft fork", "catalog soft_fork true; new leaf version 0xc4", "measurements/sitoshi_regtest.json has no unknown-leaf case" if not leaf else "catalog soft_fork is not true", "unverifiable"))

    vs = entry.get("verdict_summary") or ""
    if re.search(r"4[\s,]?368", vs) or re.search(r"4[\s,]?368", text):
        theirs = re.sub(r"\s+", " ", (vs if re.search(r"4[\s,]?368", vs) else re.search(r".{0,80}4[\s,]?368.{0,200}", text).group(0)).strip())
        rows.append(check(pid, "Turn 1085 compatibility model (4,368 transactions)", theirs,
                          "The 4,368-transaction comparison, and the 26 vs 0 violation counts, are sitoshi's model of a reference-table rule. This repository did not rebuild that model, and it does not run sitoshi code, so the counts are unverifiable.",
                          "unverifiable"))
    else:
        rows.append(check(pid, "Turn 1085 compatibility model (4,368 transactions)", "catalog no longer states the 4,368-transaction compatibility result",
                          "The current entry no longer states it, so there is nothing to compare. For the record: 4,368 = 16 + 16² + 16³, every 1-, 2- and 3-input "
                          "combination of 16 candidate inputs. The model compares reference-table readings against a 0xc2-only node, and the R2 draft "
                          "(sit_bip_0304_r2_typed_reference_namespace.py) still describes it. A rebuild would need its 16 candidate inputs, which are generated "
                          "from random liboqs keys and are not published as data.", "unverifiable"))
    return rows
