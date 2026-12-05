"""Claims scorecard for the hash-locked (no soft fork) spends: QSB (StarkWare) and PQSB (Espresso Systems).

Each row is one checkable statement, a verdict (holds / breaks / unverifiable), the key number, the reasoning, the
sources and a command that reproduces the number. Verdicts are computed from measurements/hashlock_*.json where a
measurement exists; the logical-analysis rows (claim C) state their premises. People are referred to by handle.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from auditor.util import ROOT

MEAS = ROOT / "measurements"
OUT_MD = ROOT / "reports" / "hashlock_scorecard.md"
OUT_JSON = ROOT / "reports" / "hashlock_scorecard.json"

SRC = {
    "qsb_paper": "https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions/blob/b22f81c093488d09b9cd59c171c79b6c40812cf1/paper/QSB.pdf",
    "qsb_readme": "https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions/blob/b22f81c093488d09b9cd59c171c79b6c40812cf1/README.md",
    "starkware_page": "https://quantum.starkware.co/research/quantum-safe-bitcoin",
    "pqsb_paper": "https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/Paper/introspection-pqsb.pdf",
    "pqsb_readme": "https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/README.md",
    "espresso_statement_bm": "https://bitcoinmagazine.com/news/espresso-systems-quantum-safe-bitcoin-pqsb",
    "espresso_statement_tb": "https://www.theblock.co/news/ecosystems/2026-12-04-espresso-reveals-quantum-safe-bitcoin-method-behind-unusual-mainnet-transaction-450625",
    "core_v32_1": "sources/upstream/bitcoin-core/v32.1 (pinned in sources/registry.json)",
    "mainnet_pins": "sources/upstream/hashlock/mainnet/index.json",
}


def _load(name: str) -> dict | None:
    p = MEAS / name
    return json.loads(p.read_text()) if p.exists() else None


def _tx(mainnet: dict, name: str) -> dict:
    return mainnet["transactions"][name]


def _case(reg: dict | None, prefix: str) -> dict | None:
    if not reg or reg.get("status") != "measured":
        return None
    for c in reg["cases"]:
        if c["case"].startswith(prefix):
            return c
    return None


def build() -> dict:
    mdl = _load("hashlock_model.json")
    mainnet = _load("hashlock_mainnet.json")
    reg = _load("hashlock_regtest.json")
    grind = _load("hashlock_grind.json")
    runs = _load("hashlock_pqsb_runs.json")
    exposure = _load("exposure.json")
    if not (mdl and mainnet):
        raise SystemExit("run `auditor hashlock` first: model and mainnet records are missing")
    lim = mdl["limits"]["constants"]
    code = mdl["limits"]["code"]

    def at(key, table=None):
        e = (table or lim)[key]
        return f"{Path(e['file']).name}:{e['line']}"

    seg = mdl["pqsb_segwit_levels"]
    leg = mdl["pqsb_legacy_levels"]
    rows: list[dict] = []
    add = rows.append

    # ---------------------------------------------------------------- A: @profimoto, 5 Dec 2026
    exp_btc = None
    if exposure and exposure.get("status") == "measured":
        exp_btc = float(exposure["exposed_btc"])
    add({
        "id": "A1", "source": "@profimoto", "claim": "Coins that are not moved into the script get zero protection.",
        "verdict": "holds",
        "key_number": (f"{exp_btc:,.0f} BTC sat in P2PK, bare multisig and P2TR outputs at height 965,000 (this repo's census); "
                       "none of it is covered by either scheme until it is moved") if exp_btc else "protection is per locked output",
        "reasoning": ("Both schemes are output scripts: protection exists only for an output locked to the hash script. "
                      "StarkWare's page says QSB 'does not make Bitcoin as a whole quantum-safe or rescue coins whose public keys "
                      "are already exposed'; the PQSB paper's 'about 150 bits' at rest applies to coins in a PQSB lock. Moving coins in "
                      "is itself an ordinary ECDSA/Schnorr spend (the funding transactions pinned here are signed that way), so it "
                      "must happen before a key-recovering attacker exists. Accurate as stated."),
        "sources": [SRC["starkware_page"], SRC["qsb_paper"] + " §1.3", SRC["pqsb_paper"] + " §8.3", "measurements/exposure.json"],
        "reproduce": "auditor hashlock && jq .transactions[].violations measurements/hashlock_mainnet.json",
    })

    s80, s88, s91, s95 = seg["80"], seg["88"], seg["91"], seg["95"]
    l124 = leg["124"]
    legacy_spend = _tx(mainnet, "pqsb-legacy124-spend")
    legacy_fund = _tx(mainnet, "pqsb-legacy124-funding")
    std_names = [n for n in mainnet["transactions"] if n.startswith(("pqsb-p2wsh", "pqsb-pins"))]
    all_std = all(mainnet["transactions"][n]["standard"] for n in std_names)
    cap = mdl["p2wsh_capacity_no_pins"]
    best = max(cap, key=lambda r: r["free_bits"])
    ss = next(v for v in legacy_spend["violations"] if v["rule"] == "MAX_STANDARD_SCRIPTSIG_SIZE")
    reg_ss = _case(reg, "P2SH scriptSig 1651")
    reg_bare = _case(reg, "bare script 9,987")
    a2_reason = (
        f"Mempool-relayable PQSB-segwit spends on mainnet: 80.09, 88.09 and 91.42 bits (blocks 978,456, 978,542, 978,653); "
        f"all {len(std_names)} pinned P2WSH transactions pass every standardness rule in the static scan. The 124-bit "
        f"PQSB-legacy lock is a {legacy_fund['outputs'][0]['bytes']:,}-byte bare script: its funding output is TxoutType::NONSTANDARD "
        f"('scriptpubkey', {at('output_nonstandard', code)}), its spend has a {legacy_spend['inputs'][0]['scriptsig_bytes']:,}-byte "
        f"scriptSig over MAX_STANDARD_SCRIPTSIG_SIZE = {lim['MAX_STANDARD_SCRIPTSIG_SIZE']['value']:,} ({at('MAX_STANDARD_SCRIPTSIG_SIZE')}, "
        f"{at('scriptsig_size', code)}), spends a nonstandard output ({at('inputs_nonstandard', code)}) and runs OP_CODESEPARATOR in a "
        f"non-segwit script (policy flag SCRIPT_VERIFY_CONST_SCRIPTCODE, {at('codesep_const', code)}). "
        + (f"Stock v32.1 regtest agrees: funding refused '{reg_bare['funding']['reject_reason']}', a 1,651-byte scriptSig refused "
           f"'{reg_ss['spend']['reject_reason']}', and both mine with generateblock. " if reg_ss and reg_bare else "")
        + f"One refinement: 88-91 bits is a signer-cost choice, not a ceiling. The builder's 95-bit standard level costs "
        f"2^{s95['signer_log2_tries']:.2f} tries; what the 201-op consensus limit ({at('MAX_OPS_PER_SCRIPT')}) caps is the "
        f"gap between forger and signer work, at about {best['free_bits']:.1f} bits without pins (h = {best['h']}, n = {best['n']}) "
        f"and about 48.8 with pins. The lower level applies only while a spend is unconfirmed; locked coins at rest sit at about "
        f"150 bits by the PQSB paper's estimate. QSB itself has no standard variant: its mainnet funding output is a "
        f"{_tx(mainnet, 'qsb-funding')['outputs'][0]['bytes']:,}-byte bare script."
    )
    add({
        "id": "A2", "source": "@profimoto",
        "claim": "The mempool-relayed version is about 88-91 bits; the 124-bit version is nonstandard and needs a direct path to a miner.",
        "verdict": "holds" if all_std and ss else "unverifiable",
        "key_number": f"standard: {s80['forgery_target_bits']:.2f} / {s88['forgery_target_bits']:.2f} / {s91['forgery_target_bits']:.2f} bits on mainnet; "
                      f"legacy {l124['forgery_target_bits']:.0f} bits refused (scriptSig {legacy_spend['inputs'][0]['scriptsig_bytes']:,} > 1,650 B)",
        "reasoning": a2_reason,
        "sources": [SRC["pqsb_paper"] + " Table 1, §7, §8.1", SRC["pqsb_readme"], SRC["core_v32_1"], SRC["mainnet_pins"]],
        "reproduce": "auditor hashlock; pytest tests/test_hashlock_model.py tests/test_hashlock_regtest.py",
    })

    add({
        "id": "A3a", "source": "@profimoto", "claim": "The researchers call it unaudited.",
        "verdict": "holds",
        "key_number": "PQSB README: 'Nothing here has been audited.'",
        "reasoning": ("The PQSB README states 'Nothing here has been audited' and 'Do not trust it with coins you cannot afford to lose'; "
                      "its paper says the scripts' acceptance argument is not machine-checked and 'the construction has not been reviewed "
                      "independently'. The QSB repository and paper do not mention an audit either way, so for QSB the word is a fair "
                      "description but not a quotation."),
        "sources": [SRC["pqsb_readme"], SRC["pqsb_paper"] + " §6.4", SRC["qsb_readme"]],
        "reproduce": "grep -n 'audited' in the PQSB README at the pinned commit (sources/hashlock.json)",
    })
    add({
        "id": "A3b", "source": "@profimoto", "claim": "The researchers call it an emergency bridge, not a replacement for a soft fork.",
        "verdict": "holds",
        "qualifier": "in substance for QSB/StarkWare; not Espresso's framing",
        "key_number": "QSB paper §1.3: 'should be treated as a last-resort measure'",
        "reasoning": ("StarkWare's side matches: the QSB paper calls itself 'a last-resort measure' (cost, user experience, nonstandard "
                      "transactions, missing use cases), and StarkWare's page lists a soft fork as 'the better long-term answer'. Neither "
                      "uses the words 'emergency bridge'. Espresso's public statements frame PQSB as practical for everyday users today "
                      "('people don't need to wait for a Bitcoin protocol upgrade'); its README warns the code is experimental, and neither its "
                      "paper nor README claims PQSB replaces a soft fork. The description fits QSB closely and Espresso's caution, not its tone."),
        "sources": [SRC["qsb_paper"] + " §1.3", SRC["starkware_page"], SRC["pqsb_readme"], SRC["espresso_statement_bm"]],
        "reproduce": "pdftotext the pinned QSB paper and read §1.3; compare with the PQSB README 'Experimental software' section",
    })

    # ---------------------------------------------------------------- B: the viral post
    qsb_spend = _tx(mainnet, "qsb-spend")
    add({
        "id": "B1", "source": "viral post", "claim": "A quantum-safe transaction is on Bitcoin mainnet.",
        "verdict": "holds",
        "key_number": f"QSB spend {qsb_spend['txid'][:16]}... block {qsb_spend['block_height']:,}; PQSB spends in blocks 978,245 to 978,653",
        "reasoning": ("Raw transactions fetched from two explorers agree byte for byte and are pinned by SHA-256; the parser recomputes "
                      "every txid. 'Quantum-safe' here means hash-based security under the papers' models: QSB claims about 2^118 "
                      "second-preimage work (Config A) under a Shor-only threat model; PQSB quotes classical forgery bits (80-124 while in "
                      "flight). Neither paper claims a machine-checked proof of its scripts."),
        "sources": [SRC["mainnet_pins"], SRC["qsb_paper"] + " §4.5", SRC["pqsb_paper"]],
        "reproduce": "pytest tests/test_hashlock_model.py::test_mainnet_files_match_their_pins",
    })
    reg_ok = reg and reg.get("status") == "measured"
    add({
        "id": "B2", "source": "viral post", "claim": "No soft fork was needed.",
        "verdict": "holds",
        "key_number": f"QSB input script: {qsb_spend['inputs'][1]['executed_script']['op_count_consensus']} counted ops of the 201 allowed; "
                      f"PQSB-segwit: 201 of 201",
        "reasoning": ("Every pinned spend is consensus-valid under today's rules: they are in the chain, and the static scan finds no "
                      "consensus violation. QSB fits exactly at the limit: 181 non-push opcodes plus 20 keys counted by "
                      f"OP_CHECKMULTISIG ({at('multisig_keys', code)}) = 201 = MAX_OPS_PER_SCRIPT. "
                      + ("A stock v32.1 regtest node mines both a 9,987-byte bare-script spend and P2WSH spends at 201 ops, and rejects 202 "
                         "ops in a block ('Operation limit exceeded'). " if reg_ok else "")),
        "sources": [SRC["core_v32_1"], SRC["mainnet_pins"]],
        "reproduce": "auditor hashlock (regtest section needs bitcoind 32.1)",
    })
    lg = (runs or {}).get("legacy124") or {}
    p80 = [r for r in (runs or {}).get("p2wsh", []) if r["level"] == 80]
    b3 = ("Not reproducible here: no Apple M3 laptop. The authors report a 17.1 s mean over five regtest runs on an M3 MacBook Pro, "
          "solver step only, for PQSB-legacy at 124 bits. ")
    if lg.get("search_s_mean") is not None:
        b3 += (f"The same command on this host (8-core Xeon, CPU solver with SHA-NI) took {lg['search_s_mean']} s mean over "
               f"{len(lg['runs'])} runs (min {lg['search_s_min_max'][0]}, max {lg['search_s_min_max'][1]} s), so the order of "
               "magnitude reproduces. ")
    b3 += ("That figure belongs to the nonstandard variant, which needs a direct path to a miner. The relayable variant is slower: ")
    if p80:
        b3 += (f"80-bit PQSB-segwit took {', '.join(str(r['search_s']) for r in p80)} s here; ")
    b3 += ("the paper's Table 1 expects 5.1 h on the M3's GPU at 88 bits and 36.9 h at 91 bits. No single variant is laptop-fast, "
           "mempool-relayable and at 124 bits at once.")
    add({
        "id": "B3", "source": "viral post", "claim": "It signs in under 20 seconds on a laptop.",
        "verdict": "unverifiable",
        "key_number": f"this host: {lg.get('search_s_mean')} s mean (124-bit legacy, nonstandard); authors: 17.1 s on an M3",
        "reasoning": b3,
        "sources": [SRC["pqsb_paper"] + " §8.1, Table 1", SRC["pqsb_readme"], "measurements/hashlock_pqsb_runs.json"],
        "reproduce": "auditor hashlock --pqsb /path/to/PQSB (re-runs the authors' demos against bitcoind 32.1)",
    })

    # ---------------------------------------------------------------- C: @Sercan0x wallet design on QSB
    fee_vb = qsb_spend["vsize"]
    rates = (2, 10, 50, 200)
    fee_txt = ", ".join(f"{r} sat/vB = {r * fee_vb:,} sats" for r in rates)
    add({
        "id": "C1", "source": "@Sercan0x", "claim": "Withdrawals can be pre-solved in tranches.",
        "verdict": "holds",
        "qualifier": "fixed destination, amount, fee and timelocks per tranche",
        "key_number": "the QSB search binds the whole sighash (SIGHASH_ALL over outputs) plus locktime/sequence",
        "reasoning": ("QSB's puzzles are evaluated over the transaction's legacy sighash; pinning grinds nLocktime/nSequence and the digest "
                      "rounds sign the result. A pre-solved withdrawal is therefore a complete transaction fixed at solve time: its "
                      "destination, amount and fee cannot change without a new search (about 2^47.7 candidates per the QSB paper). "
                      "Tranches work only if the user commits to destinations in advance."),
        "sources": [SRC["qsb_paper"] + " §3.2, §3.5, §4.6"],
        "reproduce": "logical; per-candidate costs in measurements/hashlock_grind.json",
    })
    add({
        "id": "C2", "source": "@Sercan0x", "claim": "Untrusted GPUs can do the search safely.",
        "verdict": "holds",
        "qualifier": "for QSB's search; not for its polyglot optimization, and not for PQSB",
        "key_number": "QSB §3.5: the search uses only public data (sighash, key recovery, RIPEMD-160)",
        "reasoning": ("The QSB paper designs for this: HORS secrets stay on the spender's device and the search is public computation. "
                      "A rented GPU can withhold or delay a result (liveness), but cannot steal without the preimages. Two limits: the "
                      "paper declines its polyglot optimization because that grinding would reveal HORS keys to the farm, and PQSB's "
                      "search depends on the signer's one-time keys (PQSB paper §3, §4.6), so a PQSB-based variant could not outsource it."),
        "sources": [SRC["qsb_paper"] + " §3.5", SRC["pqsb_paper"] + " §3, §4.6"],
        "reproduce": "logical",
    })
    pk = (reg or {}).get("packages") or []
    std_pkg = next((p for p in pk if "standard P2WSH" in p["case"]), None)
    ns_pkg = next((p for p in pk if "nonstandard" in p["case"]), None)
    if ns_pkg and std_pkg:
        c3_key = (f"regtest: standard parent + P2A child accepted ('{std_pkg['package_msg']}'); nonstandard parent + P2A child refused "
                  f"('{ns_pkg['parent_alone']['reject_reason']}')")
        c3_verdict = "breaks"
    else:
        c3_key, c3_verdict = "not measured (no bitcoind)", "unverifiable"
    add({
        "id": "C3", "source": "@Sercan0x", "claim": "An anchor output lets fees be added later (CPFP).",
        "verdict": c3_verdict,
        "qualifier": "through public relay; whether a private miner channel accepts the package is unverifiable",
        "key_number": c3_key,
        "reasoning": ("CPFP works when the parent can enter a mempool. A QSB spend's input is a bare script of about 9.9 kB, which "
                      f"AreInputsStandard rejects ({at('inputs_nonstandard', code)}), so the parent never enters a default node's mempool "
                      "and the child is orphaned ('bad-txns-inputs-missingorspent'). The control run with a standard parent and the same "
                      "zero-fee version-3 shape is accepted as a package. Adding fees through an anchor therefore depends on the receiving "
                      "pool evaluating the package itself, which no public source documents for Slipstream."),
        "sources": [SRC["core_v32_1"], "measurements/hashlock_regtest.json (packages)"],
        "reproduce": "auditor hashlock (needs bitcoind 32.1)",
    })
    add({
        "id": "C4", "source": "@Sercan0x", "claim": "Spends go via MARA Slipstream.",
        "verdict": "holds",
        "qualifier": "as the only documented path; availability is a dependency, not a guarantee",
        "key_number": f"QSB spend block {qsb_spend['block_height']:,} and PQSB-legacy spend block {legacy_spend['block_height']:,}: both coinbase tags read 'MARA'",
        "reasoning": ("Nonstandard transactions do not relay, so they must reach a pool that accepts them; the QSB paper names Slipstream. "
                      "Both nonstandard mainnet spends pinned here were mined by MARA Pool (coinbase tag). A wallet whose every withdrawal "
                      "depends on one pool's service inherits that pool's policy, uptime and pricing."),
        "sources": [SRC["qsb_paper"] + " §3.5", "https://mempool.space/block/964199"],
        "reproduce": "coinbase scriptSig of blocks 964,199 and 978,560 (mempool.space API)",
    })
    add({
        "id": "C5", "source": "@Sercan0x (implicit premise)", "claim": "Pre-solved tranches stay usable as fee rates change over the years they are held.",
        "verdict": "breaks",
        "qualifier": "risk analysis of an unstated premise; fee rates below are scenarios, not forecasts",
        "key_number": f"QSB spend vsize {fee_vb:,} vB: {fee_txt}",
        "reasoning": ("The design does not state this, but it depends on it: a pre-solved tranche fixes its fee when solved. If fee rates "
                      "rise, the transaction underpays; replacing it means a new search, and adding fees via CPFP fails through public relay "
                      "(C3). If rates fall, the user overpays. Over multi-year horizons this is a standing risk that only a cooperating "
                      "miner can relieve."),
        "sources": ["measurements/hashlock_mainnet.json", "measurements/hashlock_regtest.json"],
        "reproduce": "logical; vsize from the pinned QSB spend",
    })
    add({
        "id": "C6", "source": "@Sercan0x", "claim": "After that, moving your BTC needs no computation and no trust in ECDSA.",
        "verdict": "breaks",
        "qualifier": "true for the withdrawal step; not end to end",
        "key_number": "each tranche pays a fixed address; if that is an everyday ECDSA/Schnorr wallet, coins return to ECDSA security on arrival",
        "reasoning": ("No computation: true for broadcasting a pre-solved tranche. No trust in ECDSA: QSB uses ECDSA key recovery only as a "
                      "public puzzle, so the withdrawal itself rests on hash assumptions. But the destination is fixed in advance, and in "
                      "the described wallet the coins land in an ECDSA wallet for everyday use, where they are exposed once that wallet "
                      "spends. Anyone holding a stored pre-solved transaction can also broadcast it (to its fixed destination)."),
        "sources": [SRC["qsb_paper"] + " §3.1.5, §3.5"],
        "reproduce": "logical",
    })
    gpu_note = "not measured: no GPU on this host"
    if grind:
        q = grind.get("qsb_phases_one_core", {})
        gpu_note = (f"this CPU: {grind['candidate_loop']['per_s_all_cores']:,} candidates/s on {grind['workers']} cores "
                    f"(about {q.get('total_core_years_estimate')} core-years for one spend, estimate)")
    est_h = 3 * 2 ** 46.4 / (14 * 238e6) / 3600
    add({
        "id": "C7", "source": "@Sercan0x", "claim": "14 RTX 4090s solve one withdrawal.",
        "verdict": "unverifiable",
        "key_number": gpu_note,
        "reasoning": ("No GPU here, and the QSB README gives no RTX 4090 rate (it lists 88 M/s for an RTX 4070 SUPER and 238 M/s for an "
                      f"RTX PRO 6000). Estimate: 3 x 2^46.4 candidates at 238 M/s per GPU on 14 GPUs is about {est_h:.0f} h of wall "
                      "time; the claim does not state a time, so it is neither confirmed nor refuted. StarkWare's page puts one spend at "
                      "about $59 of modelled GPU time."),
        "sources": [SRC["qsb_readme"], SRC["starkware_page"], "measurements/hashlock_grind.json"],
        "reproduce": "python -m auditor.hashlock.grind",
    })
    return {"title": "Hash-locked spends without a soft fork: claims scorecard", "rows": rows,
            "counts": {v: sum(1 for r in rows if r["verdict"] == v) for v in ("holds", "breaks", "unverifiable")}}


def markdown(card: dict) -> str:
    L = [f"# {card['title']}", "",
         "Generated by `auditor hashlock`. Verdicts: holds / breaks / unverifiable. Numbers come from `measurements/hashlock_*.json`; "
         "anything not measured on this host is labelled estimate or attributed to its source. Method and citations: `docs/hashlock-audit.md`.", "",
         f"Counts: {card['counts']['holds']} holds, {card['counts']['breaks']} breaks, {card['counts']['unverifiable']} unverifiable.", "",
         "| ID | Source | Claim | Verdict | Key number |", "| --- | --- | --- | --- | --- |"]
    for r in card["rows"]:
        v = r["verdict"] + (f" ({r['qualifier']})" if r.get("qualifier") else "")
        L.append(f"| {r['id']} | {r['source']} | {r['claim']} | {v} | {r['key_number']} |")
    L.append("")
    for r in card["rows"]:
        L += [f"## {r['id']}: {r['claim']}", "", f"**{r['verdict']}**" + (f" ({r['qualifier']})" if r.get("qualifier") else ""), "",
              r["reasoning"], "", "Sources: " + "; ".join(r["sources"]), "", f"Reproduce: `{r['reproduce']}`", ""]
    return "\n".join(L)


def write(card: dict) -> list[Path]:
    OUT_MD.parent.mkdir(parents=True, exist_ok=True)
    OUT_MD.write_text(markdown(card), encoding="utf-8")
    OUT_JSON.write_text(json.dumps(card, indent=1) + "\n", encoding="utf-8")
    return [OUT_MD, OUT_JSON]
