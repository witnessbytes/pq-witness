# Hash-locked spends without a soft fork: QSB and PQSB

This module audits two constructions that make a Bitcoin spend depend on hash-based secrets using only today's
consensus rules:

- **QSB**, Quantum-Safe Bitcoin, by @avihu28 (StarkWare). Built on Binohash.
- **PQSB**, Practical Quantum Safe Bitcoin, by Espresso Systems.

It checks public claims about both, and one wallet design built on QSB. Run it with one command:

```sh
scripts/hashlock.sh           # fetch bitcoind 32.1 (SHA-256 pinned), then: model, mainnet scan, regtest, grind, scorecard
scripts/hashlock.sh --pqsb    # also clone PQSB at the pinned commit, build its CPU solver, and re-run the authors' demos
```

Outputs:

- Measurement records: `measurements/hashlock_{model,mainnet,regtest,grind,pqsb_runs}.json`.
- Raw demo logs: `measurements/hashlock_raw/`.
- The scorecard: `reports/hashlock_scorecard.{md,json}`, plus a section in `report/SCORECARD.md`.
- Tests:
  - `tests/test_hashlock_model.py`: the papers' tables, the limits, and the mainnet transactions.
  - `tests/test_hashlock_regtest.py`: skips cleanly without bitcoind.
  - `tests/test_hashlock_claims.py`.

Labels follow the rest of the repository:

- **measured**: run on this host.
- **computed**: exact arithmetic from a formula.
- **estimate**: expected work divided by a measured rate, or any figure with an assumption in it.
- **theirs**: a published figure, attributed to its source.

## 1. Sources and pins

All pins are in `sources/hashlock.json`. `python -m auditor.hashlock.sources [--qsb CLONE] [--pqsb CLONE]` checks them.

| What | Where | Pin |
| --- | --- | --- |
| QSB paper and code (MIT) | https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions | commit `b22f81c093488d09b9cd59c171c79b6c40812cf1` (2026-10-07); `paper/QSB.pdf` SHA-256 `37bcec45…fac6ba` |
| PQSB paper and code (no licence file, so not vendored) | https://github.com/EspressoSystems/PQSB | commit `944bc932151ea61bfd4774b6855a36a2b96b62bb` (2026-12-04); `Paper/introspection-pqsb.pdf` SHA-256 `f2afb45f…74a607a` |
| Bitcoin Core 32.1 binary | https://bitcoincore.org/bin/bitcoin-core-32.1/bitcoin-32.1-x86_64-linux-gnu.tar.gz | SHA-256 `61545c17…2afb044963`, checked with `sha256sum -c SHA256SUMS`. The signatures in `SHA256SUMS.asc` were not verified. |
| Bitcoin Core 32.1 sources (limits) | `sources/upstream/bitcoin-core/v32.1` | `sources/registry.json` |
| StarkWare's QSB page | https://quantum.starkware.co/research/quantum-safe-bitcoin | retrieved 2026-12-05 |
| Espresso's statements | Bitcoin Magazine and The Block, 2026-12-04 (URLs in `sources/hashlock.json`) | retrieved 2026-12-05 |
| 14 mainnet transactions | `sources/upstream/hashlock/mainnet/*.hex` | Each file is pinned by SHA-256. The two explorers (mempool.space and blockstream.info) returned the same bytes for each. The parser recomputes every txid. |

The mainnet set covers the following:

- **QSB:** the funding transaction (block 958,306) and the spend (block 964,199, `305a24ff…abab07`).
- **PQSB-legacy at 124 bits:** blocks 978,535 and 978,560.
- **Five PQSB-segwit locks:**
  - the early 90-commitment layouts, spent in blocks 978,245 and 978,324;
  - the 80.09-bit lock, spent in block 978,456;
  - the 88.09-bit lock, spent in block 978,542;
  - the 91.42-bit lock, spent in block 978,653 (`d3bbe667…295840`).

I found the 91-bit spend by parsing all 2,674 transactions of block 978,653. I then matched it to reference [16] in
the PQSB paper.

## 2. The predicates

### QSB

QSB is a bare legacy script. It hardcodes a signature `sig_nonce` and recovers `key_nonce = Recover(sig_nonce, z)`
from the transaction's legacy sighash `z`. It then requires `RIPEMD160(key_nonce)` to parse as a strict-DER
signature: a "hash-to-signature" puzzle.

For a 20-byte string to be valid strict DER (BIP 66, as in `IsValidSignatureEncoding`), six header bytes are fixed and
the r and s integers must be minimal and non-negative. Summing over every (rlen, slen) split gives probability
**2^-46.43** (computed; the paper says about 2^-46.4).

The puzzle runs three times:

1. Once to pin the transaction, grinding nLocktime/nSequence.
2. Then once in each of two digest rounds. Each round selects t of n = 150 dummy signatures. FindAndDelete removes
   the selected ones from the scriptCode, so each subset gives a different sighash.

The selected subsets are then signed with HORS preimages (Lamport-style).

Config A (t = 8 signed + 1 bonus, then 7 + 2) is computed by `model.qsb_figures`:

- Opcodes: 5 + Σ(9·t_signed + 3·t_bonus + 2·t_total + 8) = **201**. The baseline (8, 8) uses 197. Config B (8+1, 8)
  uses 202, which is over the limit.
- Digest: log2 C(150,8) + log2 C(150,7) = **80.35 bits**.
- Collision work: 46 + 80.35/2 − log2 C(9,8) − log2 C(9,7) = **77.8 bits** (paper: ~78).
- Second-preimage work: 3·46 − log2 C(142,1) − log2 C(143,2) = **117.5 bits** (paper: ~118 with the 46.4 puzzle).

There is no extra transaction grinding, because C(150,9) ≈ 2^46.2 covers the 2^46 puzzle in each round.

### PQSB

PQSB exploits a short r. Let r = X(((q+1)/2)·G). In hex, r = `3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63`, which is
21 bytes, so a DER signature with this r is short. A signature T = (r, u) has D bytes when u has D − 28 bytes.

A lock commits to lengths. Its script checks each disclosed signature's length with OP_SIZE. For one position:

- p_exact(D) = 4·(L − a + 1)/q
- p_upto(D) = 4·L/q

Delta is the length-correction term, 2^-90.197 at D = 58 and 2^-82.304 at D = 59.

**PQSB-segwit (P2WSH)** has h positions chosen from n commitments, of which k are pinned:

- signer work: 1/θ = 1/(W · Π p_exact(D_i) · f), where W counts the fillings (the falling product with pins);
- forger bound: α ≤ (h−k)! · Π p_upto(D_i) + Σ_l (h)_l · Π_{j<l} p_upto(D_j) · Δ(D_l).

Here f is the authors' sampled fraction of solutions that leave the minimum arrangements:

| Layout (n, h, k) | f | Source |
| --- | --- | --- |
| (79, 9, 4) | 0.952 | upstream `KEPT` |
| (88, 8, 6) | 0.947 | upstream `KEPT` |
| (110, 8, 4) | 0.98 | paper §6.4 |

**PQSB-legacy** has four independent digest pairs:

- forger bound: α ≤ Π(p_upto + Δ);
- signer work: a nonce component, then three subset components over C(K − used, t).

### Reproduction of the published tables (computed, `tests/test_hashlock_model.py`)

PQSB-segwit (`model.PQSB_SEGWIT_LEVELS`; paper Table 1 and the builder's levels):

| Level | n / h / pins | First length | Signer log2 tries | Forgery bits | Paper |
| --- | --- | --- | --- | --- | --- |
| 64 | 79 / 9 / 4 | 58 | 15.79 | 64.09 | builder |
| 72 | 79 / 9 / 4 | 57 | 23.79 | 72.09 | builder |
| 80 | 79 / 9 / 4 | 56 | 31.79 | 80.09 | 2^31.79, 80.09 |
| 87 | 88 / 8 / 6 | 55 | 37.79 | 87.00 | builder |
| 88 | 79 / 9 / 4 | 55 | 39.79 | 88.09 | 2^39.79, 88.09 |
| 91 | 110 / 8 / 4 | 54 | 42.64 | 91.42 | 2^42.64, 91.42 |
| 95 | 88 / 8 / 6 | 55, 58 | 45.79 | 95.00 | builder |

PQSB-legacy at 124 bits (lengths 56, 56, 56, 56): signer 2^28.71 tries and forgery 124.00 bits, both matching the
paper. The 92–140 rows also match the builder's table.

## 3. Bitcoin Core 32.1 limits (file:line in the vendored sources)

`auditor.hashlock.limits.load()` parses these from `sources/upstream/bitcoin-core/v32.1`. It finds each code location
by its line text, so a test fails if the vendored file changes.

| Limit | Value | Kind | Where |
| --- | --- | --- | --- |
| MAX_OPS_PER_SCRIPT | 201 | consensus | script.h:32; counted at interpreter.cpp:462 (opcode > OP_16); OP_CHECKMULTISIG adds its key count at interpreter.cpp:1130 |
| MAX_SCRIPT_SIZE | 10,000 | consensus | script.h:41; checked at interpreter.cpp:438; a larger output is unspendable (`IsUnspendable`, script.h:566) |
| MAX_SCRIPT_ELEMENT_SIZE | 520 | consensus | script.h:29 (also caps a P2SH redeem script) |
| MAX_STACK_SIZE | 1,000 | consensus | script.h:44 |
| MAX_STANDARD_P2WSH_SCRIPT_SIZE | 3,600 | policy | policy.h:60; policy.cpp:310 |
| MAX_STANDARD_P2WSH_STACK_ITEMS | 100 | policy | policy.h:54; policy.cpp:313 |
| MAX_STANDARD_P2WSH_STACK_ITEM_SIZE | 80 | policy | policy.h:56; policy.cpp:316 |
| MAX_STANDARD_SCRIPTSIG_SIZE | 1,650 | policy | policy.h:62; policy.cpp:127 |
| Output template must not be NONSTANDARD | n/a | policy (`scriptpubkey`) | policy.cpp:141 |
| Spent output template must not be NONSTANDARD | n/a | policy (`bad-txns-nonstandard-inputs`) | policy.cpp:232 |
| scriptSig push-only | n/a | policy | policy.cpp:132 |
| OP_CODESEPARATOR in non-segwit script | n/a | policy (SCRIPT_VERIFY_CONST_SCRIPTCODE, policy.h:128) | interpreter.cpp:485 |
| FindAndDelete hit in non-segwit script | n/a | policy (same flag) | interpreter.cpp:341 |
| MAX_STANDARD_TX_WEIGHT | 400,000 | policy | policy.h:38; policy.cpp:112 |

## 4. Why one variant relays and the other does not

The P2WSH layouts are bound by **operations, not bytes**.

For the no-pins layout, the forger's work divided by the signer's work is (n)_h / h! = C(n, h). So the "free bits"
an attacker must overcome beyond the signer's own work are log2 C(n, h), whatever the lengths are. Each position
costs 16 counted opcodes, and each commitment beyond them costs half of one OP_2DROP.
`model.p2wsh_capacity(201, 3600, 100)` gives:

| h | max n | ops | bytes | items | free bits | binding limit |
| --- | --- | --- | --- | --- | --- | --- |
| 7 | 157 | 188 | 3,589 | 37 | 38.57 | 3,600 bytes (policy) |
| 8 | 152 | 201 | 3,507 | 42 | 42.41 | 201 ops (consensus) |
| 9 | 121 | 201 | 2,861 | 47 | **43.36** | 201 ops (consensus) |
| 10 | 90 | 201 | 2,205 | 52 | 42.38 | 201 ops (consensus) |

The byte figure for (90, 10) is exactly the early mainnet script, 2,205 bytes.

The PQSB paper's pins raise the factor to about 2^48.3 (79/9/4) and 2^48.8 (110/8/4).

So inside standard P2WSH, the forger-minus-signer gap is capped near 43–49 bits by the **consensus** 201-op limit.
The forgery level is that gap plus whatever work the signer accepts. That is why 80 bits costs 2^31.79 tries, 91
bits costs 2^42.64, and 95 bits costs 2^45.79 (about 9 days at this host's measured 78–86 M tries/s, estimate).
"88–91 bits" is a signing-cost choice, not a hard ceiling.

PQSB-legacy has about 95 free bits (124 − 28.7), using a 9,987-byte bare script. Four separate standardness rules
refuse it:

1. Its output is NONSTANDARD (`scriptpubkey`).
2. Its spend's scriptSig is 1,665 bytes, over 1,650 (`scriptsig-size`).
3. The spend spends a NONSTANDARD output (`bad-txns-nonstandard-inputs`).
4. It executes OP_CODESEPARATOR in a non-segwit script (CONST_SCRIPTCODE).

QSB needs bare legacy script for two reasons: FindAndDelete (removed from segwit) and a 9.9 kB script. It is
nonstandard for the same structural reasons.

## 5. Mainnet scan (measured: `measurements/hashlock_mainnet.json`)

Static checks of the pinned transactions against the limits above:

| Transaction | Block | vsize | Standard | Rules broken |
| --- | --- | --- | --- | --- |
| QSB funding | 958,306 | 10,044 | no | output NONSTANDARD (9,923-byte bare script) |
| QSB spend | 964,199 | 1,321 | no | spends NONSTANDARD output. Input script: 181 non-push ops + 20 multisig keys = 201 counted ops; scriptSig 1,168 B |
| PQSB-legacy funding | 978,535 | 10,077 | no | output NONSTANDARD (9,987 B, 199 ops, 4 OP_CODESEPARATOR) |
| PQSB-legacy spend | 978,560 | 1,749 | no | scriptSig 1,665 > 1,650; spends NONSTANDARD output; CONST_SCRIPTCODE |
| PQSB-segwit (10 transactions) | 978,243–978,653 | 340–1,173 | yes | none. Spends: 201 ops, 1,985–2,629-byte scripts, 46–52 witness items including the script, every other item at most 72 bytes |

The static scan is a lower bound for QSB. The FindAndDelete rule only trips when the script executes. Section 6
shows it on a live node.

## 6. Regtest at each limit (measured: `measurements/hashlock_regtest.json`)

The node is a stock bitcoind 32.1 with default relay policy. "Mined" means `generateblock` accepted the
transaction, which applies consensus rules only. The scripts have the exact sizes, opcode counts and features of
the locks; they are not the locks themselves.

| Case | Mempool | Mined |
| --- | --- | --- |
| P2WSH 3,600-byte script, 201 ops | accepted | yes |
| P2WSH 3,601-byte script | `bad-witness-nonstandard` | yes |
| P2WSH 202 ops | `Operation limit exceeded` | **no** (consensus) |
| P2WSH 100 items of 80 B | accepted | yes |
| P2WSH 101 items / one 81-byte item | `bad-witness-nonstandard` | yes |
| Bare 9,987-byte script: funding / spend | `scriptpubkey` / `bad-txns-nonstandard-inputs` | yes / yes |
| Bare 10,001-byte script: funding / spend | `scriptpubkey` / `missing-inputs` | yes / **no** (output never enters the UTXO set) |
| P2SH scriptSig 1,650 / 1,651 bytes | accepted / `scriptsig-size` | yes / yes |
| P2SH redeem with OP_CODESEPARATOR | `Using OP_CODESEPARATOR in non-witness script` | yes |
| P2SH `<sig> OP_SWAP OP_CHECKSIG` (FindAndDelete hit, key recovered from the sig) | `Signature is found in scriptCode` | yes |
| CPFP via pay-to-anchor, zero-fee v3 parent spending standard P2WSH | parent alone: `min relay fee not met`; package: **success** | n/a |
| Same, parent spending a bare nonstandard script | parent: `bad-txns-nonstandard-inputs`; child: `bad-txns-inputs-missingorspent` | n/a |

The authors' own demos, run against the same node (measured: `measurements/hashlock_pqsb_runs.json`):

- **PQSB-legacy at 124 bits,** `--D 56`, 10 runs:
  - funding refused `scriptpubkey`;
  - spend refused `scriptsig-size`;
  - mined with generateblock;
  - the same scriptSig paying 1 sat less was refused by the consensus library.
- **PQSB-segwit at 64, 72 and 80 bits,** 10 runs: accepted by the mempool under default rules and mined.

## 7. Grinding cost on this CPU

The host is an 8-core Intel Xeon with SHA-NI and AVX-512. There is no GPU.

`auditor/hashlock/grind.py` times each step of one QSB candidate on one core, using coincurve on libsecp256k1:

| Step | Rate (one core) |
| --- | --- |
| ECDSA key recovery | ~30,000/s (about 33 µs; the paper says ~10 µs for CPU) |
| RIPEMD-160 of a 33-byte key | ~1.24 M/s |
| Sighash tail (SHA-256 of the last block, then SHA-256) | ~1.35 M/s |

The full candidate loop (tail sighash, recover, RIPEMD-160, DER check) runs at about 190,000–211,000 candidates/s on
8 processes.

What one spend would cost (estimate): about 3 × 2^46.4 candidates (the paper says 2^47.7) at the per-phase costs
measured here comes to **about 300 core-years**. For comparison, the QSB README reports 238 M candidates/s on an
RTX PRO 6000 and 88 M/s on an RTX 4070 SUPER (theirs). This is a GPU workload. That is the premise of QSB's design:
outsource the search, keep the secrets.

PQSB's search is a different, much cheaper puzzle. Its solver on this host:

- Measured: 78–86 M tries/s for SegWit, with SHA-NI on 8 threads.
- PQSB-legacy at 124 bits: 18.35 s mean over 10 runs, median 20.15 s, range 4.6–31.5 s. This is solver time only,
  the same scope as the authors' 17.1 s on an M3.
- PQSB-segwit at 80 bits: 17–116 s over 6 runs.

## 8. Claims

The full rows are in `reports/hashlock_scorecard.md`. In summary:

- **A1** (coins not moved get no protection): holds. Both are per-output locks. 1,936,177 BTC sat in P2PK, bare
  multisig and P2TR outputs at height 965,000.
- **A2** (relayed ≈ 88–91 bits; 124 bits needs a miner): holds. The mainnet standard spends were at 80.09, 88.09 and
  91.42 bits, and 124 bits was refused four ways. One refinement: 88–91 is a cost choice, while the 201-op limit caps
  the free bits.
- **A3a** (unaudited): holds. The PQSB README says so; QSB is silent.
- **A3b** (emergency bridge, not a soft-fork replacement): holds in substance for QSB and StarkWare ("last-resort
  measure"; a soft fork is "the better long-term answer"). It is not how Espresso frames PQSB.
- **B1, B2** (on mainnet, no soft fork): hold.
- **B3** (signs in under 20 s on a laptop): unverifiable here. The figure belongs to the nonstandard variant; this host
  measured 18.35 s mean.
- **C1** (pre-solved tranches): holds, with destination, amount and fee fixed per tranche.
- **C2** (untrusted GPUs): holds for QSB's search, by the paper's own design. It does not hold for the polyglot
  optimization or for PQSB.
- **C3** (anchor adds fees later): breaks through public relay, as measured. Whether Slipstream evaluates packages is
  unverifiable.
- **C4** (spends go via Slipstream): holds as a dependency. MARA mined both nonstandard mainnet spends.
- **C5** (fee risk over years): breaks. Pre-solved fees are fixed and cannot be bumped through relay.
- **C6** (no computation, no ECDSA trust): true for the withdrawal step. It breaks end to end when the fixed
  destination is an ECDSA wallet.
- **C7** (14 RTX 4090s per withdrawal): unverifiable. There is no GPU here and no published RTX 4090 rate.

## 9. What this audit did not do

- **No Apple M3 laptop.** The authors' 17.1 s figure was not re-measured on their hardware.
- **No GPU.** Every GPU figure is the authors' own or an estimate.
- **QSB's search was not run end to end.** One spend is about 300 core-years on this CPU (estimate). The QSB code was
  not executed. Its per-candidate loop was re-implemented and timed instead.
- **PQSB's security arguments were checked arithmetically, not proven.** The model reproduces the papers' bounds; it
  does not re-derive the security reductions. The PQSB paper says its script-level argument is not machine-checked and
  has not been independently reviewed.
- **The @Sercan0x design was analysed logically only.** No implementation was available. Implementation claims are
  marked unverifiable.
- **The GPG signatures on Bitcoin Core's SHA256SUMS were not verified.** Only the SHA-256 matches the published file.
