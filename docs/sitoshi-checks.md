# Checks for sitoshi's newer catalog entries

sitoshi's catalog had 21 entries at commit
[`6d577cd`](https://github.com/legendarymath/sitoshi/tree/6d577cd8009700a21d9f827daafdd187883554f5)
(2026-12-05 18:41:40 UTC). Fifteen of them already had checks in `auditor/compare_sitoshi.py`. This page covers the other six:
SIT-BIP-0103, -0303, -0304, -0401, -0412, -0413 and -0501. The code is in
[`auditor/sitoshi_new.py`](../auditor/sitoshi_new.py) and
[`auditor/sitoshi_regtest.py`](../auditor/sitoshi_regtest.py). The tests are in
[`tests/test_sitoshi_new.py`](../tests/test_sitoshi_new.py).

How the checks work:

- Catalog text and sitoshi draft files are read as data. No sitoshi code is imported or executed, here or in the live
  workflow. Two draft files are parsed for constants, as text:
  `sit_bip_0002_r68_static_charge.py` (the `honest` values) and `sit_bip_0413_r3_truc_bound_hashtype.py` (the four
  size constants).
- A check that tests a sentence of the catalog's free text finds it with a pattern. If a later catalog revision drops
  or rewords that sentence, the check reports "catalog no longer states …" as unverifiable. It does not guess.
- Verdicts mean the same as everywhere else in this repository. Holds: the statement agrees with a measurement or with
  arithmetic done here. Breaks: they disagree. Unverifiable: this repository has nothing that can confirm or refute it.

Rerun everything on any sitoshi commit:

```
auditor live-scorecard --repo <sitoshi clone> --out-dir /tmp/live
BITCOIN_BIN=<dir with bitcoind 32.1> python -m auditor.sitoshi_regtest --check   # the regtest cases
```

## SIT-BIP-0103: distinct Schnorr keys sharing one ML-DSA-44 key (ADOPTED)

This entry reuses ML-DSA-44, so it gets the same three checks as the `ml-dsa-44` entry, using the same rules.

| Check | Catalog | This repository | Verdict |
| --- | --- | --- | --- |
| Key and signature length | 1312 / 2420 | liboqs 0.16.0 ML-DSA-44: 1312 / 2420 | holds |
| Verify time | 0.018 ms | median 0.0165 ms on this host. Both round to 0.02 ms, the rule every verify-time row uses | holds |
| Core 32.1 standardness | soft fork | stock bitcoind 32.1 refuses a 2420-byte witness item (`bad-witness-nonstandard`) | holds |

## SIT-BIP-0303: floored reference debit (MERGED into SIT-BIP-0002)

**Floor arithmetic.** The claim is that C = ⌈5·4,000,000/(6·H)⌉ gives 3,256 / 1,446 / 6,721 WU. At 1,445 WU, Falcon
allows 2,768 checks, which is above 1.2 × 2,306 = 2,767.2. At 1,446 WU it allows 2,766.
H is read from R6.8's table: 1,024 / 2,306 / 496.
⌈20,000,000/6,144⌉ = 3,256, ⌈20,000,000/13,836⌉ = 1,446 and ⌈20,000,000/2,976⌉ = 6,721.
⌊4,000,000/1,445⌋ = 2,768 and ⌊4,000,000/1,446⌋ = 2,766. **Holds.**

**No expanded-key cache in liboqs.** liboqs 0.16.0 `src/sig/sig.h` is vendored under `sources/upstream/liboqs/0.16.0/`,
with its hash in `sources/registry.json`. It declares 11 `OQS_SIG_*` functions. Both verify functions take the public
key as raw bytes, and no function expands or caches a key. **Holds.**

**The 1.2× worst-case bound.** **Unverifiable**, for this reason:

- The stated H values are exactly ⌊4,000,000 / w⌋ for an input whose witness holds only a signature and a public key.
  With liboqs lengths, w is 3,903 / 1,734 / 8,057 WU.
- R6.8's own byte model also puts a 35-byte leaf and a 33-byte control block in every PQ spend. With them, a one-check
  full-key input weighs 3,973 / 1,804 / 8,127 WU. The ML-DSA-44 figure equals the catalog's own 3,973 WU disclosure
  weight. A block then fits 1,006 / 2,217 / 492 honest checks.
- Against that baseline the floors allow 1.221× / 1.248× / 1.209×. An honest input that packs several checks under one
  leaf raises the honest count instead.

So whether 1.2× holds depends on which honest block H stands for, and the entry does not say. This is a definition
question, not a bug, and no patch was drafted for it.

## SIT-BIP-0401: exposed-key rate limit (ADOPTED)

| Statement | This repository | Verdict |
| --- | --- | --- |
| Keys exposed only by earlier spends are invisible to a prevout classifier | From the height-965,000 reuse sample (`measurements/exposure.json`): about 34.9 million P2PKH and P2WPKH outputs, about 3,777,303 BTC, have a key revealed by an earlier spend while the output shows only a hash. That is a scaled point estimate. Summing the per-type 95% bounds gives 201,345 to 9,556,606 BTC; that sum is not a joint interval. Reused P2SH and P2WSH add about 280,336 BTC whose script, not necessarily a key, was revealed | holds |
| One exposed input per block throttles the whole non-migrated Taproot set | 54,193,784 P2TR outputs in the same snapshot, so 54,193,784 blocks. At the 600-second target that is about 1,030 years, a target-rate figure rather than a measurement | holds |
| A v1 output key is recoverable even with a NUMS internal key | `interpreter.cpp` (vendored v32.1, line 1972) verifies key-path signatures against the output key Q itself. Q = P + tG is a curve point whatever P is, so a discrete-log solver signs for Q directly | holds |
| Key and signature length 33 / 72 | 20,000 libsecp256k1 low-S signatures: the longest DER encoding plus the hash-type byte is 72 bytes (71 with low-R grinding) | holds |

## SIT-BIP-0412: witness-backed reserve ladder (UNDER_REVIEW)

**Challenge cap.** The claim is that the largest accepted challenge is bare(d)+462 WU, from 1,017 to 1,497 WU, so a
pin is capped at 375 vB:

- A P2TR key-path input weighs 4 × 41 + (1 + 1 + 65) = 231 WU with an explicit hash-type byte (230 without). Two of
  them make 462.
- Across 16 depths, (1,497 − 1,017) / 15 = 32 WU per depth, which is one 32-byte Merkle hash at 1 WU per byte.
- ⌈1,497/4⌉ = 375.

**Holds.**

**Owner bound.** 572/197 = 2.9036, which rounds to 2.904. **Holds.** The fee model that produces 572 and 197 is
sitoshi's and was not rebuilt here.

**Recovery extension.** This is a proposed consensus rule with no implementation in Core 32.1. **Unverifiable.**

## SIT-BIP-0413: position-free one-time-signature sighash (UNDER_REVIEW)

**Hash types 0x40 and 0x41 need a new leaf or key version.** **Holds.** Stock bitcoind 32.1 on regtest
(`measurements/sitoshi_regtest.json`) gave these results:

| Spend | Mempool | `generateblock` (consensus only) |
| --- | --- | --- |
| Leaf 0xc0, `<key> OP_CHECKSIG`, 65-byte signature, hash type 0x40 | refused: Invalid Schnorr signature hash type | invalid: same reason |
| Same with hash type 0x41 | refused: Invalid Schnorr signature hash type | invalid: same reason |
| Same with hash type 0x01, random signature (control) | refused: Invalid Schnorr signature | invalid: same reason |
| Same script under unknown leaf version 0xc2 | refused: Taproot version reserved for soft-fork upgrades | **mined** |

The Taproot construction (TapLeaf and TapTweak tagged hashes, control-block parity) is checked against the BIP-341
wallet test vector in the tests.

**TRUC and package constants used by R3.** **Holds**, but note the naming:

- The draft's 10,000 vB and 1,000 vB match `TRUC_MAX_VSIZE` and `TRUC_CHILD_MAX_VSIZE` in v32.1 `truc_policy.h`, now
  vendored.
- The draft's 100,000 vB is `MAX_STANDARD_TX_WEIGHT`/4.
- The draft names its 101,000 vB `DESCENDANT_SIZE_LIMIT_VB`. Core 32.1 has no descendant size limit; 101 kvB is
  `DEFAULT_CLUSTER_SIZE_LIMIT_KVB`.
- On regtest, a version-3 transaction of exactly 10,000 vB was accepted, and 10,001 vB was refused with `TRUC-violation`.

**One-time signature restoration (SQIsign).** Not built here. **Unverifiable.**

## SIT-BIP-0501: scalar-public seed recovery (UNDER_REVIEW)

**Proof size.** **Holds.**

- The catalog's 3,073,567 bytes divided by 30,000 is 102.5× ("about 100×").
- As witness bytes, the proof alone is 76.8% of a 4,000,000 WU block, so at most one recovery fits per block.
- It is 7.68× the 400,000 WU standard-transaction limit, so it is nonstandard as specified.

**Two secret compressions at r=0.** **Holds.**

- For I = HMAC-SHA512("Bitcoin seed", S), the two key-pad blocks depend only on the public key.
- The inner hash over S takes one block while |S| ≤ 111 bytes, and the outer hash takes one block.
- A reference SHA-512, cross-checked against Python's `hmac`, counts 2 for 16-, 32- and 64-byte seeds and 3 from
  112 bytes.

**Reference-record secp256k1 work per charged WU.** This check follows whichever revision the catalog states.

- R2 text (Turn 1047, blocker B3). The claim is 10 multiplications for 202 WU, against 4 for 190 WU, about 2.35×.
  Counting fixed-base multiplications from a revealed scalar: 8 non-hardened steps cost 10, and BIP-86
  m/86'/0'/0'/0/i costs 4. (10/202)/(4/190) = 2.351×, above 1.2×. **Holds** for the multiplication counts. The 202 WU
  and 190 WU record weights are sitoshi's encoding and were not rebuilt here.
- R3 text (Turn 1057, sitoshi commit `dec3d0c`). The claim is that a 119 WU miss debit, a 68 WU per-step debit and a
  742 WU primary floor are the smallest constants that keep work within 1.2× of a 2-multiplication, 178 WU input.
  This repository recomputes them from first principles without running sitoshi's Z3 file:
  - A 12-byte record input weighs 4 × 41 + 1 + 13 = 178 WU. It costs 2 multiplications on a cache hit and 4 on a miss.
  - The limit is 1.2 × 2/178 = 6/445 multiplications per WU.
  - Miss: ⌈4 · 445/6 − 178⌉ = 119.
  - Per step: binding at 8 non-hardened steps, where the record is 36 bytes, the input is 202 WU and the cost is 10
    multiplications. ⌈(10 · 445/6 − 202)/8⌉ = 68.
  - Primary: ⌈10 · 445/6⌉ = 742, with a zero-byte proof as R3 assumes.
  - One less on any constant exceeds the bound.

  **Holds.** The record layouts and the zero-byte-proof assumption are R3's.
- Later turns restate the three constants in other words and drop the baseline. The check finds each constant on its
  own, and it reads the baseline (`BASE_PMUL, BASE_WU = 2, 178`, ≤ 1.2×) from the R3 draft as text. If neither the
  catalog nor the draft states it, the row is unverifiable.
- From sitoshi `e79173ff` (Turn 1089) on, the catalog's assumption, verdict, pros and risks no longer state the R2 B3
  figures or the R3 constants (119 / 68 / 742 WU), in those words or in a rewording. The R3 draft still contains them,
  but this check only compares what the catalog states, so the row stays **unverifiable**.

## SIT-BIP-0304: Falcon evaluation-committed key (FE-1, tapleaf 0xc4, UNDER_REVIEW)

The catalog lists `pubkey_bytes` 32, `sig_bytes` 666, `verify_ms_est` 0.024 and `soft_fork` true, and says a first
disclosure is "~259 WU smaller than FD-1 ... with a CPU ratio below 1×". Turn 1085's compatibility model (4,368
transactions) is in the verdict text.

**Evaluation-commitment length.** **Holds.** The 32-byte catalog field is K_E = SHA256(0xe1 || pack14(E)), a SHA-256
digest, not the 897-byte Falcon-padded-512 public key.

**Signature width.** **Holds.** liboqs 0.16.0 Falcon-padded-512 signatures are 666 bytes (a padded width:
measurements/falcon_length.json, 64 of 64 accepted after trailing zeros were removed). FE-1 keeps that signature and
puts recovered s1 in a separate witness item.

**First-disclosure weight vs FD-1.** **Unverifiable** as a median. Rebuilt from the shared layout (41 stripped bytes,
666-byte signature, 34-byte script, 33-byte one-leaf control block):

- FD-1 with the proposal's 874-byte frame is 1,780 WU.
- FE-1's shortest legal operand (1 tag byte plus 512 coefficients at 9 bits each = 577 bytes) is 1,483 WU, 297 WU
  smaller.
- A 259 WU saving is a 1,521 WU input, which is a 615-byte operand.

The ~259 WU figure is a median over sitoshi's own operand sample. This repository did not re-encode Falcon signatures.

**CPU ratio below 1×.** **Unverifiable.** FE-1 verification is not stock Falcon verify, and this repository has no
paired timing.

**Verify time (0.024 ms).** **Unverifiable.** Same reason, and a different host.

**0xc4 is a soft fork.** **Holds.** On stock bitcoind 32.1, a spend under unknown leaf version 0xc2 (same script, no
signature) was mined by generateblock and refused only by relay policy ("Taproot version reserved for soft-fork
upgrades"). BIP-341 applies that path to every unknown leaf version, including 0xc4.

**Turn 1085 compatibility model (4,368 transactions).** **Unverifiable.** The 26 vs 0 violation counts are sitoshi's
model; this repository did not rebuild it and does not run sitoshi code.

## Existing rows reviewed against the newer catalog

No existing verdict changed. The live record at sitoshi `dec3d0c` (Turn 1057) shows the catalog's SIT-BIP-0501 summary moving from R2's blocker B3 to R3's charge constants; the reference-work check follows that text.

- `stark-sig-aggregation` is now REJECTED in the catalog. The row stays unverifiable, because a proxy proof cannot
  settle an SLH-DSA STARK statement either way. The status is now printed in the row.
- `ml-dsa-44` is ADOPTED. Its fields are unchanged, and so is its verdict.
- The fixture rows (0101, 0102, 0301, 0302, 0002-tx-key-references) now print the catalog status, for example MERGED.
