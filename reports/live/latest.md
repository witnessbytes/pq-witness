# Live sitoshi scorecard

sitoshi commit [`dec3d0ccfa52`](https://github.com/legendarymath/sitoshi/tree/dec3d0ccfa521177e994d8eb05dd373df96e2df4) (2026-12-05T18:54:51Z, Turn #1057). Recorded 2026-12-05T18:55:24Z by `.github/workflows/live-scorecard.yml`.

**27 hold, 3 break, 14 unverifiable** (44 checks over 21 of 21 catalog entries).

A check holds when the catalog statement and a measurement in this repository agree, breaks when they disagree, and is unverifiable when this repository did not measure that statement. The checks and their wording are the ones in `auditor/compare_sitoshi.py`; this page reruns them on sitoshi's latest `main`. Our measurements do not change between runs unless this repository commits new ones.

## What changed since the previous record

Why this record exists: sitoshi's tree and this repository both changed.
- sitoshi `specs/drafts/ (file names)`: changed
- sitoshi `specs/drafts/sit_bip_0002_r68_static_charge.py`: newly tracked
- sitoshi `specs/drafts/sit_bip_0413_r3_truc_bound_hashtype.py`: newly tracked
- sitoshi `specs/proposals/catalog.json`: changed
- pq-witness `auditor/compare_sitoshi.py`: newly tracked
- pq-witness `auditor/proxy_label.py`: newly tracked
- pq-witness `auditor/sitoshi_new.py`: newly tracked
- pq-witness `measurements/ecdsa_der_lengths.json`: newly tracked
- pq-witness `measurements/sitoshi_regtest.json`: newly tracked
- pq-witness `sources/upstream/bitcoin-core/v32.1/policy.h`: newly tracked
- pq-witness `sources/upstream/bitcoin-core/v32.1/truc_policy.h`: newly tracked
- pq-witness `sources/upstream/liboqs/0.16.0/sig.h`: newly tracked

- `sit-bip-0002-tx-key-references | fixture result named in the catalog`: still unverifiable, text changed
  - catalog before: Merged into sit-bip-0002-committed-key-pq-tapleaf as SIT-BIP-0002 §6 / R6.8 so that one canonical entry carries the rule. Turn 58 framing: an ML-DSA-44 reference input weighs 2,658 WU and is charged 3,256 WU. Turn 62 confirmed that Turn 50's 2,589 WU figure already includes the 164 WU stripped input, and Turn 67 verified zero charge drift.
  - catalog after: Catalog status MERGED. Merged into sit-bip-0002-committed-key-pq-tapleaf as SIT-BIP-0002 §6 / R6.8 so that one canonical entry carries the rule. Turn 58 framing: an ML-DSA-44 reference input weighs 2,658 WU and is charged 3,256 WU. Turn 62 confirmed that Turn 50's 2,589 WU figure already includes the 164 WU stripped input, and Turn 67 verified zero charge drift.
- `sit-bip-0101-salted-mldsa-sweep | fixture result named in the catalog`: still unverifiable, text changed
  - catalog before: Merged into sit-bip-0102-tree-opened-mldsa-sweep as R2's all-singleton case. Turn 363 built both drafts' unmodified fixtures over the same outpoints and outputs for n = 1, 2, 8 and 32 inputs. Stripped bytes, witness bytes and weight were identical, and 0102's validator accepted 0101's HMAC(scan_key, index) salts as 32-byte openings.
  - catalog after: Catalog status MERGED. Merged into sit-bip-0102-tree-opened-mldsa-sweep as R2's all-singleton case. Turn 363 built both drafts' unmodified fixtures over the same outpoints and outputs for n = 1, 2, 8 and 32 inputs. Stripped bytes, witness bytes and weight were identical, and 0102's validator accepted 0101's HMAC(scan_key, index) salts as 32-byte openings.
- `sit-bip-0102-tree-opened-mldsa-sweep | fixture result named in the catalog`: still unverifiable, text changed
  - catalog before: Retain v0.6 RB7-J. Turn 804 restored all six exact signed children from the 927-byte external journal. Turn 811 models retirement of the old copy after a durable handoff with generation comparison, ordered storage and a restart selector. That result supports a checked backup handoff within those assumptions. A general confirmation-depth deletion rule remains unestablished.
  - catalog after: Catalog status ADOPTED. Retain v0.6 RB7-J. Turn 804 restored all six exact signed children from the 927-byte external journal. Turn 811 models retirement of the old copy after a durable handoff with generation comparison, ordered storage and a restart selector. That result supports a checked backup handoff within those assumptions. A general confirmation-depth deletion rule remains unestablished.
- `sit-bip-0301-first-use-ml-dsa-key | fixture result named in the catalog`: still unverifiable, text changed
  - catalog before: First-use ML-DSA disclosure remains merged into SIT-BIP-0002 §6. Use Turn 58 for the R6.8 three-item reference. It weighs 2,658 WU, incurs a 3,256 WU charge and saves 1,315 relay bytes and 717 charged WU versus disclosure. The earlier 1,314-byte figure belongs to the Turn 41 framing.
  - catalog after: Catalog status MERGED. First-use ML-DSA disclosure remains merged into SIT-BIP-0002 §6. Use Turn 58 for the R6.8 three-item reference. It weighs 2,658 WU, incurs a 3,256 WU charge and saves 1,315 relay bytes and 717 charged WU versus disclosure. The earlier 1,314-byte figure belongs to the Turn 41 framing.
- `sit-bip-0302-pq-block-work-meter | fixture result named in the catalog`: still unverifiable, text changed
  - catalog before: Merged into SIT-BIP-0002 R6.5. The 4,000,000-unit normalization and Turn 33's timing harness carry over (measured 1.049x ML-only and 1.11x Falcon-only). The separate second block resource is dropped in favor of a single charged weight, keeping miner selection one-dimensional with no extra block-level counter.
  - catalog after: Catalog status MERGED. Merged into SIT-BIP-0002 R6.5. The 4,000,000-unit normalization and Turn 33's timing harness carry over (measured 1.049x ML-only and 1.11x Falcon-only). The separate second block resource is dropped in favor of a single charged weight, keeping miner selection one-dimensional with no extra block-level counter.
- `stark-sig-aggregation | proof size and verify time`: still unverifiable, text changed
  - catalog before: catalog sig_bytes 45000, verify_ms_est 8.5. The catalog verdict text itself labels the 45,000-byte case a scenario and says a verdict needs an actual proof over ordered input authorizations, a verifying implementation, soundness parameters, and prover-resource measurements. That caution is correct.
  - catalog after: Catalog status REJECTED. catalog sig_bytes 45000, verify_ms_est 8.5. The catalog verdict text itself labels the 45,000-byte case a scenario and says a verdict needs an actual proof over ordered input authorizations, a verifying implementation, soundness parameters, and prover-resource measurements. That caution is correct.
- check added: `sit-bip-0103-distinct-schnorr-shared-mldsa | Core 32.1 standardness`
- check added: `sit-bip-0103-distinct-schnorr-shared-mldsa | public key and signature length`
- check added: `sit-bip-0103-distinct-schnorr-shared-mldsa | verify time`
- check added: `sit-bip-0303-floored-reference-debit | 1.2x worst-case bound`
- check added: `sit-bip-0303-floored-reference-debit | check-charge floor arithmetic`
- check added: `sit-bip-0303-floored-reference-debit | no expanded-key API in liboqs`
- check added: `sit-bip-0401-exposed-key-rate-limit | NUMS internal keys are exposed`
- check added: `sit-bip-0401-exposed-key-rate-limit | Taproot throttle`
- check added: `sit-bip-0401-exposed-key-rate-limit | keys exposed by earlier spends`
- check added: `sit-bip-0401-exposed-key-rate-limit | secp256k1 key and signature length`
- check added: `sit-bip-0412-witness-backed-reserve-ladder | challenge weight cap arithmetic`
- check added: `sit-bip-0412-witness-backed-reserve-ladder | owner bound ratio`
- check added: `sit-bip-0412-witness-backed-reserve-ladder | witness-indexed recovery extension`
- check added: `sit-bip-0413-position-free-ots-sighash | TRUC and package limits used by R3`
- check added: `sit-bip-0413-position-free-ots-sighash | hash types 0x40/0x41 need a new leaf or key version`
- check added: `sit-bip-0413-position-free-ots-sighash | one-time signature restoration`
- check added: `sit-bip-0501-scalar-public-seed-recovery | proof size against the 30 KB target`
- check added: `sit-bip-0501-scalar-public-seed-recovery | reference-record work ratio (blocker B3)`
- check added: `sit-bip-0501-scalar-public-seed-recovery | secret SHA-512 compressions at r=0`

## Checks

| Proposal | Check | Verdict |
| --- | --- | --- |
| `sit-bip-0002-committed-key-pq-tapleaf` | 50-unit repeat count | holds |
| `sit-bip-0002-committed-key-pq-tapleaf` | block verify time | unverifiable |
| `fn-dsa-512` | trailing-zero encodings | holds |
| `fn-dsa-512` | chain split | holds |
| `slh-dsa-128s` | public key and signature length | holds |
| `slh-dsa-128s` | verify time | breaks |
| `slh-dsa-128s` | Core 32.1 standardness | holds |
| `ml-dsa-44` | public key and signature length | holds |
| `ml-dsa-44` | verify time | breaks |
| `ml-dsa-44` | Core 32.1 standardness | holds |
| `fn-dsa-512` | public key and signature length | holds |
| `fn-dsa-512` | verify time | breaks |
| `fn-dsa-512` | Core 32.1 standardness | holds |
| `stark-sig-aggregation` | proof size and verify time | unverifiable |
| `xmss-stateful-hash` | key and signature length | unverifiable |
| `bip-360-p2qrh` | already-exposed outputs | holds |
| `bip-360-p2qrh` | P2MR spend on Core 32.1 | unverifiable |
| `commit-reveal-migration` | T_q in the migration race | holds |
| `hybrid-ecdsa-pqc` | combined sizes | unverifiable |
| `sit-bip-0301-first-use-ml-dsa-key` | fixture result named in the catalog | unverifiable |
| `sit-bip-0101-salted-mldsa-sweep` | fixture result named in the catalog | unverifiable |
| `sit-bip-0102-tree-opened-mldsa-sweep` | fixture result named in the catalog | unverifiable |
| `sit-bip-0002-tx-key-references` | fixture result named in the catalog | unverifiable |
| `sit-bip-0302-pq-block-work-meter` | fixture result named in the catalog | unverifiable |
| `sit-bip-0002-typed-pq-operands` | fixed Falcon width | holds |
| `sit-bip-0103-distinct-schnorr-shared-mldsa` | public key and signature length | holds |
| `sit-bip-0103-distinct-schnorr-shared-mldsa` | verify time | holds |
| `sit-bip-0103-distinct-schnorr-shared-mldsa` | Core 32.1 standardness | holds |
| `sit-bip-0303-floored-reference-debit` | check-charge floor arithmetic | holds |
| `sit-bip-0303-floored-reference-debit` | 1.2x worst-case bound | unverifiable |
| `sit-bip-0303-floored-reference-debit` | no expanded-key API in liboqs | holds |
| `sit-bip-0401-exposed-key-rate-limit` | keys exposed by earlier spends | holds |
| `sit-bip-0401-exposed-key-rate-limit` | Taproot throttle | holds |
| `sit-bip-0401-exposed-key-rate-limit` | NUMS internal keys are exposed | holds |
| `sit-bip-0401-exposed-key-rate-limit` | secp256k1 key and signature length | holds |
| `sit-bip-0412-witness-backed-reserve-ladder` | challenge weight cap arithmetic | holds |
| `sit-bip-0412-witness-backed-reserve-ladder` | owner bound ratio | holds |
| `sit-bip-0412-witness-backed-reserve-ladder` | witness-indexed recovery extension | unverifiable |
| `sit-bip-0413-position-free-ots-sighash` | hash types 0x40/0x41 need a new leaf or key version | holds |
| `sit-bip-0413-position-free-ots-sighash` | TRUC and package limits used by R3 | holds |
| `sit-bip-0413-position-free-ots-sighash` | one-time signature restoration | unverifiable |
| `sit-bip-0501-scalar-public-seed-recovery` | proof size against the 30 KB target | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | secret SHA-512 compressions at r=0 | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | reference-record work ratio (blocker B3) | unverifiable |

## Catalog entries without a check here

These entries are in sitoshi's catalog but no check in this repository reads them yet. They are not counted as hold, break or unverifiable.

None.

## Details

### `sit-bip-0002-committed-key-pq-tapleaf` — 50-unit repeat count

Catalog: A PQ check priced at 50 units lets one SLH-DSA-128s key and signature be verified about 166 times per input.

This repository: Same budget rule, measured lengths 32 and 7856: 166 repeats. Length pricing (32+7856 units) allows 1.

Verdict: holds.

### `sit-bip-0002-committed-key-pq-tapleaf` — block verify time

Catalog: Projected single-thread block time about 35 s versus about 0.22 s, from other-host timings multiplied by the check count.

This repository: This host timed OQS_SIG_verify in a loop. Schnorr-priced block: 78684 verifies, 31498.5 ms. Length-priced block: 494 verifies, 207.3 ms. Measured ratio 151.92. The 35 s and 0.22 s figures were not reproduced on this host.

Verdict: unverifiable.

### `fn-dsa-512` — trailing-zero encodings

Catalog: liboqs accepted 64 of 64 Falcon-padded-512 signatures after trailing zero bytes were removed.

This repository: liboqs 0.16.0: 64 of 64 fully stripped signatures accepted; partial strips accepted 0 of 605. liboqs 0.18.0-dev (c6afe364978323eedd045038c94035ecb00cec38): 64 of 64 fully stripped signatures accepted; partial strips accepted 0.

Verdict: holds.

### `fn-dsa-512` — chain split

Catalog: A strict length check and a liboqs verifier can disagree on the same block, which is a chain-split risk.

This repository: liboqs accepted every full-width Falcon-padded-512 signature and every copy with all trailing zero bytes removed. Partial strips, a one-byte truncation, an appended zero, and a changed message were rejected. Two callers of this same verify function agree on those bytes. A consensus rule that requires the registered length before calling verify rejects the shorter encoding, so the two rules disagree. This run did not execute a second Falcon implementation, so it did not observe a chain split.

Verdict: holds.

### `slh-dsa-128s` — public key and signature length

Catalog: catalog pubkey_bytes 32, sig_bytes 7856

This repository: liboqs 0.16.0 SLH_DSA_PURE_SHA2_128S: public key 32 bytes, signature bytes [7856]

Verdict: holds.

### `slh-dsa-128s` — verify time

Catalog: catalog verify_ms_est 1.15

This repository: liboqs 0.16.0 median verify 0.4110 ms on this host (CLOCK_MONOTONIC, CPU 0)

Verdict: breaks.

### `slh-dsa-128s` — Core 32.1 standardness

Catalog: catalog soft_fork true: the spend is not claimed to be valid under current rules

This repository: bitcoind Bitcoin Core daemon version v32.1.0 bitcoind: acceptnonstdtxn=0 rejected a length-matched witness, reason bad-witness-nonstandard

Verdict: holds.

### `ml-dsa-44` — public key and signature length

Catalog: catalog pubkey_bytes 1312, sig_bytes 2420

This repository: liboqs 0.16.0 ML-DSA-44: public key 1312 bytes, signature bytes [2420]

Verdict: holds.

### `ml-dsa-44` — verify time

Catalog: catalog verify_ms_est 0.14

This repository: liboqs 0.16.0 median verify 0.0165 ms on this host (CLOCK_MONOTONIC, CPU 0)

Verdict: breaks.

### `ml-dsa-44` — Core 32.1 standardness

Catalog: catalog soft_fork true: the spend is not claimed to be valid under current rules

This repository: bitcoind Bitcoin Core daemon version v32.1.0 bitcoind: acceptnonstdtxn=0 rejected a length-matched witness, reason bad-witness-nonstandard

Verdict: holds.

### `fn-dsa-512` — public key and signature length

Catalog: catalog pubkey_bytes 897, sig_bytes 666 under the name FN-DSA-512 (Falcon-512)

This repository: Falcon-padded-512 signatures [666], public key 897. Falcon-512 signatures in the same file [651, 652, 653, 654, 655, 656, 657, 658].

Verdict: holds.

### `fn-dsa-512` — verify time

Catalog: catalog verify_ms_est 0.08

This repository: liboqs 0.16.0 median verify 0.0354 ms on this host (CLOCK_MONOTONIC, CPU 0)

Verdict: breaks.

### `fn-dsa-512` — Core 32.1 standardness

Catalog: catalog soft_fork true: the spend is not claimed to be valid under current rules

This repository: bitcoind Bitcoin Core daemon version v32.1.0 bitcoind: acceptnonstdtxn=0 rejected a length-matched witness, reason bad-witness-nonstandard

Verdict: holds.

### `stark-sig-aggregation` — proof size and verify time

Catalog: Catalog status REJECTED. catalog sig_bytes 45000, verify_ms_est 8.5. The catalog verdict text itself labels the 45,000-byte case a scenario and says a verdict needs an actual proof over ordered input authorizations, a verifying implementation, soundness parameters, and prover-resource measurements. That caution is correct.

This repository: PROXY: this is a Lamport+ hash-based proxy, NOT an SLH-DSA STARK. Numbers derived from it are proxy estimates, not SLH-DSA measurements. measurements/stark.json status proxy_measured: Lamport+ proxy proof 59529 bytes, verify median 0.7 ms, 16 signatures (proxy estimates, not SLH-DSA measurements). measurements/slh_stark.json status measured: proof (bincode receipt) 2681836 bytes, prove 993.9 s (1 run), verify median 168.6 ms over 7 runs, 5242880 zkVM cycles in 10 segments. That is a separate result for one signature in a general-purpose zkVM. It is not a proof over ordered input authorizations or an aggregation of 1,000+ signatures. A proxy figure cannot confirm or refute a statement about an SLH-DSA STARK, so this row is unverifiable here.

Verdict: unverifiable.

### `xmss-stateful-hash` — key and signature length

Catalog: catalog pubkey_bytes 64, sig_bytes 2500. The verdict text also says a Turn 6 LMS fixture measured 56-byte keys and 1,292-byte signatures.

This repository: This repository has no LMS or XMSS measurement.

Verdict: unverifiable.

### `bip-360-p2qrh` — already-exposed outputs

Catalog: The proposal does not by itself resolve already-exposed P2PK outputs or reused P2PKH outputs.

This repository: Snapshot height 965000: P2PK 44623 outputs, 1715719.11582611 BTC. P2TR 54193784 outputs, 220397.60876333 BTC, every output key. Reused P2PKH is a sample in reuse_sample, not part of that census.

Verdict: holds.

### `bip-360-p2qrh` — P2MR spend on Core 32.1

Catalog: Pay-to-Merkle-Root removes the Taproot key path.

This repository: Core 32.1 regtest in this tree did not execute a P2MR spend. The recorded probes reject oversized witness items under current tapscript limits.

Verdict: unverifiable.

### `commit-reveal-migration` — T_q in the migration race

Catalog: The catalog says the protocol needs a proof of commit depth against quantum recovery time and reorg depth.

This repository: Pinned migration_race_z3.py names T_q. A solver add that contains T_q: False. This repository's Z3 verdicts: boundary_tq_599 attack, boundary_tq_600 no_attack.

Verdict: holds.

### `hybrid-ecdsa-pqc` — combined sizes

Catalog: catalog pubkey_bytes 929, sig_bytes 730, verify_ms_est 0.13

This repository: No hybrid Schnorr-plus-PQ signature was timed. 897+32=929 and 666+64=730 match the catalog fields as addition of the catalog's Falcon-padded width and a 32/64 Schnorr pair. That addition is not a measurement.

Verdict: unverifiable.

### `sit-bip-0301-first-use-ml-dsa-key` — fixture result named in the catalog

Catalog: Catalog status MERGED. First-use ML-DSA disclosure remains merged into SIT-BIP-0002 §6. Use Turn 58 for the R6.8 three-item reference. It weighs 2,658 WU, incurs a 3,256 WU charge and saves 1,315 relay bytes and 717 charged WU versus disclosure. The earlier 1,314-byte figure belongs to the Turn 41 framing.

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0101-salted-mldsa-sweep` — fixture result named in the catalog

Catalog: Catalog status MERGED. Merged into sit-bip-0102-tree-opened-mldsa-sweep as R2's all-singleton case. Turn 363 built both drafts' unmodified fixtures over the same outpoints and outputs for n = 1, 2, 8 and 32 inputs. Stripped bytes, witness bytes and weight were identical, and 0102's validator accepted 0101's HMAC(scan_key, index) salts as 32-byte openings.

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0102-tree-opened-mldsa-sweep` — fixture result named in the catalog

Catalog: Catalog status ADOPTED. Retain v0.6 RB7-J. Turn 804 restored all six exact signed children from the 927-byte external journal. Turn 811 models retirement of the old copy after a durable handoff with generation comparison, ordered storage and a restart selector. That result supports a checked backup handoff within those assumptions. A general confirmation-depth deletion rule remains unestablished.

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0002-tx-key-references` — fixture result named in the catalog

Catalog: Catalog status MERGED. Merged into sit-bip-0002-committed-key-pq-tapleaf as SIT-BIP-0002 §6 / R6.8 so that one canonical entry carries the rule. Turn 58 framing: an ML-DSA-44 reference input weighs 2,658 WU and is charged 3,256 WU. Turn 62 confirmed that Turn 50's 2,589 WU figure already includes the 164 WU stripped input, and Turn 67 verified zero charge drift.

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0302-pq-block-work-meter` — fixture result named in the catalog

Catalog: Catalog status MERGED. Merged into SIT-BIP-0002 R6.5. The 4,000,000-unit normalization and Turn 33's timing harness carry over (measured 1.049x ML-only and 1.11x Falcon-only). The separate second block resource is dropped in favor of a single charged weight, keeping miner selection one-dimensional with no extra block-level counter.

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0002-typed-pq-operands` — fixed Falcon width

Catalog: Fixed-length typing needs a fixed width such as Falcon-padded at 666 bytes, not a variable-length Falcon encoding.

This repository: liboqs accepted every full-width Falcon-padded-512 signature and every copy with all trailing zero bytes removed. Partial strips, a one-byte truncation, an appended zero, and a changed message were rejected. Two callers of this same verify function agree on those bytes. A consensus rule that requires the registered length before calling verify rejects the shorter encoding, so the two rules disagree. This run did not execute a second Falcon implementation, so it did not observe a chain split.

Verdict: holds.

### `sit-bip-0103-distinct-schnorr-shared-mldsa` — public key and signature length

Catalog: catalog pubkey_bytes 1312, sig_bytes 2420

This repository: liboqs 0.16.0 ML-DSA-44: public key 1312 bytes, signature bytes [2420]

Verdict: holds.

### `sit-bip-0103-distinct-schnorr-shared-mldsa` — verify time

Catalog: catalog verify_ms_est 0.018

This repository: liboqs 0.16.0 median verify 0.0165 ms on this host (CLOCK_MONOTONIC, CPU 0)

Verdict: holds.

### `sit-bip-0103-distinct-schnorr-shared-mldsa` — Core 32.1 standardness

Catalog: catalog soft_fork true: the spend is not claimed to be valid under current rules

This repository: bitcoind Bitcoin Core daemon version v32.1.0 bitcoind: acceptnonstdtxn=0 rejected a length-matched witness, reason bad-witness-nonstandard

Verdict: holds.

### `sit-bip-0303-floored-reference-debit` — check-charge floor arithmetic

Catalog: C = ⌈5·4,000,000/(6·H)⌉ gives 3,256 / 1,446 / 6,721 WU

This repository: With H = 1,024 / 2,306 / 496 (ML-DSA-44 / Falcon-padded-512 / SLH-DSA-128s, as in R6.8): ceil(20,000,000/(6*H)) = 3,256 / 1,446 / 6,721 WU. At 1,445 WU a block fits floor(4,000,000/1,445) = 2,768 checks; 1.2 x 2,306 = 2,767.2; at 1,446 WU it fits 2,766.

Verdict: holds.

### `sit-bip-0303-floored-reference-debit` — 1.2x worst-case bound

Catalog: Per-check verification cost is independent of whether the key was carried by the same input, because liboqs exposes no expanded-key cache. A worst-case block may force at most 1.2x honest validation work.

This repository: With this repository's liboqs 0.16.0 lengths, an input whose witness is only [signature, public key] weighs 3,903 / 1,734 / 8,057 WU, so a block fits 1,024 / 2,306 / 496 such checks — exactly the stated H. R6.8's own byte model also puts a 35-byte leaf and a 33-byte control block in every PQ spend. With them a one-check full-key input weighs 3,973 / 1,804 / 8,127 WU (the ML-DSA-44 figure matches the catalog's 3,973 WU disclosure weight) and a block fits 1,006 / 2,217 / 492. Against that baseline the floors allow 1.221 / 1.248 / 1.209 x. An honest input that packs several checks under one leaf raises the honest count instead. The 1.2x bound holds or not depending on which honest block H stands for; the entry does not say, so this repository does not give it a verdict.

Verdict: unverifiable.

### `sit-bip-0303-floored-reference-debit` — no expanded-key API in liboqs

Catalog: liboqs exposes no expanded-key cache

This repository: liboqs 0.16.0 src/sig/sig.h (vendored, hash in sources/registry.json) declares 11 OQS_SIG_* functions. Verification is OQS_SIG_verify, OQS_SIG_verify_with_ctx_str; each takes the public key as raw bytes. None of the declared functions expands or caches a key (none found).

Verdict: holds.

### `sit-bip-0401-exposed-key-rate-limit` — keys exposed by earlier spends

Catalog: Keys exposed only by earlier spends (reused P2PKH/P2WPKH/P2SH/P2WSH, revealed P2TR leaves) are invisible to a prevout classifier.

This repository: Height 965,000 UTXO snapshot, random sample of 118 P2PKH and 115 P2WPKH outputs checked for an earlier spend from the same address: about 34.9 million outputs and 3,777,303 BTC (sum of per-type bounds 201,345 to 9,556,606 BTC, not a joint interval) have a public key revealed by an earlier spend while the output itself shows only a hash. Reused P2SH and P2WSH add about 280,336 BTC whose script, not necessarily a key, was revealed. A classifier that reads only the prevout sees none of these.

Verdict: holds.

### `sit-bip-0401-exposed-key-rate-limit` — Taproot throttle

Catalog: One exposed input per block throttles the entire non-migrated Taproot set after activation.

This repository: The same snapshot holds 54,193,784 P2TR outputs (220397.60876333 BTC), every one with a curve point as its output key. At one exposed input per block that is 54,193,784 blocks, 1,030 years at the 600-second target. Outputs created after the snapshot add to it.

Verdict: holds.

### `sit-bip-0401-exposed-key-rate-limit` — NUMS internal keys are exposed

Catalog: A quantum adversary can spend any output whose secp256k1 key is ... recoverable from a v1 output key, including NUMS internal keys.

This repository: BIP-341 key-path spending verifies a Schnorr signature against the 32-byte output key Q itself (vendored v32.1 interpreter.cpp line 1972: the key-path branch calls CheckSchnorrSignature with the witness program). Q = P + tG is a curve point whether or not P is NUMS, so whoever can compute discrete logarithms can sign for Q directly; the NUMS property of P only removes the honest key path.

Verdict: holds.

### `sit-bip-0401-exposed-key-rate-limit` — secp256k1 key and signature length

Catalog: catalog pubkey_bytes 33, sig_bytes 72

This repository: measurements/ecdsa_der_lengths.json: 20,000 low-S libsecp256k1 signatures, longest DER encoding plus hash-type byte 72 bytes (71 for a wallet that grinds low R); a compressed public key is 33 bytes.

Verdict: holds.

### `sit-bip-0412-witness-backed-reserve-ladder` — challenge weight cap arithmetic

Catalog: bare(d)+462 WU (1,017 to 1,497 WU), so a pin is capped at 375 vB

This repository: A P2TR key-path input weighs 4 x 41 + (1 + 1 + 65) = 231 WU with an explicit hash-type byte (230 WU without), so two such inputs are 462 WU. The stated range spans 16 depths: (1,497 - 1,017) / 15 = 32 WU per depth, one 32-byte Merkle-branch hash in the witness at 1 WU per byte. ceil(1,497 / 4) = 375 vB.

Verdict: holds.

### `sit-bip-0412-witness-backed-reserve-ladder` — owner bound ratio

Catalog: worst owner bound was 572/197 = 2.904

This repository: 572/197 = 2.9036, which rounds to 2.904. The fee model that produces 572 and 197 is sitoshi's and was not rebuilt here.

Verdict: holds.

### `sit-bip-0412-witness-backed-reserve-ladder` — witness-indexed recovery extension

Catalog: Base-chain validation authenticates a confirmed native P2WSH sponsor input. A domain-separated SHA-256 commitment binds an ordered list of existing CR-R4 digests to a typed output marker. The hypothetical recovery extension requires the confirming witness, indexes each digest at the same active-chai

This repository: The recovery extension (indexing each digest at the confirming height and removing it on disconnect) is a proposed consensus rule with no implementation in Bitcoin Core 32.1, so there is nothing here to run against it.

Verdict: unverifiable.

### `sit-bip-0413-position-free-ots-sighash` — hash types 0x40/0x41 need a new leaf or key version

Catalog: catalog soft_fork true; the draft makes 0x40/0x41 valid only inside a SIT-BIP-0002 PQ tapleaf

This repository: /Satoshi:32.1.0/ regtest: in a BIP-342 leaf (0xc0), `<key> OP_CHECKSIG` with hash type 0x40 or 0x41 fails block validation with 'Invalid Schnorr signature hash type' (the 0x01 control fails with 'Invalid Schnorr signature', a different rule). The same script under leaf version 0xc2 was mined by generateblock and refused only by relay policy ('Taproot version reserved for soft-fork upgrades'). So 0x40/0x41 cannot be added to today's tapscript without a hard fork; inside a new leaf or key version, as the draft scopes them, they are a soft fork.

Verdict: holds.

### `sit-bip-0413-position-free-ots-sighash` — TRUC and package limits used by R3

Catalog: R3 constants: TRUC 10,000 vB parent and 1,000 vB child (11,000 vB), 100,000 vB standard transaction, 101,000 vB package

This repository: Core v32.1 truc_policy.h: TRUC_MAX_VSIZE 10,000, TRUC_CHILD_MAX_VSIZE 1,000; policy.h: MAX_STANDARD_TX_WEIGHT/4 = 100,000 vB. The draft's 101,000 vB matches DEFAULT_CLUSTER_SIZE_LIMIT_KVB = 101 (v32.1 has no descendant size limit; 101 kvB is the cluster limit). Draft values: {'MAX_STANDARD_TX_VSIZE': 100000, 'DESCENDANT_SIZE_LIMIT_VB': 101000, 'TRUC_MAX_VSIZE': 10000, 'TRUC_CHILD_MAX_VSIZE': 1000}. Regtest: a version-3 transaction of 10,000 vB was accepted; 10,001 vB was refused (TRUC-violation).

Verdict: holds.

### `sit-bip-0413-position-free-ots-sighash` — one-time signature restoration

Catalog: Turn 1034 restored all eight SQIsign authorizations on one Linux host from indexed 32-byte wallet seeds. All four wrong-seed and four wrong-index controls stopped. This closes same-build restoration for the tested descriptors. Cross-version restoration remains open. Turn 1031 also recorded four stra

This repository: This repository did not build or run SQIsign or a one-time hash signature, so the restoration results are not reproduced here.

Verdict: unverifiable.

### `sit-bip-0501-scalar-public-seed-recovery` — proof size against the 30 KB target

Catalog: about 100× over the 30 KB target; catalog sig_bytes 3,073,567

This repository: catalog sig_bytes 3,073,567: 3,073,567 / 30,000 = 102.5x (100.1x against 30 KiB). As witness bytes at 1 WU each the proof alone is 76.8% of a 4,000,000 WU block, so at most one such recovery fits per block, and 7.68x the 400,000 WU standard transaction limit, so it would need a policy change or direct submission to a miner.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — secret SHA-512 compressions at r=0

Catalog: reduces to the minimum of 2 secret compressions at r=0

This repository: BIP-32 master key I = HMAC-SHA512('Bitcoin seed', S). The two key-pad blocks depend only on the public key and can be precomputed; what depends on S is the inner hash over S (one 128-byte block while |S| <= 111) and the outer hash over the 64-byte inner digest (one block). Counted with a reference SHA-512 run and cross-checked against Python's hmac: 16, 32 and 64-byte seeds (the BIP-32 range) need 2, 2 and 2; 111 bytes 2; 112 bytes 3.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — reference-record work ratio (blocker B3)

Catalog: catalog no longer states the depth-8 reference cost

This repository: nothing to compare in this catalog revision

Verdict: unverifiable.

## Files

- `series.json`: one record per change, with counts, the sitoshi SHA and input digests.
- `history/`: what changed at each record.
- `status.json`: whether the last run could read the catalog.
