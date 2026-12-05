# Sitoshi catalog against this repository's measurements

Pinned commit `d61d1df22dcef117698560ae2cfe000a470995b3` of https://github.com/legendarymath/sitoshi. Tree read: `d61d1df22dcef117698560ae2cfe000a470995b3`.

Checks: 12 hold, 3 break, 10 unverifiable.

Proxy notice: PROXY: this is a Lamport+ hash-based proxy, NOT an SLH-DSA STARK. Numbers derived from it are proxy estimates, not SLH-DSA measurements. A proxy figure is never counted as a measured result in this scorecard; a check that would rest on one is marked unverifiable.

A check holds when the catalog statement and a measurement in this repository agree. It breaks when they disagree. It is unverifiable when this repository did not measure that statement. Projections made on another host are unverifiable here even when a local measurement of the same kind exists.

## Baselines

site/data/debates.json describes a host with Bitcoin Core v28.0.0 and liboqs 0.18 with timings taken on an AMD EPYC machine. liboqs main checked out for the Falcon rerun identifies itself as 0.18.0-dev. There is no 0.18.0 tag in the public liboqs repository; the newest release tag found was 0.16.0.

Their block-weight file says: Hardware-calibrated with live liboqs 0.18 timings (2026-12-05T00:06:17Z) measured on dedicated x86_64 AMD EPYC compute node.

Bitcoin Core 32.1.0 regtest and liboqs 0.16.0. VALIDATION_WEIGHT_PER_SIGOP_PASSED, VALIDATION_WEIGHT_OFFSET, and MAX_SCRIPT_ELEMENT_SIZE are 50, 50, and 520 in both the v28.0 script.h fetched for this note and the vendored v32.1 header. ConnectBlock in both trees sets fCacheResults from fJustCheck and does not store script results while a block is being connected.

The budget arithmetic does not change between those Core versions. Verify times do change with the host and the liboqs build. Figures below use this host and liboqs 0.16.0. They are not adjusted to the EPYC or 0.18 numbers.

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

Catalog: catalog sig_bytes 45000, verify_ms_est 8.5. The catalog verdict text itself labels the 45,000-byte case a scenario and says a verdict needs an actual proof over ordered input authorizations, a verifying implementation, soundness parameters, and prover-resource measurements. That caution is correct.

This repository: PROXY: this is a Lamport+ hash-based proxy, NOT an SLH-DSA STARK. Numbers derived from it are proxy estimates, not SLH-DSA measurements. measurements/stark.json status proxy_measured: Lamport+ proxy proof 59529 bytes, verify median 0.7 ms, 16 signatures (proxy estimates, not SLH-DSA measurements). measurements/slh_stark.json status not_measured: No SLH-DSA verification was executed inside a STARK, so there is no proof size or prove/verify time for N = 1, 16, or 64. The Winterfell tree already built here (v0.13.1, commit 2f78ee9bf667a561bdfcdfa68668d0f9b18b8315) has no SHA-256 AIR. crypto/src/hash/sha/mod.rs is SHA3-256 used as the Merkle/FRI hasher, not a circuit that checks a FIPS 205 signature. The measured Lamport+ row in measurements/stark.json is a different statement and is not relabeled. A risc0/sp1/stwo guest that runs the 7856-byte verification was not built on this 4-core host. A proxy figure cannot confirm or refute a statement about an SLH-DSA STARK, so this row is unverifiable here.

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

Catalog: First-use ML-DSA disclosure remains merged into SIT-BIP-0002 §6. Use Turn 58 for the R6.8 three-item reference. It weighs 2,658 WU, incurs a 3,256 WU charge and saves 1,315 relay bytes and 717 charged WU versus disclosure. The earlier 1,314-byte figure belongs to the Turn 41 framing.

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0101-salted-mldsa-sweep` — fixture result named in the catalog

Catalog: Retain independent salts as the shared-authority baseline. Turn 12 measured a 114,822 WU saving at 32 inputs. The new comparison holds deposits and authority fixed to isolate witness encoding. Sharing a singleton wire format would still leave the two schemes with different backup requirements.

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0102-tree-opened-mldsa-sweep` — fixture result named in the catalog

Catalog: Turn 85 explicitly closed the Red-Team layout blocker after Turn 79 rejected the 128-opening rewrite and found one accepted layout for each of 65,536 modeled input sets. Turn 84 bounded the opening payload for 256 occupied leaves in its 512-leaf tree at 34 to 8,448 bytes. Integration of the Turn 56 wallet encoder with the canonical validator remains open.

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0002-tx-key-references` — fixture result named in the catalog

Catalog: Merged into sit-bip-0002-committed-key-pq-tapleaf as SIT-BIP-0002 §6 / R6.8 so that one canonical entry carries the rule. Turn 58 framing: an ML-DSA-44 reference input weighs 2,658 WU and is charged 3,256 WU. Turn 62 confirmed that Turn 50's 2,589 WU figure already includes the 164 WU stripped input. Turn 67 found a 0 WU charge difference between shallow-fir

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0302-pq-block-work-meter` — fixture result named in the catalog

Catalog: Merged into SIT-BIP-0002 R6.5. The 4,000,000-unit normalization and Turn 33's timing harness carry over (measured 1.049x ML-only and 1.11x Falcon-only). The separate second block resource is dropped in favor of a single charged weight, which keeps miner selection one-dimensional and adds no block-level counter. The Benchmarker should re-time at R6.5's maximu

This repository: This repository did not replay that fixture. Core 32.1 still rejects a 2420-byte witness item under current tapscript limits; see the ML-DSA-44 regtest row.

Verdict: unverifiable.

### `sit-bip-0002-typed-pq-operands` — fixed Falcon width

Catalog: Fixed-length typing needs a fixed width such as Falcon-padded at 666 bytes, not a variable-length Falcon encoding.

This repository: liboqs accepted every full-width Falcon-padded-512 signature and every copy with all trailing zero bytes removed. Partial strips, a one-byte truncation, an appended zero, and a changed message were rejected. Two callers of this same verify function agree on those bytes. A consensus rule that requires the registered length before calling verify rejects the shorter encoding, so the two rules disagree. This run did not execute a second Falcon implementation, so it did not observe a chain split.

Verdict: holds.

## Draft files read

- `specs/drafts/SIT-BIP-0001.typ`
- `specs/drafts/sit_bip_0002_key_reference.py`
- `specs/drafts/sit_bip_0002_pq_tapleaf.py`
- `specs/drafts/sit_bip_0002_r67_alg_binding.py`
- `specs/drafts/sit_bip_0002_r68_static_charge.py`
- `specs/drafts/sit_bip_0002_r6_canonical_charge.py`
- `specs/drafts/sit_bip_0002_sighash.py`
- `specs/drafts/sit_bip_0102_canonical_layout.py`
- `specs/drafts/sit_bip_0401_exposed_key_classifier.py`
- `specs/drafts/sit_bip_0401_r2_tagged_scope.py`
- `specs/drafts/sit_bip_0401_r3_block_aggregate_cap.py`
- `specs/drafts/sit_bip_0401_r4_credit_scope.py`
- `specs/drafts/sit_bip_0401_r5_canonical.py`
- `specs/drafts/sitoshi_spec_template.typ`
