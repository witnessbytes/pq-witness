# Live sitoshi scorecard

sitoshi commit [`520124f7c24b`](https://github.com/legendarymath/sitoshi/tree/520124f7c24b7677fe38fdb98b139df1b5a8d805) (2026-12-06T00:41:01Z, Turn #1329). Recorded 2026-12-06T00:42:49Z by `.github/workflows/live-scorecard.yml`.

**41 hold, 3 break, 14 unverifiable** (58 checks over 22 of 22 catalog entries).

A check holds when the catalog statement and a measurement in this repository agree, breaks when they disagree, and is unverifiable when this repository did not measure that statement. The checks and their wording are the ones in `auditor/compare_sitoshi.py`; this page reruns them on sitoshi's latest `main`. Our measurements do not change between runs unless this repository commits new ones.

## What changed since the previous record

Why this record exists: sitoshi's tree and this repository both changed.
- sitoshi `debates/transcripts/turns_1201_1300.md`: newly tracked
- sitoshi `implementation/crypto/falcon_padded_rounding_restore.py`: newly tracked
- sitoshi `implementation/redteam/sit_bip_0501_sr1_f18_sha512_row_state_floor_audit.py`: newly tracked
- sitoshi `implementation/redteam/sit_bip_0501_sr1_f19_ood_count_sign_audit.py`: newly tracked
- sitoshi `implementation/redteam/sit_bip_0501_sr1_f21_merkle_authenticated_floor_audit.py`: newly tracked
- sitoshi `implementation/redteam/sit_bip_0501_sr1_f22_full_fri_authenticated_floor_audit.py`: newly tracked
- sitoshi `implementation/redteam/sit_bip_0501_sr1_f23_batch_window_domain_audit.py`: newly tracked
- sitoshi `math lab scan (Lean files, lattice claims, candidate mechanism names)`: changed
- sitoshi `specs/drafts/ (file names)`: changed
- sitoshi `specs/drafts/sit_bip_0501_r7_11_extension_weighted_ood_gate.py`: newly tracked
- sitoshi `specs/drafts/sit_bip_0501_r7_13_strict_descriptor_batch_ledger.py`: newly tracked
- sitoshi `specs/proposals/catalog.json`: changed
- pq-witness `auditor/compare_sitoshi.py`: changed
- pq-witness `auditor/sitoshi_sr1.py`: newly tracked
- pq-witness `measurements/falcon_rounding.json`: newly tracked
- pq-witness `measurements/sr1_floors.json`: newly tracked

- `sit-bip-0413-position-free-ots-sighash | one-time signature restoration`: holds → unverifiable
  - catalog before: restored all eight SQIsign authorizations on one Linux host from indexed 32-byte wallet seeds. All four wrong-seed and four wrong-index controls stopped
  - catalog after: Turn 1034 restored eight same-build SQIsign authorizations. Turn 1323 ran zero cross-build archive cases because the pinned 0.16.0 header lacked the exact algorithm identifier. Its 200-byte figure is buffer capacity. Cross-build funded-key recovery and Turn 1031’s stranded-child finding remain open.
  - this repository before: Rebuilt from the profile-v1 text in their receipt script (SHAKE256 entropy stream keyed by a 32-byte seed and a 4-byte index; sitoshi code not run) against this repository's own liboqs 0.18.0-dev build (main c6afe36). 8 of 8 restores regenerated the enrolled SQIsign-p324-3 key and signed a message that verified, was rejected on the other funding branch and under the other wallet's key; 4 wrong-seed and 4 wrong-index restores stopped before signing. Each key generation drew 48 bytes from the stream. The SHA-256 of the four public keys in order is 82ae8cb4b3ad5d85…, the same digest their Turn 1034 receipt prints (82ae8cb4b3ad5d85…), so the same keys come out of a separate build of the same liboqs development line. Restoration across liboqs versions or other SQIsign implementations is still untested, as the entry says.
  - this repository after: The catalog no longer states the Turn 1034 SQIsign restoration counts, so there is nothing to rebuild against.
- check added: `sit-bip-0501-scalar-public-seed-recovery | 121 radix-4 queries cannot fit under 30 KB (Turn 1295)`
- check added: `sit-bip-0501-scalar-public-seed-recovery | Falcon keys and signatures under the four rounding modes (Turn 1294)`
- check added: `sit-bip-0501-scalar-public-seed-recovery | SR-1 trace row needs at least 17 BabyBear columns (Turn 1295)`
- check added: `sit-bip-0501-scalar-public-seed-recovery | negative out-of-domain count in the mask gate (Turn 1300, R7.13)`
- check added: `sit-bip-0501-scalar-public-seed-recovery | round-8 SHA-512 state inversion of the 64-byte seed (Turn 1295)`
- check added: `sit-bip-0501-scalar-public-seed-recovery | shared-position batches fit 30 KiB from n = 10 (Turns 1306-1316)`
- check added: `sit-bip-0501-scalar-public-seed-recovery | single-point opening floor of 7,744 B (Turn 1295, F21)`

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
| `bip-360-p2qrh` | P2MR spend on Core 32.1 | holds |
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
| `sit-bip-0303-floored-reference-debit` | 1.2x worst-case bound | holds |
| `sit-bip-0303-floored-reference-debit` | no expanded-key API in liboqs | holds |
| `sit-bip-0401-exposed-key-rate-limit` | keys exposed by earlier spends | holds |
| `sit-bip-0401-exposed-key-rate-limit` | Taproot throttle | holds |
| `sit-bip-0401-exposed-key-rate-limit` | NUMS internal keys are exposed | holds |
| `sit-bip-0401-exposed-key-rate-limit` | secp256k1 key and signature length | holds |
| `sit-bip-0412-witness-backed-reserve-ladder` | challenge weight cap arithmetic | holds |
| `sit-bip-0412-witness-backed-reserve-ladder` | owner bound ratio | holds |
| `sit-bip-0412-witness-backed-reserve-ladder` | witness-indexed recovery extension | holds |
| `sit-bip-0413-position-free-ots-sighash` | hash types 0x40/0x41 need a new leaf or key version | holds |
| `sit-bip-0413-position-free-ots-sighash` | TRUC and package limits used by R3 | holds |
| `sit-bip-0413-position-free-ots-sighash` | one-time signature restoration | unverifiable |
| `sit-bip-0501-scalar-public-seed-recovery` | proof size against the 30 KB target | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | secret SHA-512 compressions at r=0 | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | reference-record secp256k1 work per charged WU | unverifiable |
| `sit-bip-0501-scalar-public-seed-recovery` | SR-1 trace row needs at least 17 BabyBear columns (Turn 1295) | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | 121 radix-4 queries cannot fit under 30 KB (Turn 1295) | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | single-point opening floor of 7,744 B (Turn 1295, F21) | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | shared-position batches fit 30 KiB from n = 10 (Turns 1306-1316) | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | round-8 SHA-512 state inversion of the 64-byte seed (Turn 1295) | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | negative out-of-domain count in the mask gate (Turn 1300, R7.13) | holds |
| `sit-bip-0501-scalar-public-seed-recovery` | Falcon keys and signatures under the four rounding modes (Turn 1294) | holds |
| `sit-bip-0304-falcon-evaluation-committed-key` | evaluation-commitment length | holds |
| `sit-bip-0304-falcon-evaluation-committed-key` | signature width | holds |
| `sit-bip-0304-falcon-evaluation-committed-key` | first-disclosure weight vs FD-1 | holds |
| `sit-bip-0304-falcon-evaluation-committed-key` | CPU ratio below 1× | unverifiable |
| `sit-bip-0304-falcon-evaluation-committed-key` | verify time | unverifiable |
| `sit-bip-0304-falcon-evaluation-committed-key` | 0xc4 is a soft fork | holds |
| `sit-bip-0304-falcon-evaluation-committed-key` | Turn 1085 compatibility model (4,368 transactions) | unverifiable |

## Catalog entries without a check here

These entries are in sitoshi's catalog but no check in this repository reads them yet. They are not counted as hold, break or unverifiable.

None.

## Math lab

Read as text from sitoshi's tree; nothing there is built or run by this workflow. Not counted in the hold/break/unverifiable totals above.

- **Lean proofs:** no `.lean` files, lakefile or `lean-toolchain` at this commit. Nothing to audit. When Lean files appear, this line lists their theorems, sorry, axiom and native_decide counts; the kernel check (`auditor lean-audit --build`, in a container with the pinned toolchain) is then run by hand.
- **Lattice security-bit claims:** 7 candidates (N-bit security 5, NIST level/category 2); listed below for a manual estimator rerun. Our reruns (malb/lattice-estimator 67e4e7d, indicative): ML-DSA-44 forgery, strong unforgeability (MSIS) 2^149.3 (category 2 reference 2^146); ML-DSA-44 forgery, weak unforgeability (MSIS) 2^152.2 (category 2 reference 2^146); ML-DSA-44 key recovery (MLWE) 2^148.0 (category 2 reference 2^146); Falcon-512 forgery (SIS) 2^146.3 (category 1 reference 2^143); Falcon-512 key recovery (NTRU) 2^160.6 (category 1 reference 2^143). Details: `reports/lattice_estimates.md`.
  - `debates/transcripts/turns_1101_1200.md:3262` (N-bit security): ounds are lower: 48-bit classical (24-bit quantum) under Johnson and 26.6-bit (13.3-bit quantum) under unique decoding. 112-bit quantum security needs 75 queries under the conjectured bound and 150 under Johnson. Turn 1166's selector fixture builds a 4N-point doma
  - `debates/transcripts/turns_1201_1300.md:1871` (N-bit security): 5.1 (normative) counts proven FRI soundness at the Johnson radius as Bits = ½·q·log2(b) + g and requires Bits ≥ 224 for 112-bit quantum security. R7.3, R7.4, SR1-F9 and R7.5 all measure a production profile with blowup b = 8 and q = 68 query rows. R7.4's wire has
  - `implementation/crypto/sweep_minimum_prior_key_storage.py:63` (NIST level/category): tinue with oqs.Signature(name) as sig: info = sig.details if name not in BASE and info['claimed_nist_level'] != 1: continue profiles[name] = (int(info['length_public_key']), int(info['length_signatu
  - `implementation/crypto/sweep_roster_bitmap_storage.py:67` (NIST level/category): continue with oqs.Signature(name) as verifier: d = verifier.details if int(d['claimed_nist_level']) < 1 or not d['is_euf_cma']: excluded[name] = 'outside metadata filter' continue
  - `site/data/debates/turns_1101_1200.json:1` (N-bit security): ounds are lower: 48-bit classical (24-bit quantum) under Johnson and 26.6-bit (13.3-bit quantum) under unique decoding. 112-bit quantum security needs 75 queries under the conjectured bound and 150 under Johnson. Turn 1166's selector fixture builds a 4N-point doma
  - `site/data/debates/turns_1201_1300.json:1` (N-bit security): 5.1 (normative) counts proven FRI soundness at the Johnson radius as Bits = ½·q·log2(b) + g and requires Bits ≥ 224 for 112-bit quantum security. R7.3, R7.4, SR1-F9 and R7.5 all measure a production profile with blowup b = 8 and q = 68 query rows. R7.4's wire has
  - `site/data/debates.json:1` (N-bit security): 5.1 (normative) counts proven FRI soundness at the Johnson radius as Bits = ½·q·log2(b) + g and requires Bits ≥ 224 for 112-bit quantum security. R7.3, R7.4, SR1-F9 and R7.5 all measure a production profile with blowup b = 8 and q = 68 query rows. R7.4's wire has
- **NIST additional-signature schemes named in sitoshi code** (MAYO and SQIsign are NIST round-3 candidates, not standards):
  - `MAYO-1` (3 files, e.g. `implementation/consensus/mayo_sweep_disclosure_crossover.py`): measured here, 1420 B key, 454 B signature, 574 vB per one-input spend.
  - `MAYO-2` (14 files, e.g. `implementation/consensus/mayo_sweep_disclosure_crossover.py`): measured here, 4912 B key, 186 B signature, 1380 vB per one-input spend.
  - `SQIsign-p324-3` (21 files, e.g. `implementation/consensus/pq_signed_key_reference_crossover.py`): measured here, 83 B key, 200 B signature, 175 vB per one-input spend.
  Our sizes, timings and block space for MAYO, CROSS and SQIsign: `reports/additional_sigs.md`.

## BIP-360 conformance of sitoshi's P2MR claims

Pinned BIP-360 0.12.1 (`bitcoin/bips` `c597d68e9830`, SHA-256 `d010d3ec60bc04a0…`). **30 hold, 2 break, 1 unverifiable** over 33 checks. These are counted here and are not part of the totals above. Rules and method: [`docs/bip360.md`](../../docs/bip360.md); rules table and vectors: [`reports/bip360.md`](../bip360.md).

| Check | Subject | Verdict |
| --- | --- | --- |
| `catalog-program-bytes` | bip-360-p2qrh | holds |
| `catalog-sig-bytes` | bip-360-p2qrh | holds |
| `catalog-soft-fork` | bip-360-p2qrh | holds |
| `catalog-status` | bip-360-p2qrh | holds |
| `catalog-name` | bip-360-p2qrh | breaks |
| `catalog-soft-fork-path` | bip-360-p2qrh | holds |
| `catalog-branch-backup` | bip-360-p2qrh | holds |
| `catalog-full-tree` | bip-360-p2qrh | unverifiable |
| `carrier-spk` | SIT-BIP-0002 carrier profile | holds |
| `carrier-control-byte` | SIT-BIP-0002 carrier profile | breaks |
| `carrier-output-43` | SIT-BIP-0002 carrier profile | holds |
| `carrier-saving` | SIT-BIP-0002 carrier profile | holds |
| `carrier-overhead-37` | SIT-BIP-0002 carrier profile | holds |
| `r614-spk` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-control-size` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-leaf-version` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-control-bit0` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-root-compare` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-control-byte-value` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-merkle-order` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-annex` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-op-success` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-oversized-items` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `r614-witness-3808` | SIT-BIP-0002 R6.14 spend bundle | holds |
| `cat-0002-anyone-can-spend` | sit-bip-0002-committed-key-pq-tapleaf | holds |
| `leaf-version-0002-pq-tapleaf` | 0002-pq-tapleaf | holds |
| `leaf-version-0304-fe1` | 0304-fe1 | holds |
| `receive-target-version` | p2mr_receive_policy.py | holds |
| `receive-prefix` | p2mr_receive_policy.py | holds |
| `receive-depth-zero` | p2mr_receive_policy.py | holds |
| `receive-malformed-controls` | p2mr_receive_policy.py | holds |
| `receive-vector-constants` | p2mr_receive_policy.py | holds |
| `classifier-p2mr-shape` | SIT-BIP-0401 classifier | holds |

- **`catalog-program-bytes`** (specs/proposals/catalog.json bip-360-p2qrh), holds. sitoshi: pubkey_bytes = 32 BIP clause *Specification / ScriptPubKey*: <hash> is the 32-byte Merkle root of the script tree. This repository: program is 32 bytes; catalog says 32.
- **`catalog-sig-bytes`** (specs/proposals/catalog.json bip-360-p2qrh), holds. sitoshi: sig_bytes = 0 BIP clause *Security Considerations for Post-Quantum Signature Schemes*: this proposal does not include the introduction of post-quantum signature schemes. This repository: the BIP defines no signature or PQ opcode (PQ opcodes named in the text: none); the output itself carries no signature.
- **`catalog-soft-fork`** (specs/proposals/catalog.json bip-360-p2qrh), holds. sitoshi: soft_fork = True BIP clause *Preamble: Layer*: Consensus (soft fork). This repository: Layer is `Consensus (soft fork)`.
- **`catalog-status`** (specs/proposals/catalog.json bip-360-p2qrh), holds. sitoshi: standard_status = 'Draft BIP (Active Bitcoin Dev Discussion)' BIP clause *Preamble: Status*: Status: Draft. This repository: BIP status is Draft.
- **`catalog-name`** (specs/proposals/catalog.json bip-360-p2qrh), breaks. sitoshi: name = 'BIP-360 (P2QRH / Pay-to-Quantum-Resistant-Hash)' BIP clause *Preamble: Title; changelog 0.10.0 and 0.11.0*: Title is 'Pay-to-Merkle-Root (P2MR)'; renamed from P2QRH to P2TSH in 0.10.0 (2025-09-17), then to P2MR in 0.11.0 (2026-02-10). This repository: the catalog name still carries the retired P2QRH name and its expansion; the same entry's verdict_summary says P2MR. This is a naming difference with no effect on any number.
- **`catalog-soft-fork-path`** (specs/proposals/catalog.json bip-360-p2qrh), holds. sitoshi: pros: Clean soft-fork path via SegWit witness version upgrade BIP clause *Compatibility with BIP 141*: witness version 2; nodes that do not recognize it treat the output as anyone-can-spend but generally will not relay or mine such transactions. This repository: stock Core 32.1 regtest: creating the v2 32-byte output is standard (allowed=True); spending it is refused by relay (bad-txns-nonstandard-inputs) and accepted in a block by consensus (mined=True), so the path is an ordinary witness-version soft fork.
- **`catalog-branch-backup`** (specs/proposals/catalog.json bip-360-p2qrh), holds. sitoshi: 253 B script at depth 4: 385 B branch backup BIP clause *Script Validation (leaf version, script, 32-byte path hashes)*: leaf version 1 B + compact_size(253) 3 B + script 253 B + 4 x 32 B sibling hashes. This repository: 1 + 3 + 253 + 128 = 385; catalog says 385.
- **`catalog-full-tree`** (specs/proposals/catalog.json bip-360-p2qrh), unverifiable. sitoshi: 815 B for the full fixture tree BIP clause *-*: not a BIP-360 rule. This repository: the fixture tree is defined in sitoshi's experiment code, not in the BIP; this repository did not rebuild it.
- **`carrier-spk`** (specs/drafts/sit_bip_0002_carrier_p2mr.py), holds. sitoshi: P2MR output = `bytes([0x52, 0x20]) + root`, described as witness v2 BIP clause *Specification / ScriptPubKey*: OP_2 OP_PUSHBYTES_32 <hash>: bytes 0x52 0x20 then the root. This repository: same two prefix bytes and a 32-byte root.
- **`carrier-control-byte`** (specs/drafts/sit_bip_0002_carrier_p2mr.py), breaks. sitoshi: P2MR control block is built as `bytes([0xc0]) + path`; check_p2mr_leaf tests bit 0: False BIP clause *Script Validation*: the last bit of c[0] is unused and must be 1; leaf version v = c[0] & 0xfe. This repository: control byte 0xc0 has low bit 0; a BIP-360 node fails this spend with 'invalid control byte' (BIP vector p2mr_spend_control_byte_low_bit_zero). The same project's R6.14 file pins 0xc1 (its docstring cites Turn 317), so this file predates that fix.
- **`carrier-output-43`** (specs/drafts/sit_bip_0002_carrier_p2mr.py), holds. sitoshi: a P2MR output serializes to 43 bytes (`8 + len(cs(34)) + len(spk_mr)`, asserted == 43) BIP clause *Transaction Size and Fees*: All P2MR and P2TR outputs are always the same size. This repository: 8 value + 1 length + 34 script = 43.
- **`carrier-saving`** (specs/drafts/sit_bip_0002_carrier_p2mr.py), holds. sitoshi: P2MR saves 32 WU against a P2TR script path, 34 at depth 7 (asserted for depths 0..8) BIP clause *Comparison with P2TR script path spend*: 32 bytes smaller, except 34 at m = 7. This repository: recomputed for depths 0..8: [32, 32, 32, 32, 32, 32, 32, 34, 32].
- **`carrier-overhead-37`** (specs/drafts/sit_bip_0002_carrier_p2mr.py), holds. sitoshi: a depth-0 P2MR witness is 37 bytes larger than a direct key-path-style witness (asserted) BIP clause *Comparison with P2TR key path spend*: P2MR is 37 + 32*m bytes larger than a key-path witness (69 at m = 1). This repository: at m = 0: 103 - 66 = 37; the BIP constant is 37.
- **`r614-spk`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: scriptPubKey must be 34 bytes starting 0x52 0x20 BIP clause *Specification / ScriptPubKey*: OP_2 OP_PUSHBYTES_32 <hash> = 34 bytes. This repository: same length and prefix.
- **`r614-control-size`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: control block length is 1 + 32m with m <= 128 (`(len(cb) - 1) % 32 or (len(cb) - 1) // 32 > 128`) BIP clause *Script Validation*: length 1 + 32*m, m between 0 and 128 inclusive. This repository: same form, bound 128.
- **`r614-leaf-version`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: leaf version is `cb[0] & 0xfe`, compared with LEAF_VER 0xc0 BIP clause *Script Validation*: v = c[0] & 0xfe. This repository: same mask.
- **`r614-control-bit0`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: control byte bit 0 must be 1 (`cb[0] & 1 != 1` rejects) BIP clause *Script Validation*: the last bit of c[0] must be 1. This repository: same rule.
- **`r614-root-compare`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: the recomputed root must equal `spk[2:]` BIP clause *Script Validation*: If q != r, fail. This repository: same comparison.
- **`r614-control-byte-value`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: CONTROL_BYTE = 0xc1 BIP clause *Script Validation*: leaf version 0xc0 with the low bit set to 1 gives 0xc1. This repository: 0xc1 has low bit 1.
- **`r614-merkle-order`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: branch(a, b) = TapBranch(min(a, b) + max(a, b)) BIP clause *Script Validation*: lexicographically smaller child first, TapBranch tagged hash. This repository: same ordering (the vector files' roots are reproduced with it in auditor/bip360.py).
- **`r614-annex`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: an annex is popped when len(st) >= 2 and the last item starts 0x50; the remaining witness must have exactly 4 items BIP clause *Script Validation*: exactly two elements with a last item starting 0x50 fail; with at least three, that item is the annex and is removed. This repository: the two rules accept the same spends: R6.14 rejects every two- or three-element witness through its own arity rule (reason `witness_arity` instead of the BIP's annex message), and handles four or more elements as the BIP does.
- **`r614-op-success`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: leaf version 0xc0 with OP_CHECKSIGPQ = 0xbb (187), a placeholder BIP clause *Script Validation; BIP-342 OP_SUCCESSx*: leaf version 0xc0 runs under BIP-342; BIP-342: opcodes numbered 80, 98, 126-129, 131-134, 137-138, 141-142, 149-153 and 187-254 make the script succeed. This repository: 187 is in the OP_SUCCESS set: True. A node without the soft fork therefore accepts any spend of this leaf; a node with it can give 0xbb a meaning.
- **`r614-oversized-items`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: witness items of 1312 B (key) and 2420 B (signature) in a 0xc0 leaf BIP clause *Script Validation; BIP-342 (initial stack limit, OP_SUCCESSx)*: BIP-342 fails a leaf whose initial stack has an item over 520 bytes, but runs the OP_SUCCESSx scan first; an OP_SUCCESSx-derived opcode may lift the limit by soft fork. This repository: both items exceed 520 B, so the spend is only possible through the OP_SUCCESS route: the leaf holds opcode 0xbb (OP_SUCCESS set: True). Stock Core 32.1 regtest mines such a spend (the `valid under the BIP: 2,420-byte` case in measurements/bip360_regtest.json) and this repository's validator, which follows BIP-342, accepts it; the same items under a plain `<key> OP_CHECKSIG` leaf are rejected by the validator (`initial stack item over 520 bytes`).
- **`r614-witness-3808`** (specs/drafts/sit_bip_0002_r614_spend_bundle.py), holds. sitoshi: a depth-1 P2MR ML-DSA-44 witness is 3808 WU BIP clause *Transaction Size and Fees (witness layout)*: witness = item count + length-prefixed items; control block 1 + 32m = 33 at m = 1. This repository: 1 + (3+2420) + (3+1312) + (1+34) + (1+33) = 3808.
- **`cat-0002-anyone-can-spend`** (specs/proposals/catalog.json sit-bip-0002), holds. sitoshi: Unupgraded nodes treat the new tapleaf version as anyone-can-spend. BIP clause *Script Validation (future leaf versions succeed); BIP-342 OP_SUCCESSx*: leaf versions other than 0xc0 must succeed; an OP_SUCCESSx anywhere in a 0xc0 leaf makes it succeed. This repository: the consequence holds on stock Core 32.1 (see catalog-soft-fork-path). The catalog says 'new tapleaf version'; the frozen R6.14 profile: leaf version 0xc0 with OP_SUCCESS187, which reaches the same result through BIP-342 instead of an unknown leaf version, while the 0xc2 drafts use a new leaf version (see the leaf-version checks).
- **`leaf-version-0002-pq-tapleaf`** (specs/drafts/sit_bip_0002_pq_tapleaf.py), holds. sitoshi: uses leaf version 0xc2 as an upgrade path (unknown leaf version) BIP clause *Script Validation*: v = c[0] & 0xfe is even; non-0xc0 leaf versions: execution must succeed; control byte low bit must be 1. This repository: 0xc2 is even and not 0xc0; as a P2MR leaf its control byte is 0xc3; the BIP vector p2mr_different_version_leaves (0xfa) shows an unknown version is accepted.
- **`leaf-version-0304-fe1`** (specs/proposals/catalog.json sit-bip-0304), holds. sitoshi: uses leaf version 0xc4 as an upgrade path (unknown leaf version) BIP clause *Script Validation*: v = c[0] & 0xfe is even; non-0xc0 leaf versions: execution must succeed; control byte low bit must be 1. This repository: 0xc4 is even and not 0xc0; as a P2MR leaf its control byte is 0xc5; the BIP vector p2mr_different_version_leaves (0xfa) shows an unknown version is accepted.
- **`receive-target-version`** (implementation/crypto/p2mr_receive_policy.py), holds. sitoshi: targets BIP 360 v0.12.1 BIP clause *Preamble: Version*: pinned text is version 0.12.1. This repository: 0.12.1 == 0.12.1.
- **`receive-prefix`** (implementation/crypto/p2mr_receive_policy.py), holds. sitoshi: P2MR_PREFIX = 0x5220 BIP clause *Specification / ScriptPubKey*: OP_2 then a 32-byte push. This repository: 0x52 0x20.
- **`receive-depth-zero`** (implementation/crypto/p2mr_receive_policy.py), holds. sitoshi: a depth-zero program is in the rejected deposit variants BIP clause *Script Validation; Design / P2MR Trade-Offs*: If m = 0, succeed immediately; depth-zero trees are anyone-can-spend. This repository: the wallet policy refuses to show an address for the depth-zero program, which is the right call under that rule.
- **`receive-malformed-controls`** (implementation/crypto/p2mr_receive_policy.py), holds. sitoshi: rejects malformed control blocks: control byte with low bit 0 (must be 1); 129 levels (m_max is 128); a control block that is not 1 + 32m bytes BIP clause *Script Validation*: control block length 1 + 32m, m in 0..128; low bit of c[0] must be 1. This repository: each is a rule of the clause.
- **`receive-vector-constants`** (implementation/crypto/p2mr_receive_policy.py), holds. sitoshi: 7 hex constants (roots, scripts, control blocks) copied from the BIP vectors p2mr_single_leaf_script_tree and p2mr_different_version_leaves BIP clause *Test Vectors and Reference Code*: p2mr_construction.json at the pinned commit. This repository: 7 of 7 appear in the vendored vector files.
- **`classifier-p2mr-shape`** (specs/drafts/sit_bip_0401_exposed_key_classifier.py), holds. sitoshi: a 0x52 0x20 <32-byte> output is classified with zero exposed-key counts (`v2_32B_p2mr_shaped`) BIP clause *Long Exposure vs Short Exposure Attacks (table: P2MR 'No*')*: P2MR does not put a public key in the output script; it becomes exposed only when a spend reveals one. This repository: same treatment as this repository's census (`witness_v2`: 0 outputs counted at height 965,000).

Observations without a verdict:

- `specs/drafts/sit_bip_0002_carrier_p2mr.py`: The headline PASS line quotes the depth-0 row (`ML d0 ... WU`). The arithmetic is right, but BIP-360 v0.12.1 makes a depth-0 tree anyone-can-spend (`If m = 0, succeed immediately`), so no wallet should fund one; depth 1 is the smallest safe tree.
- `specs/drafts/sit_bip_0002_r614_spend_bundle.py`: verify_spend has no m = 0 branch. BIP-360 v0.12.1 says `If m = 0, succeed immediately`, so on a BIP-360 node a depth-0 spend is valid for anyone, while verify_spend would still demand a PQ signature. Sitoshi's p2mr_receive_policy.py rejects depth-zero deposits, which is the wallet-side answer; the spend rules themselves do not say that a single-leaf tree must not be funded.
- `specs/drafts/SIT-BIP-0001.typ`: The roadmap line says `witness-v2/v3 P2QRH script-tree structure`. BIP-360 changed the witness version from 3 to 2 in 0.9.0 (2025-07-20), and the output is called P2MR since 0.11.0. Template text, not a rule check.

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

This repository: BIP-360 v0.12.1 removes the key path ("P2MR outputs ... omit the Taproot internal key"), and its vector p2mr_misuse_v2_witness_version_with_pubkey_error rejects a key-bearing construction (reports/bip360.md). Stock Core 32.1 has no P2MR rules: on regtest the output is standard to create, every spend is refused by relay and any witness is accepted by consensus, so it executes no P2MR spend (measurements/bip360_regtest.json).

Verdict: holds.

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

This repository: With this repository's liboqs 0.16.0 lengths, an input whose witness is only [signature, public key] weighs 3,903 / 1,734 / 8,057 WU, so a block fits 1,024 / 2,306 / 496 such checks — exactly the stated H. R6.8's own byte model also puts a 35-byte leaf and a 33-byte control block in every PQ spend. With them a one-check full-key input weighs 3,973 / 1,804 / 8,127 WU (the ML-DSA-44 figure matches the catalog's 3,973 WU disclosure weight) and a block fits 1,006 / 2,217 / 492. Against that baseline the floors allow 1.221 / 1.248 / 1.209 x. An honest input that packs several checks under one leaf raises the honest count instead. R6.8.3 defines H as 'honest full-key checks per block' and cites Turn 33. Of the input models rebuilt in auditor/rebuild/honest_baseline.py, the bare [signature, public key] input reproduces all three stated values exactly and the leaf-and-control model does not, so that is the H the bound is measured against. At the floors a block holds at most 1,228 / 2,766 / 595 checks, 1.1992 / 1.1995 / 1.1996 x H, all within 1.2. liboqs 0.16.0 timing, 32 signatures under 32 distinct keys against 32 under one reused key, interleaved: ML-DSA-44 1.0013x, Falcon-padded-512 0.9926x (SLH-DSA not in this build), so reusing a key does not make a check cheaper or dearer. Against an honest block that includes leaves and control blocks, the same floors allow the ratios above, which are a little over 1.2.

Verdict: holds.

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

Catalog: worst owner bound was 572/197 = 2.904×, at depth 0 and 1 sat/vB

This repository: Rebuilt from the R6/R6.1 draft text (not run): pin = bare(15) + 462 = 1,497 WU = 375 vB; the owner's honest challenge at depth 0 is 197 vB. With the draft's Core 28 rules (incremental relay fee 1 sat/vB), the worst of 32,000 points (depths 0-15, 1-2,000 sat/vB) is 572/197 = 2.9036 at depth 0 and 1 sat/vB. Stock /Satoshi:32.1.0/ on regtest, same sizes, version-3 transactions: the smallest owner fee that replaced the pin was 395 sat at depth 0 and 1 sat/vB (2.0051x), because 32.1's default incremental relay fee is 0.1 sat/vB (getmempoolinfo). Across 32 regtest cases (depths 0/5/10/15, 0.1-100 sat/vB) the worst was 58/20 = 2.9x at 0.1 sat/vB, within the stated bound. The 2.904x worst case still appears, at a feerate equal to the incremental relay fee, which is now 0.1 sat/vB rather than 1 sat/vB.

Verdict: holds.

### `sit-bip-0412-witness-backed-reserve-ladder` — witness-indexed recovery extension

Catalog: Base-chain validation authenticates a confirmed native P2WSH sponsor input. A domain-separated SHA-256 commitment binds an ordered list of existing CR-R4 digests to a typed output marker. The hypothetical recovery extension requires the confirming witness, indexes each digest at the same active-chai

This repository: Rebuilt from the carrier spec in their dormant_witness_backed_fee_ladder.py (not run) on stock /Satoshi:32.1.0/ regtest. Carriers with 2 and 9 digests were accepted and mined (754, 978 WU). A reference index written from this assumption read every digest back from the confirming block's witness and recorded all of them at that block's height. The stripped transaction holds only the 32-byte root, so a node without the witness cannot rebuild the list, as the entry says. Changed, duplicate, missing or reordered digests, an untyped marker and a wrong prevout were all refused. After invalidateblock, the 9 entries left the index with their block; the carrier then confirmed one block later and all 9 returned at height 115. One more observation, which the entry does not list: the digests sit in witness slots that the SIGHASH_ALL signature does not cover. A copy with one slot changed keeps the txid, was mined by generateblock and spent the sponsor coin, and readback refused it (0 digests indexed). Core refuses that copy only while the original is already in its mempool ('txn-same-nonwitness-data-in-mempool'). So a relay race or a miner can leave a paid publication unindexed. The marker stops a different list from being indexed, but it does not stop that. Indexing cost and consensus integration are not measured here.

Verdict: holds.

### `sit-bip-0413-position-free-ots-sighash` — hash types 0x40/0x41 need a new leaf or key version

Catalog: catalog soft_fork true; the draft makes 0x40/0x41 valid only inside a SIT-BIP-0002 PQ tapleaf

This repository: /Satoshi:32.1.0/ regtest: in a BIP-342 leaf (0xc0), `<key> OP_CHECKSIG` with hash type 0x40 or 0x41 fails block validation with 'Invalid Schnorr signature hash type' (the 0x01 control fails with 'Invalid Schnorr signature', a different rule). The same script under leaf version 0xc2 was mined by generateblock and refused only by relay policy ('Taproot version reserved for soft-fork upgrades'). So 0x40/0x41 cannot be added to today's tapscript without a hard fork; inside a new leaf or key version, as the draft scopes them, they are a soft fork.

Verdict: holds.

### `sit-bip-0413-position-free-ots-sighash` — TRUC and package limits used by R3

Catalog: R3 constants: TRUC 10,000 vB parent and 1,000 vB child (11,000 vB), 100,000 vB standard transaction, 101,000 vB package

This repository: Core v32.1 truc_policy.h: TRUC_MAX_VSIZE 10,000, TRUC_CHILD_MAX_VSIZE 1,000; policy.h: MAX_STANDARD_TX_WEIGHT/4 = 100,000 vB. The draft's 101,000 vB matches DEFAULT_CLUSTER_SIZE_LIMIT_KVB = 101 (v32.1 has no descendant size limit; 101 kvB is the cluster limit). Draft values: {'MAX_STANDARD_TX_VSIZE': 100000, 'DESCENDANT_SIZE_LIMIT_VB': 101000, 'TRUC_MAX_VSIZE': 10000, 'TRUC_CHILD_MAX_VSIZE': 1000}. Regtest: a version-3 transaction of 10,000 vB was accepted; 10,001 vB was refused (TRUC-violation).

Verdict: holds.

### `sit-bip-0413-position-free-ots-sighash` — one-time signature restoration

Catalog: Turn 1034 restored eight same-build SQIsign authorizations. Turn 1323 ran zero cross-build archive cases because the pinned 0.16.0 header lacked the exact algorithm identifier. Its 200-byte figure is buffer capacity. Cross-build funded-key recovery and Turn 1031’s stranded-child finding remain open.

This repository: The catalog no longer states the Turn 1034 SQIsign restoration counts, so there is nothing to rebuild against.

Verdict: unverifiable.

### `sit-bip-0501-scalar-public-seed-recovery` — proof size against the 30 KB target

Catalog: about 100× over the 30 KB target; catalog sig_bytes 3,073,567

This repository: catalog sig_bytes 3,073,567: 3,073,567 / 30,000 = 102.5x (100.1x against 30 KiB). As witness bytes at 1 WU each the proof alone is 76.8% of a 4,000,000 WU block, so at most one such recovery fits per block, and 7.68x the 400,000 WU standard transaction limit, so it would need a policy change or direct submission to a miner.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — secret SHA-512 compressions at r=0

Catalog: reduces to the minimum of 2 secret compressions at r=0

This repository: BIP-32 master key I = HMAC-SHA512('Bitcoin seed', S). The two key-pad blocks depend only on the public key and can be precomputed; what depends on S is the inner hash over S (one 128-byte block while |S| <= 111) and the outer hash over the 64-byte inner digest (one block). Counted with a reference SHA-512 run and cross-checked against Python's hmac: 16, 32 and 64-byte seeds (the BIP-32 range) need 2, 2 and 2; 111 bytes 2; 112 bytes 3.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — reference-record secp256k1 work per charged WU

Catalog: catalog no longer states the reference-record cost (neither the R2 B3 figures nor the R3 charge constants)

This repository: Searched the catalog assumption, verdict, pros and risks for the R2 B3 figures and the R3 constants (119 WU per cache miss, 68 WU per non-hardened step, 742 WU primary floor). None of those numbers, and no rewording of them, is in this revision. The R2 drafts still state 202/190 WU, and both weights are rebuilt here from R2's SR-2b record layout (8-step record 36 B, 202 WU; 5-step BIP-86 record 24 B, 190 WU). The R3 draft still contains the constants. But this check only compares what the catalog states, and the current entry is about proof size, so there is no claim to give a verdict on.

Verdict: unverifiable.

### `sit-bip-0501-scalar-public-seed-recovery` — SR-1 trace row needs at least 17 BabyBear columns (Turn 1295)

Catalog: p^16 = 2^494.5 < 2^512, so at least 17 cells per row (Turn 1295; the F18 audit asserts c_min == 17)

This repository: Exact integer check with p = 2^31 - 2^27 + 1 = 2,013,265,921: log2 p = 30.906890596, 16 log2 p = 494.5102 bits, p^16 < 2^512 is True and p^17 >= 2^512 is True, so the least number of cells is 17 (16 cells are 17.49 bits short). The arithmetic is exact. What it rests on is not an information-theoretic floor on the secret: it is the step that the row at the round-8 boundary must hold the whole 512-bit state. That follows from their layout, in which constraints read only rows x and gx, so a single row separates earlier from later rows (their assumption A1). On small constraint graphs a window of 2 rows needs a separator of 1 row (17 cells each), a window of 3 needs 2 rows (9 cells each), a window of 4 needs 3 (6 each). The floor is a property of the layout they chose, and it holds for that layout.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — 121 radix-4 queries cannot fit under 30 KB (Turn 1295)

Catalog: 121 radix-4 queries need at least 30,976 B of trace openings, over 30,720 B (Turn 1295, F18 audit)

This repository: 121 queries x 4 points per coset = 484 openings; at 512 bits each that is 247,808 bits = 30,976 B, 1.0083x of 30 KiB (30,720 B) and over 30 KB (30,000 B) too. At most 120 radix-4 queries fit 30 KiB (117 fit 30,000 B). With the two-offset layout (R7.10a) the floor doubles to 61,952 B. The bound counts only opened trace rows, so it is a lower bound, and it holds under the same 512-bit-row layout assumption as the column floor. The margin is thin: 256 B over 30 KiB.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — single-point opening floor of 7,744 B (Turn 1295, F21)

Catalog: opening the trace at a single point per query lowers the trace-data floor to 7,744 B (121 x 64 B)

This repository: 121 x 64 B = 7,744 B = 25.2% of 30 KiB. It is a lower bound on opened trace rows, not a measured proof: no Merkle paths, FRI layers, out-of-domain values or masks. Adding only the Merkle paths for 121 random openings in a 2^19-row binary tree, our closed form gives 1355.02 expected 32-byte hashes (Monte Carlo of 2,000 draws: mean 1354.891, range 1290-1401; they state 1355.02; their Turn 1299 wire has 1,351), so rows plus paths are about 51,105 B, 1.66x of 30 KiB, before any FRI layer. Fitting 30 KiB with 7,744 B of rows would need hashes of about 16.96 B. For scale, the catalog's 3,073,567 B figure (the Turn 1019 MPC-in-the-head prover; arithmetic on the catalog, not a measurement of ours) is 100.05x of 30 KiB and 396.9x of 7,744 B. So 7,744 B is correct as a floor, and sitoshi's own F21 says it is not a proof size. The FRI layers (their F22 sweep, which we did not rebuild) come on top.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — shared-position batches fit 30 KiB from n = 10 (Turns 1306-1316)

Catalog: R7.13d: the 30,720 B per-recovery target applies only to shared-position batches with n >= n_min; Turn 1310 measured totals {2: 244136, 3: 252808, 4: 259928, 8: 290112, 16: 352208}; the F23 audit asserts n_min = 10

This repository: From their measured totals (read from the F23 audit; the Rust wire that produced them was not run here), shared bytes are 228,160-229,576 B and each added statement costs 7,682.7 B on a least-squares fit, 61.3 B from the 7,744 B of rows. Solving shared/n + 7,744 <= 30,720 gives n >= 9.93 to 9.99, so n_min = 10; at n = 10 the worst panel is 30,701.6 B per recovery (184 B spare in total) and at n = 9 it is 33,252.4 B. The floor excludes masks, quotient and DEEP openings, so 10 is a lower bound; their bytes are measured by them, only the arithmetic is rebuilt here.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — round-8 SHA-512 state inversion of the 64-byte seed (Turn 1295)

Catalog: HMAC-SHA512('Bitcoin seed', seed): the state after round 8 is a bijection of the seed, inverted 2,048 + 512 times (2,048 real HMACs matched against hashlib, then 512 random states checked by running the rounds forward)

This repository: Own SHA-512 (matches hashlib on test messages) and own inverse, from the shift-register relation e(t+1) = a(t-3) + a(t+1) - T2(a(t), a(t-1), a(t-2)): 2048 of 2048 real seeds recovered from the round-8 state and the public chaining value, 512 of 512 arbitrary 512-bit states round-trip (so every state is reachable); controls: 64 of 64 wrong chaining values and 64 of 64 digest-as-state inputs give a different seed. The total is 2,560 inversions. What this shows is that seed -> round-8 state is a bijection of 512-bit values, which is what makes the round-8 row carry 512 bits. It is expected for a round function and not a preimage attack on HMAC-SHA512: the inversion is given the internal state and the public chaining value, while the HMAC output leaves 72 further rounds to undo with message words (64 schedule words from round 16 on) that depend on the whole seed. Their own text frames it the same way: it is used for the row floor.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — negative out-of-domain count in the mask gate (Turn 1300, R7.13)

Catalog: Red-Team SR1-F19 (Turn 1300): R7.11 conforms() takes ood_points = -49 as a gate of -12, so trace_masks = 0 conforms; R7.13 (Turn 1316) adds a strict gate in front: exact non-negative integers only (present in the R7.13 file)

This repository: Reimplemented from their text: gate h >= 2 x (4 x 121 + 10 k) is 968 at k = 0 and 988 at k = 1. The R7.11 and R7.12 reimplementations accept k = -49 with 0 masks (gate -12, real need 968), k = -1 with 948 masks (gate 948, real need 968, 20 private combinations leak), NaN and -inf; the R7.13 reimplementation rejects all of these and also booleans, floats and strings as counts. On 80 non-negative integer descriptors around every gate boundary it gives the same verdict as R7.12 (80 of 80), and in a 40,000-descriptor fuzz over odd types it accepted 1028 and none of them leaks or has a non-integer field. Credit: the Red-Team found it in commit 78b6aff0 and the Architect fixed it in commit 4ec18c84, 19 minutes later by the commit times (also closing F20). R7.11 and R7.12 are left as published; the fix is the R7.13 schema gate that runs before R7.12's check. This is checked by our reimplementation and by reading their code, not by running theirs.

Verdict: holds.

### `sit-bip-0501-scalar-public-seed-recovery` — Falcon keys and signatures under the four rounding modes (Turn 1294)

Catalog: Falcon-padded-512, liboqs 0.18.0-dev, 4 seeds x 4 rounding modes: signing from the archived key was rejected 12 times and key generation did not finish 12 times, all in the directed modes; round-to-nearest worked (4 of 4)

This repository: Our own test, liboqs 0.16.0 (not their version), 8 seeds, one fresh process per run, fixed random streams, verification at round-to-nearest, two builds. Native-double build (AVX2 code on this CPU): Falcon-512 and Falcon-padded-512 both generate and sign correctly at round-to-nearest (8 and 8 of 8); in the 3 directed modes key generation did not finish in 6 s in 24 and 24 of 24 runs (a 60 s probe also did not finish), and signing from the round-to-nearest key gave a signature that does not verify in 24 and 24 of 24 runs, so keys and signatures are not byte-identical across modes. Integer-emulated build (PQClean clean code): keys, signatures and signing from archived keys are byte-identical to round-to-nearest in every directed mode for both algorithms (all 8 seeds x 3 modes x 2 paths), and the native and emulated builds agree byte for byte at round-to-nearest. So their observation reproduces on a second liboqs version and on Falcon-512 as well as the padded variant, and it is a property of the native floating-point code path rather than of Falcon: the emulated reference code does not depend on the rounding mode. Their later scoped-rounding fix (Turn 1301) is not rebuilt here; a timeout is 'did not finish', not a proof of non-termination.

Verdict: holds.

### `sit-bip-0304-falcon-evaluation-committed-key` — evaluation-commitment length

Catalog: catalog pubkey_bytes 32

This repository: FE-1's public key in the catalog is the evaluation commitment K_E = SHA256(0xe1 || pack14(E)), a SHA-256 digest, so it is 32 bytes. It is not the 897-byte Falcon-padded-512 public key (liboqs 0.16.0 measures 897).

Verdict: holds.

### `sit-bip-0304-falcon-evaluation-committed-key` — signature width

Catalog: catalog sig_bytes 666

This repository: liboqs 0.16.0 Falcon-padded-512 signatures [666] bytes; public key 897. FE-1 keeps the 666-byte padded signature (FE-1.2 V1) and puts the recovered s1 in a separate witness item, not in sig_bytes.

Verdict: holds.

### `sit-bip-0304-falcon-evaluation-committed-key` — first-disclosure weight vs FD-1

Catalog: ~259 WU smaller than FD-1 for each Falcon first disclosure, with a CPU ratio below 1×

This repository: Same first-disclosure layout for both: 41 stripped bytes (164 WU), a 666-byte signature, a key item, a 34-byte script (32-byte commitment plus a 1-byte opcode) and a 33-byte one-leaf control block. With the proposal's 874-byte FD-1 frame the input is 1,780 WU. FE-1's shortest legal operand under the V2 coding (tag byte plus 512 coefficients at 9 bits each) is 577 bytes and 1,483 WU, which is 297 WU smaller. A 259 WU saving is an input of 1,521 WU, which is a 615-byte operand if the compact-size prefix is 3 bytes. The catalog's ~259 WU figure is a median over sitoshi's own operand sample (variable enc(s1) || tail lengths). Re-encoded here from FE-1.2 (auditor/rebuild/falcon_fe1.py; their sample is 16 random keys plus three printed lengths, and the benchmark files it reads are not published, so it cannot be re-encoded): 1,024 Falcon-padded-512 keys and signatures from liboqs 0.16.0 with a fixed randomness stream. Operands are 609-622 bytes, median 615 (T1069's printed 610/615/621 fall in that range). FE-1 inputs weigh 1,515-1,528 WU, so the saving against FD-1 is 252-265 WU with median 259. Every operand was accepted by an FE-1 verifier written from V1-V5 and every signature by stock liboqs. Rule: '~259' holds within 2% (5.18 WU).

Verdict: holds.

### `sit-bip-0304-falcon-evaluation-committed-key` — CPU ratio below 1×

Catalog: CPU ratio below 1×

This repository: auditor/rebuild/fe1_verify.c implements FE-1 verification from V1-V5 and a stock Falcon verifier on the same NTT, Keccak and SHA-256 code. Over 1,024 samples x 9 interleaved rounds on one host, the medians are FE-1 34.8 µs, the same-code stock verifier 28.9 µs (1.20x) and liboqs 0.16.0 OQS_SIG_verify 33.5 µs (1.04x). FE-1 trades the inverse transform for 512 field divisions and a SHA-256 over 897 bytes, so the ratio depends on how each is implemented. A plain implementation here does not get below 1×, but that neither confirms nor refutes the ratio measured with sitoshi's own C code (Turn 1069), which this repository does not run.

Verdict: unverifiable.

### `sit-bip-0304-falcon-evaluation-committed-key` — verify time

Catalog: catalog verify_ms_est 0.024

This repository: This repository's own FE-1 verifier (auditor/rebuild/fe1_verify.c) takes a median 0.035 ms on this host. No FE-1 implementation exists outside sitoshi's own code, so there is no reference implementation to time the 0.024 ms estimate against. Unlike the liboqs rows, this stays unverifiable rather than breaking.

Verdict: unverifiable.

### `sit-bip-0304-falcon-evaluation-committed-key` — 0xc4 is a soft fork

Catalog: catalog soft_fork true; FE-1 uses a new leaf version 0xc4, an unknown leaf version under BIP-341

This repository: /Satoshi:32.1.0/ regtest: a spend under unknown leaf version 0xc2 (same script, no signature) was mined by generateblock and refused only by relay policy ('Taproot version reserved for soft-fork upgrades'). BIP-341 applies that path to every unknown leaf version, including 0xc4, so giving 0xc4 FE-1 semantics is a soft fork: unupgraded nodes already accept such spends by the commitment alone.

Verdict: holds.

### `sit-bip-0304-falcon-evaluation-committed-key` — Turn 1085 compatibility model (4,368 transactions)

Catalog: catalog no longer states the 4,368-transaction compatibility result

This repository: The current entry no longer states it, so there is nothing to compare. For the record: 4,368 = 16 + 16² + 16³, every 1-, 2- and 3-input combination of 16 candidate inputs. The model compares reference-table readings against a 0xc2-only node, and the R2 draft (sit_bip_0304_r2_typed_reference_namespace.py) still describes it. A rebuild would need its 16 candidate inputs, which are generated from random liboqs keys and are not published as data.

Verdict: unverifiable.

## Files

- `series.json`: one record per change, with counts, the sitoshi SHA and input digests.
- `history/`: what changed at each record.
- `status.json`: whether the last run could read the catalog.
