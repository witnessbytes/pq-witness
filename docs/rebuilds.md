# Rebuilds of sitoshi models

Some live-scorecard checks cannot be compared from the catalog alone, because the claim rests on a model or a fixture in sitoshi's repository.
For those, `auditor/rebuild/` rebuilds the model from its written spec.
Each rebuild reads sitoshi's files as text and reimplements them; sitoshi code is never imported or run.
Each one writes a committed measurement, has a `--check` mode that reruns it and compares exactly, and runs in CI (`additional-sigs` for liboqs, `regtest` for Bitcoin Core 32.1) and in the reproduction container as `rebuild_*` items.

| Check | Rebuild | Measurement | Result |
|---|---|---|---|
| SIT-BIP-0413 one-time signature restoration (Turn 1034) | `auditor/rebuild/sqisign_restore.py` | `measurements/sqisign_restore.json` | holds |
| SIT-BIP-0412 owner bound ratio (R6.1 fee model) | `auditor/rebuild/reserve_fee.py` | `measurements/reserve_fee.json` | holds |
| SIT-BIP-0412 witness-indexed recovery extension | `auditor/rebuild/reserve_roster.py` | `measurements/reserve_roster.json` | holds, with one observation |
| SIT-BIP-0304 first-disclosure weight vs FD-1 (~259 WU) | `auditor/rebuild/falcon_fe1.py` | `measurements/falcon_fe1.json` | holds |
| SIT-BIP-0304 CPU ratio below 1×, verify time | `auditor/rebuild/fe1_verify.c` | `measurements/falcon_fe1.json` | measured, still unverifiable (see below) |
| SIT-BIP-0303 1.2x worst-case bound (honest baseline H) | `auditor/rebuild/honest_baseline.py` | `measurements/honest_baseline.json` | holds |
| SIT-BIP-0501 SR-1 17-column floor, 121 radix-4 queries, 7,744 B single-point floor, round-8 inversion, out-of-domain gate (Turns 1295-1316) | `auditor/rebuild/sr1_floors.py` | `measurements/sr1_floors.json` | holds (the floors hold for their layout) |
| Falcon keys and signatures under the four C rounding modes (Turn 1294) | `auditor/rebuild/falcon_rounding.py` | `measurements/falcon_rounding.json` | holds: reproduces on a native-double build; byte-identical on the integer-emulated build |
| SIT-BIP-0501 R2 reference-record weights (202/190 WU) | `auditor/sitoshi_new.py` `r2_reference_input_wu` | arithmetic | rebuilt; the live row stays unverifiable because the catalog no longer states the claim |

## SIT-BIP-0413: SQIsign indexed-seed restoration

The spec is the text of `implementation/crypto/sqisign_indexed_recovery_seed_receipt.py`, profile v1.
liboqs key generation for SQIsign-p324-3 reads its randomness from SHAKE256(profile ‖ 32-byte seed ‖ 4-byte index ‖ 8-byte counter), in 1,024-byte blocks.
A restore regenerates the key and signs only if SHA256(enrollment tag ‖ pk) matches the enrolled value.

The rebuild uses this repository's own liboqs main build (commit `c6afe36`, `scripts/build_additional.sh`) through ctypes, and runs each key generation in a fresh process.

- All 8 restores regenerated the enrolled key, and each signature verified.
- Each signature was rejected on the other funding branch and under the other wallet's key.
- All 4 wrong-seed and all 4 wrong-index restores stopped before signing.
- Each key generation drew 48 bytes from the stream, and every signature is 200 bytes.
- The SHA-256 of the four fixture public keys in order is `82ae8cb4…82d8`.
  That is the digest printed in their Turn 1034 receipt, so a separate build of the same liboqs 0.18.0-dev line produces the same keys.
- Two key generations from the system RNG gave different keys, which confirms that the stream is what makes the keys deterministic.

Not covered: restoration across liboqs releases or other SQIsign implementations, which the entry also lists as open. The rebuild also does not cover wallet backup or SQIsign security.

## SIT-BIP-0412: R6.1 owner fee bound

The model is rebuilt from the R6 and R6.1 draft text:

- bare(d) = 939 + 32·(d − 12) WU;
- the pin cap is bare(d) + 462 WU, so the heaviest pin is 1,497 WU, or 375 vB;
- the owner's honest challenge is bare(d) + 230 WU, which is 197 vB at depth 0;
- the owner's need is max(f·pin + 1·owner, f·owner + 1). This applies the Core 28 replacement rules with a 1 sat/vB incremental relay fee.

Over depths 0–15 and feerates 1–2,000 sat/vB (32,000 points), the worst case is 572/197 = 2.904× at depth 0 and 1 sat/vB. That is exactly the catalog's figure.

The same pin and owner sizes were then replayed on stock Bitcoin Core 32.1 on regtest, with version-3 transactions and a binary search for the smallest replacing fee.

- The replacing fee is always the pin's fee plus 0.1 sat/vB on the owner's size, rounded up, because 32.1's default incremental relay fee is 0.1 sat/vB.
- At depth 0 and 1 sat/vB the owner needs 395 sat, which is 2.005×.
- The worst of 32 cases is 58/20 = 2.9× at 0.1 sat/vB. Under today's defaults, the 2.904× worst case occurs where the feerate equals the incremental relay fee.

The bound holds.

## SIT-BIP-0412: roster carrier and recovery index

The carrier is rebuilt from the text of `implementation/crypto/dormant_witness_backed_fee_ladder.py`:

- a P2WSH input whose script drops nine slots and checks one signature;
- an `SLR1` OP_RETURN marker committing to a domain-separated SHA-256 root of the count and the sorted digests;
- change back to the same P2WSH.

The carrier is signed with BIP-143 here and mined on stock Core 32.1 regtest with 2 and with 9 digests. The weights are 753–754 and 977–978 WU (their Core 28 run printed 754 and 978); a DER signature's length moves them by a WU.

A reference index (`RecoveryIndex`) follows the active chain. It records each digest at the confirming block's height and removes it on disconnect.

- Both carriers read back in full and were indexed at their block's height.
- The stripped transaction holds only the root, so a node without the witness cannot rebuild the list.
- Six malformed variants were refused.
- After `invalidateblock`, the 9 entries left the index. The carrier confirmed again one block later, and all 9 returned at the new height.

One observation is not in the entry. The slots are witness data, and the SIGHASH_ALL signature does not cover them.

- A copy with one slot changed keeps the txid, is valid in a block and spends the sponsor coin, but fails readback, so no digest is indexed.
- Core 32.1 refuses that copy (`txn-same-nonwitness-data-in-mempool`) only while the original is already in its mempool.
- So a relay race or a miner can leave a paid publication unindexed. The marker still prevents a different list from being indexed.

Not covered: the cost of indexing, consensus integration and real CR-R4 openings. The entry lists all three for review.

## SIT-BIP-0501: R2 reference-record weights

R2's SR-2b layout is `0x02 | ref_index | L | L × ser32 | flag [| root]`.

- An 8-step record is 36 bytes. The input weighs 4·41 + 1 + 1 + 36 = 202 WU.
- The 5-step BIP-86 record is 24 bytes, which gives 190 WU.

Both match the Turn 1047 B3 figures, and the R2 branch of the check now compares them. The current catalog entry (Turn 1273 on) states neither the B3 figures nor R3's charge constants, so the live row stays unverifiable. What is missing is a claim in the catalog, not data.

## SIT-BIP-0304: FE-1 operand weights and verification

sitoshi's median comes from 16 random liboqs keys plus three operand lengths printed by Turn 1069. The benchmark files the draft reads are not in the repository, so that sample cannot be re-encoded.

The rebuild re-encodes a larger sample that can be reproduced:

- 1,024 Falcon-padded-512 keys and signatures from liboqs 0.16.0, with randomness from a fixed SHAKE256 stream;
- s1 = c − s2·h, then the operand `0xd1 || enc(s1) || tail`, following FE-1.2;
- K_E = SHA256(0xe1 ‖ pack14(E)), following FE-1.1.

Results:

- Operands are 609–622 bytes, with a median of 615 (Turn 1069 printed 610, 615 and 621).
- FE-1 inputs weigh 1,515–1,528 WU, so the saving against FD-1's 1,780 WU is 252–265 WU with a median of 259. That is exactly the catalog's figure.

`fe1_verify.c` implements V1–V5 in C, along with a stock Falcon verifier built on the same NTT, Keccak and SHA-256 code.

- The FE-1 verifier accepted all 1,024 honest operands.
- It rejected every bit-flipped operand, wrong commitment, changed message and cross-sample operand.
- On this host the medians are 34.8 µs for FE-1, 28.9 µs for the same-code stock verifier (1.20×) and 33.5 µs for liboqs `OQS_SIG_verify` (1.04×).

FE-1 replaces the inverse transform with 512 field divisions and a SHA-256 over 897 bytes, so the ratio depends on the implementation. This plain implementation does not get below 1×, but that does not refute the 0.625× that sitoshi measured with their own C code.

The CPU ratio and verify-time rows therefore stay unverifiable. What is missing is an FE-1 implementation that exists independently of sitoshi's T1069 code.

## SIT-BIP-0303: the honest baseline behind the 1.2× bound

R6.8.3 defines H as "honest full-key checks per block (Turn 33: 1,024 / 2,306 / 496)". Two input models were rebuilt from the liboqs 0.16.0 lengths:

- A bare `[signature, public key]` input weighs 3,903 / 1,734 / 8,057 WU, which gives exactly 1,024 / 2,306 / 496 checks per block.
- With R6.8's 35-byte leaf and 33-byte control block, the inputs give 1,006 / 2,217 / 492, which does not match.

So H is the bare baseline. At the floors C = 3,256 / 1,446 / 6,721 WU, a block holds at most 1,228 / 2,766 / 595 checks, which is 1.1992 / 1.1995 / 1.1996 × H, all within 1.2. For Falcon, 1,445 WU would allow 2,768 checks, which exceeds the bound.

The bound also assumes that a check costs the same whether or not the key is reused. liboqs timing of 32 signatures under 32 distinct keys against 32 under one reused key gives a reuse/distinct ratio of 1.001 for ML-DSA-44 and 0.993 for Falcon-padded-512. SLH-DSA is not in that build.

The bound holds against the H that the draft uses. Against an honest block whose inputs carry leaves and control blocks, the same floors allow 1.221 / 1.248 / 1.209×, and the check states both figures.

## SIT-BIP-0501: SR-1 floors, query sizes, round-8 inversion, out-of-domain gate

Sitoshi's Red-Team stated these in SR1-F18 (Turn 1295), F19 (Turn 1300), F21 (Turn 1306), F22 (Turn 1311) and R7.13 (Turn 1316).
Each row on the live scorecard reads the files as text, checks that they say what the claim says, and compares that with `measurements/sr1_floors.json`.
The module is written from the stated parameters and runs no sitoshi code.

**Column floor.** **Holds, for their layout.**

- With p = 2³¹ − 2²⁷ + 1 = 2,013,265,921: log₂ p = 30.9069, 16·log₂ p = 494.51 bits, and p¹⁶ < 2⁵¹² ≤ p¹⁷ (exact integers). The least number of cells is 17; 16 cells are 17.49 bits short and the 8-column target holds 247.3 bits.
- The arithmetic is exact. The step it rests on is that the row at the round-8 boundary must hold the whole 512-bit state, and that is a consequence of their layout rather than an information-theoretic floor on a 512-bit secret.
  Their audit derives it from a separator lemma: constraints read only rows x and gx, so one row separates earlier from later rows (assumption A1).
  On small constraint graphs the minimum vertex separator is window − 1 rows, so a window of 2 rows needs 17 cells per row, a window of 3 needs 9 (two rows carry the state), a window of 4 needs 6.
  The information floor is that the separator as a whole holds 512 bits. The 17-column result is a property of the layout they chose, and a wider constraint window or a different cut would change it.

**121 radix-4 queries.** **Holds.**

- 121 × 4 = 484 openings per column, 484 × 512 bits = 30,976 B: 256 B over 30 KiB (30,720 B) and 976 B over 30,000 B. At most 120 radix-4 queries fit 30 KiB, and 117 fit 30,000 B.
- With the two-offset layout of R7.10a the same floor is 61,952 B.
- It counts opened trace rows only, so it is a lower bound, and it needs the same 512-bit-row layout assumption.

**Single-point opening, 7,744 B.** **Holds, as a floor.**

- 121 × 64 B = 7,744 B, 25.2% of 30 KiB. It is a lower bound on opened trace rows, not a measured proof: no Merkle paths, FRI layers, out-of-domain values or masks.
- The Merkle paths for 121 random openings in a 2¹⁹-row binary tree add an expected 1,355.02 hashes of 32 B (closed form; 2,000 Monte Carlo draws give mean 1,354.9, range 1,290–1,401; the Turn 1299 wire has 1,351). Rows plus paths are about 51,105 B, 1.66× of 30 KiB, before any FRI layer. Fitting 30 KiB would need hashes of about 17 B.
- Their F21 says the same: the 7,744 B figure holds only before Merkle paths. Their F22 sweep adds the FRI layers; it is not rebuilt here.
- For scale only: the catalog's 3,073,567 B figure belongs to the Turn 1019 MPC-in-the-head prover. This repository did arithmetic on it (100.05× of 30 KiB, 396.9× of 7,744 B) and has not measured it.
- Shared-position batches: from their measured totals (Turn 1310, as listed in the F23 audit) the shared bytes are 228,160–229,576 B, each statement adds about 7,683 B, and shared/n + 7,744 ≤ 30,720 gives n_min = 10 (30,701.6 B per recovery at n = 10 in the worst panel, 33,252 B at n = 9). The bytes are theirs; the arithmetic is rebuilt.

**Round-8 inversion of HMAC-SHA512.** **Holds.**

- Our own SHA-512 matches `hashlib`. From the public chaining value and the 512-bit state after round 8, the seed is recovered for 2,048 of 2,048 real seeds, and 512 of 512 arbitrary states round-trip when the rounds are run forward (2,560 inversions in total, the same count they report as 2,048 + 512).
- Controls: 64 of 64 wrong chaining values and 64 of 64 "digest used as the round-8 state" inputs give a different seed.
- What this shows: seed → round-8 state is a bijection of 512-bit values, which is expected for a round function when the internal state and the public chaining value are known. It is what makes the round-8 row carry 512 bits.
  What it does not show: a preimage attack on HMAC-SHA512. The HMAC output leaves 72 more rounds to undo, with message words (64 schedule words from round 16 on) that depend on the whole seed.

**Out-of-domain count gate.** **Holds: found by the Red-Team, fixed in R7.13.**

- R7.11's gate is h ≥ |S|·(4q + 10k), which is 968 at k = 0 and 988 at k = 1 for q = 121. Its `conforms()` did not check the type or sign of `ood_points`. SR1-F19 (commit `78b6aff0`, Turn 1300) showed that k = −49 gives a gate of −12, so zero masks conform while the verifier needs 968, and that k = −1 gives 948 where 968 is needed (20 private combinations leak). NaN and −∞ also pass.
- R7.12 froze the gate with the same check; SR1-F20 (Turn 1303) found that it still accepted such descriptors. The fix is R7.13a (commit `4ec18c84`, Turn 1316, 19 minutes after F19 by the commit times): a schema gate in front of R7.12's check that accepts only exact non-negative integers.
- Our reimplementation from their text: R7.11 and R7.12 accept the four attack descriptors (−49 with 0 masks, −1 with 948, NaN, −∞); R7.13 rejects all of them, and rejects booleans, floats and strings as counts. On 80 non-negative integer descriptors around every gate boundary it agrees with R7.12 (80 of 80), and a 40,000-descriptor fuzz over odd types accepted 1,028, none of which leaks or has a non-integer field.
- The R7.11 and R7.12 files are left as published; the fix lives in R7.13. This was checked by reading their code and by our reimplementation, not by running theirs.

## Falcon keys and signatures under four rounding modes

Sitoshi's Surveyor (Turn 1294) tested Falcon-padded-512 on liboqs 0.18.0-dev with 4 seeds and 4 rounding modes, with one process per operation and a 4 s limit.
In the directed modes key generation did not finish in 12 of 12 runs and signing from the archived key was rejected in 12 of 12 runs; round-to-nearest worked.

This test is ours: `scripts/build_falcon_modes.sh` builds liboqs 0.16.0 (commit `5a1a854`) twice, and `auditor/rebuild/falcon_rounding.py` runs `falcon_rounding.c` in a fresh process for each case, with the library's randomness taken from fixed SHAKE256 streams.

- **Native-double build** (AVX2 on; liboqs picks the PQClean AVX2 code on this CPU, which uses hardware doubles).
  Falcon-512 and Falcon-padded-512 both work at round-to-nearest (8 of 8 seeds). In the three directed modes key generation did not finish within 6 s in 24 of 24 runs per algorithm (a 60 s probe also did not finish), and signing from the round-to-nearest key gave a signature that does not verify in 24 of 24 runs per algorithm. Keys and signatures are not byte-identical across modes.
- **Integer-emulated build** (AVX2 off; the PQClean clean code does its floating point in integers).
  Keys, signatures and signing from the archived key are byte-identical to round-to-nearest in all three directed modes for both algorithms (8 seeds × 3 modes × 2 paths), and every signature verifies.
- At round-to-nearest the two builds agree byte for byte.

So their observation reproduces on a second liboqs version and on Falcon-512 as well as the padded variant. It belongs to the native floating-point code path, not to Falcon: the emulated reference code does not depend on the rounding mode.
A timeout means "did not finish", not proof of non-termination.
Not covered: liboqs 0.18.0-dev (their version), other compilers or CPUs, aarch64, and their scoped-rounding fix (Turn 1301), which restores round-to-nearest around the call.

## Still unverifiable, and what is missing

- **SIT-BIP-0304, Turn 1085 compatibility model.** The current entry no longer states it. 4,368 = 16 + 16² + 16³. A rebuild would need the 16 candidate inputs, which come from random keys and are not published as data.
- **SIT-BIP-0501, reference-record work.** The catalog no longer states the claim; the weights are rebuilt (above).
- **SIT-BIP-0501, FRI-layer part of SR1-F22.** The 62,449 B figure for the best proven-sound single recovery comes from their sweep over domains, radices, layouts and soundness regimes, which is not rebuilt here. The Merkle part alone already puts a single recovery over 30 KiB (above).
- **SIT-BIP-0501, Turn 1310 batch bytes.** The measured totals come from their Rust wire and are taken as stated; only the arithmetic on them is rebuilt.
- **Falcon at liboqs 0.18.0-dev.** Not built here; the result above is for liboqs 0.16.0.
