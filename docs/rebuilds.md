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
