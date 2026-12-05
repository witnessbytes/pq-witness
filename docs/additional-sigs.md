# MAYO, CROSS and SQIsign: method

MAYO, CROSS and SQIsign are candidates in NIST's additional digital-signature process (round 2 at the time of
measurement). **They are not NIST standards**, and parameter sets can still change. ML-DSA-44 (FIPS 204) and
Falcon-padded-512 (selected for FIPS 206 / FN-DSA) are timed in the same run so the numbers can be compared.

## Builds

`scripts/build_additional.sh` builds, without network access at run time after the clone:

| Library | Pin | Build |
| --- | --- | --- |
| liboqs | tag 0.16.0, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183` | `OQS_MINIMAL_BUILD` with MAYO-1/2/3/5, the six CROSS level-1 sets, ML-DSA-44, Falcon-padded-512; Release, Ninja |
| SQIsign | tag nist-v2, commit `91e9e464fe5400192d13e1f9240cbf180200a103` (github.com/SQISign/the-sqisign) | `SQISIGN_BUILD_TYPE=ref`, `GMP_LIBRARY=MINI`, Release |

liboqs 0.16.0 has no SQIsign, so SQIsign is timed with its own reference code. Only the plain reference build
was timed; the optimized and broadwell builds are faster and were not measured.

## Timing

- liboqs schemes: the existing `auditor/bench/oqs_bench.c` harness, linked against the second liboqs build.
- SQIsign: `auditor/bench/sqisign_bench.c`, which calls the NIST API (`crypto_sign_keypair`, `crypto_sign`,
  `crypto_sign_open`) with `CLOCK_MONOTONIC`, pinned to CPU 0, one discarded warm-up run. Every run also flips one
  bit of the signature and checks that verification fails.
- Medians are reported. Run counts are in the measurement file (31 for fast schemes, down to 7 for SQIsign level 5).
- `make additional-sigs-measure` re-times; `make additional-sigs` only rebuilds the report from
  `measurements/additional_sigs.json`.

Timings depend on the host (recorded in the file). Sizes do not.

## Block space

`auditor/additional_cost.py` reuses the model in `auditor/migration_cost.py` (same census of 56,704,950 outputs,
one input and one 34-byte output per transaction, 3,999,432 usable WU per block, 600-second blocks, 25% of block
space). Two witness layouts:

- **leaf**: a P2MR / tapscript-style leaf, witness `<sig> <pubkey> <leaf script: 1 B hypothetical OP_PQCHECKSIG> <control 33 B>`;
- **p2wsh**: `<sig> <witnessScript = push(pubkey) OP_PQCHECKSIG>`, checked against today's Bitcoin Core 32.1 policy:
  80-byte P2WSH stack items, 3,600-byte witnessScript, and the 520-byte consensus element limit.

OP_PQCHECKSIG does not exist; its 1-byte size is an assumption shared with `reports/migration_cost.md`. The
ML-DSA-44 and Falcon rows reproduce that report's figures (1,635.6 and 781.4 days).

## Results (from reports/additional_sigs.md)

- SQIsign level 1 has the smallest on-chain footprint of anything measured: 65 B key, 148 B signature,
  158 vB per one-input spend, 248.1 days at 25% (Schnorr: 111 vB, 174.9 days). Its cost is time: 78.5 ms to sign
  and 3.0 ms to verify in the reference build, against 0.13 ms and 0.06 ms for MAYO-1.
- MAYO-1 is 574 vB (903.9 days); MAYO-2 trades a 186 B signature for a 4,912 B key and ends up larger (1,380 vB).
- CROSS has tiny keys (54 to 77 B) but 9 to 18 kB signatures: 2,359 to 4,732 vB.
- No scheme fits a P2WSH spend today: every signature is above the 80-byte stack-item limit. MAYO-2 and MAYO-5
  witnessScripts also exceed 3,600 bytes, and MAYO, ML-DSA and Falcon keys exceed the 520-byte push limit.
