# MAYO, CROSS and SQIsign: method

**None of MAYO, CROSS and SQIsign is a NIST standard.** NIST IR 8610 (May 2026, vendored at
`sources/upstream/nist/nist-ir8610.pdf`) moved MAYO and SQIsign to the third round of the additional
digital-signature process and eliminated CROSS (section 3.1: performance not different enough from SPHINCS+, and a
younger hardness assumption). Third-round candidates may still change their parameters. ML-DSA-44 (FIPS 204) and
Falcon-padded-512 (selected for FIPS 206 / FN-DSA) are timed in the same run so the numbers can be compared.

Which versions were measured:

- MAYO and CROSS: the code in liboqs 0.16.0, which is the second-round version.
- SQIsign_lvl1/3/5: the second-round submission, tag nist-v2.
- SQIsign-p324-3, -p500-27, -p664-17: the round-3 parameter sets (SQIsign spec v3.0), which so far exist only on
  unreleased liboqs main (pinned commit `c6afe36`). SQIsign-p324-3 is the set sitoshi's code calls, and the sizes
  measured here (83 B key, 200 B signature) match the sizes in sitoshi's fixture.

## Builds

`scripts/build_additional.sh` builds, without network access at run time after the clone:

| Library | Pin | Build |
| --- | --- | --- |
| liboqs | tag 0.16.0, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183` | `OQS_MINIMAL_BUILD` with MAYO-1/2/3/5, the six CROSS level-1 sets, ML-DSA-44, Falcon-padded-512; Release, Ninja |
| SQIsign | tag nist-v2, commit `91e9e464fe5400192d13e1f9240cbf180200a103` (github.com/SQISign/the-sqisign) | `SQISIGN_BUILD_TYPE=ref`, `GMP_LIBRARY=MINI`, Release |
| liboqs main | commit `c6afe364978323eedd045038c94035ecb00cec38` (0.18.0-dev, unreleased) | `OQS_MINIMAL_BUILD` with the three SQIsign sets; Release, Ninja |

liboqs 0.16.0 has no SQIsign. The nist-v2 code was timed in its plain reference build only. The liboqs-main build
picks SQIsign's broadwell code at run time when the CPU has ADX and BMI2 (this host does), so the round-3 rows
time optimized code and should not be compared directly with the nist-v2 reference rows.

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

- SQIsign has the smallest on-chain footprint of anything measured. Round-2 level 1: 65 B key, 148 B signature,
  158 vB per one-input spend, 248.1 days at 25% (Schnorr: 111 vB, 174.9 days). Round-3 level 1 (SQIsign-p324-3):
  83 B key, 200 B signature, 175 vB, 275.7 days. Its cost is time: 24.8 ms to sign and 3.2 ms to verify for
  SQIsign-p324-3 (optimized code), and 78.5 ms and 3.0 ms for the round-2 reference build, against 0.13 ms and
  0.06 ms for MAYO-1.
- MAYO-1 is 574 vB (903.9 days); MAYO-2 trades a 186 B signature for a 4,912 B key and ends up larger (1,380 vB).
- CROSS has tiny keys (54 to 77 B) but 9 to 18 kB signatures: 2,359 to 4,732 vB.
- No scheme fits a P2WSH spend today: every signature is above the 80-byte stack-item limit. MAYO-2 and MAYO-5
  witnessScripts also exceed 3,600 bytes, and MAYO, ML-DSA and Falcon keys exceed the 520-byte push limit.

## Not verified here

- Security of any parameter set. Third-party trackers report new attacks on some MAYO parameter sets in 2026 (for
  example ePrint 2026/2247 and 2026/2444, as summarised by the PQShield "NIST Signatures Zoo"); this repository
  measures sizes and time only and has not checked those estimates.
- Round-3 MAYO parameters: liboqs 0.16.0 ships the round-2 MAYO sets; no round-3 MAYO build was measured.
- SQIsign optimized builds of the nist-v2 code, and the round-3 sets in a plain reference build.
