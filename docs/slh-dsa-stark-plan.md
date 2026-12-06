# SLH-DSA STARK: what was built, what was not, and the plan

Status as of 2026-12-05. Measured results are marked "measured" and come from
`measurements/slh_stark.json`. Everything marked "estimate" is arithmetic or
a guess from those measurements and has not been run.

## Not to be confused

`measurements/stark.json` is a Lamport+ hash-based proxy, NOT an SLH-DSA
STARK. Its numbers are proxy estimates. This document is about the real
SLH-DSA work.

## Measured (partial scope)

One SLH-DSA-SHA2-128s signature, produced by liboqs 0.16.0, verified by the
RustCrypto `slh-dsa` 0.1.0 crate inside the RISC Zero zkVM 3.1.0 with the
accelerated SHA-256 patch, CPU proving only.

| Quantity | Value (measured) |
| --- | --- |
| zkVM cycles | 5,242,880 total, 4,664,503 user, 10 segments at po2 = 19 |
| Proof (composite receipt, bincode) | 2,681,836 bytes |
| Prove time | 993.9 s, one run |
| Verify time | median 168.6 ms over 7 runs |
| Tampered message | guest returns accepted = false (execution only) |

## Options checked

| Option | Licence | Install on this box | Outcome |
| --- | --- | --- | --- |
| RISC Zero zkVM (local CPU prover) | Apache-2.0 | `rzup` installed; host builds with the toolchain RISC Zero ships | Used. Works, slow, memory hungry |
| Winterfell (already used for the Lamport+ proxy) | MIT | cargo | Has no SHA-256 AIR. A real SLH-DSA proof needs a hand-written SHA-256 compression AIR plus the WOTS+, FORS, and hypertree logic. Not attempted |
| Plonky3 / stwo | Apache-2.0 | cargo | Same gap: they are proof systems, not SLH-DSA verifiers. Not attempted |
| SP1 | MIT / Apache-2.0 | Not tried | Would be a comparison to RISC Zero, not a different kind of result |

## Update

Items 1 and 2 below now have measurements: see `docs/slh-dsa-stark-aggregation.md` and
`measurements/slh_stark_multi.json` (succinct receipt 223,538 B at N = 4 and 223,634 B at N = 16, same 222,668 B seal; N = 64 cycles measured by the executor, proof projected).

## Plan (estimates, not run)

1. Succinct receipt: the same guest with `ProverOpts::succinct()` should give a
   constant-size receipt (RISC Zero documents on the order of 200 kB; estimate,
   not measured here). Prove time grows by the lift and join steps (estimate: tens of
   minutes more on this host).
2. N = 16 and N = 64: cycle count scales about linearly with N (estimate:
   about 75 M and 300 M cycles), so this host would need hours and more RAM
   than it has. A segment-parallel run on a larger machine, or a batch of
   independent proofs joined into one receipt, is the way to measure it.
3. Hand-written AIR: SHA-256 compression constraints plus WOTS+ chains, FORS
   trees, and 7 hypertree layers. This is the route to a proof an order of
   magnitude smaller than a general zkVM. Estimate: weeks of work, and it needs
   an independent review before any number is quoted.
4. Bitcoin fit: none of the above says how a proof would be carried or
   checked by consensus. That needs a separate design and is outside this
   repository's measurements.
