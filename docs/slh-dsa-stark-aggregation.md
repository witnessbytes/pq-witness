# N SLH-DSA signatures in one zkVM proof: measured cost and scaling

Status: 2026-12-05. Record: [`measurements/slh_stark_multi.json`](../measurements/slh_stark_multi.json).
Code: [`zkvm/slh-dsa-risc0-multi/`](../zkvm/slh-dsa-risc0-multi/). Every number below is labeled
**measured** (printed by the host on this machine), **exact** (deterministic: a rerun must give the same value),
**projection** (computed from measured points, never run) or **arithmetic** (sizes divided against references).

This is not the Lamport+ proxy in `measurements/stark.json` (a Lamport+ hash-based proxy, NOT an SLH-DSA STARK).

## What is proved

The guest runs the RustCrypto `slh-dsa` 0.1.0 verifier on N SLH-DSA-SHA2-128s signatures (FIPS 205, empty context).
Each signature has its own liboqs 0.16.0 key pair and its own 32-byte message (`vectors.txt`, 64 lines). The
journal is `(N, SHA-256(pk_0 || msg_0 || ... || pk_{N-1} || msg_{N-1}), all_ok, accepted[])`. A verifier that holds
the keys and messages recomputes the digest, checks the receipt against the guest image id, and reads `all_ok`.
The receipt replaces the N signatures; it does not replace the keys or messages.

RISC Zero zkVM 3.1.0 (r0vm 3.1.0), CPU only, segment size 2^19 cycles (2^20 ran out of memory on this host).
Two receipts from one run: the **composite** receipt (one STARK per segment) and the **succinct** receipt made from
it by RISC Zero's recursion (`compress` to `ProverOpts::succinct()`: lift every segment, join pairwise, resolve).
Both were verified 7 times; the succinct journal equals the composite journal.

Host: Intel Xeon (KVM), 8 logical CPUs, 16 GB RAM, no GPU, shared with other jobs. Prove times are one run each,
not benchmark medians.

## Measured

Executor (exact; `make repro-risc0-multi` compares these):

| N | user cycles | segments | padded cycles | journal bytes |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 4,645,633 | 10 | 5,242,880 | 144 |
| 4 | 17,589,171 | 37 | 19,398,656 | 156 |
| 16 | 71,383,345 | 150 | 78,643,200 | 204 |
| 64 | 284,075,895 | 596 | 312,475,648 | 396 |

Least squares over those four points: 4,437,419 user cycles per signature plus 128,364 (largest residual 1.7%, at
N = 1). Cycles and segments grow linearly in N. Tampered runs (last message byte flipped) give `all_ok = false` with
N - 1 accepted at N = 4 and N = 16 (executor only; no proof of a rejection was made).

Proofs (measured, one run each):

| N | segments | composite receipt | composite prove | composite verify (median of 7) | succinct receipt | compress (lift + join) | succinct verify (median of 7) | peak RSS (host + r0vm) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 37 | 9,920,798 B | 3,640.4 s | 535.7 ms | 223,538 B | 903.8 s | 12.4 ms | 4.83 GB (4,832,536 KiB) |

Per-segment rates at N = 4: 98.4 s to prove, 24.4 s to lift and join, 268,130 receipt bytes. The composite receipt
is about 268 kB per segment, so it grows with N. The succinct receipt is a single recursion seal (222,668 B) plus the
claim and journal; its seal does not depend on N.

## Per signature against block-space references

Arithmetic: receipt bytes / N. "vB" treats the receipt as witness data (1 WU per byte, 4 WU per vB). No Bitcoin
rule accepts a zkVM receipt in place of signatures today; this only compares sizes. References from this
repository: raw SLH-DSA-SHA2-128s signature 7,856 B (`measurements/liboqs.json`); one-input SLH-DSA P2MR spend
2,077 vB, of which 7,931 B witness; P2TR key-path spend 111 vB (`reports/migration_cost.json`).

| N | receipt | bytes / sig | vB / sig (witness) | vs raw sig | vs SLH P2MR spend | vs P2TR spend | label |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 4 | composite | 2,480,200 | 620,050 | 315.7x | 298.5x | 5,586x | measured |
| 4 | succinct | 55,885 | 13,971 | 7.11x | 6.73x | 125.9x | measured |
| 16 | succinct | 13,974 | 3,494 | 1.78x | 1.68x | 31.5x | projection (run in progress) |
| 64 | succinct | 3,497 | 874 | 0.445x | 0.421x | 7.88x | projection |

Break-even (arithmetic on the measured 223,538 B succinct receipt, 4 more journal bytes per signature): smaller
per signature than a raw SLH-DSA signature from N = 29; smaller than a whole one-input SLH-DSA P2MR spend from
N = 27; smaller than a P2TR key-path spend only from N = 509. The composite receipt is never smaller per signature
(about 2.5 MB per signature at every N) and does not fit a standard transaction (400,000 WU) or a block.

## Projected, not run

`projections` in the record. Segments and padded cycles come from the measured executor runs (exact); time and
composite size scale the measured N = 4 per-segment rates by segment count; the succinct size is the measured one
plus journal growth. Memory is set by the segment size, not N, because segments are proved one at a time.

| N | segments (measured) | composite prove | compress | composite receipt | succinct receipt | peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 150 | 14,758 s (4.1 h) | 3,664 s (1.0 h) | about 40.2 MB | about 223,586 B | about 4.8 GB |
| 64 | 596 | 58,640 s (16.3 h) | 14,558 s (4.0 h) | about 159.8 MB | about 223,778 B | about 4.8 GB |

N = 64 fits in memory on this host but would take about 20 hours of all 8 cores, so it was not run. N = 16 was
running at the time of writing; see the record for its status.

## What this does and does not show

- It is a general-purpose zkVM running an unaudited Rust verifier. A hand-written SLH-DSA AIR would be much
  cheaper to prove; none was built.
- Proving is linear in N and slow on a CPU: about 15 minutes per signature here (composite plus compress).
- The succinct receipt is constant-size, so per-signature size falls as 1/N. Where it crosses the references
  above is arithmetic, not a consensus design: carrying a receipt in a transaction, binding it to the spent
  outputs, and paying for its verification are all outside this measurement.
- Not attempted: the Groth16 wrap (RISC Zero's STARK-to-SNARK step needs its x86 Docker image or a GPU path),
  more than one prove run per N, and a proof of a rejected signature.

## Rerun

```bash
cd zkvm/slh-dsa-risc0-multi && cargo build --release --locked   # RISC Zero toolchain, see the crate README
./run_prove.sh 4 /tmp/run/n4                                     # about 75 minutes on 8 cores, about 4.8 GB
for n in 1 4 16 64; do ./target/release/host vectors.txt $n exec > /tmp/run/exec_$n.json; done
auditor slh-stark-multi --run-dir /tmp/run
make repro-risc0-multi          # container: executor rows exact
make repro-risc0-multi-prove    # also N=4: cycles and receipt sizes exact, memory within 1.5x, times in the 0.5x-2x band (reported)
```
