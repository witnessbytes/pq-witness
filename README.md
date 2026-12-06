# pq-witness

[![repro](https://github.com/witnessbytes/pq-witness/actions/workflows/repro.yml/badge.svg)](https://github.com/witnessbytes/pq-witness/actions/workflows/repro.yml)
[![tests](https://github.com/witnessbytes/pq-witness/actions/workflows/ci.yml/badge.svg)](https://github.com/witnessbytes/pq-witness/actions/workflows/ci.yml)
[![live-scorecard](https://github.com/witnessbytes/pq-witness/actions/workflows/live-scorecard.yml/badge.svg)](reports/live/latest.md)
[![sitoshi live](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fwitnessbytes%2Fpq-witness%2Fmain%2Freports%2Flive%2Fbadge.json)](reports/live/latest.md)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **PROXY NOTICE: the STARK row in this repository is a Lamport+ hash-based proxy, NOT an SLH-DSA STARK.**
> Numbers derived from it (proof size, prove time, verify time) are proxy estimates, not SLH-DSA measurements, and the scorecard does not count them as measured. See [Proxy and real SLH-DSA proof](#proxy-and-real-slh-dsa-proof).

pq-witness checks claims about post-quantum Bitcoin proposals against things that can be run: Z3 models, a stock
Bitcoin Core 32.1 node on regtest, pinned mainnet transactions, liboqs 0.16.0 timings and a RISC Zero proof. Every
claim gets one verdict: **holds**, **breaks** or **unverifiable** (not measured here). Each verdict names the file
and the command behind it. Numbers that were not measured are labeled as inputs or estimates.

## Reproduce in one command

```bash
scripts/repro.sh        # or: make repro. Needs podman or Docker and network access for the first build.
```

This builds a pinned container (base image by digest, packages by version and hash, liboqs and sitoshi by commit,
Bitcoin Core 32.1 by SHA-256 and builder GPG signatures), then runs the tests and every deterministic measurement with
the network disabled, and compares each result with the committed files. See [docs/REPRODUCE.md](docs/REPRODUCE.md).

## Results at a glance

| Audit | Result | Where |
| --- | --- | --- |
| Hash-locked spends without a soft fork (QSB, PQSB) | 14 claims: 9 hold, 3 break, 2 unverifiable | [`reports/hashlock_scorecard.md`](reports/hashlock_scorecard.md), [`docs/hashlock-audit.md`](docs/hashlock-audit.md) |
| sitoshi catalog at pinned commit `d61d1df` | 35 checks: 23 hold, 3 break, 9 unverifiable | [`reports/sitoshi_scorecard.md`](reports/sitoshi_scorecard.md) |
| sitoshi catalog at its latest `main`, rerun every 6 hours | Coverage, hold/break/unverifiable totals and the sitoshi commit are those of the latest live record — see the badge and [`reports/live/latest.md`](reports/live/latest.md). They are not copied here so they cannot go stale. Method for the newer entries: [`docs/sitoshi-checks.md`](docs/sitoshi-checks.md) | [`reports/live/latest.md`](reports/live/latest.md), [series](reports/live/series.json), [history](reports/live/history/) |
| Migration cost: block space and fees to move exposed coins, and to spend them under each PQ witness | 56.7 M census-exposed outputs: 6,439 full blocks (178.8 days at 25% of each block), 643.73 BTC at 10 sat/vB (scenario); into a bare QSB lock: 88x the space | [`reports/migration_cost.md`](reports/migration_cost.md), [`docs/migration-cost.md`](docs/migration-cost.md) |
| MAYO, CROSS, SQIsign (none a NIST standard; MAYO and SQIsign are round-3 candidates, CROSS was eliminated): sizes, timings, block space | SQIsign round-2 level 1: 148 B signature, 158 vB per spend (248 days at 25%); round-3 SQIsign-p324-3 (the set sitoshi uses): 83 B key, 200 B signature, 175 vB, 24.8 ms to sign; MAYO-1 574 vB; CROSS 2,359 to 4,732 vB; none fits P2WSH today (80 B item limit) | [`reports/additional_sigs.md`](reports/additional_sigs.md), [`docs/additional-sigs.md`](docs/additional-sigs.md) |
| Lattice-estimator reruns (indicative; rop is not a gate count) | malb/lattice-estimator 67e4e7d in SageMath 10.10: ML-DSA-44 2^148.0 (MLWE) to 2^152.2 vs category 2 reference 2^146; Falcon-512 2^146.3 (SIS) vs category 1 reference 2^143; no sitoshi security-bit claim to rerun | [`reports/lattice_estimates.md`](reports/lattice_estimates.md), [`docs/lattice.md`](docs/lattice.md) |
| BIP-360 (P2MR) conformance at `bitcoin/bips` `c597d68` (v0.12.1, Draft) | 34 rules extracted from the pinned text; 38 BIP vectors replayed with 0 mismatches; 11 of 12 of our own P2MR assumptions hold (the 12th is a column label); stock Core 32.1 treats P2MR as anyone-can-spend and relays no spend; sitoshi P2MR claims: 30 hold, 2 break, 1 unverifiable (counted apart from the totals) | [`docs/bip360.md`](docs/bip360.md), [`reports/bip360.md`](reports/bip360.md), [`measurements/bip360_regtest.json`](measurements/bip360_regtest.json) |
| Lean proof audit (`auditor lean-audit`) | sorry, axiom, native_decide scan plus containerized `#print axioms` with the pinned toolchain; fixture built with Lean 4.36.0; sitoshi has no Lean files yet (watched by the live scorecard) | [`reports/lean_fixture_audit.md`](reports/lean_fixture_audit.md), [`docs/lean-audit.md`](docs/lean-audit.md) |
| Proposal scorecard (Z3 migration model, sizes, timings) | recomputed from `measurements/` | [`report/SCORECARD.md`](report/SCORECARD.md) |
| Independent rerun in the pinned container | 18 of 18 exact items match; 61 tests pass; timings reported against a band, not gated | [`reports/repro_report.md`](reports/repro_report.md), [`measurements/repro_run_2026-12-05.json`](measurements/repro_run_2026-12-05.json) |
| SLH-DSA-SHA2-128s verified in the RISC Zero zkVM (N = 1) | proof 2,681,836 bytes; prove 993.9 s, one CPU run | [`measurements/slh_stark.json`](measurements/slh_stark.json) |
| N SLH-DSA-SHA2-128s signatures (distinct keys and messages) in one RISC Zero proof | N = 4 and N = 16 measured (succinct 223,538 B and 223,634 B); N = 64 projected | [`measurements/slh_stark_multi.json`](measurements/slh_stark_multi.json), [`docs/slh-dsa-stark-aggregation.md`](docs/slh-dsa-stark-aggregation.md) |

Measured on one 8-core Intel Xeon VM. Timings depend on the host; sizes, counts, verdicts and cycle counts do not.

## Live scorecard

[`.github/workflows/live-scorecard.yml`](.github/workflows/live-scorecard.yml) clones sitoshi's public `main` every 6 hours
(read-only), reruns the same checks as `auditor compare-sitoshi`, and commits `reports/live/` only when an input to those
checks changed: sitoshi's catalog, the sitoshi files the checks read, or this repository's measurement files and
check code. Each history file says which side changed.

- `latest.md` also has an uncounted "BIP-360 conformance" section: sitoshi's P2MR claims checked against the pinned BIP-360 text (see [`docs/bip360.md`](docs/bip360.md)). Its holds, breaks and unverifiables are not added to the totals above.
- Each record in [`series.json`](reports/live/series.json) names the exact sitoshi commit SHA, its commit time, the
  hold/break/unverifiable counts, every verdict, and SHA-256 digests of the inputs.
- [`history/`](reports/live/history/) has one file per record saying which verdicts changed and the catalog text or
  measurement behind each change, plus catalog entries added or removed and tracked fields (sizes, verify time, status)
  that changed.
- sitoshi commits every few minutes and has rewritten its history before. Records are compared by content, so a commit
  that changes no input adds nothing, and a record whose predecessor is no longer in sitoshi's history says so.
- If the catalog is no longer in the shape the checks read (missing file, not a list, no known ids, a size that is not a
  number), the run fails with the reason in [`status.json`](reports/live/status.json), the badge turns red, and
  `latest.*` keeps the last good result.
- Catalog entries that no check here reads are listed as such and are not counted.
- A separate **Math lab** section, not counted in the totals, reads sitoshi's tree as text for Lean projects (theorems,
  sorry, axiom, native_decide; [`docs/lean-audit.md`](docs/lean-audit.md)), lattice security-bit claims
  ([`docs/lattice.md`](docs/lattice.md)) and the MAYO, CROSS and SQIsign parameter sets its code names, with our
  measured sizes for each ([`docs/additional-sigs.md`](docs/additional-sigs.md)). The workflow never builds or runs
  sitoshi code: building Lean runs the project's lakefile and macros, so `auditor lean-audit --build` is a separate,
  containerized step.

Run it yourself on any sitoshi commit: `auditor live-scorecard --repo <sitoshi clone> --out-dir /tmp/live`.
The first record is the pinned commit `d61d1df` used by `reports/sitoshi_scorecard.md`.

## Quickstart

```bash
pip install -e ".[serve,dev]"
auditor prove          # Z3 migration queries, cores and counterexamples
auditor report         # report/SCORECARD.md from measurements/
auditor serve          # http://127.0.0.1:8080  scorecard, exposure, live what-if
```

Docker, from this directory:

```bash
docker build -t pq-auditor .
docker run --rm -p 8080:8080 pq-auditor
```

The image serves the committed measurements. It does not download the chain or rebuild liboqs. The pinned image
for an independent rerun is `repro/Containerfile`; see [docs/REPRODUCE.md](docs/REPRODUCE.md).

```bash
auditor bench --ci     # 3 measured ML-DSA-44 iterations, after liboqs is built
auditor regtest        # stock bitcoind on PATH
auditor scan --snapshot /path/to/mainnet-965000-utxos.dat
auditor scan --snapshot /path/to/mainnet-965000-utxos.dat --reuse-sample 120
auditor compare-sitoshi --repo /path/to/sitoshi
auditor stark --bin /path/to/winterfell --signatures 16   # PROXY: Lamport+, NOT an SLH-DSA STARK
auditor slh-stark --host-json run.txt   # real SLH-DSA N=1 zkVM proof record, see zkvm/slh-dsa-risc0/
```

`auditor scan` reads a Bitcoin Core assumeutxo/dumptxoutset file. The file checked for Core v32.1 height 965000 is `https://utxo.download/mainnet-965000-utxos.dat` (about 9.5 GB, no account). The parser checks the snapshot block hash against the hash in the vendored `chainparams.cpp`.

## Relationship to sitoshi

[sitoshi](https://github.com/legendarymath/sitoshi) (MIT) is a public project that catalogs post-quantum Bitcoin
proposals with simulations and Z3 models. This repository started as an independent check of what that catalog
states. It credits sitoshi in [NOTICE](NOTICE) and copies none of its source files. The table lists where this
repository differs in method; the comparison itself, with a verdict per statement, is
[`reports/sitoshi_scorecard.md`](reports/sitoshi_scorecard.md) at the pinned commit.

| Topic | What this repository does |
| --- | --- |
| `T_q` in the migration race | `auditor/formal/z3model.py` puts `T_q` in the arithmetic. `tests/test_z3_tq.py` requires the verdict to flip between `T_q = 599` and `T_q = 600` seconds, and requires `ax_T_q` in the unsat core of the safe case. At the pinned sitoshi commit `migration_race_z3.py` stores `T_q` per scenario and no solver constraint reads it |
| STARK aggregation | `measurements/stark.json` is a Winterfell Lamport+ **proxy** proof of 16 signatures (59,529 bytes, verify median 0.7 ms): a Lamport+ hash-based proxy, NOT an SLH-DSA STARK, so those are proxy estimates. `measurements/slh_stark.json` is the separate SLH-DSA record (below). The sitoshi block-weight row uses 48 kB and 0.008 ms, which this repository neither confirms nor refutes |
| Property checks | There is no agent council. Properties are pytest assertions and Z3 sat/unsat results |
| Bitcoin Core | `auditor/regtest.py` starts stock `bitcoind` twice, once with `-acceptnonstdtxn=0` and once with `-acceptnonstdtxn=1`, and records `testmempoolaccept` reject reasons for measured witness sizes. Bitcoin Core is not modified |
| Specification identity | Upstream bytes are vendored under `sources/upstream/` and `python -m auditor.registry` recomputes SHA-256 against `sources/registry.json`, which also records the git commit or the URL the bytes were fetched from |

## Proxy and real SLH-DSA proof

Two separate records, never merged:

- `measurements/stark.json`: Winterfell proof that 16 Lamport+ one-time signatures verify. This is a Lamport+ hash-based proxy, NOT an SLH-DSA STARK. Its numbers are proxy estimates. The CLI (`auditor stark`, `auditor report`, `auditor compare-sitoshi`) and every scorecard row that uses it say so.
- `measurements/slh_stark.json`: a real but partial result. One SLH-DSA-SHA2-128s signature (made by liboqs 0.16.0) verified by the RustCrypto `slh-dsa` 0.1.0 crate inside the RISC Zero zkVM, with a composite receipt: 2,681,836 bytes, prove 993.9 s (one run, CPU), verify median 168.6 ms (7 runs). Scope limits: N = 1 only, a general-purpose zkVM and an unaudited verifier crate, not a hand-written AIR, not an aggregation, no succinct receipt. Source and rerun steps are in `zkvm/slh-dsa-risc0/`; the plan for the rest is in `docs/slh-dsa-stark-plan.md` (estimates are labeled).
- `measurements/slh_stark_multi.json`: N signatures, each under its own key and message, in one proof, with both a composite and a succinct receipt from RISC Zero's recursion. Measured at N = 4 (composite 9,920,798 B; succinct 223,538 B, verify 12.4 ms) and N = 16 (composite 40,218,228 B, prove 16,269.8 s; succinct 223,634 B, compress 3,775.7 s, verify 13.1 ms; 4.85 GB peak). The succinct seal is the same size at both N (222,668 B), so per signature it is smaller than a raw 7,856-byte SLH-DSA signature from N = 29 (arithmetic). N = 64 is a projection (about 22 h on this host). Details and labels: `docs/slh-dsa-stark-aggregation.md`.

The sitoshi comparison marks its STARK row `unverifiable`. The catalog itself calls the 45,000-byte figure a scenario and says a verdict needs an actual proof, and that caution is correct. A proxy figure cannot confirm or refute it.

## Hash-locked spends without a soft fork (QSB, PQSB)

`scripts/hashlock.sh` (or `make hashlock`) audits the two constructions that put hash-based protection on a Bitcoin
spend under today's rules: StarkWare's QSB and Espresso Systems' PQSB. It runs these steps:

1. Fetches bitcoind 32.1 and checks its SHA-256.
2. Recomputes both papers' security tables from first principles.
3. Scans 14 pinned mainnet transactions against the v32.1 limits (file:line).
4. Asks a stock regtest node for its verdict at every limit the locks sit on.
5. Times QSB's inner loop on this CPU.
6. Writes a claims scorecard: `reports/hashlock_scorecard.md`.

`--pqsb` also clones PQSB at the pinned commit and re-runs the authors' own demos.

Headline numbers (measured on this host unless labeled):

- Standard (relayable) PQSB-segwit spends on mainnet: 80.09, 88.09 and 91.42 bits.
- PQSB-legacy at 124 bits is refused four ways. The first is a 1,665-byte scriptSig against the 1,650-byte limit.
- The consensus 201-op limit, not the 3,600-byte policy limit, caps how far a standard lock's forgery work can exceed
  its signing work: about 43 bits without pins and about 49 with them.
- PQSB-legacy solver: 18.35 s mean over 10 runs on this 8-core CPU. That is the nonstandard variant.
- QSB's search: about 300 core-years per spend on this CPU (estimate from measured rates). It is a GPU job.
- An anchor (CPFP) child cannot rescue a nonstandard parent through public relay. Measured: the parent is refused with
  `bad-txns-nonstandard-inputs` and the child is orphaned.

The method, citations and the list of what was not done are in `docs/hashlock-audit.md`. The pins are in
`sources/hashlock.json`.

## Proposals

The registry is `sources/registry.json`. Each entry has a URL and either a git
commit or the SHA-256 of the fetched bytes.

- BIP-360 Pay-to-Merkle-Root (the draft previously titled P2QRH, then P2TSH), pinned to `bitcoin/bips` commit `c597d68e983096f623817c9feb1692d46722eb89`
- Commit-then-reveal migration, Delving Bitcoin topic 2467
- QRAMP, bitcoin-dev message from Agustin Cruz (2025-02-11). The GitHub draft named in that message returned "repository not found" on 2026-12-05, so it is not pinned
- SLH-DSA / SPHINCS+, FIPS 205, sizes and timings from liboqs
- ML-DSA / Dilithium, FIPS 204, sizes and timings from liboqs
- FN-DSA / Falcon. FIPS 206 was not published at the URL this repo tried. Timings are liboqs Falcon, including the padded variants. They are not labeled as a final FIPS encoding
- STARK aggregation, Delving Bitcoin topic 1584. Not measured

## Reproduce

Independent rerun in a pinned container (base image by digest, packages by version and hash, liboqs and sitoshi
by commit, Bitcoin Core 32.1 by SHA-256 and builder GPG signatures), network disabled during the run:

```bash
scripts/repro.sh          # or make repro; add --timing, --risc0, --risc0-multi, --snapshot FILE
```

It reruns the tests and every deterministic measurement and compares them with the committed files: exact for
deterministic values, reported bands for timings. It writes `measurements/repro_run_<date>.json` and
`reports/repro_report.md`. Pins, tolerance policy and limits: [docs/REPRODUCE.md](docs/REPRODUCE.md).

Without the container:

Python 3.12, `gcc`, `cmake`, and `z3-solver`. Bitcoin Core 32.1 is only
required for `make regtest`.

```bash
pip install z3-solver pytest coincurve

# confirm vendored sources match the pin file
python -m auditor.registry

# unit tests, including the T_q flip
make test

# rebuild liboqs 0.16.0 (writes .deps/liboqs) and re-time every scheme
scripts/build_liboqs.sh
make bench

# scorecard from measurements/ plus a fresh Z3 run
make report

# stock bitcoind, two regtest nodes, standardness on and off
# tarball SHA-256 is in sources/registry.json
make regtest
make report
```

CI (`.github/workflows/repro.yml`) builds the pinned image and runs the fast path of `scripts/repro.sh` on
every push to main. CI (`.github/workflows/ci.yml`) runs the unit tests, regenerates the scorecard,
builds liboqs and runs a 3-iteration ML-DSA-44 benchmark, and runs the regtest
harness against Bitcoin Core 32.1.

`make bench-ci` is the reduced benchmark: ML-DSA-44, 3 measured iterations
after 2 discarded warmup iterations.

## What a number means

- `measurements/liboqs.json` holds every sample from the C harness
  (`auditor/bench/oqs_bench.c`, `CLOCK_MONOTONIC`, CPU 0). Medians and p95
  values are recomputed with linear interpolation on rank `p*(n-1)`.
- `measurements/schnorr.json` is BIP-340 via coincurve. The samples include
  cffi overhead. Do not rank them against the liboqs C samples.
- Both sign the same 32-byte SHA-256 of a fixed label. That is not a Bitcoin
  sighash.
- Block-weight rows in `report/SCORECARD.md` use those measured lengths.
  Conditional vsize assumes a consensus change that admits the witness items.
  Current tx/block is 0 when an item exceeds the 520-byte initial-stack limit
  parsed from the vendored Bitcoin Core v32.1 `script.h`.
- The 1-byte PQ leaf is a lower bound. BIP-360 does not specify a PQ opcode.
- Fee rates of 1, 10, and 100 sat/vB, and every `T_q` and mempool bound in the
  Z3 section, are scenario inputs.
- The Lamport+ STARK proof size and verify time are the printed Winterfell
  samples in `measurements/stark.json`. They describe a Lamport+ hash-based
  proxy, NOT an SLH-DSA STARK, and are proxy estimates for any SLH-DSA
  claim. FIPS 206 encodings are not measured.
- Key-in-script exposure is a census of the height 965000 snapshot.
  Reused P2PKH, P2WPKH, P2SH, and P2WSH outputs are a labeled sample with a
  Wilson interval, not a census, and are not added to that total.
- Migration block counts use the serializer, measured witness lengths, and
  the 600-second protocol target. Fee rates of 5, 10, and 50 sat/vB in that
  table are scenario inputs. PQ rows whose witness exceeds 520 bytes are
  capacity after a consensus change. Current-rules capacity for those rows
  is zero.

## Layout

```text
auditor/formal/z3model.py    migration race
auditor/migration.py         block-space and fee capacity
auditor/consensus/           header parser, serializer, block weight
upstream/                    local patch kit for sitoshi; not submitted
auditor/bench/               liboqs C harness, Schnorr, STARK status, SLH-DSA zkVM record
zkvm/slh-dsa-risc0/          RISC Zero guest and host for one SLH-DSA-SHA2-128s verification
zkvm/slh-dsa-risc0-multi/    RISC Zero guest and host for N verifications, composite and succinct receipts
docs/slh-dsa-stark-plan.md   what was measured and the estimated plan for the rest
auditor/regtest.py           stock bitcoind standardness
auditor/sitoshi_new.py       checks for sitoshi's newer catalog entries (docs/sitoshi-checks.md)
auditor/sitoshi_regtest.py   stock bitcoind 32.1 cases behind them (hash types, leaf version, TRUC limits)
auditor/hashlock/            QSB/PQSB model, Core limits, tx parser, regtest limits, grind timing, claims scorecard
docs/hashlock-audit.md       hash-lock audit method, citations and results
scripts/hashlock.sh          one command for the hash-lock audit
sources/hashlock.json        QSB/PQSB commits, paper hashes, bitcoind 32.1 hash, mainnet transaction pins
auditor/report.py            scorecard
sources/upstream/            fetched BIP, NIST, Delving, mailing-list, and Core files
sources/registry.json        commits and SHA-256 pins
measurements/                samples
report/SCORECARD.md          generated
tests/                       property tests
```
