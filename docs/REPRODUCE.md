# Reproducing the measurements

This page is for a reviewer who wants to rerun the deterministic results in this repository on their own
machine and check them against the committed files, without trusting the machine that produced them.

One command builds a pinned container image from the committed tree and reruns, with the network disabled,
the test suite and every measurement whose value does not depend on the host. Each result is compared with the
committed file under the policy below, and the run writes a JSON and a Markdown report.

```bash
git clone <this repository> && cd pq-witness
scripts/repro.sh            # or: make repro
```

Requirements: Linux x86_64, podman (rootless works) or Docker, network access while the image builds. The
fast-path image is 904 MB (podman, measured). liboqs compiles from source during the first build; on this
repository's 8-core host the fast-path run took 64 s after the build. No account, token or paid service is used.

## What is pinned

Everything that enters the image is fixed by a hash or a commit; nothing is taken from "latest".

| Input | Pin | Checked by |
| --- | --- | --- |
| Base image | `python:3.12-slim-trixie@sha256:4a68d316…8217` (Python 3.12.16, Debian 13) | the registry, by digest |
| Debian packages | exact versions from `snapshot.debian.org` at `20261201T000000Z`, over https | apt, against the Debian archive key in the base image |
| Python packages | `repro/requirements.lock`: 24 packages, every wheel by SHA-256 (`pip install --require-hashes --no-deps`) | pip |
| liboqs | tag `0.16.0`, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`, built with `scripts/build_liboqs.sh` | `git rev-parse` must equal the commit |
| Bitcoin Core | 32.1 x86_64 tarball, SHA-256 `61545c17…4963` | see below |
| sitoshi | commit `d61d1df22dcef117698560ae2cfe000a470995b3` | `git rev-parse` must equal the commit |
| RISC Zero (optional) | rzup 0.6.0 by SHA-256 `2cbb8081…ddf5`; cargo-risczero and r0vm 3.1.0; rust 1.97.0; `Cargo.lock` of host and guest | sha256sum, `--locked` |

The lock file is regenerated with `repro/lock.sh`, which runs pip-compile inside the pinned base image.

### Bitcoin Core verification

`repro/verify_bitcoin.sh` runs during the build and fails it on any of the following:

1. `SHA256SUMS` downloaded from bitcoincore.org differs from the copy vendored in
   `sources/upstream/bitcoin-core/v32.1/SHA256SUMS` (itself pinned in `sources/registry.json`).
2. The builder keys are not the pinned set: `builder-keys/` of `bitcoin-core/guix.sigs` is fetched at commit
   `15aa366609653998c5254acc697cf04c373ed8c5` and its git tree hash must be `c8cf32590d9c8fbb085c49b8076b1c72ec19ca0d`.
3. `SHA256SUMS.asc` contains any bad signature, or fewer than 5 valid signatures from those keys
   (gpg `--status-fd`, counted by unique `VALIDSIG` fingerprint).
4. The tarball line in `SHA256SUMS` is not the pinned hash, or `sha256sum -c` fails.

The `.asc` file itself is not pinned by hash because builders keep appending signatures to it. The run on this
repository's host found 8 valid signatures (fingerprints in `measurements/repro_run_*.json`, `pins.bitcoin_verification`).

## What the run checks

The runner is `auditor/repro/__main__.py`. It copies the committed tree to a scratch directory, regenerates each
output there, and compares it with the committed file (`/ref` in the container is the unmodified tree).

| Item | Regenerates | Compared |
| --- | --- | --- |
| registry | hashes of every vendored upstream file | exact |
| hashlock_pins | hashes of the 14 pinned mainnet transactions | exact |
| pytest | the full suite, junit XML | 0 failed, 0 errors, 0 skipped |
| z3_results | `report/z3-results.json` (`auditor prove`) | exact |
| scorecard | `report/SCORECARD.md` from the committed measurements | byte for byte |
| sitoshi | `reports/sitoshi_scorecard.{md,json}` at the pinned sitoshi commit | byte for byte |
| census | 25 identities in `measurements/exposure.json`: per-type sums, exposed total, subsidy schedule, BTC renderings, Wilson intervals and scaled counts of the reuse sample | exact |
| hashlock_model | `measurements/hashlock_model.json` | exact |
| hashlock_mainnet | `measurements/hashlock_mainnet.json` | exact |
| hashlock_regtest | `measurements/hashlock_regtest.json` on stock bitcoind 32.1 | exact, see exclusions |
| hashlock_scorecard | `reports/hashlock_scorecard.json` | exact |
| regtest | `measurements/regtest.json` on stock bitcoind 32.1 | exact, see exclusions |
| sitoshi_regtest | `measurements/sitoshi_regtest.json` on stock bitcoind 32.1: hash types 0x40/0x41, leaf version 0xc2, TRUC 10,000/10,001 vB | exact, see exclusions |
| bip360 | `reports/bip360.{json,md}` from `sources/upstream/bips/<commit>/`: 34 rules extracted from the pinned BIP-360 text, 16 construction vectors, 22 spending vectors, own-assumption checks | exact, byte for byte |
| bip360_regtest | `measurements/bip360_regtest.json` on stock bitcoind 32.1: creation and spend of a P2MR output under `-acceptnonstdtxn=0` and `=1`, standard (`testmempoolaccept`) and consensus (`generateblock`) outcomes | exact, see exclusions |
| additional_sigs | `reports/additional_sigs.{json,md}` (MAYO, CROSS, SQIsign block space) from the committed `measurements/additional_sigs.json` | exact, byte for byte |
| additional_sigs_sizes | fresh MAYO/CROSS/SQIsign sizes; needs `scripts/build_additional.sh` builds, which the image does not include | skipped in the image |
| lattice_report | `reports/lattice_estimates.{json,md}` from the committed estimator run | exact, byte for byte |
| lattice_rerun | malb/lattice-estimator 67e4e7d in SageMath 10.10 (by digest); the CI `lattice` job reruns it | skipped in the image |
| lean_fixture_static | static Lean scan of `tests/fixtures/lean_fixture` against `measurements/lean_fixture_audit.json`; the CI `lean` job rebuilds it with Lean 4.36.0 and compares `#print axioms` | exact |
| liboqs_sizes | key and signature sizes, NIST level and EUF-CMA flag of 11 liboqs schemes | exact |
| budget_ratios | validation-budget plans of `measurements/validation_budget.json` | exact |
| falcon_strip | Falcon-padded-512 trailing-zero strip: 64 signed, 64/64 stripped accepted, gate 64, classification | exact |
| budget_timing | attack/honest loop time ratio and verify median per scheme | band, reported |

With `--timing`: `liboqs_timing` (keygen, sign, verify medians of all 11 schemes), `schnorr_sizes` (exact) and
`schnorr_timing`, and `hashlock_grind_timing` (QSB inner loop rate). With `--risc0`: `risc0_cycles` (exact: user cycles, segments,
padded total, and the tampered-message run that must return `accepted = false`), and with `--risc0-prove` the
composite receipt (exact: receipt, seal and journal bytes, cycles), its guest image id (info) and the prove and
verify times (band). With `--risc0-multi`: `risc0_multi_cycles` (exact: user cycles, segments, journal bytes and
input digest for every N in `measurements/slh_stark_multi.json`, plus the tampered runs), and with `--risc0-multi-prove`
the N=4 composite and succinct receipts (cycles and receipt sizes exact, peak memory bounded at 1.5x, times band);
the rule is `auditor.bench.slh_risc0_multi.compare`. With `--snapshot FILE`:
`census_rescan` rereads the 9.5 GB UTXO snapshot and compares totals exactly.

## Tolerance policy

- **exact**: values must be equal after removing fields that record when or where a run happened:
  `generated_at_utc`, host and CPU records, `platform`, `python`, absolute paths, binary paths and hashes of the
  host's own bitcoind. Numbers compare with `==`; text compares byte for byte. Any difference fails the run.
- **info**: recorded for the reader, never gated (executor wall time, the RISC Zero guest image id).
- **band**: wall-clock timings. The report gives fresh/committed for each median and whether it is inside
  [0.5, 2.0]. Timings are never gated, because they depend on the CPU, its load and its frequency policy; a value
  outside the band is reported, not failed.
- **not compared, by design** (each listed in the item's `randomized_not_compared` or `not_compared` field):
  - regtest wallets sign with fresh keys, so transaction ids differ per run. Every 16-or-more-digit hex run in an
    error string is replaced with `<txid>`, maps keyed by txid compare by their sorted values, and the vsize of
    the wallet-signed funding transactions (ECDSA signatures vary by a byte) is recorded but not compared. The
    spends under test are fixed bytes and are compared, vsize included. The proof-of-work `nonce` of the
    `op_success` block in `regtest.json` is dropped.
  - `bip360_regtest.json`: the spends under test are fixed bytes, funded from a regtest wallet whose signatures vary
    by a byte. Transaction and witness-transaction ids inside error strings become `<txid>`, so the comparison covers
    case names, output standardness, reject reasons (for example `bad-txns-nonstandard-inputs` and `Witness version
    reserved for soft-fork upgrades`), the `generateblock` outcome (only the `TestBlockValidity failed: <reason>`
    part of the error is kept) and the validator verdict for each case. `reports/bip360.*` carries no
    timestamps and compares byte for byte.
  - Falcon signing is randomized: `partial_strip_tried` and `max_trailing_zero_bytes` vary; the accept counts do not.
  - Falcon-512 (compressed) signatures have random length. Its plans are recomputed exactly from the committed
    signature size, and the fresh size is checked against the registered maximum (752 bytes). Fixed-length
    schemes must reproduce the committed size and plans directly.
  - The reuse-sample bootstrap needs the sampled rows, which are not stored; its interval is not recomputed.
  - The RISC Zero guest image id is a hash of the guest ELF. risc0-build promises a stable ELF only from its own
    Docker-based guest build; the guest compiled inside this image has different paths and gets a different id.
    The id is recorded as `info` (both values), and the cycles, segments, seal and receipt sizes are compared
    exactly.

The FindAndDelete case of the hash-lock regtest uses a fixed nonce and `s` value, so it is fixed bytes too.

## Report

`scripts/repro.sh` writes `measurements/repro_run_<UTC date>.json` and `reports/repro_report.md` (skip with
`--no-record`; keep the full output, including the regenerated files under `fresh/` and `pytest.xml`, with
`--out DIR`). The JSON (`schema: pq-witness/repro-report/1`) holds:

- `repo_commit`, `mode`, `started_utc`, `seconds`
- `image`: tag, image id (sha256 of the image config), manifest digest (podman), runtime version, base image, target
- `host`: CPU model and ISA flags, logical CPUs, memory, kernel, Python
- `pins`: Bitcoin Core verification record (signer fingerprints, key count, tree hash), liboqs commit, sitoshi
  commit, `pip freeze` and the SHA-256 of the dpkg list in the image
- `summary`: exact items matched, mismatched, skipped; timing items; `overall` PASS or FAIL
- `items`: one entry per check with `id`, `title`, `policy`, `status`, and `differences` (path, committed, fresh)
  for any mismatch

The exit status is 0 only when every exact item matches.

## Other ways to run

- `scripts/repro.sh --runtime docker`: Docker instead of podman. Docker reports no manifest digest for a local
  image; the image id is recorded.
- `scripts/repro.sh --no-container`: the same runner in `.deps/repro-venv` with the hashed lock file. Set
  `LIBOQS_PREFIX` (liboqs 0.16.0, `scripts/build_liboqs.sh`) and `BITCOIN_BIN` (a verified 32.1 `bin/`), and
  place sitoshi at `/tmp/sitoshi-pin`. Host tools are then not pinned.
- CI: `.github/workflows/repro.yml` runs the fast path on every push to main with Docker on a GitHub-hosted
  runner and attaches the report to the run.

## Recorded runs

- This repository's host (8 logical CPUs, 16 GB, podman 5.4.2, rootless), commit `bf3c62f`, target `risc0`,
  `--timing --risc0-prove`: 18 of 18 exact items match, 5 timing items reported, all timing ratios inside
  [0.5, 2.0]; 61 tests passed, 0 skipped; composite proof 2,681,836 bytes, 5,242,880 padded cycles in 10
  segments, as committed. Run time 1,039 s, of which the proof took 932 s. Record:
  `measurements/repro_run_2026-12-05.json`, summary `reports/repro_report.md`.
- GitHub-hosted `ubuntu-24.04` runner, Docker, fast path, cold build: 15 of 15 exact items match on every push
  so far (for example run 47547835727: 2 min 47 s including the build).

## Limits

- The image id depends on the build (file times in layers), so two builders get different ids from the same
  inputs. The inputs are pinned; the image bytes are not bit-for-bit reproducible.
- Timings are hardware dependent and are only reported.
- The census totals come from a 9.5 GB snapshot that is not in the image. The fast path checks the arithmetic
  that links them; `--snapshot` reruns the scan. The reuse-sample lookups need mempool.space and are not rerun.
- The PQSB demo logs under `measurements/hashlock_raw/` are not regenerated (they need a network clone).
- The RISC Zero composite proof needs about 17 minutes and 4.5 GB of RAM at segment size 2^19 on 8 cores
  (2^20 needed about 9 GB); it is optional and CPU only.
