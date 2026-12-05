# Reproduction report

- Repository commit: `bf3c62f32cdf3603507671c112d0110fb14d5930`
- Image: `sha256:e3d7936a1413679878cee57f12a5dfe07f6d8de8c37894248356b0bf36de96d3` (digest `sha256:2396342acead78a71d8d1989bd4be8cd1109705a73d1f83a2438e00f95cf1e61`), runtime podman version 5.4.2
- Network inside the container: none (--network=none)
- Host: Intel(R) Xeon(R) Processor, 8 logical CPUs, 16002 MiB, kernel 6.12.113+
- Started 2026-12-05T17:17:19Z, 1039.4 s, mode `fast+timing+risc0`

**18 of 18 exact items match; 0 mismatch; 0 skipped. 5 timing item(s) reported (not gated). Overall: PASS.**

Tolerance policy: exact items must be equal after dropping time stamps, host records, paths and proof-of-work nonces; timings are reported as fresh/committed ratios against the band [0.5, 2.0] and never fail the run. See docs/REPRODUCE.md.

| Item | Policy | Status | Detail |
| --- | --- | --- | --- |
| registry: Vendored upstream bytes match sources/registry.json | exact | match |  |
| hashlock_pins: Mainnet transaction files match sources/hashlock.json | exact | match |  |
| pytest: Full test suite (no skips allowed: every dependency is in the image) | exact | match | collected 61, passed 61, failed 0, errors 0, skipped 0 |
| z3_results: Z3 migration model results (auditor prove) | exact | match |  |
| scorecard: report/SCORECARD.md regenerated from the committed measurements | exact | match |  |
| sitoshi: sitoshi comparison scorecard at the pinned commit | exact | match |  |
| census: Census-derived figures recomputed from the committed counts (snapshot not re-read) | exact | match | 25 checks |
| hashlock_model: Hash-lock security model (QSB, PQSB tables, capacity) | exact | match |  |
| hashlock_mainnet: Static policy scan of the 14 pinned mainnet transactions | exact | match |  |
| hashlock_regtest: Stock bitcoind 32.1 at each limit the hash locks sit on (cases and anchor packages) | exact | match |  |
| hashlock_scorecard: Hash-lock claims scorecard (14 verdicts and key numbers) | exact | match |  |
| regtest: Stock bitcoind 32.1: testmempoolaccept verdicts and reject reasons for PQ-sized witnesses | exact | match |  |
| liboqs_sizes: liboqs 0.16.0 key and signature sizes, 11 schemes | exact | match |  |
| liboqs_timing: liboqs median keygen/sign/verify (ns) | band | reported | ML-DSA-44: keygen x0.968, sign x1.009, verify x1.01; ML-DSA-65: keygen x0.908, sign x1.252, verify x0.989; ML-DSA-87: keygen x0.965, sign x1.184, verify x0.957; Falcon-512: keygen x0.982, sign x1.016, verify x0.952; Falcon-1024: keygen x1.209, sign x1.032, verify x0.941; Falcon-padded-512: keygen x1 |
| budget_ratios: Validation-budget plans: repeats per input, witness bytes, inputs and verifies per block | exact | match |  |
| falcon_strip: Falcon-padded-512 trailing-zero strip: accept counts and classification | exact | match | 64/64 stripped signatures accepted |
| budget_timing: Validation loops: attack/honest time ratio and verify median | band | reported | ML-DSA-44: ratio_schnorr_priced_over_length_priced x0.99, verify_ns_median x0.755; Falcon-512: ratio_schnorr_priced_over_length_priced x1.014, verify_ns_median x0.836; SLH-DSA-SHA2-128s: ratio_schnorr_priced_over_length_priced x0.972, verify_ns_median x0.924 |
| schnorr_sizes: BIP-340 Schnorr key and signature sizes | exact | match |  |
| schnorr_timing: Schnorr sign/verify medians (ns) | band | reported | sign x0.95; verify x0.999 |
| hashlock_grind_timing: QSB inner loop on this CPU (candidates per second, all cores) | band | reported | candidates_per_s_all_cores x1.048; ecdsa_recover_per_s_one_core x1.033 |
| risc0_cycles: RISC Zero zkVM executor: one SLH-DSA-SHA2-128s verification and the tampered-message run (segment po2 19) | exact | match |  |
| risc0_exec_timing: RISC Zero executor wall time (not in the committed record) | info | reported | value_ms 131.042122 |
| risc0_proof: RISC Zero composite receipt: size, seal, journal and cycles | exact | match |  |
| risc0_image_id: RISC Zero guest image id (depends on the guest build environment) | info | reported | equal False, committed aa2a74e9ece28877e25523b139ebb08b6a25eb3b57e1d0ed39c367fbdf2d4047, fresh 48e47dd9a4f491292212d2ff19b7acd4e93d0046e555ad0683a5dd2125b04ff3 |
| risc0_prove_timing: RISC Zero prove and verify time | band | reported | prove_time_ms x0.938; verify_ms_median x0.896 |
