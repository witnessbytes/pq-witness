# Lattice-estimator reruns (`auditor lattice`)

```
python -m auditor.cli lattice --run --sitoshi <clone>   # rerun in SageMath, rebuild the report, scan sitoshi
python -m auditor.cli lattice                           # rebuild reports/lattice_estimates.* from the measurement
```

## What runs

- malb/lattice-estimator at commit `67e4e7d7f658b572128c22698a0fb6226e1e8358` (checked with `git rev-parse` and a
  clean `git status` before every run).
- SageMath 10.10, the official image `docker.io/sagemath/sagemath` by digest
  `sha256:4562582e9da21605ce1507932effb548d44888ed9e35ec768616049e6776391d`, with `--network=none` and read-only mounts.
- `auditor/lattice/sage_estimate.py`, which calls `SIS.estimate`, `LWE.estimate` and `NTRU.estimate` with
  `jobs=1` and keeps every attack's log2 `rop`.

Parameter sets: the estimator's own `schemes.Dilithium2_MSIS_StrUnf`, `Dilithium2_MSIS_WkUnf`, `Falcon512_Unf` and
`Falcon512_SKR`, plus ML-DSA-44 key recovery as LWE built from FIPS 204 Table 1 (n = 256·4, q = 8380417,
secret and error uniform on [-2, 2], m = 1024).

Two runs on the same day gave identical numbers; the estimator is deterministic for these inputs. A run takes
about 75 s.

## Comparison with NIST

NIST states categories in classical gates (Call for Proposals 2016, §4.A.5): category 1 ≈ 2^143 (AES-128 key
search), category 2 ≈ 2^146 (SHA-256 collision). The estimator's `rop` is its own operation count, so the comparison
is labelled indicative. ML-DSA-44 is category 2 (FIPS 204 Table 1); Falcon-512 is level 1 (NIST IR 8413 Table 11).

| Scheme | Target | log2 rop | Reference | Margin |
| --- | --- | ---: | ---: | ---: |
| ML-DSA-44 | MSIS forgery (strong unf.) | 149.3 | 146 | +3.3 |
| ML-DSA-44 | MSIS forgery (weak unf.) | 152.2 | 146 | +6.2 |
| ML-DSA-44 | MLWE key recovery | 148.0 | 146 | +2.0 |
| Falcon-512 | SIS forgery | 146.3 | 143 | +3.3 |
| Falcon-512 | NTRU key recovery | 160.6 | 143 | +17.6 |

All five are at or above the reference for the stated category under this cost model. That agrees with what NIST
states; it is not an independent security proof.

## sitoshi

The scan (`auditor/lattice/claims.py`) looks for estimator use, core-SVP or BKZ figures, "N-bit security"
statements and NIST level/category assertions in sitoshi's text files. At `a56f00ef` it finds none, so there is no
sitoshi security-bit claim to rerun and the row is unverifiable. Several sitoshi result files state explicitly that
no post-quantum security level is established, which is correct for work that does not run an estimator. The live
scorecard repeats the scan on every new commit.
