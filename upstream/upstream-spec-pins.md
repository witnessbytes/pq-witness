# Pin BIP-360 and FIPS 204/205 instead of the local PDF hash

The release audits compare `specs/releases/Sitoshi-PQ-BTC-v0.1.pdf` to a SHA-256 constant stored in the same repository. That checks a checkout against itself. It does not identify BIP-360 or FIPS 204/205.

This patch adds `specs/upstream-pins.json`:

- BIP-360 in `bitcoin/bips` at commit `c597d68e983096f623817c9feb1692d46722eb89`, with the SHA-256 of `bip-0360.mediawiki` at that commit
- FIPS 204, `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf`
- FIPS 205, `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf`

`require_upstream_pins()` rejects a pin whose URL contains `github.com/legendarymath/sitoshi` or `sitoshi.org`, and a pin whose digest equals the local release PDF. The three audit scripts call that function instead of comparing the PDF to the in-repo constant. `specs/releases/SHA256SUMS.txt` is unchanged; it remains a checksum of the PDF published here.

The SHA-256 values were computed from copies of those URLs fetched on 2026-12-05. Re-fetching the URLs is how to check them.

Apply with `git am upstream/upstream-spec-pins.patch` on commit `0e601f6`. Local branch: `patch-upstream-pins`. Not pushed.

The MIT license and the copyright of the Sitoshi Research Council are unchanged.
