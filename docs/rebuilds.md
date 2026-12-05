# Rebuilds of sitoshi models

Some live-scorecard checks cannot be compared from the catalog alone, because the claim rests on a model or a fixture in sitoshi's repository.
For those, `auditor/rebuild/` rebuilds the model from its written spec.
Each rebuild reads sitoshi's files as text and reimplements them; sitoshi code is never imported or run.
Each one writes a committed measurement, has a `--check` mode that reruns it and compares exactly, and runs in the `additional-sigs` CI job (which has the liboqs builds) and in the reproduction container as `rebuild_*` items.

| Check | Rebuild | Measurement | Result |
|---|---|---|---|
| SIT-BIP-0413 one-time signature restoration (Turn 1034) | `auditor/rebuild/sqisign_restore.py` | `measurements/sqisign_restore.json` | holds |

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
