# SLH-DSA-SHA2-128s verification proved in the RISC Zero zkVM

This is NOT the Lamport+ proxy in `measurements/stark.json` (a Lamport+
hash-based proxy, NOT an SLH-DSA STARK). It is a separate, partial result.

What it does: the guest (`methods/guest/src/main.rs`) verifies one
SLH-DSA-SHA2-128s (FIPS 205) signature with the RustCrypto `slh-dsa` 0.1.0
crate and commits `(public key, message, accepted)` to the journal. The zkVM
proves that execution. `vector.txt` holds one public key, the repo's fixed
32-byte message digest, and one 7,856-byte signature made by liboqs 0.16.0
(`gen_vector.c`). No secret key is stored.

What it is not: a hand-written SLH-DSA AIR, an aggregation, a consensus-grade
verifier (`slh-dsa` states it has not been audited), or a Bitcoin script
measurement. Only N = 1 was run, with a composite receipt.

## Build and run

Licenses of the pieces used, all free and open source: RISC Zero (Apache-2.0),
`slh-dsa` (Apache-2.0 OR MIT), RISC Zero's `sha2` fork (Apache-2.0 OR MIT).
No paid service, GPU, or network prover is used.

```bash
curl -L https://risczero.com/install | bash && rzup install   # rzup 1.1.0, r0vm/cargo-risczero 3.1.0, rust 1.97.0
cd zkvm/slh-dsa-risc0
# the host needs a rustc newer than 1.88; the RISC Zero rust toolchain works
export PATH=$HOME/.risc0/toolchains/v1.97.0-rust-x86_64-unknown-linux-gnu/bin:$HOME/.risc0/bin:$PATH
cargo build --release
./target/release/host vector.txt exec            # cycles only, seconds
./target/release/host vector.txt exec tamper     # guest returns accepted = false
SEGMENT_PO2=19 ./target/release/host vector.txt composite > run.txt   # about 17 minutes on 8 CPU cores, about 4.5 GB
auditor slh-stark --host-json run.txt             # writes measurements/slh_stark.json
```

Do not set `RISC0_DEV_MODE`: the host refuses to report a fake receipt.
`SEGMENT_PO2=20` needed about 9 GB and was killed by the OOM killer on the
shared 16 GB host; 19 was used for the recorded run.
