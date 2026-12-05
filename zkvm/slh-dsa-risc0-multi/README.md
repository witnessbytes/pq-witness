# N SLH-DSA-SHA2-128s signatures in one RISC Zero zkVM proof

Not the Lamport+ proxy in `measurements/stark.json` (a Lamport+ hash-based proxy, NOT an SLH-DSA STARK).
The single-signature run is in `../slh-dsa-risc0`; this crate extends it to N signatures.

The guest (`methods/guest/src/main.rs`) verifies the first N lines of `vectors.txt` with the RustCrypto
`slh-dsa` 0.1.0 crate. Each line has its own liboqs 0.16.0 key pair and its own 32-byte message
(`make_vectors.py`). The journal is `(N, SHA-256(pk_0 || msg_0 || ... ), all_ok, accepted[])`: a verifier that
holds the keys and messages recomputes the digest and checks `all_ok`. No secret key is stored.

The host proves the execution as a composite receipt (one STARK per segment), then compresses it with RISC
Zero's recursion (lift each segment, join pairwise) into a succinct receipt, and verifies both.
Results: `measurements/slh_stark_multi.json`, discussion: `docs/slh-dsa-stark-aggregation.md`.

```bash
export PATH=$HOME/.risc0/toolchains/v1.97.0-rust-x86_64-unknown-linux-gnu/bin:$HOME/.risc0/bin:$PATH
cargo build --release --locked
./target/release/host vectors.txt 16 exec          # cycles and segments only, about 1 s
./target/release/host vectors.txt 16 exec tamper   # last message flipped: all_ok = false, 15 accepted
./run_prove.sh 4 /tmp/run/n4                       # composite + succinct, about 1 h on 8 cores, about 4.5 GB
for n in 1 4 16 64; do ./target/release/host vectors.txt $n exec > /tmp/run/exec_$n.json; done
auditor slh-stark-multi --run-dir /tmp/run          # writes measurements/slh_stark_multi.json
```

`SEGMENT_PO2` defaults to 19 (20 ran out of memory on the 16 GB host). Do not set `RISC0_DEV_MODE`: the host
refuses to report a fake receipt. Licences: RISC Zero (Apache-2.0), `slh-dsa` (Apache-2.0 OR MIT), RISC Zero's
`sha2` fork (Apache-2.0 OR MIT), liboqs (MIT).
