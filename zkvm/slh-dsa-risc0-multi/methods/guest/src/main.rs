// Guest program: verifies N SLH-DSA-SHA2-128s (FIPS 205) signatures, each
// under its own public key and message, in one zkVM execution.
// Journal: (n, inputs_digest, all_ok, accepted) where inputs_digest is
// SHA-256 over pk_0 || msg_0 || pk_1 || msg_1 || ... (32-byte pk, 32-byte msg).
// A verifier recomputes inputs_digest from the keys and messages it holds.
use risc0_zkvm::guest::env;
use sha2::{Digest, Sha256};
use signature::Verifier;
use slh_dsa::{Sha2_128s, Signature, VerifyingKey};

fn main() {
    let n: u32 = env::read();
    let mut h = Sha256::new();
    let mut accepted: Vec<bool> = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let pk: Vec<u8> = env::read();
        let msg: Vec<u8> = env::read();
        let sig: Vec<u8> = env::read();
        h.update(&pk);
        h.update(&msg);
        let ok = match (VerifyingKey::<Sha2_128s>::try_from(&pk[..]), Signature::<Sha2_128s>::try_from(&sig[..])) {
            (Ok(vk), Ok(s)) => vk.verify(&msg, &s).is_ok(),
            _ => false,
        };
        accepted.push(ok);
    }
    let digest: [u8; 32] = h.finalize().into();
    let all_ok = accepted.iter().all(|&b| b);
    env::commit(&(n, digest, all_ok, accepted));
}
