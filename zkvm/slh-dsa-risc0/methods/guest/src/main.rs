// Guest program: verifies one SLH-DSA-SHA2-128s (FIPS 205) signature.
// The zkVM proves this execution; the journal carries (pk, msg, accepted).
use risc0_zkvm::guest::env;
use signature::Verifier;
use slh_dsa::{Sha2_128s, Signature, VerifyingKey};

fn main() {
    let pk: Vec<u8> = env::read();
    let msg: Vec<u8> = env::read();
    let sig: Vec<u8> = env::read();
    let vk = VerifyingKey::<Sha2_128s>::try_from(&pk[..]).expect("pk");
    let s = Signature::<Sha2_128s>::try_from(&sig[..]).expect("sig");
    let ok = vk.verify(&msg, &s).is_ok();
    env::commit(&(pk, msg, ok));
}
