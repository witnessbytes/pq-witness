// Host: proves and verifies one SLH-DSA-SHA2-128s signature verification in
// the RISC Zero zkVM and prints measured numbers as JSON.
use methods::{SLH_VERIFY_GUEST_ELF, SLH_VERIFY_GUEST_ID};
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, ProverOpts, VerifierContext, InnerReceipt};
use std::time::Instant;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let vec_path = args.get(1).expect("usage: host <vec.txt> [composite|succinct] [tamper]");
    let kind = args.get(2).map(String::as_str).unwrap_or("succinct");
    let tamper = args.get(3).map(String::as_str) == Some("tamper");
    let t = std::fs::read_to_string(vec_path).unwrap();
    let get = |k: &str| unhex(t.lines().find(|l| l.starts_with(&format!("{k}="))).unwrap().split('=').nth(1).unwrap());
    let (pk, mut msg, sig) = (get("pk"), get("msg"), get("sig"));
    if tamper { msg[0] ^= 1; }

    let po2: u32 = std::env::var("SEGMENT_PO2").ok().map(|v| v.parse().unwrap()).unwrap_or(20);
    let mk_env = || ExecutorEnv::builder()
        .segment_limit_po2(po2)
        .write(&pk).unwrap().write(&msg).unwrap().write(&sig).unwrap()
        .build().unwrap();
    if kind == "exec" {
        let t0 = Instant::now();
        let s = default_executor().execute(mk_env(), SLH_VERIFY_GUEST_ELF).unwrap();
        let (_a, _b, acc): (Vec<u8>, Vec<u8>, bool) = s.journal.decode().unwrap();
        println!("{}", serde_json::json!({"exec_only": true, "tamper": tamper, "guest_accepted_signature": acc, "total_cycles": s.cycles(), "segments": s.segments.len(), "exec_ms": t0.elapsed().as_secs_f64()*1000.0}));
        return;
    }
    let env = mk_env();
    let opts = match kind {
        "composite" => ProverOpts::composite(),
        "succinct" => ProverOpts::succinct(),
        o => panic!("unknown receipt kind {o}"),
    };
    let t0 = Instant::now();
    let info = default_prover().prove_with_ctx(env, &VerifierContext::default(), SLH_VERIFY_GUEST_ELF, &opts).unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let receipt = info.receipt;
    let is_fake = matches!(receipt.inner, InnerReceipt::Fake(_));
    assert!(!is_fake, "dev-mode fake receipt: refusing to report");
    let (_pk, _msg, ok): (Vec<u8>, Vec<u8>, bool) = receipt.journal.decode().unwrap();
    let mut verify_ms = vec![];
    for _ in 0..7 {
        let t1 = Instant::now();
        receipt.verify(SLH_VERIFY_GUEST_ID).unwrap();
        verify_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
    }
    let bytes = bincode::serialize(&receipt).unwrap();
    let seal_bytes = match &receipt.inner {
        InnerReceipt::Composite(c) => c.segments.iter().map(|s| s.seal.len() * 4).sum::<usize>(),
        InnerReceipt::Succinct(s) => s.seal.len() * 4,
        _ => 0,
    };
    let out = serde_json::json!({
        "receipt_kind": kind,
        "tamper": tamper,
        "guest_accepted_signature": ok,
        "journal_bytes": receipt.journal.bytes.len(),
        "receipt_bincode_bytes": bytes.len(),
        "seal_bytes": seal_bytes,
        "total_cycles": info.stats.total_cycles,
        "user_cycles": info.stats.user_cycles,
        "segments": info.stats.segments,
        "prove_ms": prove_ms,
        "verify_ms_samples": verify_ms,
        "image_id": SLH_VERIFY_GUEST_ID.iter().map(|w| format!("{:08x}", w.swap_bytes())).collect::<String>(),
        "dev_mode_env": std::env::var("RISC0_DEV_MODE").ok(),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
