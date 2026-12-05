// Host: proves and verifies N SLH-DSA-SHA2-128s signature verifications in one
// RISC Zero zkVM execution and prints measured numbers as JSON.
//
//   host <vectors.txt> <N> exec [tamper]   executor only: cycles and segments
//   host <vectors.txt> <N> prove            composite receipt, then compress to succinct
//
// Each vectors line is `pk_hex msg_hex sig_hex`; the first N lines are used.
// `tamper` flips the first message byte of the last signature (expect all_ok = false).
use methods::{SLH_MULTI_GUEST_ELF, SLH_MULTI_GUEST_ID};
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, InnerReceipt, ProverOpts, Receipt, VerifierContext};
use std::time::Instant;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn peak_rss_kib() -> serde_json::Value {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let child = unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, &mut ru) };
    let child_kib = if child == 0 { ru.ru_maxrss } else { -1 };
    let self_kib = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru); ru.ru_maxrss };
    serde_json::json!({"self_kib": self_kib, "children_kib": child_kib})
}

fn verify_samples(r: &Receipt) -> Vec<f64> {
    (0..7).map(|_| { let t = Instant::now(); r.verify(SLH_MULTI_GUEST_ID).unwrap(); t.elapsed().as_secs_f64() * 1000.0 }).collect()
}

fn seal_bytes(r: &Receipt) -> usize {
    match &r.inner {
        InnerReceipt::Composite(c) => c.segments.iter().map(|s| s.seal.len() * 4).sum::<usize>(),
        InnerReceipt::Succinct(s) => s.seal.len() * 4,
        _ => 0,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: host <vectors.txt> <N> exec|prove [tamper]";
    let path = args.get(1).expect(usage);
    let n: usize = args.get(2).expect(usage).parse().expect(usage);
    let mode = args.get(3).map(String::as_str).unwrap_or("exec");
    let tamper = args.get(4).map(String::as_str) == Some("tamper");
    let text = std::fs::read_to_string(path).unwrap();
    let mut vecs: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = text.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).take(n).map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (unhex(f[0]), unhex(f[1]), unhex(f[2]))
    }).collect();
    assert_eq!(vecs.len(), n, "vectors file has fewer than N lines");
    if tamper { vecs[n - 1].1[0] ^= 1; }

    let po2: u32 = std::env::var("SEGMENT_PO2").ok().map(|v| v.parse().unwrap()).unwrap_or(19);
    let mk_env = || {
        let mut b = ExecutorEnv::builder();
        b.segment_limit_po2(po2).write(&(n as u32)).unwrap();
        for (pk, msg, sig) in &vecs { b.write(pk).unwrap().write(msg).unwrap().write(sig).unwrap(); }
        b.build().unwrap()
    };
    let decode = |j: &risc0_zkvm::Journal| -> (u32, [u8; 32], bool, Vec<bool>) { j.decode().unwrap() };

    if mode == "exec" {
        let t0 = Instant::now();
        let s = default_executor().execute(mk_env(), SLH_MULTI_GUEST_ELF).unwrap();
        let (jn, dig, all_ok, acc) = decode(&s.journal);
        println!("{}", serde_json::json!({
            "exec_only": true, "n": jn, "tamper": tamper, "all_ok": all_ok,
            "accepted_count": acc.iter().filter(|&&b| b).count(),
            "inputs_digest": dig.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "journal_bytes": s.journal.bytes.len(),
            "total_cycles": s.cycles(), "segments": s.segments.len(), "segment_po2": po2,
            "exec_ms": t0.elapsed().as_secs_f64() * 1000.0}));
        return;
    }
    assert_eq!(mode, "prove", "{usage}");
    let prover = default_prover();
    let t0 = Instant::now();
    let info = prover.prove_with_ctx(mk_env(), &VerifierContext::default(), SLH_MULTI_GUEST_ELF, &ProverOpts::composite()).unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let comp = info.receipt;
    assert!(!matches!(comp.inner, InnerReceipt::Fake(_)), "dev-mode fake receipt: refusing to report");
    let rss_after_composite = peak_rss_kib();
    let comp_verify = verify_samples(&comp);
    let comp_bytes = bincode::serialize(&comp).unwrap().len();
    eprintln!("composite done: {prove_ms:.0} ms, {comp_bytes} bytes");

    let t1 = Instant::now();
    let succ = prover.compress(&ProverOpts::succinct(), &comp);
    let compress_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let succ_json = match succ {
        Ok(s) => {
            assert!(matches!(s.inner, InnerReceipt::Succinct(_)), "compress did not return a succinct receipt");
            let v = verify_samples(&s);
            serde_json::json!({"ok": true, "receipt_bincode_bytes": bincode::serialize(&s).unwrap().len(),
                "seal_bytes": seal_bytes(&s), "compress_ms": compress_ms, "verify_ms_samples": v,
                "journal_equal": s.journal.bytes == comp.journal.bytes})
        }
        Err(e) => serde_json::json!({"ok": false, "error": format!("{e:#}"), "compress_ms": compress_ms}),
    };
    let (jn, dig, all_ok, acc) = decode(&comp.journal);
    let out = serde_json::json!({
        "n": jn, "tamper": tamper, "all_ok": all_ok,
        "accepted_count": acc.iter().filter(|&&b| b).count(),
        "inputs_digest": dig.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "journal_bytes": comp.journal.bytes.len(),
        "total_cycles": info.stats.total_cycles, "user_cycles": info.stats.user_cycles,
        "segments": info.stats.segments, "segment_po2": po2,
        "composite": {"receipt_bincode_bytes": comp_bytes, "seal_bytes": seal_bytes(&comp),
            "prove_ms": prove_ms, "verify_ms_samples": comp_verify, "peak_rss": rss_after_composite},
        "succinct": succ_json,
        "peak_rss_end": peak_rss_kib(),
        "image_id": SLH_MULTI_GUEST_ID.iter().map(|w| format!("{:08x}", w.swap_bytes())).collect::<String>(),
        "dev_mode_env": std::env::var("RISC0_DEV_MODE").ok(),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
