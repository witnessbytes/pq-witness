"""Command line for the auditor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auditor.util import ROOT


def _bench(args: argparse.Namespace) -> None:
    from auditor.bench.run_oqs import main as oqs_main
    from auditor.bench.schnorr import main as schnorr_main

    argv = []
    if args.ci:
        argv.append("--ci")
    if args.out:
        argv.extend(["--out", str(args.out)])
    sys.argv = ["auditor-bench", *argv]
    oqs_main()
    if not args.ci:
        schnorr_main()


def _prove(_args: argparse.Namespace) -> None:
    from auditor.formal.z3model import run_all

    payload = run_all()
    out = ROOT / "report" / "z3-results.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    attacks = [row for row in payload["results"] if row["verdict"] == "attack"]
    print(f"wrote {out}")
    print(f"{len(payload['results'])} queries, {len(attacks)} attacks")
    for row in attacks:
        model = row.get("model") or {}
        bits = ", ".join(f"{k}={model[k]}" for k in ("T_q", "n_extra", "k", "R_max", "T_until_key") if k in model)
        print(f"  attack {row['case']} / {row['scenario']} {bits}")


def _regtest(_args: argparse.Namespace) -> None:
    from auditor.regtest import main as regtest_main

    regtest_main()


def _scan(args: argparse.Namespace) -> None:
    import hashlib

    from auditor.scan_utxo import scan_snapshot, write_result

    path = Path(args.snapshot)
    if not path.is_file():
        raise SystemExit(f"snapshot not found: {path}")
    print(f"parsing {path}", flush=True)
    result = scan_snapshot(path)
    print("hashing snapshot", flush=True)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    result["source_url"] = args.source_url
    if args.reuse_sample or args.reuse_sample_file:
        from auditor.scan_reuse import build_reuse_record, lookup_samples, reservoir_sample

        if not result.get("base_blockhash_matches_core_v32_1"):
            raise SystemExit("reuse lookup needs the snapshot block hash to match the pinned Core v32.1 height")
        height = int(result["height_if_blockhash_matches_core_v32_1"])
        if args.reuse_sample_file:
            sample = json.loads(Path(args.reuse_sample_file).read_text(encoding="utf-8"))
        else:
            print(f"sampling {args.reuse_sample} hashed outputs per type", flush=True)
            sample = reservoir_sample(path, args.reuse_sample, args.reuse_seed)
        labels = lookup_samples(sample["samples"], height, args.reuse_pause, args.reuse_page_cap)
        result["reuse_sample"] = build_reuse_record(sample, labels, height, args.reuse_pause, args.reuse_page_cap)
    out = Path(args.out)
    write_result(result, out, sha256=digest.hexdigest())
    print(f"wrote {out}")
    print(f"exposed {result['exposed_btc']} BTC in {result['exposed_outputs']} outputs")
    print(f"header matches parsed: {result['coins_header_matches_parsed']}")
    print(f"block hash matches Core v32.1 height 965000: {result['base_blockhash_matches_core_v32_1']}")


def _report(_args: argparse.Namespace) -> None:
    from auditor.report import main as report_main

    report_main()
    from auditor.proxy_label import PROXY_LABEL

    print(PROXY_LABEL)


def _serve(args: argparse.Namespace) -> None:
    import uvicorn

    from auditor.serve import create_app

    uvicorn.run(create_app(), host=args.host, port=args.port)


def _compare(args: argparse.Namespace) -> None:
    from auditor.compare_sitoshi import write_scorecard

    out = Path(args.out_dir) if args.out_dir else None
    payload = write_scorecard(Path(args.repo), out, allow_other_commit=args.allow_other_commit)
    counts = payload["counts"]
    print(
        f"sitoshi {payload['sitoshi_commit']}: "
        f"{counts['holds']} hold, {counts['breaks']} break, {counts['unverifiable']} unverifiable"
    )
    print(payload["proxy_notice"])


def _migration_cost(args: argparse.Namespace) -> None:
    from auditor.migration_cost import main as run

    run()


def _live(args: argparse.Namespace) -> None:
    from auditor.live_scorecard import run

    code = run(Path(args.repo), Path(args.out_dir), commit_message_file=Path(args.commit_message_file) if args.commit_message_file else None)
    if code:
        raise SystemExit(code)


def _stark(args: argparse.Namespace) -> None:
    from auditor.bench.stark_run import run_winterfell
    from auditor.proxy_label import PROXY_LABEL

    print(PROXY_LABEL)
    run_winterfell(Path(args.bin), args.signatures, Path(args.out))


def _slh_stark(args: argparse.Namespace) -> None:
    from auditor.bench.slh_risc0 import record

    record(Path(args.host_json), Path(args.out), args.segment_po2)


def _slh_stark_multi(args: argparse.Namespace) -> None:
    from auditor.bench.slh_risc0_multi import record

    record(Path(args.run_dir), Path(args.out), args.segment_po2)


def _hashlock(args: argparse.Namespace) -> None:
    from auditor.hashlock.run import main as hashlock_main

    hashlock_main(
        bitcoin_bin=args.bitcoind,
        pqsb=Path(args.pqsb) if args.pqsb else None,
        skip_regtest=args.skip_regtest,
        skip_grind=args.skip_grind,
        grind_seconds=args.grind_seconds,
    )


def _additional(args: argparse.Namespace) -> None:
    if args.measure:
        from auditor.bench import additional

        additional.main()
    from auditor import additional_cost

    additional_cost.main()


def _lattice(args: argparse.Namespace) -> None:
    from auditor.lattice import report, run

    if args.run:
        run.main([])
    report.main(["--sitoshi", args.sitoshi] if args.sitoshi else [])


def _bip360(args: argparse.Namespace) -> None:
    from auditor import bip360

    argv = (["--check"] if args.check else []) + (["--sitoshi", args.sitoshi] if args.sitoshi else [])
    sys.exit(bip360.main(argv))


def _lean(args: argparse.Namespace) -> None:
    from auditor import lean_audit

    argv = ["--repo", args.repo, "--out-dir", args.out_dir, "--name", args.name] + (["--build"] if args.build else [])
    argv += ["--check", args.check] if args.check else []
    sys.exit(lean_audit.main(argv))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="auditor", description="Post-quantum Bitcoin proposal auditor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    bench = sub.add_parser("bench", help="Time liboqs (and Schnorr, unless --ci)")
    bench.add_argument("--ci", action="store_true")
    bench.add_argument("--out", type=Path)
    bench.set_defaults(func=_bench)

    prove = sub.add_parser("prove", help="Run the Z3 migration model")
    prove.set_defaults(func=_prove)

    regtest = sub.add_parser("regtest", help="Ask stock bitcoind which PQ-sized witnesses it accepts")
    regtest.set_defaults(func=_regtest)

    scan = sub.add_parser("scan", help="Classify a Bitcoin Core UTXO snapshot")
    scan.add_argument("--snapshot", required=True)
    scan.add_argument("--out", default=str(ROOT / "measurements" / "exposure.json"))
    scan.add_argument(
        "--source-url",
        default="https://utxo.download/mainnet-965000-utxos.dat",
    )
    scan.add_argument("--reuse-sample", type=int, default=0, help="Per-type simple random sample size. 0 skips the lookup.")
    scan.add_argument("--reuse-seed", type=int, default=965000)
    scan.add_argument("--reuse-pause", type=float, default=0.2)
    scan.add_argument("--reuse-page-cap", type=int, default=8)
    scan.add_argument("--reuse-sample-file", default="", help="Skip the reservoir and look up this saved sample.")
    scan.set_defaults(func=_scan)

    report = sub.add_parser("report", help="Write report/SCORECARD.md")
    report.set_defaults(func=_report)

    serve = sub.add_parser("serve", help="Local dashboard with a live what-if panel")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.set_defaults(func=_serve)

    compare = sub.add_parser("compare-sitoshi", help="Write reports/sitoshi_scorecard from a pinned local clone")
    compare.add_argument("--repo", required=True, help="Path to a clone of legendarymath/sitoshi")
    compare.add_argument("--out-dir", default="", help="Directory for sitoshi_scorecard.md and .json")
    compare.add_argument("--allow-other-commit", action="store_true")
    compare.set_defaults(func=_compare)

    mig = sub.add_parser("migration-cost", help="Block space and fees to move the exposed UTXO set and spend it later (reports/migration_cost.*)")
    mig.set_defaults(func=_migration_cost)

    live = sub.add_parser("live-scorecard", help="Rerun the sitoshi checks on any sitoshi commit and update reports/live")
    live.add_argument("--repo", required=True, help="Clone of legendarymath/sitoshi with the commit to read checked out")
    live.add_argument("--out-dir", default=str(ROOT / "reports" / "live"))
    live.add_argument("--commit-message-file", default="")
    live.set_defaults(func=_live)

    stark = sub.add_parser("stark", help="PROXY (Lamport+ hash-based, NOT an SLH-DSA STARK): run a Winterfell Lamport+ aggregation and record it")
    stark.add_argument("--bin", required=True, help="Path to the winterfell example binary")
    stark.add_argument("--signatures", type=int, default=16)
    stark.add_argument("--out", default=str(ROOT / "measurements" / "stark.json"))
    stark.set_defaults(func=_stark)

    slh = sub.add_parser(
        "slh-stark",
        help="Record a real SLH-DSA-SHA2-128s verification proved in the RISC Zero zkVM (N=1, partial scope; not the Lamport+ proxy)",
    )
    slh.add_argument("--host-json", required=True, help="Output of zkvm/slh-dsa-risc0 host binary (composite run)")
    slh.add_argument("--out", default=str(ROOT / "measurements" / "slh_stark.json"))
    slh.add_argument("--segment-po2", type=int, default=19)
    slh.set_defaults(func=_slh_stark)

    slhm = sub.add_parser(
        "slh-stark-multi",
        help="Record N SLH-DSA-SHA2-128s verifications proved in one RISC Zero receipt (composite and succinct; docs/slh-dsa-stark-aggregation.md)",
    )
    slhm.add_argument("--run-dir", required=True, help="Directory with exec_*.json, n<N>.json and n<N>.rss from zkvm/slh-dsa-risc0-multi")
    slhm.add_argument("--out", default=str(ROOT / "measurements" / "slh_stark_multi.json"))
    slhm.add_argument("--segment-po2", type=int, default=19)
    slhm.set_defaults(func=_slh_stark_multi)

    hashlock = sub.add_parser(
        "hashlock",
        help="Audit the no-soft-fork hash-locked spends (QSB, PQSB): model, mainnet scan, regtest limits, grind rate, claims scorecard",
    )
    hashlock.add_argument("--bitcoind", default=None, help="Path to bitcoind 32.1 (default: $BITCOIN_BIN/bitcoind or PATH); regtest is skipped if absent")
    hashlock.add_argument("--pqsb", default=None, help="Clone of EspressoSystems/PQSB at the pinned commit, solver built: re-run its regtest demos")
    hashlock.add_argument("--skip-regtest", action="store_true")
    hashlock.add_argument("--skip-grind", action="store_true")
    hashlock.add_argument("--grind-seconds", type=float, default=2.0)
    hashlock.set_defaults(func=_hashlock)

    addl = sub.add_parser("additional-sigs", help="MAYO, CROSS, SQIsign (NIST additional-signature candidates, not standards): sizes, timings, block-space cost")
    addl.add_argument("--measure", action="store_true", help="re-time with the builds from scripts/build_additional.sh before writing the report")
    addl.set_defaults(func=_additional)

    lean = sub.add_parser("lean-audit", help="Audit Lean 4 proofs: sorry/axiom/native_decide scan, optional container build with #print axioms")
    lean.add_argument("--repo", required=True)
    lean.add_argument("--build", action="store_true", help="build in the container from auditor/lean (runs the project's code)")
    lean.add_argument("--out-dir", default=str(ROOT / "reports"))
    lean.add_argument("--name", default="lean_audit")
    lean.add_argument("--check", default="", help="compare with a committed audit JSON; exit 1 on any difference")
    lean.set_defaults(func=_lean)

    lat = sub.add_parser("lattice", help="lattice-estimator reruns for ML-DSA-44 and Falcon-512 vs NIST categories (indicative); sitoshi claim scan")
    lat.add_argument("--run", action="store_true", help="rerun the estimator in the pinned SageMath image (podman or docker) first")
    lat.add_argument("--sitoshi", default="", help="sitoshi checkout to scan for lattice security-bit claims")
    lat.set_defaults(func=_lattice)

    b360 = sub.add_parser("bip360", help="BIP-360 (P2MR) conformance: extract the pinned spec's rules, replay its vectors, check our assumptions (reports/bip360.*)")
    b360.add_argument("--check", action="store_true", help="regenerate and compare with the committed reports/bip360.*")
    b360.add_argument("--sitoshi", default="", help="sitoshi checkout: also print its P2MR claims checked against the rules (read as text)")
    b360.set_defaults(func=_bip360)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
