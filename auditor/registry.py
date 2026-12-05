"""Proposal registry. Hashes are computed from the vendored bytes.

`python -m auditor.registry --write` refreshes sources/registry.json after a
re-fetch. `python -m auditor.registry` checks the vendored bytes against
that file and does not touch the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from auditor.util import ROOT, sha256_file

REGISTRY_PATH = ROOT / "sources" / "registry.json"

# Paths are relative to the repo root. URLs are the upstream locations that
# were fetched to produce the vendored bytes.
SOURCES: list[dict[str, Any]] = [
    {
        "id": "bip-360",
        "url": "https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0360.mediawiki",
        "raw_url": "https://raw.githubusercontent.com/bitcoin/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0360.mediawiki",
        "repo": "https://github.com/bitcoin/bips",
        "git_commit": "c597d68e983096f623817c9feb1692d46722eb89",
        "path": "sources/upstream/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0360.mediawiki",
        "license": "BSD-3-Clause (stated in the BIP preamble)",
    },
    {
        "id": "bip-360-vectors",
        "url": "https://github.com/bitcoin/bips/tree/c597d68e983096f623817c9feb1692d46722eb89/bip-0360/ref-impl",
        "repo": "https://github.com/bitcoin/bips",
        "git_commit": "c597d68e983096f623817c9feb1692d46722eb89",
        "paths": [
            "sources/upstream/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0360/ref-impl/common/tests/data/p2mr_construction.json",
            "sources/upstream/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0360/ref-impl/common/tests/data/p2mr_pqc_construction.json",
            "sources/upstream/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0360/ref-impl/common/tests/data/p2mr_spending.json",
            "sources/upstream/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0360/ref-impl/python/p2mr.py",
        ],
        "license": "BSD-3-Clause (stated in the BIP preamble)",
        "note": "BIP-360 test vectors and Python reference implementation at the same commit as the BIP text. `auditor bip360` recomputes every construction and spending vector independently of p2mr.py.",
    },
    {
        "id": "bip-341",
        "url": "https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0341.mediawiki",
        "raw_url": "https://raw.githubusercontent.com/bitcoin/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0341.mediawiki",
        "repo": "https://github.com/bitcoin/bips",
        "git_commit": "c597d68e983096f623817c9feb1692d46722eb89",
        "path": "sources/upstream/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0341.mediawiki",
        "license": "BSD-3-Clause (stated in the BIP preamble)",
    },
    {
        "id": "bip-342",
        "url": "https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0342.mediawiki",
        "raw_url": "https://raw.githubusercontent.com/bitcoin/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0342.mediawiki",
        "repo": "https://github.com/bitcoin/bips",
        "git_commit": "c597d68e983096f623817c9feb1692d46722eb89",
        "path": "sources/upstream/bips/c597d68e983096f623817c9feb1692d46722eb89/bip-0342.mediawiki",
        "license": "BSD-3-Clause (stated in the BIP preamble)",
    },
    {
        "id": "commit-reveal-delving",
        "url": "https://delvingbitcoin.org/t/post-quantum-migrations-via-commit-then-reveal-ala-bip16-an-alternative-to-sunsetting/2467",
        "path": "sources/upstream/delving/commit-then-reveal-2467.html",
        "note": "Archive hash is the SHA-256 of the HTML fetched from that URL.",
    },
    {
        "id": "stark-delving",
        "url": "https://delvingbitcoin.org/t/post-quantum-signatures-and-scaling-bitcoin-with-starks/1584",
        "path": "sources/upstream/delving/post-quantum-signatures-starks-1584.html",
        "note": "Archive hash is the SHA-256 of the HTML fetched from that URL. The post argues for STARK aggregation; it does not publish a proof-size measurement this repo treats as data.",
    },
    {
        "id": "qramp-mailing-list",
        "url": "https://mailing-list.bitcoindevs.xyz/bitcoindev/08a544fa-a29b-45c2-8303-8c5bde8598e7n@googlegroups.com/",
        "path": "sources/upstream/mailing-list/qramp-agustin-cruz-2025-02-11.html",
        "note": "Agustin Cruz, bitcoin-dev, 2025-02-11. The message links to github.com/chucrut/bips, which returned 'repository not found' when fetched on 2026-12-05, so there is no pinned commit for that draft.",
    },
    {
        "id": "nist-csrc-pqc",
        "url": "https://csrc.nist.gov/projects/post-quantum-cryptography",
        "path": "sources/upstream/nist/csrc-pqc-projects.html",
        "note": "States that FIPS 204 and FIPS 205 are published and that Falcon standardization (FIPS 206) is underway. No FIPS 206 PDF was found at the draft URL tried the same day.",
    },
    {
        "id": "fips-204",
        "url": "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf",
        "path": "sources/upstream/nist/fips204.pdf",
        "doi": "10.6028/NIST.FIPS.204",
    },
    {
        "id": "fips-205",
        "url": "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf",
        "path": "sources/upstream/nist/fips205.pdf",
        "doi": "10.6028/NIST.FIPS.205",
    },
    {
        "id": "nist-ir-8413",
        "url": "https://nvlpubs.nist.gov/nistpubs/ir/2022/NIST.IR.8413.pdf",
        "path": "sources/upstream/nist/nist-ir8413.pdf",
        "note": "2022 status report selecting Falcon for standardization. Not a final FIPS 206.",
    },
    {
        "id": "bitcoin-core-v32.1",
        "url": "https://github.com/bitcoin/bitcoin/releases/tag/v32.1",
        "git_commit": "f0de87f040621468b956f01f526a43a010310501",
        "git_tag": "v32.1",
        "tarball_url": "https://bitcoincore.org/bin/bitcoin-core-32.1/bitcoin-32.1-x86_64-linux-gnu.tar.gz",
        "tarball_sha256": "61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963",
        "paths": [
            "sources/upstream/bitcoin-core/v32.1/consensus.h",
            "sources/upstream/bitcoin-core/v32.1/script.h",
            "sources/upstream/bitcoin-core/v32.1/policy.h",
            "sources/upstream/bitcoin-core/v32.1/policy.cpp",
            "sources/upstream/bitcoin-core/v32.1/interpreter.h",
            "sources/upstream/bitcoin-core/v32.1/interpreter.cpp",
            "sources/upstream/bitcoin-core/v32.1/chainparams.cpp",
            "sources/upstream/bitcoin-core/v32.1/truc_policy.h",
            "sources/upstream/bitcoin-core/v32.1/SHA256SUMS",
        ],
        "license": "MIT (file headers). Bitcoin Core is not modified.",
    },
    {
        "id": "liboqs-0.16.0",
        "url": "https://github.com/open-quantum-safe/liboqs/releases/tag/0.16.0",
        "repo": "https://github.com/open-quantum-safe/liboqs",
        "git_commit": "5a1a854b0dc9f2141bdc771c555ee60c37950183",
        "git_tag": "0.16.0",
        "paths": ["sources/upstream/liboqs/0.16.0/sig.h"],
        "note": "Only src/sig/sig.h is vendored, for the public signature API. The benchmark binary reports OQS_version() and the measurement file records it. Rebuild with scripts/build_liboqs.sh.",
    },
    {
        "id": "liboqs-0.16.0-additional",
        "url": "https://github.com/open-quantum-safe/liboqs/releases/tag/0.16.0",
        "git_commit": "5a1a854b0dc9f2141bdc771c555ee60c37950183",
        "git_tag": "0.16.0",
        "note": "Second minimal build of the same release with MAYO, CROSS, ML-DSA-44 and Falcon-padded-512 enabled (scripts/build_additional.sh). Nothing is vendored.",
    },
    {
        "id": "liboqs-main-sqisign-round3",
        "url": "https://github.com/open-quantum-safe/liboqs/tree/c6afe364978323eedd045038c94035ecb00cec38",
        "repo": "https://github.com/open-quantum-safe/liboqs",
        "git_commit": "c6afe364978323eedd045038c94035ecb00cec38",
        "note": "Unreleased liboqs main (0.18.0-dev), the only liboqs with SQIsign: round-3 sets SQIsign-p324-3, -p500-27, -p664-17 (docs/algorithms/sig/sqisign.yml: spec v3.0, upstream github.com/bhess/the-sqisign bf37fc8). Built by scripts/build_additional.sh. Nothing is vendored.",
    },
    {
        "id": "nist-ir-8610",
        "url": "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8610.pdf",
        "path": "sources/upstream/nist/nist-ir8610.pdf",
        "doi": "10.6028/NIST.IR.8610",
        "note": "Second-round status report on the additional signatures (May 2026): FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign and UOV advance to round 3; CROSS is eliminated (section 3.1). NIST's announcement page notes HAWK was withdrawn on 2026-07-29.",
    },
    {
        "id": "sqisign-nist-v2",
        "url": "https://github.com/SQISign/the-sqisign/releases/tag/nist-v2",
        "repo": "https://github.com/SQISign/the-sqisign",
        "git_commit": "91e9e464fe5400192d13e1f9240cbf180200a103",
        "git_tag": "nist-v2",
        "note": "SQIsign round-2 reference implementation (SQISIGN_BUILD_TYPE=ref, GMP_LIBRARY=MINI), built by scripts/build_additional.sh. liboqs 0.16.0 has no SQIsign. Nothing is vendored.",
    },
    {
        "id": "lattice-estimator",
        "url": "https://github.com/malb/lattice-estimator",
        "repo": "https://github.com/malb/lattice-estimator",
        "git_commit": "67e4e7d7f658b572128c22698a0fb6226e1e8358",
        "note": "Run read-only inside the SageMath image below by auditor/lattice/run.py. Nothing is vendored.",
    },
    {
        "id": "sagemath-10.10-image",
        "url": "https://hub.docker.com/r/sagemath/sagemath",
        "image": "docker.io/sagemath/sagemath:10.10",
        "image_digest": "sha256:4562582e9da21605ce1507932effb548d44888ed9e35ec768616049e6776391d",
        "note": "Free, official SageMath container. Pulled by digest.",
    },
    {
        "id": "elan-v4.5.0",
        "url": "https://github.com/leanprover/elan/releases/tag/v4.5.0",
        "asset": "elan-x86_64-unknown-linux-gnu.tar.gz",
        "asset_sha256": "797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4",
        "note": "Lean toolchain manager installed in auditor/lean/Containerfile; the toolchain itself is whatever the audited project's lean-toolchain pins.",
    },
]


PROPOSALS: list[dict[str, Any]] = [
    {
        "id": "bip-360-p2mr",
        "name": "BIP-360 Pay-to-Merkle-Root (formerly P2QRH, then P2TSH)",
        "sources": ["bip-360", "bip-341", "bip-342", "bitcoin-core-v32.1"],
        "mechanisms": [
            "Removes the Taproot key-path spend. The pinned text says this resists long-exposure attacks and does not by itself resist short-exposure attacks.",
            "Script-path execution follows BIP-342. Bitcoin Core v32.1 rejects initial witness elements larger than MAX_SCRIPT_ELEMENT_SIZE before a 0xc0 leaf runs.",
            "Post-quantum signature opcodes are explicitly deferred.",
        ],
    },
    {
        "id": "commit-reveal",
        "name": "Commit-then-reveal migration",
        "sources": ["commit-reveal-delving"],
        "mechanisms": [
            "A hash of the intended migration is confirmed before the public key is revealed.",
            "Earliest valid commitment binds the destination.",
            "Does not apply to outputs whose public keys are already exposed.",
        ],
    },
    {
        "id": "qramp",
        "name": "QRAMP deadline migration",
        "sources": ["qramp-mailing-list"],
        "mechanisms": [
            "Mandatory migration window, after which legacy ECDSA spends are invalid.",
            "The pinned message describes a deadline, not a destination-binding commit.",
            "Unmigrated coins become unspendable. The draft repository named in the message was not available to pin.",
        ],
    },
    {
        "id": "hash-slh-dsa",
        "name": "SLH-DSA (SPHINCS+), FIPS 205",
        "sources": ["fips-205", "liboqs-0.16.0", "bip-360"],
        "mechanisms": [
            "Stateless hash-based signatures. Sizes and timings in this repo are measured from liboqs, not copied from FIPS tables.",
            "No Bitcoin consensus opcode verifies SLH-DSA in the pinned Bitcoin Core tree.",
        ],
    },
    {
        "id": "lattice-ml-dsa",
        "name": "ML-DSA (Dilithium), FIPS 204",
        "sources": ["fips-204", "liboqs-0.16.0", "bip-360"],
        "mechanisms": [
            "Module-lattice signatures. Sizes and timings are measured from liboqs.",
            "No Bitcoin consensus opcode verifies ML-DSA in the pinned Bitcoin Core tree.",
        ],
    },
    {
        "id": "lattice-fn-dsa",
        "name": "FN-DSA / Falcon",
        "sources": ["nist-csrc-pqc", "nist-ir-8413", "liboqs-0.16.0"],
        "mechanisms": [
            "The pinned NIST page says Falcon standardization is underway. This repo does not treat any byte length as a final FIPS 206 encoding.",
            "Measured algorithms are liboqs Falcon-512, Falcon-1024, and the padded variants.",
        ],
    },
    {
        "id": "stark-aggregation",
        "name": "STARK signature aggregation",
        "sources": ["stark-delving"],
        "mechanisms": [
            "Block-level aggregation of post-quantum signatures into one transparent proof, as argued on Delving Bitcoin.",
            "Proof size and verify time are not measured in this repo.",
        ],
    },
]


def _hash_entry(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    paths = entry.get("paths") or ([entry["path"]] if "path" in entry else [])
    hashes = {}
    for rel in paths:
        path = ROOT / rel
        if not path.is_file():
            raise FileNotFoundError(rel)
        hashes[rel] = sha256_file(path)
    if hashes:
        out["sha256"] = hashes
    return out


def build_registry() -> dict[str, Any]:
    return {
        "fetched": "2026-12-05",
        "sources": [_hash_entry(s) for s in SOURCES],
        "proposals": PROPOSALS,
        "unavailable": [
            {
                "url": "https://github.com/chucrut/bips",
                "attempt": "git ls-remote HEAD",
                "result": "repository not found",
                "date": "2026-12-05",
            },
            {
                "url": "https://csrc.nist.gov/pubs/fips/206/ipd",
                "attempt": "HTTP GET",
                "result": "404",
                "date": "2026-12-05",
            },
        ],
    }


def verify_registry(path: Path = REGISTRY_PATH) -> list[str]:
    if not path.is_file():
        return [f"missing {path}"]
    data = json.loads(path.read_text(encoding="utf-8"))
    errors = []
    by_id = {s["id"]: s for s in data["sources"]}
    for proposal in data["proposals"]:
        for sid in proposal["sources"]:
            if sid not in by_id:
                errors.append(f"{proposal['id']} cites unknown source {sid}")
        # Sizes do not belong in the registry.
        blob = json.dumps(proposal)
        for banned in ("pubkey_bytes", "sig_bytes", "verify_ms"):
            if banned in blob:
                errors.append(f"{proposal['id']} contains {banned}")
    for entry in data["sources"]:
        recorded = entry.get("sha256") or {}
        for rel, digest in recorded.items():
            file_path = ROOT / rel
            if not file_path.is_file():
                errors.append(f"missing vendored file {rel}")
                continue
            actual = sha256_file(file_path)
            if actual != digest:
                errors.append(f"hash mismatch {rel}: registry {digest} actual {actual}")
    return errors


def main() -> None:
    import sys

    if "--write" in sys.argv:
        payload = build_registry()
        REGISTRY_PATH.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {REGISTRY_PATH}")
        return
    errors = verify_registry()
    if errors:
        for err in errors:
            print(err)
        raise SystemExit(1)
    print(f"registry ok ({REGISTRY_PATH})")


if __name__ == "__main__":
    main()
