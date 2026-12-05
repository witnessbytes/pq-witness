"""Find lattice security-bit claims in a repository's text: estimator use, core-SVP or BKZ figures, "N-bit security"
statements and NIST level/category assertions. Read-only text scan; nothing in the scanned tree is executed."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

PATTERNS = {
    "estimator use": re.compile(r"lattice[-_ ]estimator|from\s+estimator\s+import|\b(?:LWE|SIS|NTRU)\.estimate\b", re.I),
    "core-SVP / BKZ figure": re.compile(r"core[- ]?SVP|\bBKZ[- ]?\d*\b|\bblock ?size\s*(?:β|beta)\b", re.I),
    "N-bit security": re.compile(r"\b\d{2,3}[- ]?bits?\s+(?:of\s+)?(?:classical\s+|quantum\s+|post-quantum\s+|PQ\s+)?security\b|\bsecurity\s+of\s+\d{2,3}\s+bits\b", re.I),
    "NIST level/category": re.compile(r"\bNIST\s+(?:security\s+)?(?:level|category)\s*[1-5]\b|\b(?:claimed_)?nist_level\b", re.I),
}
TEXT_SUFFIXES = {".md", ".py", ".json", ".txt", ".typ", ".tex", ".rs", ".c", ".h", ".sage", ".toml", ".yaml", ".yml"}
SKIP = {".git", "node_modules", ".lake", "__pycache__"}


def scan(repo: Path, max_hits: int = 50) -> dict[str, Any]:
    repo = repo.resolve()
    hits: list[dict[str, Any]] = []
    counts = {k: 0 for k in PATTERNS}
    files = 0
    for p in sorted(repo.rglob("*")):
        rel = p.relative_to(repo)
        if any(part in SKIP for part in rel.parts) or not p.is_file() or p.suffix not in TEXT_SUFFIXES or p.stat().st_size > 20_000_000:
            continue
        files += 1
        text = p.read_text(encoding="utf-8", errors="replace")
        for kind, rx in PATTERNS.items():
            for m in rx.finditer(text):
                counts[kind] += 1
                if len(hits) < max_hits:
                    a, b = max(0, m.start() - 120), min(len(text), m.end() + 120)
                    hits.append({"kind": kind, "file": str(rel), "line": text.count("\n", 0, m.start()) + 1, "text": re.sub(r"\s+", " ", text[a:b]).strip()})
    return {"files_scanned": files, "counts": counts, "claims_found": sum(counts.values()), "hits": hits}
