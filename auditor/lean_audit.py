"""Audit Lean 4 proofs in a repository: what is proved, from which axioms, and what is claimed about it.

Two layers:

1. Static scan (always; no code runs). Finds Lean projects (lakefile.lean / lakefile.toml), the pinned toolchain,
   every `theorem`/`lemma` with its statement, and every `sorry`, `admit`, `axiom`, `native_decide`, `#print axioms`,
   `#exit`, `unsafe`, `@[implemented_by]`, `@[extern]` and `debug.skipKernelTC` outside comments and strings. It also
   collects the sentences in the repository's prose (Markdown, Typst, catalog JSON) that name each theorem.
2. Build (`--build`). Copies the committed tree (`git archive HEAD`, so untracked files are ignored) into a temporary
   directory and runs, in a container built from auditor/lean/Containerfile: the exact toolchain named in
   `lean-toolchain`, `lake build`, then `#print axioms` for every theorem found by the scan. The container gets no
   credentials. Building runs the project's own code (lakefile, macros, tactics), which is why it is a separate,
   explicit step and never runs inside the live-scorecard workflow.

Per theorem the result is one of:
- "kernel-checked, standard axioms only": built, and its axioms are a subset of propext, Classical.choice, Quot.sound;
- "incomplete: depends on sorryAx";
- "trusts compiled code (native_decide)": depends on Lean.ofReduceBool or Lean.trustCompiler;
- "relies on custom axiom(s)";
- "not built" (static flags only) or "build failed".
Whether a statement matches the claim made about it is not decided by the tool: both texts are put side by side.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from auditor.util import ROOT

STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
COMPILER_AXIOMS = {"Lean.ofReduceBool", "Lean.trustCompiler", "Lean.ofReduceNat"}
# Since about Lean 4.2x, `native_decide` no longer shows up as Lean.ofReduceBool: it adds an auxiliary axiom named
# `<theorem>._native.native_decide.ax_<i>_<j>` (seen with v4.36.0 on the fixture). Both forms mean the proof trusts
# the compiler and the code it runs, not only the kernel.
NATIVE_AUX_RE = re.compile(r"\._native\.native_decide\.ax_\d+(?:_\d+)*$")
TOOLCHAIN_RE = re.compile(r"^leanprover/lean4:(v\d+\.\d+\.\d+(?:-rc\d+)?|nightly-\d{4}-\d{2}-\d{2})$")
IMAGE = "localhost/pqw-lean-audit:1"
SKIP_DIRS = {".lake", "lake-packages", ".git", "node_modules"}
DECL_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|nonrec|partial|unsafe)\s+)*"
    r"(?P<kind>theorem|lemma|axiom|def|abbrev|instance|example|opaque|structure|inductive|class)\b\s*(?P<name>[^\s:({\[]*)",
    re.M,
)
FLAG_PATTERNS = {
    "sorry": re.compile(r"(?<![\w.'])sorry(?![\w'])"),
    "admit": re.compile(r"(?<![\w.'])admit(?![\w'])"),
    "native_decide": re.compile(r"(?<![\w.'])native_decide(?![\w'])"),
    "#print axioms": re.compile(r"#print\s+axioms\s+(\S+)"),
    "#exit": re.compile(r"^\s*#exit\b", re.M),
    "unsafe": re.compile(r"(?<![\w.'])unsafe(?![\w'])"),
    "@[implemented_by]": re.compile(r"implemented_by"),
    "@[extern]": re.compile(r"@\[\s*extern"),
    "debug.skipKernelTC": re.compile(r"debug\.skipKernelTC"),
    "Lean.ofReduceBool (explicit)": re.compile(r"Lean\.ofReduceBool"),
}


# ------------------------------------------------------------------------------------------ static scan
def strip_comments_and_strings(src: str) -> str:
    """Blank out comments (`--`, nested `/- -/`, doc comments) and string/char literals, keeping offsets and newlines."""
    out = list(src)
    i, n, depth = 0, len(src), 0

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        if depth == 0 and src.startswith("--", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/-", i):
            start, depth, i = i, 1, i + 2
            while i < n and depth:
                if src.startswith("/-", i):
                    depth, i = depth + 1, i + 2
                elif src.startswith("-/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            blank(start, i)
        elif src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, min(j, n))
            i = j + 1
        elif src[i] == "'" and i + 2 < n and (src[i + 2] == "'" or (src[i + 1] == "\\" and i + 3 < n and src[i + 3] == "'")) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'.")):
            j = i + (3 if src[i + 2] == "'" else 4)
            blank(i + 1, j - 1)
            i = j
        else:
            i += 1
    return "".join(out)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _namespaces(clean: str) -> list[tuple[int, str]]:
    """(offset, current namespace) at every namespace/section/end boundary."""
    stack: list[tuple[str, str]] = []  # (kind, name)
    marks = [(0, "")]
    for m in re.finditer(r"^[ \t]*(namespace|section|end)\b[ \t]*([^\s]*)", clean, re.M):
        kind, name = m.group(1), m.group(2)
        if kind in ("namespace", "section"):
            stack.append((kind, name))
        elif stack:
            stack.pop()
        ns = ".".join(nm for k, nm in stack if k == "namespace" and nm)
        marks.append((m.end(), ns))
    return marks


def _ns_at(marks: list[tuple[int, str]], pos: int) -> str:
    ns = ""
    for off, name in marks:
        if off <= pos:
            ns = name
        else:
            break
    return ns


def _statement(clean: str, start: int, end: int) -> str:
    """Text from after the name to the top-level `:=` (or `where`/`|`), whitespace collapsed."""
    depth = 0
    i = start
    while i < end:
        c = clean[i]
        if c in "([{⟨":
            depth += 1
        elif c in ")]}⟩":
            depth -= 1
        elif depth == 0 and clean.startswith(":=", i):
            break
        elif depth == 0 and re.match(r"\bwhere\b", clean[i:i + 6]) and clean[i - 1].isspace():
            break
        i += 1
    return re.sub(r"\s+", " ", clean[start:i]).strip()


def scan_file(path: Path, rel: str, module: str | None) -> dict[str, Any]:
    src = path.read_text(encoding="utf-8", errors="replace")
    clean = strip_comments_and_strings(src)
    marks = _namespaces(clean)
    decls = list(DECL_RE.finditer(clean))
    flags = []
    for kind, rx in FLAG_PATTERNS.items():
        for m in rx.finditer(clean):
            flags.append({"kind": kind, "line": _line(clean, m.start()), "text": src.splitlines()[_line(clean, m.start()) - 1].strip()[:200]})
    theorems, axioms = [], []
    for k, m in enumerate(decls):
        end = decls[k + 1].start() if k + 1 < len(decls) else len(clean)
        kind, name = m.group("kind"), m.group("name")
        ns = _ns_at(marks, m.start())
        full = name[1:] if name.startswith("_root_.") else (f"{ns}.{name}" if ns and name else name)
        body_flags = sorted({f["kind"] for f in flags if m.start() <= _offset(clean, f["line"]) < end and f["kind"] in ("sorry", "admit", "native_decide")})
        if kind in ("theorem", "lemma"):
            theorems.append({"name": full, "short_name": name.split(".")[-1], "kind": kind, "file": rel, "module": module, "line": _line(clean, m.start()),
                             "statement": _statement(clean, m.end(), end)[:2000], "static_flags_in_body": body_flags})
        elif kind == "axiom":
            axioms.append({"name": full, "file": rel, "line": _line(clean, m.start()), "statement": _statement(clean, m.end(), end)[:2000]})
    flags.sort(key=lambda f: (f["line"], f["kind"]))
    return {"file": rel, "module": module, "sha256": hashlib.sha256(src.encode()).hexdigest(), "theorems": theorems, "axioms": axioms, "flags": flags}


def _offset(text: str, line: int) -> int:
    pos = 0
    for _ in range(line - 1):
        pos = text.index("\n", pos) + 1
    return pos


def _walk(root: Path, suffixes: tuple[str, ...]) -> list[Path]:
    out = []
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file() and p.suffix in suffixes:
            out.append(p)
    return out


def find_projects(repo: Path) -> list[Path]:
    roots = set()
    for name in ("lakefile.lean", "lakefile.toml"):
        for p in repo.rglob(name):
            if not any(part in SKIP_DIRS for part in p.relative_to(repo).parts):
                roots.add(p.parent)
    return sorted(roots)


def _module(project: Path | None, path: Path) -> str | None:
    if project is None:
        return None
    rel = path.relative_to(project).with_suffix("")
    return ".".join(rel.parts)


def claim_mentions(repo: Path, names: list[str], limit: int = 3) -> dict[str, list[dict[str, Any]]]:
    """Sentences in the repository's prose that name each theorem (word-bounded, short or full name)."""
    texts = [p for p in _walk(repo, (".md", ".typ", ".json", ".txt")) if p.stat().st_size < 8_000_000]
    found: dict[str, list[dict[str, Any]]] = {n: [] for n in names}
    pats = {n: re.compile(r"(?<![\w.])" + re.escape(n) + r"(?![\w'])") for n in names}
    for p in texts:
        try:
            t = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for n, rx in pats.items():
            if len(found[n]) >= limit:
                continue
            for m in rx.finditer(t):
                a = t.rfind("\n", 0, m.start()) + 1
                b = t.find("\n", m.end())
                b = len(t) if b < 0 else b
                line = t[a:b].strip()
                if len(line) > 480:  # long lines (JSON, wrapped prose): keep a window around the name
                    off = m.start() - a
                    line = "..." + t[a:b][max(0, off - 220):off + 260].strip() + "..."
                found[n].append({"file": str(p.relative_to(repo)), "line": _line(t, m.start()), "text": line})
                if len(found[n]) >= limit:
                    break
    return found


def scan(repo: Path) -> dict[str, Any]:
    repo = repo.resolve()
    projects = find_projects(repo)
    lean_files = _walk(repo, (".lean",))
    files = []
    for p in lean_files:
        proj = next((r for r in sorted(projects, key=lambda r: -len(r.parts)) if r in p.parents), None)
        files.append(scan_file(p, str(p.relative_to(repo)), _module(proj, p)))
    proj_rows = []
    for r in projects:
        tc_path = r / "lean-toolchain"
        tc = tc_path.read_text(encoding="utf-8").strip() if tc_path.is_file() else None
        manifest = r / "lake-manifest.json"
        packages = []
        if manifest.is_file():
            try:
                packages = [{"name": x.get("name"), "rev": x.get("rev"), "url": x.get("url")} for x in json.loads(manifest.read_text(encoding="utf-8")).get("packages", [])]
            except (json.JSONDecodeError, AttributeError):
                packages = [{"error": "lake-manifest.json is not valid JSON"}]
        proj_rows.append({"path": str(r.relative_to(repo)) or ".", "toolchain": tc, "toolchain_pinned": bool(tc and TOOLCHAIN_RE.match(tc)),
                          "lakefile": "lakefile.toml" if (r / "lakefile.toml").is_file() else "lakefile.lean", "packages": packages})
    theorems = [t for f in files for t in f["theorems"]]
    mentions = claim_mentions(repo, sorted({t["short_name"] for t in theorems} | {t["name"] for t in theorems})) if theorems else {}
    for t in theorems:
        seen, ms = set(), []
        for key in (t["name"], t["short_name"]):
            for x in mentions.get(key, []):
                if (x["file"], x["line"]) not in seen:
                    seen.add((x["file"], x["line"]))
                    ms.append(x)
        t["claims"] = ms[:3]
    counts = {k: sum(1 for f in files for x in f["flags"] if x["kind"] == k) for k in FLAG_PATTERNS}
    digest = hashlib.sha256("\n".join(f"{f['file']} {f['sha256']}" for f in files).encode()).hexdigest() if files else None
    return {"lean_files": len(files), "projects": proj_rows, "files": files, "theorem_count": len(theorems),
            "custom_axioms": [a for f in files for a in f["axioms"]], "flag_counts": counts, "lean_tree_sha256": digest}


# ------------------------------------------------------------------------------------------ build
def clean_copy(repo: Path, dest: Path) -> str:
    """Committed tree only. Returns how the copy was made."""
    if (repo / ".git").exists() or subprocess.run(["git", "-C", str(repo), "rev-parse", "--git-dir"], capture_output=True).returncode == 0:
        top = Path(subprocess.check_output(["git", "-C", str(repo), "rev-parse", "--show-toplevel"], text=True).strip())
        prefix = str(repo.resolve().relative_to(top.resolve()))
        archive = subprocess.check_output(["git", "-C", str(top), "archive", "--format=tar", "HEAD", *( [prefix] if prefix != "." else [])])
        tmp = dest.parent / "archive.tar"
        tmp.write_bytes(archive)
        with tarfile.open(tmp) as tf:
            tf.extractall(dest.parent / "x", filter="data")
        src = dest.parent / "x" / prefix if prefix != "." else dest.parent / "x"
        shutil.move(str(src), str(dest))
        head = subprocess.check_output(["git", "-C", str(top), "rev-parse", "HEAD"], text=True).strip()
        return f"git archive {head} {prefix}"
    shutil.copytree(repo, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS))
    return "directory copy (not a git checkout)"


def parse_print_axioms(text: str) -> dict[str, list[str] | None]:
    """Parse `#print axioms` output: name -> axiom list ([] for none)."""
    out: dict[str, list[str] | None] = {}
    joined = re.sub(r"\n\s+", " ", text)
    for line in joined.splitlines():
        line = line.strip()
        if not line.startswith("'"):
            continue
        if "' does not depend on any axioms" in line:
            out[line[1:line.rindex("' does not depend on any axioms")]] = []
        elif "' depends on axioms: [" in line:
            i = line.rindex("' depends on axioms: [")
            body = line[i + len("' depends on axioms: ["):].split("]")[0]
            out[line[1:i]] = [x.strip() for x in body.split(",") if x.strip()]
    return out


def classify(axioms: list[str] | None, built: bool) -> str:
    if not built:
        return "not built"
    if axioms is None:
        return "build failed or name not resolved"
    s = set(axioms)
    if "sorryAx" in s:
        return "incomplete: depends on sorryAx"
    native = {a for a in s if a in COMPILER_AXIOMS or NATIVE_AUX_RE.search(a)}
    custom = s - STANDARD_AXIOMS - native
    if native and custom:
        return "trusts compiled code (native_decide) and relies on custom axiom(s): " + ", ".join(sorted(custom))
    if native:
        return "trusts compiled code (native_decide)"
    if custom:
        return "relies on custom axiom(s): " + ", ".join(sorted(custom))
    return "kernel-checked, standard axioms only"


def build_project(repo: Path, project_rel: str, theorems: list[dict], image: str = IMAGE, engine: str | None = None) -> dict[str, Any]:
    import os

    engine = engine or os.environ.get("PQW_CONTAINER_ENGINE") or shutil.which("podman") or shutil.which("docker")
    if not engine:
        return {"built": False, "reason": "no podman or docker on this host"}
    tc = (repo / project_rel / "lean-toolchain").read_text(encoding="utf-8").strip() if (repo / project_rel / "lean-toolchain").is_file() else None
    if not tc or not TOOLCHAIN_RE.match(tc):
        return {"built": False, "reason": f"lean-toolchain is missing or not an exact leanprover/lean4 release or nightly: {tc!r}"}
    with tempfile.TemporaryDirectory(prefix="pqw-lean-", ignore_cleanup_errors=True) as td:
        td = Path(td)
        src, out = td / "src", td / "out"
        out.mkdir()
        how = clean_copy(repo / project_rel, src)
        mods = sorted({t["module"] for t in theorems if t.get("module")})
        lines = [f"import {m}" for m in mods] + [""] + [f"#print axioms {t['name']}" for t in theorems]
        (out / "PqwAxioms.lean").write_text("\n".join(lines) + "\n", encoding="utf-8")
        shutil.copy(ROOT / "auditor" / "lean" / "run_in_container.sh", out / "run.sh")
        t0 = time.time()
        cmd = [engine, "run", "--rm", "-v", f"{src}:/src:Z", "-v", f"{out}:/out:Z", "-v", "pqw-lean-toolchains:/root/.elan/toolchains", image, "sh", "/out/run.sh"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6 * 3600)
        read = lambda n: (out / n).read_text(encoding="utf-8", errors="replace") if (out / n).is_file() else None  # noqa: E731
        build_exit = int(read("build.exit") or -1)
        axioms_text = read("axioms.out") or ""
        parsed = parse_print_axioms(axioms_text)
        return {
            "built": build_exit == 0, "toolchain": tc, "copy": how, "engine": Path(engine).name, "image": image, "container_exit": proc.returncode,
            "toolchain_install_exit": int(read("toolchain.exit") or -1), "toolchain_log_tail": (read("toolchain.log") or "")[-1500:], "lean_version": (read("lean_version.txt") or "").strip(),
            "build_exit": build_exit, "build_log_tail": (read("build.log") or "")[-4000:],
            "axioms_exit": int(read("axioms.exit") or -1), "axioms_output": axioms_text[-20000:], "axioms": parsed,
            "seconds": round(time.time() - t0, 1),
        }


# ------------------------------------------------------------------------------------------ report
def audit(repo: Path, build: bool = False, image: str = IMAGE) -> dict[str, Any]:
    repo = repo.resolve()
    s = scan(repo)
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True)
    doc: dict[str, Any] = {"schema": 1, "repo_commit": head.stdout.strip() if head.returncode == 0 else None, "scan": s, "builds": []}
    all_thms = [t for f in s["files"] for t in f["theorems"]]
    for p in s["projects"]:
        thms = [t for t in all_thms if p["path"] == "." or t["file"].startswith(p["path"].rstrip("/") + "/")]
        b = build_project(repo, p["path"], thms, image=image) if build else {"built": False, "reason": "static scan only (run with --build)"}
        b["project"] = p["path"]
        doc["builds"].append(b)
        for t in thms:
            ax = (b.get("axioms") or {}).get(t["name"]) if b.get("built") else None
            t["axioms"] = ax
            t["result"] = classify(ax, bool(b.get("built")))
    for t in all_thms:
        t.setdefault("axioms", None)
        t.setdefault("result", "not built (no Lean project file found)")
    doc["summary"] = {
        "lean_files": s["lean_files"], "projects": len(s["projects"]), "theorems": len(all_thms),
        "flag_counts": s["flag_counts"], "custom_axiom_declarations": len(s["custom_axioms"]),
        "results": {r: sum(1 for t in all_thms if t["result"] == r) for r in sorted({t["result"] for t in all_thms})},
    }
    return doc


def render(doc: dict[str, Any], title: str) -> str:
    s, sm = doc["scan"], doc["summary"]
    L = [f"# Lean proof audit: {title}", "", f"Commit read: `{doc['repo_commit']}`." if doc["repo_commit"] else "Not a git checkout.", ""]
    if not s["lean_files"]:
        L += ["No Lean files in this tree. Nothing to build.", ""]
        return "\n".join(L)
    L += [f"{sm['lean_files']} Lean files in {sm['projects']} project(s); {sm['theorems']} theorems. "
          + "Static findings: " + ", ".join(f"{k} {v}" for k, v in sm["flag_counts"].items() if v) + ".", ""]
    for p, b in zip(s["projects"], doc["builds"]):
        L.append(f"- Project `{p['path']}`: toolchain `{p['toolchain']}` ({'exact pin' if p['toolchain_pinned'] else 'NOT an exact pin'}), {p['lakefile']}, "
                 f"{len(p['packages'])} locked package(s). Build: " + (f"exit {b['build_exit']} ({b['lean_version']}, {b['seconds']} s, {b['copy']})" if "build_exit" in b else b.get("reason", "")))
    L += ["", "| Theorem | File | Result | Axioms | Static flags |", "| --- | --- | --- | --- | --- |"]
    for f in s["files"]:
        for t in f["theorems"]:
            ax = "not printed" if t["axioms"] is None else (", ".join(t["axioms"]) or "none")
            L.append(f"| `{t['name']}` | `{t['file']}:{t['line']}` | {t['result']} | {ax} | {', '.join(t['static_flags_in_body']) or '-'} |")
    if s["custom_axioms"]:
        L += ["", "## Custom axioms", ""] + [f"- `{a['name']}` (`{a['file']}:{a['line']}`): `{a['statement']}`" for a in s["custom_axioms"]]
    L += ["", "## What each theorem states, and what is said about it", "",
          "The tool does not judge whether a statement matches a claim; it prints both.", ""]
    for f in s["files"]:
        for t in f["theorems"]:
            L += [f"### `{t['name']}`", "", f"Statement: `{t['statement']}`", ""]
            if t["claims"]:
                L += [f"- `{c['file']}:{c['line']}`: {c['text']}" for c in t["claims"]]
            else:
                L.append("- No sentence in the repository's prose names this theorem.")
            L.append("")
    flags = [x | {"file": f["file"]} for f in s["files"] for x in f["flags"]]
    if flags:
        L += ["## Every static finding", "", "| File | Line | Kind | Text |", "| --- | --- | --- | --- |"]
        L += [f"| `{x['file']}` | {x['line']} | {x['kind']} | `{x['text'].replace('|', '\\|')}` |" for x in flags]
        L.append("")
    return "\n".join(L)


def comparable(doc: dict[str, Any]) -> dict[str, Any]:
    """The parts of an audit that must reproduce exactly: the static scan (minus nothing) and, per theorem, the
    printed axioms and verdict. Build times, log text and the copy's commit are excluded."""
    thms = {t["name"]: {"axioms": t.get("axioms"), "result": t.get("result")} for f in doc["scan"]["files"] for t in f["theorems"]}
    scan = json.loads(json.dumps(doc["scan"]))
    for f in scan["files"]:
        for t in f["theorems"]:
            t.pop("axioms", None)
            t.pop("result", None)
    return {"scan": scan, "theorems": thms, "built": [b.get("built") for b in doc["builds"]],
            "lean_version": [b.get("lean_version") for b in doc["builds"]]}


def main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(prog="auditor lean-audit", description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--build", action="store_true", help="build in the lean-audit container and run #print axioms (runs the project's code)")
    ap.add_argument("--image", default=IMAGE)
    ap.add_argument("--out-dir", default=str(ROOT / "reports"))
    ap.add_argument("--name", default="lean_audit", help="output file stem")
    ap.add_argument("--check", default="", help="compare with a committed audit JSON; exit 1 on any difference")
    a = ap.parse_args(argv)
    doc = audit(Path(a.repo), build=a.build, image=a.image)
    if a.check:
        ref = comparable(json.loads(Path(a.check).read_text(encoding="utf-8")))
        new = comparable(doc)
        if ref != new:
            print(json.dumps({"committed": ref["theorems"], "fresh": new["theorems"], "built": [ref["built"], new["built"]]}, indent=1))
            print("lean-audit: MISMATCH against", a.check)
            return 1
        print("lean-audit: matches", a.check)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{a.name}.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / f"{a.name}.md").write_text(render(doc, a.repo), encoding="utf-8")
    print(json.dumps(doc["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
