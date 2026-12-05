# Lean proof audit (`auditor lean-audit`)

What it answers for each Lean 4 theorem in a repository: does it compile, which axioms does the kernel say it
depends on, and what does the theorem actually state next to what the repository's prose says it proves.

```
python -m auditor.cli lean-audit --repo <path>            # static scan only, runs nothing from <path>
python -m auditor.cli lean-audit --repo <path> --build    # also builds in a container and runs #print axioms
make lean-audit-fixture                                   # the fixture, checked against measurements/lean_fixture_audit.json
```

## Static scan (no code runs)

- Projects: every `lakefile.lean` / `lakefile.toml` outside `.lake`; the `lean-toolchain` string must be an exact
  release or nightly (`leanprover/lean4:v4.36.0`, `leanprover/lean4:nightly-YYYY-MM-DD`); `stable` or a missing file
  is reported as not pinned and is not built. Locked packages come from `lake-manifest.json`.
- Comments (`--`, nested `/- -/`, doc comments), strings and character literals are blanked before matching, so
  a `sorry` in a docstring or a string is not counted.
- Findings: `sorry`, `admit`, `native_decide`, `axiom` declarations, `#print axioms`, `#exit`, `unsafe`,
  `@[implemented_by]`, `@[extern]`, `debug.skipKernelTC`, explicit `Lean.ofReduceBool`.
- Theorems: every `theorem` and `lemma`, with its fully qualified name (namespace stack; sections do not add a
  prefix; `_root_.` is honoured), its statement (text up to the top-level `:=`), its module and line.
- Claims: lines in `.md`, `.typ`, `.json`, `.txt` files that name the theorem (up to three).

## Build (`--build`)

Building a Lean project runs its code: the lakefile, macros, tactics, and for Mathlib `lake exe cache get`. So the
build is explicit, happens in a container, and is never run by the live-scorecard workflow (which holds a write token).

1. The committed tree is copied with `git archive HEAD` (untracked and ignored files are left out).
2. The container (`auditor/lean/Containerfile`: Debian bookworm-slim by digest, elan v4.5.0 by SHA-256) installs
   the exact toolchain from `lean-toolchain`, runs `lake exe cache get` if Mathlib is locked, then `lake build`.
3. A generated file imports every module that has a theorem and runs `#print axioms` on each, and the output is parsed.

Result per theorem:

| Result | Meaning |
| --- | --- |
| kernel-checked, standard axioms only | built, and axioms ⊆ {propext, Classical.choice, Quot.sound} |
| incomplete: depends on sorryAx | some proof in its dependency cone is `sorry` |
| trusts compiled code (native_decide) | depends on `Lean.ofReduceBool` / `Lean.trustCompiler`, or on the auxiliary axiom `<name>._native.native_decide.ax_i_j` that Lean 4.36 adds for `native_decide` |
| relies on custom axiom(s) | depends on an `axiom` declared in the project |
| not built / build failed | static flags only |

Measured on the fixture with Lean 4.36.0: `native_decide` no longer shows up as `Lean.ofReduceBool` in
`#print axioms`; it shows up as `Fixture.by_native._native.native_decide.ax_1_1`. A tool that only looks for
`ofReduceBool` would report that proof as using a custom axiom, or miss it.

The tool does not decide whether a statement matches a claim. It prints both: in the fixture,
`block_weight_bound` is described as proving "every block fits the weight limit" while it states
`n ≤ 4000000 → n ≤ 4000001`, and it is `sorry` anyway.

## sitoshi

At every sitoshi commit read so far (latest `a56f00ef`) there are no `.lean` files, no lakefile and no
`lean-toolchain`. The live scorecard runs the static scan on each new commit and reports the counts in its Math
lab section, so Lean files show up the day they are committed. The containerized build is then a manual step:
`python -m auditor.cli lean-audit --repo <sitoshi clone> --build`.
