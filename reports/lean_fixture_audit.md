# Lean proof audit: tests/fixtures/lean_fixture

Commit read: `8117931ff300dffc5666c6476004f706efd8d673`.

2 Lean files in 1 project(s); 6 theorems. Static findings: sorry 1, native_decide 1.

- Project `.`: toolchain `leanprover/lean4:v4.36.0` (exact pin), lakefile.toml, 0 locked package(s). Build: exit 0 (Lean (version 4.36.0, x86_64-unknown-linux-gnu, commit 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9, Release), 1.1 s, git archive 8117931ff300dffc5666c6476004f706efd8d673 tests/fixtures/lean_fixture)

| Theorem | File | Result | Axioms | Static flags |
| --- | --- | --- | --- | --- |
| `Fixture.add_comm'` | `Fixture/Basic.lean:8` | kernel-checked, standard axioms only | none | - |
| `Fixture.em'` | `Fixture/Basic.lean:11` | kernel-checked, standard axioms only | propext, Classical.choice, Quot.sound | - |
| `Fixture.block_weight_bound` | `Fixture/Basic.lean:14` | incomplete: depends on sorryAx | sorryAx | sorry |
| `Fixture.uses_axiom` | `Fixture/Basic.lean:21` | relies on custom axiom(s): Fixture.pq_check_cost | Fixture.pq_check_cost | - |
| `Fixture.by_native` | `Fixture/Basic.lean:24` | trusts compiled code (native_decide) | Fixture.by_native._native.native_decide.ax_1_1 | native_decide |
| `Fixture.Deep.nested` | `Fixture/Basic.lean:30` | kernel-checked, standard axioms only | none | - |

## Custom axioms

- `Fixture.pq_check_cost` (`Fixture/Basic.lean:18`): `: ∀ n : Nat, n * 50 ≤ n * 3256`

## What each theorem states, and what is said about it

The tool does not judge whether a statement matches a claim; it prints both.

### `Fixture.add_comm'`

Statement: `(a b : Nat) : a + b = b + a`

- `CLAIMS.md:4`: - `add_comm'` proves addition of naturals commutes.

### `Fixture.em'`

Statement: `(p : Prop) : p ∨ ¬p`

- No sentence in the repository's prose names this theorem.

### `Fixture.block_weight_bound`

Statement: `(n : Nat) (h : n ≤ 4000000) : n ≤ 4000001`

- `CLAIMS.md:3`: - `block_weight_bound` proves that every block fits the weight limit.

### `Fixture.uses_axiom`

Statement: `: 2 * 50 ≤ 2 * 3256`

- No sentence in the repository's prose names this theorem.

### `Fixture.by_native`

Statement: `: 2 ^ 20 = 1048576`

- No sentence in the repository's prose names this theorem.

### `Fixture.Deep.nested`

Statement: `(x : Nat) : x = x`

- No sentence in the repository's prose names this theorem.

## Every static finding

| File | Line | Kind | Text |
| --- | --- | --- | --- |
| `Fixture/Basic.lean` | 15 | sorry | `sorry` |
| `Fixture/Basic.lean` | 24 | native_decide | `theorem by_native : 2 ^ 20 = 1048576 := by native_decide` |
