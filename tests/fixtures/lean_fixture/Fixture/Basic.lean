/-!
Fixture for `auditor lean-audit`. Each declaration exercises one thing the audit must report.
The word sorry in this comment, and in the string below, must not be counted.
-/
namespace Fixture

/-- Clean: kernel-checked, no axioms. -/
theorem add_comm' (a b : Nat) : a + b = b + a := Nat.add_comm a b

/-- Clean but classical: depends on Classical.choice (and propext, Quot.sound). -/
theorem em' (p : Prop) : p ∨ ¬p := Classical.em p

/-- Incomplete: the proof is `sorry`, so it depends on sorryAx. The statement is also weaker than its name suggests. -/
theorem block_weight_bound (n : Nat) (h : n ≤ 4000000) : n ≤ 4000001 := by
  sorry

/-- A custom axiom. -/
axiom pq_check_cost : ∀ n : Nat, n * 50 ≤ n * 3256

/-- Depends on the custom axiom. -/
theorem uses_axiom : 2 * 50 ≤ 2 * 3256 := pq_check_cost 2

/-- Trusts the compiler: native_decide adds Lean.ofReduceBool. -/
theorem by_native : 2 ^ 20 = 1048576 := by native_decide

def label : String := "sorry axiom native_decide"  -- a string, not a finding

section Inner
namespace Deep
theorem nested (x : Nat) : x = x := rfl
end Deep
end Inner

end Fixture
