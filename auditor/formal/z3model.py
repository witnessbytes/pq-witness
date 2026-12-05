"""Migration race in which T_q is a constraint, not a label.

Times are integers in seconds. Block intervals are not a probability
distribution: a result is safe only when it survives every interval in
[B_min, B_max]. The attacker is given the slowest legal chain, because
that minimizes confirmation depth.

Commit-reveal (destination binding): the honest commit is already k
blocks deep when the public key is revealed. Further blocks during T_q
only make it deeper. On the slowest legal chain the number of those
blocks is the unique n with n*B_max <= T_q < (n+1)*B_max, i.e.
n = floor(T_q / B_max). The attacker can reorg the commit only if
k + n <= R_max. A competing destination is invalid while the commit
stands, so mempool delay alone is not theft. That is the binding axiom.
Turning binding off reduces the case to a naked mempool race; the tests
require those two answers to differ.

Naked spend: the key is usable T seconds after exposure. Exposure is the
broadcast for a hashed output, or max(0, T_q - exposure_age) from now
for a key that is already on chain. The attacker wins by being mined at
or before the honest transaction (ties go to the attacker when
attacker_can_outbid is set) or by reorging a confirmation that is still
within R_max.

No-ECC output: an ECC key-recovery attacker has no public key. The
solver is given that fact and the theft assertion is unsat for every
T_q. This does not prove the post-quantum signature, the STARK, or
anything else unforgeable. Those attacks are outside the model.

QRAMP after the deadline: legacy signatures are invalid, so the quantum
attacker cannot steal with one, and the inactive owner cannot spend with
one either.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from z3 import And, Bool, Int, Not, Or, Solver, sat, unsat


@dataclass(frozen=True)
class Scenario:
    name: str
    T_q: int
    M_min: int
    M_max: int
    B_min: int
    B_max: int
    k: int
    R_max: int
    exposure_age: int
    freeze_at: int | None
    attacker_can_outbid: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "T_q_seconds": self.T_q,
            "mempool_min_seconds": self.M_min,
            "mempool_max_seconds": self.M_max,
            "block_interval_min_seconds": self.B_min,
            "block_interval_max_seconds": self.B_max,
            "commit_depth_k": self.k,
            "reorg_budget_blocks": self.R_max,
            "exposure_age_seconds": self.exposure_age,
            "freeze_at_seconds": self.freeze_at,
            "attacker_can_outbid": self.attacker_can_outbid,
            "kind": "scenario-input",
        }


def _check(scenario: Scenario) -> None:
    if scenario.B_min <= 0 or scenario.B_max <= 0:
        raise ValueError("block interval bounds must be positive")
    if scenario.B_min > scenario.B_max:
        raise ValueError("B_min > B_max")
    if scenario.M_min < 0 or scenario.M_max < scenario.M_min:
        raise ValueError("bad mempool bounds")
    if scenario.k < 0 or scenario.R_max < 0 or scenario.T_q < 0 or scenario.exposure_age < 0:
        raise ValueError("negative time or depth")
    if scenario.freeze_at is not None and scenario.freeze_at < 0:
        raise ValueError("negative freeze")


def _finish(solver: Solver, tracked_extra: dict[str, Any] | None = None) -> dict[str, Any]:
    result = solver.check()
    if result == sat:
        model = solver.model()
        concrete = {}
        for d in model.decls():
            val = model[d]
            if val is None:
                continue
            try:
                concrete[d.name()] = val.as_long()
            except AttributeError:
                continue
        return {"z3": "sat", "verdict": "attack", "model": concrete, "unsat_core": []}
    if result == unsat:
        core = sorted(str(c) for c in solver.unsat_core())
        return {"z3": "unsat", "verdict": "no_attack", "model": None, "unsat_core": core}
    raise RuntimeError(f"Z3 returned {result}")


def _solver() -> Solver:
    s = Solver()
    s.set(unsat_core=True, timeout=5000)
    return s


def solve_no_ecc(scenario: Scenario) -> dict[str, Any]:
    """ECC key recovery against an output that never carries an ECC key."""
    _check(scenario)
    s = _solver()
    ecc = Bool("ecc_pubkey_present")
    s.assert_and_track(ecc == False, "no_ecc_pubkey")  # noqa: E712
    s.assert_and_track(ecc, "attacker_needs_ecc_pubkey")
    # T_q is declared so a reader of the assertions can see it is not used.
    t_q = Int("T_q")
    s.assert_and_track(t_q == scenario.T_q, "T_q_unused_for_this_attacker")
    out = _finish(s)
    out["attacker"] = "ecc-key-recovery"
    out["outside_model"] = ["pq-signature-forgery", "stark-soundness", "hash-preimage"]
    return out


def solve_commit_reveal(scenario: Scenario, binding: bool) -> dict[str, Any]:
    """Unexposed hashed coin. Binding selects the commit-reveal rule."""
    _check(scenario)
    s = _solver()
    T_q = Int("T_q")
    B_max = Int("B_max")
    k = Int("k")
    R = Int("R_max")
    n = Int("n_extra")
    m_h = Int("m_h")
    m_a = Int("m_a")
    bind = Bool("binding")
    s.assert_and_track(T_q == scenario.T_q, "ax_T_q")
    s.assert_and_track(B_max == scenario.B_max, "ax_B_max")
    s.assert_and_track(k == scenario.k, "ax_k")
    s.assert_and_track(R == scenario.R_max, "ax_R_max")
    s.assert_and_track(bind == binding, "destination_binding")
    s.assert_and_track(And(m_h >= scenario.M_min, m_h <= scenario.M_max), "honest_mempool_delay")
    s.assert_and_track(And(m_a >= scenario.M_min, m_a <= scenario.M_max), "attacker_mempool_delay")
    s.assert_and_track(n >= 0, "n_nonneg")
    # Slowest legal chain during the quantum computation.
    s.assert_and_track(n * B_max <= T_q, "n_blocks_fit_in_T_q")
    s.assert_and_track((n + 1) * B_max > T_q, "one_more_block_does_not_fit")
    depth_attack = k + n <= R
    if scenario.attacker_can_outbid:
        front = T_q + m_a <= m_h
    else:
        front = T_q + m_a < m_h
    s.assert_and_track(Or(And(bind, depth_attack), And(Not(bind), front)), "attacker_wins")
    out = _finish(s)
    out["attacker"] = "ecc-key-recovery"
    out["binding"] = binding
    out["axioms"] = [
        "pubkey hidden until reveal (hash preimage; not proved here)",
        "slowest chain in [B_min, B_max] minimizes depth",
        "destination binding makes a different destination invalid while the commit stands" if binding else "no destination binding",
        "integer seconds",
    ]
    if out["verdict"] == "attack" and out["model"] is not None:
        # Concrete slow-chain witness, in addition to whatever Z3 assigned.
        n_star = scenario.T_q // scenario.B_max
        out["model"]["n_extra_slowest_chain"] = n_star
        out["model"]["commit_depth_at_key_recovery"] = scenario.k + n_star
    return out


def solve_naked(scenario: Scenario, *, already_exposed: bool, respect_freeze: bool) -> dict[str, Any]:
    _check(scenario)
    s = _solver()
    T_q = Int("T_q")
    exposure = Int("exposure_age")
    T = Int("T_until_key")
    B_max = Int("B_max")
    R = Int("R_max")
    m_h = Int("m_h")
    m_a = Int("m_a")
    n = Int("n_extra")
    gap = Int("gap")
    s.assert_and_track(T_q == scenario.T_q, "ax_T_q")
    s.assert_and_track(exposure == scenario.exposure_age, "ax_exposure_age")
    s.assert_and_track(B_max == scenario.B_max, "ax_B_max")
    s.assert_and_track(R == scenario.R_max, "ax_R_max")
    if already_exposed:
        s.assert_and_track(
            Or(And(exposure <= T_q, T == T_q - exposure), And(exposure > T_q, T == 0)),
            "key_ready_from_existing_exposure",
        )
    else:
        s.assert_and_track(T == T_q, "key_ready_at_broadcast")
    s.assert_and_track(And(m_h >= scenario.M_min, m_h <= scenario.M_max), "honest_mempool_delay")
    s.assert_and_track(And(m_a >= scenario.M_min, m_a <= scenario.M_max), "attacker_mempool_delay")
    if scenario.attacker_can_outbid:
        front = T + m_a <= m_h
    else:
        front = T + m_a < m_h
    reorg = And(m_h <= T, gap == T - m_h, n >= 0, n * B_max <= gap, (n + 1) * B_max > gap, 1 + n <= R)
    attack = Or(front, reorg)
    if respect_freeze:
        if scenario.freeze_at is None:
            raise ValueError("respect_freeze requires freeze_at")
        freeze = Int("freeze_at")
        s.assert_and_track(freeze == scenario.freeze_at, "ax_freeze_at")
        # A legacy signature cannot be mined at or after the deadline.
        attack = And(attack, T + m_a < freeze)
    s.assert_and_track(attack, "attacker_wins")
    out = _finish(s)
    out["attacker"] = "ecc-key-recovery"
    out["already_exposed"] = already_exposed
    out["respect_freeze"] = respect_freeze
    return out


def solve_frozen_owner(scenario: Scenario) -> dict[str, Any]:
    """Can the owner include a legacy spend before the freeze?

    verdict no_attack here means we could NOT find a legal owner spend,
    i.e. the owner loses access. The caller maps that polarity.
    """
    _check(scenario)
    if scenario.freeze_at is None:
        raise ValueError("freeze required")
    s = _solver()
    m_h = Int("m_h")
    freeze = Int("freeze_at")
    s.assert_and_track(freeze == scenario.freeze_at, "ax_freeze_at")
    s.assert_and_track(And(m_h >= scenario.M_min, m_h <= scenario.M_max), "honest_mempool_delay")
    s.assert_and_track(m_h < freeze, "owner_included_before_freeze")
    out = _finish(s)
    # Polarity: sat means the owner can still spend.
    if out["z3"] == "sat":
        out["verdict"] = "owner_can_spend"
    else:
        out["verdict"] = "owner_cannot_spend"
    return out


def solve_case(kind: str, scenario: Scenario) -> dict[str, Any]:
    if kind == "no_ecc":
        return solve_no_ecc(scenario)
    if kind == "commit_reveal":
        return solve_commit_reveal(scenario, binding=True)
    if kind == "commit_reveal_unbound":
        return solve_commit_reveal(scenario, binding=False)
    if kind == "naked_fresh":
        return solve_naked(scenario, already_exposed=False, respect_freeze=False)
    if kind == "naked_exposed":
        return solve_naked(scenario, already_exposed=True, respect_freeze=False)
    if kind == "naked_exposed_freeze":
        return solve_naked(scenario, already_exposed=True, respect_freeze=True)
    if kind == "frozen_owner":
        return solve_frozen_owner(scenario)
    raise ValueError(kind)


# Headline scenarios. Every number here is a scenario input. None of them
# is a measurement of quantum computers, mempools, or the live chain.
def scenarios() -> list[Scenario]:
    year = 365 * 24 * 3600
    day = 24 * 3600
    common = dict(M_min=0, M_max=600, B_min=600, B_max=600, k=6, R_max=3, exposure_age=5 * year, freeze_at=30 * day)
    return [
        Scenario("fast_quantum_mempool", T_q=30, **common),
        Scenario("slow_quantum_mempool", T_q=7 * day, **common),
        Scenario("boundary_tq_599", T_q=599, M_min=0, M_max=0, B_min=600, B_max=600, k=6, R_max=6, exposure_age=0, freeze_at=None),
        Scenario("boundary_tq_600", T_q=600, M_min=0, M_max=0, B_min=600, B_max=600, k=6, R_max=6, exposure_age=0, freeze_at=None),
        Scenario("sitoshi_gap_tq_10", T_q=10, M_min=0, M_max=0, B_min=600, B_max=600, k=2, R_max=3, exposure_age=0, freeze_at=None),
        Scenario("sitoshi_gap_tq_1200", T_q=1200, M_min=0, M_max=0, B_min=600, B_max=600, k=2, R_max=3, exposure_age=0, freeze_at=None),
        Scenario("binding_contrast", T_q=30, M_min=0, M_max=3600, B_min=600, B_max=600, k=100, R_max=6, exposure_age=0, freeze_at=None),
        Scenario("slow_blocks_long_tq", T_q=day, M_min=0, M_max=0, B_min=1, B_max=10**9, k=6, R_max=6, exposure_age=0, freeze_at=None),
        Scenario("qramp_already_frozen", T_q=0, M_min=0, M_max=600, B_min=600, B_max=600, k=6, R_max=3, exposure_age=year, freeze_at=0),
        Scenario("exposed_but_tq_not_elapsed", T_q=day, M_min=0, M_max=600, B_min=600, B_max=600, k=6, R_max=3, exposure_age=60, freeze_at=None),
    ]


# (case_id, proposal, coin_class, kind)
CASES: list[tuple[str, str, str, str]] = [
    ("p2mr-unspent", "bip-360-p2mr", "unspent_p2mr_output", "no_ecc"),
    ("p2mr-schnorr-spend", "bip-360-p2mr", "schnorr_leaf_spend", "naked_fresh"),
    ("p2mr-legacy-exposed", "bip-360-p2mr", "already_exposed_legacy", "naked_exposed"),
    ("commit-reveal-unexposed", "commit-reveal", "unexposed_hashed", "commit_reveal"),
    ("commit-reveal-unbound", "commit-reveal", "unexposed_hashed_no_binding", "commit_reveal_unbound"),
    ("commit-reveal-exposed", "commit-reveal", "already_exposed", "naked_exposed"),
    ("qramp-before-deadline", "qramp", "already_exposed_before_deadline", "naked_exposed_freeze"),
    ("qramp-owner-after-deadline", "qramp", "inactive_owner_after_deadline", "frozen_owner"),
    ("pq-output", "pq-signature-output", "pq_spend_no_ecc_key", "no_ecc"),
    ("pq-legacy-exposed", "pq-signature-output", "already_exposed_legacy_untouched", "naked_exposed"),
    ("stark-output", "stark-aggregation", "aggregated_spend_no_ecc_key", "no_ecc"),
    ("stark-legacy-exposed", "stark-aggregation", "already_exposed_legacy_untouched", "naked_exposed"),
]


def run_all() -> dict[str, Any]:
    rows = []
    for scenario in scenarios():
        for case_id, proposal, coin_class, kind in CASES:
            # Freeze-respecting cases need a deadline. Others ignore it.
            if kind in ("naked_exposed_freeze", "frozen_owner") and scenario.freeze_at is None:
                continue
            result = solve_case(kind, scenario)
            rows.append(
                {
                    "case": case_id,
                    "proposal": proposal,
                    "coin_class": coin_class,
                    "kind": kind,
                    "scenario": scenario.name,
                    "scenario_input": scenario.as_dict(),
                    **result,
                }
            )
    return {
        "model": "ecc-key-recovery migration race",
        "time_unit": "integer seconds",
        "quantification": "worst case over block intervals in [B_min, B_max]; not a distribution",
        "results": rows,
    }


def sitoshi_hollow_vulnerable(k: int, r_max: int) -> bool:
    """The check sitoshi actually encodes: commit depth versus reorg depth.

    T_q is not an argument. Both the fast and slow quantum scenarios in
    that file reduce to this comparison.
    """
    return not (k > r_max)
