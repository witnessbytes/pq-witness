"""Closed form of the migration race.

`tests/test_closed_form.py` checks these predicates against the Z3 solver
on the scenario suite and on a grid. The live what-if panel calls this
module. `auditor prove` still runs Z3 and prints cores and models.
"""

from __future__ import annotations

from auditor.formal.z3model import Scenario


def _t_until_key(scenario: Scenario, already_exposed: bool) -> int:
    if already_exposed:
        return max(0, scenario.T_q - scenario.exposure_age)
    return scenario.T_q


def commit_reveal_attack(scenario: Scenario, binding: bool) -> bool:
    n_extra = scenario.T_q // scenario.B_max
    if binding:
        return scenario.k + n_extra <= scenario.R_max
    return scenario.T_q + scenario.M_min <= scenario.M_max


def naked_attack(scenario: Scenario, *, already_exposed: bool, respect_freeze: bool) -> bool:
    ready = _t_until_key(scenario, already_exposed)
    earliest = ready + scenario.M_min
    front = earliest <= scenario.M_max
    if ready < scenario.M_min:
        reorg = False
    else:
        gap = max(0, ready - scenario.M_max)
        depth = 1 + gap // scenario.B_max
        reorg = depth <= scenario.R_max
    if respect_freeze:
        if scenario.freeze_at is None:
            raise ValueError("freeze required")
        # The attacker's inclusion delay is at least M_min, and the same
        # delay variable is shared with the reorg branch in the Z3 encoding.
        if earliest >= scenario.freeze_at:
            return False
    return front or reorg


def owner_can_spend(scenario: Scenario) -> bool:
    if scenario.freeze_at is None:
        raise ValueError("freeze required")
    return scenario.M_min < scenario.freeze_at


def verdict(kind: str, scenario: Scenario) -> str:
    if kind == "no_ecc":
        return "no_attack"
    if kind == "commit_reveal":
        return "attack" if commit_reveal_attack(scenario, True) else "no_attack"
    if kind == "commit_reveal_unbound":
        return "attack" if commit_reveal_attack(scenario, False) else "no_attack"
    if kind == "naked_fresh":
        return "attack" if naked_attack(scenario, already_exposed=False, respect_freeze=False) else "no_attack"
    if kind == "naked_exposed":
        return "attack" if naked_attack(scenario, already_exposed=True, respect_freeze=False) else "no_attack"
    if kind == "naked_exposed_freeze":
        return "attack" if naked_attack(scenario, already_exposed=True, respect_freeze=True) else "no_attack"
    if kind == "frozen_owner":
        return "owner_can_spend" if owner_can_spend(scenario) else "owner_cannot_spend"
    raise ValueError(kind)
