"""T_q has to be able to change the answer. Sitoshi's check cannot."""

from auditor.formal.z3model import (
    Scenario,
    run_all,
    sitoshi_hollow_vulnerable,
    solve_commit_reveal,
    solve_naked,
    solve_no_ecc,
)


def _sc(**kw) -> Scenario:
    base = dict(
        name="t",
        T_q=0,
        M_min=0,
        M_max=0,
        B_min=600,
        B_max=600,
        k=6,
        R_max=6,
        exposure_age=0,
        freeze_at=None,
    )
    base.update(kw)
    return Scenario(**base)


def test_commit_reveal_boundary_flips_with_t_q():
    low = solve_commit_reveal(_sc(name="low", T_q=599), binding=True)
    high = solve_commit_reveal(_sc(name="high", T_q=600), binding=True)
    assert low["verdict"] == "attack"
    assert low["model"]["n_extra"] == 0
    assert low["model"]["k"] == 6
    assert high["verdict"] == "no_attack"
    assert "ax_T_q" in high["unsat_core"]
    assert "destination_binding" in high["unsat_core"]


def test_sitoshi_hollow_check_does_not_flip():
    # k=2, R=3: sitoshi reports both the 10s and the long-T_q cases vulnerable,
    # because the encoded constraint is only k > R.
    assert sitoshi_hollow_vulnerable(2, 3) is True
    fast = solve_commit_reveal(_sc(name="f", T_q=10, k=2, R_max=3), binding=True)
    slow = solve_commit_reveal(_sc(name="s", T_q=1200, k=2, R_max=3), binding=True)
    assert fast["verdict"] == "attack"
    assert slow["verdict"] == "no_attack"
    assert "ax_T_q" in slow["unsat_core"]


def test_naked_reorg_boundary_flips_with_t_q():
    common = dict(M_min=0, M_max=0, B_min=600, B_max=600, k=1, R_max=1, exposure_age=0, freeze_at=None)
    low = solve_naked(_sc(name="n599", T_q=599, **common), already_exposed=False, respect_freeze=False)
    high = solve_naked(_sc(name="n600", T_q=600, **common), already_exposed=False, respect_freeze=False)
    assert low["verdict"] == "attack"
    assert high["verdict"] == "no_attack"
    assert "ax_T_q" in high["unsat_core"]


def test_pq_output_does_not_flip_with_t_q():
    a = solve_no_ecc(_sc(name="a", T_q=0))
    b = solve_no_ecc(_sc(name="b", T_q=10**9))
    assert a["verdict"] == "no_attack"
    assert b["verdict"] == "no_attack"
    assert "no_ecc_pubkey" in a["unsat_core"]
    assert "ax_T_q" not in a["unsat_core"]
    assert "T_q_unused_for_this_attacker" not in a["unsat_core"]


def test_binding_changes_the_outcome():
    sc = _sc(name="deep", T_q=30, M_min=0, M_max=3600, k=100, R_max=6)
    bound = solve_commit_reveal(sc, binding=True)
    unbound = solve_commit_reveal(sc, binding=False)
    assert bound["verdict"] == "no_attack"
    assert unbound["verdict"] == "attack"
    assert "destination_binding" in bound["unsat_core"]


def test_slow_block_bound_can_cancel_a_long_t_q():
    safe = solve_commit_reveal(_sc(name="fastblocks", T_q=86400, B_max=600, k=6, R_max=6), binding=True)
    unsafe = solve_commit_reveal(
        _sc(name="slowblocks", T_q=86400, B_min=1, B_max=10**9, k=6, R_max=6),
        binding=True,
    )
    assert safe["verdict"] == "no_attack"
    assert unsafe["verdict"] == "attack"


def test_already_exposed_depends_on_exposure_age_and_t_q():
    recent = solve_naked(
        _sc(name="recent", T_q=86400, M_max=600, exposure_age=60, R_max=3, k=6),
        already_exposed=True,
        respect_freeze=False,
    )
    old = solve_naked(
        _sc(name="old", T_q=86400, M_max=600, exposure_age=10 * 365 * 86400, R_max=3, k=6),
        already_exposed=True,
        respect_freeze=False,
    )
    assert recent["verdict"] == "no_attack"
    assert old["verdict"] == "attack"


def test_qramp_freeze_stops_theft_and_owner():
    from auditor.formal.z3model import solve_frozen_owner

    frozen = _sc(name="frozen", T_q=0, M_max=600, exposure_age=365 * 86400, freeze_at=0, R_max=3)
    theft = solve_naked(frozen, already_exposed=True, respect_freeze=True)
    owner = solve_frozen_owner(frozen)
    assert theft["verdict"] == "no_attack"
    assert owner["verdict"] == "owner_cannot_spend"
    open_window = _sc(name="open", T_q=0, M_max=600, exposure_age=365 * 86400, freeze_at=30 * 86400, R_max=3)
    assert solve_naked(open_window, already_exposed=True, respect_freeze=True)["verdict"] == "attack"
    assert solve_frozen_owner(open_window)["verdict"] == "owner_can_spend"


def test_full_matrix_runs_and_records_cores():
    report = run_all()
    assert report["results"]
    by = {}
    for row in report["results"]:
        by[(row["case"], row["scenario"])] = row
    gap_fast = by[("commit-reveal-unexposed", "sitoshi_gap_tq_10")]
    gap_slow = by[("commit-reveal-unexposed", "sitoshi_gap_tq_1200")]
    assert gap_fast["verdict"] == "attack"
    assert gap_slow["verdict"] == "no_attack"
    assert gap_fast["model"]["T_q"] == 10
    assert "ax_T_q" in gap_slow["unsat_core"]
