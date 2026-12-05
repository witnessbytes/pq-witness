# Constrain the migration race by T_q

`implementation/formal/migration_race_z3.py` stores `T_q` on each scenario and does not pass it to the solver. Scenarios that differ only in `T_q` therefore have the same result.

This patch delays the attacker commit by `T_q // block_sec` blocks after the reveal. `implementation/formal/test_migration_race_z3.py` checks the pair `T_q = 599` and `T_q = 600` at `k = 6`, `R_max = 6`, and `block_sec = 600`: the first is satisfiable and the second is not.

The delay is integer division of the scenario inputs. It is not a measurement of quantum hardware.

Apply with `git am upstream/z3-tq-constrains-result.patch` on commit `0e601f6`. Local branch: `patch-z3-tq`. Not pushed.

The MIT license and the copyright of the Sitoshi Research Council are unchanged.
