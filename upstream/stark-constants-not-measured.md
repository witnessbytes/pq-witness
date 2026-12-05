# Mark the STARK block-weight row as not measured

`implementation/consensus/block_weight_sim.py` fills `stark-agg-slh` with a proof size and a per-transaction verify time that this repository does not measure. The benchmark JSON copied to the site repeats those figures.

This patch leaves `verify_ms` and `aggregated_block_proof_bytes` unset for that scheme. `simulate_scheme` returns `status: not measured` and does not compute vbytes or verify time from those fields. The two benchmark JSON files replace the old row with that status. `implementation/consensus/test_block_weight_stark.py` checks the source no longer contains the old constants and that the simulated row has no vbyte or verify field.

Apply with `git am upstream/stark-constants-not-measured.patch` on commit `0e601f6`. Local branch: `patch-stark-not-measured`. Not pushed.

The MIT license and the copyright of the Sitoshi Research Council are unchanged.
