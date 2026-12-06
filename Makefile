PYTHON ?= python3
export PYTHONPATH := $(CURDIR)

.PHONY: bip360 additional-sigs additional-sigs-measure lean-audit-fixture lattice sitoshi-regtest live migration-cost ecdsa-len test report bench bench-ci regtest registry exposure stark hashlock repro repro-timing repro-risc0 repro-risc0-multi repro-risc0-multi-prove

test:
	$(PYTHON) -m pytest -q

registry:
	$(PYTHON) -m auditor.registry

report: registry
	$(PYTHON) -m auditor.report

bench:
	$(PYTHON) -m auditor.bench.run_oqs
	$(PYTHON) -m auditor.bench.schnorr

bench-ci:
	$(PYTHON) -m auditor.bench.run_oqs --ci

regtest:
	$(PYTHON) -m auditor.regtest

sitoshi-regtest:
	$(PYTHON) -m auditor.sitoshi_regtest

bip360:
	$(PYTHON) -m auditor.cli bip360
	$(PYTHON) -m auditor.bip360_regtest

stark:
	$(PYTHON) -m auditor.bench.stark

exposure:
	$(PYTHON) -m auditor.exposure

hashlock:
	scripts/hashlock.sh

# Pinned-container rerun of the tests and every deterministic measurement (docs/REPRODUCE.md).
repro:
	scripts/repro.sh

repro-timing:
	scripts/repro.sh --timing

repro-risc0:
	scripts/repro.sh --risc0

# N-signature SLH-DSA zkVM (docs/slh-dsa-stark-aggregation.md): cycles exact; the -prove target reruns N=4 (about 1 h)
repro-risc0-multi:
	scripts/repro.sh --risc0-multi

repro-risc0-multi-prove:
	scripts/repro.sh --risc0-multi-prove

# Rerun the sitoshi checks on a local clone: make live SITOSHI=/path/to/sitoshi
live:
	$(PYTHON) -m auditor.live_scorecard --repo $(SITOSHI) --out-dir reports/live

# Block space and fees to migrate the exposed UTXO set (docs/migration-cost.md)
migration-cost:
	$(PYTHON) -m auditor.migration_cost

ecdsa-len:
	$(PYTHON) -m auditor.bench.ecdsa_len

# MAYO, CROSS, SQIsign (NIST additional-signature candidates, not standards); docs/additional-sigs.md
additional-sigs:
	$(PYTHON) -m auditor.additional_cost

additional-sigs-measure:
	bash scripts/build_additional.sh
	$(PYTHON) -m auditor.bench.additional
	$(PYTHON) -m auditor.additional_cost

# Lean proof audit of the fixture project, built in the container (docs/lean-audit.md)
lean-audit-fixture:
	podman build -t localhost/pqw-lean-audit:1 -f auditor/lean/Containerfile auditor/lean || docker build -t localhost/pqw-lean-audit:1 -f auditor/lean/Containerfile auditor/lean
	$(PYTHON) -m auditor.lean_audit --repo tests/fixtures/lean_fixture --build --out-dir build --name lean_fixture_audit --check measurements/lean_fixture_audit.json

# lattice-estimator reruns in the pinned SageMath image (docs/lattice.md)
lattice:
	$(PYTHON) -m auditor.lattice.run
	$(PYTHON) -m auditor.lattice.report
