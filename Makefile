PYTHON ?= python3
export PYTHONPATH := $(CURDIR)

.PHONY: test report bench bench-ci regtest registry exposure stark hashlock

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

stark:
	$(PYTHON) -m auditor.bench.stark

exposure:
	$(PYTHON) -m auditor.exposure

hashlock:
	scripts/hashlock.sh
