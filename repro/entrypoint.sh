#!/bin/sh
# Container entrypoint: copy the committed tree (/ref, read-only reference) to a scratch work tree, run every check
# there, and write the reproduction report to /out. Arguments go to `python -m auditor.repro`.
set -eu
rm -rf /tmp/work && cp -a /ref /tmp/work
rm -rf /tmp/sitoshi-pin && cp -a /opt/sitoshi /tmp/sitoshi-pin   # the path tests/test_compare_sitoshi.py looks for
cd /tmp/work
export PYTHONPATH=/tmp/work
exec python -m auditor.repro --ref /ref --work /tmp/work --out "${REPRO_OUT:-/out}" "$@"
