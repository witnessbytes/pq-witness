#!/bin/sh
# Runs inside the lean-audit image. /src is a clean copy of one Lean project; /out receives logs.
# The toolchain string was validated on the host before this script runs.
set -u
cd /src
TC=$(cat lean-toolchain)
elan toolchain install "$TC" > /out/toolchain.log 2>&1
echo "$?" > /out/toolchain.exit
elan run "$TC" lean --version > /out/lean_version.txt 2>&1
if grep -q '"name": *"mathlib"' lake-manifest.json 2>/dev/null; then
  lake exe cache get > /out/cache.log 2>&1
  echo "$?" > /out/cache.exit
fi
lake build > /out/build.log 2>&1
echo "$?" > /out/build.exit
if [ -f /out/PqwAxioms.lean ]; then
  cp /out/PqwAxioms.lean /src/PqwAxioms.lean
  lake env lean PqwAxioms.lean > /out/axioms.out 2>&1
  echo "$?" > /out/axioms.exit
fi
exit 0
