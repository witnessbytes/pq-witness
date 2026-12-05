#!/usr/bin/env bash
# One command for the hash-lock audit:
#   scripts/hashlock.sh            fetch bitcoind 32.1 (SHA-256 checked against sources/hashlock.json), run `auditor hashlock`
#   scripts/hashlock.sh --pqsb     also clone EspressoSystems/PQSB at the pinned commit, build its CPU solver and
#                                  verifier, check the paper hash, and re-run the authors' regtest demos
# Downloads go to .deps/ (git-ignored). Needs python3, curl, sha256sum; --pqsb also needs git, g++ and cargo.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
pin() { $PY -c "import json,sys; d=json.load(open('sources/hashlock.json')); print(eval('d'+sys.argv[1]))" "$1"; }

DEPS=.deps/hashlock
mkdir -p "$DEPS"
URL=$(pin '["bitcoin_core"]["url"]')
SUM=$(pin '["bitcoin_core"]["sha256"]')
TAR=$DEPS/$(basename "$URL")
if [[ ! -x $DEPS/bitcoin-32.1/bin/bitcoind ]]; then
  [[ -f $TAR ]] || curl -fsSL -o "$TAR" "$URL"
  echo "$SUM  $TAR" | sha256sum -c -
  tar -xzf "$TAR" -C "$DEPS"
fi
BITCOIND=$(readlink -f "$DEPS/bitcoin-32.1/bin/bitcoind")

ARGS=(--bitcoind "$BITCOIND")
if [[ ${1:-} == --pqsb ]]; then
  PQSB=$DEPS/PQSB
  COMMIT=$(pin '["repositories"]["pqsb"]["commit"]')
  [[ -d $PQSB/.git ]] || git clone -q "$(pin '["repositories"]["pqsb"]["url"]')" "$PQSB"
  git -C "$PQSB" checkout -q "$COMMIT"
  APP=$PQSB/pqai-btc-everything/implementation-app
  sh "$APP/solver/build.sh"
  (cd "$APP/verifier" && cargo build --release -q)
  $PY -m auditor.hashlock.sources --pqsb "$PQSB"
  ARGS+=(--pqsb "$PQSB")
fi
$PY -m auditor.hashlock.sources
$PY -m auditor.cli hashlock "${ARGS[@]}"
