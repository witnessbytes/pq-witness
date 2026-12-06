#!/usr/bin/env bash
# Independent rerun of the deterministic measurements in a pinned container (docs/REPRODUCE.md).
#
#   scripts/repro.sh                    fast path: tests + every deterministic check, about 3 min after the build
#   scripts/repro.sh --timing           also rerun the timing benchmarks (reported against bands, never gated)
#   scripts/repro.sh --risc0            build the risc0 target and compare zkVM executor cycles (slow first build)
#   scripts/repro.sh --risc0-prove      also produce the composite proof (about 17 min and 9 GB RAM on 8 cores)
#   scripts/repro.sh --risc0-multi      N-signature SLH-DSA zkVM: executor cycles for every recorded N (exact)
#   scripts/repro.sh --risc0-multi-prove  also the N=4 composite + succinct proof (about 1 h, 4.5 GB; sizes exact, times banded)
#   scripts/repro.sh --snapshot FILE    also rescan a mounted UTXO snapshot (utxo-965000.dat, 9.5 GB)
#   scripts/repro.sh --no-container     same runner in a local venv (needs LIBOQS_PREFIX, BITCOIN_BIN, /tmp/sitoshi-pin)
#   scripts/repro.sh --runtime docker   pick the runtime (default: podman if present, else docker)
#   scripts/repro.sh --no-record        do not write measurements/repro_run_<date>.json and reports/repro_report.md
#   scripts/repro.sh --out DIR          keep the runner output (report, fresh files, pytest.xml) in DIR
#
# The image is built from `git archive HEAD`, so it holds exactly the committed tree; uncommitted edits are ignored.
# Exit status is 0 only when every exact item matches.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
RUNTIME="" TARGET=repro CONTAINER=1 RECORD=1 SNAPSHOT="" OUT_ARG=""
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --timing) ARGS+=(--timing) ;;
    --risc0) TARGET=risc0; ARGS+=(--risc0) ;;
    --risc0-prove) TARGET=risc0; ARGS+=(--risc0-prove) ;;
    --risc0-multi) TARGET=risc0; ARGS+=(--risc0-multi) ;;
    --risc0-multi-prove) TARGET=risc0; ARGS+=(--risc0-multi-prove) ;;
    --snapshot) SNAPSHOT="$(realpath "$2")"; shift ;;
    --no-container) CONTAINER=0 ;;
    --runtime) RUNTIME="$2"; shift ;;
    --no-record) RECORD=0 ;;
    --out) OUT_ARG="$2"; shift ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

COMMIT="$(git rev-parse HEAD)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "note: the working tree has uncommitted changes; the run uses commit ${COMMIT:0:12} only" >&2
fi
STAMP="$(date -u +%Y-%m-%d)"
if [ -n "$OUT_ARG" ]; then mkdir -p "$OUT_ARG"; OUT="$(realpath "$OUT_ARG")"; else OUT="$(mktemp -d "${TMPDIR:-/tmp}/pq-witness-repro.XXXXXX")"; fi
chmod 0777 "$OUT"
CTX="$(mktemp -d "${TMPDIR:-/tmp}/pq-witness-ctx.XXXXXX")"
trap 'rm -rf "$CTX"' EXIT
git archive --format=tar HEAD | tar -x -C "$CTX"

status=0
if [ "$CONTAINER" = 1 ]; then
  if [ -z "$RUNTIME" ]; then
    if command -v podman >/dev/null; then RUNTIME=podman; elif command -v docker >/dev/null; then RUNTIME=docker
    else echo "neither podman nor docker found; use --no-container" >&2; exit 2; fi
  fi
  TAG="localhost/pq-witness-repro:${COMMIT:0:12}-${TARGET}"
  rt() { (cd "$CTX" && "$RUNTIME" "$@"); }   # the runtime may leave state files in its working directory
  echo "== build ($RUNTIME, target $TARGET) =="
  rt build --target "$TARGET" -f "$CTX/repro/Containerfile" -t "$TAG" "$CTX"
  IMAGE_ID="$(rt image inspect --format '{{.Id}}' "$TAG")"
  case "$IMAGE_ID" in sha256:*) ;; *) IMAGE_ID="sha256:$IMAGE_ID" ;; esac
  DIGEST=""
  if [ "$RUNTIME" = podman ]; then DIGEST="$(rt image inspect --format '{{.Digest}}' "$TAG")"; fi
  RT_VERSION="$(rt --version)"
  BASE="$(sed -n 's/^ARG PYTHON_IMAGE=//p' "$CTX/repro/Containerfile")"
  IMAGE_JSON="$(python3 -c 'import json,sys; print(json.dumps(dict(zip(["tag","id","digest","runtime","base","target","network"], sys.argv[1:]))))' \
    "$TAG" "$IMAGE_ID" "${DIGEST:-not available from this runtime for a local image}" "$RT_VERSION" "$BASE" "$TARGET" "none (--network=none)")"
  RUN_OPTS=(--rm --network=none -e "REPRO_COMMIT=$COMMIT" -e "REPRO_IMAGE_JSON=$IMAGE_JSON" -v "$OUT:/out")
  if [ "$RUNTIME" = podman ]; then RUN_OPTS+=(--userns=keep-id:uid=1000,gid=1000); else RUN_OPTS+=(--user "$(id -u):$(id -g)" -e HOME=/tmp); fi
  [ -n "$SNAPSHOT" ] && RUN_OPTS+=(-v "$SNAPSHOT:/snapshot/utxo.dat:ro") && ARGS+=(--snapshot /snapshot/utxo.dat)
  echo "== run (network disabled) =="
  rt run "${RUN_OPTS[@]}" "$TAG" "${ARGS[@]}" || status=$?
else
  VENV="$ROOT/.deps/repro-venv"
  if [ ! -x "$VENV/bin/python" ]; then
    python3 -m venv "$VENV"
    "$VENV/bin/pip" install --disable-pip-version-check --require-hashes --no-deps -r repro/requirements.lock
  fi
  : "${LIBOQS_PREFIX:?set LIBOQS_PREFIX to a liboqs 0.16.0 install (scripts/build_liboqs.sh)}"
  : "${BITCOIN_BIN:?set BITCOIN_BIN to the verified Bitcoin Core 32.1 bin directory}"
  [ -d /tmp/sitoshi-pin ] || echo "note: /tmp/sitoshi-pin missing; the sitoshi item will be skipped" >&2
  [ -n "$SNAPSHOT" ] && ARGS+=(--snapshot "$SNAPSHOT")
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/pq-witness-work.XXXXXX")"
  cp -a "$CTX/." "$WORK/"
  IMAGE_JSON='{"runtime":"none (--no-container)","network":"host"}'
  (cd "$WORK" && PATH="$BITCOIN_BIN:$PATH" LD_LIBRARY_PATH="$LIBOQS_PREFIX/lib" PYTHONPATH="$WORK" PYTHONHASHSEED=0 TZ=UTC \
    REPRO_COMMIT="$COMMIT" REPRO_IMAGE_JSON="$IMAGE_JSON" "$VENV/bin/python" -m auditor.repro --ref "$CTX" --work "$WORK" --out "$OUT" "${ARGS[@]}") || status=$?
  rm -rf "$WORK"
fi

if [ ! -f "$OUT/repro_report.json" ]; then
  echo "the runner did not produce a report (exit $status)" >&2
  exit 1
fi
echo "== report: $OUT/repro_report.md =="
if [ "$RECORD" = 1 ]; then
  cp "$OUT/repro_report.json" "measurements/repro_run_${STAMP}.json"
  cp "$OUT/repro_report.md" "reports/repro_report.md"
  echo "recorded measurements/repro_run_${STAMP}.json and reports/repro_report.md"
fi
python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["summary"]; print(json.dumps(s))' "$OUT/repro_report.json"
exit "$status"
