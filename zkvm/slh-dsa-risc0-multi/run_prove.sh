#!/usr/bin/env bash
# Run one multi-signature proof and record the peak resident memory of the
# host process plus every child (the r0vm prover), sampled every 2 s from /proc.
#   ./run_prove.sh N OUT_PREFIX      writes OUT_PREFIX.json, OUT_PREFIX.err, OUT_PREFIX.rss
set -euo pipefail
N="$1" OUT="$2"
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -z "${RISC0_DEV_MODE:-}" ] || { echo "unset RISC0_DEV_MODE" >&2; exit 2; }
SEGMENT_PO2="${SEGMENT_PO2:-19}" "$HERE/target/release/host" "$HERE/vectors.txt" "$N" prove > "$OUT.json" 2> "$OUT.err" &
PID=$!
peak=0
tree_rss() {  # sum VmRSS (KiB) over PID and all descendants
  local pids="$1" all="$1" next
  while [ -n "$pids" ]; do
    next=""
    for p in $pids; do next="$next $(cat /proc/$p/task/*/children 2>/dev/null)"; done
    pids="$(echo $next)"; all="$all $pids"
  done
  local s=0
  for p in $all; do r=$(awk '/^VmRSS/{print $2}' /proc/$p/status 2>/dev/null || echo 0); s=$((s + ${r:-0})); done
  echo $s
}
while kill -0 $PID 2>/dev/null; do
  r=$(tree_rss $PID); [ "$r" -gt "$peak" ] && peak=$r
  echo "$(date +%s) $r $peak" > "$OUT.rss"
  sleep 2
done
wait $PID; rc=$?
echo "{\"peak_tree_rss_kib\": $peak, \"exit\": $rc, \"mem_total_kib\": $(awk '/MemTotal/{print $2}' /proc/meminfo), \"nproc\": $(nproc)}" > "$OUT.rss"
exit $rc
