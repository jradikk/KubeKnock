#!/usr/bin/env bash
# Run every M0 check on freshly created clusters: gate.sh <rounds> <profile>...
source "$(dirname "$0")/../../hack/lib.sh"
ROUNDS=$1; shift
RES="$ROOT/docs/m0/results.tsv"
CHECKS="observe dns deny marks hold inbound stale sidecar udp forge smuggle protos cni perf"
for r in $(seq "$ROUNDS"); do for p in "$@"; do
  O="$ROOT/docs/m0/$p/round-$r"; mkdir -p "$O"
  "$ROOT/hack/cluster.sh" up "$p"
  export M0_OUT="$O"
  "$ROOT/spike/m0/run.sh" "$p" deploy >/dev/null
  "$ROOT/hack/hostsnap.sh" save "$STATE/$p/snap-before"
  # shellcheck disable=SC2086
  for c in $CHECKS; do "$ROOT/spike/m0/run.sh" "$p" "$c" >/dev/null 2>&1 || log "$p round $r: $c exited with an error"; done
  "$ROOT/hack/hostsnap.sh" save "$STATE/$p/snap-after"
  diff -r "$STATE/$p/snap-before" "$STATE/$p/snap-after" >"$O/host-diff.txt" || true
  { "$ROOT/spike/m0/verdict.py" "$p" "$O" || true; } | sed "s/^/round-$r\t/" | tee -a "$RES"
  "$ROOT/hack/cluster.sh" down "$p"
done; done
