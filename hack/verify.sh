#!/usr/bin/env bash
# Everything from nothing: unit tests, images, and for each profile a fresh cluster,
# the installation, all end-to-end tests and the removal.
#   verify.sh [rounds] [profile...]
# With REPORT=<directory>, the result of every test is appended to results.tsv there.
# With PERF=1, the first round also measures the performance of each profile.
# Each profile runs its parts of the suite, see test/e2e/parts.txt. With FULL=1, every
# profile runs all of it, which takes hours.
# Without a list of profiles, or with GUIDE=1, it also installs as the README says, on a
# new cluster of the profile flannel.
# It stops at the first failure and leaves that cluster running, to look into it.
source "$(dirname "$0")/lib.sh"
cd "$ROOT" || exit 1
[ -n "${FULL:-}" ] || export PARTS=1
ROUNDS=${1:-1}; shift || true
[ $# -gt 0 ] || GUIDE=1
read -r -a LIST <<<"${*:-flannel ambient cilium multinode multi airgap}"
for p in "${LIST[@]}"; do require_profile "$p"; done
[ -z "$(sudo cat "$OWNER_FILE" 2>/dev/null)" ] || die "a test cluster already exists; run make cluster-down first"
[ -n "${SKIP_BUILD:-}" ] || { make lint test && make images; } >"$STATE/verify-build.log" 2>&1 || { tail -n 40 "$STATE/verify-build.log" | show; die "build or unit tests failed"; }
versions() {
  local k; k="kubectl --kubeconfig $(kubeconfig_for "$1")"
  echo "k3s $($k get node -o jsonpath='{.items[0].status.nodeInfo.kubeletVersion}'), containerd $($k get node -o jsonpath='{.items[0].status.nodeInfo.containerRuntimeVersion}' | sed 's#.*//##'), kernel $(uname -r)$(case $1 in
    ambient) echo ", Flannel of k3s, Istio $($k -n istio-system get deploy istiod -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/.*://')" ;;
    cilium) echo ", Cilium $($k -n kube-system get ds cilium -o jsonpath='{.spec.template.spec.containers[0].image}' | sed 's/@.*//; s/.*://')" ;;
    *) echo ", Flannel of k3s" ;;
  esac)"
}
for r in $(seq "$ROUNDS"); do
  for p in "${LIST[@]}"; do
    start=$(date +%s); out="$STATE/verify-$r-$p.log"
    hack/cluster.sh up "$p" >"$out" 2>&1 || { tail -n 20 "$out" | show; die "round $r, $p: no cluster"; }
    v="$(versions "$p")"
    if [ -n "${GUIDE:-}" ] && [ "$p" = flannel ]; then # on a new cluster, as its first user
      hack/install-check.sh flannel >"$STATE/verify-guide.log" 2>&1 || { tail -n 40 "$STATE/verify-guide.log" | show; die "the installation from the README does not work"; }
      GUIDE=; log "the installation from the README works"
    fi
    hack/deploy.sh "$p" >>"$out" 2>&1 || { tail -n 20 "$out" | show; die "round $r, $p: not installed"; }
    rc=0; hack/e2e.sh "$p" >>"$out" 2>&1 || rc=$?
    pass=$(grep -cE '^\s*--- PASS' "$out" || true); fail=$(grep -cE '^\s*--- FAIL' "$out" || true); skip=$(grep -cE '^\s*--- SKIP' "$out" || true)
    if [ -n "${REPORT:-}" ]; then
      mkdir -p "$REPORT"
      grep -E '^\s*--- (PASS|FAIL|SKIP)' "$out" | sed -E "s/^\s*--- ([A-Z]+): (\S+) \((.*)\)/$r\t$p\t\1\t\2\t\3/" >>"$REPORT/results.tsv"
      printf '%s\t%s\t%s\t%s passed, %s failed, %s skipped\t%s s\t%s\n' "$r" "$p" "$([ $rc = 0 ] && echo PASS || echo FAIL)" "$pass" "$fail" "$skip" "$(($(date +%s) - start))" "$v" >>"$REPORT/runs.tsv"
    fi
    log "round $r, $p: $pass passed, $fail failed, $skip skipped, exit code $rc"
    [ $rc = 0 ] && [ "$skip" = 0 ] && [ "$pass" -gt 0 ] || { grep -E '^\s*--- FAIL|_test.go:' "$out" | tail -n 20 | show; die "round $r, $p failed; see $out"; }
    if [ -n "${PERF:-}" ] && [ "$r" = 1 ] && [ "$p" != multi ]; then
      hack/perf.sh "$p" >"$STATE/perf-$p.log" 2>&1 || { tail -n 20 "$STATE/perf-$p.log" | show; die "performance of $p; see $STATE/perf-$p.log"; }
      [ -z "${REPORT:-}" ] || cp "$STATE/$p/performance.md" "$REPORT/performance-$p.md"
      log "performance of $p measured"
    fi
    hack/cluster.sh down "$p" >>"$out" 2>&1 || { tail -n 20 "$out" | show; die "round $r, $p: not removed"; }
  done
done
log "all of ${LIST[*]} passed, $ROUNDS time(s)"
