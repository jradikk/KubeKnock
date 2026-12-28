#!/usr/bin/env bash
# Run the end-to-end tests against the installed product: e2e.sh <profile> [go test flags]
source "$(dirname "$0")/lib.sh"
PROFILE=${1:-}; require_profile "$PROFILE"; shift; assert_owned "$PROFILE"
export PROFILE ROOT; KUBECONFIG="$(kubeconfig_for "$PROFILE")"; export KUBECONFIG
"$ROOT/hack/external.sh" up
trap '"$ROOT/hack/external.sh" down' EXIT
all="$KUBECONFIG"; [ "$PROFILE" != multi ] || all="$all $KUBECONFIG-b"
for KUBECONFIG in $all; do
kubectl apply -f "$ROOT/test/e2e/testdata/dns.yaml" >/dev/null
kubectl -n kube-system rollout restart deploy/coredns >/dev/null; kubectl -n kube-system rollout status deploy/coredns --timeout=120s >/dev/null
kubectl apply -f "$ROOT/test/e2e/testdata/workloads.yaml" >/dev/null 2>"$STATE/$PROFILE/apply.log" || { cat "$STATE/$PROFILE/apply.log" >&2; die "workloads"; }
for ns in peers strict gated; do kubectl -n $ns wait pod --all --for=condition=Ready --timeout=180s >/dev/null; done
done; KUBECONFIG="${all%% *}"
if [ "$PROFILE" = multi ]; then set -- -run TestMulti "$@"; else
  skip=TestMulti
  # verify.sh runs some parts on some profiles only; "-" is for none.
  [ -z "${PARTS:-}" ] || skip="$skip$(awk -v p="$PROFILE" '!/^#/ && NF { on=0; for (i=2; i<=NF; i++) if ($i == p) on=1; if (!on) { gsub("/", "$/^", $1); printf "|^%s$", $1 } }' "$ROOT/test/e2e/parts.txt")"
  set -- -skip "$skip" "$@"
fi
"$ROOT/hack/hostsnap.sh" save "$STATE/$PROFILE/e2e-before"
(cd "$ROOT/ui" && PLAYWRIGHT_BROWSERS_PATH="$TOOLS/browsers" npx playwright install --only-shell chromium >/dev/null)
cd "$ROOT/test/e2e"
rc=0; go test -tags "${TAGS:-e2e}" -count=1 -timeout 75m -v "$@" . || rc=$?
"$ROOT/hack/hostsnap.sh" save "$STATE/$PROFILE/e2e-after"
"$ROOT/hack/hostsnap.sh" diff "$STATE/$PROFILE/e2e-before" "$STATE/$PROFILE/e2e-after" || { log "ERROR: the tests changed the host outside the pods"; rc=1; }
exit $rc
