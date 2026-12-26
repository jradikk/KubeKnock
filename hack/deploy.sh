#!/usr/bin/env bash
# Install the product into the test cluster: deploy.sh <profile>
source "$(dirname "$0")/lib.sh"
PROFILE=${1:-}; require_profile "$PROFILE"; assert_owned "$PROFILE"
KC="$(kubeconfig_for "$PROFILE")"
for i in agent tool; do
  # The digest tells whether the cluster already has this build.
  sum="$(sha256sum "$STATE/images/$i.tar" | cut -d' ' -f1)"
  [ "$(cat "$STATE/$PROFILE/image-$i" 2>/dev/null)" = "$sum" ] && continue
  sudo k3s ctr -n k8s.io images import "$STATE/images/$i.tar" >/dev/null
  echo "$sum" >"$STATE/$PROFILE/image-$i"
done
kubectl --kubeconfig "$KC" create namespace kubeknock --dry-run=client -o yaml | kubectl --kubeconfig "$KC" apply -f - >/dev/null
helm --kubeconfig "$KC" upgrade --install kubeknock-agent "$ROOT/charts/agent" -n kubeknock --reset-values \
  -f "$ROOT/test/e2e/testdata/values.yaml" --set-file "rules.rules\.yaml=$ROOT/test/e2e/testdata/rules.yaml" --wait --timeout 4m >/dev/null
log "installed on $PROFILE"
