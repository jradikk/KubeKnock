#!/usr/bin/env bash
# Install the product into the test cluster: deploy.sh <profile>
source "$(dirname "$0")/lib.sh"
PROFILE=${1:-}; require_profile "$PROFILE"; assert_owned "$PROFILE"
KC="$(kubeconfig_for "$PROFILE")"
load() { # name of the image, node ("" for this machine)
  if [ -n "$2" ]; then sudo docker exec -i "$2" ctr -n k8s.io images import - <"$STATE/images/$1.tar" >/dev/null
  else sudo k3s ctr -n k8s.io images import "$STATE/images/$1.tar" >/dev/null; fi
}
case $PROFILE in multinode|multi) nodes="$(sudo docker ps --filter label=app=k3d --format '{{.Names}}')";; *) nodes="";; esac
for i in agent server controller tool; do
  # The digest tells whether the cluster already has this build.
  id="$(sudo sed -n 's/^ID=//p' "$OWNER_FILE") $(sha256sum "$STATE/images/$i.tar" | cut -d' ' -f1)"
  [ "$(cat "$STATE/$PROFILE/image-$i" 2>/dev/null)" = "$id" ] && continue
  if [ -n "$nodes" ]; then for n in $nodes; do load $i "$n"; done; else load $i ""; fi
  echo "$id" >"$STATE/$PROFILE/image-$i"
done
kubectl --kubeconfig "$KC" create namespace kubeknock --dry-run=client -o yaml | kubectl --kubeconfig "$KC" apply -f - >/dev/null
helm --kubeconfig "$KC" upgrade --install kubeknock-agent "$ROOT/charts/agent" -n kubeknock --reset-values \
  -f "$ROOT/test/e2e/testdata/values.yaml" --set-file "rules.rules\.yaml=$ROOT/test/e2e/testdata/rules.yaml" --wait --timeout 4m >/dev/null
log "installed on $PROFILE"
