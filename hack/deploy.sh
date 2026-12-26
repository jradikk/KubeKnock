#!/usr/bin/env bash
# Install the product into the test cluster: deploy.sh <profile> [files|server]
#   files   only agents, with the rules in a ConfigMap
#   server  PostgreSQL, the server, the controller and the agents. The rules come later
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
MODE=${2:-files}
K="kubectl --kubeconfig $KC"; H="helm --kubeconfig $KC"; T="$ROOT/test/e2e/testdata"
namespace() { $K create namespace "$1" --dry-run=client -o yaml | $K apply -f - >/dev/null; }
field() { $K -n kubeknock get secret "$1" -o jsonpath="{.data.$2}" | base64 -d; }
namespace kubeknock
if [ "$MODE" = files ]; then
  $H upgrade --install kubeknock-agent "$ROOT/charts/agent" -n kubeknock --reset-values \
    -f "$T/values.yaml" --set-file "rules.rules\.yaml=$T/rules.yaml" --wait --timeout 4m >/dev/null
  log "agents installed on $PROFILE"; exit 0
fi

# 1. A database, and the Secret with its address.
namespace kubeknock-db
if ! $K -n kubeknock-db get secret postgres >/dev/null 2>&1; then
  pw="$(head -c 24 /dev/urandom | base64 | tr -d '+/=')"
  $K -n kubeknock-db create secret generic postgres --from-literal=password="$pw" >/dev/null
  # The traffic stays inside the test cluster, so the test database has no TLS.
  $K -n kubeknock create secret generic kubeknock-db --from-literal=url="postgres://postgres:$pw@postgres.kubeknock-db.svc:5432/kubeknock?sslmode=disable" >/dev/null
fi
$K apply -f "$T/postgres.yaml" >/dev/null
# 2. The server.
$H upgrade --install kubeknock-server "$ROOT/charts/server" -n kubeknock --reset-values -f "$T/values-server.yaml" --wait --timeout 6m >/dev/null
# 3. Register this cluster: the server accepts only tokens signed with these keys.
node="$($K get node -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | cut -d' ' -f1)"
$K get --raw /openid/v1/jwks | jq -Rs --arg iss "$($K get --raw /.well-known/openid-configuration | jq -r .issuer)" \
  '{cluster: {issuer: $iss, jwks: ., agentNamespace: "kubeknock", agentServiceAccount: "kubeknock-agent", controllerServiceAccount: "kubeknock-agent-controller"}, comment: "test"}' |
  curl -fsS -m 20 -X PUT -H "Authorization: Bearer $(field kubeknock-server-admin token)" -H 'Content-Type: application/json' -d @- "http://$node:30080/api/v1/clusters/e2e" >/dev/null
# 4. The agents and the controller, with the root certificate of the server.
$H upgrade --install kubeknock-agent "$ROOT/charts/agent" -n kubeknock --reset-values -f "$T/values.yaml" \
  --set server.address=kubeknock-server-agents.kubeknock.svc:8443 --set-file server.caCert=<(field kubeknock-server-ca 'tls\.crt') --wait --timeout 4m >/dev/null
log "server, controller and agents installed on $PROFILE"
