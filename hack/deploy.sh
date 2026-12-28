#!/usr/bin/env bash
# Install the product into the test cluster: deploy.sh <profile> [files|server|sidecar]
# With FROM=previous, the version that previous.sh has built.
#   files   only agents, with the rules in a ConfigMap
#   sidecar like server, but the agents run inside the pods
#   server  PostgreSQL, an identity provider, the server, the controller and the agents. The rules come later
source "$(dirname "$0")/lib.sh"
PROFILE=${1:-}; require_profile "$PROFILE"; assert_owned "$PROFILE"
KC="$(kubeconfig_for "$PROFILE")"
load() { # name of the image, node ("" for this machine)
  if [ -n "$2" ]; then sudo docker exec -i "$2" ctr -n k8s.io images import - <"$STATE/images/$1.tar" >/dev/null
  else sudo k3s ctr -n k8s.io images import "$STATE/images/$1.tar" >/dev/null; fi
}
case $PROFILE in multinode|multi) nodes="$(sudo docker ps --filter label=app=k3d --format '{{.Names}}')";; *) nodes="";; esac
ours="agent server controller tool"
if [ "$PROFILE" = airgap ]; then # all but the test tool come from the registry, as in a real installation
  ours=tool
  # shellcheck source=hack/airgap.sh
  (source "$ROOT/hack/airgap.sh"; push_ours)
fi
for i in $ours; do
  # The digest tells whether the cluster already has this build.
  id="$(sudo sed -n 's/^ID=//p' "$OWNER_FILE") $(sha256sum "$STATE/images/$i.tar" | cut -d' ' -f1)"
  [ "$(cat "$STATE/$PROFILE/image-$i" 2>/dev/null)" = "$id" ] && continue
  if [ -n "$nodes" ]; then for n in $nodes; do load $i "$n"; done; else load $i ""; fi
  echo "$id" >"$STATE/$PROFILE/image-$i"
done
CHARTS="$ROOT/charts/kubeknock/charts"
if [ "${FROM:-}" = previous ]; then
  CHARTS="$STATE/previous/src/charts"
  mkdir -p "$STATE/images"
  for i in agent server controller; do
    ln -sf "../previous/$i.tar" "$STATE/images/previous-$i.tar"
    if [ -n "$nodes" ]; then for n in $nodes; do load "previous-$i" "$n"; done; else load "previous-$i" ""; fi
  done
fi
MODE=${2:-files}; [ "$PROFILE" = multi ] && MODE=server
K="kubectl --kubeconfig $KC"; H="helm --kubeconfig $KC"; T="$ROOT/test/e2e/testdata"
AGENT=() SERVER=()
if [ "$PROFILE" = airgap ]; then
  AGENT=(--set image.repository=docker.io/kubeknock/kubeknock-agent --set image.pullPolicy=Always --set controller.image.repository=docker.io/kubeknock/kubeknock-controller)
  SERVER=(--set image.repository=docker.io/kubeknock/kubeknock-server --set image.pullPolicy=Always)
fi
if [ "${FROM:-}" = previous ]; then
  AGENT=(--set image.repository=docker.io/library/kubeknock-agent --set image.tag=previous --set image.pullPolicy=Never --set controller.image.repository=docker.io/library/kubeknock-controller --set controller.image.tag=previous) SERVER=(--set image.repository=docker.io/library/kubeknock-server --set image.tag=previous --set image.pullPolicy=Never)
fi
namespace() { $K create namespace "$1" --dry-run=client -o yaml | $K apply -f - >/dev/null; }
field() { $K -n kubeknock get secret "$1" -o jsonpath="{.data.$2}" | base64 -d; }
namespace kubeknock
if [ "$MODE" = files ]; then
  $H upgrade --install kubeknock-agent "$CHARTS/agent" -n kubeknock --reset-values \
    -f "$T/values.yaml" "${AGENT[@]}" --set-file "rules.rules\.yaml=$T/rules.yaml" --wait --timeout 4m >/dev/null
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
# 2. An identity provider and a receiver for webhooks. Every key and password is made here.
node="$($K get node -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}' | cut -d' ' -f1)"
namespace kubeknock-idp
if ! $K -n kubeknock-idp get secret idp >/dev/null 2>&1; then
  d="$(mktemp -d)"; trap 'rm -r "$d"' EXIT
  new="openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30"
  $new -subj "/CN=test root" -keyout "$d/ca.key" -out "$d/ca.crt" 2>/dev/null
  $new -subj "/CN=test server" -CA "$d/ca.crt" -CAkey "$d/ca.key" -addext "subjectAltName=IP:$node" -addext "basicConstraints=critical,CA:FALSE" \
    -keyout "$d/tls.key" -out "$d/tls.crt" 2>/dev/null
  for f in client password hook; do head -c 32 /dev/urandom | base64 | tr -d '+/=\n' >"$d/$f"; done
  "$ROOT/bin/tool" bcrypt <"$d/password" | tr -d '\n' >"$d/hash"
  $K -n kubeknock create secret tls api-tls --cert "$d/tls.crt" --key "$d/tls.key" >/dev/null
  $K -n kubeknock create configmap idp-ca --from-file=ca.crt="$d/ca.crt" >/dev/null
  $K -n kubeknock create secret generic idp-client --from-file=clientSecret="$d/client" >/dev/null
  $K -n kubeknock create secret generic hook --from-file=secret="$d/hook" >/dev/null
  # The last one, because it shows that all exist.
  $K -n kubeknock-idp create secret generic idp --from-file="$d/tls.crt" --from-file="$d/tls.key" --from-file="$d/client" --from-file="$d/password" --from-file="$d/hash" >/dev/null
fi
$K -n kubeknock get configmap idp-ca -o jsonpath='{.data.ca\.crt}' >"$STATE/$PROFILE/ca.crt"
sed "s/NODE_ADDRESS/$node/g" "$T/idp.yaml" | $K apply -f - >/dev/null
$K -n kubeknock-idp rollout status deployment/dex --timeout=180s >/dev/null
# 3. The server.
$H upgrade --install kubeknock-server "$CHARTS/server" -n kubeknock --reset-values -f "$T/values-server.yaml" "${SERVER[@]}" \
  --set "oidc.issuer=https://$node:30556/dex" --set "url=https://$node:30080" --set "oidc.url=https://$node:30080" --set "agents.names={$node}" --wait --timeout 6m >/dev/null
# Older servers stop at once, and until every node knows, connections to them hang. So
# wait until the old one is told to end, until it is gone, and until all connections work.
$K -n kubeknock rollout status deploy/kubeknock-server --timeout=120s >/dev/null
for _ in $(seq 60); do [ -n "$($K -n kubeknock get pod -l app.kubernetes.io/name=kubeknock-server -o jsonpath='{.items[*].metadata.deletionTimestamp}')" ] || break; sleep 1; done
ok=0
for _ in $(seq 120); do
  # Without a ready pod, kube-proxy refuses the connection and Cilium answers "no route to host".
  if curl -sS -o /dev/null -m 3 --cacert "$STATE/$PROFILE/ca.crt" "https://$node:30080/" 2>/dev/null; then ok=$((ok + 1)); else ok=0; sleep 1; fi
  [ $ok -lt 10 ] || break
done
[ $ok -ge 10 ] || die "the API does not answer"
mode=daemonset; [ "$MODE" = sidecar ] && mode=sidecar
connect() { # kubeconfig, name of the cluster, address of the server
  # 4. Register the cluster: the server accepts only tokens signed with these keys.
  kubectl --kubeconfig "$1" get --raw /openid/v1/jwks | jq -Rs --arg iss "$(kubectl --kubeconfig "$1" get --raw /.well-known/openid-configuration | jq -r .issuer)" \
    '{cluster: {issuer: $iss, jwks: ., agentNamespace: "kubeknock", agentServiceAccount: "kubeknock-agent", controllerServiceAccount: "kubeknock-agent-controller"}, comment: "test"}' |
    curl -fsS -m 20 --cacert "$STATE/$PROFILE/ca.crt" -X PUT -H "Authorization: Bearer $(field kubeknock-server-admin token)" -H 'Content-Type: application/json' -d @- "https://$node:30080/api/v1/clusters/$2" >/dev/null
  # 5. The agents and the controller, with the root certificate of the server.
  if [ -n "${PART:-}" ] && [ "${FROM:-}" != previous ]; then # with the chart for everything, but without its server
    helm --kubeconfig "$1" upgrade --install kubeknock "$ROOT/charts/kubeknock" -n kubeknock --create-namespace --reset-values -f <(echo agent:; sed 's/^/  /' "$T/values.yaml") \
      --set server.enabled=false --set global.clusterName="$2" --set agent.cluster.name= --set agent.agentMode.default=$mode --set agent.server.address="$3" \
      --set agent.server.existingCAConfigMap= --set-file agent.server.caCert=<(field kubeknock-server-ca 'tls\.crt') --wait --timeout 4m >/dev/null
    return
  fi
  helm --kubeconfig "$1" upgrade --install kubeknock-agent "$CHARTS/agent" -n kubeknock --create-namespace --reset-values -f "$T/values.yaml" "${AGENT[@]}" \
    --set cluster.name="$2" --set agentMode.default=$mode --set server.address="$3" --set-file server.caCert=<(field kubeknock-server-ca 'tls\.crt') --wait --timeout 4m >/dev/null
}
connect "$KC" e2e kubeknock-server-agents.kubeknock.svc:8443
[ "$PROFILE" != multi ] || PART=1 connect "$KC-b" e2e-b "$node:30443"
log "server, controller and agents installed on $PROFILE"
