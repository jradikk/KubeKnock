#!/usr/bin/env bash
# Installs with exactly the commands of the README, on a fresh cluster, and uses the result:
# log in, hold a connection, allow it, restart the database, uninstall, install again.
# Usage: install-check.sh <profile>. It works only with clusters on this machine itself.
source "$(dirname "$0")/lib.sh"
PROFILE=${1:-}; require_profile "$PROFILE"; assert_owned "$PROFILE"
KUBECONFIG="$(kubeconfig_for "$PROFILE")"; export KUBECONFIG
cd "$ROOT" || exit 1
K="kubectl -n kubeknock"; D="$(mktemp -d)"; PV="$STATE/install-check-volume"; forward=
# shellcheck disable=SC2317 # the trap calls it
cleanup() { [ -z "$forward" ] || kill "$forward" 2>/dev/null || true; rm -r "${D:?}"; }
trap cleanup EXIT

# The images under the names that they have after a release.
for i in agent server controller; do
  sudo k3s ctr -n k8s.io images import "$STATE/images/$i.tar" >/dev/null
  sudo k3s ctr -n k8s.io images tag --force "docker.io/library/kubeknock-$i:dev" "ghcr.io/jradikk/kubeknock-$i:0.0.0-dev" >/dev/null
done
hack/package-chart.sh 0.0.0-dev "$D"
# The test clusters have no storage, so this is the default StorageClass.
sudo rm -rf "${PV:?}"; sudo mkdir -p "$PV"; sudo chown 70:70 "$PV"
kubectl apply -f - >/dev/null <<Y
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: check
  annotations: {storageclass.kubernetes.io/is-default-class: "true"}
provisioner: kubernetes.io/no-provisioner
---
apiVersion: v1
kind: PersistentVolume
metadata: {name: check}
spec:
  capacity: {storage: 5Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: check
  hostPath: {path: $PV}
Y

readme() { local c; c="$(grep -m 1 "^$1" README.md)"; [ -n "$c" ] || die "the README has no command that begins with: $1"; echo "$c"; }
install="$(readme 'helm install')"
chart=oci://ghcr.io/jradikk/charts/kubeknock
[[ $install == *" $chart "* ]] || die "the README installs something else than $chart"
install="${install/$chart/$D/kubeknock-0.0.0-dev.tgz}"
ready() {
  local w
  for w in statefulset/kubeknock-server-db deployment/kubeknock-server daemonset/kubeknock-agent deployment/kubeknock-agent-controller; do
    $K rollout status "$w" --timeout=240s >/dev/null || { $K get pod >&2; $K logs "$w" --tail=20 >&2 || true; die "$w is not ready"; }
  done
}
login() {
  local start; start="$(readme 'kubectl -n kubeknock port-forward')"
  KUBEKNOCK_TOKEN="$(bash -c "$(readme 'kubectl -n kubeknock get secret')")"; export KUBEKNOCK_TOKEN KUBEKNOCK_SERVER=http://localhost:8080
  [ -z "$forward" ] || { kill "$forward" 2>/dev/null || true; wait "$forward" 2>/dev/null || true; }
  $start >"$D/forward.log" 2>&1 & forward=$!
  curl -sS -o /dev/null --retry 20 --retry-delay 1 --retry-all-errors "$KUBEKNOCK_SERVER/" || { cat "$D/forward.log" >&2; die "the UI does not answer"; }
}
until_ok() { # what, seconds, command...
  local what=$1 n=$2 i; shift 2
  for ((i = 0; i < n; i++)); do ! "$@" >/dev/null 2>&1 || return 0; sleep 1; done
  "$@" >&2 || true; die "$what"
}
agent_listed() { bin/kubeknock agents -cluster main | has "$(kubectl get node -o jsonpath='{.items[0].metadata.name}')"; }
request() { bin/kubeknock requests | awk 'NR==2 {print $1; ok=1} END {exit !ok}'; }

start=$(date +%s)
bash -c "$install" >"$D/notes"
has 'port-forward svc/kubeknock-server-api' <"$D/notes" || die "the notes after the installation do not say how to open the UI"
ready; login
log "ready $(($(date +%s) - start)) s after the command"
until_ok "the agent is not connected" 60 agent_listed
[ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'X-Requested-With: x' -H "Authorization: Bearer wrong" "$KUBEKNOCK_SERVER/api/v1/clusters")" = 401 ] || die "a wrong password is accepted"
# The server may read public keys and nothing else.
[ "$(kubectl auth can-i list secrets -n kubeknock --as system:serviceaccount:kubeknock:kubeknock-server || true)" = no ] || die "the server can read Secrets"

# Hold a connection, and allow it.
left="$(hack/node.sh rules)"; [ -z "$left" ] || { echo "$left" >&2; die "the installation touched pods without a label"; }
label="$(readme 'kubectl label namespace')"
kubectl create namespace knock-demo >/dev/null
bash -c "${label/ my-app / knock-demo }" >/dev/null
kubectl -n knock-demo run client --image=docker.io/library/busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028 --command -- sleep 86400 >/dev/null
kubectl -n knock-demo wait pod client --for=condition=Ready --timeout=120s >/dev/null
# The label alone makes it strict. The setting is here only to see that it survives.
printf 'apiVersion: kubeknock.io/v1alpha1\nkind: ModeSetting\nmetadata:\n  name: demo\nspec:\n  namespace: other-demo\n  mode: restrictive\n' | bin/kubeknock import - >/dev/null
target="$($K get service kubeknock-server-api -o jsonpath='{.spec.clusterIP}')"
kubectl -n knock-demo exec client -- nc -w 60 "$target" 8080 </dev/null >/dev/null 2>"$D/nc" & waiting=$!
until_ok "no request for the connection" 30 request
kill -0 $waiting 2>/dev/null || die "the connection did not wait"
bin/kubeknock approve -for 1h "$(request)" >/dev/null
wait $waiting || { cat "$D/nc" >&2; die "the connection was not released"; }

# Everything survives a new pod of the database, and an uninstall.
$K delete pod kubeknock-server-db-0 --wait >/dev/null
ready
before="$(bin/kubeknock export | sha256sum)"; [ "$(bin/kubeknock export | grep -c '^kind: ')" -ge 2 ] || die "the mode and the rule are missing"
token="$KUBEKNOCK_TOKEN"
# An ingress, checked by the API server only: these clusters have no controller for it.
helm upgrade kubeknock "$D/kubeknock-0.0.0-dev.tgz" -n kubeknock --dry-run=server --set server.ingress.enabled=true,server.ingress.host=kk.example >"$D/dry" || die "the chart with an ingress is refused"
[ "$(kubectl apply --dry-run=server -f <(helm template kubeknock "$D/kubeknock-0.0.0-dev.tgz" -n kubeknock --set server.ingress.enabled=true,server.ingress.host=kk.example -s charts/server/templates/ingress.yaml) -o name)" = ingress.networking.k8s.io/kubeknock-server ] || die "the ingress is not valid"
helm uninstall kubeknock -n kubeknock --wait >/dev/null
for _ in $(seq 60); do [ -n "$($K get pod -o name)" ] || break; sleep 1; done
left="$(hack/node.sh leftovers)"; [ -z "$left" ] || { echo "$left" >&2; die "the uninstall left something behind"; }
bash -c "$install" >/dev/null
ready; login
[ "$(bin/kubeknock export | sha256sum)" = "$before" ] || die "rules or modes are different after installing again"
[ "$KUBEKNOCK_TOKEN" != "$token" ] || log "the password is the same as before"
until_ok "the agent is not connected after installing again" 60 agent_listed

# Leave the cluster as it was.
helm uninstall kubeknock -n kubeknock --wait >/dev/null
for _ in $(seq 60); do [ -n "$($K get pod -o name)" ] || break; sleep 1; done
kubectl delete namespace knock-demo kubeknock --timeout=3m >/dev/null
kubectl delete pv/check storageclass/check >/dev/null
sudo rm -rf "${PV:?}"
left="$(hack/node.sh leftovers)"; [ -z "$left" ] || { echo "$left" >&2; die "the uninstall left something behind"; }
log "the installation from the README works"
