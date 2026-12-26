#!/usr/bin/env bash
# Manual check on a Talos cluster of yours. The automatic tests cannot cover Talos.
#   1. Push the images from .state/images to a registry that the nodes can reach.
#   2. Allow this script to use the cluster. It refuses any other one:
#        kubectl --kubeconfig FILE -n kube-system create configmap kubeknock-test-owner --from-literal=id=talos-manual
#   3. KUBECONFIG_TALOS=FILE REGISTRY=registry.example.com/kubeknock hack/manual/talos-check.sh
# It uses only the namespaces kubeknock and kubeknock-talos, and removes both at the
# end. While it runs, the agent sees the pods of all namespaces, but blocks only in
# kubeknock-talos.
source "$(dirname "$0")/../lib.sh"
[ -s "${KUBECONFIG_TALOS:-}" ] && [ -n "${REGISTRY:-}" ] || die "set KUBECONFIG_TALOS and REGISTRY; see the comment in this script"
K="kubectl --kubeconfig $KUBECONFIG_TALOS"; H="helm --kubeconfig $KUBECONFIG_TALOS"; NS=kubeknock-talos
[ "$($K -n kube-system get configmap kubeknock-test-owner -o jsonpath='{.data.id}' 2>/dev/null)" = talos-manual ] || die "this cluster is not released for the test; see step 2 in this script"
$K get node -o jsonpath='{range .items[*]}{.status.nodeInfo.osImage}{"\n"}{end}' | grep -q Talos || die "this is not a Talos cluster"
for n in kubeknock $NS; do ! $K get ns "$n" >/dev/null 2>&1 || die "the namespace $n exists already: remove it first"; done
bad=0
step() { if [ "$2" = 0 ]; then echo "  ok    $1"; else echo "  FAIL  $1"; bad=1; fi; }
cleanup() {
  $H uninstall kubeknock-agent -n kubeknock --wait >/dev/null 2>&1; $K delete ns kubeknock $NS --wait >/dev/null 2>&1
  echo "removed; delete the ConfigMap kube-system/kubeknock-test-owner yourself"
}
trap cleanup EXIT
$K get node -o wide
$K apply -f - >/dev/null <<Y
apiVersion: v1
kind: Namespace
metadata:
  name: kubeknock
  labels:
    # The agent uses the network and the files of the node.
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: v1
kind: Namespace
metadata:
  name: $NS
Y
rules="$(mktemp)"; cat >"$rules" <<Y
apiVersion: kubeknock.io/v1alpha1
kind: ModeSetting
metadata:
  name: talos
spec:
  namespace: $NS
  mode: restrictive
---
apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata:
  name: talos
spec:
  scope:
    namespace: $NS
    workload:
      kind: Pod
      name: client
  direction: egress
  peer:
    namespace: $NS
  ports:
    - protocol: TCP
      port: 8080
  action: allow
---
apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata:
  name: talos-in
spec:
  scope:
    namespace: $NS
  direction: ingress
  peer:
    namespace: $NS
  action: allow
Y
$H install kubeknock-agent "$ROOT/charts/agent" -n kubeknock --set cluster.name=talos --set image.repository="$REGISTRY/kubeknock-agent" --set image.tag=dev \
  --set-file "rules.rules\.yaml=$rules" --wait --timeout 5m >/dev/null; step "the agent starts on every node" $?
rm -f "$rules"
for p in server client; do $K apply -f - >/dev/null <<Y
apiVersion: v1
kind: Pod
metadata:
  name: $p
  namespace: $NS
spec:
  terminationGracePeriodSeconds: 0
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: tool
      image: $REGISTRY/kubeknock-tool:dev
      args: ["serve", "--tcp", "8080,9090"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
Y
done
$K -n $NS wait pod --all --for=condition=Ready --timeout=180s >/dev/null; step "pods start with the chained CNI plugin" $?
ip="$($K -n $NS get pod server -o jsonpath='{.status.podIP}')"
dial() { $K -n $NS exec client -- /tool dial --network tcp4 --to "$ip:$1" --timeout 3s | jq -r .kind; }
r="$(dial 8080)"; rc=1; [ "$r" = ok ] && rc=0; step "an allowed connection works" $rc
r="$(dial 9090)"; rc=1; [ -n "$r" ] && [ "$r" != ok ] && rc=0; step "a connection without a rule is blocked" $rc
! $K -n kubeknock logs ds/kubeknock-agent --tail=-1 | grep '"msg":"the pod started unprotected' | grep -q "$NS/"; step "the pods were protected from the start" $?
$K -n kubeknock logs ds/kubeknock-agent --tail=-1 | grep '"msg":"CNI'
if [ $bad = 0 ]; then echo "Talos check passed"; else echo "Talos check FAILED"; exit 1; fi
