#!/usr/bin/env bash
# Checks a real reboot of the machine, which the automatic tests never do. Run it by
# hand, on a machine that you may reboot:
#   make cluster-up deploy PROFILE=flannel
#   hack/manual/reboot-check.sh before flannel
#   sudo reboot
#   hack/manual/reboot-check.sh after flannel
#   make cluster-down PROFILE=flannel
source "$(dirname "$0")/../lib.sh"
PROFILE=${2:-}; case $PROFILE in flannel|ambient|cilium) ;; *) die "usage: reboot-check.sh before|after flannel|ambient|cilium";; esac
K="kubectl --kubeconfig $(kubeconfig_for "$PROFILE")"
bad=0
check() { # client, address, expected result, text
  local got; got="$($K -n strict exec "$1" -- /tool dial --network tcp4 --to "$2" --timeout 2s 2>&1 | jq -r .kind 2>/dev/null)"
  if { [ "$3" = ok ] && [ "$got" = ok ]; } || { [ "$3" = blocked ] && [ -n "$got" ] && [ "$got" != ok ]; }; then echo "  ok    $4"; else echo "  FAIL  $4: ${got:-no answer}"; bad=1; fi
}
checks() {
  check c-cidr 198.18.0.2:8080 ok "an allowed connection works"
  check c-none 198.18.0.2:8080 blocked "a connection without a rule is blocked"
}
case ${1:-} in
before)
  assert_owned "$PROFILE"; "$ROOT/hack/external.sh" up
  $K apply -f "$ROOT/test/e2e/testdata/workloads.yaml" >/dev/null
  for ns in peers strict gated; do $K -n $ns wait pod --all --for=condition=Ready --timeout=180s >/dev/null; done
  sudo systemctl enable -q k3s # the test clusters do not start by themselves otherwise
  checks; cat /proc/sys/kernel/random/boot_id >"$STATE/$PROFILE/boot-id"
  [ $bad = 0 ] && echo "Now reboot, and then run: $0 after $PROFILE";;
after)
  [ "$(cat "$STATE/$PROFILE/boot-id" 2>/dev/null)" != "$(cat /proc/sys/kernel/random/boot_id)" ] || die "the machine has not been rebooted since 'before'"
  for _ in $(seq 100); do $K get --raw /readyz >/dev/null 2>&1 && break; sleep 3; done
  assert_owned "$PROFILE"; "$ROOT/hack/external.sh" up
  $K -n kubeknock rollout status ds/kubeknock-agent --timeout=300s >/dev/null || die "the agent does not start"
  for ns in peers strict gated; do $K -n $ns wait pod --all --for=condition=Ready --timeout=300s >/dev/null || bad=1; done
  checks
  if $K -n kubeknock logs ds/kubeknock-agent --tail=-1 | grep '"msg":"the pod started unprotected' | grep -v kube-system; then echo "  note  these pods started before the agent"; fi
  "$ROOT/hack/external.sh" down
  if [ $bad = 0 ]; then echo "reboot check passed"; else die "reboot check FAILED"; fi;;
*) die "usage: reboot-check.sh before|after <profile>";;
esac
exit $bad
