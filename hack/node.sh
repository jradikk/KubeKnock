#!/usr/bin/env bash
# What the tests need from the node itself. Works only on our own test cluster.
source "$(dirname "$0")/lib.sh"
ACTION=${1:-}; NAME=kubeknock
PROFILE="$(sudo sed -n 's/^PROFILE=//p' "$OWNER_FILE")"; require_profile "$PROFILE"
cni_dir() { sudo k3s crictl info 2>/dev/null | jq -r '.config.cni.confDir // .cniconfig.PluginConfDir'; }
bin_dirs() { sudo k3s crictl info 2>/dev/null | jq -r '.cniconfig.PluginDirs[]'; }
rules() { # our tables in any network namespace, the host's included
  sudo nft list tables | grep -w "$NAME" | sed 's/^/host: /' || true
  for n in $(sudo ls /run/netns 2>/dev/null); do sudo ip netns exec "$n" nft list tables 2>/dev/null | grep -w "$NAME" | sed "s/^/$n: /" || true; done
}
wait_api() { for _ in $(seq 90); do kubectl --kubeconfig "$(kubeconfig_for "$PROFILE")" get --raw /readyz >/dev/null 2>&1 && return; sleep 2; done; die "the API did not come back"; }
case $ACTION in
rules) rules;;
leftovers)
  rules
  sudo grep -l "\"$NAME\"" -r "$(cni_dir)" 2>/dev/null || true
  for d in $(bin_dirs); do sudo test -e "$d/$NAME" && echo "$d/$NAME"; done
  for f in /run/$NAME /var/lib/$NAME; do sudo test -e "$f" && echo "$f"; done
  sudo bpftool -j prog 2>/dev/null | jq -r '.[].name // empty' | grep '^kk_' || true;;
wait-cni)
  for _ in $(seq 60); do sudo grep -qrF -- "$2" "$(cni_dir)" 2>/dev/null && exit 0; sleep 1; done; die "not in the CNI configuration: $2";;
kill-agent)
  assert_owned "$PROFILE"
  for p in $(pgrep -f '^/agent run '); do grep -q kubepods "/proc/$p/cgroup" && sudo kill -KILL "$p"; done;;
restart-k3s)
  assert_owned "$PROFILE"; "$ROOT/hack/netguard.sh" start
  sudo systemctl restart k3s; "$ROOT/hack/netguard.sh" cancel; wait_api;;
restart-node) # stops every container and clears the runtime state, as a reboot would
  assert_owned "$PROFILE"; "$ROOT/hack/netguard.sh" start
  sudo /usr/local/bin/k3s-killall.sh >"$STATE/$PROFILE/killall.log" 2>&1
  sudo rm -rf /run/k3s /run/$NAME
  sudo systemctl start k3s; "$ROOT/hack/netguard.sh" cancel; wait_api;;
*) die "usage: node.sh rules|leftovers|wait-cni TEXT|kill-agent|restart-k3s|restart-node";;
esac
