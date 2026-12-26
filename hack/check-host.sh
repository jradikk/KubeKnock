#!/usr/bin/env bash
# Check that this machine can run the tests. Changes nothing.
source "$(dirname "$0")/lib.sh"
bad=0
ok()   { printf '  ok    %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; bad=1; }
echo "KubeKnock host check"
sudo -n true 2>/dev/null && ok "root through sudo" || fail "passwordless sudo is needed"
ok "kernel $(uname -r) $(uname -m)"
CFG=/boot/config-$(uname -r)
for k in NETFILTER_NETLINK_QUEUE NFT_QUEUE NFT_CT NFT_SOCKET NFT_REJECT_INET NETFILTER_NETLINK_GLUE_CT NF_CONNTRACK_MARK NF_CT_NETLINK INET_DIAG INET_DIAG_DESTROY BPF_SYSCALL DEBUG_INFO_BTF; do
  grep -qE "^CONFIG_$k=[ym]" "$CFG" 2>/dev/null && ok "kernel option $k" || fail "kernel option $k is missing"
done
[ -e /sys/fs/cgroup/cgroup.controllers ] && ok "cgroup v2" || fail "cgroup v2 is needed"
mem=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo); avail=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
swap=$(awk '/SwapTotal/{print int($2/1024)}' /proc/meminfo); disk=$(df -BG --output=avail / | tail -1 | tr -dc 0-9)
[ "$mem" -ge 3500 ] && ok "memory $mem MB, $avail MB available" || fail "memory $mem MB, at least 3500 MB is needed"
[ "$mem" -ge 7500 ] || [ "$swap" -ge 4000 ] && ok "swap $swap MB" || warn "swap $swap MB: run 'make setup-host' to add a swap file"
[ "$disk" -ge 25 ] && ok "disk ${disk}G free" || fail "disk ${disk}G free, at least 25G is needed"
# Any Kubernetes here must be ours.
own=$(sudo sed -n 's/^PROFILE=//p' "$OWNER_FILE" 2>/dev/null || true)
if [ -n "$own" ]; then warn "test cluster '$own' from these scripts is present"
else
  found=""
  for p in /etc/rancher /var/lib/rancher /etc/kubernetes /var/lib/kubelet /var/snap/microk8s /var/lib/k0s; do [ -e "$p" ] && found="$found $p"; done
  # containerd, which Docker starts, leaves this directory behind, but empty.
  [ -z "$(sudo ls -A /etc/cni/net.d 2>/dev/null)" ] || found="$found /etc/cni/net.d"
  pgrep -x 'kubelet|k3s|k3s-server|k0s' >/dev/null && found="$found running-kubelet"
  command -v docker >/dev/null && sudo docker ps -aq --filter label=app=k3d 2>/dev/null | grep -q . && found="$found k3d-containers"
  [ -z "$found" ] && ok "no other Kubernetes cluster" || fail "Kubernetes that these scripts did not create:$found"
fi
[ $bad = 0 ] && echo "host check passed" || { echo "host check FAILED"; exit 1; }
