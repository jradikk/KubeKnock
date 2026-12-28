#!/usr/bin/env bash
# Make a machine of GitHub as empty as the tests expect it. Only for these machines,
# which exist for one job: it removes programs that are installed there.
source "$(dirname "$0")/lib.sh"
on_github || die "this is only for the machines of GitHub"
sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc /usr/share/swift /etc/cni /opt/cni /var/lib/cni
# The checks for changes of the machine need bpftool, and the agent kernel modules.
sudo apt-get update -qq
for p in "linux-tools-$(uname -r)" "linux-modules-extra-$(uname -r)"; do
  ! apt-cache show "$p" >/dev/null 2>&1 || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$p"
done
# Ubuntu's bpftool only starts the one for exactly this kernel, which not every kernel of
# GitHub has. The one of another kernel works too.
if ! sudo bpftool -j prog >/dev/null 2>&1; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends linux-tools-generic
  tool="$(find /usr/lib/linux-tools* -name bpftool | sort -V | tail -n 1)"
  [ -n "$tool" ] || die "there is no bpftool for kernel $(uname -r)"
  sudo ln -sf "$(readlink -f "$tool")" /usr/local/sbin/bpftool
fi
err="$(sudo bpftool -j prog 2>&1 >/dev/null)" || die "bpftool does not work, so the checks would prove nothing: $err"
missing=""; for m in nfnetlink_queue nft_queue nft_ct nft_socket nft_reject_inet nf_conntrack_netlink inet_diag; do sudo modprobe "$m" || missing="$missing $m"; done
[ -z "$missing" ] || die "kernel $(uname -r) has no$missing"
# As in setup-host.sh: Docker must not block the networks of the clusters. The older image
# store of Docker, which GitHub still uses, cannot write images to files.
sudo mkdir -p /etc/docker; [ -s /etc/docker/daemon.json ] || echo '{}' | sudo tee /etc/docker/daemon.json >/dev/null
new="$(sudo jq '. + {"ip-forward-no-drop": true, "features": {"containerd-snapshotter": true}}' /etc/docker/daemon.json)"; echo "$new" | sudo tee /etc/docker/daemon.json >/dev/null
# It runs already and has done so. setup-host.sh stops it next, which restores these settings.
sudo iptables -P FORWARD ACCEPT; sudo ip6tables -P FORWARD ACCEPT
sudo mkdir -p /var/lib/kubeknock-test
printf 'net.ipv4.ip_forward=0\nnet.ipv6.conf.all.forwarding=0\n' | sudo tee /var/lib/kubeknock-test/docker-sysctl >/dev/null
log "the machine is ready"
