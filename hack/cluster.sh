#!/usr/bin/env bash
# Create and remove test clusters: cluster.sh up|down <profile>
source "$(dirname "$0")/lib.sh"
ACTION=${1:-}; PROFILE=${2:-}; require_profile "$PROFILE"
KC="$(kubeconfig_for "$PROFILE")"; K="kubectl --kubeconfig $KC"
NODE_IP=$(ip -4 route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p'); NODE_DEV=$(ip -4 route get 192.0.2.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
NODE_IP6=fd6b:6e6f:1::15   # test-only address, so that k3s can run dual-stack

write_owner() {
  sudo mkdir -p "$(dirname "$OWNER_FILE")"
  printf 'ID=%s\nPROFILE=%s\n' "$(cat /proc/sys/kernel/random/uuid)" "$PROFILE" | sudo tee "$OWNER_FILE" >/dev/null
}
wait_for() { # seconds description command...
  local end=$((SECONDS + $1)) what=$2; shift 2
  until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || die "timed out waiting for $what"; sleep 2; done
}
mark_cluster() {
  $K -n kube-system create configmap kubeknock-test-owner --from-literal=id="$(sudo sed -n 's/^ID=//p' "$OWNER_FILE")" >/dev/null
}

# Images are pulled once and then loaded from disk, so that a test run depends
# neither on the internet nor on the rate limits of a registry.
IMAGES="$TOOLS/cache/images-$PROFILE"
load_images() {
  [ -s "$IMAGES.tar" ] || return 0
  sudo mkdir -p /var/lib/rancher/k3s/agent/images
  sudo cp "$IMAGES.tar" /var/lib/rancher/k3s/agent/images/
}
save_images() {
  local list; list="$(sudo k3s ctr -n k8s.io images ls -q 2>/dev/null | grep -vE '^sha256:|kubeknock' | sort)" || return 0
  [ "$list" != "$(cat "$IMAGES.txt" 2>/dev/null)" ] || return 0
  # shellcheck disable=SC2086
  if sudo k3s ctr -n k8s.io images export --platform linux/arm64 "$IMAGES.part" $list 2>"$STATE/$PROFILE/images.log"; then
    sudo chown "$(id -u):$(id -g)" "$IMAGES.part"; mv "$IMAGES.part" "$IMAGES.tar"; echo "$list" >"$IMAGES.txt"
    log "cached $(echo "$list" | wc -l) images"
  else sudo rm -f "$IMAGES.part"; log "WARNING: images not cached: $(tail -1 "$STATE/$PROFILE/images.log")"; fi
}
# The images of Kubernetes and of the test servers, while the cluster is made. Kubernetes
# gives up after 30 s and then waits longer each time, which can take many minutes when the
# registry is slow. And later, a download that fails would look like a failed test.
fetch_images() { # command that runs crictl on the node
  local i
  for i in $(grep -v '^#' "$ROOT/hack/images.txt"); do
    "$@" inspecti -q "$i" >/dev/null 2>&1 || wait_for 900 "the download of $i" timeout 120 "$@" pull "$i"
  done
}

k3s_up() {
  local cni_args=()
  [ "$PROFILE" = cilium ] && cni_args=(--flannel-backend=none --disable-network-policy --disable-kube-proxy)
  write_owner
  [ "$PROFILE" = airgap ] || load_images
  "$ROOT/hack/netguard.sh" start
  # k3s turns forwarding on and never turns it off again.
  sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding | tr -d ' ' | sudo tee "$(dirname "$OWNER_FILE")/sysctl" >/dev/null
  sudo ip -6 addr replace $NODE_IP6/64 dev "$NODE_DEV" nodad
  sudo install -m755 "$TOOLS/cache/k3s" /usr/local/bin/k3s
  # Without the search domains of this machine, which pods would otherwise ask for each
  # name that they look up. In airgap, each of these questions waits for a timeout.
  local dns=/run/systemd/resolve/resolv.conf resolv; resolv="$(dirname "$OWNER_FILE")/resolv.conf"
  [ -e $dns ] || dns=/etc/resolv.conf
  grep '^nameserver' $dns | sudo tee "$resolv" >/dev/null
  sudo env INSTALL_K3S_SKIP_DOWNLOAD=true INSTALL_K3S_SKIP_ENABLE=true sh "$TOOLS/cache/k3s-install.sh" server \
    --disable=traefik,servicelb,metrics-server,local-storage \
    --node-ip="$NODE_IP,$NODE_IP6" --cluster-cidr=10.42.0.0/16,fd6b:6e6f:42::/56 --service-cidr=10.43.0.0/16,fd6b:6e6f:43::/112 \
    --resolv-conf="$resolv" --flannel-ipv6-masq --write-kubeconfig-mode=600 "${cni_args[@]}" >"$STATE/$PROFILE/install.log" 2>&1
  [ "$PROFILE" != airgap ] || { gap_up; sudo systemctl daemon-reload; }
  sudo systemctl start k3s
  "$ROOT/hack/netguard.sh" cancel
  sudo install -m600 -o "$(id -u)" -g "$(id -g)" /etc/rancher/k3s/k3s.yaml "$KC"
  wait_for 180 "the node object" $K get node -o name
  wait_for 60 "kube-system" $K get ns kube-system
  mark_cluster
}

cilium_install() {
  "$ROOT/hack/netguard.sh" start
  helm --kubeconfig "$KC" install cilium "$TOOLS/cache/cilium-chart.tgz" -n kube-system -f "$ROOT/hack/cilium-values.yaml" \
    --set k8sServiceHost="$NODE_IP" >"$STATE/$PROFILE/cilium.log"
  wait_for 420 "Cilium" $K -n kube-system rollout status ds/cilium --timeout=5s
  "$ROOT/hack/netguard.sh" cancel
}
istio_install() {
  "$ROOT/hack/netguard.sh" start
  istioctl --kubeconfig "$KC" install -y -f "$ROOT/hack/istio-ambient.yaml" >"$STATE/$PROFILE/istio.log" 2>&1 &
  local pid=$!
  for _ in $(seq 60); do kill -0 $pid 2>/dev/null || break; sleep 1; done # the guard fires after 120 s
  "$ROOT/hack/netguard.sh" cancel
  wait $pid || { cat "$STATE/$PROFILE/istio.log"; die "istio install failed"; }
}

# shellcheck source=hack/k3d.sh
source "$ROOT/hack/k3d.sh"
# shellcheck source=hack/airgap.sh
source "$ROOT/hack/airgap.sh"

cluster_up() {
  "$ROOT/hack/check-host.sh" >/dev/null || die "host check failed; run make check-host"
  [ -z "$(sudo cat "$OWNER_FILE" 2>/dev/null)" ] || die "a test cluster already exists; run make cluster-down first"
  mkdir -p "$STATE/$PROFILE"
  case $PROFILE in
    flannel|ambient|cilium) k3s_up ;;
    airgap) registry_up; k3s_up ;;
    multinode|multi) k3d_up; log "cluster $PROFILE is ready: $KC"; return 0 ;;
    *) die "profile $PROFILE is not implemented yet" ;;
  esac
  [ "$PROFILE" = airgap ] || fetch_images sudo k3s crictl
  [ "$PROFILE" = cilium ] && cilium_install
  wait_for 300 "a Ready node" sh -c "$K get nodes --no-headers | grep -qw Ready"
  wait_for 300 "CoreDNS" $K -n kube-system rollout status deploy/coredns --timeout=5s
  # kube-proxy makes its last tables some seconds after its start. The check for changes of
  # the host must not take them for ours.
  [ "$PROFILE" = cilium ] || for f in ip ip6; do wait_for 60 "the tables of kube-proxy" sudo nft list chain $f mangle KUBE-PROXY-CANARY; done
  [ "$PROFILE" = ambient ] && istio_install
  [ "$PROFILE" != airgap ] || gap_check
  log "cluster $PROFILE is ready: $KC"
}

leftovers() {
  { ip -br link | awk '{print $1}' | grep -E '^(cni0|flannel|cilium|lxc|veth|istio)' || true
    for d in /var/lib/rancher /etc/rancher /var/lib/kubelet /var/lib/cni /etc/cni /opt/cni /run/k3s /run/flannel /run/cilium /var/run/istio-cni /var/run/ztunnel /sys/fs/bpf/cilium /sys/fs/bpf/tc/globals; do [ -e "$d" ] && echo "$d"; done
    sudo nft list ruleset 2>/dev/null | grep -E 'KUBE-|CNI-|FLANNEL|CILIUM|ISTIO|kubeknock|kk_airgap' | head -5 || true
    ip rule | grep -vE '^(0|32766|32767):' || true
    sudo bpftool -j prog 2>/dev/null | jq -r '.[].name // empty' | grep -E '^(cil_|tail_|sock[46]_|kk_)' || true
    pgrep -af 'containerd-shim|k3s |^/agent run|^/sidecar run' || true
  } | sort -u
}

cluster_down() {
  local left
  if [ -z "$(sudo cat "$OWNER_FILE" 2>/dev/null)" ]; then
    { [ -e /usr/local/bin/k3s ] || [ -e /etc/rancher ]; } && die "k3s is present, but these scripts did not create it"
    log "nothing to remove"; return 0
  fi
  [ "$(sudo sed -n 's/^PROFILE=//p' "$OWNER_FILE")" = "$PROFILE" ] || die "the existing cluster is not profile $PROFILE"
  case $PROFILE in multinode|multi)
    k3d_down
    left="$(leftovers)"
    [ -z "$left" ] || { printf 'left behind:\n%s\n' "$left" >&2; die "cluster-down left something behind"; }
    sudo rm -f "$OWNER_FILE"; rm -f "$KC"
    log "cluster $PROFILE removed, nothing left behind"; return 0 ;;
  esac
  if [ "$PROFILE" != airgap ] && sudo test -S /run/k3s/containerd/containerd.sock; then save_images; fi
  "$ROOT/hack/netguard.sh" start
  [ -x /usr/local/bin/k3s-uninstall.sh ] && sudo /usr/local/bin/k3s-uninstall.sh >"$STATE/$PROFILE/uninstall.log" 2>&1
  [ "$PROFILE" != airgap ] || { gap_down; registry_down; }
  # What the k3s script leaves behind. Each item belongs to Cilium, Istio, Flannel or the CNI.
  for l in cilium_host cilium_net cilium_vxlan flannel.1 flannel-v6.1 cni0; do sudo ip link del $l 2>/dev/null || true; done
  ip -br link | awk '{print $1}' | sed 's/@.*//' | grep -E '^(lxc|veth)' | xargs -r -n1 sudo ip link del 2>/dev/null || true
  mount | awk '$3 ~ "^/run/cilium"{print $3}' | xargs -r -n1 sudo umount 2>/dev/null || true
  # Cilium's cgroup programs are held by pinned links.
  sudo rm -rf /sys/fs/bpf/cilium /sys/fs/bpf/tc/globals /run/cilium /var/run/istio-cni /var/run/ztunnel /etc/cni /opt/cni /run/flannel /var/lib/kubeknock /run/kubeknock
  while ip rule | has -E 'fwmark 0x[a2]00/0xf00|lookup 2004|lookup 2005'; do
    ip rule | grep -E 'fwmark 0x[a2]00/0xf00|lookup 2004|lookup 2005' | sed 's/^[0-9]*:\s*//' | while read -r r; do sudo ip rule del $r || true; done; done
  while ip -6 rule | has -E 'fwmark 0x[a2]00/0xf00|lookup 2004|lookup 2005'; do
    ip -6 rule | grep -E 'fwmark 0x[a2]00/0xf00|lookup 2004|lookup 2005' | sed 's/^[0-9]*:\s*//' | while read -r r; do sudo ip -6 rule del $r || true; done; done
  "$ROOT/hack/nft-cleanup.sh"
  sudo sysctl -q -p "$(dirname "$OWNER_FILE")/sysctl"
  sudo ip -6 addr del $NODE_IP6/64 dev "$NODE_DEV" 2>/dev/null || true
  sudo rm -rf /var/lib/rancher /etc/rancher
  "$ROOT/hack/netguard.sh" cancel
  left="$(leftovers)"
  [ -z "$left" ] || { printf 'left behind:\n%s\n' "$left" >&2; die "cluster-down left something behind"; }
  sudo rm -f "$OWNER_FILE"; rm -f "$KC"
  log "cluster $PROFILE removed, nothing left behind"
}

case $ACTION in up) cluster_up;; down) cluster_down;; leftovers) leftovers;; *) die "usage: cluster.sh up|down <profile>";; esac
