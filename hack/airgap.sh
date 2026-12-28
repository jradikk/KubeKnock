# The profile airgap, sourced by cluster.sh: k3s, a registry on this machine that has
# every image, and no way to the internet for k3s, containerd and the pods.
REGISTRY_PORT=5000 REGISTRY_DIR="$TOOLS/cache/registry" GAP=kk_airgap
CRANE="$TOOLS/bin/crane"

mirror_one() { # through a copy on disk: the registry forgets the manifests when it stops
  local d; d="$TOOLS/cache/oci/$(tr '/:@' ___ <<<"$1")"
  if [ ! -e "$d" ]; then
    mkdir -p "$TOOLS/cache/oci" # a part from an earlier try is continued
    wait_for 1800 "the download of $1" timeout 600 "$CRANE" pull --format=oci "$1" "$d.part"
    mv "$d.part" "$d"
  fi
  "$CRANE" push "$d" "127.0.0.1:$REGISTRY_PORT/${1#docker.io/}"
}
mirror() { # copies with all architectures, so that the digests stay the same
  local i pids=()
  # shellcheck disable=SC2013
  for i in $(grep -v '^#' "$ROOT/hack/images.txt"); do
    "$CRANE" digest "127.0.0.1:$REGISTRY_PORT/${i#docker.io/}" >/dev/null 2>&1 && continue
    log "mirror $i"; mirror_one "$i" >>"$STATE/airgap/mirror.log" 2>&1 &
    pids+=($!)
  done
  for i in "${pids[@]}"; do wait "$i" || { tail -n 3 "$STATE/airgap/mirror.log" >&2; die "cannot copy an image"; }; done
}
push_ours() {
  local i
  for i in agent server controller; do
    "$CRANE" push "$STATE/images/$i.tar" "127.0.0.1:$REGISTRY_PORT/kubeknock/kubeknock-$i:dev" >>"$STATE/airgap/mirror.log" 2>&1 || die "cannot push $i"
  done
}
registry_up() {
  registry_down # one from a start that failed
  mkdir -p "$REGISTRY_DIR" "$STATE/airgap"
  PORT=$REGISTRY_PORT setsid "$CRANE" registry serve --address "0.0.0.0:$REGISTRY_PORT" --disk "$REGISTRY_DIR" >"$STATE/airgap/registry.log" 2>&1 </dev/null &
  echo $! >"$STATE/airgap/registry.pid"
  wait_for 20 "the registry" curl -fsS "http://127.0.0.1:$REGISTRY_PORT/v2/"
  mirror
}
registry_down() {
  local pid; pid="$(cat "$STATE/airgap/registry.pid" 2>/dev/null)" || return 0
  grep -qa "registry" "/proc/$pid/cmdline" 2>/dev/null && kill "$pid"
  rm -f "$STATE/airgap/registry.pid"
}
# Only the traffic of the cluster is blocked, never that of this machine.
gap_up() {
  sudo mkdir -p /etc/rancher/k3s /etc/systemd/system/k3s.service.d
  printf 'mirrors:\n  "*":\n    endpoint:\n      - "http://%s:%s"\n' "$NODE_IP" "$REGISTRY_PORT" | sudo tee /etc/rancher/k3s/registries.yaml >/dev/null
  # Without this, containerd would still ask the original registry in the end.
  echo 'disable-default-registry-endpoint: true' | sudo tee /etc/rancher/k3s/config.yaml >/dev/null
  # k3s and containerd: a filter on their cgroup. Pods have cgroups of their own.
  printf '[Service]\nIPAddressDeny=any\nIPAddressAllow=localhost link-local multicast 10.42.0.0/16 10.43.0.0/16 fd6b:6e6f::/32 %s\n' "$NODE_IP" |
    sudo tee /etc/systemd/system/k3s.service.d/airgap.conf >/dev/null
  # Pods: whatever leaves through the interface of this machine.
  sudo nft -f - <<N
table inet $GAP {
  chain forward {
    type filter hook forward priority -200; policy accept;
    oifname "$NODE_DEV" counter drop
  }
}
N
}
gap_down() {
  sudo nft delete table inet $GAP 2>/dev/null || true
  sudo rm -f /etc/systemd/system/k3s.service.d/airgap.conf; sudo rmdir /etc/systemd/system/k3s.service.d 2>/dev/null || true
}
# Proves that the gap is real, and that this machine still has its network.
gap_check() {
  local out net
  curl -fsS -o /dev/null --max-time 10 https://proxy.golang.org/ || log "WARNING: this machine has no internet either, so the next check proves nothing"
  # Pods on the network of this machine do not pass the forward chain. The addresses of
  # Services still look like external ones here: kube-proxy rewrites them later.
  for out in kubepods.slice kubepods; do
    [ -d "/sys/fs/cgroup/$out" ] && sudo nft "add chain inet $GAP output { type filter hook output priority -200; policy accept; }; add rule inet $GAP output ip daddr { 10.42.0.0/16, 10.43.0.0/16 } accept; add rule inet $GAP output ip6 daddr fd6b:6e6f::/32 accept; add rule inet $GAP output socket cgroupv2 level 1 \"$out\" oifname \"$NODE_DEV\" counter drop"
  done
  ! sudo k3s crictl pull docker.io/library/hello-world:latest >/dev/null 2>&1 || die "containerd reached the internet"
  for net in false true; do # also with the network of this machine
    $K run gap --image="$(grep -m1 busybox "$ROOT/hack/images.txt")" --restart=Never --overrides="{\"spec\":{\"hostNetwork\":$net}}" --command -- sh -c 'nc -w 3 1.1.1.1 443 </dev/null && echo OPEN || echo CLOSED' >/dev/null
    wait_for 90 "the pod of the check" sh -c "$K get pod gap -o jsonpath='{.status.phase}' | grep -qE 'Succeeded|Failed'"
    out="$($K logs gap)"; $K delete pod gap --timeout=60s >/dev/null
    [ "$out" = CLOSED ] || die "a pod reached the internet (hostNetwork $net): $out"
  done
  log "pods cannot reach the internet, and all images came from the local registry"
}
