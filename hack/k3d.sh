# k3d profiles, sourced by cluster.sh. The nodes are containers that share the
# kernel of this machine.
#   multinode  one server and two agents
#   multi      two clusters of one node: "a", which also runs our server, and "b"
K3D_NET=kk-k3d
K3D_TOOLS=kubeknock-k3d-tools:$K3D_VERSION # made by tools.sh
# k3d itself has no limit for a download that fails again and again.
D="sudo docker"; K3D="sudo K3D_IMAGE_TOOLS=$K3D_TOOLS timeout 300 $TOOLS/bin/k3d"
k3d_clusters() { case $PROFILE in multi) echo kk-a kk-b;; *) echo "kk-$PROFILE";; esac; }

k3d_up() {
  local c n=0 agents=0 kc
  [ "$PROFILE" = multinode ] && agents=2
  write_owner
  "$ROOT/hack/docker.sh" up
  $D image inspect "$K3S_IMAGE" >/dev/null 2>&1 || $D pull -q "$K3S_IMAGE" >/dev/null
  $D image inspect "$K3D_TOOLS" >/dev/null 2>&1 ||
    tar -C "$TOOLS/bin" --transform 's,^,app/,' -c k3d-tools | $D import --change 'WORKDIR /app' --change 'ENTRYPOINT ["/app/k3d-tools"]' - "$K3D_TOOLS" >/dev/null
  local cache="$TOOLS/cache/images-flannel.tar" vol=()   # the same k3s, so the same images
  [ -s "$cache" ] && vol=(--volume "$cache:/var/lib/rancher/k3s/agent/images/cache.tar:ro@all")
  "$ROOT/hack/netguard.sh" start
  $D network create --ipv6 --subnet 172.30.0.0/24 --gateway 172.30.0.1 --subnet fd6b:6e6f:3::/64 --gateway fd6b:6e6f:3::1 $K3D_NET >/dev/null
  "$ROOT/hack/netguard.sh" cancel
  for c in $(k3d_clusters); do
    "$ROOT/hack/netguard.sh" start
    $K3D cluster create "$c" --image "$K3S_IMAGE" --servers 1 --agents $agents --no-lb --network $K3D_NET \
      --api-port "127.0.0.1:$((6550 + n))" --kubeconfig-update-default=false --kubeconfig-switch-context=false "${vol[@]}" \
      --k3s-arg "--disable=traefik,servicelb,metrics-server,local-storage@server:*" \
      --k3s-arg "--cluster-cidr=10.$((42 + 10 * n)).0.0/16,fd6b:6e6f:$((42 + 10 * n))::/56@server:*" \
      --k3s-arg "--service-cidr=10.$((43 + 10 * n)).0.0/16,fd6b:6e6f:$((43 + 10 * n))::/112@server:*" \
      --k3s-arg "--flannel-ipv6-masq@server:*" --timeout 110s >"$STATE/$PROFILE/$c.log" 2>&1 || { cat "$STATE/$PROFILE/$c.log" >&2; die "k3d failed"; }
    "$ROOT/hack/netguard.sh" cancel
    kc="$KC"; [ $n = 0 ] || kc="$KC-b"
    (umask 077; $K3D kubeconfig get "$c" >"$kc")
    K="kubectl --kubeconfig $kc"
    wait_for 60 "kube-system" $K get ns kube-system
    mark_cluster
    wait_for 180 "$((agents + 1)) Ready nodes" sh -c "[ \$($K get nodes --no-headers | grep -cw Ready) = $((agents + 1)) ]"
    wait_for 300 "CoreDNS" $K -n kube-system rollout status deploy/coredns --timeout=5s
    n=$((n + 1))
  done
  for c in $($D ps --filter label=app=k3d --format '{{.Names}}'); do fetch_images $D exec "$c" crictl; done
  K="kubectl --kubeconfig $KC"
}

k3d_down() {
  local c left
  "$ROOT/hack/docker.sh" up
  "$ROOT/hack/netguard.sh" start
  for c in $(k3d_clusters); do $K3D cluster delete "$c" >"$STATE/$PROFILE/uninstall.log" 2>&1 || { cat "$STATE/$PROFILE/uninstall.log" >&2; die "k3d delete failed"; }; done
  $D network inspect $K3D_NET >/dev/null 2>&1 && $D network rm $K3D_NET >/dev/null
  "$ROOT/hack/netguard.sh" cancel
  left="$($D ps -aq --filter label=app=k3d; $D volume ls -q --filter label=app=k3d; $D network ls -q --filter name=$K3D_NET)"
  [ -z "$left" ] || die "k3d left behind: $left"
  "$ROOT/hack/docker.sh" down
  rm -f "$KC-b"
}
