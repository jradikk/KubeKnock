#!/usr/bin/env bash
# What the tests need from the nodes themselves. Works only on our own test cluster.
source "$(dirname "$0")/lib.sh"
ACTION=${1:-}; NAME=kubeknock
PROFILE="$(sudo sed -n 's/^PROFILE=//p' "$OWNER_FILE")"; require_profile "$PROFILE"
case $PROFILE in multinode|multi) K3D=1;; *) K3D=;; esac
# A node is this machine, or a container of k3d. "on" runs a command on it, "root"
# is its file system, and "innet" runs a program of this machine in its network.
nodes() { if [ $K3D ]; then sudo docker ps --filter label=app=k3d --format '{{.Names}}' | sort; else echo host; fi; }
pid_of() { sudo docker inspect -f '{{.State.Pid}}' "$1"; }
on() { local n=$1; shift; if [ $K3D ]; then sudo docker exec "$n" "$@"; elif [ "$1" = crictl ]; then sudo k3s "$@"; else sudo "$@"; fi; }
root() { [ -z "$K3D" ] || echo "/proc/$(pid_of "$1")/root"; }
innet() { local n=$1; shift; if [ $K3D ]; then sudo nsenter -t "$(pid_of "$n")" -n "$@"; else sudo "$@"; fi; }
cni_dir() { on "$1" crictl info 2>/dev/null | jq -r '.config.cni.confDir // .cniconfig.PluginConfDir'; }
bin_dirs() { on "$1" crictl info 2>/dev/null | jq -r '.cniconfig.PluginDirs[]'; }
on_nodes() { # our tables in the network of a node itself, where they must never be
  local n
  for n in $(nodes); do innet "$n" nft list tables | grep -w "$NAME" | sed "s/^/$n: /" || true; done
  [ -z "$K3D" ] || sudo nft list tables | grep -w "$NAME" | sed 's/^/machine: /' || true
}
rules() { # our tables in any network namespace, that of the node included
  local n r p found=
  on_nodes
  for n in $(nodes); do
    r="$(root "$n")"
    for p in $(sudo ls "$r/var/run/netns" 2>/dev/null); do sudo nsenter --net="$r/var/run/netns/$p" nft list tables 2>/dev/null | grep -w "$NAME" | sed "s/^/$n $p: /" || true; found=1; done
  done
  [ $found ] || die "found no pod on any node, so this check proves nothing"
}
wait_api() { # time of the restart; until the API answers and every kubelet knows its pods again
  local k n
  k="kubectl --kubeconfig $(kubeconfig_for "$PROFILE")"
  for _ in $(seq 180); do
    if $k get --raw /readyz >/dev/null 2>&1; then
      for n in $($k get node -o name 2>/dev/null || echo none); do
        n=${n#node/}
        # k3s starts by writing the settings of CoreDNS, at times without the names of the
        # nodes, and adds them when a node changes. Until then, no new CoreDNS pod can start.
        [[ "$($k -n kube-system get events --field-selector reason=AppliedManifest,involvedObject.name=coredns -o jsonpath='{.items[*].lastTimestamp}' 2>/dev/null | tr ' ' '\n' | sort | tail -1)" < "$1" ]] && { sleep 1; continue 2; }
        $k -n kube-system get configmap coredns -o jsonpath='{.data.NodeHosts}' 2>/dev/null | has . ||
          { $k annotate node "$n" --overwrite "kubeknock-test/touched=$(date +%s)" >/dev/null 2>&1; sleep 1; continue 2; }
        [ "$($k get --raw "/api/v1/nodes/$n/proxy/pods" 2>/dev/null | jq '.items | length')" -ge "$($k get pod -A --field-selector "spec.nodeName=$n,status.phase=Running" -o name 2>/dev/null | wc -l)" ] 2>/dev/null || { sleep 1; continue 2; }
      done
      return
    fi
    sleep 1
  done
  die "Kubernetes did not come back"
}
signal() { # signal, pattern: to our programs in the pods of every node, as those of k3d are visible here too
  local p sent=
  for p in $(pgrep -f "$2"); do
    # A pod that is being deleted may end at any moment, and then there is nothing to signal.
    grep -q kubepods "/proc/$p/cgroup" 2>/dev/null || continue
    if sudo kill "-$1" "$p" 2>/dev/null; then sent=1; elif [ -e "/proc/$p" ]; then die "cannot send $1 to process $p"; fi
  done
  [ $sent ] || die "found no process to send $1 to, so this test proves nothing"
}
case $ACTION in
rules) rules;;
on-nodes) on_nodes;;
leftovers)
  rules
  for n in $(nodes); do
    r="$(root "$n")"
    sudo grep -l "\"$NAME\"" -r "$r$(cni_dir "$n")" 2>/dev/null || true
    for d in $(bin_dirs "$n"); do sudo test -e "$r$d/$NAME" && echo "$n: $d/$NAME"; done
    for f in /run/$NAME /var/lib/$NAME; do sudo test -e "$r$f" && echo "$n: $f"; done
  done
  sudo bpftool -j prog 2>/dev/null | jq -r '.[].name // empty' | grep '^kk_' || true;;
rules-in) # our tables in the pod with this address
  found=
  for n in $(nodes); do r="$(root "$n")"
    for p in $(sudo ls "$r/var/run/netns" 2>/dev/null); do
      in="sudo nsenter --net=$r/var/run/netns/$p"
      $in ip -o addr 2>/dev/null | has -F " ${2:?}/" || continue
      found=1; $in nft list tables | grep -w "$NAME" || true
    done
  done
  [ $found ] || die "no pod has the address $2";;
cut|uncut) # drop all packets of a port inside the pod with this address, without an answer
  assert_owned "$PROFILE"; ip=${2:?}; found=
  for n in $(nodes); do r="$(root "$n")"
    for p in $(sudo ls "$r/var/run/netns" 2>/dev/null); do
      in="sudo nsenter --net=$r/var/run/netns/$p"
      $in ip -o addr 2>/dev/null | has -F " $ip/" || continue
      found=1
      if [ "$ACTION" = uncut ]; then $in nft delete table inet test_cut; continue; fi
      $in nft "add table inet test_cut; add chain inet test_cut in { type filter hook input priority -300; }; add chain inet test_cut out { type filter hook output priority -300; }; add rule inet test_cut in tcp dport ${3:?} drop; add rule inet test_cut out tcp sport $3 drop"
    done
  done
  [ $found ] || die "no pod has the address $ip";;
drops) # packets that the queues of all pods lost since the pods started
  for n in $(nodes); do r="$(root "$n")"
    for p in $(sudo ls "$r/var/run/netns" 2>/dev/null); do sudo nsenter --net="$r/var/run/netns/$p" cat /proc/net/netfilter/nfnetlink_queue 2>/dev/null || true; done
  done | awk '{ n += $6 + $7 } END { print n + 0 }';;
cache-mode) for n in $(nodes); do sudo stat -c %a "$(root "$n")/var/lib/$NAME/rules"; done | sort -u;;
wait-cni) # on every node
  for n in $(nodes); do
    d="$(root "$n")$(cni_dir "$n")"; ok=
    for _ in $(seq 60); do sudo grep -qrF -- "$2" "$d" 2>/dev/null && { ok=1; break; }; sleep 1; done
    [ $ok ] || die "not in the CNI configuration of $n: $2"
  done;;
kill-agent) assert_owned "$PROFILE"; signal KILL '^/(agent run |sidecar run$)';;
pause-agent) assert_owned "$PROFILE"; signal STOP '^/agent run ';;
resume-agent) assert_owned "$PROFILE"; signal CONT '^/agent run ';;
restart-k3s)
  assert_owned "$PROFILE"; since="$(date -u +%FT%TZ)"; [ -z "$K3D" ] || die "in k3d, k3s is the node itself: use restart-node"
  "$ROOT/hack/netguard.sh" start
  sudo systemctl restart k3s; "$ROOT/hack/netguard.sh" cancel; wait_api "$since";;
restart-node) # stops every container and clears the runtime state, as a reboot would
  assert_owned "$PROFILE"; since="$(date -u +%FT%TZ)"; "$ROOT/hack/netguard.sh" start
  if [ $K3D ]; then # /run is in memory and empty after this
    # Not "docker restart": k3d would first drain the server node, which deletes pods
    # without a controller. One after another, so that each gets its address back.
    for n in $(nodes); do sudo docker kill "$n" >/dev/null; sudo docker start "$n" >/dev/null; done
  else
    sudo /usr/local/bin/k3s-killall.sh >"$STATE/$PROFILE/killall.log" 2>&1
    sudo rm -rf /run/k3s /run/$NAME
    sudo systemctl start k3s
  fi
  "$ROOT/hack/netguard.sh" cancel; wait_api "$since";;
*) die "usage: node.sh rules|rules-in IP|on-nodes|leftovers|cut IP PORT|uncut IP|drops|cache-mode|wait-cni TEXT|kill-agent|pause-agent|resume-agent|restart-k3s|restart-node";;
esac
