#!/usr/bin/env bash
# Servers outside the cluster, in their own network namespace on this VM, so that
# no test depends on the internet: external.sh up|down|log
source "$(dirname "$0")/lib.sh"
NS=kk-ext DEV=kkext0 LOG="$STATE/external.log" PIDF="$STATE/external.pid"
case ${1:-} in
up)
  "$0" down
  "$ROOT/hack/netguard.sh" start
  sudo ip netns add $NS
  sudo ip link add $DEV type veth peer name eth0 netns $NS
  sudo ip addr add 198.18.0.1/24 dev $DEV; sudo ip -6 addr add fd6b:6e6f:2::1/64 dev $DEV nodad; sudo ip link set $DEV up
  N="sudo ip -n $NS"
  $N link set lo up; $N link set eth0 up
  for a in 2 3; do $N addr add 198.18.0.$a/24 dev eth0; $N -6 addr add fd6b:6e6f:2::$a/64 dev eth0 nodad; done
  $N route add default via 198.18.0.1; $N -6 route add default via fd6b:6e6f:2::1
  "$ROOT/hack/netguard.sh" cancel
  sudo -b ip netns exec $NS "$ROOT/bin/tool" serve --tcp 8080,8443,8101,8103,8111,8112,8113,8114 --udp 8053 >"$LOG" 2>&1 </dev/null
  for _ in $(seq 20); do sudo ip netns pids $NS | grep -q . && break; sleep 0.2; done
  sudo ip netns pids $NS >"$PIDF"; log "external servers are up";;
down)
  sudo ip netns list | grep -qw $NS || exit 0
  sudo ip netns pids $NS | xargs -r sudo kill; sudo ip netns del $NS; sudo ip link del $DEV 2>/dev/null || true; rm -f "$PIDF";;
log) cat "$LOG";;
*) die "usage: external.sh up|down|log";;
esac
