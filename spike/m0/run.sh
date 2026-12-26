#!/usr/bin/env bash
# Run M0 checks on a live profile: run.sh <profile> <check>...
# Raw output goes to docs/m0/<profile>/<check>.txt
source "$(dirname "$0")/../../hack/lib.sh"
PROFILE=$1; shift; require_profile "$PROFILE"; assert_owned "$PROFILE"
KC=$(kubeconfig_for "$PROFILE"); OUT="${M0_OUT:-$ROOT/docs/m0/$PROFILE}"; mkdir -p "$OUT"
M0="$ROOT/bin/m0"; RUN="$STATE/$PROFILE/m0"; mkdir -p "$RUN"
k()   { kubectl --kubeconfig "$KC" -n m0 "$@"; }
c()   { k exec client -c client -- /m0/m0 "$@"; }
pid() { # pod container -> PID on the host
  local id; id=$(k get pod "$1" -o jsonpath="{.status.containerStatuses[?(@.name=='$2')].containerID}"); id=${id#containerd://}
  sudo k3s crictl inspect "$id" | jq .info.pid
}
ns()  { echo "/proc/$(pid "$1" "$2")/ns/net"; }
inpod() { sudo nsenter -t "$(pid "$1" "$2")" -n "${@:3}"; }
start_agent() { # log, args...
  local l=$1; shift
  local x=()
  # In ambient, skip ztunnel's own sockets, matched by the cgroup of its pod.
  if [ "$PROFILE" = ambient ] && [ -z "${NO_SKIP:-}" ]; then x=(-extra "socket cgroupv2 level 3 \"$(dirname "$(zt_cgroup)")\" accept"); fi
  sudo "$M0" agent -ctl "$RUN/ctl.sock" "${x[@]}" "$@" >"$l" 2>&1 & AGENT=$!
  for _ in $(seq 50); do grep -q '"ready"' "$l" && return; sleep 0.1; done; cat "$l"; die "agent did not start"
}
stop_agent() { sudo pkill -TERM -P "$AGENT" 2>/dev/null || sudo kill "$AGENT" 2>/dev/null || true; wait "$AGENT" 2>/dev/null || true; }
ctl() { sudo "$M0" ctl "$RUN/ctl.sock" "$@"; }
svc() { k get svc server -o jsonpath='{.spec.clusterIP}'; }
podip() { k get pod "$1" -o jsonpath='{.status.podIP}'; }
section() { printf '\n### %s\n' "$*"; }

deploy() {
  sed "s#M0_BIN_DIR#$ROOT/bin#" "$ROOT/spike/m0/k8s/workloads.yaml" | k apply -f - >/dev/null
  [ "$PROFILE" = ambient ] && k label ns m0 istio.io/dataplane-mode=ambient --overwrite >/dev/null
  k wait --for=condition=Ready pod --all --timeout=120s >/dev/null; sleep 5
}
zt_cgroup() { # cgroup path of the ztunnel container, without the leading slash
  local id; id=$(k -n istio-system get pod -l app=ztunnel -o jsonpath='{.items[0].status.containerStatuses[0].containerID}'); id=${id#containerd://}
  sudo sed 's/^0::\///' "/proc/$(sudo k3s crictl inspect "$id" | jq .info.pid)/cgroup"
}

hold() { # check 1: hold for 20 s and 100 s, give up and retry, kernel timeout, other flows
  local s; s=$(svc)
  start_agent "$RUN/hold-agent.log" -netns "$(ns client client)" -hold 7020,7100,7999,7005 -quiet
  c stream -addr "$s:8080" -for 115s >"$RUN/stream.txt" & local p1=$!
  c connect -addr "$s:7020" >"$RUN/h20.txt" & local p2=$!
  c connect -addr "$s:7100" >"$RUN/h100.txt" & local p3=$!
  c connect -addr "$s:7999" >"$RUN/never.txt" & local p4=$!
  c connect -addr "$s:7005" -timeout 3s >"$RUN/giveup1.txt" & local p5=$!
  wait $p5; c connect -addr "$s:7005" >"$RUN/giveup2.txt" & local p6=$!
  sleep 5; echo "retry decision: $(ctl allow 7005)" >"$RUN/ctl.txt"; wait $p6
  c connect -addr "$s:7005" -timeout 3s >"$RUN/giveup3.txt" || true; ctl allow 7005 >/dev/null
  sleep 10; ctl allow 7020 >>"$RUN/ctl.txt"; wait $p2
  sleep 81; ctl allow 7100 >>"$RUN/ctl.txt"; wait $p3 $p1
  section "held for 20 s, then allowed"; cat "$RUN/h20.txt"
  section "held for 100 s, then allowed"; cat "$RUN/h100.txt"
  section "app gives up after 3 s"; cat "$RUN/giveup1.txt"
  section "its retry is held, then allowed after 5 s"; cat "$RUN/giveup2.txt"; cat "$RUN/ctl.txt"
  section "other flows from the same pod during the whole test"; cat "$RUN/stream.txt"
  wait $p4; section "never decided: the kernel's own connect timeout"; cat "$RUN/never.txt"
  stop_agent
  section "agent log (held flows only)"; grep -E '"hold"|decided|sock_change|gave_up' "$RUN/hold-agent.log" || true
}

smuggle_try() { # send one datagram in each way, then show what the server received
  local ip t; ip=$(podip server); t=$(date +%s)
  for h in packet packet-bypass xdp inet; do c rawsend -to "$ip:7300" -how $h -msg "$h" || true; done
  sleep 1; echo "server received (payload length: inet 4, packet 6, packet-bypass 13, xdp 3):"
  k logs server --since-time="$(date -u -d "@$t" +%FT%TZ)" | grep "udp from $(podip client):" || echo "  nothing"
}
smuggle() { # can NET_RAW send around the output hook? Port 7300 is denied.
  start_agent "$RUN/smuggle-agent.log" -netns "$(ns client client)" -deny 7300
  c connect -addr "$(podip server):8080" -timeout 2s >/dev/null # fills the neighbour table
  section "reference ruleset from SPEC 5.1"; k exec client -- grep -i cap /proc/1/status
  smuggle_try
  stop_agent; sleep 1
  section "with the egress guard and every AF_XDP queue reserved by the agent"
  start_agent "$RUN/smuggle-agent2.log" -netns "$(ns client client)" -deny 7300 -guard
  grep xdp_queues "$RUN/smuggle-agent2.log"
  smuggle_try
  section "normal traffic with the guard loaded"
  c connect -addr "$(podip server):8080" -timeout 3s; c connect -net udp -addr "$(svc):8080" -timeout 3s
  inpod client client nft list table netdev kubeknock | grep counter
  stop_agent
}

marks() { # check 2: the mark set in the verdict sends later packets past userspace
  local s; s=$(svc)
  start_agent "$RUN/marks.log" -netns "$(ns client client),$(ns server server)" -quiet -hold-input=false
  k exec client -- sh -c "/m0/m0 stream -addr $s:8080 -for 5s -every 1ms & sleep 2; wait" &
  sleep 3
  section "conntrack entries while a busy connection is open"
  echo "client pod:"; inpod client client conntrack -L -p tcp --dport 8080 2>/dev/null | grep ESTABLISHED | head -2
  echo "server pod:"; inpod server server conntrack -L -p tcp --dport 8080 2>/dev/null | grep ESTABLISHED | head -2
  wait $!
  section "nftables counters: q_* went to userspace, fast_* matched the mark in the kernel"
  for p in "client client" "server server"; do echo "$p"; inpod $p nft list counters table inet kubeknock | grep -E 'counter|packets' | paste - - ; done
  section "packets the agent saw"; ctl stats
  stop_agent
}
forge() { # check 3: a packet mark must not count as a verdict. Ports: 7300 denied, 7005 held.
  local s; s=$(svc)
  start_agent "$RUN/forge.log" -netns "$(ns client client)" -deny 7300 -hold 7005
  section "no mark, denied port"; c connect -addr "$s:7300" -timeout 3s
  for m in 0x10000000 0x30000000 0xffffffff 0x539 0x111; do
    section "SO_MARK $m, denied port"; c connect -addr "$s:7300" -timeout 3s -mark $m
    section "SO_MARK $m, held port"; c connect -addr "$s:7005" -timeout 2s -mark $m
  done
  section "SO_MARK 0x10000000 over UDP, denied port"; c connect -net udp -addr "$(podip server):7300" -timeout 2s -mark 0x10000000
  section "what the agent saw: the marks did arrive"; grep '"packet"' "$RUN/forge.log" | jq -c '{flow,act,pktmark,ctmark}'
  stop_agent
}
inbound() { # checks 1 and 2 for the input hook of the server pod
  local s; s=$(svc)
  start_agent "$RUN/inbound.log" -netns "$(ns server server)" -hold 7020,7005,7100
  c connect -addr "$s:7020" >"$RUN/i20.txt" & local p1=$!
  c connect -addr "$s:7100" >"$RUN/i100.txt" & local p4=$!
  c stream -addr "$s:8080" -for 105s >"$RUN/istream.txt" & local p2=$!
  c connect -addr "$s:7005" -timeout 3s >"$RUN/i5a.txt"; c connect -addr "$s:7005" >"$RUN/i5b.txt" & local p3=$!
  sleep 4; ctl allow 7005 >"$RUN/ictl.txt"; wait $p3; sleep 13; ctl allow 7020 >>"$RUN/ictl.txt"; wait $p1
  sleep 80; ctl allow 7100 >>"$RUN/ictl.txt"; wait $p4 $p2
  section "held for 20 s at the destination, then allowed"; cat "$RUN/i20.txt"
  section "held for 100 s at the destination, then allowed"; cat "$RUN/i100.txt"
  section "app gives up, retry is held, then allowed"; cat "$RUN/i5a.txt" "$RUN/i5b.txt"
  section "packets released per decision"; cat "$RUN/ictl.txt"
  section "other inbound flows meanwhile"; cat "$RUN/istream.txt"
  section "what the agent saw"; grep '"hold"' "$RUN/inbound.log" | jq -c '{t,hook,flow,act}'
  section "source address of readiness probes"; grep '"packet"' "$RUN/inbound.log" | grep ':8080"' | jq -r .flow | sed 's/:[0-9]*->/ -> /' | sort | uniq -c
  stop_agent
}

stale() { # what happens when a SYN is released after its socket has closed
  local s; s=$(svc)
  start_agent "$RUN/stale.log" -netns "$(ns client client)" -hold 7200 -no-giveup
  sudo nsenter -t "$(pid server server)" -n timeout 12 tcpdump -nni eth0 -l 'tcp port 7200' >"$RUN/stale-dump.txt" 2>/dev/null & local p=$!
  sleep 1; local t0; t0=$(date -u +%H:%M:%S); c connect -addr "$s:7200" -timeout 2s
  sleep 2; echo "socket is gone; releasing the SYN anyway: $(ctl allow 7200)"
  wait $p || true
  section "wire, at the server"; cat "$RUN/stale-dump.txt"
  local port; port=$(sed -n 's/.*IP [0-9.]*\.\([0-9]*\) > [0-9.]*\.7200: Flags \[S\].*/\1/p' "$RUN/stale-dump.txt" | head -1)
  # Without a port the SYN never reached the server's interface, as in ambient.
  section "server application, connections from source port ${port:-none}"
  if [ -n "$port" ]; then k logs server --since=60s | grep "tcp accept from $(podip client):$port\$" || echo "saw nothing"
  else k logs server --since=60s | grep "tcp accept from $(podip client)" | awk -v t="$t0" '$1 >= t' | grep . || echo "saw nothing"; fi
  section "agent"; grep -E 'gone|decided' "$RUN/stale.log"
  stop_agent
}
sidecar() { # give-up detection and release from a container that has only NET_ADMIN
  local s; s=$(svc)
  section "capabilities of the agent container"; k exec sidecar -c agent -- /bin/grep CapEff /proc/1/status
  section "app gives up after 3 s"; k exec sidecar -c app -- /m0/m0 connect -addr "$s:7005" -timeout 3s
  k exec sidecar -c app -- /m0/m0 connect -addr "$s:7005" >"$RUN/s1.txt" & local p=$!
  sleep 3; k exec sidecar -c agent -- /m0/m0 ctl /tmp/ctl.sock allow 7005; wait $p
  section "retry, held and allowed by the sidecar"; cat "$RUN/s1.txt"
  section "agent"; k logs sidecar -c agent --since=20s | grep -v 'state=2'
}
udp() { # UDP hold: is the socket visible, and does a released datagram arrive?
  start_agent "$RUN/udp.log" -netns "$(ns client client)" -hold 7300
  c connect -net udp -addr "$(podip server):7300" -timeout 6s >"$RUN/u.txt" & local p=$!
  sleep 3; ctl allow 7300; wait $p; section "client"; cat "$RUN/u.txt"
  c connect -net udp -addr "$(podip server):7300" -timeout 1s >/dev/null; sleep 1
  section "agent"; cat "$RUN/udp.log"; stop_agent
}

deny() { # a denied connection must fail at once, in both directions, over TCP and UDP
  local ip; ip=$(podip server)
  start_agent "$RUN/deny1.log" -netns "$(ns client client)" -deny 7300
  section "denied at the source: TCP to the Service, TCP to the pod, UDP"
  c connect -addr "$(svc):7300" -timeout 3s; c connect -addr "$ip:7300" -timeout 3s; c connect -net udp -addr "$ip:7300" -timeout 3s
  stop_agent; sleep 1
  start_agent "$RUN/deny2.log" -netns "$(ns server server)" -deny 7300
  section "denied at the destination: TCP to the Service, TCP to the pod, UDP"
  c connect -addr "$(svc):7300" -timeout 3s; c connect -addr "$ip:7300" -timeout 3s; c connect -net udp -addr "$ip:7300" -timeout 3s
  stop_agent
}

cni_paths() { # ask the running containerd; k3s leaves them out of its config with some CNIs
  local i; i=$(sudo k3s crictl info)
  CNI_CONF=$(jq -r .cniconfig.PluginConfDir <<<"$i"); CNI_BIN=$(jq -r '.cniconfig.PluginDirs[0]' <<<"$i")
}
burst() { # name prefix, count: pods whose very first action is a connection to a denied port
  local ip; ip=$(podip server)
  for i in $(seq "$2"); do cat <<Y
---
apiVersion: v1
kind: Pod
metadata: {name: $1-$i, namespace: m0, labels: {burst: "$1"}}
spec:
  restartPolicy: Never
  terminationGracePeriodSeconds: 0
  containers:
    - name: c
      image: docker.io/library/busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
      command: ["/m0/m0", "connect", "-addr", "$ip:7300", "-timeout", "3s"]
      volumeMounts: [{name: bin, mountPath: /m0, readOnly: true}]
  volumes: [{name: bin, hostPath: {path: "$ROOT/bin"}}]
Y
  done | k apply -f - >/dev/null
  k wait --for=jsonpath='{.status.phase}'=Succeeded pod -l burst="$1" --timeout=120s >/dev/null || k get pod -l burst="$1"
  k logs -l burst="$1" --tail=-1 --prefix=false | grep -oE 'CONNECTED|FAILED.*(refused|timeout)' | sed 's/after.*: //' | sort | uniq -c
  k delete pod -l burst="$1" --wait=true >/dev/null
}
cni() { # check 5: chain the plugin and catch the first packet of a new pod
  cni_paths; echo "containerd uses bin_dir=$CNI_BIN conf_dir=$CNI_CONF"
  local f; f=$(sudo sh -c "ls $CNI_CONF/*.conflist | head -1"); echo "active CNI config: $f"
  section "without the plugin: 10 pods connect to port 7300 at once"; burst before 10
  sudo install -m755 "$M0" "$CNI_BIN/kubeknock-m0"
  start_agent "$RUN/cni.log" -cni /run/m0-cni.sock -deny 7300
  sudo cp "$f" "$RUN/conflist.orig"
  sudo jq '.plugins += [{"type":"kubeknock-m0","socket":"/run/m0-cni.sock"}]' "$f" | sudo tee "$f.tmp" >/dev/null; sudo mv "$f.tmp" "$f"
  section "chained config"; sudo jq -c '.cniVersion, .plugins[]' "$f"; sleep 3
  section "with the plugin: 10 pods connect to port 7300 at once"; burst after 10
  section "time the plugin added to pod setup"; grep cni_attach "$RUN/cni.log" | jq -r '[.netns, (.ms*10|round/10), .err]|@tsv'
  section "does the entry survive?"; sleep 5; sudo grep -c kubeknock-m0 "$f" || true
  echo "after a restart of the CNI owner:"
  if [ "$PROFILE" = cilium ]; then k -n kube-system rollout restart ds/cilium >/dev/null; k -n kube-system rollout status ds/cilium --timeout=180s >/dev/null
  else sudo systemctl restart k3s; sleep 20; fi
  f=$(sudo sh -c "ls $CNI_CONF/*.conflist | head -1"); echo "$f contains the plugin: $(sudo grep -c kubeknock-m0 "$f" || true)"
  sudo sh -c "ls -la $CNI_CONF"
  sudo jq 'del(.plugins[]|select(.type=="kubeknock-m0"))' "$f" | sudo tee "$f.tmp" >/dev/null; sudo mv "$f.tmp" "$f"; sudo rm "$CNI_BIN/kubeknock-m0"
  stop_agent
}
perf() { # check 6. Indicative only: small shared VM.
  local ip s; ip=$(podip server); s=$(svc)
  b() { c bench -addr "$ip:8080" -workers 1 -for 5s; c bench -addr "$ip:8080" -workers 32 -for 8s; c bench -addr "$s:8080" -workers 32 -for 8s; }
  k exec client -- true; echo "CPUs: $(nproc), load before: $(cut -d' ' -f1-3 /proc/loadavg)"
  section "no agent: one worker to the pod, 32 workers to the pod, 32 workers to the Service"; b
  start_agent "$RUN/perf1.log" -netns "$(ns client client)" -quiet; section "agent on the client pod"; b; ctl stats; ps -o rss= -p "$(pgrep -n -x m0)" | awk '{print "agent RSS MB:", $1/1024}'; stop_agent; sleep 1
  start_agent "$RUN/perf2.log" -netns "$(ns client client),$(ns server server)" -quiet; section "agent on both pods"; b; ctl stats
  section "queue drops (field 6 and 7 of nfnetlink_queue) in the client pod"; inpod client client cat /proc/net/netfilter/nfnetlink_queue
  section "established traffic with the agent"; tput; stop_agent; section "established traffic without the agent"; tput
}
tput() { for _ in 1 2 3; do c stream -addr "$(podip server):8080" -for 5s -every 1ms | sed 's/.*established_p50/established round trip p50/'; done; }

observe() { local NO_SKIP=1 # what the agent sees, with the plain SPEC ruleset
  local z=; [ "$PROFILE" != ambient ] || z=$(zt_cgroup); [ -z "$z" ] || echo "ztunnel cgroup: $z (id $(stat -c %i "/sys/fs/cgroup/$z"))"
  for p in client server; do echo "$p app cgroup id: $(sudo stat -c %i "/sys/fs/cgroup$(sudo sed 's/^0:://' "/proc/$(pid $p $p)/cgroup")")"; done
  [ "$PROFILE" != ambient ] || { section "Istio's own rules in the client pod"; inpod client client iptables-save 2>/dev/null | grep -E '^-A' || inpod client client nft list ruleset; }
  local r; r=$(podip client); echo "client is $r, server is $(podip server)"
  start_agent "$RUN/obs-c.log" -netns "$(ns client client)"; local a=$AGENT; mv "$RUN/ctl.sock" "$RUN/c.sock" 2>/dev/null || sudo mv "$RUN/ctl.sock" "$RUN/c.sock"
  start_agent "$RUN/obs-s.log" -netns "$(ns server server)"
  c connect -addr "$(svc):8080" -timeout 5s; sleep 3
  c connect -net udp -addr "$(svc):8080" -timeout 3s; sleep 1
  stop_agent; AGENT=$a; stop_agent
  for w in c s; do [ $w = c ] && section "seen in the client pod" || section "seen in the server pod"
    jq -c 'select(.ev=="packet")|{q,hook,flow,pktmark,ctmark,uid,sock_cgroup,in,out}' "$RUN/obs-$w.log"; done
}

dns() { # which queue sees DNS replies, over UDP, for a cluster name
  start_agent "$RUN/dns.log" -netns "$(ns client client)"
  k exec client -- nslookup -type=a server.m0.svc.cluster.local 2>&1 | tail -4; sleep 1
  section "agent"; jq -c '{ev,q,hook,flow,bytes,pktmark}' "$RUN/dns.log"
  stop_agent
}
listener() { # who owns the socket that will receive an inbound packet to :15008?
  echo "ztunnel cgroup id: $(stat -c %i "/sys/fs/cgroup/$(zt_cgroup)")"
  section "sock_diag lookup of 15008 in the server pod's namespace"
  sudo nsenter -t "$(pid server server)" -n ss -ltnpe 'sport = :15008 or sport = :8080'
}

protos() { # protocols that the TCP and UDP rules do not cover
  local ip; ip=$(podip server)
  try() {
    sudo nsenter -t "$(pid server server)" -n timeout 4 tcpdump -nni eth0 -l "src host $(podip client) and (ip proto 132 or ip proto 136 or ip proto 253)" >"$RUN/protos.txt" 2>/dev/null & local p=$!
    sleep 1; for h in sctp udplite raw253; do c rawsend -to "$ip:7300" -how $h || true; done; wait $p || true
    echo "arrived at the server:"; grep IP "$RUN/protos.txt" || echo "  nothing"
  }
  start_agent "$RUN/protos1.log" -netns "$(ns client client)" -deny 7300; section "reference ruleset from SPEC 5.1"; try; stop_agent; sleep 1
  start_agent "$RUN/protos2.log" -netns "$(ns client client)" -deny 7300 -guard; section "with other protocols dropped"; try
  section "ICMP still works"; k exec client -- ping -c1 -W2 "$ip" | tail -2; stop_agent
}

all() { for t in "$@"; do log "$PROFILE: $t"; { echo "# $t on $PROFILE, $(date -Is), kernel $(uname -r)"; $t; } 2>&1 | tee "$OUT/$t.txt"; done; }
trap 'stop_agent 2>/dev/null || true' EXIT
AGENT=0
all "$@"
