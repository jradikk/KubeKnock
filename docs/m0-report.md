# M0 report: feasibility on k3s

Status: **passed.** All 29 assertions passed on each of the three profiles, three times in a row on freshly created clusters: 261 passes, no failure, no retry, no skip. One limit on Istio ambient was accepted: inbound connections can be held for 10 s at most.

Date: 2026-12-26

## Versions

| | |
|---|---|
| VM | Ubuntu 26.04, arm64, 4 CPUs, 3.9 GB RAM, 8 GB swap |
| Kernel | 7.0.0-28-generic |
| k3s | v1.37.4+k3s1, dual-stack, containerd 2.3.8-k3s1 |
| Istio | 1.32.2, ambient profile |
| Cilium | 1.20.6, kube-proxy replacement on, VXLAN |

## Results

| # | Check | Flannel | Ambient | Cilium |
|---|---|---|---|---|
| 1 | Outbound SYN held 20 s and 100 s, then connects | pass | pass | pass |
| 1 | App gives up; its retry is held, then released | pass | pass | pass |
| 1 | Other flows continue meanwhile | pass | pass | pass |
| 4 | Inbound SYN held 20 s and 100 s, then connects | pass | 10 s at most (accepted) | pass |
| 2 | Conntrack mark set in the verdict; later packets stay in the kernel | pass | pass | pass |
| 3 | Packet mark cannot forge a verdict | pass | pass | pass |
| 3 | `NET_RAW` cannot send around the hooks | pass, with additions | pass, with additions | pass, with additions |
| 5 | Chained CNI plugin catches a pod's first packet | pass | pass, next to `istio-cni` | pass, needs `cni.exclusive=false` |
| 6 | Latency and throughput measured | done | done | done |

Commands: `make cluster-up PROFILE=<profile>`, then `spike/m0/run.sh <profile> <check>`. The raw output of each check is in `docs/m0/<profile>/<check>.txt`. `spike/m0/gate.sh 3 flannel ambient cilium` runs everything on fresh clusters and writes `docs/m0/results.tsv`.

The gate ran twice. The first run was broken off by an outage of the network outside the VM, which stopped image downloads; its results are in `docs/m0/interrupted/`. Images are now cached, and the run that counts started again from the first round. In its round 1 on ambient, the whole VM paused for about 34 minutes. The pause fell between two checks and changed no result.

While this gate ran, code was compiled and unit tests ran on the same VM. That does not change what the assertions prove, but it does change timings.

A trial of the gate on Flannel (`docs/m0/flannel/trial/`) passed 28 of 29 assertions. The failure, "stale SYN never reaches the application", was a mistake in the test: it counted connections left over from the check before it. The stale SYN's own source port, 41994, is not in the server's log. The test now looks for that port.

## The limit: inbound holds in ambient

In ambient mode ztunnel accepts the client's connection and then opens a second one to the application. The agent holds that second one. ztunnel waits 10 s, gives up, and resets the client:

```
09:03:25.289 CONNECTED after 0.000s
09:03:35.291 REPLY after 10.002s: "" read: connection reset by peer
```

The limit is a constant in ztunnel 1.32.2 (`src/proxy.rs:665`), and the inbound path passes no other value, so it cannot be configured. The agent itself sends no reset. A retry that is approved within 10 s does connect (3.9 s in the test).

This conflicted with the acceptance test "No held connection receives a reset before a decision". The limit was accepted, and section 7 of the spec describes it. On ambient, the gate checks that ztunnel's reset comes after 10 s, that the agent sends none, and that a retry connects after the approval.

## Answers

**Which Go library can set the conntrack mark in the verdict?** `florianl/go-nfqueue` v2.1.0 can, but without a mask. Starting from Istio's mark `0x111`, it left `0x10000000`. Our client sends `CTA_MARK_MASK` and left `0x10000111`. The smallest change is that one extra attribute.

**Does a held packet block others in the queue?** No. With four SYNs held, the same pod opened over 2,100 other connections on every profile with no failure.

**What does the agent see for inbound traffic in ambient, and how is ztunnel recognised?** It sees the original client IP with a new source port. The packet passes the output hook first, over loopback. ztunnel's sockets are recognised by their cgroup, which `sock_diag` reports and nftables can match. An application cannot change it. The packet mark `0x539` can be forged.

**What happens to retransmits and the kernel's timeout?** Outbound, no retransmit reaches the queue, because the kernel does not resend a packet that is still queued. Its retry counter still runs, and `connect()` fails with "timed out" after 133 to 135 s. The default `packetMaxAge` of 180 s is therefore long enough. Inbound, the client's retransmits all arrive as new packets.

**How can the agent tell that an application gave up?** Its socket disappears from `sock_diag`. The spike polled every 500 ms and noticed within that time, for TCP and UDP. It works with only `NET_ADMIN`, so also in a sidecar. For inbound connections the agent can only see that retransmits stop.

**What happens when a stale SYN is released?** The server answers, and the client's kernel resets the connection. The server's application sees nothing.

**Does Cilium hide the Service address?** Yes. The agent sees the backend pod's address, also for DNS queries.

## Problems found in the specification

1. **Denied connections were not reset.** The reference ruleset dropped its own reset, so applications timed out. Fixed and tested in both directions, for TCP and UDP.
2. **Pods could bypass the hooks.** With containerd's default capabilities, `AF_PACKET`, `AF_PACKET` with queue bypass, and `AF_XDP` all reached a denied port on every profile. With the additions all three are blocked.
3. **Protocols other than TCP and UDP were accepted.** On Flannel, SCTP and raw IP packets reached the server. A drop rule was added and stopped both. On Cilium, which discards such packets itself, the difference cannot be seen at the server.
4. **Probes do not come from the node IP.** Seen: `10.42.0.1` on Flannel, `169.254.7.127` on ambient, and the Cilium router address on Cilium.
5. **CNI entries do not survive.** k3s and Cilium rewrite their configuration on restart. Cilium by default also reverts changes within 50 ms.

The corrections are in `SPEC.md`, and `docs/decisions.md` explains each one.

## Performance

Indicative only: client, server and agent share four CPUs, and results vary between runs. Measured on fresh clusters with nothing else to do in the VM, except for k3s itself and the editor. Raw results are in `docs/m0/<profile>/idle/perf.txt`.

| Connecting to a pod, one worker | Flannel | Ambient | Cilium |
|---|---|---|---|
| p99 without the agent | 79 µs | 118 µs | 91 µs |
| p99 with the agent on both pods | 166 µs | 170 µs | 170 µs |

| New connections per second, 32 workers | Flannel | Ambient | Cilium |
|---|---|---|---|
| Without the agent, to the pod and to the Service | 7,071 and 9,049 | 16,841 and 21,756 | 9,386 and 6,024 |
| Agent on both pods, to the pod and to the Service | 20,771 and 27,317 | 14,944 and 20,001 | 14,673 and 16,623 |

- With 32 workers, the numbers without the agent are partly lower than with it. The agent cannot make connections faster, so this shows how much the VM varies. Only the single-worker numbers say something about the cost.
- There were no queue drops and no failed connections. Some connections took about 1 s under load, with and without the agent.
- Round trips on established connections showed no consistent difference with the agent.
- The spike's agent used about 9 MB. It has no rules or DNS cache, so this says little about the product.

## Not tested

- IPv6 traffic, and traffic between nodes. Both are planned for M1.
- Istio in sidecar mode.
- `amd64`.
- Talos. A script for a manual check comes with the product's own images, because Talos nodes have no shell to run the spike in.
- A full VM reboot.
