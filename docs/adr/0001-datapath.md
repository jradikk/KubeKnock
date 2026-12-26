# ADR 0001: datapath

Status: accepted by the owner on 2026-12-26.
Date: 2026-12-26

## Decision

Keep the datapath from section 2 of the specification: nftables with NFQUEUE in the pod's network namespace, and verdicts remembered in the conntrack mark.

Add to it:

1. An accept rule for the kernel's own resets, so that denials are fast.
2. A `netdev` egress chain and reserved `AF_XDP` queues, so that `NET_RAW` cannot send around the hooks.
3. A drop rule in restrictive mode for protocols that rules cannot describe.
4. Our own NFQUEUE client, because the mark must be set with a mask.

## Why

M0 tested this on k3s with Flannel, Istio ambient and Cilium. Holding, releasing, denying and marking work in both directions on Flannel and Cilium, and outbound on ambient. The evidence is in `docs/m0-report.md`.

## Known limit

In Istio ambient, an inbound connection cannot be held for longer than 10 s. ztunnel opens the connection to the application itself, gives up after a hard-coded 10 s, and resets the client.

The owner accepted this limit. The request stays open, and a retry succeeds once it is approved. The alternative was to answer ztunnel's handshake in the kernel (SYN proxy) while the real connection is held. That would have changed the datapath and is untested.

## Consequences

- The agent must run with `NET_ADMIN` in the pod's namespace, and with `NET_RAW` to reserve `AF_XDP` queues.
- Every agent socket keeps a pod's namespace alive, so the agent must close them when the pod goes away.
- On Cilium, `cni.exclusive=false` is required.
