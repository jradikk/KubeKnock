# Ideas

Not in the specification, and not built.

- Warn in the UI about pods that keep `NET_RAW`, and suggest dropping it.
- Ask the Istio project to make ztunnel's 10 s inbound connect timeout configurable.

- **Let health probes pass while the agent is down.** With `failurePolicy: closed`, probes are blocked too, so the kubelet restarts pods after an outage of the agent that is longer than their liveness probes allow. The rules in the pod could allow the node's addresses to the probe ports by themselves.
