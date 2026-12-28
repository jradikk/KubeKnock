# KubeKnock

An interactive connection firewall for Kubernetes. It checks every new connection of your pods, in both directions, against rules. A connection that no rule covers can wait until a person allows or denies it. The application only sees that connecting takes longer.

KubeKnock has nothing to do with port knocking, despite its name.

- **Permissive mode** only records what your workloads do. You can turn that into rules.
- **Restrictive mode** lets through what rules allow. The rest waits for an approval, or is refused.
- Rules name workloads, namespaces, Services, host names, addresses or programs.
- Agents decide from memory, and keep doing so while the server is away.
- One server manages many clusters. The UI uses only the public API.
- Alerts go to a webhook or a Matrix room when a request waits too long, an agent is silent, or restrictive mode is switched off.
- AI applications can connect through MCP. They act for a person, with the rights that this person gives them.
- Events follow the OCSF schema, so any log system can read them.

## Try it

[docs/install.md](docs/install.md) installs everything on an existing k3s cluster.

## How it works

An agent on every node puts nftables rules into the network namespace of each pod. The first packet of a connection goes to the agent, which decides or holds it. The kernel handles the other packets alone. Where nothing privileged may run on the nodes, the agent can run as a sidecar inside the pods instead.

## Good to know

- New clusters start in permissive mode. Nothing is blocked until you change that.
- In restrictive mode, new connections of protected pods are blocked while the agent is down. Established ones go on. `defaults.failurePolicy` changes this.
- At the first packet only the address is known. Rules with host names work through the DNS answers that the pod got before.
- Behind Istio ambient, ztunnel gives up on an inbound connection after 10 seconds, so inbound approvals must be quick or apply to the next attempt.
- Pods on the network of the node, and privileged ones, cannot be protected. They are reported; [docs/admission.md](docs/admission.md) shows how to refuse them.

## Documents

| | |
|---|---|
| [docs/install.md](docs/install.md) | Installation, step by step |
| [docs/admission.md](docs/admission.md) | Cluster policies that belong to it |
| [docs/integration.md](docs/integration.md) | API, login, webhooks, alerts, MCP and events for other platforms |
| [SPEC.md](SPEC.md) | Specification, with the threat model |
| [docs/decisions.md](docs/decisions.md) | Decisions, and where the first specification was wrong |
| [docs/reports](docs/reports) | Test reports, with what was not tested |
| [.github/RELEASING.md](.github/RELEASING.md) | Pipeline and releases |

## Development

The tests need a Linux machine without Kubernetes, with root. They create real k3s clusters on it and remove them again.

```sh
make setup-host check-host
make cluster-up PROFILE=flannel   # or ambient, cilium, multinode, multi, airgap
make deploy PROFILE=flannel
make e2e PROFILE=flannel
make cluster-down PROFILE=flannel
make verify                       # all of it, for every profile
```

Run them when the machine does not upgrade itself. An upgrade that restarts the network in the middle of a run makes the check for changes of the host fail. `systemctl list-timers apt-daily-upgrade.timer` shows the next time on Ubuntu.
