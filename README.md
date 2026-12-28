<p align="center">
  <img src="ui/public/icon.png" alt="" width="96">
</p>

<h1 align="center">KubeKnock</h1>

<p align="center">
  <b>An interactive connection firewall for Kubernetes.</b><br>
  See every connection of your pods. Decide which ones may happen.
</p>

<p align="center">
  <a href="https://github.com/jradikk/KubeKnock/actions/workflows/ci.yaml"><img src="https://github.com/jradikk/KubeKnock/actions/workflows/ci.yaml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/jradikk/KubeKnock/releases"><img src="https://img.shields.io/github/v/release/jradikk/KubeKnock?include_prereleases" alt="Release"></a>
  <img src="https://img.shields.io/badge/Kubernetes-1.30%2B-326CE5?logo=kubernetes&logoColor=white" alt="Kubernetes 1.30 or later">
</p>

<p align="center">
  <img src="docs/images/approvals.png" alt="The approvals page: three connections wait, and one is about to be allowed for an hour" width="860">
</p>

When a pod opens a connection that no rule covers, KubeKnock can hold it and ask you. Allow it, and the connection goes through. The application only notices that connecting took a little longer.

## Install

```sh
helm install kubeknock oci://ghcr.io/jradikk/charts/kubeknock --namespace kubeknock --create-namespace
```

That is everything: the server with its UI, a database, and an agent on every node. KubeKnock **only watches** at first and blocks nothing.

Open the UI:

```sh
kubectl -n kubeknock port-forward svc/kubeknock-server-api 8080
```

Go to <http://localhost:8080> and log in as `admin`. The password is in a Secret:

```sh
kubectl -n kubeknock get secret kubeknock-server-admin -o jsonpath='{.data.token}' | base64 -d; echo
```

You need Kubernetes 1.30 or later with containerd, Linux nodes with kernel 5.15 or later, and a default StorageClass for the database.

**Next:** [protect your first namespace](docs/operations.md#protect-a-namespace), or [set up a domain, single sign-on and your own database](docs/configuration.md).

## What it does

- **Watch.** Every new connection of every pod, in both directions, with the workload, host name and program behind it.
- **Suggest.** Turns what it has seen into rules that you review and accept.
- **Ask.** Connections without a rule wait for a person. Allow or deny them for an hour, a day or always.
- **Enforce.** Rules name workloads, namespaces, Services, host names, addresses or programs.
- **Alert.** Tells a webhook or a Matrix room when requests wait too long, an agent is silent, or protection is switched off.
- **Connect.** Many clusters on one server, single sign-on with roles, an HTTP API, and MCP for AI applications.

<p align="center">
  <img src="docs/images/overview.png" alt="The overview page: connections per hour, waiting requests and the state of the agents" width="860">
</p>

## How it works

```mermaid
flowchart LR
  subgraph node[Every node]
    pod[Pod] -- first packet --> agent[Agent]
  end
  agent -- allowed --> dest[Destination]
  agent <-- rules and requests --> server[Server and UI]
  you([You]) -- decide --> server
```

The agent puts nftables rules into the network namespace of each pod. It sees only the first packet of a connection and decides from memory; the kernel handles the rest alone. If the server is away, the agents keep working with the rules that they have.

KubeKnock works next to your CNI and does not replace it. It is tested with Flannel, Cilium and Istio ambient.

## Limits

- Pods on the network of the node, and privileged ones, cannot be protected. The UI marks them, and [a cluster policy](docs/admission.md) can refuse them.
- In a protected namespace, new connections are blocked while the agent of that node is down. Open ones go on. [This can be changed](docs/configuration.md#while-an-agent-is-down).
- Behind Istio ambient, an incoming connection waits for at most 10 seconds.

## Documentation

- [Operations](docs/operations.md): protect a namespace, emergency switch, upgrade, uninstall
- [Configuration](docs/configuration.md): domain, single sign-on, database, more clusters
- [Admission policies](docs/admission.md): refuse pods that cannot be protected
- [Integration](docs/integration.md): API, webhooks, alerts, MCP and event logs
- [Contributing](CONTRIBUTING.md): build and test

## License

[Apache License 2.0](LICENSE)
