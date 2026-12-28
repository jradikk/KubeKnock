<p align="center">
  <img src="ui/public/icon.png" alt="" width="96">
</p>

<h1 align="center">KubeKnock</h1>

<p align="center">
  <b>Run software you don't fully trust, without giving it the internet.</b><br>
  KubeKnock holds each new connection of a pod until you allow it.
</p>

<p align="center">
  <a href="https://github.com/jradikk/KubeKnock/actions/workflows/ci.yaml"><img src="https://github.com/jradikk/KubeKnock/actions/workflows/ci.yaml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/jradikk/KubeKnock/releases"><img src="https://img.shields.io/github/v/release/jradikk/KubeKnock?include_prereleases" alt="Release"></a>
  <img src="https://img.shields.io/badge/Kubernetes-1.30%2B-326CE5?logo=kubernetes&logoColor=white" alt="Kubernetes 1.30 or later">
</p>

<p align="center">
  <img src="docs/images/approvals.png" alt="The approvals page: three connections wait, and one is about to be allowed for an hour" width="860">
</p>

## What it is for

**1. Software that you don't know.** You have to install a vendor's operator, a Helm chart from the internet or an AI agent, and you don't want it to reach the whole world. Put it into a namespace with two labels. Every connection that it tries waits until you allow it, from the very first one.

**2. Egress control by host name, without a service mesh.** Allow `api.github.com` or `*.example.com` instead of ranges of addresses. This is what most people want from layer 7 egress rules, but there is no mesh, no proxy and no certificate to install, and applications don't change. [What it cannot see](#limits).

**3. Rules that you don't have to write.** The UI shows who wants to connect where, and you click *Allow* or *Deny*, for an hour or for good. KubeKnock can also watch an application first and suggest the rules.

It manages **only what you label**. It does not touch anything else in the cluster.

## Install

```sh
helm install kubeknock oci://ghcr.io/jradikk/charts/kubeknock --namespace kubeknock --create-namespace
```

That is everything: the server with its UI, a database, and an agent on every node. Until you label something, it changes nothing for your pods.

Open the UI:

```sh
kubectl -n kubeknock port-forward svc/kubeknock-server-api 8080
```

Go to <http://localhost:8080> and log in as `admin`. The password is in a Secret:

```sh
kubectl -n kubeknock get secret kubeknock-server-admin -o jsonpath='{.data.token}' | base64 -d; echo
```

You need Kubernetes 1.30 or later with containerd, Linux nodes with kernel 5.15 or later, and a default StorageClass for the database. With Cilium, also set its Helm value `cni.exclusive=false`, or new pods start unprotected for a moment.

## Choose what it manages

Label a namespace, best before you install anything in it:

```sh
kubectl label namespace my-app kubeknock.io/managed=true kubeknock.io/mode=restrictive
```

| Label | Value | Effect |
|---|---|---|
| `kubeknock.io/managed` | `true` | KubeKnock watches the pods and enforces your rules. Without it, they are left alone |
| `kubeknock.io/mode` | `restrictive` | Connections that no rule allows wait for you. Without it, they pass and are only recorded, unless you choose *Restrictive* in the UI |

The same labels work for a single workload. Put them on its **pod template**:

```yaml
spec:
  template:
    metadata:
      labels:
        kubeknock.io/managed: "true"
        kubeknock.io/mode: restrictive
```

Labels on a namespace take effect within seconds, also for running pods. If the namespace and the pod say different things, the stricter one counts, so an application cannot free itself with a label in its own manifest.

**Next:** [protect an application that is already running](docs/operations.md#protect-a-namespace), or [set up a domain, single sign-on and your own database](docs/configuration.md).

## What it does

- **Watch.** Every new connection of the pods that you label, in both directions, with the workload, host name and program behind it.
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
    pod[Labelled pod] -- first packet --> agent[Agent]
  end
  agent -- allowed --> dest[Destination]
  agent <-- rules and requests --> server[Server and UI]
  you([You]) -- decide --> server
```

The agent puts nftables rules into the network namespace of each labelled pod. It sees only the first packet of a connection and decides from memory; the kernel handles the rest alone. If the server is away, the agents keep working with the rules that they have.

KubeKnock works next to your CNI and does not replace it. It is tested with Flannel, Cilium and Istio ambient.

## Limits

- Every new connection is checked, also one that goes straight to an address such as `1.1.1.1` without DNS. It then shows up without a host name, and rules for host names do not allow it.
- Host names come from the DNS answers that a pod gets. KubeKnock does not read the traffic itself, so rules cannot name HTTP paths or methods.
- **Shared addresses and domain fronting.** Many sites can share one address, as on a CDN. If you allow `good.example.com`, a pod that has looked it up can also reach `evil.example.com` on the same address. It can even name the good site when it connects and ask for the other one inside the encrypted traffic, which is called domain fronting. For software that you don't trust, be careful with host names on shared CDNs.
- Pods on the network of the node, and privileged ones, cannot be protected. The UI marks them, and [a cluster policy](docs/admission.md) can refuse them.
- In a protected namespace, new connections are blocked while the agent of that node is down. Open ones go on. [This can be changed](docs/configuration.md#while-an-agent-is-down).
- Behind Istio ambient, an incoming connection waits for at most 10 seconds.

## Documentation

- [Operations](docs/operations.md): labels, protect a namespace, emergency switch, upgrade, uninstall
- [Configuration](docs/configuration.md): domain, single sign-on, database, more clusters
- [Admission policies](docs/admission.md): refuse pods that cannot be protected
- [Integration](docs/integration.md): API, webhooks, alerts, MCP and event logs
- [Contributing](CONTRIBUTING.md): build and test

## License

[Apache License 2.0](LICENSE)
