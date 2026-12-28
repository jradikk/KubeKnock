# KubeKnock: technical specification

Status: draft v3, 2026-12-26
Name: KubeKnock (see section 16).
An independent project with its own UI. It has no dependency on Skaldhall, but can integrate with it.

## 1. Purpose

KubeKnock is an interactive connection firewall for Kubernetes workloads. It checks every new inbound and outbound connection against a central rule database. In restrictive mode, connections with no matching rule are held until a person decides, and the decision can be saved as a rule.

### Goals

- Run the agent as a DaemonSet or a sidecar, with the same rule semantics in both.
- Decide known connections locally, from memory, with no server round trip.
- Offer two modes: `permissive` (log only) and `restrictive` (enforce).
- Manage many clusters from one server with its own UI. Any other platform can integrate through the public API.
- Emit standard OCSF events that any SIEM can ingest.
- Work across CNIs (Flannel, Cilium, Calico) and alongside Istio, including ambient mode.
- Run fully air-gapped.

### Non-goals for v1

- L7 inspection, TLS interception, or rules on URLs and HTTP methods.
- Replacing NetworkPolicy, which stays useful as a second layer.
- Enforcing on `hostNetwork` pods. They are reported as `unenforceable`.
- Windows nodes, and sandboxed runtimes with their own network stack such as gVisor.
- Stopping data sent to a destination that is already allowed.

## 2. Key decision: what holds the connection

**eBPF does not hold the connection.** An eBPF program can allow, deny, redirect or observe a connection, but it cannot sleep while waiting for a person. Holding needs a userspace component.

| Job | Mechanism | Modes |
|---|---|---|
| Intercept, hold, allow, deny | nftables + NFQUEUE inside the pod's network namespace | DaemonSet and sidecar |
| Remember a verdict for a flow | conntrack mark | DaemonSet and sidecar |
| Identify the process (PID, executable) | eBPF | DaemonSet only |

Why this mechanism:

- The hooks live in the pod's own network namespace, so one datapath serves both agent modes and does not depend on the CNI.
- The first packet (the TCP SYN) waits in the kernel queue. The application only sees a slow `connect()`.
- Only the first packet of a flow goes to userspace. Later packets match the conntrack mark in the kernel.
- It covers TCP and UDP, IPv4 and IPv6.

Trade-off: at SYN time only the IP address is known, not the hostname. Section 6.3 covers this.

Alternatives considered:

- **eBPF redirect to a userspace proxy:** gives access to the TLS server name, but puts a proxy in the data path, changes the peer address the app sees, and needs host privileges that a sidecar should not have.
- **Envoy or Istio `ext_authz`:** depends on the mesh and does not cover non-mesh workloads.

Checked on 2026-12-26: the current Talos amd64 kernel config has `NETFILTER_NETLINK_QUEUE`, `NFT_QUEUE`, `NETFILTER_NETLINK_GLUE_CT`, `NF_CONNTRACK_MARK`, `NFT_SOCKET` and BTF enabled. Milestone M0 tested the hold on k3s; see `docs/m0-report.md`.

## 3. Components

| Component | Runs as | Responsibility |
|---|---|---|
| `kubeknock-agent` | DaemonSet or native sidecar | Intercept, evaluate, enforce, hold, emit events |
| `kubeknock-cni` | Chained CNI plugin, installed by the DaemonSet | Block pod network setup until rules are in place |
| `kubeknock-controller` | Deployment, one per cluster | Pod/Service inventory, sidecar injection webhook, agent mode selection |
| `kubeknock-server` | Deployment, 2+ replicas, central | Rule store, API, approvals, certificate authority, stats |
| UI | Static assets embedded in the server binary | Rules, approvals, stats. On by default, can be turned off |
| PostgreSQL | External dependency | Persistent state |

All connections are opened by the agent or controller towards the server. The server never needs network access into a managed cluster.

```
 managed cluster                                    central
+----------------------------------------+        +----------------------+
| pod netns: nftables -> NFQUEUE         |        | kubeknock-server     |
|                 |                      |  mTLS  |  API, CA, approvals  |
| kubeknock-agent (node or sidecar) -----+------->|  PostgreSQL          |
|   rules in memory, OCSF to stdout      |        |  UI (optional)       |
| kubeknock-controller ------------------+------->|                      |
+----------------------------------------+        +----------^-----------+
                                                             | API + OIDC
                                              other platforms (optional)
```

## 4. Agent deployment modes

The user picks a mode per cluster and can override it per namespace. A pod is handled by exactly one agent. The controller reports which in the inventory. In a namespace of the sidecar mode, the node agent skips the pods that really have a sidecar. The mode is set in the values of the chart, because it decides what is installed: without any namespace of the DaemonSet mode, there is no DaemonSet. Pods change over when they are created again. Sidecars need a server. `kube-system` and KubeKnock's own namespace never get them.

| | DaemonSet | Sidecar |
|---|---|---|
| Placement | One per node, `hostNetwork` | Native sidecar (init container with `restartPolicy: Always`) |
| Privileges | `NET_ADMIN`, `SYS_ADMIN` (enter namespaces), `BPF`, `PERFMON`, `SYS_PTRACE`; reduce where possible | `NET_ADMIN` and `NET_RAW` in its own pod. `NET_RAW` is needed to reserve the `AF_XDP` queues (5.1) |
| Process attribution | Yes | No |
| Protects from pod start | Yes, through the CNI plugin | Yes for app containers and for init containers that come after it |
| Resistance to a compromised app | Stronger: the agent is outside the pod | Weaker: shares the network namespace |
| Needs node access | Yes | No |

The sidecar must be the first init container. The webhook enforces the order and reports init containers it cannot precede. It replaces a forged agent, and a second webhook refuses a pod whose agent was changed or whose containers mount the agent's volumes. While the webhook is not reachable, no pod starts in sidecar namespaces. The application waits up to 10 s for the first rules. `NET_ADMIN` and `NET_RAW` conflict with the baseline Pod Security Standard, so the docs must cover the required exceptions, including one for Kyverno. Serverless node platforms that forbid `NET_ADMIN` are unsupported.

### Startup race

In DaemonSet mode, the CNI plugin calls the node agent over a Unix socket during pod network setup. Setup completes once the ruleset is loaded. If the agent does not answer within 5 s, `cni.onAgentUnavailable` decides:

- `allow` (default): start the pod unprotected, raise an alert, and protect it once the agent returns.
- `block`: fail pod setup so the kubelet retries.

`kube-system` and the agent's own namespace never block.

Some CNIs rewrite their configuration on restart, so the installer watches it and restores its entry. Cilium reverts any change at once unless it is installed with `cni.exclusive=false`, which Istio ambient also requires. That setting is a prerequisite on Cilium.

CNI directories and the containerd socket differ between distributions; k3s and Talos do not all use the usual paths. The installer asks the container runtime for them, and Helm values can override them.

The agent also finds the network namespace of a pod through the container runtime: from the process of the pod's sandbox, checked against the pod's cgroup. When it is uninstalled, it removes its rules from every pod and its files from the node. It tells an uninstall from a restart by watching its own DaemonSet. A restart leaves the rules in place.

## 5. Datapath

### 5.1 Reference ruleset

Loaded into each protected pod's network namespace. This is the fail-closed form; the fail-open form adds `bypass` to the connection queues.

```nft
table inet kubeknock {
  chain output {
    type filter hook output priority -140; policy accept;
    ct mark and 0x30000000 == 0x10000000 accept
    ct mark and 0x30000000 == 0x20000000 ct state related accept
    ct mark and 0x30000000 == 0x20000000 meta l4proto tcp reject with tcp reset
    ct mark and 0x30000000 == 0x20000000 reject with icmpx admin-prohibited
    ct state new meta l4proto { tcp, udp } queue num 100-103
    meta l4proto { tcp, udp } ct state invalid drop
    meta l4proto != { tcp, udp, icmp, icmpv6 } drop
  }
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established udp sport 53 queue num 110 bypass
    ct mark and 0x30000000 == 0x10000000 accept
    ct mark and 0x30000000 == 0x20000000 ct state related accept
    ct mark and 0x30000000 == 0x20000000 meta l4proto tcp reject with tcp reset
    ct mark and 0x30000000 == 0x20000000 reject with icmpx admin-prohibited
    ct state new meta l4proto { tcp, udp } queue num 104-107
    meta l4proto { tcp, udp } ct state invalid drop
    meta l4proto != { tcp, udp, icmp, icmpv6 } drop
  }
}
table netdev kubeknock {
  chain egress {
    type filter hook egress device "eth0" priority 0; policy accept;
    ether type arp accept
    meta rtclassid >= 0 accept
    drop
  }
}
```

Requirements:

- Output priority sits after conntrack (-200) and before destination NAT (-100), so the agent sees the original destination and runs before Istio's redirect.
- The mark uses two high bits and must never touch the low bits that Istio ambient uses. The mask is configurable.
- The agent sets the **conntrack** mark directly through the NFQUEUE conntrack attributes, always with a mask, so that bits set by a mesh survive. It must not pass verdicts through the **packet** mark: a container with `NET_RAW`, a common default capability, can set packet marks on its own sockets and forge an "allow".
- A connection denied by a rule gets a reset, so applications fail fast. UDP gets an ICMP error. A connection that is only waiting for approval is never reset.
- The reset or ICMP error for a denied connection inherits that connection's mark. The `ct state related` rule lets it through; without it the kernel drops its own reset and the application times out.
- `NET_RAW` also allows `AF_PACKET` and `AF_XDP` sockets, which send below the output hook. The `netdev` chain drops frames that have no route, which are those from `AF_PACKET`. No hook sees `AF_XDP`, so the agent binds an `AF_XDP` socket to every queue of the pod's interface, and the kernel then refuses any other.
- In restrictive mode, protocols other than TCP, UDP and ICMP are dropped, because rules cannot describe them. TCP and UDP packets that conntrack calls `invalid` are dropped too: they belong to no connection, so no verdict covers them. In permissive mode neither these rules nor the `netdev` chain are loaded.
- Connections already established when the agent attaches are left alone and logged once as `preexisting`.
- The DNS queue takes only replies to queries that were already checked. Without `ct state established`, anyone could skip the ingress check by sending from port 53.
- DNS over TCP must also be parsed, or treated as unresolved.

### 5.2 Decision flow

1. A new connection reaches the queue.
2. Apply built-in exemptions (5.3).
3. Resolve the peer: IP to workload, Service or hostname.
4. Evaluate rules from memory (section 6).
5. In `permissive` mode, always accept, and log the verdict that `restrictive` would have given.
6. In `restrictive` mode, accept or deny on a match. With no match, apply `onUnmatched`: `hold` (default) or `deny`.

If the peer IP is inside the cluster but not in the inventory yet, wait up to 500 ms for an update before treating it as unknown.

### 5.3 Built-in exemptions

Exempt traffic is visible in the UI as built-in rules. Each can be switched off for a cluster, a namespace or a workload, except the first. The same traffic then needs a rule, which can be as narrow as wanted.

- KubeKnock's own server, controller and agents.
- Loopback traffic where both addresses belong to the pod.
- Kubelet health probes, matched by node address **and** declared probe port, never by node address alone. "Node address" means any address of the node itself: probes come from the CNI bridge with Flannel, from the router address with Cilium, and from `169.254.7.127` with Istio ambient, not from the node IP.
- DNS to the configured cluster resolvers only, or to a pod behind a resolver's Service address, which is what the agent sees when the CNI translates Service addresses at `connect()`.

By default `kube-system` and the KubeKnock namespace are not enforced.

### 5.4 Istio ambient

The ztunnel proxy uses sockets inside the pod's network namespace, so the agent sees both the app's connection and ztunnel's.

- **Outbound:** evaluate the app's original connection. Skip the follow-up connection that ztunnel makes.
- **Inbound:** evaluate the connection that ztunnel delivers to the app port. It carries the original client address but a new source port, and it passes the pod's output hook before the input hook. Skip it on output and evaluate it on input. Skip the tunnel itself on port 15008, but only if ztunnel owns the listening socket.
- **Do not trust Istio's packet mark alone** to recognise ztunnel, because an app with `NET_RAW` can set it. Confirm the socket's owner by cgroup, or require that protected pods drop `NET_RAW` and `NET_ADMIN`.

M0 confirmed these points; see `docs/m0-report.md`. Sidecar-mode Istio needs the same treatment for Envoy.

A sidecar cannot see the control groups of other pods. It recognises ztunnel once, before the application starts, as the one process that listens on ports 15001, 15006 and 15008. Two limits follow: after a restart of ztunnel, an application that opens all three ports first is taken for the proxy, and a pod that joins the mesh while it runs has to be created again.

### 5.5 Process attribution

An eBPF program on TCP connect and UDP send maps each flow to PID, executable path and container. It is best effort. If a rule requires a process and attribution is missing, the rule does not match.

## 6. Rules

### 6.1 Model

A rule contains:

- **Scope:** cluster, namespace, and workload (kind and name) or ServiceAccount, or a label selector.
- **Direction:** `egress` or `ingress`.
- **Peer:** workload, Service (its address, or a pod behind it on a target port), namespace, hostname (`api.github.com`, `*.github.com`), CIDR, or `any`.
- **Ports and protocol.**
- **Process path:** optional, egress only, DaemonSet only.
- **Action:** `allow` or `deny`.
- **Expiry:** optional.
- **Metadata:** author, reason, source (`ui`, `api`, `import`, `approval`), and timestamps.

Pod IPs are never stored in rules. Bare pods use their name; other pods use the top-level owner.

### 6.2 Evaluation

`deny` beats `allow`, and `allow` beats the mode's default. There are no priorities, so order never matters. Mode resolves from the most specific setting: workload, then namespace, then cluster. The rules sent to an agent always hold every mode setting of its cluster, so that a missing setting never looks like a permissive one.

A connection between two protected pods is checked twice: as egress at the source and ingress at the destination. Both must pass. The approval screen offers to create both rules together so that one connection does not cause two prompts.

### 6.3 Hostnames

The agent reads DNS answers before the application receives them, and keeps a per-pod map of IP to names for the answer's TTL plus a grace period (default 60 s).

- Only answers from the configured cluster resolvers are trusted. Otherwise a workload could forge names with its own DNS server.
- If one IP maps to several names, a hostname `allow` rule matches when any of the names match. The event lists all of them.
- If no name is known, the connection is shown by IP, and hostname rules do not match.
- Names seen on the network are never used as patterns. A name that is not a plain host name (letters, digits, `-` and `_`) is shown, but requests and suggested rules then name the address.

Known limits, to be stated in the docs:

- Domains that share a CDN IP cannot be told apart.
- Applications using DNS over HTTPS appear by IP only.

Planned for v1.1: check the TLS server name in the first data packet for port 443. It is optional and does not help when Encrypted Client Hello is in use.

### 6.4 Rule file format

Used for import, export and GitOps. The server's database remains the source of truth.

```yaml
apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata:
  name: billing-to-stripe
spec:
  scope:
    cluster: prod-eu-1
    namespace: billing
    workload:
      kind: Deployment
      name: billing-api
  direction: egress
  peer:
    hostname: api.stripe.com
  ports:
    - protocol: TCP
      port: 443
  action: allow
  expiresAt: null
  reason: Payment processing
```

Modes use a second kind. Without `workload` it applies to the namespace, and without `namespace` to the cluster.

```yaml
apiVersion: kubeknock.io/v1alpha1
kind: ModeSetting
metadata:
  name: billing
spec:
  cluster: prod-eu-1
  namespace: billing
  mode: restrictive
```

Switched-off exemptions (section 5.3) use a third kind, with the same places as modes. `exemption` is `loopback`, `health-probe` or `cluster-dns`.

```yaml
apiVersion: kubeknock.io/v1alpha1
kind: ExemptionSetting
metadata:
  name: billing-dns
spec:
  cluster: prod-eu-1
  namespace: billing
  exemption: cluster-dns
  enabled: false
```

## 7. Holding and approvals

Holding applies only in restrictive mode. Two things have separate lifetimes:

- **The approval request** waits until someone reviews it. It never expires and is never denied automatically.
- **Each held connection** waits for that decision, or until the application gives up. Applications are expected to time out and reconnect.

### Flow

1. The agent queues the packet and opens an approval request on its server stream.
2. The server stores the request and merges duplicates by workload, direction, peer, port and protocol, across all replicas and retries.
3. While the request is pending, every new matching connection is also held and counted on the same request.
4. An approver sees one item with workload, peer, hostname, process, attempt count, first-seen and last-seen time.
5. The approver chooses:
   - **Always allow**
   - **Allow for a period** (default 1 hour, counted from the decision)
   - **Always deny**
   - **Deny for a period** (default 1 hour)
6. The server saves the rule and pushes it to affected agents immediately. It does not wait for the sync interval.
7. The agent releases or rejects every held connection that matches. If none is waiting at that moment, the application's next attempt succeeds or fails by the new rule.

Any new rule that covers a pending request also resolves it, however the rule was created. When a temporary rule expires, the next attempt opens a new request.

### Held connections

- The agent never resets a held connection because of a timer.
- **Istio ambient, inbound only:** ztunnel opens the connection to the application itself and gives up after a fixed 10 s, then resets the client. An inbound hold there lasts at most 10 s per attempt. The approval request stays open, and the next attempt succeeds or fails by the decision. The docs must state this limit.
- It frees the slot when the application's socket is gone, or after `hold.packetMaxAge` (default 180 s for TCP, 30 s for UDP). The packet is dropped silently, and the approval request stays open.
- For UDP, keep only the most recent packet per flow.
- At the per-pod or per-node limit, further packets are dropped silently and still counted. To the application this looks the same as waiting.
- Holding must never block other flows. The queue reader hands off undecided packets and keeps reading.
- Repeated attempts of a held flow must not create new requests.
- If the agent restarts, held packets are lost. Retries are held again under the same request.

| Limit | Default |
|---|---|
| Held flows per pod | 256 |
| Held flows per node | 4096 |
| Separate pending requests per workload | 500 |

Above 500, new destinations are grouped into one "more destinations" item with a count and a sample. This keeps a port scan from flooding the queue.

### Request lifecycle

- Requests are stored in PostgreSQL and survive restarts of any component.
- If the workload is deleted, the request stays, marked `workload gone`, until reviewed or dismissed.
- Dismissing closes a request without a rule. The next attempt opens it again.
- Notifications are sent for a new request, with optional reminders. Repeated attempts do not notify again. Muting stops notifications, never the request.

### Effect on workloads

A workload whose required dependency is not approved may fail its readiness probe or restart in a loop until someone decides. This is expected. The UI marks it `waiting for approval`, and the docs recommend running in permissive mode first.

There is no "allow once" button, because applications retry and open several connections. "Allow for a period" does what people expect.

## 8. Rule sync

- The agent keeps a compiled, immutable rule set in memory and swaps it atomically.
- It polls every `sync.interval` (default 10 s) with its current revision. The server answers "not modified", a delta, or a full snapshot.
- The same stream carries urgent pushes: approvals, revoked rules and mode changes.
- An agent receives only the rules and inventory its own pods need. A DaemonSet agent reads pods and Services from its own cluster's API, so that it can enforce without the server.
- The revision is a hash of what the agent should have, so any replica of the server can answer any agent.
- The DaemonSet agent also stores the last snapshot on disk (mode 0600) so it can enforce after a restart without the server. A sidecar keeps it in a volume in memory that no other container of the pod may mount. It survives a restart of the container, but not the pod.
- Revoking a rule affects new connections. A `terminateExisting` option also resets existing matching flows.

### Failure behaviour

| Failure | Permissive | Restrictive |
|---|---|---|
| Server unreachable | Keep logging | Keep enforcing cached rules. Hold unmatched, and send the requests once the server is back |
| Agent starts with no rules and no server | Allow and log | Hold everything except exemptions. With `onUnmatched: deny`, deny it |
| Agent process down | Traffic flows (fail-open) | New connections blocked (fail-closed), established ones continue |
| Queue full | Traffic flows | Dropped silently, as if held |

`failurePolicy: open` lets traffic flow in the last two cases of the restrictive column. `namespaceFailurePolicy` sets it per namespace. Both are settings of the agent, because they matter when nothing else can be reached. A break-glass command, `kubeknock-agent detach --all`, removes all rules on a node without the server, and is logged. The node stays detached, also after a restart of the agent, until `kubeknock-agent attach`.

## 9. Identity and secure transport

All agent, controller and server traffic uses mutual TLS 1.3 over gRPC. The enrolment model follows Istio's approach but does not depend on Istio.

1. The server runs a CA. The root key comes from Vault, cert-manager or a Kubernetes Secret. An intermediate signs workload certificates.
2. The agent generates its private key in memory. The key never leaves the process.
3. It sends a signing request and a projected ServiceAccount token with audience `kubeknock-server`.
4. The server validates the token offline, using the issuer and public keys registered for that cluster. No network access to the cluster is needed.
5. The server returns a certificate valid for 24 hours, renewed at half its lifetime.

Certificate identities:

- `spiffe://<trust-domain>/cluster/<cluster>/node/<node>/agent`
- `spiffe://<trust-domain>/cluster/<cluster>/ns/<namespace>/pod/<pod-uid>/sidecar`
- `spiffe://<trust-domain>/cluster/<cluster>/controller`

Authorisation:

- A node agent can fetch rules and report events only for pods on its node, checked against the inventory.
- A sidecar can do so only for its own pod. Its token is mounted only in the sidecar container.
- The first connection verifies the server with a CA bundle shipped in the Helm chart. Trust on first use is not allowed.
- Root rotation must work with two active roots at once.

Registering a cluster is an explicit admin action with a name, issuer and public keys. Key rotation on the cluster side needs a documented update path.

## 10. Server

- **Language:** Go, one binary.
- **API:** defined in protobuf. gRPC for agents; HTTP/JSON for the UI and integrations, with a generated OpenAPI document.
- **Storage:** PostgreSQL. Tables for clusters, inventory, rules, rule revisions, pending requests, decisions, mode settings, hourly stats and audit log.
- **Rule history:** every change creates an immutable revision with author, before, after and reason. Rollback creates a new revision.
- **High availability:** replicas are stateless. A decision made on one replica reaches agents on another through PostgreSQL `LISTEN/NOTIFY`, with polling as a fallback.
- **Statistics:** connections per hour, workload, peer, port and result, kept for 30 days. At most 1,000 peers per workload and hour are counted one by one.
- **Notifications:** webhooks for new and resolved requests, signed as the Standard Webhooks specification describes and repeated for up to three days. They are for programs, and are set in the chart.
- **Alerts:** for people, set up in the UI. See section 10a.
- **MCP:** AI applications can act for a person. See section 10b.

### Access control

OIDC login (tested with Authentik). Roles can be limited to clusters and namespaces.

| Role | Can do |
|---|---|
| Viewer | See rules, connections and stats |
| Approver | Decide pending requests |
| Editor | Approver, plus create, edit and delete rules |
| Admin | Editor, plus modes, clusters, access and exemptions |

Access is denied by default: a person without a grant sees nothing. Grants belong to a user or a group of the identity provider. The browser keeps the ID token in a cookie that scripts cannot read, so a login lasts as long as that token.

Every change and decision is audited with the person's identity. Local accounts are off by default, except for a bootstrap admin with a token, which can be switched off.

### UI and integrations

The project ships its own complete UI. It must use only the public API, so an integration can do everything the UI can. `ui.enabled: false` turns the UI off for headless use; the API stays the same.

Any platform can integrate through four stable interfaces, available from the first release:

- The public API with its OpenAPI document.
- OIDC. Integrations call the API with the **user's own** token, so the audit log records the real person. There is no shared super-user token.
- OCSF events.
- Signed webhooks for new and resolved requests.

Skaldhall is one such platform and will build its own screens later. No code, config, image or chart in this project may depend on it.

UI screens for v1:

1. **Approvals:** live queue with the four decisions, bulk actions, sorting by age, and filters.
2. **Connections:** filterable list, with "create rule from this".
3. **Rules:** list, editor, history, rollback, import and export.
4. **Workloads:** mode, agent type, coverage, `waiting for approval`, and `unenforceable` reasons.
5. **Overview:** allowed, denied, held, top talkers, agent health.
6. **Rule suggestions:** draft rules built from permissive-mode traffic, reviewed before saving.
7. **Settings:** clusters, access, alerts, built-in rules, connected applications and the audit log.

The look follows the design of December 2026. Decisions 72 to 74 list where the UI differs from it.

Before switching a namespace to restrictive, the UI shows what would have been blocked in the last 7 days, judged by the rules of now.

## 10a. Alerts

A global administrator chooses which alerts are sent, and where. An alert only tells people something. It never decides, ends or delays a request.

| Alert | Sent when |
|---|---|
| A request waits | it is older than a limit |
| An agent is silent | it has not reported for longer than a limit |
| Denied connections jump | one workload has at least a set number of them in one hour |
| Restrictive mode is switched off | at once, with the name of the person |
| A rule ends soon | it ends within a limit |

There are two kinds of destination:

- **Webhook:** a POST with JSON, signed as the Standard Webhooks specification describes if a key is set.
- **Matrix:** a message in a room, sent with the access token of an account.

The same alert about the same thing comes again only after a time that can be set, and only if it happened again. Messages that do not arrive are repeated for up to three days. Keys and tokens are encrypted in the database and never shown. They are asked for again when the address changes.

## 10b. MCP

The server is an MCP server at `/mcp`, if `mcp.enabled` is set. It is off by default. People connect an application with OAuth 2.1: they log in at KubeKnock as usual, see what the application asks for, and choose how much of it they allow.

| The person allows | The application gets at most |
|---|---|
| Look | Viewer |
| Look and decide | Approver |
| Look, decide and change rules | Editor |

- An application never has more rights than its person has at that moment, and never those of an administrator. It cannot change modes, clusters, access, alerts or exemptions.
- Its tools go through the same checks and the same audit log as the API. The log names the person and the application.
- Its tokens work only at `/mcp`, not at the API. Access tokens last for one hour, and a connection for 7 days by default. A person can disconnect an application at any time, which works at once.
- PKCE is required, and answers go only to HTTPS or to the person's own machine.

## 11. Logging

Agents write one JSON object per line to stdout, so any log collector can pick it up and logs continue if the server is down. OTLP export is optional. The server writes only its own audit events, so nothing is logged twice.

Connection events use **OCSF Network Activity** (`class_uid` 4001) with the `security_control` profile. Pin a released OCSF version and validate against it in CI.

| Case | `activity_id` | `action_id` | `disposition_id` |
|---|---|---|---|
| Allowed | 1 Open | 1 Allowed | 1 Allowed |
| Denied | 5 Refuse | 2 Denied | 2 Blocked |
| Held | 99 Other (`Held`) | 99 Other (`Held`) | 14 Delayed |
| Permissive, would be denied or held | 1 Open | 3 Observed | 17 Logged |

If the pinned release lacks `action_id` 3, use 1 Allowed for the last row.

Every event also carries:

- `src_endpoint` and `dst_endpoint` with IP, port, hostname and workload identity.
- `connection_info` with direction, protocol and a flow ID.
- `firewall_rule` with the rule ID and name, if one matched.
- `actor.process` from the OCSF `host` profile, if the process is known.
- `metadata.labels` for `mode`, `would_be_verdict`, `agent_mode` and `cluster`.

**Never emit `unmapped`.** Free-form fields can exhaust OpenSearch mapping limits. The full field list is fixed, documented and tested.

Volume control, set by `logging.level`:

- `all`: every connection.
- `aggregated` (default): the first occurrence, then one summary per interval (default 60 s) for repeated allowed flows.
- `denied`: only denied, held and would-be-denied.

Denied and held events are always logged, with a per-flow rate limit and a count of suppressed events. Rule changes and decisions are emitted as OCSF API Activity (`class_uid` 6003).

Agents, controller and server expose Prometheus metrics: decisions by verdict, decision latency, queue depth and drops, held flows, rule revision and age, stream state, certificate expiry. Workload names must not be metric labels.

## 12. Agent configuration

```yaml
apiVersion: kubeknock.io/v1alpha1
kind: AgentConfig
cluster:
  name: prod-eu-1
  resolvers:
    - 10.96.0.10
server:
  address: kubeknock.example.com:8443
  caFile: /etc/kubeknock/ca/ca.crt
  tokenFile: /var/run/secrets/kubeknock/token
agent:
  mode: daemonset
  stateDir: /var/lib/kubeknock
defaults:
  mode: permissive
  onUnmatched: hold
  failurePolicy: closed
  namespaceFailurePolicy: {}   # for example {ingress: open}
hold:
  packetMaxAge:
    tcp: 180s
    udp: 30s
  maxPerPod: 256
  maxPerNode: 4096
sync:
  interval: 10s
cni:
  onAgentUnavailable: allow
datapath:
  conntrackMarkMask: "0x30000000"
  processAttribution: true
logging:
  level: aggregated
  aggregationInterval: 60s
  otlp:                   # OTLP over HTTP, for example http://collector:4318
    enabled: false
    endpoint: ""
    ca: ""                # root certificate (PEM), required with https
metrics:
  address: ":9464"
```

`failurePolicy` applies only in restrictive mode. Namespace and workload modes are set on the server, not here.

## 13. Threat model

| Threat | Response |
|---|---|
| App forges an "allow" with a packet mark | Verdicts live only in the conntrack mark |
| Pod with `NET_ADMIN` removes the rules | Node agent watches for changes, restores them and alerts. In sidecar mode, report the pod as `unenforceable` |
| Privileged or `hostNetwork` pod | Reported as `unenforceable`. Recommend blocking through admission policy |
| Stolen agent certificate | Limited to one node or pod, expires within 24 h, can be revoked by the server |
| Compromised server | Can change rules everywhere. Protect with OIDC, audit export and optional two-person approval (later) |
| Forged DNS answers | Only configured resolvers are trusted |
| Pod IP reused by another pod | Removals are pushed at once. Peer identity is re-resolved for each new connection |
| Application connected through MCP that is tricked, for example by a host name that it reads | It has only what its person allowed, never administration. Every change is audited with its name. People who let it decide or change rules accept that risk |
| Stolen database | Tokens are stored only as hashes. Keys of alert destinations are encrypted with a key that is not in the database |
| Approval flooding | Merging, grouping above 500 requests per workload, per-pod limits, and muted notifications |
| Data tunnelled through allowed DNS | Not prevented. Documented |

## 14. Performance targets

These are targets to test, not measured results.

| Measure | Target |
|---|---|
| Added latency for a new connection with a cached rule | p99 under 1 ms |
| Added latency for established packets | Not measurable against baseline noise |
| New connections per second per node | 10,000 without drops |
| Node agent memory, 100 pods and 5,000 rules | Under 150 MB |
| Sidecar memory | Under 30 MB |
| Approval click to packet release | p95 under 500 ms |

## 15. Milestones

Real k3s, installed directly on a Linux machine, is the reference test platform. k3d covers tests that need several nodes or clusters. Each milestone ends with the full end-to-end suite passing on k3s with Flannel, with Istio ambient and with Cilium, and a short report. Work then continues with the next milestone. If an M0 check fails, stop and review section 2.

**M0. Feasibility spikes**
1. Hold a TCP SYN for 20 s and for 100 s in a pod, then release it. Prove the app connects, and that other flows continue meanwhile. Also let the app give up first, and prove that its retry is held and then released on approval.
2. Set the conntrack mark from the NFQUEUE verdict. Prove later packets skip userspace.
3. Prove that a pod with `NET_RAW` cannot forge a verdict.
4. Repeat 1 and 2, in both directions, on k3s with Flannel, with Istio ambient and with Cilium. Talos gets a separate script for a manual check, which does not block progress.
5. Chain the CNI plugin next to Flannel and `istio-cni`. Prove a pod's first packet is caught.
6. Measure latency and throughput.

**M1. Standalone agent.** DaemonSet, permissive and restrictive (`deny` only), rules from a local file, DNS names, OCSF output.

**M2. Server and identity.** PostgreSQL, API, CA, enrolment, sync, controller and inventory, multi-cluster.

**M3. Hold and approve.** Pending requests, push, merging, CLI approvals.

**M4. UI.** All seven screens, OIDC and roles, with browser tests against a deployed server. This is the first release usable without the CLI. The new design, alerts and MCP were added on 2026-12-28.

**M5. Sidecar mode.** Injection webhook, native sidecar, same end-to-end tests as the DaemonSet.

**M6. Production readiness.** Integration guide with a sample client, high availability, process attribution, tamper detection, upgrade and air-gapped install tests, docs.

### Acceptance tests that must exist

- Restarting the agent does not drop established connections.
- With the server down, cached rules are still enforced.
- An approval releases a connection that is still waiting, without an application retry.
- A request left for 7 days (simulated clock) is still pending, and new attempts are still held under it.
- An app that timed out connects on its next attempt after approval.
- No held connection receives a reset from KubeKnock before a decision. (On Istio ambient, ztunnel itself resets inbound connections after 10 s; see section 7.)
- Pending requests survive restarts of the server and the agent.
- In permissive mode nothing is ever held.
- The full test suite passes with no Skaldhall component installed.
- One hundred replicas calling a new host create one approval request.
- Health probes keep working in restrictive mode with no user rules.
- A sidecar cannot read another pod's rules.
- Uninstalling leaves no nftables rules, CNI config or BPF programs behind.
- Every emitted event validates against the pinned OCSF schema.
- An alert arrives signed at a webhook and in a Matrix room, and the request it is about goes on waiting.
- An application connected through MCP can release a waiting connection if its person allowed that, cannot do more, and gets nothing after it is disconnected.

## 16. Name and licensing

- "KubeKnock" is the chosen name. Get a trademark check before public release.
- The product does not do port knocking. Say so in the README, because the name may suggest it.
- The API group `kubeknock.io` is a placeholder. Register the domain, or change the group, before the first release.
- The name must come from one build variable and one Helm value, so that renaming is cheap. The API group is defined in one place.
- Do not copy or port OpenSnitch code. It is GPL-3.0.
- Proposed licence: Apache-2.0, with BPF programs dual-licensed as GPL-2.0 so that they can use GPL-only kernel helpers.

## 17. Decisions

Confirmed on 2026-12-26:

1. In restrictive mode, new connections are blocked if the agent is down.
2. The server database is the source of truth for rules, with YAML import and export.
3. The project is independent and has its own UI. Skaldhall integration comes later, through the public API.
4. Approval requests wait until reviewed. New connections are held until then, and applications handle reconnection.

Still assumed:

| # | Assumption | If wrong |
|---|---|---|
| 1 | New clusters start in permissive mode | Change `defaults.mode` |
| 2 | One central server manages many clusters | Simplify enrolment for a single cluster |
| 3 | Go for all backend code, TypeScript and React for the UI | Decide before M1 |