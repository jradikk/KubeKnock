# Decisions

Choices made while building KubeKnock that the specification left open, and small corrections to it. Newest last.

## M0

**1. Own NFQUEUE client.** `florianl/go-nfqueue` v2.1.0 can set the conntrack mark in a verdict but not a mask, so it erases Istio's bits (`0x111`). `internal/nfq` is a small replacement that sends `CTA_MARK_MASK`. The alternative was to fork the library.

**2. Spec 5.1 corrected: denied connections were not reset.** The kernel's reset carries the denied connection's mark, went back through our own chain and was dropped, so applications timed out. A `ct state related` rule lets it through.

**3. Spec 5.1 extended: raw sockets below the output hook.** With default container capabilities, a pod could send to a denied port through `AF_PACKET` and `AF_XDP`. A `netdev` egress chain stops the first. Reserving the interface's `AF_XDP` queues stops the second. The datapath in section 2 does not change.

**4. Spec 5.1 extended: other protocols.** The ruleset accepted everything that is not TCP or UDP, such as SCTP, UDP-Lite and raw IP. Rules cannot describe these, so restrictive mode drops them. ICMP stays open.

**5. Spec 5.3 corrected: where probes come from.** No tested profile sends probes from the node IP. The exemption uses all of the node's own addresses, plus Istio's fixed probe address in ambient mode. The declared probe port is still required.

**6. Spec 5.3 and 6.1 clarified: Service addresses on Cilium.** Cilium translates a Service address before the packet exists, so the agent sees the backend pod. A Service peer and the resolver exemption therefore also match the pods behind that Service.

**7. Prerequisite on Cilium:** `cni.exclusive=false`. Without it Cilium removes our CNI entry within 50 ms, and pods start unprotected until the agent attaches.

**8. ztunnel is recognised by the cgroup of its sockets**, read through `sock_diag`. A mark alone is never trusted.

**9. The sidecar gets `NET_RAW` as well as `NET_ADMIN`**, to reserve the `AF_XDP` queues. Approved by the owner on 2026-12-26. M5 must prove that it is enough.

**10. Inbound holds keep one packet per flow.** A remote client's retransmits each arrive as a new packet. The agent keeps the newest and drops the older ones.

**11. The Go module is called `kubeknock`**, without a domain, because the final domain is not settled (spec section 16).

**12. Test clusters are dual-stack**, using a test-only IPv6 address on the VM's interface that is removed with the cluster.

**13. Inbound holds in Istio ambient last at most 10 s.** Accepted by the owner on 2026-12-26. ztunnel gives up after a hard-coded 10 s and resets the client. The acceptance test "no reset before a decision" covers resets sent by KubeKnock. On ambient the M3 end-to-end test must still prove that the agent sent none, that the request stays open, and that a retry works after approval.

**14. Building while a cluster is under test.** The owner allowed this on 2026-12-26, on the condition that testing is completed and gaps are fixed. Builds run at low priority on one core. Performance numbers from gate rounds that overlapped with builds are not used; they are measured again on an idle VM.

**15. OCSF 1.10.0 is pinned.** It has `action_id` 3, so the fallback in section 11 is not needed. An endpoint has one `hostname`, so the complete list of names goes into `observables`. A workload is written as `namespace/Kind/name` in the endpoint's `name`.

**16. Only the name that the application asked for is mapped to an address**, not the CNAME targets behind it. Records that do not follow from the question are ignored.

**17. `ct state invalid` TCP and UDP packets are dropped in restrictive mode.** They are neither new nor part of a checked flow, so the original ruleset let them pass. Only a raw socket sends them. A bypass test covers this.

**18. Modes in rule files use a second kind, `ModeSetting`.** Section 6.4 has a format for rules only, but M1 needs modes before there is a server.

**19. M1 accepts only `onUnmatched: deny`.** Holding needs the server and comes with M3. The agent refuses to start with `hold` instead of treating it as something else.

**20. DNS over TCP is not read.** Names learned that way are unknown, so hostname rules do not match, which is the safe side.

**21. The network namespace of a pod comes from its sandbox process**, which containerd reports. Any other process of the pod could have moved to a namespace of its own.

**22. An agent restart is told apart from an uninstall by watching its own DaemonSet.** On a restart the rules stay. After the DaemonSet is deleted, the agent removes all rules, the CNI entry and its files.

**23. A pod that cannot be looked up counts as unprotected.** During pod setup the agent does not guess the rules from the name alone. `cni.onAgentUnavailable` then decides, and an alert follows.

**24. `detach --all` lasts until `attach`.** A running agent repairs removed rules, so without a marker on the node it would undo the break-glass command within 15 s.

**25. The node agent reads pods and Services from its own cluster's API, not from the server.** Otherwise it could not identify new pods while the server is down, although section 8 requires enforcement to continue. Sidecars, which have no such access, will get their inventory from the server.

**26. Agents receive all mode settings of their cluster**, and rules only for their own pods. A new pod is then never permissive just because the server has not heard of it yet. Mode settings hold no connection data.

**27. The server keeps no session state.** An agent's revision is a hash over its rules, modes and pods, so any replica can continue where another one stopped.

**28. Images of the test clusters are cached on disk** after the first download. An internet outage on 2026-12-26 broke a gate run that had passed three rounds.

**29. `failurePolicy` per namespace is a setting of the agent**, in `defaults.namespaceFailurePolicy`. The spec did not say where it belongs. On the server it could not be changed while the server is down.

**30. A request is identified by the most stable name of its peer:** a Service, then a workload, then the first host name in alphabetical order, then the address. Agent and server use the same function. The rule made from a request names the same peer, so it always covers the connection that caused it.

**31. A held flow keeps only its newest packet, for TCP as for UDP.** A retransmitted SYN replaces the one before. A flow therefore uses one place and counts as one attempt.

**32. Attempts may be counted twice, but are never lost.** If the connection breaks before the server confirms a report, the agent sends it again.

**33. "Both sides" works for Services with one port per protocol.** With several ports it is not known which port of the pods belongs to which, so the server refuses instead of guessing. The other side then gets its own request.

**34. The first administrator logs in with a token from a Secret.** Roles and OIDC come with M4.

**35. The browser keeps the ID token itself, in a cookie that scripts cannot read.** Replicas then need no shared sessions. A login lasts as long as the provider's ID token. Changes made with the cookie need the header `X-Requested-With`, which other sites cannot set.

**36. The API accepts ID tokens of the identity provider as bearer tokens**, for the UI's own client and for the clients in `oidc.audiences`. Integrations therefore act with the rights of their user.

**37. Access is denied by default.** A user who can log in but has no grant sees nothing. Grants are for a user or a group, and for everything, one cluster or one namespace.

**38. The bootstrap administrator can be switched off** with `bootstrapAdmin.enabled=false`. Nobody from the identity provider can use its name.

**39. Statistics are counts per hour, workload, peer, port and result**, kept for 30 days. Agents report every 15 s on the connection that they already have. Single connections are only in the OCSF events.

**40. "What would have been blocked" is asked with the rules of now**, not with those of the time of the connection. The answer then shrinks as rules are added, which is what somebody who prepares restrictive mode needs.

**41. At most 1,000 separate peers per workload and hour are counted.** Further ones share one row, so clients from the internet cannot fill the database.

**42. "Narrowing" a built-in exemption means switching it off in a place** (cluster, namespace or workload). The same traffic then needs a rule, and that rule can be as narrow as wanted. This keeps one rule language. KubeKnock's own connections cannot be switched off. This is a setting of the server, next to modes, and has its own kind `ExemptionSetting` in rule files.

**43. Webhooks follow the Standard Webhooks specification** (`webhook-id`, `webhook-timestamp`, `webhook-signature`), so receivers can use existing libraries. Events are stored in the same transaction as the change and repeated for three days. A receiver can get one twice, with the same ID.

**44. Names that come from the network are never used as patterns.** A workload can look up the literal name `*.com`. A request now names the peer by its address if no name is a plain host name. Rules accept only letters, digits, `-` and `_` in host names.

**45. The UI has a seventh screen, Settings**, for clusters, access, built-in rules and the audit log. The spec lists six screens but also wants M4 to be usable without the command line, which needs these.

**46. The approval queue is live by asking every 2 s.** This works through every proxy and needs no second protocol. The release of a held connection does not depend on it.

**47. The bootstrap administrator can log in to the UI with the token**, which is then kept in the same protected cookie, for 8 hours at most.

**48. The agent mode is a setting of the managed cluster's chart**, `agentMode.default` with exceptions per namespace in `agentMode.namespaces`. It decides what is installed, so it cannot come from the server. If nothing uses the DaemonSet, the chart does not install it, and nothing privileged runs on the nodes. A pod changes over when it is created again.

**49. Sidecars need a server.** A sidecar must not read all pods from the Kubernetes API, because the application could use the same rights. The server sends it its own pod, the peers that its rules name, and the Services of its DNS resolvers. For attempts that a sidecar reports, the server looks up the peer itself.

**50. `kube-system` and KubeKnock's own namespace never get sidecars.** The webhook would otherwise stop the cluster and itself from starting. With `agentMode.default: sidecar`, pods there are shown as not protected.

**51. If the injector is not reachable, no pod starts in sidecar namespaces** (`failurePolicy: Fail`). Otherwise a pod could start without protection. Other namespaces are not affected.

**52. The injector always writes its own container.** A pod that already brings one with that name gets it replaced. A second webhook, which runs last, refuses pods whose agent was changed or whose containers mount the agent's volumes. In a running pod, the image of the agent cannot be changed.

**53. A sidecar knows its own connections by their local port**, which it reserves before it connects. User, mark and destination prove nothing in a network namespace that the application shares.

**54. In an ambient mesh, a sidecar recognises ztunnel by its ports, once, before the application starts.** The annotation of the pod is not used, because the author of the pod can write it. Two limits follow. After a restart of ztunnel, an application that opens these three ports first is taken for the proxy. And a pod that joins the mesh while it runs has to be created again.

**55. An application waits at most 10 s for the first rules from the server**, then starts with the default mode of the cluster, as under the DaemonSet. If the packet rules cannot be loaded at all, it does not start.

**56. Containers with `NET_ADMIN`, `SYS_ADMIN` or `privileged` in a pod with a sidecar are reported, not refused.** They can remove the rules. Debug containers count too. Refusing them is the job of an admission policy.

**57. A sidecar keeps the last rules in its own volume in memory.** The spec said "in memory only". A sidecar that restarts while the server is away would then fall back to the default mode, which can be permissive, under a running application.

**58. Programs are found with three eBPF tracing programs per node**, on `tcp_connect`, `udp_sendmsg` and `udpv6_sendmsg`. They are the only part of KubeKnock outside the pods. They only observe, and they disappear with the agent. Their source has the licence "MIT or GPL-2.0", because the kernel gives the needed helpers only to GPL-compatible programs.

**59. The path of a program is believed only if the process still runs the file that the kernel saw** when the connection was opened. Otherwise a process could connect and then start an allowed program while its packet waits. If anything does not fit, the program counts as unknown and rules that name one do not match, also rules that deny. So use allow rules with programs, not deny rules.

**60. Several processes that send UDP from the same local port of a pod cannot always be told apart.** Such a port can be shared only by processes of the same user in the same container network.


**61. A server accepts a database that a newer server has upgraded**, unless a schema file begins with `-- breaking`. The first version refused every newer schema, so `helm rollback` would have left the server down. New schema files should only add things; one that does not must carry the mark, and an upgrade across it cannot be taken back without a backup.

**62. The lifetime of certificates is a setting of the server**, `ca.certificateLifetime`, from 1 minute to 24 hours. The default stays 24 hours. Without it, no test could watch a renewal or an expiry on a real cluster.

**63. The optional OTLP export uses HTTP with the JSON encoding.** Every collector accepts it on port 4318, and it needs no further library. The body of a record is the same OCSF event as on stdout. While the collector is away, up to 4,096 events wait in memory; after that they are only on stdout, and the metric `events_dropped_total` counts them.

**64. The helper image of k3d is built from its source**, at the commit of the pinned release, with the Go module checksums. It exists only on ghcr.io, whose downloads come from `*.githubusercontent.com`. In the test VM, that host at times refuses connections, and k3d then retried for seven hours. Only the tests use this image. k3d also has a limit of five minutes now.

**65. The server keeps answering for five seconds after Kubernetes tells it to end.** Other nodes learn a moment later that it is going, and connections that they still send to it would hang. The first run on three nodes found this during an upgrade. It is in the program and not a `preStop` hook, because the hook without a shell needs a newer Kubernetes than the charts ask for.

**66. The agent refuses to attach to the network of the node, whatever happened before.** The first run on three nodes found the rules of KubeKnock on a node itself. The agent enters the network of a pod on a thread that ends afterwards, but Go cannot end the main thread of a process. When the work ran on that one, the agent took the network of this pod for its own from then on, and worked in that of the node instead. Now the main thread is never used for this, the agent remembers its own network from its start, and attaching to it is an error. Every check of the tests that rules still hold also looks at the nodes themselves.

**67. After `detach --all`, the agent goes on in the same process**, without protecting anything. Before, it ended, and Kubernetes then cut off the command that had just worked with "exit code 137". An uninstall also removes the mark of a detached node, or the next installation would start without protection.

**68. The server checks every database connection before it uses it.** By default, the pool checks only those that were idle for a second. PostgreSQL can restart faster than that, and then the first requests got a dead connection and failed with "internal error". The check costs one round trip to the database for each request to it.

**69. The server waits at most ten seconds for a new connection to the database, and tries again after one second without an answer.** While the Service of a restarted database gets its endpoint back, a node can send the first packet of a connection to nowhere, and then every repetition of it too. The library waits two minutes by default, and four such connections were enough to stop the server for that time. A connection that is used again must answer within two seconds.

**70. A request to the API takes at most 15 seconds, then it is answered with an error.** The server has few connections to the database, and requests that wait for one of them had no limit. When the roles of a user cannot be read, the answer is 503 and not 401, because the interface logs a user out after a 401.

**71. The whole verification takes at most 30 minutes.** The user decided this on 2026-12-28. The brief asked for three rounds of the complete suite on every profile, which took most of a day. Now there is one round, and `test/e2e/parts.txt` splits the tests over the profiles, so that each runs on at least one of them. The performance is measured with `make perf` and not in every verification. `make verify FULL=1` still runs all tests on every profile. The price is that rare faults, and faults of one profile only, can be missed.

**72. The UI was remade to a new design** that the user supplied on 2026-12-28. It follows the design closely. These parts differ, because the product works differently or can do more:
   - A scope, a peer and labels of a rule are typed as text, with a list for the kind of peer. The design had no form for all kinds.
   - Approvals keep the filters, the order and the lists of closed requests. Rare fields are under *More options* and *More filters*.
   - Every chart can be shown as a table.
   - The built-in rules are the real ones: *Cluster DNS*, *Health checks* and *Inside a pod*. The design had one for the Kubernetes API, which does not exist.
   - Settings has a part *Connected apps*, and there is a page where an application asks for access.

**73. Changes that block something ask first; changes that open something apply at once.** The UI shows what restrictive mode would have blocked before it switches. When a wider place is switched, narrower places with their own setting keep it, unless the person chooses *Change them too*. In the suggestions, nothing is selected at first.

**74. The bootstrap administrator logs in as `admin` with the token as the password.** The design has a form with both. The name is fixed.

**75. Alerts are separate from the webhooks of the chart.** The webhooks tell programs about every request, and are part of the installation. Alerts tell people about few things, and change often, so they are set in the UI and stored in the database. Only a global administrator can see or change them, because an address can hold a secret and a message can name every namespace.

**76. How alerts are counted.**
   - The same alert about the same thing is sent again after the repeat time, and only if it happened again. A request that still waits is not sent twice.
   - A silent agent is one alert for each outage. Agents that have been silent for over 7 days are taken for removed. After the server itself was away, agents first get time to report.
   - Denied connections are counted for each hour of the clock, because that is how statistics are stored.
   - A rule that was made for a shorter time than the limit does not warn. Every approval for one hour would do so otherwise.
   - Alerts of the same kind are put together in one message, with at most 20 lines.
   - The first destination is given to all alerts that have none.

**77. Limits of destinations.** Redirects are not followed, because the message would carry the token to another place. Plain HTTP is allowed, since many destinations are in the same cluster. Certificates must come from a known authority. Messages to Matrix are not encrypted, so use a room without encryption. The room is given by its ID, as an alias can be moved to another room.

**78. The keys of destinations are encrypted with a key of the server**, in a Secret that the chart makes. A copy of the database alone does not contain them. Without that Secret, they have to be entered again.

**79. KubeKnock is its own OAuth server for MCP.** MCP needs dynamic clients, which most identity providers do not offer, and tokens that are valid only for this server. The person still logs in at the identity provider. Tokens are random texts, stored as hashes, so that disconnecting works at once.

**80. An application is at most an Editor, and lasts 7 days.** Groups come from the identity provider at the login. A change there reaches an application only when it is connected again, so the time is limited; `mcp.loginLifetime` changes it. Grants in KubeKnock are checked at every call.

**81. An application introduces itself with an address or by registering.** With `mcp.clientDocuments`, the server reads the description at that address, but never from private addresses. Without internet, turn it off. The server does not use a proxy for this. Registering stores nothing, so nobody can fill the database with it. Answers go only to HTTPS or loopback addresses, not to schemes of an app such as `cursor://`. Applications that run in a web page of another origin are not supported.

**82. The first version of the API path for the repeat time could not be reached.** Another path matched first. The unit test had called the function and not the address. It is `/api/v1/alert-repeat` now, and the tests use HTTP.

**83. Names in the audit log and in messages are readable**, such as `shop/db:5432`, and not the internal form.

**84. An arrow points from the side that connects to the side that accepts.** The port stands at the side that accepts. The suggestions write an incoming connection as `caller → workload:port`, with the workload that the rule applies to in bold. In tables where the workload has its own column, the arrow is turned instead, and the text says `from caller on port …`. The audit log and the alerts use the same words. Before, the arrow always pointed away from the workload, and the port of an incoming connection stood at the caller.

**85. The pipeline on GitHub runs the same scripts as this machine**, and one machine per profile, so all profiles run at the same time. Most jobs use arm64, because the pinned tools are for arm64. The unit tests also run on amd64. On the machines of GitHub, the network guard does not ping the gateway, which never answers there, and the host is emptied first. Both happen only if GitHub's own variables say so.

**86. The charts name images on `ghcr.io/jradikk`.** Before, the names had no registry, and Kubernetes would have looked for them on Docker Hub, where somebody else could publish them.
