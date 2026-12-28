# Notes to the reports

What the tables cannot say: the faults found on the way, the tests that were wrong, and what is not tested. The results are in `M1.md` to `M6.md`, [acceptance.md](acceptance.md) and [performance.md](performance.md).

## How much was run

The whole verification may take 30 minutes at most. This was decided on 2026-12-28, see decision 71. So the tests ran once and not three times, and they are split over the profiles: `test/e2e/parts.txt` lists which profile runs what. Every test ran on at least one real cluster. Five tests of held connections ran with the server and the DaemonSet, and not a second time with sidecars: approval after a timeout, port scan, 100 replicas, 7 days, and the end of a temporary rule. With sidecars, they passed in the complete suite of 2026-12-27.

What this can miss: a fault that shows only now and then, and a fault that shows only on a profile that did not run that test. Three of the faults below were of the first kind.

There is older evidence against the second kind. On 2026-12-27, the complete suite ran once on every profile, at commit `a07b252` and with kernel 7.0.0-28. All tests passed on `flannel`, `ambient`, `cilium`, `multinode` and `multi`. On `airgap`, 282 passed and 2 failed, because of the fault that decision 70 describes. It was fixed, and all tests of the server then passed on `airgap`. The performance was measured on the same day and not again.

The tables show the run at commit `e69cb39`, with the new UI, alerts and MCP: 730 tests, none failed or skipped, in 30 min 31 s. That was 31 s over the limit. The script waited for a minute while Istio was installed, although that takes about 15 s. It now goes on when Istio is ready. With that, `ambient` ran again at commit `ae86633`: all 176 tests passed, in 340 s instead of 382 s, so the whole takes about 30 minutes or slightly less. The complete run was not repeated for this.

`make verify` last ran from a clean clone at commit `093907a`, before these three were added. It passed in 44 min, with all downloads.

`make verify FULL=1` still runs everything on every profile. It takes hours.

## Faults of the product that the tests on k3s found

All are fixed. The commit of each is in the git log.

| Fault | Found by |
|---|---|
| **The agent could load its rules in the network of the node.** See decision 66 | First run on three nodes |
| A server that was replaced let new connections hang for a moment. See decision 65 | First run on three nodes |
| After a very quick restart of the database, the first requests to the server failed with "internal error". See decision 68 | Third try of the verification, on Cilium |
| After a restart of the database, the server could hang for up to two minutes. See decision 69 | Fourth try of the verification, on three nodes |
| While the database was away, a request could wait for as long as others were in the queue before it, and a user of single sign-on was logged out. See decision 70 | Fifth try of the verification, without internet, and reading the code after it |
| `detach --all` failed as documented, and ended with an error when it worked. See decision 67 | Following the install guide |
| A node that was detached stayed so after an uninstall and a new installation. See decision 67 | Reading the code for the fault above |
| The agent used over 250 MB with 100 pods and 5,000 rules, because every pod had its own copy of the rules | Performance test |
| The agent did not start when the node had no file watchers left | Performance test |
| A rolled back server refused the database of the newer one. See decision 61 | Upgrade test |
| A change of the certificate settings did not restart the server | Certificate test |
| A sidecar that restarted without the server did not match rules for Services, workloads and namespaces | Sidecar test |

## Tests that were wrong

No test was deleted, skipped, loosened or retried to make it pass. These were wrong and were corrected:

| Test or script | What was wrong | Now |
|---|---|---|
| Node restart in k3d | `docker restart` lets k3d drain the server node first, which deletes pods without a controller. That is maintenance and not a crash | The node is killed and started, which is harder |
| Restart of k3s | k3s starts by writing the settings of CoreDNS, at times without the names of the nodes, and no CoreDNS pod can start until it adds them | The script waits until k3s has done both |
| Check for leftovers in k3d | It looked for pods in `/run/netns`, but there they are in `/var/run/netns`, so it checked nothing | It looks in the right place, and fails when it finds no pod at all |
| Two servers | It connected to the address of a pod from outside the cluster, which has no route in k3d | It goes through the port-forward of Kubernetes |
| Rollback | It counted the old server, which now answers for some seconds after it is told to end | It waits up to 30 s for it to go. All pods must still have the expected version |
| Installation script | On Cilium, a Service without a ready pod answers "no route to host", which `curl` did not try again. During an upgrade, its request could go to a server that was just ending | It waits until the old server is gone and ten connections in a row work. The first part was wrong in the install guide too |
| Approval with two clusters | It looked for the server in the wrong cluster | It names the cluster |
| Break-glass command | It passed the path of the settings and ignored errors, which hid the faults above | It runs the command of the guide, which must succeed |
| Air gap | The filter also blocked pods with the network of the node from the Services of the cluster | It lets the addresses of the cluster pass, and proves that these pods cannot reach the internet either |
| Performance with three nodes | It put 100 pods on each of three nodes, which all share the memory of this VM. Kubernetes stopped answering | 100 pods on the node that is measured |
| Killing and freezing the agent | The script listed the processes and then looked at each. When a pod that was being deleted ended in between, the script failed, and with it the first try of the verification on `multinode` | A process that has ended is passed over. The script now fails if one that still runs cannot be reached, or if it finds none |
| Requests to the server | The tests connect from the node itself. When Kubernetes rejects such a connection because the server is not ready, Linux remembers it for two minutes and refuses the next one from the same source port, although the server is ready again. A recording of 12 outages showed it: 2,504 of 2,510 refused connections had such a port, and none of them reached the server | Every request has a source port that was not used before. A request that fails is still a failure |
| Searches at the end of a pipe in the scripts | `grep -q` stops at the first match. If the program before it still writes then, the shell takes the match for a failure. In 2 of 1,500 tries, a pod that was there was "not found" | A helper reads everything first. In 1,500 tries it was never wrong |
| First list of the agents | It read the state of an agent once, at times before the agent had sent its first report | It waits up to 20 s for the first report of every agent |
| Requests over a restart of the server | It gave an agent 15 s to report a connection that was tried while the server was away. An agent waits up to 15 s before it connects again, so the report could be later | It waits up to 40 s. What it checks is the same |
| Images for the air gap | The local registry forgets the names of its images when it stops, so every run asked Docker Hub again, and failed when that did not answer | The images are kept on disk. Only the first run needs the internet |
| Images of the test servers | They were downloaded in the middle of the tests, so an outage of the internet looked like a failure | They are downloaded while the cluster is made |
| New connection approved through MCP | The port had no test server, so the released connection was refused by its target | The test server listens on it |
| Start of the cluster | kube-proxy makes its `mangle` tables some seconds after its start. A test run that began sooner than that took them for a change of the host | The script waits until kube-proxy has made them. The check is the same |

One run failed and no test was wrong: the daily upgrade of Ubuntu restarted `systemd-networkd` in the middle of a run on Cilium. That removed the IPv6 address of the test cluster from the network card. All 307 tests passed, but the check for changes of the host failed, and it was left as it is. The verification started again from zero.

## Not tested

| What | Why |
|---|---|
| Reboot of the whole machine | Not allowed in this VM. A node restart is tested by stopping k3s and all containers and clearing the runtime state. `hack/manual/reboot-check.sh` tests a real reboot, and has not been run |
| amd64 | The images are built for it, and were never started. The VM is arm64 |
| Talos | `hack/manual/talos-check.sh` is for a check by hand, and has not been run |
| Nodes with a kernel of their own | The nodes of `multinode` and `multi` are containers on one kernel |
| Istio ambient and Cilium across nodes | Tested on one node only |
| Two servers on different nodes, with a failure of the node itself | Two servers are tested, also across nodes, but a node fails only as a restart of all |
| A real Matrix homeserver | The test receiver checks the address, the token and the body as the Matrix specification describes them. No message was sent to a real room |
| Real MCP applications, such as Claude | The tests use the MCP library in Go and plain HTTP, with a real browser for the login. Client documents are tested only with unit tests, as the test clusters do not use the internet |
| Alerts about silent agents, denied connections and ending rules on k3s | Tested against a real database. On k3s, the alerts about waiting requests and about restrictive mode are tested |
| 100 pods on each of three nodes at once | Not enough memory: 4 GB in this VM. Kubernetes needed over 4 GB of swap. An estimate, not a measurement: 8 to 12 GB would do |
| Other CNIs, such as Calico, and other Kubernetes distributions | Not part of the test profiles |
| Kyverno and OPA Gatekeeper | `docs/admission.md` has an example for the admission policy that is built into Kubernetes, and only that is tested |
| Performance on real hardware | Client, server, agent, database and Kubernetes share four CPUs here. The numbers are indicative |

## Known limits

- A client on a node itself that connects to a NodePort of that node can be refused for up to two minutes after the server was not ready. This is Kubernetes with Linux and not KubeKnock, and other machines are not affected. The `curl` commands of the install guide run on the node.
- On Istio ambient, inbound connections can be held for 10 s at most, because ztunnel gives up then. This was accepted.
- While the agent of a node is down, namespaces in restrictive mode accept no new connections, health probes included. `defaults.namespaceFailurePolicy` changes that.
- Pods that are privileged or use the network of the node cannot be protected. The interface marks them.
- Rules that name a program should allow and not deny. See decisions 59 and 60.
- With only one controller, new pods of the sidecar mode cannot start while it restarts.
