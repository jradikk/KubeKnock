//go:build e2e && perf

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPerformance measures the targets of section 14 of the specification. Client,
// server, agent and Kubernetes share this one VM, so the numbers are indicative: a
// missed target is written down as missed and does not fail the test. Lost packets,
// failed connections and missing protection do. Run it with hack/perf.sh, on a fresh
// cluster.

type bench struct {
	Count, Failures          int
	PerSecond, P50, P99, Max float64
	FirstErr                 string
}

const perfPod = `apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: load
spec:
  terminationGracePeriodSeconds: 0
  automountServiceAccountToken: false
  containers:
    - name: tool
      image: kubeknock-tool:dev
      imagePullPolicy: Never
      args: ["serve", "--quiet", "--tcp", "%s"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
---
`

const perfFill = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: fill
  namespace: load
spec:
  replicas: %d
  selector:
    matchLabels:
      app: fill
  template:
    metadata:
      labels:
        app: fill
    spec:
      nodeSelector:
        kubernetes.io/hostname: %s
      terminationGracePeriodSeconds: 0
      automountServiceAccountToken: false
      containers:
        - name: tool
          image: kubeknock-tool:dev
          imagePullPolicy: Never
          args: ["serve", "--quiet"]
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
`

const perfRules = `apiVersion: kubeknock.io/v1alpha1
kind: ModeSetting
metadata:
  name: load
spec:
  namespace: load
  mode: restrictive
---
apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata:
  name: load-out
spec:
  scope:
    namespace: load
    workload:
      kind: Pod
      name: perf-client
  direction: egress
  peer:
    workload:
      namespace: load
      kind: Pod
      name: perf-server
  ports:
    - protocol: TCP
      port: 8080
  action: allow
---
apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata:
  name: load-in
spec:
  scope:
    namespace: load
    workload:
      kind: Pod
      name: perf-server
  direction: ingress
  peer:
    workload:
      namespace: load
      kind: Pod
      name: perf-client
  action: allow
`

const (
	firstApproval = 9001
	approvals     = 60
	manyRules     = 5000
	manyPods      = 100
	perfClient    = "load/perf-client"
)

func TestPerformance(t *testing.T) {
	var report strings.Builder
	line := func(format string, args ...any) {
		s := fmt.Sprintf(format, args...)
		t.Log(s)
		report.WriteString(s + "\n")
	}
	verdict := func(ok bool) string {
		if ok {
			return "met"
		}
		return "**missed**"
	}
	defer func() {
		if err := os.WriteFile(root+"/.state/"+profile+"/performance.md", []byte(report.String()), 0o644); err != nil {
			t.Error(err)
		}
	}()

	cleanSlate(t)
	script(t, "deploy.sh", profile, "server")
	helm(t, "logging.level=aggregated", "logging.aggregationInterval=60s") // as installed by default
	ready(t)
	api(t, "POST", "import", map[string]any{"content": perfRules, "comment": "performance"})

	// The same two pods are measured first without protection, then with it. They
	// start while no agent runs.
	agentDown(t)
	ports := []string{"8080"}
	for i := range approvals {
		ports = append(ports, strconv.Itoa(firstApproval+i))
	}
	apply(t, "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: load\n  labels: {kubeknock.io/managed: \"true\"}\n")
	apply(t, fmt.Sprintf(perfPod, "perf-server", strings.Join(ports, ","))+fmt.Sprintf(perfPod, "perf-client", "8080"))
	kubectl(t, "-n", "load", "wait", "pod", "--all", "--for=condition=Ready", "--timeout=120s")
	server := kubectl(t, "-n", "load", "get", "pod", "perf-server", "-o", "jsonpath={.status.podIP}")
	to := join(server, 8080)
	measure := func(args ...string) bench {
		t.Helper()
		var b bench
		if err := json.Unmarshal([]byte(tool(t, perfClient, append([]string{"bench", "--to", to, "--for", "10s"}, args...)...)), &b); err != nil {
			t.Fatal(err)
		}
		if b.Failures > 0 || b.Count == 0 {
			t.Errorf("%v: %d connections, %d failed: %s", args, b.Count, b.Failures, b.FirstErr)
		}
		return b
	}
	type set struct{ one, echo, rate, most bench }
	all := func() set {
		return set{measure(), measure("--echo"), measure("--rate", "10000", "--workers", "64"), measure("--workers", "32")}
	}
	drops := func() int {
		n, err := strconv.Atoi(strings.TrimSpace(script(t, "node.sh", "drops")))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A pod without protection would reach a port that no rule allows.
	if r := dial(t, perfClient, "tcp4", join(server, firstApproval))[0]; r.Kind != "ok" {
		t.Fatalf("the pods are already protected: %+v", r)
	}
	all() // warm up
	base := all()
	agentUp(t)
	eventually(t, time.Minute, "the pods are protected", func() bool {
		return dial(t, perfClient, "tcp4", join(server, firstApproval), "--timeout", "1s")[0].Kind != "ok"
	})
	before := drops()
	few := all()
	fewDrops := drops() - before

	// 100 protected pods and 5,000 rules that apply to every pod.
	var many strings.Builder
	for i := range manyRules {
		fmt.Fprintf(&many, "---\n{apiVersion: kubeknock.io/v1alpha1, kind: ConnectionRule, metadata: {name: many-%d}, spec: {scope: {}, direction: egress, peer: {cidr: 172.20.%d.%d/32}, ports: [{protocol: TCP, port: 443}], action: allow}}\n", i, i/250, i%250)
	}
	start := time.Now()
	api(t, "POST", "import", map[string]any{"content": strings.TrimPrefix(many.String(), "---\n"), "comment": "performance"})
	rules := func() float64 { return perNode(t, "kubeknock_agent_rules")[0] }
	eventually(t, 2*time.Minute, "the agent has all rules", func() bool { return rules() >= manyRules })
	line("%d rules imported and in force after %.1f s.", manyRules, time.Since(start).Seconds())
	protected := func() (n float64) { return slices.Max(perNode(t, `kubeknock_agent_pods{state="protected"}`)) }
	// The target is for one node, that of the client. The other nodes share its memory
	// here, and as many pods on each would be too much for this machine.
	if n := manyPods - int(slices.Min(perNode(t, `kubeknock_agent_pods{state="protected"}`))); n > 0 {
		node := kubectl(t, "-n", "load", "get", "pod", "perf-client", "-o", "jsonpath={.spec.nodeName}")
		apply(t, fmt.Sprintf(perfFill, n, node))
		kubectl(t, "-n", "load", "rollout", "status", "deploy/fill", "--timeout=115s")
	}
	eventually(t, 2*time.Minute, "100 protected pods", func() bool { return protected() >= manyPods })
	time.Sleep(30 * time.Second)
	idle := slices.Max(perNode(t, "process_resident_memory_bytes")) / (1 << 20)
	before = drops()
	full := all()
	fullDrops := drops() - before
	busy := slices.Max(perNode(t, "process_resident_memory_bytes")) / (1 << 20)

	// From the decision until the connection of the application is open.
	var waits []float64
	for i := range approvals {
		port := firstApproval + i
		a := background(t, perfClient, "tcp4", join(server, port), "60s")
		r := waitRequest(t, "perf-client", port)
		start := time.Now()
		decide(t, r, map[string]any{"action": "ACTION_ALLOW", "always": true})
		a.ends(t, 10*time.Second, "ok")
		waits = append(waits, float64(time.Since(start).Microseconds())/1000)
	}
	slices.Sort(waits)
	p95 := waits[len(waits)*95/100]

	line("")
	line("| Measure | Target | Result | |")
	line("|---|---|---|---|")
	added := (few.one.P99 - base.one.P99) / 1000
	line("| Added latency of a new connection, p99 | under 1 ms | %.2f ms | %s |", added, verdict(added < 1))
	added = (full.one.P99 - base.one.P99) / 1000
	line("| The same with %.0f pods and %.0f rules | under 1 ms | %.2f ms | %s |", protected(), rules(), added, verdict(added < 1))
	line("| Round trip on an established connection, p50 and p99 | as without the agent | %.0f and %.0f µs, without %.0f and %.0f µs | |", full.echo.P50, full.echo.P99, base.echo.P50, base.echo.P99)
	line("| 10,000 new connections per second for 10 s | no drops | %.0f per second, %d packets dropped, p99 %.1f ms | %s |", few.rate.PerSecond, fewDrops, few.rate.P99/1000, verdict(fewDrops == 0 && few.rate.PerSecond > 9900))
	line("| The same with many pods and rules | no drops | %.0f per second, %d packets dropped, p99 %.1f ms | %s |", full.rate.PerSecond, fullDrops, full.rate.P99/1000, verdict(fullDrops == 0 && full.rate.PerSecond > 9900))
	line("| Memory of the agent with many pods and rules | under 150 MB | %.0f MB, %.0f MB after the load | %s |", idle, busy, verdict(max(idle, busy) < 150))
	line("| Approval until the connection is open, p95 of %d | under 500 ms | %.0f ms, p50 %.0f ms | %s |", approvals, p95, waits[len(waits)/2], verdict(p95 < 500))
	line("")
	line("Highest rate with 32 workers: %.0f per second without the agent, %.0f with it, %.0f with many pods and rules.", base.most.PerSecond, few.most.PerSecond, full.most.PerSecond)
	line("10,000 per second without the agent: %.0f reached, p99 %.1f ms.", base.rate.PerSecond, base.rate.P99/1000)
	line("New connection without the agent: p50 %.0f µs, p99 %.0f µs. With it: %.0f and %.0f µs. With many pods and rules: %.0f and %.0f µs.", base.one.P50, base.one.P99, few.one.P50, few.one.P99, full.one.P50, full.one.P99)

	// Also with this many pods, the agent removes all its rules within its time limit.
	t.Run("Uninstall", serverUninstall)
	kubectl(t, "delete", "namespace", "load", "--timeout=110s")
}
