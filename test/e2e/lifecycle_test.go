//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// These tests stop parts of the system, so none of them runs in parallel. They are
// in the order of the file.

func helm(t *testing.T, set ...string) {
	t.Helper()
	args := []string{"upgrade", agentDS, root + "/charts/kubeknock/charts/agent", "-n", agentNS, "--reuse-values"}
	for _, s := range set {
		args = append(args, "--set", s)
	}
	if _, err := run(2*time.Minute, "", "helm", args...); err != nil {
		t.Fatal(err)
	}
}

// agentDown removes the agent from the node but keeps it installed.
func agentDown(t *testing.T) {
	t.Helper()
	helm(t, `nodeSelector.kubernetes\.io/os=none`)
	eventually(t, time.Minute, "agent is gone", func() bool {
		return kubectl(t, "-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name="+agentDS, "-o", "name") == ""
	})
}

func agentUp(t *testing.T) {
	t.Helper()
	helm(t, `nodeSelector.kubernetes\.io/os=linux`)
	ready(t)
}

func ready(t *testing.T) {
	t.Helper()
	if sidecars {
		sidecarsReady(t)
		return
	}
	eventually(t, 3*time.Minute, "agent is ready", func() bool {
		out, err := run(10*time.Second, "", "kubectl", "-n", agentNS, "get", "ds", agentDS, "-o", "jsonpath={.status.numberReady}/{.status.desiredNumberScheduled} {.status.observedGeneration}={.metadata.generation} {.status.updatedNumberScheduled}")
		if err != nil {
			return false
		}
		gen := strings.Fields(out)
		if len(gen) != 3 || gen[0] != gen[2]+"/"+gen[2] || gen[2] == "0" {
			return false
		}
		a, b, _ := strings.Cut(gen[1], "=")
		return a == b
	})
}

func pod(ns, name string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
spec:
  terminationGracePeriodSeconds: 0
  containers:
    - name: tool
      image: kubeknock-tool:dev
      imagePullPolicy: Never
      args: ["serve", "--first", "%s:8080"]
`, name, ns, ext1v4)
}

// streams keeps established connections busy while something is broken. They run
// without us, because "kubectl exec" itself breaks when Kubernetes restarts. check ends
// them, so they last as long as the step.
func streams(t *testing.T) (check func()) {
	t.Helper()
	id := fmt.Sprintf("stream-%d", time.Now().UnixNano())
	says := func(pod, what string) bool {
		ns, name, _ := strings.Cut(pod, "/")
		out, err := run(10*time.Second, "", "kubectl", "-n", ns, "logs", name, "--since=10m")
		return err == nil && strings.Contains(out, id+" "+what)
	}
	targets := map[string]string{"strict/c-cidr": join(ext1v4, 8080), "peers/client": join(addr(t, "peers", "app=web", false), 8080), "strict/c-to-gated": join(addr(t, "gated", "app=server", false), 8080)}
	for p, to := range targets {
		tool(t, p, "stream", "--to", to, "--for", "10m", "--name", id, "--detach")
	}
	for p := range targets {
		eventually(t, 10*time.Second, "a connection of "+p, func() bool { return says(p, "connected") })
	}
	return func() {
		t.Helper()
		time.Sleep(3 * time.Second) // what happened last may break them a moment later
		for p := range targets {
			if ns, name, _ := strings.Cut(p, "/"); !says(p, "broke") {
				if out, err := run(20*time.Second, "", "kubectl", "-n", ns, "exec", name, "--", "/tool", "stream-stop", id); err != nil {
					t.Errorf("%s: %s %v", p, out, err)
				}
			}
		}
		end := time.Now()
		for p := range targets {
			for done := false; !done; time.Sleep(200 * time.Millisecond) {
				broke := says(p, "broke")
				if done = broke || says(p, "roundtrips"); broke || !done && time.Since(end) > 20*time.Second {
					t.Errorf("the established connection of %s broke", p)
					done = true
				}
			}
		}
	}
}

func stillEnforced(t *testing.T) {
	t.Helper()
	expect(t, "strict/c-none", "tcp4", join(ext1v4, 8080), closed)
	expect(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), open)
	expect(t, "peers/client", "tcp4", join(ext1v4, 8080), open)
	if out := script(t, "node.sh", "on-nodes"); strings.TrimSpace(out) != "" {
		t.Errorf("rules outside the pods:\n%s", out)
	}
}

func TestLifecycle(t *testing.T) {
	type step struct {
		name string
		fn   func(*testing.T)
	}
	steps := []step{
		{"AgentRestart", agentRestart}, {"AgentKilled", agentKilled}, {"QueueFull", queueFull}, {"NamespaceFailurePolicy", namespaceFailurePolicy}, {"AgentDown", agentIsDown}, {"BlockUntilProtected", blockUntilProtected},
		{"EventsMatchTheSchema", eventsMatchTheSchema}, {"NodeRestart", nodeRestart},
		{"BreakGlass", breakGlass}, {"Uninstall", uninstall}, {"UninstallDetached", uninstallDetached},
	}
	if profile != "multinode" { // there, k3s is the node itself, so NodeRestart is the same
		steps = slices.Insert(steps, 7, step{"KubernetesRestart", kubernetesRestart})
	}
	for _, s := range steps {
		if !t.Run(s.name, s.fn) {
			t.Fatal("stopped: the next steps need this one")
		}
	}
}

func agentRestart(t *testing.T) {
	check := streams(t)
	restartAgents(t)
	ready(t)
	stillEnforced(t)
	check()
}

func agentKilled(t *testing.T) {
	check := streams(t)
	script(t, "node.sh", "kill-agent")
	// At once, before the kubelet has started a new one.
	if r := dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0]; r.Kind == "ok" {
		t.Error("a new connection passed while the agent was dead")
	}
	if r := dial(t, "peers/client", "tcp4", join(ext1v4, 8080), "--timeout", "2s")[0]; r.Kind != "ok" {
		t.Errorf("permissive mode blocked a connection: %+v", r)
	}
	ready(t)
	stillEnforced(t)
	check()
}

// queueFull freezes the agent, so that nobody empties the queues, and then opens
// more connections than they hold: 4 queues of 4096 packets.
func queueFull(t *testing.T) {
	check := streams(t)
	script(t, "node.sh", "pause-agent")
	resumed := false
	resume := func() {
		if !resumed {
			resumed = true
			script(t, "node.sh", "resume-agent")
		}
	}
	defer resume()
	for _, p := range []string{"peers/client", "strict/c-cidr"} {
		t.Log(p, tool(t, p, "flood", "--to", join(ext1v4, 8053), "--n", "30000"))
	}
	for range 4 { // each goes to a queue chosen by its ports
		if r := dial(t, "peers/client", "tcp4", join(ext1v4, 8080), "--timeout", "2s")[0]; r.Kind != "ok" {
			t.Errorf("permissive: a full queue blocked a connection: %+v", r)
		}
		if r := dial(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0]; r.Kind != "timeout" {
			t.Errorf("restrictive: a full queue must hold, not pass or reset: %+v", r)
		}
	}
	resume()
	ready(t)
	eventually(t, 40*time.Second, "the metric counts the lost packets", func() bool { v := perNode(t, "kubeknock_agent_queue_dropped_packets_total"); return slices.Max(v) > 0 })
	eventually(t, 20*time.Second, "normal again", func() bool { return dial(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080))[0].Kind == "ok" })
	stillEnforced(t)
	check()
}

func namespaceFailurePolicy(t *testing.T) {
	helm(t, "defaults.namespaceFailurePolicy.gated=open")
	ready(t)
	agentDown(t)
	// c-to-gated may leave its own namespace only while it is checked, so ask from
	// a namespace without rules: only the ingress side of "gated" is in the way.
	gated := join(addr(t, "gated", "app=server", false), 9090)
	if r := dial(t, "peers/client", "tcp4", gated)[0]; r.Kind != "ok" {
		t.Errorf("fail-open namespace: %+v", r)
	}
	if r := dial(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0]; r.Kind != "timeout" {
		t.Errorf("the other namespaces stay closed: %+v", r)
	}
	agentUp(t)
	expect(t, "peers/client", "tcp4", gated, closed)
	helm(t, "defaults.namespaceFailurePolicy.gated=closed")
	ready(t)
	stillEnforced(t)
}

func agentIsDown(t *testing.T) {
	check := streams(t)
	agentDown(t)
	if r := dial(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), "--timeout", "2s")[0]; r.Kind != "timeout" {
		t.Errorf("fail-closed: a new connection must wait: %+v", r)
	}
	if r := dial(t, "peers/client", "tcp4", join(ext1v4, 8080))[0]; r.Kind != "ok" {
		t.Errorf("fail-open: %+v", r)
	}
	apply(t, pod("strict", "late"))
	defer kubectl(t, "-n", "strict", "delete", "pod", "late", "--wait=false")
	kubectl(t, "-n", "strict", "wait", "pod", "late", "--for=condition=Ready", "--timeout=60s")
	expect(t, "strict/late", "tcp4", join(ext1v4, 8080), open) // the documented default
	agentUp(t)
	eventually(t, 20*time.Second, "late pod is protected and reported", func() bool {
		_, msg := agentLog(t)
		return dial(t, "strict/late", "tcp4", join(ext1v4, 8080))[0].Kind != "ok" && strings.Contains(msg, `the pod started unprotected; it is protected from now on","pod":"strict/late"`)
	})
	stillEnforced(t)
	check()
}

func blockUntilProtected(t *testing.T) {
	helm(t, "cni.onAgentUnavailable=block")
	ready(t)
	script(t, "node.sh", "wait-cni", `"onAgentUnavailable": "block"`)
	agentDown(t)
	apply(t, pod("strict", "blocked"))
	defer kubectl(t, "-n", "strict", "delete", "pod", "blocked", "--wait=false")
	kubectl(t, "-n", "kube-system", "delete", "pod", "-l", "k8s-app=kube-dns")
	kubectl(t, "-n", "kube-system", "wait", "pod", "-l", "k8s-app=kube-dns", "--for=condition=Ready", "--timeout=90s") // never blocked
	if s := kubectl(t, "-n", "strict", "get", "pod", "blocked", "-o", "jsonpath={.status.phase}"); s != "Pending" {
		t.Error("the pod started without protection: ", s)
	}
	agentUp(t)
	kubectl(t, "-n", "strict", "wait", "pod", "blocked", "--for=condition=Ready", "--timeout=120s")
	eventually(t, 10*time.Second, "first connection reported", func() bool { return strings.Contains(kubectl(t, "-n", "strict", "logs", "blocked"), "first ") })
	if log := kubectl(t, "-n", "strict", "logs", "blocked"); strings.Contains(log, `"kind":"ok"`) {
		t.Error("the first connection was not checked: ", log)
	}
	helm(t, "cni.onAgentUnavailable=allow")
	ready(t)
	script(t, "node.sh", "wait-cni", `"onAgentUnavailable": "allow"`)
}

// eventsMatchTheSchema checks every event of the running agent, after traffic of
// each kind.
func eventsMatchTheSchema(t *testing.T) {
	families(t, func(t *testing.T, six bool, n string) {
		for _, p := range []string{"strict/c-none", "strict/c-cidr", "peers/client"} {
			dial(t, p, "tcp"+n, join(ext(1, six), 8080))
			dial(t, p, "udp"+n, join(ext(1, six), 8053), "--timeout", "1s")
		}
	})
	t.Run("validate", func(t *testing.T) {
		f, err := os.Open(root + "/internal/ocsf/testdata/network_activity-1.10.0.json")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		doc, err := jsonschema.UnmarshalJSON(f)
		if err != nil {
			t.Fatal(err)
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource("schema.json", doc); err != nil {
			t.Fatal(err)
		}
		s, err := c.Compile("schema.json")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		evs, _ := agentLog(t)
		kinds := map[int]int{}
		for _, e := range evs {
			v, err := jsonschema.UnmarshalJSON(strings.NewReader(e.raw))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Validate(v); err != nil {
				t.Fatalf("%s\n%v", e.raw, err)
			}
			var m map[string]json.RawMessage
			_ = json.Unmarshal([]byte(e.raw), &m)
			if _, bad := m["unmapped"]; bad {
				t.Error("unmapped is never allowed")
			}
			kinds[e.ActionID]++
		}
		t.Logf("%d events are valid, by action: %v", len(evs), kinds)
		for _, a := range []int{1, 2, 3} {
			if kinds[a] == 0 {
				t.Errorf("no event with action %d", a)
			}
		}
		if sidecars { // they have no metrics
			return
		}
		if v := metric(t, "kubeknock_agent_events_dropped_total"); v != "0" {
			t.Errorf("events were lost: %s", v)
		}
	})
}

func kubernetesRestart(t *testing.T) {
	check := streams(t)
	script(t, "node.sh", "restart-k3s")
	ready(t)
	script(t, "node.sh", "wait-cni", `"kubeknock"`)
	stillEnforced(t)
	check()
}

func nodeRestart(t *testing.T) {
	script(t, "node.sh", "restart-node")
	ready(t)
	script(t, "node.sh", "wait-cni", `"kubeknock"`)
	for _, ns := range []string{"peers", "strict", "gated"} {
		eventually(t, 3*time.Minute, "pods run again in "+ns, func() bool {
			out, err := run(20*time.Second, "", "kubectl", "-n", ns, "wait", "pod", "--all", "--for=condition=Ready", "--timeout=10s")
			return err == nil && out != ""
		})
	}
	eventually(t, 30*time.Second, "all pods protected", func() bool { return metric(t, `kubeknock_agent_pods{state="failed"}`) == "0" })
	stillEnforced(t)
}

func breakGlass(t *testing.T) {
	cmd := func(a ...string) {
		for _, p := range agentPods(t) {
			out, err := run(time.Minute, "", "kubectl", append([]string{"-n", agentNS, "exec", p, "--", "/agent"}, a...)...)
			if err != nil {
				t.Errorf("%s %v: %s %v", p, a, out, err)
			}
		}
	}
	cmd("detach", "--all") // as the documentation says
	eventually(t, 40*time.Second, "everything flows", func() bool { return dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080))[0].Kind == "ok" })
	time.Sleep(20 * time.Second) // longer than the interval in which rules are restored
	expect(t, "strict/c-none", "tcp4", join(ext1v4, 8080), open)
	if out := script(t, "node.sh", "rules"); strings.TrimSpace(out) != "" {
		t.Errorf("rules are left: %s", out)
	}
	if v := metric(t, "kubeknock_agent_detached"); v != "1" {
		t.Errorf("detached is %q", v)
	}
	cmd("attach")
	eventually(t, time.Minute, "enforced again", func() bool { return dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080))[0].Kind != "ok" })
	ready(t)
	stillEnforced(t)
}

// uninstallDetached removes the agents while somebody has switched them off. The next
// installation must protect again.
func uninstallDetached(t *testing.T) {
	for _, p := range agentPods(t) {
		kubectl(t, "-n", agentNS, "exec", p, "--", "/agent", "detach", "--all")
	}
	eventually(t, 40*time.Second, "detached", func() bool { return metric(t, "kubeknock_agent_detached") == "1" })
	if _, err := run(2*time.Minute, "", "helm", "uninstall", agentDS, "-n", agentNS, "--wait"); err != nil {
		t.Fatal(err)
	}
	eventually(t, time.Minute, "agent is gone", func() bool { return kubectl(t, "-n", agentNS, "get", "pod", "-o", "name") == "" })
	if out := script(t, "node.sh", "leftovers"); strings.TrimSpace(out) != "" {
		t.Errorf("left behind:\n%s", out)
	}
	script(t, "deploy.sh", profile)
	ready(t)
	eventually(t, 30*time.Second, "enforced again", func() bool { return dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080))[0].Kind != "ok" })
	stillEnforced(t)
}

func uninstall(t *testing.T) {
	check := streams(t)
	if _, err := run(2*time.Minute, "", "helm", "uninstall", agentDS, "-n", agentNS, "--wait"); err != nil {
		t.Fatal(err)
	}
	eventually(t, time.Minute, "agent is gone", func() bool { return kubectl(t, "-n", agentNS, "get", "pod", "-o", "name") == "" })
	if out := script(t, "node.sh", "leftovers"); strings.TrimSpace(out) != "" {
		t.Errorf("left behind:\n%s", out)
	}
	expect(t, "strict/c-none", "tcp4", join(ext1v4, 8080), open)
	check()
	apply(t, pod("strict", "after"))
	kubectl(t, "-n", "strict", "wait", "pod", "after", "--for=condition=Ready", "--timeout=60s")
	kubectl(t, "-n", "strict", "delete", "pod", "after", "--wait=false")
	script(t, "deploy.sh", profile) // and it can be installed again
	ready(t)
	eventually(t, 30*time.Second, "enforced after the new installation", func() bool { return dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080))[0].Kind != "ok" })
	stillEnforced(t)
}
