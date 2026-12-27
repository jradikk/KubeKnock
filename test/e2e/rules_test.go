//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if profile == "" || root == "" || os.Getenv("KUBECONFIG") == "" {
		fmt.Println("run this through hack/e2e.sh")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

const (
	open   = true
	closed = false
)

// expect checks one connection. A denied one must fail at once, never hang.
func expect(t *testing.T, pod, network, to string, want bool) {
	t.Helper()
	r := dial(t, pod, network, to)[0]
	if (r.Kind == "ok") != want {
		t.Errorf("%s -> %s %s: %+v, want allowed %v", pod, network, to, r, want)
	}
	if !want && r.MS > 1500 {
		t.Errorf("%s -> %s %s: denied only after %.0f ms (%s)", pod, network, to, r.MS, r.Kind)
	}
}

// families runs fn for IPv4 and IPv6 at the same time and waits for both. The group
// is needed for that: parallel tests start only when the function around them ends.
func families(t *testing.T, fn func(t *testing.T, six bool, n string)) {
	t.Run("families", func(t *testing.T) {
		for _, six := range []bool{false, true} {
			n := "4"
			if six {
				n = "6"
			}
			t.Run("ipv"+n, func(t *testing.T) { t.Parallel(); fn(t, six, n) })
		}
	})
}

func ext(n int, six bool) string {
	return map[bool][]string{false: {"", ext1v4, ext2v4}, true: {"", ext1v6, ext2v6}}[six][n]
}

// TestAcrossNodes runs one pod on every node and tries every pair, so it covers
// connections in a node and, if there are several, between nodes.
func TestAcrossNodes(t *testing.T) {
	nodes := strings.Fields(kubectl(t, "get", "node", "-o", "jsonpath={.items[*].metadata.name}"))
	var y strings.Builder
	for i, n := range nodes {
		y.WriteString("---\n" + strings.Replace(strings.Replace(pod("across", fmt.Sprintf("n%d", i)), "spec:\n", "spec:\n  nodeName: "+n+"\n", 1), `, "--first", "`+ext1v4+`:8080"`, "", 1))
	}
	y.WriteString("---\n" + strings.Replace(pod("across", "stranger"), `, "--first", "`+ext1v4+`:8080"`, "", 1))
	apply(t, y.String())
	defer kubectl(t, "-n", "across", "delete", "pod", "--all")
	kubectl(t, "-n", "across", "wait", "pod", "--all", "--for=condition=Ready", "--timeout=90s")
	families(t, func(t *testing.T, six bool, n string) {
		web := addr(t, "peers", "app=web", six)
		ips := map[string]string{}
		for i := range nodes {
			name := fmt.Sprintf("n%d", i)
			for _, a := range strings.Fields(kubectl(t, "-n", "across", "get", "pod", name, "-o", "jsonpath={.status.podIPs[*].ip}")) {
				if strings.Contains(a, ":") == six {
					ips[name] = a
				}
			}
			expect(t, "across/"+name, "tcp"+n, join(web, 8080), open)
			expect(t, "across/"+name, "tcp"+n, join(web, 9090), closed)
		}
		for to, ip := range ips {
			for i := range nodes {
				from := fmt.Sprintf("n%d", i)
				if from != to {
					expect(t, "across/"+from, "tcp"+n, join(ip, 8080), from == "n0") // only n0 may come in
				}
			}
			expect(t, "across/stranger", "tcp"+n, join(ip, 8080), closed)
		}
		// The receiving side knows who it is, also on another node.
		waitEvent(t, "the stranger by name", func(e *event) bool {
			return e.Dst.IP == ips[fmt.Sprintf("n%d", len(nodes)-1)] && e.ActionID == 2 && strings.Contains(e.raw, "across/Pod/stranger")
		})
	})
}

func TestPermissiveOnlyObserves(t *testing.T) {
	families(t, func(t *testing.T, six bool, n string) {
		web := addr(t, "peers", "app=web", six)
		for _, to := range []string{join(web, 8080), join(clusterIP(t, "peers", "web", six), 80), join(ext(1, six), 8080)} {
			expect(t, "peers/client", "tcp"+n, to, open)
		}
		expect(t, "peers/client", "udp"+n, join(web, 8053), open)
		waitEvent(t, "observed", func(e *event) bool {
			return e.Dst.IP == ext(1, six) && e.ActionID == 3 && e.DispositionID == 17 && strings.Contains(e.raw, "peers/Pod/client") && strings.Contains(e.raw, "would_be_verdict")
		})
	})
}

var rulesStarted time.Time // for TestDeniedNeverArrives

func TestRules(t *testing.T) {
	rulesStarted = time.Now()
	families(t, func(t *testing.T, six bool, n string) {
		web, other, vip := addr(t, "peers", "app=web", six), addr(t, "peers", "app=other", six), clusterIP(t, "peers", "web", six)
		gated := addr(t, "gated", "app=server", six)
		for _, c := range []struct {
			client, network, to string
			want                bool
		}{
			{"none", "tcp", join(web, 8080), closed},
			{"none", "tcp", join(vip, 80), closed},
			{"none", "tcp", join(ext(1, six), 8080), closed},
			{"none", "udp", join(web, 8053), closed},
			{"none", "udp", join(ext(1, six), 8053), closed},
			{"service", "tcp", join(vip, 80), open},
			{"service", "tcp", join(vip, 90), closed},
			{"service", "tcp", join(web, 8080), open}, // a pod behind the Service on its target port
			{"service", "tcp", join(other, 8080), closed},
			{"workload", "tcp", join(web, 8080), open},
			{"workload", "tcp", join(web, 9090), closed},
			{"workload", "tcp", join(other, 8080), closed},
			{"namespace", "tcp", join(other, 9090), open},
			{"namespace", "tcp", join(gated, 8080), closed},
			{"cidr", "tcp", join(ext(1, six), 8080), open},
			{"cidr", "tcp", join(ext(2, six), 8080), closed},
			{"denied", "tcp", join(ext(1, six), 8080), closed}, // deny beats allow
			{"denied", "tcp", join(ext(2, six), 8080), open},
			{"udp", "udp", join(web, 8053), open},
			{"udp", "tcp", join(web, 8080), closed},
			{"expired", "tcp", join(ext(1, six), 8080), closed},
			// Both sides are checked: the destination has the last word.
			{"to-gated", "tcp", join(gated, 8080), open},
			{"to-gated", "udp", join(gated, 8053), open},
			{"to-gated", "tcp", join(gated, 9090), closed},
			{"not-to-gated", "tcp", join(gated, 8080), closed},
		} {
			t.Run(c.client+"_"+c.network+"_"+c.to, func(t *testing.T) { t.Parallel(); expect(t, "strict/c-"+c.client, c.network+n, c.to, c.want) })
		}
	})
}

func TestHostnames(t *testing.T) {
	families(t, func(t *testing.T, six bool, n string) {
		// The address is known only through DNS, so it must not work before.
		expect(t, "strict/c-hostname", "tcp"+n, join(ext(1, six), 8080), closed)
		expect(t, "strict/c-hostname", "tcp"+n, "api.ext.test:8080", open)
		expect(t, "strict/c-hostname", "tcp"+n, "other.ext.test:8080", closed)
		expect(t, "strict/c-wildcard", "tcp"+n, "a.wild.ext.test:8080", open)
		expect(t, "strict/c-wildcard", "tcp"+n, "api.ext.test:8080", closed)
		waitEvent(t, "with the host name", func(e *event) bool {
			return e.Dst.IP == ext(2, six) && e.ActionID == 1 && strings.Contains(e.raw, "api.ext.test") && e.Rule != nil && e.Rule.Name == "hostname"
		})
	})
}

func TestDeniedNeverArrives(t *testing.T) {
	if log := kubectl(t, "-n", "gated", "logs", "server", "--since-time="+rulesStarted.UTC().Format(time.RFC3339)); strings.Contains(log, "tcp 9090") {
		t.Errorf("a denied connection reached the server:\n%s", log)
	}
	waitEvent(t, "denied at the source", func(e *event) bool {
		return e.ActionID == 2 && e.DispositionID == 2 && strings.Contains(e.raw, "strict/Pod/c-none")
	})
	waitEvent(t, "denied at the destination", func(e *event) bool {
		return e.ActionID == 2 && strings.Contains(e.raw, "gated/Pod/server") && strings.Contains(e.raw, "Inbound")
	})
}

func TestProbesNeedNoRules(t *testing.T) {
	restarts := func() string {
		return kubectl(t, "-n", "gated", "get", "pod", "probed", "-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status} {.status.containerStatuses[0].restartCount}")
	}
	before := restarts() // tests that stop the agent or the node may have restarted it
	if !strings.HasPrefix(before, "True ") {
		t.Fatal("not ready: ", before)
	}
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
		if s := restarts(); s != before {
			t.Fatalf("ready and restarts: %s, before %s", s, before)
		}
	}
	// The exemption is for the node's probes only, not for the port.
	expect(t, "peers/client", "tcp4", join(addr(t, "gated", "app=probed", false), 8081), closed)
	expect(t, "peers/client", "tcp4", join(addr(t, "gated", "app=probed", false), 8080), closed)
}

// TestFirstPacket connects from the first instruction of new pods.
func TestFirstPacket(t *testing.T) {
	const n = 8
	var y strings.Builder
	for i := range n {
		fmt.Fprintf(&y, `---
apiVersion: v1
kind: Pod
metadata:
  name: first-%d
  namespace: strict
  labels:
    app: first
spec:
  terminationGracePeriodSeconds: 0
  containers:
    - name: tool
      image: kubeknock-tool:dev
      imagePullPolicy: Never
      args: ["serve", "--first", "%s:8080"]
`, i, ext1v4)
	}
	apply(t, y.String())
	defer kubectl(t, "-n", "strict", "delete", "pod", "-l", "app=first", "--wait=false")
	kubectl(t, "-n", "strict", "wait", "pod", "-l", "app=first", "--for=condition=Ready", "--timeout=90s")
	for i := range n {
		name := fmt.Sprintf("first-%d", i)
		eventually(t, 10*time.Second, name+" reports", func() bool { return strings.Contains(kubectl(t, "-n", "strict", "logs", name), "first ") })
		if log := kubectl(t, "-n", "strict", "logs", name); strings.Contains(log, `"kind":"ok"`) {
			t.Errorf("%s was not protected from the start: %s", name, log)
		}
	}
}

func TestRuleChanges(t *testing.T) {
	base := baseRules(t)
	to := join(ext1v4, 8080)
	allow := base + `---
apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata:
  name: temporary
spec:
  scope:
    namespace: strict
    workload:
      kind: Pod
      name: c-none
  direction: egress
  peer:
    cidr: 198.18.0.0/24
  action: allow
  expiresAt: "%s"
`
	defer setRules(t, base, "rules loaded")
	until := time.Now().Add(45 * time.Second).UTC()
	setRules(t, fmt.Sprintf(allow, until.Format(time.RFC3339)), "rules loaded")
	if time.Now().After(until.Add(-5 * time.Second)) {
		t.Fatal("the cluster took too long to deliver the rules, so this proves nothing")
	}
	expect(t, "strict/c-none", "tcp4", to, open)

	setRules(t, "kind: Nonsense", "the old ones stay in force")
	if v := metric(t, "kubeknock_agent_rules_valid"); v != "0" {
		t.Errorf("rules_valid is %q", v)
	}
	expect(t, "strict/c-service", "tcp4", join(clusterIP(t, "peers", "web", false), 80), open)
	expect(t, "strict/c-cidr", "tcp4", join(ext2v4, 8080), closed)

	time.Sleep(time.Until(until) + 1500*time.Millisecond)
	expect(t, "strict/c-none", "tcp4", to, closed) // expired
}

// TestProgram has two rules that name a program. Only an agent on the node can know
// which one connects, and a rule never matches if that is unknown.
func TestProgram(t *testing.T) {
	expect(t, "strict/c-udp", "tcp4", join(ext2v4, 8443), !sidecars)
	expect(t, "strict/c-udp", "tcp4", join(ext2v4, 8080), closed)
	if sidecars {
		return
	}
	for _, port := range []int{8443, 8080} {
		waitEvent(t, "with the program", func(e *event) bool {
			return e.Dst.IP == ext2v4 && e.Dst.Port == port && strings.Contains(e.raw, "strict/Pod/c-udp") && strings.Contains(e.raw, `"path":"/tool"`)
		})
	}
	dial(t, "strict/c-none", "udp4", join(ext2v4, 8053), "--timeout", "1s")
	waitEvent(t, "with the program, for UDP", func(e *event) bool {
		return e.Dst.IP == ext2v4 && e.Dst.Port == 8053 && strings.Contains(e.raw, "strict/Pod/c-none") && strings.Contains(e.raw, `"path":"/tool"`)
	})
}

// TestTrackerInPod runs the unit test of the program lookup, which needs root.
func TestTrackerInPod(t *testing.T) { inPrivilegedPod(t, "process", "TestTracker") }

// TestNodeUntouchedInPod runs the unit test that our rules never end up in the network
// of the node. Here the pod of the test is the node, and it makes namespaces of its own.
func TestNodeUntouchedInPod(t *testing.T) { inPrivilegedPod(t, "datapath", "TestNodeUntouched") }

func inPrivilegedPod(t *testing.T, binary, test string) {
	apply(t, `apiVersion: v1
kind: Pod
metadata:
  name: `+binary+`
  namespace: peers
spec:
  restartPolicy: Never
  hostPID: true
  terminationGracePeriodSeconds: 0
  containers:
    - name: tool
      image: kubeknock-tool:dev
      imagePullPolicy: Never
      command: ["/`+binary+`.test", "-test.v", "-test.run", "^`+test+`$"]
      env:
        - name: PRIVILEGED_TESTS
          value: "1"
      securityContext:
        privileged: true
`)
	defer kubectl(t, "-n", "peers", "delete", "pod", binary, "--wait=false")
	phase := ""
	eventually(t, time.Minute, "the test ends", func() bool {
		phase = kubectl(t, "-n", "peers", "get", "pod", binary, "-o", "jsonpath={.status.phase}")
		return phase == "Succeeded" || phase == "Failed"
	})
	if log := kubectl(t, "-n", "peers", "logs", binary); phase != "Succeeded" || !strings.Contains(log, "--- PASS: "+test) {
		t.Errorf("%s:\n%s", phase, log)
	}
}
