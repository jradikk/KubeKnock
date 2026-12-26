//go:build e2e

// Package e2e tests the installed product on a real k3s cluster. Start it with
// hack/e2e.sh, which refuses clusters that our scripts did not create.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	profile = os.Getenv("PROFILE")
	root    = os.Getenv("ROOT")
)

const (
	agentNS = "kubeknock"
	agentDS = "kubeknock-agent"
	ext1v4  = "198.18.0.2"
	ext2v4  = "198.18.0.3"
	ext1v6  = "fd6b:6e6f:2::2"
	ext2v6  = "fd6b:6e6f:2::3"
)

func run(timeout time.Duration, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, errb.String())
	}
	return out.String(), nil
}

func kubectl(t testing.TB, args ...string) string {
	t.Helper()
	out, err := run(2*time.Minute, "", "kubectl", args...)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

func apply(t testing.TB, yaml string) {
	t.Helper()
	if _, err := run(time.Minute, yaml, "kubectl", "apply", "-f", "-"); err != nil {
		t.Fatal(err)
	}
}

// script runs one of the root-owned helpers in hack/.
func script(t testing.TB, name string, args ...string) string {
	t.Helper()
	out, err := run(6*time.Minute, "", root+"/hack/"+name, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func eventually(t testing.TB, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !ok(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within %s: %s", d, what)
		}
	}
}

type result struct {
	Kind, Peer, To, Err string
	MS                  float64
}

// tool runs the test tool in a pod.
func tool(t testing.TB, pod string, args ...string) string {
	t.Helper()
	ns, name, _ := strings.Cut(pod, "/")
	return kubectl(t, append([]string{"-n", ns, "exec", name, "--", "/tool"}, args...)...)
}

func dial(t testing.TB, pod, network, to string, args ...string) []result {
	t.Helper()
	out := tool(t, pod, append([]string{"dial", "--network", network, "--to", to}, args...)...)
	var rs []result
	for s := bufio.NewScanner(strings.NewReader(out)); s.Scan(); {
		var r result
		if err := json.Unmarshal(s.Bytes(), &r); err != nil {
			t.Fatalf("%q: %v", s.Text(), err)
		}
		rs = append(rs, r)
	}
	return rs
}

// addr returns the pod's IPv4 (6 false) or IPv6 address.
func addr(t testing.TB, ns, selector string, six bool) string {
	t.Helper()
	out := kubectl(t, "-n", ns, "get", "pod", "-l", selector, "-o", "jsonpath={.items[0].status.podIPs[*].ip}")
	for _, a := range strings.Fields(out) {
		if strings.Contains(a, ":") == six {
			return a
		}
	}
	t.Fatalf("%s/%s has no such address: %s", ns, selector, out)
	return ""
}

func clusterIP(t testing.TB, ns, name string, six bool) string {
	t.Helper()
	for _, a := range strings.Fields(kubectl(t, "-n", ns, "get", "svc", name, "-o", "jsonpath={.spec.clusterIPs[*]}")) {
		if strings.Contains(a, ":") == six {
			return a
		}
	}
	t.Fatal("no cluster IP")
	return ""
}

func join(host string, port int) string {
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

type event struct {
	ActionID      int    `json:"action_id"`
	DispositionID int    `json:"disposition_id"`
	Src           ends   `json:"src_endpoint"`
	Dst           ends   `json:"dst_endpoint"`
	Rule          *named `json:"firewall_rule"`
	Metadata      struct {
		Labels []string `json:"labels"`
	} `json:"metadata"`
	raw string
}
type named struct{ Name, UID string }
type ends struct {
	IP       string
	Port     int
	Hostname string
}

// agentPods returns one pod for every node.
func agentPods(t testing.TB) []string {
	t.Helper()
	return strings.Fields(kubectl(t, "-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name="+agentDS, "-o", "jsonpath={.items[*].metadata.name}"))
}

// restartAgents deletes the agents of all nodes. The DaemonSet makes new ones. A
// sidecar cannot be deleted without its pod, so its process is killed.
func restartAgents(t *testing.T) {
	t.Helper()
	if sidecars {
		script(t, "node.sh", "kill-agent")
		return
	}
	kubectl(t, "-n", agentNS, "delete", "pod", "-l", "app.kubernetes.io/name="+agentDS)
}

// agentLog returns the lines of the running agents. Events are on stdout and
// messages on stderr, but the log mixes both.
func agentLog(t testing.TB) (events []event, messages string) {
	t.Helper()
	var msg strings.Builder
	var logs []string
	if sidecars {
		for _, ns := range sidecarNS {
			// Pods that are just starting have no log yet.
			logs = append(logs, kubectl(t, "-n", ns, "logs", "-l", "!none", "-c", agentDS, "--tail=-1", "--ignore-errors", "--max-log-requests=100"))
		}
	} else {
		for _, p := range agentPods(t) {
			logs = append(logs, kubectl(t, "-n", agentNS, "logs", p, "--tail=-1"))
		}
	}
	for _, log := range logs {
		for _, l := range strings.Split(log, "\n") {
			var e event
			if strings.Contains(l, `"class_uid"`) {
				if err := json.Unmarshal([]byte(l), &e); err != nil {
					t.Fatalf("event %q: %v", l, err)
				}
				e.raw = l
				events = append(events, e)
			} else {
				msg.WriteString(l + "\n")
			}
		}
	}
	return events, msg.String()
}

// waitEvent waits for an event for which ok is true.
func waitEvent(t testing.TB, what string, ok func(e *event) bool) *event {
	t.Helper()
	var found *event
	eventually(t, 15*time.Second, "event: "+what, func() bool {
		evs, _ := agentLog(t)
		for i := range evs {
			if ok(&evs[i]) {
				found = &evs[i]
				return true
			}
		}
		return false
	})
	return found
}

func nodeIPs(t testing.TB) (out []string) {
	t.Helper()
	for _, l := range strings.Split(kubectl(t, "get", "node", "-o", `jsonpath={range .items[*]}{.status.addresses[0].address}{"\n"}{end}`), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func nodeIP(t testing.TB) string { t.Helper(); return nodeIPs(t)[0] }

// metric returns the value on every node if all agree, and otherwise all values.
func metric(t testing.TB, line string) string {
	t.Helper()
	var all []string
	same := true
	for _, ip := range nodeIPs(t) {
		out, err := run(10*time.Second, "", "curl", "-s", "-m", "5", "http://"+ip+":9464/metrics")
		if err != nil {
			t.Fatal(err)
		}
		v := ""
		for _, l := range strings.Split(out, "\n") {
			if x, ok := strings.CutPrefix(l, line+" "); ok {
				v = x
			}
		}
		all = append(all, v)
		same = same && v == all[0]
	}
	if same {
		return all[0]
	}
	return strings.Join(all, ",")
}

// setRules replaces the rule file and waits until the agent has loaded it.
func setRules(t testing.TB, yaml, wantMessage string) {
	t.Helper()
	_, before := agentLog(t)
	cm, err := run(time.Minute, "", "kubectl", "-n", agentNS, "create", "configmap", agentDS+"-rules", "--from-literal=rules.yaml="+yaml, "--dry-run=client", "-o", "yaml")
	if err != nil {
		t.Fatal(err)
	}
	// In the name of Helm, or the next upgrade would refuse to change it back.
	if _, err := run(time.Minute, cm, "kubectl", "apply", "--server-side", "--force-conflicts", "--field-manager=helm", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	// The kubelet refreshes the volume when it handles its pod, which this triggers.
	kubectl(t, "-n", agentNS, "annotate", "pod", "-l", "app.kubernetes.io/name="+agentDS, "--overwrite", "test/refresh="+fmt.Sprint(time.Now().UnixNano()))
	eventually(t, 2*time.Minute, wantMessage, func() bool {
		_, now := agentLog(t)
		return strings.Count(now, wantMessage) >= strings.Count(before, wantMessage)+len(nodeIPs(t))
	})
	time.Sleep(time.Second) // the pods follow within one pass
}

func baseRules(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile("testdata/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// perNode returns a metric of the agent on every node.
func perNode(t testing.TB, name string) (out []float64) {
	t.Helper()
	for _, v := range strings.Split(metric(t, name), ",") {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			t.Fatalf("%s: %q", name, v)
		}
		out = append(out, f)
	}
	return out
}

// cleanSlate removes the product and its data, whatever an earlier test has left.
func cleanSlate(t testing.TB) {
	t.Helper()
	for _, release := range []string{agentDS, "kubeknock-server"} {
		if _, err := run(20*time.Second, "", "helm", "status", release, "-n", agentNS); err == nil {
			if _, err := run(3*time.Minute, "", "helm", "uninstall", release, "-n", agentNS, "--wait"); err != nil {
				t.Fatal(err)
			}
		}
	}
	kubectl(t, "delete", "namespace", agentNS, "kubeknock-db", "kubeknock-idp", "--ignore-not-found", "--timeout=110s")
	if sidecars { // they stay until their pods are created again
		sidecars = false
		recreate(t)
	}
}
