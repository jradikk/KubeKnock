//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// These tests run as a part of TestServer, with onUnmatched: hold. Each uses its own
// destination, because an answer for one stays in force for the others.

var holdSteps = []struct {
	name string
	fn   func(*testing.T)
}{
	{"ApprovalReleases", approvalReleases}, {"DenialRejects", denialRejects}, {"ApprovedAfterTimeout", approvedAfterTimeout},
	{"TemporaryRuleEnds", temporaryRuleEnds}, {"UDP", holdUDP}, {"Ingress", holdIngress}, {"BothSides", bothSides}, {"PermissiveNeverHolds", permissiveNeverHolds},
	{"ReplicasMakeOneRequest", replicasMakeOne}, {"PortScan", portScan}, {"RestartsKeepRequests", restartsKeep}, {"SevenDays", sevenDays},
}

// ask is a connection that runs in the background.
type ask struct {
	start time.Time
	ch    chan result
}

func background(t *testing.T, pod, network, to, timeout string) *ask {
	t.Helper()
	a := &ask{time.Now(), make(chan result, 1)}
	ns, name, _ := strings.Cut(pod, "/")
	go func() {
		out, err := run(3*time.Minute, "", "kubectl", "-n", ns, "exec", name, "--", "/tool", "dial", "--network", network, "--to", to, "--timeout", timeout)
		var r result
		if err != nil || json.Unmarshal([]byte(strings.TrimSpace(out)), &r) != nil {
			r = result{Kind: "error", Err: fmt.Sprint(out, err)}
		}
		a.ch <- r
	}()
	return a
}

func (a *ask) waits(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case r := <-a.ch:
		t.Fatalf("the connection did not wait: %+v", r)
	case <-time.After(d):
	}
}

func (a *ask) ends(t *testing.T, d time.Duration, kind string) result {
	t.Helper()
	select {
	case r := <-a.ch:
		if r.Kind != kind {
			t.Fatalf("got %+v, want %s", r, kind)
		}
		return r
	case <-time.After(d):
		t.Fatalf("the connection still waits after %s", d)
		return result{}
	}
}

type request struct {
	ID, Namespace, State string
	Workload             struct{ Kind, Name string }
	Port                 int
	Attempts             string
	Peer                 map[string]any
	LastPeer             struct{ Address string }
}

func requests(t testing.TB, ok func(*request) bool) (out []request) {
	t.Helper()
	b, err := json.Marshal(api(t, "GET", "requests?limit=1000&cluster="+cluster, nil)["requests"])
	if err != nil {
		t.Fatal(err)
	}
	var all []request
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		if ok(&r) {
			out = append(out, r)
		}
	}
	return out
}

// waitRequest waits for the only pending request of a workload for a port, and for an
// address if one is given.
func waitRequest(t testing.TB, workload string, port int, to ...string) *request {
	t.Helper()
	var got []request
	eventually(t, 15*time.Second, fmt.Sprintf("a request of %s for port %d", workload, port), func() bool {
		got = requests(t, func(r *request) bool {
			return r.Workload.Name == workload && r.Port == port && (len(to) == 0 || r.LastPeer.Address == to[0])
		})
		return len(got) > 0
	})
	if len(got) != 1 {
		t.Fatalf("%d requests instead of one: %+v", len(got), got)
	}
	return &got[0]
}

func decide(t testing.TB, r *request, what map[string]any) {
	t.Helper()
	api(t, "POST", "requests/"+r.ID+"/decide", what)
}

func approvalReleases(t *testing.T) {
	check := streams(t) // other connections go on meanwhile
	a := background(t, "strict/c-none", "tcp4", join(ext1v4, 8443), "60s")
	r := waitRequest(t, "c-none", 8443)
	a.waits(t, 8*time.Second) // longer than the first retransmissions of the SYN
	expect(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), open)
	if r = waitRequest(t, "c-none", 8443); r.Attempts != "1" {
		t.Errorf("one connection was counted as %s attempts", r.Attempts)
	}
	waitEvent(t, "held", func(e *event) bool {
		return e.Dst.IP == ext1v4 && e.Dst.Port == 8443 && strings.Contains(e.raw, "strict/Pod/c-none")
	})

	// With the command line client, as an approver without the UI would do it.
	f := t.TempDir() + "/token"
	if err := os.WriteFile(f, []byte(admin(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBEKNOCK_SERVER", "https://"+nodeIP(t)+":30080")
	t.Setenv("KUBEKNOCK_CA_FILE", caFile())
	t.Setenv("KUBEKNOCK_TOKEN_FILE", f)
	out, err := run(20*time.Second, "", root+"/bin/kubeknock", "approve", "-always", "-comment", "e2e", r.ID[:8])
	if err != nil {
		t.Fatal(err)
	}
	decided := time.Now()
	res := a.ends(t, 5*time.Second, "ok")
	t.Logf("%s: released %s after the decision, after waiting %.1f s in total", strings.TrimSpace(out), time.Since(decided).Round(time.Millisecond), res.MS/1000)
	expect(t, "strict/c-none", "tcp4", join(ext1v4, 8443), open)
	check()
}

func denialRejects(t *testing.T) {
	a := background(t, "strict/c-none", "tcp4", join(ext2v4, 8443), "60s")
	r := waitRequest(t, "c-none", 8443)
	a.waits(t, 2*time.Second)
	decide(t, r, map[string]any{"action": "ACTION_DENY", "always": true})
	select {
	case res := <-a.ch:
		if res.Kind == "ok" || res.Kind == "timeout" {
			t.Errorf("a denied connection must fail at once: %+v", res)
		}
	case <-time.After(5 * time.Second):
		t.Error("the denied connection still waits")
	}
	expect(t, "strict/c-none", "tcp4", join(ext2v4, 8443), closed)
}

func approvedAfterTimeout(t *testing.T) {
	to := join(ext2v4, 8080)
	background(t, "strict/c-none", "tcp4", to, "2s").ends(t, 20*time.Second, "timeout") // never a reset
	r := waitRequest(t, "c-none", 8080, ext2v4)
	background(t, "strict/c-none", "tcp4", to, "2s").ends(t, 20*time.Second, "timeout")
	eventually(t, 10*time.Second, "both attempts are counted on one request", func() bool { return waitRequest(t, "c-none", 8080, ext2v4).Attempts == "2" })
	decide(t, r, map[string]any{"action": "ACTION_ALLOW", "period": "10s"})
	eventually(t, 3*time.Second, "the next attempt works", func() bool { return dial(t, "strict/c-none", "tcp4", to, "--timeout", "1s")[0].Kind == "ok" })
}

// temporaryRuleEnds goes on where approvedAfterTimeout stopped.
func temporaryRuleEnds(t *testing.T) {
	to := join(ext2v4, 8080)
	eventually(t, 40*time.Second, "the rule has ended", func() bool { return dial(t, "strict/c-none", "tcp4", to, "--timeout", "1s")[0].Kind == "timeout" })
	r := waitRequest(t, "c-none", 8080, ext2v4)
	api(t, "POST", "requests/"+r.ID+"/dismiss", map[string]any{"comment": "e2e"})
	if n := requests(t, func(x *request) bool { return x.ID == r.ID }); len(n) != 0 {
		t.Error("a dismissed request is still pending")
	}
	background(t, "strict/c-none", "tcp4", to, "2s").ends(t, 20*time.Second, "timeout")
	if n := waitRequest(t, "c-none", 8080, ext2v4); n.ID == r.ID {
		t.Error("the next attempt must open a new request")
	}
}

func holdUDP(t *testing.T) {
	a := background(t, "strict/c-none", "udp4", join(ext1v4, 8053), "25s")
	r := waitRequest(t, "c-none", 8053)
	a.waits(t, 2*time.Second)
	decide(t, r, map[string]any{"action": "ACTION_ALLOW", "always": true})
	a.ends(t, 5*time.Second, "ok")
}

func holdIngress(t *testing.T) {
	to := join(addr(t, "gated", "app=server", false), 9090)
	a := background(t, "peers/client", "tcp4", to, "9s") // ztunnel gives up after 10 s
	r := waitRequest(t, "server", 9090)
	decide(t, r, map[string]any{"action": "ACTION_ALLOW", "period": "12s"})
	a.ends(t, 8*time.Second, "ok")
	eventually(t, 60*time.Second, "the rule has ended", func() bool { return dial(t, "peers/client", "tcp4", to, "--timeout", "1s")[0].Kind != "ok" })
}

func bothSides(t *testing.T) {
	to := join(addr(t, "gated", "app=server", false), 9090)
	a := background(t, "strict/c-none", "tcp4", to, "9s")
	var r []request
	eventually(t, 8*time.Second, "the request of the client", func() bool {
		r = requests(t, func(x *request) bool { return x.Workload.Name == "c-none" && x.Port == 9090 })
		return len(r) == 1
	})
	decide(t, &r[0], map[string]any{"action": "ACTION_ALLOW", "always": true, "bothSides": true})
	a.ends(t, 8*time.Second, "ok")
}

func permissiveNeverHolds(t *testing.T) {
	for _, to := range []string{join(ext1v4, 8080), join(ext2v4, 8443)} {
		if r := dial(t, "peers/client", "tcp4", to)[0]; r.Kind != "ok" || r.MS > 1000 {
			t.Errorf("%s: %+v", to, r)
		}
	}
	if n := requests(t, func(r *request) bool { return r.Namespace == "peers" }); len(n) != 0 {
		t.Errorf("requests of a permissive namespace: %+v", n)
	}
}

func replicasMakeOne(t *testing.T) {
	const n = 40 // what one node has room for; the unit tests use 100
	apply(t, fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: many
  namespace: strict
spec:
  replicas: %d
  selector:
    matchLabels:
      app: many
  template:
    metadata:
      labels:
        app: many
    spec:
      terminationGracePeriodSeconds: 0
      automountServiceAccountToken: false
      containers:
        - name: tool
          image: kubeknock-tool:dev
          imagePullPolicy: Never
          args: ["serve", "--first", "%s:8099"]
`, n, ext1v4))
	defer kubectl(t, "-n", "strict", "delete", "deployment", "many", "--wait=true")
	kubectl(t, "-n", "strict", "rollout", "status", "deployment/many", "--timeout=110s")
	eventually(t, 60*time.Second, "every replica is counted on one request", func() bool {
		var got int
		fmt.Sscan(waitRequest(t, "many", 8099).Attempts, &got)
		return got >= n
	})
}

func portScan(t *testing.T) {
	const own = 500
	t.Log(tool(t, "strict/c-udp", "scan", "--host", ext1v4, "--from", "10000", "--n", "900"))
	var list []request
	eventually(t, 30*time.Second, "the scan is grouped", func() bool {
		list = requests(t, func(r *request) bool { return r.Workload.Name == "c-udp" && r.Port == 0 })
		return len(list) == 1
	})
	if n := len(requests(t, func(r *request) bool { return r.Workload.Name == "c-udp" })); n > own+1 {
		t.Errorf("a port scan opened %d requests", n)
	}
	if code, _ := call(t, "POST", "requests/"+list[0].ID+"/decide", map[string]any{"action": "ACTION_ALLOW"}, admin(t)); code == 200 {
		t.Error("the grouped item was approved")
	}
	// The scanner is still able to use what it may, and nobody else notices.
	expect(t, "strict/c-udp", "udp4", join(addr(t, "peers", "app=web", false), 8053), open)
	stillAllowed(t)
}

func stillAllowed(t *testing.T) {
	t.Helper()
	expect(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), open)
	expect(t, "peers/client", "tcp4", join(ext1v4, 8080), open)
}

func restartsKeep(t *testing.T) {
	to := join(ext1v4, 9443)
	a := background(t, "strict/c-expired", "tcp4", to, "100s")
	r := waitRequest(t, "c-expired", 9443)
	scale(t, agentNS, serverDeploy, 0)
	a.waits(t, 3*time.Second)
	restartAgents(t) // held packets are lost; the retransmission is held again
	ready(t)
	stillAllowed(t)
	// Tried for the first time while the server is away.
	background(t, "strict/c-expired", "tcp4", join(ext1v4, 9444), "2s").ends(t, 20*time.Second, "timeout")
	scale(t, agentNS, serverDeploy, 1)
	eventually(t, 40*time.Second, "the attempt is reported", func() bool { // agents wait up to 15 s before they connect again
		return len(requests(t, func(r *request) bool { return r.Workload.Name == "c-expired" && r.Port == 9444 })) == 1
	})
	if n := waitRequest(t, "c-expired", 9443); n.ID != r.ID {
		t.Error("the restart opened another request")
	}
	decide(t, r, map[string]any{"action": "ACTION_DENY", "always": true})
	select {
	case res := <-a.ch:
		if res.Kind == "timeout" || res.Kind == "ok" {
			t.Errorf("%+v", res)
		}
	case <-time.After(70 * time.Second): // until the next retransmission
		t.Error("the connection still waits after the decision")
	}
}

// sevenDays moves the times in the database, as if the request had waited so long.
func sevenDays(t *testing.T) {
	r := waitRequest(t, "c-expired", 9444)
	kubectl(t, "-n", "kubeknock-db", "exec", "postgres-0", "--", "psql", "-U", "postgres", "-d", "kubeknock", "-v", "ON_ERROR_STOP=1", "-c",
		"UPDATE requests SET first_seen = first_seen - interval '7 days', last_seen = last_seen - interval '7 days' WHERE state = 1")
	kubectl(t, "-n", agentNS, "rollout", "restart", serverDeploy) // whatever runs at the start must not close it either
	rollout(t, serverDeploy)
	time.Sleep(12 * time.Second) // one poll interval
	n := waitRequest(t, "c-expired", 9444)
	if n.ID != r.ID {
		t.Fatal("the request was replaced")
	}
	a := background(t, "strict/c-expired", "tcp4", join(ext1v4, 9444), "60s")
	eventually(t, 15*time.Second, "counted on the old request", func() bool { m := waitRequest(t, "c-expired", 9444); return m.ID == r.ID && m.Attempts != n.Attempts })
	a.waits(t, 3*time.Second)
}
