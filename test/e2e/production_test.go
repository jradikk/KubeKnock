//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// sampleClient uses the example of the integration guide as a person with a limited
// role would.
func sampleClient(t *testing.T) {
	d := t.TempDir()
	if _, err := run(2*time.Minute, "", "go", "build", "-o", d+"/integration", root+"/examples/integration"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d+"/token", []byte(idToken(t, "ada", "kubeknock")), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBEKNOCK_URL", "https://"+nodeIP(t)+":30080")
	t.Setenv("KUBEKNOCK_CA_FILE", caFile())
	t.Setenv("USER_TOKEN_FILE", d+"/token")
	client := func(args ...string) string {
		t.Helper()
		out, err := run(30*time.Second, "", d+"/integration", args...)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	// Each on a port that no other test uses.
	for port, decide := range map[int][]string{8111: {"approve", "", "600s"}, 8112: {"deny", ""}} {
		a := background(t, "strict/c-none", "tcp4", join(ext1v4, port), "60s")
		waitRequest(t, "c-none", port)
		for _, l := range strings.Split(client("pending"), "\n") {
			var r request
			if err := json.Unmarshal([]byte(l), &r); err != nil {
				t.Fatal(l, err)
			}
			if r.Namespace != "strict" {
				t.Errorf("ada sees %s", l)
			}
			if r.Port == port {
				decide[1] = r.ID
			}
		}
		state := client(decide...)
		res := <-a.ch
		if want := map[string]string{"approve": "REQUEST_STATE_ALLOWED", "deny": "REQUEST_STATE_DENIED"}[decide[0]]; state != want || (res.Kind == "timeout") {
			t.Errorf("%v: %s, connection %+v", decide, state, res)
		}
	}
	if b, _ := json.Marshal(api(t, "GET", "audit?limit=20", nil)); !strings.Contains(string(b), "from the sample client") || !strings.Contains(string(b), `"actor":"ada"`) {
		t.Errorf("the audit log does not name the person: %s", b)
	}
}

// highAvailability runs two servers. Every change is made through a chosen one, so
// that one of the two is never the one that the agent talks to.
// forward makes a port of a pod reachable from here, until the test ends.
func forward(t *testing.T, pod string, port int) string {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	c := exec.CommandContext(ctx, "kubectl", "-n", agentNS, "port-forward", "pod/"+pod, fmt.Sprint(":", port))
	out, err := c.StdoutPipe()
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		stop()
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(); _ = c.Wait() })
	timer := time.AfterFunc(20*time.Second, stop) // ends the reading below
	defer timer.Stop()
	line, err := bufio.NewReader(out).ReadString('\n')
	_, rest, ok := strings.Cut(line, "Forwarding from ")
	if err != nil || !ok {
		t.Fatalf("port-forward to %s: %q %v", pod, line, err)
	}
	addr, _, _ := strings.Cut(rest, " ->")
	return addr
}

// rollingRestart replaces the only server while a client connects again and again, as an
// upgrade does. Not one of its requests may fail or hang.
func rollingRestart(t *testing.T) {
	token := admin(t)
	stop, done := make(chan struct{}), make(chan struct{})
	var n int
	var failed []string
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
			out, err := run(20*time.Second, "", "curl", "-sS", "-m", "5", "--local-port", freshPort(), "--cacert", caFile(), "-o", "/dev/null", "-w", "%{http_code}", "-H", "Authorization: Bearer "+token, "https://"+nodeIP(t)+":30080/api/v1/rules?limit=1")
			if n++; err != nil || out != "200" {
				failed = append(failed, fmt.Sprint(time.Now().Format(time.TimeOnly), " ", out, " ", err))
			}
		}
	}()
	kubectl(t, "-n", agentNS, "rollout", "restart", serverDeploy)
	kubectl(t, "-n", agentNS, "rollout", "status", serverDeploy, "--timeout=115s")
	time.Sleep(10 * time.Second) // until the old one is gone
	close(stop)
	<-done
	t.Logf("%d requests, %d failed", n, len(failed))
	if len(failed) > 0 || n < 50 {
		t.Errorf("failed: %v", failed)
	}
	serverPush2(t, "after-rolling")
}

func highAvailability(t *testing.T) {
	scale(t, agentNS, serverDeploy, 2)
	defer scale(t, agentNS, serverDeploy, 1)
	pods := func() []string {
		return strings.Fields(kubectl(t, "-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/name=kubeknock-server", "--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].metadata.name}"))
	}
	list := pods()
	if len(list) != 2 {
		t.Fatal("servers: ", list)
	}
	node, token := nodeIP(t), admin(t)
	forwards := map[string]string{} // this machine may have no route to the pods
	for _, p := range list {
		forwards[p] = forward(t, p, 8080)
	}
	via := func(pod, method, path string, body any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(body)
		out, err := run(20*time.Second, string(b), "curl", "-sSf", "-m", "15", "--cacert", caFile(), "--connect-to", node+":30080:"+forwards[pod], "-X", method,
			"-H", "Authorization: Bearer "+token, "-H", "Content-Type: application/json", "-d", "@-", "https://"+node+":30080/api/v1/"+path)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		_ = json.Unmarshal([]byte(out), &m)
		return m
	}
	works := func(want bool) func() bool {
		return func() bool {
			return (dial(t, "strict/c-cidr", "tcp4", join(ext2v4, 8101), "--timeout", "1s")[0].Kind == "ok") == want
		}
	}
	for i, p := range list {
		start := time.Now()
		r := via(p, "POST", "rules", map[string]any{"rule": ruleFor("c-cidr", fmt.Sprint("through-", i), "198.18.0.3/32")})
		eventually(t, 5*time.Second, "a rule made on "+p, works(true))
		t.Logf("through %s: works after %s", p, time.Since(start).Round(10*time.Millisecond))
		via(p, "DELETE", "rules/"+fmt.Sprint(r["id"])+"?revision="+fmt.Sprint(r["revision"]), nil)
		eventually(t, 5*time.Second, "its removal", works(false))
	}
	for i, p := range list {
		port := 8113 + i
		a := background(t, "strict/c-cidr", "tcp4", join(ext2v4, port), "60s")
		r := waitRequest(t, "c-cidr", port)
		via(p, "POST", "requests/"+r.ID+"/decide", map[string]any{"action": "ACTION_ALLOW", "always": true})
		a.ends(t, 5*time.Second, "ok")
	}
	// Either may fail, also the one that the agent talks to.
	for i := range 2 {
		kubectl(t, "-n", agentNS, "delete", "pod", pods()[0], "--grace-period=0", "--force")
		stillAllowed(t)
		if r := dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0]; r.Kind == "ok" {
			t.Error("not enforced while a server is missing")
		}
		eventually(t, 20*time.Second, "the other server answers", func() bool { code, _ := call(t, "GET", "rules", nil, token); return code == 200 })
		serverPush2(t, fmt.Sprint("after-failure-", i))
		rollout(t, serverDeploy)
	}
}
