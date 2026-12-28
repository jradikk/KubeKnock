//go:build e2e

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// These tests run after the file-based ones. They install the server, connect the
// agents to it and check the same rules again, now sent by the server.

const (
	serverDeploy = "deploy/kubeknock-server"
	cluster      = "e2e"
)

// caFile has the root certificate of the API and of the identity provider.
func caFile() string { return root + "/.state/" + profile + "/ca.crt" }

// freshPort is a source port that was not used before. The tests connect from the node
// itself. When Kubernetes rejects such a connection, because no server is ready, Linux
// remembers it for two minutes, and refuses the next one from the same port even if the
// server is ready by then. Connections from elsewhere do not have this problem.
func freshPort() string { return fmt.Sprint(11000 + lastPort.Add(1)%11000) }

var lastPort atomic.Uint64

func init() { lastPort.Store(uint64(time.Now().Unix()) * 10) } // not those of a run just before

// call uses the public API and returns the status code and the body.
func call(t testing.TB, method, path string, body any, token string) (int, map[string]any) {
	t.Helper()
	args := []string{"-s", "-m", "15", "--local-port", freshPort(), "--cacert", caFile(), "-w", "\n%{http_code}", "-X", method, "-H", "Content-Type: application/json"}
	if token != "" {
		args = append(args, "-H", "Authorization: Bearer "+token)
	}
	in := ""
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		in, args = string(b), append(args, "-d", "@-")
	}
	out, err := run(20*time.Second, in, "curl", append(args, "https://"+serverIP(t)+":30080/api/v1/"+path)...)
	if err != nil {
		t.Fatal(method, path, err)
	}
	i := strings.LastIndex(out, "\n")
	var code int
	fmt.Sscan(out[i+1:], &code)
	m := map[string]any{}
	_ = json.Unmarshal([]byte(out[:i]), &m)
	for k, v := range m { // the API writes empty lists; nil is easier to test
		if l, ok := v.([]any); ok && len(l) == 0 {
			delete(m, k)
		}
	}
	return code, m
}

// serverConfig is the kubeconfig of the cluster with the server, also within inB. It
// changes nothing, because connections may be starting in the background.
func serverConfig() string { return strings.TrimSuffix(os.Getenv("KUBECONFIG"), "-b") }

func serverIP(t testing.TB) string {
	t.Helper()
	return kubectl(t, "--kubeconfig", serverConfig(), "get", "node", "-o", "jsonpath={.items[0].status.addresses[0].address}")
}

func admin(t testing.TB) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(kubectl(t, "--kubeconfig", serverConfig(), "-n", agentNS, "get", "secret", "kubeknock-server-admin", "-o", "jsonpath={.data.token}"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// api calls as the admin and fails the test unless the server accepts.
func api(t testing.TB, method, path string, body any) map[string]any {
	t.Helper()
	code, m := call(t, method, path, body, admin(t))
	if code != 200 {
		t.Fatalf("%s %s: %d %v", method, path, code, m)
	}
	return m
}

func rollout(t *testing.T, what string) {
	t.Helper()
	kubectl(t, "-n", agentNS, "rollout", "status", what, "--timeout=110s")
	apiAnswers(t, what)
}

// apiAnswers waits until the node port leads to the new pod of the server. That takes a
// moment longer than the pod itself.
func apiAnswers(t *testing.T, what string) {
	t.Helper()
	if what != serverDeploy {
		return
	}
	in := 0
	eventually(t, 30*time.Second, "the API answers", func() bool {
		if _, err := run(5*time.Second, "", "curl", "-s", "-m", "3", "--local-port", freshPort(), "-o", "/dev/null", "--cacert", caFile(), "https://"+nodeIP(t)+":30080/"); err != nil {
			in = 0
			return false
		}
		in++
		return in == 3 // the old pod may still answer once
	})
}

func TestServer(t *testing.T) {
	for _, s := range []struct {
		name string
		fn   func(*testing.T)
	}{
		{"Install", serverInstall}, {"Import", serverImport},
		{"Rules", TestRules}, {"Hostnames", TestHostnames}, {"AcrossNodes", TestAcrossNodes}, {"DeniedNeverArrives", TestDeniedNeverArrives}, {"Program", TestProgram}, {"FirstPacket", TestFirstPacket},
		{"Inventory", serverInventory}, {"PushAndHistory", serverPush}, {"API", serverAPI}, {"Impostors", serverImpostors},
		{"Revoke", serverRevoke}, {"ServerDown", serverDown}, {"NetworkCut", networkCut}, {"Certificates", certificates}, {"ControllerRestart", controllerRestart}, {"LogExport", logExport}, {"DatabaseConnectionsLost", databaseConnectionsLost}, {"DatabaseUnreachable", databaseUnreachable}, {"DatabaseDown", databaseDown}, {"ServerRestartKeepsCA", serverRestart},
		{"Hold", func(t *testing.T) {
			for _, s := range holdSteps {
				t.Run(s.name, s.fn)
			}
		}},
		{"Access", func(t *testing.T) {
			for _, s := range accessSteps {
				t.Run(s.name, s.fn)
			}
		}},
		{"SampleClient", sampleClient}, {"RollingRestart", rollingRestart}, {"HighAvailability", highAvailability}, {"Uninstall", serverUninstall},
	} {
		if !t.Run(s.name, s.fn) {
			t.Fatal("stopped: the next steps need this one")
		}
	}
}

func serverInstall(t *testing.T) {
	script(t, "deploy.sh", profile, "server")
	helm(t, "defaults.onUnmatched=deny") // until "ServerRestartKeepsCA" sets the default again
	ready(t)
	rollout(t, "deploy/kubeknock-agent-controller")
	eventually(t, 30*time.Second, "the agent is connected", func() bool { return metric(t, "kubeknock_agent_server_connected") == "1" })
	if s := kubectl(t, "-n", agentNS, "get", "configmap", "-o", "name"); strings.Contains(s, "kubeknock-agent-rules") {
		t.Error("the rule file is still installed")
	}
}

func serverImport(t *testing.T) {
	q := map[string]any{"content": baseRules(t), "dryRun": true, "comment": "e2e"}
	planned := api(t, "POST", "import", q)
	if r := api(t, "GET", "rules?cluster="+cluster, nil); r["rules"] != nil {
		t.Fatalf("a dry run created rules: %v", r)
	}
	expect(t, "strict/c-none", "tcp4", join(ext1v4, 8080), open) // no rules and modes yet: permissive
	q["dryRun"] = false
	done := api(t, "POST", "import", q)
	if a, b := fmt.Sprint(planned["created"]), fmt.Sprint(done["created"]); a != b || done["created"] == nil {
		t.Errorf("planned %s, did %s", a, b)
	}
	eventually(t, 10*time.Second, "imported rules are enforced", func() bool { return dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080))[0].Kind != "ok" })
	if r := api(t, "POST", "import", q); r["created"] != nil || r["updated"] != nil {
		t.Errorf("the second import changed something: %v", r)
	}
}

func serverInventory(t *testing.T) {
	eventually(t, 20*time.Second, "all workloads are known", func() bool {
		b, _ := json.Marshal(api(t, "GET", "clusters/"+cluster+"/workloads", nil))
		s := string(b)
		return strings.Contains(s, `"name":"web"`) && strings.Contains(s, `"name":"c-none"`) && strings.Contains(s, "RESTRICTIVE") && strings.Contains(s, "PERMISSIVE")
	})
	eventually(t, 20*time.Second, "every agent reported its pods", func() bool { // with its next poll
		agents, _ := api(t, "GET", "clusters/"+cluster+"/agents", nil)["agents"].([]any)
		n := 0.0
		for _, a := range agents {
			x, _ := a.(map[string]any)["podsProtected"].(float64)
			n += x
		}
		return len(agents) == len(nodeIPs(t)) && n >= 10
	})
}

func ruleFor(client, name, cidr string) map[string]any {
	return map[string]any{"name": name, "scope": map[string]any{"cluster": cluster, "namespace": "strict", "workload": map[string]any{"kind": "Pod", "name": client}},
		"direction": "DIRECTION_EGRESS", "peer": map[string]any{"cidr": cidr}, "action": "ACTION_ALLOW"}
}

// serverPush checks that changes arrive much sooner than the poll interval of 10 s.
func serverPush(t *testing.T) {
	to := join(ext1v4, 8080)
	within := func(what string, want bool) {
		t.Helper()
		start := time.Now()
		eventually(t, 5*time.Second, what, func() bool { return (dial(t, "strict/c-none", "tcp4", to)[0].Kind == "ok") == want })
		t.Logf("%s: seen after %s", what, time.Since(start).Round(10*time.Millisecond))
	}
	r := api(t, "POST", "rules", map[string]any{"rule": ruleFor("c-none", "pushed", "198.18.0.0/24"), "comment": "first"})
	id, _ := r["id"].(string)
	within("a new rule", open)
	r["action"] = "ACTION_DENY"
	r2 := api(t, "PUT", "rules/"+url.PathEscape(id), map[string]any{"rule": r, "comment": "second"})
	within("a changed rule", closed)
	if code, _ := call(t, "PUT", "rules/"+url.PathEscape(id), map[string]any{"rule": r}, admin(t)); code != 409 {
		t.Errorf("an update of an old revision got %d", code)
	}
	r3 := api(t, "POST", "rules/"+url.PathEscape(id)+"/rollback", map[string]any{"revision": r2["revision"], "toRevision": r["revision"], "comment": "back"})
	within("a rollback", open)
	api(t, "DELETE", "rules/"+url.PathEscape(id)+"?comment=done&revision="+fmt.Sprint(r3["revision"]), nil)
	within("a deleted rule", closed)
	revs, _ := api(t, "GET", "rules/"+url.PathEscape(id)+"/revisions", nil)["revisions"].([]any)
	if len(revs) != 4 {
		t.Errorf("history: %v", revs)
	}
	if b, _ := json.Marshal(api(t, "GET", "audit", nil)); !strings.Contains(string(b), "done") {
		t.Errorf("the audit log has no reason for the deletion: %s", b)
	}
}

func serverAPI(t *testing.T) {
	for _, token := range []string{"", "wrong", strings.Repeat("x", 48)} {
		for _, p := range []string{"rules", "audit", "export?cluster=" + cluster} {
			if code, _ := call(t, "GET", p, nil, token); code != 401 {
				t.Errorf("GET %s with the token %q: %d", p, token, code)
			}
		}
	}
	yaml, _ := api(t, "GET", "export?cluster="+cluster, nil)["content"].(string)
	if r := api(t, "POST", "import", map[string]any{"content": yaml}); r["created"] != nil || r["updated"] != nil {
		t.Errorf("importing the export changed something: %v", r)
	}
	// All or nothing.
	bad := strings.Replace(yaml, "name: service", "name: service-new", 1) + "\n---\nkind: Nonsense\n"
	if code, _ := call(t, "POST", "import", map[string]any{"content": bad}, admin(t)); code != 400 {
		t.Errorf("a bad import got %d", code)
	}
	if b, _ := json.Marshal(api(t, "GET", "rules?cluster="+cluster, nil)); strings.Contains(string(b), "service-new") {
		t.Error("a part of a bad import was stored")
	}
}

// serverImpostors tries to become an agent from an ordinary pod.
func serverImpostors(t *testing.T) {
	ca := kubectl(t, "-n", agentNS, "get", "configmap", "kubeknock-agent-server-ca", "-o", "jsonpath={.data.ca\\.crt}")
	cm, err := run(time.Minute, "", "kubectl", "-n", "peers", "create", "configmap", "impostor", "--from-literal=ca.crt="+ca, "--dry-run=client", "-o", "yaml")
	if err != nil {
		t.Fatal(err)
	}
	apply(t, cm+`---
apiVersion: v1
kind: Pod
metadata:
  name: impostor
  namespace: peers
spec:
  terminationGracePeriodSeconds: 0
  containers:
    - name: tool
      image: kubeknock-tool:dev
      imagePullPolicy: Never
      args: ["serve"]
      volumeMounts:
        - name: ca
          mountPath: /ca
        - name: token
          mountPath: /token
  volumes:
    - name: ca
      configMap:
        name: impostor
    - name: token
      projected:
        sources:
          - serviceAccountToken:
              audience: kubeknock-server
              expirationSeconds: 600
              path: token
`)
	defer kubectl(t, "-n", "peers", "delete", "pod/impostor", "configmap/impostor", "--wait=false")
	kubectl(t, "-n", "peers", "wait", "pod", "impostor", "--for=condition=Ready", "--timeout=60s")
	server := "kubeknock-server-agents.kubeknock.svc:8443"
	for _, c := range [][]string{
		{"--token-file", "/token/token", "--cluster", cluster}, // signed by the cluster, but of another ServiceAccount
		{"--token-file", "/token/token", "--cluster", cluster, "--role", "ROLE_CONTROLLER"},
		{"--token-file", "/token/token", "--cluster", "other"},
		{"--token-file", "/var/run/secrets/kubernetes.io/serviceaccount/token", "--cluster", cluster}, // for another audience
	} {
		out := tool(t, "peers/impostor", append([]string{"enroll", "--server", server, "--ca-file", "/ca/ca.crt"}, c...)...)
		if !strings.Contains(out, `"enrolled":false`) || !strings.Contains(out, "PermissionDenied") {
			t.Errorf("%v: %s", c, out)
		}
	}
	// A server with another root is not trusted.
	out := tool(t, "peers/impostor", "enroll", "--server", server, "--ca-file", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt", "--token-file", "/token/token", "--cluster", cluster)
	if !strings.Contains(out, "unknown authority") {
		t.Errorf("a wrong root certificate: %s", out)
	}
}

func serverRevoke(t *testing.T) {
	id, _ := api(t, "GET", "clusters/"+cluster+"/agents", nil)["agents"].([]any)[0].(map[string]any)["identity"].(string)
	before := metric(t, "kubeknock_agent_certificate_expiry_timestamp_seconds")
	time.Sleep(1100 * time.Millisecond) // certificates count in seconds
	api(t, "POST", "clusters/"+cluster+"/revoke", map[string]any{"identity": id, "comment": "e2e"})
	// Its ServiceAccount is still valid, so it gets a new certificate.
	eventually(t, 40*time.Second, "the agent has a new certificate", func() bool {
		return metric(t, "kubeknock_agent_certificate_expiry_timestamp_seconds") != before && metric(t, "kubeknock_agent_server_connected") == "1"
	})
	stillEnforced(t)
}

func scale(t *testing.T, ns, what string, n int) {
	t.Helper()
	kubectl(t, "-n", ns, "scale", what, fmt.Sprintf("--replicas=%d", n))
	if n == 0 {
		return
	}
	kubectl(t, "-n", ns, "rollout", "status", what, "--timeout=110s")
	apiAnswers(t, what)
}

func serverDown(t *testing.T) {
	scale(t, agentNS, serverDeploy, 0)
	eventually(t, time.Minute, "the agent notices", func() bool { return metric(t, "kubeknock_agent_server_connected") == "0" })
	stillEnforced(t)
	restartAgents(t) // starts again with the saved rules only
	ready(t)
	stillEnforced(t)
	expect(t, "strict/c-service", "tcp4", join(clusterIP(t, "peers", "web", false), 80), open)
	if _, msg := agentLog(t); !strings.Contains(msg, "rules loaded") {
		t.Error("the agent did not load its saved rules")
	}
	if out := script(t, "node.sh", "cache-mode"); strings.TrimSpace(out) != "600" {
		t.Errorf("mode of the saved rules: %q", out)
	}
	scale(t, agentNS, serverDeploy, 1)
	eventually(t, time.Minute, "connected again", func() bool { return metric(t, "kubeknock_agent_server_connected") == "1" })
	serverPush2(t, "after-outage")
}

// serverPush2 proves that changes arrive, with a rule that it removes again.
func serverPush2(t *testing.T, name string) {
	t.Helper()
	rule := ruleFor("c-none", name, "198.18.0.0/24")
	rule["ports"] = []any{map[string]any{"protocol": "PROTOCOL_TCP", "port": 8080}} // or it would answer open requests for other ports
	r := api(t, "POST", "rules", map[string]any{"rule": rule})
	allowed := func(want bool) func() bool {
		return func() bool { return (dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080))[0].Kind == "ok") == want }
	}
	eventually(t, 15*time.Second, "a new rule arrives", allowed(true))
	api(t, "DELETE", "rules/"+url.PathEscape(fmt.Sprint(r["id"]))+"?revision="+fmt.Sprint(r["revision"]), nil)
	eventually(t, 15*time.Second, "its removal arrives", allowed(false))
}

// databaseConnectionsLost ends the connections of the server just after it used them, as
// a quick restart or a failover of the database does. No later request may fail.
func databaseConnectionsLost(t *testing.T) {
	token := admin(t)
	for i := range 10 {
		var wg sync.WaitGroup
		for range 8 { // more than the server has connections
			wg.Go(func() { call(t, "GET", "rules", nil, token) })
		}
		wg.Wait()
		n := kubectl(t, "-n", "kubeknock-db", "exec", "postgres-0", "--", "psql", "-U", "postgres", "-d", "kubeknock", "-v", "ON_ERROR_STOP=1", "-Atc",
			"SELECT count(pg_terminate_backend(pid, 5000)) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND datname = 'kubeknock'")
		if n == "0" {
			t.Fatal("the server had no connection to end")
		}
		for j := range 8 {
			if code, m := call(t, "GET", "rules", nil, token); code != 200 {
				t.Errorf("round %d, request %d after losing %s connections: %d %v", i, j, n, code, m)
			}
		}
	}
	serverPush2(t, "after-lost-connections")
}

// curlError is what curl says. The first line of the error is the command, with the token.
func curlError(err error) string {
	if err == nil {
		return ""
	}
	_, msg, _ := strings.Cut(err.Error(), "\n")
	return strings.TrimSpace(msg)
}

// answers reports whether the server works. While its database is away, the server is not
// ready, and Kubernetes refuses connections to it. A request that hangs is a fault.
func answers(t *testing.T, token string) bool {
	t.Helper()
	out, err := run(20*time.Second, "", "curl", "-sS", "-m", "8", "--local-port", freshPort(), "--cacert", caFile(), "-o", "/dev/null", "-w", "%{http_code}", "-H", "Authorization: Bearer "+token, "https://"+serverIP(t)+":30080/api/v1/rules")
	if exit := new(exec.ExitError); errors.As(err, &exit) && exit.ExitCode() == 28 {
		t.Fatal("a request to the server hangs")
	}
	if err != nil || out != "200" {
		t.Logf("no answer yet at %s: %q %s", time.Now().Format("15:04:05.000"), out, curlError(err))
	}
	return err == nil && out == "200"
}

// databaseUnreachable drops all packets to the database for a while, without an answer.
func databaseUnreachable(t *testing.T) {
	token, ada := admin(t), idToken(t, "ada", "kubeknock") // the roles of ada are in the database
	db := kubectl(t, "-n", "kubeknock-db", "get", "pod", "postgres-0", "-o", "jsonpath={.status.podIP}")
	script(t, "node.sh", "cut", db, "5432")
	cut := true
	uncut := func() {
		if cut {
			cut = false
			script(t, "node.sh", "uncut", db)
		}
	}
	defer uncut()
	began := time.Now()
	var wg sync.WaitGroup
	for i := range 8 { // more than the server has connections
		wg.Go(func() {
			at, token := time.Now(), []string{token, ada}[i%2]
			out, err := run(40*time.Second, "", "curl", "-sS", "-m", "30", "--local-port", freshPort(), "--cacert", caFile(), "-o", "/dev/null", "-w", "%{http_code}", "-H", "Authorization: Bearer "+token, "https://"+serverIP(t)+":30080/api/v1/rules")
			// An answer of 401 would log ada out.
			if took := time.Since(at); err != nil || !strings.HasPrefix(out, "5") || took > 20*time.Second {
				t.Errorf("without the database: %q after %s, want an error of the server: %s", out, took, curlError(err))
			}
		})
	}
	stillEnforced(t)
	time.Sleep(time.Until(began.Add(25 * time.Second)))
	uncut()
	back := time.Now()
	eventually(t, 15*time.Second, "the server answers again", func() bool { return answers(t, token) })
	t.Logf("answers %s after the database is back", time.Since(back).Round(100*time.Millisecond))
	wg.Wait()
	for range 20 {
		if !answers(t, token) {
			t.Error("a request failed after the server was back")
		}
	}
	serverPush2(t, "after-unreachable")
}

func databaseDown(t *testing.T) {
	// Restart the container, not the pod: the test database has no lasting volume.
	run(20*time.Second, "", "kubectl", "-n", "kubeknock-db", "exec", "postgres-0", "--", "kill", "-INT", "1")
	stillEnforced(t)
	kubectl(t, "-n", "kubeknock-db", "wait", "pod", "postgres-0", "--for=condition=Ready=false", "--timeout=20s")
	kubectl(t, "-n", "kubeknock-db", "wait", "pod", "postgres-0", "--for=condition=Ready", "--timeout=90s")
	eventually(t, time.Minute, "the server answers again", func() bool { return answers(t, admin(t)) })
	serverPush2(t, "after-database")
}

func serverRestart(t *testing.T) {
	secret := func() string {
		return kubectl(t, "-n", agentNS, "get", "secret", "kubeknock-server-ca", "kubeknock-server-admin", "-o", "jsonpath={.items[*].data}")
	}
	before := secret()
	script(t, "deploy.sh", profile, "server") // an upgrade must not make new keys
	if secret() != before {
		t.Fatal("the upgrade replaced the CA or the token of the admin")
	}
	kubectl(t, "-n", agentNS, "rollout", "restart", serverDeploy)
	rollout(t, serverDeploy)
	eventually(t, time.Minute, "connected", func() bool { return metric(t, "kubeknock_agent_server_connected") == "1" })
	serverPush2(t, "after-restart")
}

func serverUninstall(t *testing.T) {
	if _, err := run(2*time.Minute, "", "helm", "uninstall", agentDS, "-n", agentNS, "--wait"); err != nil {
		t.Fatal(err)
	}
	eventually(t, time.Minute, "agent is gone", func() bool {
		return kubectl(t, "-n", agentNS, "get", "pod", "-l", "app.kubernetes.io/instance="+agentDS, "-o", "name") == ""
	})
	if out := script(t, "node.sh", "leftovers"); strings.TrimSpace(out) != "" {
		t.Errorf("left behind:\n%s", out)
	}
	if os.Getenv("KEEP") == "" {
		if _, err := run(2*time.Minute, "", "helm", "uninstall", "kubeknock-server", "-n", agentNS, "--wait"); err != nil {
			t.Fatal(err)
		}
	}
}
