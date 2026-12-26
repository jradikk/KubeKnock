//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestMulti has two clusters and one server, which runs in the first. Both have the
// same namespaces and workloads, so a mix-up would show.
func TestMulti(t *testing.T) {
	if profile != "multi" {
		return // needs two clusters
	}
	for _, s := range []struct {
		name string
		fn   func(*testing.T)
	}{
		{"BothConnected", bothConnected}, {"RulesForAll", rulesForAll}, {"RuleForOne", ruleForOne}, {"ApprovalForOne", approvalForOne},
		{"GrantForOne", grantForOne}, {"TokenOfTheOther", tokenOfTheOther}, {"ServerAway", multiServerAway},
	} {
		if !t.Run(s.name, s.fn) {
			t.Fatal("stopped: the next steps need this one")
		}
	}
}

const clusterB = "e2e-b"

// inB runs fn against the second cluster.
func inB(t *testing.T, fn func()) {
	t.Helper()
	a := os.Getenv("KUBECONFIG")
	defer os.Setenv("KUBECONFIG", a)
	os.Setenv("KUBECONFIG", a+"-b")
	fn()
}

func bothConnected(t *testing.T) {
	for _, c := range []string{cluster, clusterB} {
		eventually(t, 30*time.Second, "the agent and the workloads of "+c, func() bool {
			agents, _ := api(t, "GET", "clusters/"+c+"/agents", nil)["agents"].([]any)
			return len(agents) == 1 && strings.Contains(fmt.Sprint(api(t, "GET", "clusters/"+c+"/workloads", nil)), "c-none")
		})
	}
}

func rulesForAll(t *testing.T) {
	api(t, "POST", "import", map[string]any{"content": baseRules(t), "comment": "e2e"}) // names no cluster
	eventually(t, 15*time.Second, "enforced in the first", func() bool {
		return dial(t, "strict/c-expired", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0].Kind != "ok"
	})
	expect(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), open)
	inB(t, func() {
		eventually(t, 15*time.Second, "enforced in the second", func() bool {
			return dial(t, "strict/c-expired", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0].Kind != "ok"
		})
		expect(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), open)
	})
}

func ruleForOne(t *testing.T) {
	r := ruleFor("c-none", "only-b", "198.18.0.0/24")
	r["scope"].(map[string]any)["cluster"] = clusterB
	made := api(t, "POST", "rules", map[string]any{"rule": r})
	works := func() bool {
		return dial(t, "strict/c-none", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0].Kind == "ok"
	}
	inB(t, func() { eventually(t, 15*time.Second, "the rule works in its cluster", works) })
	if works() {
		t.Error("the rule works in the other cluster too")
	}
	api(t, "DELETE", "rules/"+fmt.Sprint(made["id"])+"?revision="+fmt.Sprint(made["revision"]), nil)
	inB(t, func() { eventually(t, 15*time.Second, "the rule is gone", func() bool { return !works() }) })
}

func approvalForOne(t *testing.T) {
	inB(t, func() {
		a := background(t, "strict/c-none", "tcp4", join(ext1v4, 8443), "60s")
		var id string
		eventually(t, 15*time.Second, "a request of the second cluster", func() bool {
			l, _ := api(t, "GET", "requests?limit=1000&cluster="+clusterB, nil)["requests"].([]any)
			for _, x := range l {
				if m := x.(map[string]any); fmt.Sprint(m["port"]) == "8443" {
					id = fmt.Sprint(m["id"])
				}
			}
			return id != ""
		})
		a.waits(t, 2*time.Second)
		api(t, "POST", "requests/"+id+"/decide", map[string]any{"action": "ACTION_ALLOW", "always": true})
		a.ends(t, 5*time.Second, "ok")
	})
	if n := requests(t, func(r *request) bool { return r.Port == 8443 }); len(n) != 0 {
		t.Errorf("a request in the wrong cluster: %+v", n)
	}
	if r := dial(t, "strict/c-none", "tcp4", join(ext1v4, 8443), "--timeout", "1s")[0]; r.Kind == "ok" {
		t.Error("the approval works in the other cluster too")
	}
}

func grantForOne(t *testing.T) {
	api(t, "PUT", "grants", map[string]any{"grant": map[string]any{"group": "readers", "cluster": clusterB, "role": "ROLE_VIEWER"}, "comment": "e2e"})
	vic := idToken(t, "vic", "kubeknock")
	if code, m := call(t, "GET", "clusters/"+clusterB+"/workloads", nil, vic); code != 200 || m["workloads"] == nil {
		t.Errorf("own cluster: %d %v", code, m)
	}
	if _, m := call(t, "GET", "clusters/"+cluster+"/workloads", nil, vic); m["workloads"] != nil {
		t.Errorf("the other cluster: %v", m)
	}
}

// tokenOfTheOther uses the real ServiceAccount of the second cluster for the first.
func tokenOfTheOther(t *testing.T) {
	d := t.TempDir()
	ca := kubectl(t, "-n", agentNS, "get", "configmap", "kubeknock-agent-server-ca", "-o", "jsonpath={.data.ca\\.crt}")
	server := nodeIP(t) + ":30443"
	var token string
	inB(t, func() {
		p := agentPods(t)[0]
		token = kubectl(t, "-n", agentNS, "create", "token", "kubeknock-agent", "--audience", "kubeknock-server", "--bound-object-kind", "Pod", "--bound-object-name", p)
	})
	for f, s := range map[string]string{"/ca": ca, "/token": token} {
		if err := os.WriteFile(d+f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for c, want := range map[string]string{clusterB: `"enrolled":true`, cluster: `"enrolled":false`} {
		out, err := run(20*time.Second, "", root+"/bin/tool", "enroll", "--server", server, "--ca-file", d+"/ca", "--token-file", d+"/token", "--cluster", c)
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("%s: %s %v", c, out, err)
		}
	}
}

func multiServerAway(t *testing.T) {
	scale(t, agentNS, serverDeploy, 0)
	inB(t, func() {
		expect(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), open)
		restartAgents(t)
		ready(t)
		expect(t, "strict/c-cidr", "tcp4", join(ext1v4, 8080), open)
		if r := dial(t, "strict/c-expired", "tcp4", join(ext1v4, 8080), "--timeout", "1s")[0]; r.Kind == "ok" {
			t.Error("not enforced without the server")
		}
	})
	scale(t, agentNS, serverDeploy, 1)
}
