//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestUpgrade installs the state of the previous milestone, upgrades to this version,
// goes back and upgrades again. It runs last and starts with an empty database.
func TestUpgrade(t *testing.T) {
	sidecars = false
	kubectl(t, "delete", "namespace", agentNS, "kubeknock-db", "kubeknock-idp", "--ignore-not-found", "--timeout=110s")
	t.Setenv("FROM", "previous")
	script(t, "deploy.sh", profile, "server")
	t.Setenv("FROM", "")
	version := func(want string) {
		t.Helper()
		images := strings.Fields(kubectl(t, "-n", agentNS, "get", "pod", "--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].spec.containers[*].image}"))
		if len(images) < 3 || slices.ContainsFunc(images, func(s string) bool { return !strings.HasSuffix(s, ":"+want) }) {
			t.Fatalf("not all are %s: %v", want, images)
		}
	}
	version("previous")
	connected := func() {
		t.Helper()
		ready(t)
		rollout(t, serverDeploy)
		rollout(t, "deploy/kubeknock-agent-controller")
		eventually(t, time.Minute, "the agents are connected", func() bool { return metric(t, "kubeknock_agent_server_connected") == "1" })
	}
	connected()

	// Rules that the previous version knows.
	b, err := os.ReadFile(root + "/.state/previous/src/test/e2e/testdata/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	api(t, "POST", "import", map[string]any{"content": string(b), "comment": "before the upgrade"})
	held := func(timeout string) { dial(t, "strict/c-none", "tcp4", join(ext1v4, 8443), "--timeout", timeout) }
	eventually(t, 20*time.Second, "the rules are enforced", func() bool {
		return dial(t, "strict/c-none", "tcp4", join(ext1v4, 8443), "--timeout", "1s")[0].Kind == "timeout"
	})
	pending := waitRequest(t, "c-none", 8443, ext1v4).ID
	rules := func() string {
		b, err := json.Marshal(api(t, "GET", "rules?cluster="+cluster, nil)["rules"])
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	want := rules()

	step := func(name, wanted string, change func(t *testing.T)) {
		t.Helper()
		if !t.Run(name, func(t *testing.T) {
			check := streams(t, 100*time.Second)
			change(t)
			connected()
			version(wanted)
			stillAllowed(t)
			held("2s") // the same request, whatever the version
			if r := waitRequest(t, "c-none", 8443, ext1v4); r.ID != pending || r.State != "REQUEST_STATE_PENDING" {
				t.Errorf("the open request changed: %+v", r)
			}
			if got := rules(); got != want {
				t.Errorf("the rules changed:\n%s\n%s", want, got)
			}
			serverPush2(t, strings.ToLower(name))
			want = rules()
			check()
		}) {
			t.Fatal("stopped: the next steps need this one")
		}
	}
	upgrade := func(t *testing.T) { script(t, "deploy.sh", profile, "server") }
	step("Upgrade", "dev", upgrade)
	step("Rollback", "previous", func(t *testing.T) {
		for _, release := range []string{agentDS, "kubeknock-server"} { // the reverse of an upgrade
			if _, err := run(5*time.Minute, "", "helm", "rollback", release, "-n", agentNS, "--wait", "--timeout", "4m"); err != nil {
				t.Fatal(err)
			}
		}
	})
	step("UpgradeAgain", "dev", upgrade)

	a := background(t, "strict/c-none", "tcp4", join(ext1v4, 8443), "60s")
	a.waits(t, 2*time.Second)
	api(t, "POST", "requests/"+pending+"/decide", map[string]any{"action": "ACTION_ALLOW", "always": true})
	a.ends(t, 10*time.Second, "ok")
	t.Run("Uninstall", serverUninstall)
}
