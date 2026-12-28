//go:build e2e

package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// These tests run as a part of TestServer, after the ones about held connections.
// ada may approve in "strict", vic may look at everything, eve has no role.

var accessSteps = []struct {
	name string
	fn   func(*testing.T)
}{
	{"Roles", roles}, {"Webhook", webhook}, {"Exemption", exemption}, {"LearnThenEnforce", learn}, {"Alerts", alerts}, {"Browser", browser},
}

func secretValue(t testing.TB, ns, name, key string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(kubectl(t, "-n", ns, "get", "secret", name, "-o", "jsonpath={.data."+key+"}"))
	if err != nil || len(b) == 0 {
		t.Fatalf("secret %s/%s has no %s: %v", ns, name, key, err)
	}
	return string(b)
}

// idToken logs in at the identity provider, for one of its clients.
func idToken(t testing.TB, user, client string) string {
	t.Helper()
	form := url.Values{"grant_type": {"password"}, "scope": {"openid profile email groups"}, "username": {user + "@example.com"},
		"password": {secretValue(t, "kubeknock-idp", "idp", "password")}, "client_id": {client}, "client_secret": {secretValue(t, "kubeknock-idp", "idp", "client")}}
	out, err := run(20*time.Second, form.Encode(), "curl", "-sS", "-m", "15", "--cacert", caFile(), "-d", "@-", "https://"+nodeIP(t)+":30556/dex/token")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Token string `json:"id_token"`
	}
	if json.Unmarshal([]byte(out), &r) != nil || r.Token == "" {
		t.Fatalf("no token for %s: %s", user, out)
	}
	return r.Token
}

func grant(t testing.TB, group, namespace, role string) {
	t.Helper()
	api(t, "PUT", "grants", map[string]any{"grant": map[string]any{"group": group, "cluster": cluster, "namespace": namespace, "role": role}, "comment": "e2e"})
}

func roles(t *testing.T) {
	ada, vic, eve := idToken(t, "ada", "kubeknock"), idToken(t, "vic", "kubeknock"), idToken(t, "eve", "kubeknock")
	as := func(who, method, path string, body any, want int) map[string]any {
		t.Helper()
		code, m := call(t, method, path, body, who)
		if code != want {
			t.Errorf("%s %s: %d instead of %d: %v", method, path, code, want, m)
		}
		return m
	}
	// A login alone gives nothing.
	if m := as(ada, "GET", "whoami", nil, 200); m["name"] != "ada" || m["grants"] != nil {
		t.Errorf("before the grant: %v", m)
	}
	if m := as(ada, "GET", "rules?cluster="+cluster, nil, 200); m["rules"] != nil {
		t.Errorf("rules without a role: %v", m)
	}
	grant(t, "strict-approvers", "strict", "ROLE_APPROVER")
	grant(t, "readers", "", "ROLE_VIEWER")

	background(t, "strict/c-none", "tcp4", join(ext1v4, 8101), "2s").ends(t, 20*time.Second, "timeout")
	r := waitRequest(t, "c-none", 8101)
	decide := map[string]any{"action": "ACTION_ALLOW", "always": true}
	as(eve, "POST", "requests/"+r.ID+"/decide", decide, 404)
	as(vic, "POST", "requests/"+r.ID+"/decide", decide, 403)
	as(ada, "POST", "rules", map[string]any{"rule": ruleFor("c-none", "by-ada", "198.18.0.0/24")}, 403)
	as(ada, "PUT", "modes", map[string]any{"mode": map[string]any{"cluster": cluster, "namespace": "strict", "mode": "MODE_PERMISSIVE"}}, 403)
	as(ada, "PUT", "grants", map[string]any{"grant": map[string]any{"user": "ada", "role": "ROLE_ADMIN"}}, 403)
	as(ada, "GET", "audit", nil, 403)
	as(vic, "GET", "rules?cluster="+cluster, nil, 200)
	for _, bad := range []string{idToken(t, "ada", "other"), ada[:len(ada)-8] + "AAAAAAAA"} { // for another application; changed
		as(bad, "GET", "rules", nil, 401)
	}
	if b, _ := json.Marshal(as(ada, "GET", "clusters/"+cluster+"/workloads", nil, 200)); !strings.Contains(string(b), "c-none") || strings.Contains(string(b), `"namespace":"peers"`) {
		t.Errorf("ada must see the workloads of strict only: %s", b)
	}
	// Nothing above has opened the way. The approver can.
	background(t, "strict/c-none", "tcp4", join(ext1v4, 8101), "2s").ends(t, 20*time.Second, "timeout")
	as(ada, "POST", "requests/"+r.ID+"/decide", decide, 200)
	eventually(t, 5*time.Second, "the approval of ada applies", func() bool { return dial(t, "strict/c-none", "tcp4", join(ext1v4, 8101))[0].Kind == "ok" })
	b, _ := json.Marshal(api(t, "GET", "audit?limit=20", nil))
	if !strings.Contains(string(b), `"actor":"ada"`) {
		t.Errorf("the audit log does not name ada: %s", b)
	}
}

func webhook(t *testing.T) {
	background(t, "strict/c-none", "tcp4", join(ext1v4, 8102), "2s").ends(t, 20*time.Second, "timeout")
	r := waitRequest(t, "c-none", 8102)
	decide(t, r, map[string]any{"action": "ACTION_DENY", "always": true, "comment": "e2e"})
	key := []byte(secretValue(t, agentNS, "hook", "secret"))
	for _, want := range []string{"request.created", "request.resolved"} {
		eventually(t, 30*time.Second, want+" arrives, also after a failure", func() bool {
			for _, l := range strings.Split(kubectl(t, "-n", "kubeknock-idp", "logs", "hook", "--tail=-1"), "\n") {
				var m struct {
					ID, Timestamp, Signature, Body string
					Try                            int
				}
				var e struct {
					Type string
					Data request
				}
				if json.Unmarshal([]byte(l), &m) != nil || json.Unmarshal([]byte(m.Body), &e) != nil || e.Type != want || e.Data.ID != r.ID || m.Try < 2 {
					continue
				}
				h := hmac.New(sha256.New, key)
				fmt.Fprintf(h, "%s.%s.%s", m.ID, m.Timestamp, m.Body)
				if m.Signature != "v1,"+base64.StdEncoding.EncodeToString(h.Sum(nil)) {
					t.Fatalf("wrong signature: %s", l)
				}
				return true
			}
			return false
		})
	}
}

func exemption(t *testing.T) {
	const to = "api.ext.test:8080"
	expect(t, "strict/c-hostname", "tcp4", to, open)
	set := func(remove bool) {
		t.Helper()
		api(t, "PUT", "exemptions", map[string]any{"setting": map[string]any{"exemption": "cluster-dns", "cluster": cluster, "namespace": "strict", "enabled": false}, "remove": remove, "comment": "e2e"})
	}
	set(false)
	eventually(t, 10*time.Second, "DNS needs a rule", func() bool { return dial(t, "strict/c-hostname", "tcp4", to, "--timeout", "2s")[0].Kind != "ok" })
	set(true)
	eventually(t, 10*time.Second, "DNS works again", func() bool { return dial(t, "strict/c-hostname", "tcp4", to, "--timeout", "2s")[0].Kind == "ok" })
}

// learn follows the way that the product proposes for an existing application: watch
// it, save the suggested rules, then switch to restrictive mode.
func learn(t *testing.T) {
	apply(t, "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: learn\n  labels: {kubeknock.io/managed: \"true\"}\n---\n"+strings.Replace(pod("learn", "app"), `, "--first", "`+ext1v4+`:8080"`, "", 1))
	defer kubectl(t, "delete", "namespace", "learn", "--wait=true", "--timeout=60s")
	kubectl(t, "-n", "learn", "wait", "pod", "app", "--for=condition=Ready", "--timeout=60s")
	web := join(clusterIP(t, "peers", "web", false), 80)
	for range 3 {
		expect(t, "learn/app", "tcp4", join(ext1v4, 8080), open)
		expect(t, "learn/app", "tcp4", web, open)
	}
	var suggested []any
	eventually(t, 40*time.Second, "the connections are counted", func() bool {
		b, _ := json.Marshal(api(t, "GET", "connections?blockedIfRestrictive=true&namespace=learn&cluster="+cluster, nil))
		suggested, _ = api(t, "GET", "suggestions?namespace=learn&cluster="+cluster, nil)["suggestions"].([]any)
		return strings.Count(string(b), `"count":"3"`) == 2 && len(suggested) == 2
	})
	for _, s := range suggested {
		api(t, "POST", "rules", map[string]any{"rule": s.(map[string]any)["rule"], "comment": "suggested"})
	}
	if m := api(t, "GET", "connections?blockedIfRestrictive=true&namespace=learn&cluster="+cluster, nil); m["connections"] != nil {
		t.Errorf("restrictive mode would still block: %v", m)
	}
	mode := func(remove string) {
		api(t, "PUT", "modes", map[string]any{"mode": map[string]any{"cluster": cluster, "namespace": "learn", "mode": remove}, "comment": "e2e"})
	}
	mode("MODE_RESTRICTIVE")
	defer mode("MODE_UNSPECIFIED")
	eventually(t, 10*time.Second, "restrictive mode applies", func() bool {
		return dial(t, "learn/app", "tcp4", join(ext2v4, 8080), "--timeout", "1s")[0].Kind != "ok"
	})
	expect(t, "learn/app", "tcp4", join(ext1v4, 8080), open)
	expect(t, "learn/app", "tcp4", web, open)
	var o struct {
		Totals   []struct{ Count string }
		Clusters []struct{ Agents int }
	}
	b, _ := json.Marshal(api(t, "GET", "overview?cluster="+cluster, nil))
	if json.Unmarshal(b, &o) != nil || len(o.Totals) < 2 || len(o.Clusters) != 1 || o.Clusters[0].Agents < 1 {
		t.Errorf("overview: %s", b)
	}
}

// alerts sends to a webhook and to a room at a homeserver of Matrix. The receiver in
// the cluster prints what arrives.
func alerts(t *testing.T) {
	if code, m := call(t, "GET", "alerts", nil, idToken(t, "ada", "kubeknock")); code != 403 {
		t.Errorf("ada reads the alerts: %d %v", code, m)
	}
	key, token := fmt.Sprintf("alert-key-%d", time.Now().UnixNano()), fmt.Sprintf("matrix-token-%d", time.Now().UnixNano())
	const hook = "http://hook.kubeknock-idp.svc:8080"
	add := func(d map[string]any) string {
		t.Helper()
		id, _ := api(t, "PUT", "alert-destinations", map[string]any{"destination": d})["id"].(string)
		if m := api(t, "POST", "alert-destinations/"+id+"/test", map[string]any{}); m["ok"] != true {
			t.Fatalf("the test message did not arrive: %v", m)
		}
		return id
	}
	web := add(map[string]any{"name": "web", "type": "ALERT_DESTINATION_TYPE_WEBHOOK", "url": hook + "/alert", "secret": key})
	defer api(t, "DELETE", "alert-destinations/"+web, nil)
	room := add(map[string]any{"name": "room", "type": "ALERT_DESTINATION_TYPE_MATRIX", "url": hook, "room": "!e2e:example.test", "secret": token})
	defer api(t, "DELETE", "alert-destinations/"+room, nil)
	if b, _ := json.Marshal(api(t, "GET", "alerts", nil)); strings.Contains(string(b), key) || strings.Contains(string(b), token) {
		t.Error("the API shows the secrets of the destinations")
	}
	set := func(kind string, limit int, to string) {
		t.Helper()
		api(t, "PUT", "alerts/"+kind, map[string]any{"alert": map[string]any{"enabled": true, "limit": limit, "destinationId": to}})
	}
	set("ALERT_KIND_RESTRICTIVE_OFF", 0, room)

	background(t, "strict/c-none", "tcp4", join(ext1v4, 8104), "2s").ends(t, 20*time.Second, "timeout")
	r := waitRequest(t, "c-none", 8104)
	// Only now: older requests of the same pod wait too, and one alert covers a workload.
	set("ALERT_KIND_REQUEST_WAITING", 0, web)
	mode := func(m string) {
		t.Helper()
		api(t, "PUT", "modes", map[string]any{"mode": map[string]any{"cluster": cluster, "namespace": "learn", "mode": m}, "comment": "e2e"})
	}
	mode("MODE_RESTRICTIVE")
	mode("MODE_PERMISSIVE")
	defer mode("MODE_UNSPECIFIED")

	type sent struct{ Method, Path, Body, Authorization, ID, Timestamp, Signature string }
	arrives := func(what string, ok func(*sent) bool) {
		t.Helper()
		eventually(t, 60*time.Second, what, func() bool {
			for _, l := range strings.Split(kubectl(t, "-n", "kubeknock-idp", "logs", "hook", "--tail=-1"), "\n") {
				m := &sent{}
				if json.Unmarshal([]byte(l), m) == nil && ok(m) {
					return true
				}
			}
			return false
		})
	}
	arrives("the alert about the request at the webhook", func(m *sent) bool {
		if m.Path != "/alert" || !strings.Contains(m.Body, `"alert.request_waiting"`) || !strings.Contains(m.Body, join(ext1v4, 8104)) {
			return false
		}
		h := hmac.New(sha256.New, []byte(key))
		fmt.Fprintf(h, "%s.%s.%s", m.ID, m.Timestamp, m.Body)
		if m.Method != "POST" || m.Signature != "v1,"+base64.StdEncoding.EncodeToString(h.Sum(nil)) {
			t.Fatalf("wrong signature: %+v", m)
		}
		return true
	})
	arrives("the alert about the mode in the room", func(m *sent) bool {
		return m.Method == "PUT" && strings.HasPrefix(m.Path, "/_matrix/client/v3/rooms/!e2e:example.test/send/m.room.message/") && m.Authorization == "Bearer "+token && strings.Contains(m.Body, "learn")
	})
	// An alert only tells. The request goes on waiting, and nothing is let through.
	if got := waitRequest(t, "c-none", 8104); got.ID != r.ID {
		t.Errorf("another request: %+v", got)
	}
	background(t, "strict/c-none", "tcp4", join(ext1v4, 8104), "2s").ends(t, 20*time.Second, "timeout")
	if s := kubectl(t, "-n", agentNS, "logs", "deploy/kubeknock-server", "--tail=-1"); strings.Contains(s, key) || strings.Contains(s, token) {
		t.Error("the log of the server contains a secret")
	}
}

// browser approves two connections that really wait, with a login at the provider: one
// in the UI, and one as an application that uses MCP.
func browser(t *testing.T) {
	a, b := background(t, "strict/c-none", "tcp4", join(ext1v4, 8103), "150s"), background(t, "strict/c-none", "tcp4", join(ext1v4, 8105), "150s")
	waitRequest(t, "c-none", 8103)
	waitRequest(t, "c-none", 8105)
	t.Setenv("UI_URL", "https://"+nodeIP(t)+":30080")
	t.Setenv("UI_TOKEN", admin(t))
	t.Setenv("UI_PASSWORD", secretValue(t, "kubeknock-idp", "idp", "password"))
	t.Setenv("PLAYWRIGHT_BROWSERS_PATH", root+"/.tools/browsers")
	if err := os.Chdir(root + "/ui"); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(root + "/test/e2e")
	out, err := run(3*time.Minute, "", "npx", "playwright", "test", "cluster")
	t.Log(out)
	if err != nil {
		t.Fatal(err)
	}
	a.ends(t, 5*time.Second, "ok")
	b.ends(t, 5*time.Second, "ok")
}
