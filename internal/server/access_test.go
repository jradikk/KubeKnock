package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kubeknock/api"
	"kubeknock/internal/access"
	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"

	"context"
	"errors"
)

// people maps tokens to principals.
type people map[string]*access.Principal

func (p people) Authenticate(_ context.Context, token string) (*access.Principal, error) {
	if x := p[token]; x != nil {
		return x, nil
	}
	return nil, errors.New("unknown")
}

func TestPermissions(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	g := func(r access.Role, c, n string) []access.Grant {
		return []access.Grant{{Role: r, Cluster: c, Namespace: n}}
	}
	who := people{"nobody": {Name: "nobody"}, "viewer": {Name: "viewer", Grants: g(access.Viewer, "c1", "shop")}, "approver": {Name: "approver", Grants: g(access.Approver, "c1", "shop")},
		"editor": {Name: "editor", Grants: g(access.Editor, "c1", "shop")}, "local": {Name: "local", Grants: g(access.Admin, "c1", "shop")}, "admin": {Name: "admin", Grants: g(access.Admin, "", "")}}
	h, err := NewHandler(ctx, &API{Store: w.st}, who, w.st.Ping)
	if err != nil {
		t.Fatal(err)
	}
	do := func(as, method, path, body string) (int, string) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/"+path, bytes.NewBufferString(body))
		r.Header.Set("Authorization", "Bearer "+as)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code, strings.ReplaceAll(rec.Body.String(), " ", "")
	}
	made := map[string]*apiv1.Rule{}
	for _, ns := range []string{"shop", "bank", ""} {
		made[ns] = w.rule("rule-"+ns, "c1", ns)
	}
	w.pods(&agentv1.Pod{Uid: "a", Namespace: "shop", Name: "a", Node: "n1", Workload: &apiv1.Workload{Kind: "Pod", Name: "in-shop"}}, &agentv1.Pod{Uid: "b", Namespace: "bank", Name: "b", Node: "n1", Workload: &apiv1.Workload{Kind: "Pod", Name: "in-bank"}})
	for _, ns := range []string{"shop", "bank"} {
		for port := range uint32(4) {
			if err := w.st.AddAttempts(ctx, "c1", []store.Attempt{{Subject: rules.Subject{Cluster: "c1", Namespace: ns, Workload: rules.Workload{Kind: "Pod", Name: "in-" + ns}}, Direction: apiv1.Direction_DIRECTION_INGRESS, Protocol: apiv1.Protocol_PROTOCOL_TCP, Port: port + 1,
				Peer: &apiv1.PeerInfo{Address: "10.0.0.1", Namespace: "bank", Workload: &apiv1.Workload{Kind: "Pod", Name: "in-bank"}}, Count: 1, First: time.Now(), Last: time.Now()}}); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Without a grant, no call of the whole API shows or changes anything.
	var doc struct {
		Paths map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(api.OpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	n := 0
	for path, ops := range doc.Paths {
		p := strings.TrimPrefix(path, "/api/v1/")
		for _, x := range [][2]string{{"{id}", made["shop"].Id}, {"{rule.id}", made["shop"].Id}, {"{cluster}", "c1"}, {"{cluster.name}", "c1"}, {"{name}", "c1"}} {
			p = strings.ReplaceAll(p, x[0], x[1])
		}
		for m := range ops {
			m = strings.ToUpper(m)
			if m != "GET" && m != "POST" && m != "PUT" && m != "DELETE" {
				continue
			}
			n++
			code, body := do("nobody", m, p, map[string]string{"GET": "", "DELETE": ""}[m]+map[bool]string{true: "{}"}[m == "POST" || m == "PUT"])
			switch {
			case p == "whoami" && code == 200:
			case m == "GET" && code == 200:
				for _, secret := range []string{"shop", "bank", "https://c1", "rule-"} {
					if strings.Contains(body, secret) {
						t.Errorf("%s %s shows %q to a user without rights: %s", m, p, secret, body)
					}
				}
			case code == 200:
				t.Errorf("%s %s works without rights: %s", m, p, body)
			}
		}
	}
	if n < 20 {
		t.Fatalf("only %d operations were tried", n)
	}

	request := func(ns string, port int) string {
		t.Helper()
		l, _, err := w.st.Requests(ctx, nil, "c1", apiv1.RequestState_REQUEST_STATE_PENDING, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range l {
			if r.Namespace == ns && int(r.Port) == port {
				return r.Id
			}
		}
		t.Fatalf("no request in %s for port %d", ns, port)
		return ""
	}
	newRule := func(ns string) string {
		return fmt.Sprintf(`{"rule":{"name":"new-%d","scope":{"cluster":"c1","namespace":%q},"direction":"DIRECTION_EGRESS","peer":{"any":true},"action":"ACTION_ALLOW"}}`, time.Now().UnixNano(), ns)
	}
	const yaml = "apiVersion: kubeknock.io/v1alpha1\\nkind: ModeSetting\\nmetadata: {name: m}\\nspec: {cluster: c1, namespace: shop, mode: restrictive}\\n"
	move := fmt.Sprintf(`{"rule":{"id":%q,"revision":1,"name":"rule-shop","scope":{"cluster":"c1","namespace":"bank"},"direction":"DIRECTION_EGRESS","peer":{"any":true},"action":"ACTION_ALLOW"}}`, made["shop"].Id)
	for _, c := range []struct {
		as, method, path, body string
		want                   int
	}{
		{"viewer", "GET", "rules/" + made["shop"].Id, "", 200},
		{"viewer", "GET", "rules/" + made[""].Id, "", 200}, // it applies to "shop" too
		{"viewer", "GET", "rules/" + made["bank"].Id, "", 404},
		{"viewer", "GET", "rules/" + made["bank"].Id + "/revisions", "", 404},
		{"viewer", "GET", "audit", "", 403},
		{"viewer", "GET", "clusters/c2/agents", "", 403},
		{"viewer", "POST", "requests/" + request("shop", 1) + "/decide", `{"action":"ACTION_ALLOW"}`, 403},
		{"viewer", "GET", "requests/" + request("bank", 1), "", 404},
		{"approver", "POST", "rules", newRule("shop"), 403},
		{"approver", "POST", "requests/" + request("bank", 1) + "/decide", `{"action":"ACTION_ALLOW"}`, 404},
		{"approver", "POST", "requests/" + request("shop", 1) + "/decide", `{"action":"ACTION_ALLOW","bothSides":true}`, 403}, // the other side is "bank"
		{"approver", "POST", "requests/" + request("shop", 1) + "/decide", `{"action":"ACTION_ALLOW"}`, 200},
		{"approver", "POST", "requests/" + request("shop", 2) + "/dismiss", `{}`, 200},
		{"editor", "POST", "rules", newRule("shop"), 200},
		{"editor", "POST", "rules", newRule("bank"), 403},
		{"editor", "POST", "rules", newRule(""), 403},
		{"editor", "PUT", "rules/" + made["shop"].Id, move, 403},
		{"editor", "DELETE", "rules/" + made["bank"].Id + "?revision=1", "", 404},
		{"editor", "DELETE", "rules/" + made[""].Id + "?revision=1", "", 403},
		{"editor", "PUT", "modes", `{"mode":{"cluster":"c1","namespace":"shop","mode":"MODE_RESTRICTIVE"}}`, 403},
		{"editor", "POST", "import", `{"content":"` + yaml + `"}`, 403},
		{"editor", "PUT", "grants", `{"grant":{"user":"editor","cluster":"c1","namespace":"shop","role":"ROLE_ADMIN"}}`, 403},
		{"editor", "DELETE", "rules/" + made["shop"].Id + "?revision=1", "", 200},
		{"local", "PUT", "modes", `{"mode":{"cluster":"c1","namespace":"shop","mode":"MODE_RESTRICTIVE"}}`, 200},
		{"local", "PUT", "modes", `{"mode":{"cluster":"c1","mode":"MODE_PERMISSIVE"}}`, 403},
		{"local", "PUT", "grants", `{"grant":{"group":"x","cluster":"c1","namespace":"shop","role":"ROLE_VIEWER"}}`, 200},
		{"local", "PUT", "grants", `{"grant":{"user":"local","cluster":"c1","role":"ROLE_ADMIN"}}`, 403},
		{"local", "DELETE", "clusters/c1", "", 403},
		{"admin", "PUT", "grants", `{"grant":{"user":"x"}}`, 400}, // no role is a mistake, not a removal
		{"admin", "PUT", "grants", `{"grant":{"user":"x","group":"y","role":"ROLE_VIEWER"}}`, 400},
		{"admin", "PUT", "grants", `{"grant":{"user":"bootstrap-admin","role":"ROLE_VIEWER"}}`, 400},
		{"admin", "PUT", "grants", `{"grant":{"user":"ghost"},"remove":true}`, 404},
		{"admin", "PUT", "grants", `{"grant":{"group":"x","cluster":"c1","namespace":"shop"},"remove":true}`, 200},
		{"admin", "GET", "audit", "", 200},
	} {
		if code, body := do(c.as, c.method, c.path, c.body); code != c.want {
			t.Errorf("%s: %s %s %s: got %d, want %d: %s", c.as, c.method, c.path, c.body, code, c.want, body)
		}
	}
	for path, hidden := range map[string]string{"rules?cluster=c1": "rule-bank", "export?cluster=c1": "rule-bank", "clusters/c1/workloads": "in-bank", "requests": `"namespace":"bank","workload":{"kind":"Pod","name":"in-bank"},"direction"`, "clusters": "https://c2", "grants": "ghost"} {
		code, body := do("viewer", "GET", path, "")
		if code != 200 || strings.Contains(body, hidden) {
			t.Errorf("%s shows %q: %d %s", path, hidden, code, body)
		}
		if _, all := do("admin", "GET", path, ""); path != "grants" && !strings.Contains(all, hidden) {
			t.Errorf("%s: the test proves nothing, even the admin does not see %q", path, hidden)
		}
	}
	if _, body := do("viewer", "GET", "requests", ""); !strings.Contains(body, `"pending":2`) {
		t.Errorf("the number of pending requests must not count those of others: %s", body)
	}
}
