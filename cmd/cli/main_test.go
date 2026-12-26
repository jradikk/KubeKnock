package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClient(t *testing.T) {
	const list = `{"pending":3,"requests":[
	 {"id":"aaaa1111-0000-0000-0000-000000000000","cluster":"c","namespace":"shop","workload":{"kind":"Deployment","name":"web"},"direction":"DIRECTION_EGRESS","protocol":"PROTOCOL_TCP","port":443,"peer":{"hostname":"evil\u001b[2Kgood.example"},"attempts":"7","newField":1},
	 {"id":"aaaa2222-0000-0000-0000-000000000000","namespace":"shop","workload":{"kind":"Deployment","name":"web"},"workloadGone":true},
	 {"id":"bbbb1111-0000-0000-0000-000000000000","namespace":"shop","workload":{"kind":"Deployment","name":"web"},"peer":{"cidr":"192.0.2.1/32"}}]}`
	var got []string
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { t.Error("the client followed a redirect: ", r.Header) }))
	defer elsewhere.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.String()+" "+strings.ReplaceAll(string(b), " ", ""))
		switch {
		case r.Header.Get("Authorization") != "Bearer secret":
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"message":"not logged in"}`))
		case strings.HasSuffix(r.URL.Path, "/decide"):
			_, _ = w.Write([]byte(`{"rules":[{"name":"approval-aaaa1111","action":"ACTION_ALLOW","scope":{"namespace":"shop","workload":{"kind":"Deployment","name":"web"}},"direction":"DIRECTION_EGRESS","peer":{"hostname":"good.example"}}]}`))
		case r.URL.Path == "/api/v1/clusters":
			http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
		case r.URL.Path == "/api/v1/import":
			_, _ = w.Write([]byte(`{"created":["c/shop/a"],"unchanged":2}`))
		default:
			_, _ = w.Write([]byte(list))
		}
	}))
	defer s.Close()
	t.Setenv("KUBEKNOCK_SERVER", s.URL+"/")
	t.Setenv("KUBEKNOCK_TOKEN", "secret")
	do := func(args ...string) (string, error) {
		var out bytes.Buffer
		got = nil
		err := run(t.Context(), args, strings.NewReader("kind: x"), &out)
		return out.String(), err
	}
	last := func() string { return got[len(got)-1] }

	out, err := do("requests", "-cluster", "c")
	if err != nil || strings.Contains(out, "\x1b") || !strings.Contains(out, "good.example") || !strings.Contains(out, "(more destinations)") || !strings.Contains(out, "workload gone") {
		t.Errorf("%q %v", out, err)
	}
	if out, err = do("approve", "-for", "2h", "-comment", "ok", "aaaa1"); err != nil || !strings.Contains(out, "allow shop/Deployment/web egress good.example, for ever") {
		t.Errorf("%q %v", out, err)
	}
	if !strings.HasPrefix(last(), "POST /api/v1/requests/aaaa1111-0000-0000-0000-000000000000/decide ") || !strings.Contains(last(), `"period":"7200s"`) || !strings.Contains(last(), "ACTION_ALLOW") {
		t.Error(last())
	}
	if _, err = do("grant", "-role", "approver", "-group", "ops", "-cluster", "c", "-namespace", "shop"); err != nil || last() != `PUT /api/v1/grants {"grant":{"group":"ops","cluster":"c","namespace":"shop","role":"ROLE_APPROVER"}}` {
		t.Error(last(), err)
	}
	if _, err = do("revoke", "-user", "ann"); err != nil || last() != `PUT /api/v1/grants {"grant":{"user":"ann"},"remove":true}` {
		t.Error(last(), err)
	}
	for _, bad := range [][]string{{"grant", "-role", "approver"}, {"grant", "-role", "boss", "-user", "ann"}, {"grant", "-user", "ann"}, {"revoke", "-user", "a", "-group", "b"}} {
		if _, err = do(bad...); err == nil || len(got) != 0 {
			t.Errorf("%v: %v %v", bad, err, got)
		}
	}
	if _, err = do("deny", "-always", "bbbb1111-0000-0000-0000-000000000000"); err != nil || !strings.Contains(last(), "ACTION_DENY") || !strings.Contains(last(), `"always":true`) {
		t.Error(last(), err)
	}
	for _, bad := range [][]string{{"approve", "aaaa"}, {"approve", "aa"}, {"approve", "cccc"}, {"approve"}, {"approve", "aaaa1", "-always"}, {"requests", "-state", "x"}, {"what"}, {}, {"register", "-name", "x"}, {"agents"}, {"clusters"}} {
		if _, err := do(bad...); err == nil {
			t.Errorf("accepted %v", bad)
		}
		for _, g := range got {
			if strings.HasPrefix(g, "POST") {
				t.Errorf("%v changed something: %s", bad, g)
			}
		}
	}
	if out, err = do("import", "-dry-run", "-"); err != nil || !strings.Contains(out, "1 created, 0 updated, 2 unchanged") || !strings.Contains(last(), `"dryRun":true`) {
		t.Errorf("%q %v", out, err)
	}
	t.Setenv("KUBEKNOCK_TOKEN", "wrong")
	if _, err = do("requests"); err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Error(err)
	}
}
