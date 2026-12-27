package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"context"

	"kubeknock/api"
	"kubeknock/internal/store"
	"kubeknock/internal/store/pgtest"
)

func TestAPI(t *testing.T) {
	st, err := store.Open(t.Context(), pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	token := strings.Repeat("s3cret", 6)
	if _, err := NewBootstrapAdmin("short"); err == nil {
		t.Error("accepted a weak token")
	}
	auth, err := NewBootstrapAdmin(token)
	if err != nil {
		t.Fatal(err)
	}
	down := false
	h, err := NewHandler(t.Context(), &API{Store: st}, auth, func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("the check for readiness has no limit")
		}
		if down {
			return errors.New("secret detail")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	call := func(want int, method, path, tok string, body any) map[string]any {
		t.Helper()
		var rd io.Reader
		if s, ok := body.(string); ok {
			rd = strings.NewReader(s)
		} else if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rd = strings.NewReader(string(b))
		}
		r, err := http.NewRequest(method, srv.URL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, res.StatusCode, want, b)
		}
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return out
	}
	do := func(want int, method, path string, body any) map[string]any {
		t.Helper()
		return call(want, method, path, token, body)
	}

	// Every path in the document needs a login.
	var doc struct{ Paths map[string]map[string]any }
	if err := json.Unmarshal(api.OpenAPI, &doc); err != nil || len(doc.Paths) < 10 {
		t.Fatal(len(doc.Paths), err)
	}
	for p, ms := range doc.Paths {
		for m := range ms {
			for _, tok := range []string{"", "wrong", token + "x"} {
				call(401, strings.ToUpper(m), strings.NewReplacer("{", "", "}", "").Replace(p), tok, nil)
			}
		}
	}
	call(200, "GET", "/api/openapi.json", "", nil)
	call(200, "GET", "/readyz", "", nil)
	down = true
	call(503, "GET", "/readyz", "", nil)

	rule := map[string]any{"name": "r", "scope": map[string]any{"namespace": "shop"}, "direction": "DIRECTION_EGRESS", "action": "ACTION_ALLOW", "peer": map[string]any{"hostname": "api.example.com"}, "reason": "needed"}
	r := do(200, "POST", "/api/v1/rules", map[string]any{"rule": rule, "comment": "first"})
	id := r["id"].(string)
	if r["author"] != "bootstrap-admin" || r["source"] != "api" || r["revision"] != "1" {
		t.Errorf("%v", r)
	}
	do(409, "POST", "/api/v1/rules", map[string]any{"rule": rule})
	for _, bad := range []any{"{", `{}`, `{"rule":{}}`, `{"rule":{"name":"x","direction":1,"action":1,"peer":{"cidr":"10.0.0.1/8"}}}`} {
		do(400, "POST", "/api/v1/rules", bad)
	}
	do(404, "GET", "/api/v1/rules/none", nil)
	rule["action"], rule["revision"] = "ACTION_DENY", 1
	do(200, "PUT", "/api/v1/rules/"+id, map[string]any{"rule": rule})
	do(409, "PUT", "/api/v1/rules/"+id, map[string]any{"rule": rule})
	if r := do(200, "POST", "/api/v1/rules/"+id+"/rollback", map[string]any{"revision": 2, "to_revision": 1}); r["action"] != "ACTION_ALLOW" || r["revision"] != "3" {
		t.Errorf("rollback: %v", r)
	}
	do(409, "DELETE", "/api/v1/rules/"+id+"?revision=1", nil)
	do(200, "DELETE", "/api/v1/rules/"+id+"?revision=3", nil)
	if n := len(do(200, "GET", "/api/v1/rules/"+id+"/revisions", nil)["revisions"].([]any)); n != 4 {
		t.Errorf("%d revisions", n)
	}
	do(400, "POST", "/api/v1/rules/"+id+"/rollback", map[string]any{"to_revision": 4}) // the deletion
	if r := do(200, "POST", "/api/v1/rules/"+id+"/rollback", map[string]any{"to_revision": 2}); r["action"] != "ACTION_DENY" || r["id"] == id {
		t.Errorf("restored after deletion: %v", r)
	}

	// What is exported can be imported again, without any change.
	b, err := os.ReadFile("../../test/e2e/testdata/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	imp := map[string]any{"content": string(b), "dry_run": true}
	if r := do(200, "POST", "/api/v1/import", imp); len(r["created"].([]any)) != 20 {
		t.Errorf("%v", r)
	}
	imp["dry_run"] = false
	do(200, "POST", "/api/v1/import", imp)
	x := do(200, "GET", "/api/v1/export", nil)["content"]
	if r := do(200, "POST", "/api/v1/import", map[string]any{"content": x}); r["unchanged"] != 21.0 || len(r["created"].([]any)) != 0 || len(r["updated"].([]any)) != 0 {
		t.Errorf("import of the export: %v", r)
	}
	do(400, "POST", "/api/v1/import", map[string]any{"content": "kind: X"})

	do(200, "PUT", "/api/v1/modes", map[string]any{"mode": map[string]any{"cluster": "c1", "mode": "MODE_RESTRICTIVE"}})
	do(400, "PUT", "/api/v1/modes", map[string]any{})
	do(400, "PUT", "/api/v1/clusters/c1", map[string]any{"cluster": map[string]any{"issuer": "x"}})
	do(400, "POST", "/api/v1/clusters/c1/revoke", map[string]any{"identity": "spiffe://t/cluster/c2/controller"})
	do(404, "DELETE", "/api/v1/clusters/c1", nil)
	do(200, "GET", "/api/v1/clusters/c1/workloads", nil)
	do(400, "GET", "/api/v1/audit?limit=501", nil)
	a := do(200, "GET", "/api/v1/audit?limit=2", nil)["entries"].([]any)
	if len(a) != 2 || a[0].(map[string]any)["actor"] != "bootstrap-admin" {
		t.Error(fmt.Sprint(a))
	}
}
