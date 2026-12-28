package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"kubeknock/internal/store"
)

func TestLocalCluster(t *testing.T) {
	w := newWorld(t)
	var keys, issuer atomic.Value
	all, err := w.st.Clusters(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	keys.Store(string(all[0].JWKS))
	issuer.Store("https://own")
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_, _ = rw.Write([]byte(`{"issuer": "` + issuer.Load().(string) + `", "jwks_uri": "https://unreachable.invalid/keys"}`))
		case "/openid/v1/jwks":
			_, _ = rw.Write([]byte(keys.Load().(string)))
		default:
			rw.WriteHeader(http.StatusNotFound)
		}
	}))
	defer s.Close()
	token := filepath.Join(t.TempDir(), "token")
	write := func(v string) {
		if err := os.WriteFile(token, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := &LocalCluster{Store: w.st, Cluster: store.Cluster{Name: "main", AgentNamespace: "kk", AgentAccount: "agent", ControllerAccount: "controller"}, URL: s.URL, Token: token, Client: s.Client()}
	registered := func() *store.Cluster {
		all, err := w.st.Clusters(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for i := range all {
			if all[i].Name == "main" {
				return &all[i]
			}
		}
		return nil
	}
	audits := func() (n int) {
		es, err := w.st.Audit(t.Context(), 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if e.Action == "cluster.put" && e.Target == "main" {
				n++
			}
		}
		return n
	}

	write("wrong")
	if l.Sync(t.Context()) == nil || registered() != nil {
		t.Fatal("registered without an answer from the cluster")
	}
	write("secret\n")
	keys.Store(`{"keys": []}`)
	if l.Sync(t.Context()) == nil || registered() != nil {
		t.Fatal("registered without keys")
	}
	keys.Store(string(all[0].JWKS))
	for range 3 {
		if err := l.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if c := registered(); c == nil || c.Issuer != "https://own" || c.AgentAccount != "agent" || c.ControllerAccount != "controller" || c.AgentNamespace != "kk" {
		t.Fatal(c)
	}
	if n := audits(); n != 1 {
		t.Errorf("%d entries in the audit log for one change", n)
	}
	// The cluster replaces its keys.
	keys.Store(strings.Replace(string(all[0].JWKS), `"k"`, `"k2"`, 1))
	if err := l.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c := registered(); !strings.Contains(string(c.JWKS), `"k2"`) || audits() != 2 {
		t.Errorf("the new keys are missing: %s", c.JWKS)
	}
	// An answer that makes no sense changes nothing.
	issuer.Store("")
	if l.Sync(t.Context()) == nil || registered().Issuer != "https://own" {
		t.Error("accepted a cluster without an issuer")
	}
}
