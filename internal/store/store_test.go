package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
	"kubeknock/internal/store/pgtest"
)

var alice = Actor{Name: "alice", Source: "api", Reason: "because"}

func rule(name, cluster string) *apiv1.Rule {
	return &apiv1.Rule{Name: name, Scope: &apiv1.Scope{Cluster: cluster, Namespace: "shop"}, Direction: apiv1.Direction_DIRECTION_EGRESS, Action: apiv1.Action_ACTION_ALLOW,
		Peer: &apiv1.Peer{Kind: &apiv1.Peer_Any{Any: true}}}
}

func jwks(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: k.Public(), KeyID: "k"}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStore(t *testing.T) {
	url, ctx := pgtest.Start(t), t.Context()
	// Replicas start together on an empty database.
	stores := make([]*Store, 4)
	var wg sync.WaitGroup
	for i := range stores {
		wg.Go(func() {
			var err error
			if stores[i], err = Open(ctx, url); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	for _, s := range stores {
		defer s.Close()
	}
	s := stores[0]
	t.Run("rules", func(t *testing.T) { testRules(t, s) })
	t.Run("import", func(t *testing.T) { testImport(t, s) })
	t.Run("modes", func(t *testing.T) { testModes(t, s) })
	t.Run("clusters", func(t *testing.T) { testClusters(t, s) })
	t.Run("notifications", func(t *testing.T) { testNotifications(t, s, stores[1]) })
	t.Run("requests", func(t *testing.T) { testRequests(t, s, stores[1]) })
	t.Run("rule and request together", func(t *testing.T) { testRuleAndRequestTogether(t, s, stores[1]) })
	t.Run("connections", func(t *testing.T) { testConnections(t, s, stores[1]) })
	t.Run("alerts", func(t *testing.T) { testAlerts(t, s, stores[1]) })
	t.Run("apps", func(t *testing.T) { testApps(t, s, stores[1]) })
	t.Run("newer schema", func(t *testing.T) {
		if _, err := s.db.Exec(ctx, "INSERT INTO schema_version VALUES (998, 1)"); err != nil {
			t.Fatal(err)
		}
		old, err := Open(ctx, url)
		if err != nil {
			t.Fatal("an upgrade cannot be taken back: ", err)
		}
		old.Close()
		if _, err := s.db.Exec(ctx, "INSERT INTO schema_version VALUES (999, 999)"); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, url); err == nil {
			t.Error("an old server used a schema that it cannot use")
		}
	})
}

func testRules(t *testing.T, s *Store) {
	ctx := t.Context()
	in := rule("a", "c1")
	in.Id, in.Author, in.Revision = "x", "mallory", 99 // set by the server only
	r, err := s.CreateRule(ctx, alice, in)
	if err != nil {
		t.Fatal(err)
	}
	if r.Author != "alice" || r.Revision != 1 || r.Id == "x" || r.CreatedAt == nil {
		t.Errorf("created %v", r)
	}
	if _, err := s.CreateRule(ctx, alice, rule("a", "c1")); !errors.Is(err, ErrConflict) {
		t.Errorf("same name twice: %v", err)
	}
	if _, err := s.CreateRule(ctx, alice, &apiv1.Rule{Name: "b"}); err == nil {
		t.Error("stored an invalid rule")
	}
	for _, x := range []*apiv1.Rule{rule("b", "c2"), rule("everywhere", "")} {
		if _, err := s.CreateRule(ctx, alice, x); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := s.Rules(ctx, "c1"); err != nil || len(l) != 2 {
		t.Errorf("cluster c1 sees %d rules, %v", len(l), err)
	}

	// Two people edit the same revision: exactly one wins.
	var wg sync.WaitGroup
	results := make(chan error, 10)
	for range cap(results) {
		wg.Go(func() {
			u := rule("a", "c1")
			u.Id, u.Revision, u.Action = r.Id, 1, apiv1.Action_ACTION_DENY
			_, err := s.UpdateRule(ctx, Actor{Name: "bob"}, u)
			results <- err
		})
	}
	wg.Wait()
	won := 0
	for range cap(results) {
		if err := <-results; err == nil {
			won++
		} else if !errors.Is(err, ErrConflict) {
			t.Error(err)
		}
	}
	if won != 1 {
		t.Errorf("%d updates of the same revision succeeded", won)
	}
	if err := s.DeleteRule(ctx, alice, r.Id, 1); !errors.Is(err, ErrConflict) {
		t.Errorf("deleted an old revision: %v", err)
	}
	if err := s.DeleteRule(ctx, alice, r.Id, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rule(ctx, r.Id); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	h, err := s.History(ctx, r.Id)
	if err != nil || len(h) != 3 || h[0].After != nil || h[1].Author != "bob" || h[1].Before.Action != apiv1.Action_ACTION_ALLOW || h[1].After.Action != apiv1.Action_ACTION_DENY || h[2].Before != nil {
		t.Errorf("history %+v %v", h, err)
	}
	for _, id := range []string{"", "x", "'; DROP TABLE rules; --"} {
		if _, err := s.Rule(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
	// A failed change leaves no trace in the audit log: 3 created, 1 updated, 1 deleted.
	if a, err := s.Audit(ctx, 0, 100); err != nil || len(a) != 5 || a[0].Action != "rule.delete" || a[0].Actor != "alice" {
		t.Errorf("audit %+v %v", a, err)
	} else if b, err := s.Audit(ctx, a[1].ID, 2); err != nil || len(b) != 2 || b[0].ID != a[2].ID {
		t.Errorf("second page %+v %v", b, err)
	}
}

func testImport(t *testing.T, s *Store) {
	ctx := t.Context()
	set := []*apiv1.Rule{rule("i1", "c5"), rule("i2", "c5")}
	mode := []*apiv1.ModeSetting{{Cluster: "c5", Mode: apiv1.Mode_MODE_RESTRICTIVE}}
	do := func(dry bool, created, updated, same int) {
		t.Helper()
		r, err := s.Import(ctx, alice, set, mode, nil, dry)
		if err != nil || len(r.Created) != created || len(r.Updated) != updated || r.Unchanged != same {
			t.Errorf("import: %+v %v", r, err)
		}
	}
	count := func() int { l, _ := s.Rules(ctx, "c5"); m, _ := s.Modes(ctx, "c5"); return len(l) + 100*len(m) }
	empty := count()
	do(true, 2, 0, 0)
	if count() != empty {
		t.Error("a dry run changed something")
	}
	do(false, 2, 0, 0)
	full := count()
	set[1].Action = apiv1.Action_ACTION_DENY
	do(false, 0, 1, 1)
	do(false, 0, 0, 2)
	if _, err := s.Import(ctx, alice, []*apiv1.Rule{rule("i3", "c5"), {Name: "bad"}}, nil, nil, false); err == nil || count() != full {
		t.Error("half of a bad import was stored", err)
	}
}

func testModes(t *testing.T, s *Store) {
	ctx := t.Context()
	m := func(c, ns string, w *apiv1.Workload, v apiv1.Mode) *apiv1.ModeSetting {
		return &apiv1.ModeSetting{Cluster: c, Namespace: ns, Workload: w, Mode: v}
	}
	w := &apiv1.Workload{Kind: "Deployment", Name: "web"}
	for _, x := range []*apiv1.ModeSetting{m("", "", nil, 1), m("c1", "shop", nil, 1), m("c1", "shop", nil, 2), m("c1", "shop", w, 1), m("c2", "", nil, 2)} {
		if err := s.SetMode(ctx, alice, x); err != nil {
			t.Fatal(err)
		}
	}
	l, err := s.Modes(ctx, "c1")
	if err != nil || len(l) != 3 || l[1].Mode != apiv1.Mode_MODE_RESTRICTIVE || l[2].Workload.GetName() != "web" {
		t.Errorf("%v %v", l, err)
	}
	if err := s.SetMode(ctx, alice, m("c1", "shop", w, 0)); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.Modes(ctx, "c1"); len(l) != 2 {
		t.Errorf("not removed: %v", l)
	}
	if err := s.SetMode(ctx, alice, m("c1", "", w, 1)); err == nil {
		t.Error("a workload without a namespace")
	}
}

func testClusters(t *testing.T, s *Store) {
	ctx := t.Context()
	c := &Cluster{Name: "c1", Issuer: "https://k", JWKS: jwks(t), AgentNamespace: "kk", AgentAccount: "a", ControllerAccount: "c"}
	pods := func(ids ...string) (out []*agentv1.Pod) {
		for _, id := range ids {
			out = append(out, &agentv1.Pod{Uid: id, Node: "n" + id[:1], Name: id})
		}
		return out
	}
	if err := s.ApplyInventory(ctx, "c1", &Inventory{Pods: pods("1a")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("inventory of an unknown cluster: %v", err)
	}
	if err := s.PutCluster(ctx, alice, c); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*Cluster{{Name: "a/b", JWKS: c.JWKS}, {Name: "c3", JWKS: []byte(`{}`)}} {
		if err := s.PutCluster(ctx, alice, bad); err == nil {
			t.Errorf("registered %q", bad.Name)
		}
	}
	for _, inv := range []*Inventory{
		{Pods: pods("1a", "1b", "2a"), Services: []*agentv1.Service{{Namespace: "x", Name: "s"}}, Complete: true},
		{Pods: pods("1c"), RemovedPods: []string{"1a"}, RemovedServices: []*apiv1.ObjectRef{{Namespace: "x", Name: "s"}}},
	} {
		if err := s.ApplyInventory(ctx, "c1", inv); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := s.Pods(ctx, "c1", "n1"); err != nil || len(l) != 2 {
		t.Errorf("node n1 has %v %v", l, err)
	}
	if err := s.ApplyInventory(ctx, "c1", &Inventory{Pods: pods("3a"), Complete: true}); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.Pods(ctx, "c1", ""); len(l) != 1 {
		t.Errorf("a snapshot must replace everything: %v", l)
	}
	id := identity.ID{TrustDomain: "t", Cluster: "c1", Kind: identity.NodeAgent, Node: "n1"}
	for _, rev := range []string{"r1", "r2"} {
		if err := s.SawAgent(ctx, id, rev, &agentv1.AgentStatus{Version: "v", PodsProtected: 3}); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := s.Agents(ctx, "c1"); err != nil || len(l) != 1 || l[0].Revision != "r2" || l[0].Status.PodsProtected != 3 {
		t.Errorf("%+v %v", l, err)
	}
	if err := s.Revoke(ctx, alice, id); err != nil {
		t.Fatal(err)
	}
	if m, err := s.Revocations(ctx); err != nil || time.Since(m[id.String()]) > time.Minute {
		t.Error(m, err)
	}
	if err := s.DeleteCluster(ctx, alice, "c1"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.Pods(ctx, "c1", ""); len(l) != 0 {
		t.Error("the inventory of a deleted cluster is still there")
	}
	if err := s.DeleteCluster(ctx, alice, "c1"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

// testNotifications changes something on one replica and waits on another.
func testNotifications(t *testing.T, a, b *Store) {
	ctx, cancel := context.WithCancel(t.Context())
	got, up, done := make(chan Change, 10), make(chan struct{}), make(chan error, 1)
	go func() { done <- b.Listen(ctx, func() { close(up) }, func(c Change) { got <- c }) }()
	<-up
	if _, err := a.CreateRule(ctx, alice, rule("n", "c9")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.CreateRule(ctx, alice, rule("n", "c9")); err == nil { // rolled back: silent
		t.Fatal("conflict expected")
	}
	if err := a.SetMode(ctx, alice, &apiv1.ModeSetting{Cluster: "c8", Mode: apiv1.Mode_MODE_PERMISSIVE}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []Change{{RulesChanged, "c9"}, {RulesChanged, "c8"}} {
		select {
		case c := <-got:
			if c != want {
				t.Errorf("%+v, want %+v", c, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no notification")
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
