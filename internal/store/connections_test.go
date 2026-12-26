package store

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"kubeknock/internal/access"
	apiv1 "kubeknock/internal/gen/api/v1"
)

const (
	allowed  = apiv1.Verdict_VERDICT_ALLOWED
	observed = apiv1.Verdict_VERDICT_OBSERVED
)

func testConnections(t *testing.T, a, b *Store) {
	ctx, cluster := t.Context(), "stats"
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ok(a.PutCluster(ctx, alice, &Cluster{Name: cluster, Issuer: "i", JWKS: jwks(t), AgentNamespace: "n", AgentAccount: "a", ControllerAccount: "c"}))
	seen := func(workload, addr string, port uint32, v apiv1.Verdict, rule string, ago time.Duration) Connections {
		c := Connections{Attempt: attempt(cluster, workload, addr, port), Verdict: v, Rule: rule}
		c.First, c.Last = c.First.Add(-ago), c.Last.Add(-ago)
		return c
	}
	get := func(f ConnectionFilter) map[string]*apiv1.ConnectionStat {
		t.Helper()
		f.Cluster = cluster
		if f.Limit == 0 {
			f.Limit = 5000
		}
		if f.Since.IsZero() {
			f.Since = time.Now().Add(-time.Hour)
		}
		l, _, err := b.Connections(ctx, f)
		ok(err)
		m := map[string]*apiv1.ConnectionStat{}
		for _, c := range l {
			m[fmt.Sprintf("%s %s:%d", c.Workload.Name, c.LastPeer.GetAddress(), c.Port)] = c
		}
		return m
	}
	// Two replicas write the same rows at the same time, in another order.
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			l := []Connections{seen("web", "192.0.2.1", 443, observed, "", 0), seen("web", "192.0.2.2", 443, observed, "", 0), seen("api", "192.0.2.3", 80, allowed, "builtin/x", 0)}
			if i%2 == 1 {
				l[0], l[2] = l[2], l[0]
			}
			if err := []*Store{a, b}[i%2].AddConnections(ctx, cluster, l); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	all := get(ConnectionFilter{})
	if len(all) != 3 || all["web 192.0.2.1:443"].GetCount() != 40 || all["api 192.0.2.3:80"].GetCount() != 40 {
		t.Fatal(all)
	}
	if x := all["web 192.0.2.1:443"]; x.CurrentAction != 0 || x.Peer.GetCidr() != "192.0.2.1/32" {
		t.Error(x)
	}
	// A rule that was made since changes what would be blocked, but not the past.
	r, err := a.CreateRule(ctx, alice, &apiv1.Rule{Name: "one", Action: apiv1.Action_ACTION_ALLOW, Direction: apiv1.Direction_DIRECTION_EGRESS, Scope: &apiv1.Scope{Cluster: cluster, Namespace: "shop"}, Peer: &apiv1.Peer{Kind: &apiv1.Peer_Cidr{Cidr: "192.0.2.1/32"}}})
	ok(err)
	if m := get(ConnectionFilter{Blocked: true}); len(m) != 1 || m["web 192.0.2.2:443"] == nil {
		t.Error(m)
	}
	if x := get(ConnectionFilter{})["web 192.0.2.1:443"]; x.CurrentRuleId != r.Id || x.CurrentAction != apiv1.Action_ACTION_ALLOW || x.Verdict != observed {
		t.Error(x)
	}
	// Hours are added up; what is older than the period is not.
	ok(a.AddConnections(ctx, cluster, []Connections{seen("web", "192.0.2.1", 443, observed, "", 3*time.Hour), seen("web", "192.0.2.7", 443, observed, "", 50*time.Hour)}))
	if m := get(ConnectionFilter{Since: time.Now().Add(-5 * time.Hour)}); m["web 192.0.2.1:443"].GetCount() != 41 || m["web 192.0.2.7:443"] != nil {
		t.Error(m)
	}
	// Filters.
	if m := get(ConnectionFilter{Workload: "AP"}); len(m) != 1 {
		t.Error(m)
	}
	if m := get(ConnectionFilter{Verdict: allowed}); len(m) != 1 {
		t.Error(m)
	}
	if m := get(ConnectionFilter{Grants: []access.Grant{}}); len(m) != 0 {
		t.Error("shown without a grant: ", m)
	}
	if m := get(ConnectionFilter{Grants: []access.Grant{{Role: access.Viewer, Cluster: cluster, Namespace: "bank"}}}); len(m) != 0 {
		t.Error("shown with a grant for another namespace: ", m)
	}
	if l, more, err := a.Connections(ctx, ConnectionFilter{Cluster: cluster, Since: time.Now().Add(-time.Hour), Limit: 2}); err != nil || len(l) != 2 || !more {
		t.Error(l, more, err)
	}
	// Many clients of one workload do not fill the database.
	var many []Connections
	for i := range maxPeers + 200 {
		many = append(many, seen("front", fmt.Sprintf("198.51.%d.%d", i/250, i%250), 80, allowed, "x", 0))
	}
	ok(a.AddConnections(ctx, cluster, many[:700]))
	ok(a.AddConnections(ctx, cluster, many[700:]))
	ok(a.AddConnections(ctx, cluster, many[:10]))
	m := get(ConnectionFilter{Workload: "front"})
	if x := m["front :0"]; len(m) != maxPeers+1 || x.GetCount() != 200 || x.GetPeer() != nil {
		t.Error(len(m), x)
	}
	if x := m["front 198.51.0.3:80"]; x.GetCount() != 2 {
		t.Error(x)
	}
	o, err := b.Overview(ctx, nil, cluster, time.Now().Add(-5*time.Hour), 2)
	ok(err)
	if len(o.TopTalkers) != 2 || o.TopTalkers[0].Workload.Name != "front" || o.TopTalkers[0].Count != maxPeers+210 || o.Totals[0].Count != maxPeers+250 || o.Totals[3].Count != 81 || len(o.Hours) < 3 {
		t.Error(o)
	}
	ok(a.DeleteConnections(ctx, time.Now().Add(-10*time.Hour)))
	if m := get(ConnectionFilter{Since: time.Now().Add(-100 * time.Hour)}); m["web 192.0.2.7:443"] != nil || m["web 192.0.2.1:443"].GetCount() != 41 {
		t.Error("deleted the wrong hours")
	}
}
