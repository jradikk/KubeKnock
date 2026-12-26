package store

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/rules"
)

const (
	isPending = apiv1.RequestState_REQUEST_STATE_PENDING
	isAllowed = apiv1.RequestState_REQUEST_STATE_ALLOWED
	isDenied  = apiv1.RequestState_REQUEST_STATE_DENIED
)

func attempt(cluster, workload, addr string, port uint32) Attempt {
	now := time.Now()
	return Attempt{Subject: rules.Subject{Cluster: cluster, Namespace: "shop", Workload: rules.Workload{Kind: "Deployment", Name: workload}}, Direction: apiv1.Direction_DIRECTION_EGRESS, Protocol: apiv1.Protocol_PROTOCOL_TCP,
		Port: port, Peer: &apiv1.PeerInfo{Address: addr}, Count: 1, First: now, Last: now}
}

// testRequests uses two replicas on the same database.
func testRequests(t *testing.T, a, b *Store) {
	ctx, cluster := t.Context(), "requests"
	if err := a.PutCluster(ctx, alice, &Cluster{Name: cluster, Issuer: "i", JWKS: jwks(t), AgentNamespace: "n", AgentAccount: "a", ControllerAccount: "c"}); err != nil {
		t.Fatal(err)
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	list := func(state apiv1.RequestState) map[string]*apiv1.ApprovalRequest {
		t.Helper()
		l, _, err := b.Requests(ctx, nil, cluster, state, 1000)
		ok(err)
		m := map[string]*apiv1.ApprovalRequest{}
		for _, r := range l {
			m[fmt.Sprintf("%s %s:%d", r.Workload.Name, r.LastPeer.Address, r.Port)] = r
		}
		return m
	}

	// Rules of the other tests that apply to every cluster would cover these requests.
	left, err := a.Rules(ctx, cluster)
	ok(err)
	for _, r := range left {
		t.Logf("remove %s: cluster %q, namespace %q, peer %v", r.Name, r.Scope.Cluster, r.Scope.Namespace, r.Peer)
		ok(a.DeleteRule(ctx, alice, r.Id, r.Revision))
	}

	// One hundred replicas on two servers make one request.
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			if err := []*Store{a, b}[i%2].AddAttempts(ctx, cluster, []Attempt{attempt(cluster, "web", "192.0.2.1", 443)}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got := list(isPending)
	r := got["web 192.0.2.1:443"]
	if len(got) != 1 || r.GetAttempts() != 100 || r.GetPeer().GetCidr() != "192.0.2.1/32" {
		t.Fatalf("%v", got)
	}

	// Two approvers at the same time: one wins, the other learns about it.
	var errs [2]error
	for i, s := range []*Store{a, b} {
		wg.Go(func() {
			_, _, errs[i] = s.Decide(ctx, Actor{Name: fmt.Sprint("approver", i), Source: "approval", Reason: "ok"}, r.Id, Decision{Action: apiv1.Action_ACTION_ALLOW, ExpiresAt: time.Now().Add(2 * time.Second)})
		})
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) || !errors.Is(errors.Join(errs[0], errs[1]), ErrConflict) {
		t.Fatal(errs)
	}
	q, err := a.Request(ctx, r.Id)
	ok(err)
	if q.State != isAllowed || q.RuleId == "" || q.DecidedBy == "" || q.Comment != "ok" {
		t.Errorf("%v", q)
	}
	rule1, err := a.Rule(ctx, q.RuleId)
	ok(err)
	if rule1.Source != "approval" || rule1.ExpiresAt == nil || rule1.Scope.Workload.Name != "web" {
		t.Errorf("%v", rule1)
	}

	// An attempt from before the agent got the rule opens nothing. After the rule has
	// expired, the next one opens a new request.
	ok(a.AddAttempts(ctx, cluster, []Attempt{attempt(cluster, "web", "192.0.2.1", 443)}))
	if n := len(list(isPending)); n != 0 {
		t.Errorf("%d requests although a rule covers them", n)
	}
	time.Sleep(time.Until(rule1.ExpiresAt.AsTime()) + 50*time.Millisecond)
	ok(a.AddAttempts(ctx, cluster, []Attempt{attempt(cluster, "web", "192.0.2.1", 443)}))
	if n := list(isPending)["web 192.0.2.1:443"]; n == nil || n.Id == r.Id {
		t.Errorf("after the rule expired: %v", n)
	}

	// Any rule that covers requests closes them, and a deny rule wins.
	ok(a.AddAttempts(ctx, cluster, []Attempt{attempt(cluster, "api", "192.0.2.9", 80), attempt(cluster, "api", "198.51.100.1", 80)}))
	cidr := func(name, c string, act apiv1.Action) *apiv1.Rule {
		x := rule(name, cluster)
		x.Peer, x.Action = &apiv1.Peer{Kind: &apiv1.Peer_Cidr{Cidr: c}}, act
		return x
	}
	_, err = b.Import(ctx, alice, []*apiv1.Rule{cidr("a", "192.0.2.0/24", apiv1.Action_ACTION_ALLOW), cidr("b", "192.0.2.9/32", apiv1.Action_ACTION_DENY)}, nil, nil, true)
	ok(err)
	if n := len(list(isPending)); n != 3 {
		t.Errorf("a dry run closed requests: %d left", n)
	}
	_, err = b.Import(ctx, alice, []*apiv1.Rule{cidr("a", "192.0.2.0/24", apiv1.Action_ACTION_ALLOW), cidr("b", "192.0.2.9/32", apiv1.Action_ACTION_DENY)}, nil, nil, false)
	ok(err)
	if got := list(isPending); len(got) != 1 || got["api 198.51.100.1:80"] == nil {
		t.Errorf("left: %v", got)
	}
	if list(isDenied)["api 192.0.2.9:80"] == nil || list(isAllowed)["web 192.0.2.1:443"] == nil {
		t.Error("closed with the wrong result")
	}

	// Dismissing makes no rule, and the next attempt opens it again.
	open := list(isPending)["api 198.51.100.1:80"]
	_, err = a.Dismiss(ctx, alice, open.Id)
	ok(err)
	if _, err := a.Dismiss(ctx, alice, open.Id); !errors.Is(err, ErrConflict) {
		t.Error(err)
	}
	ok(a.AddAttempts(ctx, cluster, []Attempt{attempt(cluster, "api", "198.51.100.1", 80)}))
	if n := list(isPending)["api 198.51.100.1:80"]; n == nil || n.Attempts != 1 {
		t.Errorf("%v", n)
	}

	// A port scan becomes one more item after the limit.
	var scan []Attempt
	for i := range uint32(hold.MaxPending + 700) {
		scan = append(scan, attempt(cluster, "scanner", "203.0.113.1", i+1))
	}
	ok(a.AddAttempts(ctx, cluster, scan))
	ok(a.AddAttempts(ctx, cluster, []Attempt{{Subject: scan[0].Subject, Direction: scan[0].Direction, Count: 5, First: time.Now(), Last: time.Now()}}))
	n, grouped := 0, (*apiv1.ApprovalRequest)(nil)
	for _, r := range list(isPending) {
		if r.Workload.Name == "scanner" {
			if n++; r.Peer == nil {
				grouped = r
			}
		}
	}
	if n != hold.MaxPending+1 || grouped.GetAttempts() != 705 {
		t.Fatalf("%d items, grouped: %v", n, grouped)
	}
	if grouped.LastPeer.GetAddress() != "203.0.113.1" {
		t.Error("the grouped item has no example")
	}
	if _, _, err := a.Decide(ctx, alice, grouped.Id, Decision{Action: apiv1.Action_ACTION_ALLOW}); !errors.Is(err, ErrGrouped) {
		t.Error(err)
	}

	// Both sides at once.
	db := attempt(cluster, "web", "10.0.0.9", 5432)
	db.Peer.Services = []*apiv1.ObjectRef{{Namespace: "db", Name: "pg"}}
	db.Peer.Backends = []*apiv1.Backend{{Namespace: "db", Workload: &apiv1.Workload{Kind: "StatefulSet", Name: "pg"}, Port: 15432}}
	ok(a.AddAttempts(ctx, cluster, []Attempt{db, attempt(cluster, "web", "192.0.3.1", 1)}))
	_, made, err := a.Decide(ctx, alice, list(isPending)["web 10.0.0.9:5432"].Id, Decision{Action: apiv1.Action_ACTION_ALLOW, BothSides: true})
	ok(err)
	if len(made) != 2 || made[0].Peer.GetService().GetName() != "pg" || made[1].Scope.Workload.Name != "pg" || made[1].Ports[0].Port != 15432 || made[1].Direction != apiv1.Direction_DIRECTION_INGRESS || made[1].Peer.GetWorkload().GetWorkload().GetName() != "web" {
		t.Errorf("%v", made)
	}
	if _, _, err := a.Decide(ctx, alice, list(isPending)["web 192.0.3.1:1"].Id, Decision{Action: apiv1.Action_ACTION_ALLOW, BothSides: true}); !errors.Is(err, ErrOtherSide) {
		t.Error(err)
	}
	if list(isPending)["web 192.0.3.1:1"] == nil {
		t.Error("a refused decision changed something")
	}
	if _, err := a.db.Exec(ctx, "UPDATE requests SET first_seen = first_seen - interval '7 days', last_seen = last_seen - interval '7 days' WHERE state = 1"); err != nil {
		t.Fatal(err)
	}
	ok(a.AddAttempts(ctx, cluster, []Attempt{attempt(cluster, "web", "192.0.3.1", 1)}))
	if r := list(isPending)["web 192.0.3.1:1"]; r.GetAttempts() != 2 {
		t.Errorf("after seven days: %v", r)
	}
}

// testRuleAndRequestTogether creates a rule and its request at the same moment.
func testRuleAndRequestTogether(t *testing.T, a, b *Store) {
	ctx := t.Context()
	for i := range 30 {
		addr := fmt.Sprintf("198.18.7.%d", i+1)
		x := rule(fmt.Sprint("race", i), "requests")
		x.Peer = &apiv1.Peer{Kind: &apiv1.Peer_Cidr{Cidr: addr + "/32"}}
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := a.CreateRule(ctx, alice, x); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			if err := b.AddAttempts(ctx, "requests", []Attempt{attempt("requests", "race", addr, 443)}); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
	}
	l, _, err := a.Requests(ctx, nil, "requests", isPending, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range l {
		if r.Workload.Name == "race" {
			t.Errorf("open although a rule covers it: %v", r)
		}
	}
}
