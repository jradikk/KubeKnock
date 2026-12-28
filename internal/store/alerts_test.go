package store

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
)

func testAlerts(t *testing.T, a, b *Store) {
	ctx, cluster := t.Context(), "alerts"
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := a.db.Exec(ctx, sql, args...)
		ok(err)
	}
	exec("DELETE FROM requests")
	exec("DELETE FROM agents")
	exec("DELETE FROM connections")
	ok(a.PutCluster(ctx, alice, &Cluster{Name: cluster, Issuer: "i", JWKS: jwks(t), AgentNamespace: "n", AgentAccount: "a", ControllerAccount: "c"}))
	ok(a.AddAttempts(ctx, cluster, []Attempt{attempt(cluster, "web", "192.0.2.1", 443), attempt(cluster, "web", "192.0.2.2", 80), attempt(cluster, "api", "192.0.2.3", 80)}))
	// check looks for alerts with both replicas at once and returns what is new.
	check := func(kind apiv1.AlertKind) (out []AlertItem) {
		t.Helper()
		var wg sync.WaitGroup
		for i := range 6 {
			wg.Go(func() {
				if err := []*Store{a, b}[i%2].CheckAlerts(ctx); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		l, err := a.DueAlertEvents(ctx, time.Minute, 100)
		ok(err)
		for _, e := range l {
			var x AlertBody
			ok(json.Unmarshal(e.Body, &x))
			if x.Kind == kind {
				out = append(out, x.Items...)
			}
			ok(a.AlertEventDone(ctx, e.ID))
		}
		return out
	}
	const (
		waiting = apiv1.AlertKind_ALERT_KIND_REQUEST_WAITING
		silent  = apiv1.AlertKind_ALERT_KIND_AGENT_SILENT
		jump    = apiv1.AlertKind_ALERT_KIND_DENIED_JUMP
		off     = apiv1.AlertKind_ALERT_KIND_RESTRICTIVE_OFF
		ending  = apiv1.AlertKind_ALERT_KIND_RULE_ENDING
	)
	exec("UPDATE requests SET first_seen = now() - interval '6 minutes', last_seen = now() - interval '3 minutes' WHERE workload_name = 'web'")
	if l := check(waiting); l != nil {
		t.Fatalf("an alert without a destination: %+v", l)
	}
	d, err := a.PutDestination(ctx, alice, &apiv1.AlertDestination{Name: "ops", Type: 1, Url: "https://hook.example"}, nil, func(id string) ([]byte, error) { return []byte("sealed for " + id), nil })
	ok(err)
	if !d.HasSecret || d.Secret != "" {
		t.Errorf("%v", d)
	}
	s, err := a.Alerts(ctx)
	ok(err)
	if len(s.Alerts) != 5 || slices.ContainsFunc(s.Alerts, func(x *apiv1.Alert) bool { return x.DestinationId != d.Id }) {
		t.Errorf("the first destination was not chosen: %v", s.Alerts)
	}
	if _, err := a.PutDestination(ctx, alice, &apiv1.AlertDestination{Name: "ops", Type: 1, Url: "https://x.example"}, nil, nil); !errors.Is(err, ErrConflict) {
		t.Error("two destinations with one name: ", err)
	}

	// Requests: only those that wait long enough, one item for a workload, once.
	l := check(waiting)
	if len(l) != 1 || l[0].Workload != "web" || l[0].Count != 2 || len(l[0].To) != 2 || !strings.Contains(strings.Join(l[0].To, " "), "192.0.2.1") {
		t.Fatalf("%+v", l)
	}
	if l := check(waiting); l != nil {
		t.Errorf("repeated at once: %+v", l)
	}
	exec("UPDATE alert_sent SET at = now() - interval '61 minutes'")
	exec("UPDATE requests SET last_seen = now() - interval '2 hours', first_seen = now() - interval '3 hours'")
	exec("INSERT INTO alert_sent SELECT 1, cluster || '/' || namespace || '/' || workload_kind || '/' || workload_name, now() - interval '61 minutes' FROM requests ON CONFLICT DO NOTHING")
	if l := check(waiting); l != nil {
		t.Errorf("repeated without another attempt: %+v", l)
	}
	exec("UPDATE requests SET last_seen = now() WHERE workload_name = 'web'")
	if l := check(waiting); len(l) != 1 {
		t.Errorf("not repeated after another attempt: %+v", l)
	}
	ok(a.SetAlert(ctx, alice, &apiv1.Alert{Kind: waiting, Enabled: false, Limit: 60, DestinationId: d.Id}))
	exec("DELETE FROM alert_sent")
	if l := check(waiting); l != nil {
		t.Errorf("an alert that is off: %+v", l)
	}

	// Agents.
	id := identity.ID{TrustDomain: "x", Cluster: cluster, Kind: identity.NodeAgent, Node: "worker-1"}
	ok(a.SawAgent(ctx, id, "r", &agentv1.AgentStatus{}))
	if l := check(silent); l != nil {
		t.Errorf("a healthy agent: %+v", l)
	}
	exec("UPDATE agents SET last_seen = now() - interval '10 minutes'")
	exec("UPDATE alert_state SET checked_at = now() - interval '2 hours'")
	if l := check(silent); l != nil {
		t.Errorf("the server was away, not the agent: %+v", l)
	}
	exec("UPDATE alert_state SET since = now() - interval '1 day'")
	if l := check(silent); len(l) != 1 || l[0].Agent != "worker-1" || l[0].Cluster != cluster {
		t.Errorf("%+v", l)
	}
	exec("UPDATE alert_sent SET at = now() - interval '2 hours' WHERE kind = 2")
	exec("UPDATE agents SET last_seen = now() - interval '3 hours'")
	if l := check(silent); l != nil {
		t.Errorf("the same outage again: %+v", l)
	}
	exec("UPDATE agents SET last_seen = now() - interval '10 minutes'")
	if l := check(silent); len(l) != 1 {
		t.Errorf("another outage: %+v", l)
	}

	// Denied connections.
	c := Connections{Attempt: attempt(cluster, "web", "192.0.2.9", 25), Verdict: apiv1.Verdict_VERDICT_DENIED, Rule: "x"}
	c.Count = 49
	ok(a.AddConnections(ctx, cluster, []Connections{c}))
	if l := check(jump); l != nil {
		t.Errorf("below the limit: %+v", l)
	}
	c.Attempt = attempt(cluster, "web", "192.0.2.10", 25) // the workload counts, not the peer
	c.Count = 1
	ok(a.AddConnections(ctx, cluster, []Connections{c}))
	if l := check(jump); len(l) != 1 || l[0].Count != 50 || l[0].Workload != "web" {
		t.Errorf("%+v", l)
	}

	// The mode. Only the end of restrictive mode counts, wherever it comes from.
	mode := func(ns string, m apiv1.Mode) *apiv1.ModeSetting {
		return &apiv1.ModeSetting{Cluster: cluster, Namespace: ns, Mode: m}
	}
	const restrictive, permissive = apiv1.Mode_MODE_RESTRICTIVE, apiv1.Mode_MODE_PERMISSIVE
	ok(a.SetMode(ctx, alice, mode("", restrictive)))
	ok(a.SetMode(ctx, alice, mode("shop", restrictive)))
	ok(a.SetMode(ctx, alice, mode("shop", apiv1.Mode_MODE_UNSPECIFIED))) // still restrictive, from the cluster
	if l := check(off); l != nil {
		t.Errorf("%+v", l)
	}
	ok(a.SetMode(ctx, alice, mode("shop", permissive)))
	if l := check(off); len(l) != 1 || l[0].Namespace != "shop" || l[0].By != "alice" || l[0].Mode != "permissive" {
		t.Errorf("%+v", l)
	}
	ok(a.SetMode(ctx, alice, mode("shop", permissive)))
	if l := check(off); l != nil {
		t.Errorf("nothing changed: %+v", l)
	}
	ok(a.SetMode(ctx, alice, mode("", apiv1.Mode_MODE_UNSPECIFIED)))
	if l := check(off); len(l) != 1 || l[0].Namespace != "" {
		t.Errorf("a removed setting: %+v", l)
	}

	// Rules that end.
	ok(a.SetAlert(ctx, alice, &apiv1.Alert{Kind: ending, Enabled: true, Limit: 86400, DestinationId: d.Id}))
	for name, end := range map[string]time.Duration{"short": time.Hour, "far": 72 * time.Hour, "soon": 12 * time.Hour} {
		r := rule(name, cluster)
		r.Scope.Namespace = "bank" // or it would cover the requests
		r.ExpiresAt = timestamppb.New(time.Now().Add(end))
		_, err := a.CreateRule(ctx, alice, r)
		ok(err)
	}
	if l := check(ending); l != nil {
		t.Errorf("%+v", l)
	}
	exec("UPDATE rules SET updated_at = now() - interval '71 hours' WHERE name = 'soon' AND cluster = $1", cluster)
	if l := check(ending); len(l) != 1 || l[0].Rule != "soon" {
		t.Errorf("%+v", l)
	}
	if l := check(ending); l != nil {
		t.Errorf("twice: %+v", l)
	}

	// Many things make one message.
	exec("DELETE FROM alert_sent")
	ok(a.SetAlert(ctx, alice, &apiv1.Alert{Kind: waiting, Enabled: true, DestinationId: d.Id}))
	var many []Attempt
	for i := range maxAlertItems + 5 {
		many = append(many, attempt(cluster, "w"+string(rune('a'+i)), "192.0.2.1", 443))
	}
	ok(a.AddAttempts(ctx, cluster, many))
	ok(a.CheckAlerts(ctx))
	ev, err := a.DueAlertEvents(ctx, time.Minute, 100)
	ok(err)
	i := slices.IndexFunc(ev, func(e AlertEvent) bool { return strings.Contains(string(e.Body), `"kind": 1`) })
	var x AlertBody
	if i >= 0 {
		ok(json.Unmarshal(ev[i].Body, &x))
	}
	if len(x.Items) != maxAlertItems || x.More != 7 {
		t.Errorf("%d items and %d more", len(x.Items), x.More)
	}
	if l, err := b.DueAlertEvents(ctx, time.Minute, 100); err != nil || len(l) != 0 {
		t.Errorf("two replicas send the same: %v %v", l, err)
	}

	// An address does not change under a secret that was checked for another one.
	old, err := a.Destination(ctx, d.Id)
	ok(err)
	d.Url = "https://other.example"
	_, err = a.PutDestination(ctx, alice, d, old, func(string) ([]byte, error) { return []byte("n"), nil })
	ok(err)
	if _, err := a.PutDestination(ctx, alice, d, old, nil); !errors.Is(err, ErrConflict) {
		t.Error(err)
	}
	ok(a.DeleteDestination(ctx, alice, d.Id))
	s, err = a.Alerts(ctx)
	ok(err)
	if len(s.Destinations) != 0 || s.Alerts[0].DestinationId != "" {
		t.Errorf("%v", s)
	}
	var left int
	ok(a.db.QueryRow(ctx, "SELECT count(*) FROM alert_events").Scan(&left))
	if left != 0 {
		t.Errorf("%d messages for a destination that is gone", left)
	}
	if err := a.DeleteDestination(ctx, alice, d.Id); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	log, err := a.Audit(ctx, 0, 200)
	ok(err)
	for _, e := range log {
		if strings.Contains(string(e.Detail), "sealed") || strings.Contains(string(e.Detail), "hook.example") {
			t.Errorf("the audit log has %s", e.Detail)
		}
	}
}

func testApps(t *testing.T, a, b *Store) {
	ctx := t.Context()
	n := byte(0)
	h := func() []byte { n++; return hashOf(n) }
	pass := func(*App) error { return nil }
	login := func(user string) (code []byte) {
		t.Helper()
		code = h()
		if err := a.CreateApp(ctx, Actor{Name: user}, &App{ClientID: "c", Name: "app", User: user, Scopes: []string{"read"}, RedirectURI: "r", Challenge: "x", Expires: time.Now().Add(time.Hour)}, code, time.Minute); err != nil {
			t.Fatal(err)
		}
		return code
	}
	// One code, many replicas: only one gets tokens. And as it was used twice, those end.
	code := login("ann")
	var mu sync.Mutex
	var good [][]byte
	var wg sync.WaitGroup
	for i := range 6 {
		at, rt := h(), h()
		wg.Go(func() {
			if _, err := []*Store{a, b}[i%2].UseCode(ctx, code, at, rt, time.Hour, pass); err == nil {
				mu.Lock()
				good = append(good, at)
				mu.Unlock()
			} else if !errors.Is(err, ErrNotFound) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(good) != 1 {
		t.Fatalf("%d of 6 got tokens", len(good))
	}
	if _, _, err := a.AppByToken(ctx, good[0]); !errors.Is(err, ErrNotFound) {
		t.Error("the tokens of a stolen code still work: ", err)
	}
	// A refused code is used up too.
	code = login("ann")
	if _, err := a.UseCode(ctx, code, h(), h(), time.Hour, func(*App) error { return ErrNotFound }); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, err := a.UseCode(ctx, code, h(), h(), time.Hour, pass); !errors.Is(err, ErrNotFound) {
		t.Error("a refused code worked later: ", err)
	}
	// Refresh.
	at1, rt1, at2, rt2 := h(), h(), h(), h()
	if _, err := a.UseCode(ctx, login("ann"), at1, rt1, time.Hour, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := a.UseRefresh(ctx, rt1, h(), h(), time.Hour, "other"); !errors.Is(err, ErrNotFound) {
		t.Error("another client: ", err)
	}
	if _, err := a.UseRefresh(ctx, rt1, at2, rt2, time.Hour, "c"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.AppByToken(ctx, at1); !errors.Is(err, ErrNotFound) {
		t.Error("the old access token still works")
	}
	if _, err := a.UseRefresh(ctx, rt1, h(), h(), time.Hour, "c"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, _, err := a.AppByToken(ctx, at2); err != nil {
		t.Error("a repeated request ended the login: ", err)
	}
	if _, err := a.db.Exec(ctx, "UPDATE apps SET access_expires = access_expires - interval '1 minute' WHERE access = $1", at2); err != nil {
		t.Fatal(err)
	}
	if _, err := a.UseRefresh(ctx, rt1, h(), h(), time.Hour, "c"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, _, err := a.AppByToken(ctx, at2); !errors.Is(err, ErrNotFound) {
		t.Error("a stolen refresh token did not end the login")
	}
	// Whose they are, and how many.
	for range maxApps + 3 {
		if _, err := a.UseCode(ctx, login("bob"), h(), h(), time.Hour, pass); err != nil {
			t.Fatal(err)
		}
	}
	l, err := a.Apps(ctx, "bob")
	if err != nil || len(l) != maxApps {
		t.Fatal(len(l), err)
	}
	if err := a.DeleteApp(ctx, alice, l[0].ID, "ann"); !errors.Is(err, ErrNotFound) {
		t.Error("ended the login of somebody else: ", err)
	}
	if err := a.DeleteApp(ctx, alice, l[0].ID, "bob"); err != nil {
		t.Error(err)
	}
	if _, err := a.db.Exec(ctx, "UPDATE apps SET expires_at = now()"); err != nil {
		t.Fatal(err)
	}
	if err := a.CleanApps(ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := a.db.QueryRow(ctx, "SELECT count(*) FROM apps").Scan(&left); err != nil || left != 0 {
		t.Error(left, err)
	}
}

func hashOf(n byte) []byte { return []byte{1, 2, 3, n} }
