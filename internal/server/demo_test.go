//go:build demo

package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"
	"kubeknock/internal/ui"
)

// TestDemo serves the UI with sample data until the file $DEMO_STOP exists. It is for
// work on the UI and for its browser tests that need no cluster: hack/ui-demo.sh.
func TestDemo(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	wl := func(kind, name string) *apiv1.Workload { return &apiv1.Workload{Kind: kind, Name: name} }
	w.pods(&agentv1.Pod{Uid: "1", Namespace: "shop", Name: "web-1", Node: "n1", Workload: wl("Deployment", "web")}, &agentv1.Pod{Uid: "2", Namespace: "shop", Name: "web-2", Node: "n2", Workload: wl("Deployment", "web")},
		&agentv1.Pod{Uid: "3", Namespace: "shop", Name: "db-0", Node: "n1", Workload: wl("StatefulSet", "db")}, &agentv1.Pod{Uid: "4", Namespace: "bank", Name: "ledger-1", Node: "n1", Workload: wl("Deployment", "ledger")},
		&agentv1.Pod{Uid: "5", Namespace: "monitoring", Name: "exporter-1", Node: "n1", HostNetwork: true, Workload: wl("DaemonSet", "exporter")})
	check(w.st.SawAgent(ctx, identity.ID{TrustDomain: "kk.test", Cluster: "c1", Kind: identity.NodeAgent, Node: "n1"}, "r", &agentv1.AgentStatus{Version: "demo", PodsProtected: 4}))
	seen := func(ns, kind, name string, d apiv1.Direction, port uint32, p *apiv1.PeerInfo, n uint64, ago time.Duration) store.Attempt {
		at := time.Now().Add(-ago)
		return store.Attempt{Subject: rules.Subject{Cluster: "c1", Namespace: ns, Workload: rules.Workload{Kind: kind, Name: name}}, Direction: d, Protocol: apiv1.Protocol_PROTOCOL_TCP, Port: port, Peer: p, Count: n, First: at, Last: at}
	}
	const out, in = apiv1.Direction_DIRECTION_EGRESS, apiv1.Direction_DIRECTION_INGRESS
	host := func(name, addr string) *apiv1.PeerInfo {
		return &apiv1.PeerInfo{Address: addr, Hostnames: []string{name}}
	}
	db := &apiv1.PeerInfo{Address: "10.43.0.9", Services: []*apiv1.ObjectRef{{Namespace: "shop", Name: "db"}}, Backends: []*apiv1.Backend{{Namespace: "shop", Workload: wl("StatefulSet", "db"), Port: 5432}}}
	check(w.st.AddAttempts(ctx, "c1", []store.Attempt{seen("shop", "Deployment", "web", out, 443, host("api.payments.example", "192.0.2.10"), 14, 40*time.Minute), seen("shop", "Deployment", "web", out, 5432, db, 3, time.Minute),
		seen("bank", "Deployment", "ledger", in, 8080, &apiv1.PeerInfo{Address: "10.42.0.7", Namespace: "shop", Workload: wl("Deployment", "web")}, 2, 26*time.Hour), seen("shop", "Job", "old-report", out, 25, host("<img src=x onerror=alert(1)>.example", "198.51.100.3"), 1, 3*time.Hour)}))
	var stats []store.Connections
	add := func(v apiv1.Verdict, rule string, a store.Attempt) {
		stats = append(stats, store.Connections{Attempt: a, Verdict: v, Rule: rule})
	}
	for h := range 30 {
		ago := time.Duration(h) * time.Hour
		add(apiv1.Verdict_VERDICT_ALLOWED, "builtin/cluster-dns", seen("shop", "Deployment", "web", out, 53, host("kube-dns", "10.43.0.10"), uint64(300+90*(h%7)), ago))
		add(apiv1.Verdict_VERDICT_OBSERVED, "", seen("bank", "Deployment", "ledger", out, 443, host("rates.example", "192.0.2.20"), uint64(60+11*(h%5)), ago))
		add(apiv1.Verdict_VERDICT_OBSERVED, "", seen("bank", "Deployment", "ledger", out, 80, host("rates.example", "192.0.2.20"), 5, ago))
		add(apiv1.Verdict_VERDICT_OBSERVED, "", seen("shop", "StatefulSet", "db", out, 443, host("backup.example", "192.0.2.30"), 2, ago))
		if h%3 == 0 {
			add(apiv1.Verdict_VERDICT_DENIED, "x", seen("shop", "StatefulSet", "db", out, 443, host("tracker.example", "203.0.113.5"), uint64(20+h), ago))
			add(apiv1.Verdict_VERDICT_HELD, "", seen("shop", "Deployment", "web", out, 443, host("api.payments.example", "192.0.2.10"), 14, ago))
		}
	}
	check(w.st.AddConnections(ctx, "c1", stats))
	_, err := w.st.CreateRule(ctx, store.Actor{Name: "demo"}, &apiv1.Rule{Name: "deny-trackers", Action: apiv1.Action_ACTION_DENY, Direction: out, Scope: &apiv1.Scope{Cluster: "c1", Namespace: "shop"}, Peer: &apiv1.Peer{Kind: &apiv1.Peer_Cidr{Cidr: "203.0.113.0/24"}}})
	check(err)
	check(w.st.SetMode(ctx, store.Actor{Name: "demo"}, &apiv1.ModeSetting{Cluster: "c1", Namespace: "shop", Mode: apiv1.Mode_MODE_RESTRICTIVE}))

	auth, err := NewBootstrapAdmin(strings.Repeat("demo", 8))
	check(err)
	h, err := NewHandler(ctx, &API{Store: w.st}, auth, func(context.Context) error { return nil }, LoginRoutes(false, auth), ui.Routes)
	check(err)
	l, err := net.Listen("tcp", os.Getenv("DEMO_ADDR"))
	check(err)
	go func() { _ = http.Serve(l, h) }()
	fmt.Println("ready on", l.Addr())
	for {
		if _, err := os.Stat(os.Getenv("DEMO_STOP")); err == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
