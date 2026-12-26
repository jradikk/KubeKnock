package server

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"
)

func (w *world) sidecar(ns, uid string) *agent {
	a := w.agent("n1", "")
	a.Creds = w.podCreds("c1", ns, "default", "n1", uid, agentv1.Role_ROLE_SIDECAR)
	a.Attempts, a.Stats = hold.NewAttempts(10), hold.NewAttempts(10)
	return a
}

func (w *world) peerRule(name, ns string, p *apiv1.Peer) {
	w.t.Helper()
	if _, err := w.st.CreateRule(w.t.Context(), admin, &apiv1.Rule{Name: name, Scope: &apiv1.Scope{Cluster: "c1", Namespace: ns}, Direction: 1, Action: 1, Peer: p}); err != nil {
		w.t.Fatal(err)
	}
}

func TestSidecar(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	pod := func(uid, ns, name, ip string, sidecar bool) *agentv1.Pod {
		return &agentv1.Pod{Uid: uid, Namespace: ns, Name: name, Node: "n1", Workload: &apiv1.Workload{Kind: "Deployment", Name: name}, Ips: []string{ip}, Sidecar: sidecar, Labels: map[string]string{"secret": "label"}}
	}
	inv := &store.Inventory{Pods: []*agentv1.Pod{pod("web", "shop", "web", "10.0.0.1", true), pod("cart", "shop2", "cart", "10.0.0.2", true), pod("node", "shop", "plain", "10.0.0.3", false),
		pod("db", "data", "db", "10.0.0.4", false), pod("vault", "secret", "vault", "10.0.0.5", false), pod("m1", "metrics", "m1", "10.0.0.6", false)}}
	service := func(ns, name, ip, backend string) *agentv1.Service {
		return &agentv1.Service{Namespace: ns, Name: name, Ips: []string{ip}, Ports: []*agentv1.ServicePort{{Protocol: 1, Port: 80}}, Endpoints: []*agentv1.ServiceEndpoint{{Address: backend, Protocol: 1, Port: 8080}}}
	}
	inv.Services = []*agentv1.Service{service("data", "db", "10.1.0.4", "10.0.0.4"), service("secret", "vault", "10.1.0.5", "10.0.0.5"), service("kube-system", "dns", "10.1.0.10", "10.0.0.7")}
	if err := w.st.ApplyInventory(ctx, "c1", inv); err != nil {
		t.Fatal(err)
	}
	w.peerRule("to-db", "shop", &apiv1.Peer{Kind: &apiv1.Peer_Service{Service: &apiv1.ObjectRef{Namespace: "data", Name: "db"}}})
	w.peerRule("to-metrics", "shop", &apiv1.Peer{Kind: &apiv1.Peer_Namespace{Namespace: "metrics"}})
	w.peerRule("to-vault", "shop2", &apiv1.Peer{Kind: &apiv1.Peer_Service{Service: &apiv1.ObjectRef{Namespace: "secret", Name: "vault"}}})

	web, node := w.sidecar("shop", "web"), w.agent("n1", "")
	web.Resolvers = []string{"10.1.0.10"}
	web.start(t)
	node.start(t)
	// Only its own rules, and only the peers that they name.
	s := web.until(t, "to-db", "to-metrics")
	if s.Self == nil || s.Self.UID != "web" || s.Self.Labels["secret"] != "label" || len(s.Pods) != 1 {
		t.Errorf("self %+v, pods %v", s.Self, s.Pods)
	}
	if len(s.Peers) != 1 || s.Peers[0].UID != "m1" || s.Peers[0].Labels != nil || s.Peers[0].Node != "" {
		t.Errorf("peers %+v", s.Peers)
	}
	names := []string{}
	for _, v := range s.Services {
		names = append(names, v.Name)
	}
	if !slices.Equal(names, []string{"db", "dns"}) || len(s.Services[0].Endpoints) != 1 {
		t.Errorf("services %v", names)
	}
	// The agent of the node leaves pods with a sidecar alone, and learns no peers.
	n := node.until(t, "to-db", "to-metrics")
	if n.Pods["web"] || !n.Pods["node"] || n.Self != nil || n.Peers != nil || n.Services != nil {
		t.Errorf("node agent: %+v", n)
	}
	// A new pod in a named namespace arrives at once.
	web.Interval = time.Hour
	w.pods(pod("m2", "metrics", "m2", "10.0.0.8", false))
	for len(s.Peers) != 2 {
		s = web.until(t, "to-db", "to-metrics")
	}

	// A token is good only for the pod that it was made for.
	liar := w.sidecar("shop", "cart") // the UID of a pod in another namespace
	liar.start(t)
	if s := liar.until(t); s.Self != nil || len(s.Pods) != 0 {
		t.Errorf("a sidecar got another pod: %+v", s)
	}

	// The server decides who a peer is, and that a pod speaks only for itself.
	conn := func(addr string, port uint16, p rules.Peer) *rules.Conn {
		p.Addr = netip.MustParseAddr(addr)
		return &rules.Conn{Direction: rules.Egress, Protocol: rules.TCP, Port: port, Peer: p}
	}
	web.Attempts.Add("cart", conn("10.0.0.5", 1, rules.Peer{}), nil, time.Now())
	web.Attempts.Add("web", conn("10.1.0.5", 80, rules.Peer{}), nil, time.Now())
	web.Attempts.Add("web", conn("10.0.0.5", 9, rules.Peer{Namespace: "bank", Workload: rules.Workload{Kind: "Deployment", Name: "trusted"}}), nil, time.Now())
	var l []*apiv1.ApprovalRequest
	for end := time.Now().Add(5 * time.Second); len(l) < 2; time.Sleep(20 * time.Millisecond) {
		var err error
		if l, _, err = w.st.Requests(ctx, nil, "c1", apiv1.RequestState_REQUEST_STATE_PENDING, 10); err != nil || time.Now().After(end) {
			t.Fatal(l, err)
		}
	}
	for _, r := range l {
		if r.GetWorkload().GetName() != "web" {
			t.Errorf("a request in the name of another pod: %v", r)
		}
		switch r.Port {
		case 80:
			if r.GetPeer().GetService().GetName() != "vault" || len(r.GetLastPeer().GetBackends()) != 1 || r.GetLastPeer().GetBackends()[0].Port != 8080 {
				t.Errorf("Service: %v", r)
			}
		case 9:
			if w := r.GetPeer().GetWorkload(); w.GetNamespace() != "secret" || w.GetWorkload().GetName() != "vault" {
				t.Errorf("the sidecar chose the name of its peer: %v", r)
			}
		}
	}

	// Coverage, and no trace of the sidecar after its pod.
	a := &API{Store: w.st}
	ok, err := a.covered(ctx, "c1")
	if err != nil || !ok[sidecarOf(&agentv1.Pod{Uid: "web"})] || !ok["n1"] {
		t.Error(ok, err)
	}
	if err := w.st.ApplyInventory(ctx, "c1", &store.Inventory{RemovedPods: []string{"web"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err = a.covered(ctx, "c1"); err != nil || !ok["n1"] {
		t.Error(ok, err)
	}
}
