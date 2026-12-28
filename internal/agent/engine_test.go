package agent

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"kubeknock/internal/datapath"
	"kubeknock/internal/eventlog"
	"kubeknock/internal/inventory"
	"kubeknock/internal/ocsf"
	"kubeknock/internal/packet"
	"kubeknock/internal/policy"
	"kubeknock/internal/product"
	"kubeknock/internal/rules"
)

const (
	appCgroup = 100
	ztCgroup  = 200
)

type fakePod struct{ cgroup uint64 }

func (f *fakePod) SetMode(datapath.Mode) error { return nil }
func (f *fakePod) SocketCgroup(uint8, netip.AddrPort, netip.AddrPort) (uint64, bool) {
	return f.cgroup, f.cgroup != 0
}
func (*fakePod) NetNS() uint64                                  { return 7 }
func (f *fakePod) Addrs() []netip.Addr                          { return nil }
func (f *fakePod) Queues() (waiting, dropped uint64, err error) { return 0, 0, nil }
func (f *fakePod) Intact() (bool, error)                        { return true, nil }
func (f *fakePod) Close() error                                 { return nil }
func (f *fakePod) Detach() error                                { return nil }

type fakeMesh struct {
	mu        sync.Mutex
	present   bool
	known     bool
	refreshed int
}

func (m *fakeMesh) Present() bool { return m.present }
func (m *fakeMesh) Owns(id uint64) (bool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.known && id == ztCgroup, id == appCgroup
}
func (m *fakeMesh) Lookup(id uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.known = true
	m.refreshed++
	return id == ztCgroup
}

type noMetrics struct{}

func (noMetrics) Decision(rules.Action, rules.Action, time.Duration) {}

type fixture struct {
	*PodEngine
	inv  *inventory.Store
	mesh *fakeMesh
	pod  *fakePod
	mu   sync.Mutex
	evs  []*ocsf.Event
}

func setup(t *testing.T, mode rules.Mode, yaml string) *fixture {
	t.Helper()
	f := &fixture{inv: inventory.New(), mesh: &fakeMesh{}, pod: &fakePod{cgroup: appCgroup}}
	p, err := policy.Parse(strings.NewReader(yaml))
	if err != nil {
		t.Fatal(err)
	}
	vip := netip.MustParseAddr("10.43.0.10")
	log := eventlog.New(eventlog.All, time.Minute, func(e *ocsf.Event) { f.mu.Lock(); f.evs = append(f.evs, e); f.mu.Unlock() })
	e := NewEngine(Settings{Cluster: "c1", AgentMode: "daemonset", DefaultMode: mode, OnUnmatched: rules.OnUnmatchedDeny, Resolvers: []netip.Addr{vip}, DNSGrace: time.Minute},
		f.inv, log, f.mesh, noMetrics{}, time.Now)
	e.SetPolicy(p)
	e.SetNodeAddrs([]netip.Addr{netip.MustParseAddr("10.42.0.1")})
	f.inv.SetPodCIDRs([]netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")})
	f.inv.SetService(&inventory.Service{Namespace: "kube-system", Name: "kube-dns", IPs: []netip.Addr{vip}, Ports: []inventory.Port{{Protocol: rules.UDP, Port: 53}},
		Endpoints: []inventory.Endpoint{{Addr: netip.MustParseAddr("10.42.0.2"), Port: inventory.Port{Protocol: rules.UDP, Port: 53}}}})
	self := &inventory.Pod{UID: "u", Namespace: "app", Name: "api-1", IPs: []netip.Addr{netip.MustParseAddr("10.42.0.5")}, Workload: rules.Workload{Kind: "Deployment", Name: "api"}, ProbePorts: []uint16{8080}}
	f.inv.SetPod(self)
	f.PodEngine = e.NewPod(self)
	f.SetPod(f.pod)
	return f
}

func tcp(src, dst string, change ...func(*datapath.Connection)) *datapath.Connection {
	c := &datapath.Connection{Flow: packet.Flow{Protocol: 6, Src: netip.MustParseAddrPort(src), Dst: netip.MustParseAddrPort(dst)}, SYN: true}
	for _, f := range change {
		f(c)
	}
	return c
}
func ingress(c *datapath.Connection)  { c.Ingress = true }
func loopback(c *datapath.Connection) { c.Loopback = true }
func udp(c *datapath.Connection)      { c.Protocol = 17 }

// await runs a connection to its final verdict.
func await(t *testing.T, x *PodEngine, c *datapath.Connection) datapath.Verdict {
	t.Helper()
	ch := make(chan datapath.Verdict, 1)
	c.Decide = func(v datapath.Verdict) error { ch <- v; return nil }
	if v := x.Connection(c); v != datapath.Pending {
		return v
	}
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("no verdict")
		return 0
	}
}

func TestExemptions(t *testing.T) {
	f := setup(t, rules.Restrictive, "")
	for _, tc := range []struct {
		name string
		c    *datapath.Connection
		want datapath.Verdict
	}{
		{"probe", tcp("10.42.0.1:5000", "10.42.0.5:8080", ingress), datapath.Allow},
		{"node, but not a probe port", tcp("10.42.0.1:5000", "10.42.0.5:9090", ingress), datapath.Deny},
		{"probe port, but not the node", tcp("192.0.2.1:5000", "10.42.0.5:8080", ingress), datapath.Deny},
		{"probe port over udp", tcp("10.42.0.1:5000", "10.42.0.5:8080", ingress, udp), datapath.Deny},
		{"the pod connects to the node's probe port", tcp("10.42.0.5:5000", "10.42.0.1:8080"), datapath.Deny},
		{"istio probe address without istio", tcp("169.254.7.127:5000", "10.42.0.5:8080", ingress), datapath.Deny},
		{"cluster dns", tcp("10.42.0.5:5000", "10.43.0.10:53", udp), datapath.Allow},
		{"cluster dns, backend pod", tcp("10.42.0.5:5000", "10.42.0.2:53", udp), datapath.Allow},
		{"other dns server", tcp("10.42.0.5:5000", "192.0.2.53:53", udp), datapath.Deny},
		{"resolver, other port", tcp("10.42.0.5:5000", "10.43.0.10:443"), datapath.Deny},
		{"loopback", tcp("127.0.0.1:5000", "127.0.0.1:9000", loopback), datapath.Allow},
		{"own address over loopback", tcp("10.42.0.5:5000", "10.42.0.5:9000", loopback), datapath.Allow},
		{"own address, but not over loopback", tcp("10.42.0.5:5000", "10.42.0.5:9000", ingress), datapath.Deny},
		{"other address over loopback", tcp("10.42.0.9:5000", "10.42.0.5:9000", ingress, loopback), datapath.Deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := await(t, f.PodEngine, tc.c); got != tc.want {
				t.Errorf("verdict %d, want %d", got, tc.want)
			}
		})
	}
}

func TestPermissiveNeverBlocksOrWaits(t *testing.T) {
	f := setup(t, rules.Permissive, "")
	c := tcp("10.42.0.5:5000", "10.42.0.77:443") // an unknown pod
	if v := f.Connection(c); v != datapath.Allow {
		t.Fatalf("verdict %d", v)
	}
	if e := f.evs[len(f.evs)-1]; e.Case != ocsf.Observed || e.WouldBe != "deny" {
		t.Errorf("event %+v", e)
	}
}

const allowWeb = `
apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata: {name: to-web}
spec: {scope: {namespace: app}, direction: egress, peer: {workload: {namespace: shop, kind: Deployment, name: web}}, action: allow}
---
apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata: {name: to-api}
spec: {scope: {namespace: app}, direction: egress, peer: {hostname: api.example.com}, action: allow}
`

func TestWaitsForTheInventory(t *testing.T) {
	f := setup(t, rules.Restrictive, allowWeb)
	go func() {
		time.Sleep(50 * time.Millisecond)
		f.inv.SetPod(&inventory.Pod{UID: "w", Namespace: "shop", Name: "web-1", IPs: []netip.Addr{netip.MustParseAddr("10.42.0.9")}, Workload: rules.Workload{Kind: "Deployment", Name: "web"}})
	}()
	if v := await(t, f.PodEngine, tcp("10.42.0.5:5000", "10.42.0.9:443")); v != datapath.Allow {
		t.Errorf("verdict %d", v)
	}
	start := time.Now()
	if v := await(t, f.PodEngine, tcp("10.42.0.5:5000", "10.42.0.99:443")); v != datapath.Deny || time.Since(start) < peerWait {
		t.Errorf("verdict %d after %s", v, time.Since(start))
	}
}

func TestHostnames(t *testing.T) {
	f := setup(t, rules.Restrictive, allowWeb)
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("api.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("api.example.com."), Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}}
	msg, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	c := func() *datapath.Connection { return tcp("10.42.0.5:5000", "192.0.2.1:443") }
	f.DNSReply(netip.MustParseAddr("192.0.2.53"), msg)
	if v := await(t, f.PodEngine, c()); v != datapath.Deny {
		t.Error("a name from an untrusted resolver was used")
	}
	f.DNSReply(netip.MustParseAddr("10.42.0.2"), msg)
	if v := await(t, f.PodEngine, c()); v != datapath.Allow {
		t.Error("the name from the cluster resolver was not used")
	}
	if e := f.evs[len(f.evs)-1]; e.RuleName != "to-api" || len(e.Dst.Hostnames) != 1 {
		t.Errorf("event %+v", e)
	}
}

func TestMesh(t *testing.T) {
	f := setup(t, rules.Restrictive, "")
	f.mesh.present = true
	tunnel := func() *datapath.Connection { return tcp("10.42.0.9:5000", "10.42.0.5:15008", ingress) }
	if v := await(t, f.PodEngine, tunnel()); v != datapath.Deny {
		t.Error("the app listens on 15008 itself and got the proxy's exemption")
	}
	f.pod.cgroup = ztCgroup // a proxy that is not known yet
	if v := await(t, f.PodEngine, tcp("10.42.0.9:5000", "10.42.0.5:80", loopback)); v != datapath.Skip || f.mesh.refreshed != 1 {
		t.Errorf("delivery by the proxy: verdict %d, %d refreshes", v, f.mesh.refreshed)
	}
	if v := f.Connection(tunnel()); v != datapath.Skip {
		t.Errorf("tunnel: verdict %d", v)
	}
	if v := await(t, f.PodEngine, tcp("10.42.0.9:5000", "10.42.0.5:80", ingress, loopback)); v != datapath.Deny {
		t.Errorf("the delivered connection must be checked on input: verdict %d", v)
	}
	if v := await(t, f.PodEngine, tcp("169.254.7.127:5000", "10.42.0.5:8080", ingress)); v != datapath.Allow {
		t.Errorf("istio probe: verdict %d", v)
	}
}

func TestUnenforcedNamespaces(t *testing.T) {
	sys := &inventory.Pod{UID: "d", Namespace: "kube-system", Name: "dns"}
	for _, tc := range []struct {
		modes []policy.ModeSetting
		want  bool
	}{
		{nil, false},
		{[]policy.ModeSetting{{Mode: rules.Restrictive}}, false},
		{[]policy.ModeSetting{{Namespace: "kube-system", Mode: rules.Restrictive}}, true},
	} {
		e := NewEngine(Settings{DefaultMode: rules.Restrictive, Unenforced: []string{"kube-system"}}, inventory.New(), nil, &fakeMesh{}, noMetrics{}, time.Now)
		e.SetPolicy(&policy.Policy{Modes: tc.modes})
		if got := e.NewPod(sys).Update(sys).Enforce; got != tc.want {
			t.Errorf("%+v: enforced %v", tc.modes, got)
		}
		app := &inventory.Pod{UID: "a", Namespace: "app", Name: "a"}
		if !e.NewPod(app).Update(app).Enforce {
			t.Error("other namespaces must stay enforced")
		}
	}
}

func TestNarrowedExemption(t *testing.T) {
	f := setup(t, rules.Restrictive, `
apiVersion: `+product.APIVersion+`
kind: ExemptionSetting
metadata: {name: no-dns}
spec: {exemption: cluster-dns, enabled: false}
`)
	if got := await(t, f.PodEngine, tcp("10.42.0.5:5000", "10.43.0.10:53", udp)); got != datapath.Deny {
		t.Errorf("DNS without its exemption: verdict %d", got)
	}
	if got := await(t, f.PodEngine, tcp("10.42.0.1:5000", "10.42.0.5:8080", ingress)); got != datapath.Allow {
		t.Errorf("the other exemptions must stay: verdict %d", got)
	}
}

// TestLabelDemandsRestrictive checks that no setting loosens what a label demands.
func TestLabelDemandsRestrictive(t *testing.T) {
	e := NewEngine(Settings{DefaultMode: rules.Permissive, Unenforced: []string{"kube-system"}}, inventory.New(), nil, nil, nil, time.Now)
	e.SetPolicy(&policy.Policy{Modes: []policy.ModeSetting{{Namespace: "a", Mode: rules.Permissive}}})
	for _, ns := range []string{"a", "b", "kube-system"} {
		p := &inventory.Pod{UID: "u", Namespace: ns, Restrictive: true}
		x := e.NewPod(p)
		if !x.Update(p).Enforce {
			t.Error(ns, " is permissive")
		}
		if x.Update(&inventory.Pod{UID: "u", Namespace: ns}).Enforce {
			t.Error(ns, " is restrictive without the label")
		}
	}
}
