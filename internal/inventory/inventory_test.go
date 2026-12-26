package inventory

import (
	"net/netip"
	"testing"

	"kubeknock/internal/rules"
)

var (
	ip1, ip2, vip = netip.MustParseAddr("10.42.0.5"), netip.MustParseAddr("10.42.0.6"), netip.MustParseAddr("10.43.0.10")
	dns           = Port{rules.UDP, 53}
)

func pod(uid, name string, ips ...netip.Addr) *Pod {
	return &Pod{UID: uid, Namespace: "ns", Name: name, IPs: ips, Node: "n1", Workload: rules.Workload{Kind: "Pod", Name: name}}
}

func TestPeer(t *testing.T) {
	s := New()
	s.SetPodCIDRs([]netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")})
	if _, known := s.Peer(ip1, Port{}); known {
		t.Error("an address in the pod range must be unknown until its pod arrives")
	}
	if _, known := s.Peer(netip.MustParseAddr("192.0.2.1"), Port{}); !known {
		t.Error("nothing more will be learned about an external address")
	}
	changed := s.Changed()
	s.SetPod(pod("a", "web", ip1))
	select {
	case <-changed:
	default:
		t.Error("no notification")
	}
	if p, known := s.Peer(netip.MustParseAddr("::ffff:10.42.0.5"), Port{}); !known || p.Workload.Name != "web" {
		t.Errorf("got %+v", p)
	}
}

func TestReusedAddress(t *testing.T) {
	s := New()
	s.SetPod(pod("a", "old", ip1))
	s.SetPod(pod("b", "new", ip1))
	s.DeletePod("a") // the deletion arrives late
	if p, _ := s.Peer(ip1, Port{}); p.Workload.Name != "new" {
		t.Errorf("the old pod's deletion removed the new pod: %+v", p)
	}
	s.SetPod(pod("b", "new", ip2))
	if p, _ := s.Peer(ip1, Port{}); p.Namespace != "" {
		t.Error("an address that the pod no longer has still resolves")
	}
}

func TestHostNetworkPodIsNotAPeer(t *testing.T) {
	s := New()
	p := pod("a", "agent", ip1)
	p.HostNetwork = true
	s.SetPod(p)
	if got, _ := s.Peer(ip1, Port{}); got.Namespace != "" {
		t.Error("a node address was taken for a pod")
	}
}

func TestServices(t *testing.T) {
	s := New()
	svc := func(name string, eps ...netip.Addr) *Service {
		v := &Service{Namespace: "kube-system", Name: name, IPs: []netip.Addr{vip}, Ports: []Port{dns}}
		for _, e := range eps {
			v.Endpoints = append(v.Endpoints, Endpoint{e, dns})
		}
		return v
	}
	s.SetService(svc("dns", ip1))
	for _, a := range []netip.Addr{vip, ip1} {
		if p, _ := s.Peer(a, dns); len(p.Services) != 1 || p.Services[0].Name != "dns" {
			t.Errorf("%s: %+v", a, p)
		}
	}
	if p, _ := s.Peer(ip1, Port{rules.TCP, 53}); len(p.Services) != 0 {
		t.Error("the protocol was ignored")
	}
	if !s.Behind(ip1, dns, []netip.Addr{vip}) || s.Behind(ip2, dns, []netip.Addr{vip}) || s.Behind(ip1, dns, []netip.Addr{ip2}) {
		t.Error("Behind is wrong")
	}
	s.SetService(svc("dns", ip2))
	if s.Behind(ip1, dns, []netip.Addr{vip}) || !s.Behind(ip2, dns, []netip.Addr{vip}) {
		t.Error("the endpoints were not replaced")
	}
	s.DeleteService("kube-system", "dns")
	if len(s.byService)+len(s.byAddr)+len(s.services) != 0 {
		t.Error("something was left behind")
	}
}
