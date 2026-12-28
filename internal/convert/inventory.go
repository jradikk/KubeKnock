package convert

import (
	"net/netip"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/inventory"
	"kubeknock/internal/rules"
)

func addrs(l []string) (out []netip.Addr) {
	for _, s := range l {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func texts(l []netip.Addr) (out []string) {
	for _, a := range l {
		out = append(out, a.String())
	}
	return out
}

// FromPod returns the wire form of a pod.
func FromPod(p *inventory.Pod) *agentv1.Pod {
	return &agentv1.Pod{Uid: p.UID, Namespace: p.Namespace, Name: p.Name, Node: p.Node, ServiceAccount: p.ServiceAccount, Workload: fromWorkload(&p.Workload),
		Labels: p.Labels, Ips: texts(p.IPs), HostNetwork: p.HostNetwork, Sidecar: p.Sidecar, Unenforceable: p.Unenforceable,
		Unmanaged: p.Unmanaged, Restrictive: p.Restrictive}
}

// Pod is the reverse of FromPod. The ports of probes are not on the wire.
func Pod(p *agentv1.Pod) *inventory.Pod {
	return &inventory.Pod{UID: p.Uid, Namespace: p.Namespace, Name: p.Name, Node: p.Node, ServiceAccount: p.ServiceAccount,
		Workload: rules.Workload{Kind: p.GetWorkload().GetKind(), Name: p.GetWorkload().GetName()},
		Labels:   p.Labels, IPs: addrs(p.Ips), HostNetwork: p.HostNetwork, Sidecar: p.Sidecar, Unenforceable: p.Unenforceable,
		Unmanaged: p.Unmanaged, Restrictive: p.Restrictive}
}

// FromService returns the wire form of a Service.
func FromService(s *inventory.Service) *agentv1.Service {
	w := &agentv1.Service{Namespace: s.Namespace, Name: s.Name, Ips: texts(s.IPs)}
	for _, p := range s.Ports {
		w.Ports = append(w.Ports, &agentv1.ServicePort{Protocol: reverse(protocols, p.Protocol), Port: uint32(p.Port)})
	}
	for _, e := range s.Endpoints {
		w.Endpoints = append(w.Endpoints, &agentv1.ServiceEndpoint{Address: e.Addr.String(), Protocol: reverse(protocols, e.Protocol), Port: uint32(e.Port.Port)})
	}
	return w
}

// Service is the reverse of FromService. What cannot be read is left out, which
// can only make fewer rules match.
func Service(w *agentv1.Service) *inventory.Service {
	s := &inventory.Service{Namespace: w.Namespace, Name: w.Name, IPs: addrs(w.Ips)}
	port := func(p apiv1.Protocol, n uint32) (inventory.Port, bool) {
		x, ok := protocols[p]
		return inventory.Port{Protocol: x, Port: uint16(n)}, ok && n > 0 && n <= 65535
	}
	for _, p := range w.Ports {
		if x, ok := port(p.Protocol, p.Port); ok {
			s.Ports = append(s.Ports, x)
		}
	}
	for _, e := range w.Endpoints {
		x, ok := port(e.Protocol, e.Port)
		if a, err := netip.ParseAddr(e.Address); err == nil && ok {
			s.Endpoints = append(s.Endpoints, inventory.Endpoint{Addr: a.Unmap(), Port: x})
		}
	}
	return s
}
