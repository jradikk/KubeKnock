// Package inventory knows which pods and Services are behind which addresses.
package inventory

import (
	"net/netip"
	"slices"
	"strings"
	"sync"

	"kubeknock/internal/rules"
)

// Port is a transport port.
type Port struct {
	Protocol rules.Protocol
	Port     uint16
}

// Pod is what the agent needs to know about a pod.
type Pod struct {
	UID, Namespace, Name, Node string
	ServiceAccount             string
	Workload                   rules.Workload
	Labels                     map[string]string
	IPs                        []netip.Addr
	HostNetwork                bool
	ProbePorts                 []uint16 // TCP ports that the kubelet probes
	Sidecar                    bool     // protected by its own sidecar
	Unenforceable              string   // why it cannot be protected; empty if it can
	Unmanaged                  bool     // no label asks for protection, so it is left alone
	Restrictive                bool     // a label demands restrictive mode, whatever the settings say
}

// Service is one Service with its current endpoints.
type Service struct {
	Namespace, Name string
	IPs             []netip.Addr
	Ports           []Port
	Endpoints       []Endpoint
}

// Endpoint is an address and port behind a Service.
type Endpoint struct {
	Addr netip.Addr
	Port
}

// Equal reports whether both have the same addresses, ports and endpoints.
func (v *Service) Equal(o *Service) bool {
	return v.Namespace == o.Namespace && v.Name == o.Name && slices.Equal(v.IPs, o.IPs) && slices.Equal(v.Ports, o.Ports) && slices.Equal(v.Endpoints, o.Endpoints)
}

type endpointKey struct {
	addr netip.Addr
	port Port
}

type key struct{ namespace, name string }

// Store is safe for concurrent use.
type Store struct {
	mu        sync.RWMutex
	pods      map[string]*Pod // by UID
	byIP      map[netip.Addr]*Pod
	services  map[key]*Service
	byService map[endpointKey][]key // cluster addresses and endpoints
	byAddr    map[netip.Addr]int    // number of Services that use a cluster address
	podCIDRs  []netip.Prefix
	near      map[netip.Prefix]int // blocks that known pods are in, for CNIs with their own ranges
	changed   chan struct{}        // closed and replaced on every change
}

// New returns an empty store.
func New() *Store {
	return &Store{pods: map[string]*Pod{}, byIP: map[netip.Addr]*Pod{}, services: map[key]*Service{},
		byService: map[endpointKey][]key{}, byAddr: map[netip.Addr]int{}, near: map[netip.Prefix]int{}, changed: make(chan struct{})}
}

func (s *Store) notify() { close(s.changed); s.changed = make(chan struct{}) }

// Changed returns a channel that is closed at the next change.
func (s *Store) Changed() <-chan struct{} { s.mu.RLock(); defer s.mu.RUnlock(); return s.changed }

// SetPod adds or replaces a pod. The caller must not change it afterwards.
func (s *Store) SetPod(p *Pod) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropPod(p.UID)
	s.pods[p.UID] = p
	if !p.HostNetwork { // a node address does not identify a pod
		for _, ip := range p.IPs {
			s.byIP[ip] = p // an address is reused only after its old pod is gone
			s.near[block(ip)]++
		}
	}
	s.notify()
}

// DeletePod removes a pod.
func (s *Store) DeletePod(uid string) { s.mu.Lock(); defer s.mu.Unlock(); s.dropPod(uid); s.notify() }

// block is the range around a pod address in which other pods are likely.
func block(ip netip.Addr) netip.Prefix {
	bits := 24
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

func (s *Store) dropPod(uid string) {
	if old := s.pods[uid]; old != nil {
		for _, ip := range old.IPs {
			if s.byIP[ip] == old {
				delete(s.byIP, ip)
			}
			if old.HostNetwork {
				continue
			}
			if b := block(ip); s.near[b] > 1 {
				s.near[b]--
			} else {
				delete(s.near, b)
			}
		}
		delete(s.pods, uid)
	}
}

// Pod returns the pod with this UID, or nil.
func (s *Store) Pod(uid string) *Pod { s.mu.RLock(); defer s.mu.RUnlock(); return s.pods[uid] }

// All lists every pod and Service. The caller must not change them.
func (s *Store) All() (pods []*Pod, services []*Service) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.pods {
		pods = append(pods, p)
	}
	for _, v := range s.services {
		services = append(services, v)
	}
	return pods, services
}

// PodsOnNode lists the pods of a node.
func (s *Store) PodsOnNode(node string) (out []*Pod) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.pods {
		if p.Node == node {
			out = append(out, p)
		}
	}
	return out
}

// SetService adds or replaces a Service together with its endpoints.
func (s *Store) SetService(v *Service) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key{v.Namespace, v.Name}
	s.dropService(k)
	s.services[k] = v
	for _, e := range v.keys() {
		s.byService[e] = append(s.byService[e], k)
	}
	for _, ip := range v.IPs {
		s.byAddr[ip]++
	}
	s.notify()
}

// DeleteService removes a Service.
func (s *Store) DeleteService(namespace, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropService(key{namespace, name})
	s.notify()
}

func (s *Store) dropService(k key) {
	old := s.services[k]
	if old == nil {
		return
	}
	for _, e := range old.keys() {
		if l := slices.DeleteFunc(s.byService[e], func(x key) bool { return x == k }); len(l) > 0 {
			s.byService[e] = l
		} else {
			delete(s.byService, e)
		}
	}
	for _, ip := range old.IPs {
		if s.byAddr[ip]--; s.byAddr[ip] <= 0 {
			delete(s.byAddr, ip)
		}
	}
	delete(s.services, k)
}

// keys lists every address and port of the Service once.
func (v *Service) keys() (out []endpointKey) {
	seen := map[endpointKey]bool{}
	add := func(e endpointKey) {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	for _, ip := range v.IPs {
		for _, p := range v.Ports {
			add(endpointKey{ip, p})
		}
	}
	for _, e := range v.Endpoints {
		add(endpointKey{e.Addr, e.Port})
	}
	return out
}

// SetPodCIDRs sets the ranges from which pods get their addresses.
func (s *Store) SetPodCIDRs(c []netip.Prefix) { s.mu.Lock(); defer s.mu.Unlock(); s.podCIDRs = c }

// Peer describes the other side of a connection. For egress, port is the port
// that the pod connects to, which decides the Services; for ingress it is 0. known
// is false if the address belongs to the cluster but nothing is known about it yet.
func (s *Store) Peer(ip netip.Addr, port Port) (p rules.Peer, known bool) {
	ip = ip.Unmap()
	p.Addr = ip
	s.mu.RLock()
	defer s.mu.RUnlock()
	if pod := s.byIP[ip]; pod != nil {
		p.Namespace, p.Workload, known = pod.Namespace, pod.Workload, true
	}
	if port.Port != 0 {
		for _, k := range s.byService[endpointKey{ip, port}] {
			p.Services = append(p.Services, rules.ObjectRef{Namespace: k.namespace, Name: k.name})
		}
		slices.SortFunc(p.Services, func(a, b rules.ObjectRef) int {
			return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
		})
	}
	if known || s.byAddr[ip] > 0 {
		return p, true
	}
	for _, c := range s.podCIDRs {
		if c.Contains(ip) {
			return p, false
		}
	}
	return p, s.near[block(ip)] == 0
}

// Behind reports whether addr and port are an endpoint of a Service that has one
// of the given cluster addresses.
func (s *Store) Behind(addr netip.Addr, port Port, services []netip.Addr) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.byService[endpointKey{addr.Unmap(), port}] {
		for _, ip := range s.services[k].IPs {
			if slices.Contains(services, ip) {
				return true
			}
		}
	}
	return false
}

const maxBackends = 10

// Backends returns the workloads behind a Service and the port they listen on. It
// returns none if the Service has several ports of the protocol, because then it is
// not clear which one belongs to which.
func (s *Store) Backends(ref rules.ObjectRef, proto rules.Protocol) (out []rules.ObjectRef, port uint16) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := s.services[key{ref.Namespace, ref.Name}]
	if v == nil {
		return nil, 0
	}
	n := 0
	for _, p := range v.Ports {
		if p.Protocol == proto {
			n++
		}
	}
	for _, e := range v.Endpoints {
		if e.Protocol != proto {
			continue
		}
		if n != 1 || port != 0 && port != e.Port.Port {
			return nil, 0
		}
		port = e.Port.Port
		pod := s.byIP[e.Addr.Unmap()]
		if pod == nil {
			continue
		}
		w := rules.ObjectRef{Namespace: pod.Namespace, Kind: pod.Workload.Kind, Name: pod.Workload.Name}
		if !slices.Contains(out, w) && len(out) < maxBackends {
			out = append(out, w)
		}
	}
	return out, port
}
