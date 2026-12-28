package hold

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"kubeknock/internal/rules"
)

// MaxPending limits the separate pending requests of a workload. More destinations
// are counted in one item, so that a port scan cannot bury the others.
const MaxPending = 500

// Key is what one approval request of a pod is about. The server merges the
// requests of all pods of a workload.
type Key struct {
	PodUID    string
	Direction rules.Direction
	Protocol  rules.Protocol
	Port      uint16
	Peer      string // PeerName, or empty for "more destinations"
	Verdict   Verdict
}

// Verdict is only set in statistics.
type Verdict string

// What happened to a connection.
const (
	Allowed  Verdict = "allowed"
	Denied   Verdict = "denied"
	Held     Verdict = "held"
	Observed Verdict = "observed" // allowed only because of the permissive mode
)

// Attempt counts the connections with the same key.
type Attempt struct {
	Key
	Seen        rules.Peer // of the last connection
	Backends    []Backend
	Rule        string // ID of the rule that matched last
	Process     string // of the last connection
	Count       uint64
	First, Last time.Time
}

// Backend is a workload behind a Service, with the port that it listens on.
type Backend struct {
	rules.ObjectRef
	Port uint16
}

// PeerSpecOf returns the most stable description of a peer: a Service or workload
// before a host name, and an address only if nothing else is known.
func PeerSpecOf(p *rules.Peer) rules.PeerSpec {
	name := ""
	for _, h := range p.Hostnames {
		if h = rules.NormalizeHostname(h); rules.PlainHostname(h) && (name == "" || h < name) {
			name = h
		}
	}
	switch {
	case len(p.Services) > 0:
		s := p.Services[0]
		return rules.PeerSpec{Service: &rules.ObjectRef{Namespace: s.Namespace, Name: s.Name}}
	case p.Namespace != "":
		return rules.PeerSpec{Workload: &rules.ObjectRef{Namespace: p.Namespace, Kind: p.Workload.Kind, Name: p.Workload.Name}}
	case name != "":
		return rules.PeerSpec{Hostname: name}
	}
	a := p.Addr.Unmap()
	return rules.PeerSpec{CIDR: netip.PrefixFrom(a, a.BitLen())}
}

// PeerName identifies a peer specification.
func PeerName(s *rules.PeerSpec) string {
	switch {
	case s.Service != nil:
		return "service/" + s.Service.Namespace + "/" + s.Service.Name
	case s.Workload != nil:
		return "workload/" + s.Workload.Namespace + "/" + s.Workload.Kind + "/" + s.Workload.Name
	case s.Hostname != "":
		return "host/" + s.Hostname
	case s.Namespace != "":
		return "namespace/" + s.Namespace
	case s.CIDR.IsValid():
		return "cidr/" + s.CIDR.String()
	}
	return "any"
}

// PeerText turns a name from PeerName into what people read and write in the UI. The port
// belongs to the side that accepts. For an incoming connection that is not the peer.
func PeerText(name string, port uint32, incoming bool) string {
	kind, rest, _ := strings.Cut(name, "/")
	switch kind {
	case "":
		return "more destinations"
	case "any":
		rest = "any address"
	case "namespace":
		rest += "/*"
	case "workload":
		if p := strings.Split(rest, "/"); len(p) == 3 {
			rest = p[0] + "/" + p[2]
		}
	case "cidr":
		if p, err := netip.ParsePrefix(rest); err == nil && p.IsSingleIP() {
			rest = p.Addr().String()
			if port > 0 && !incoming && p.Addr().Is6() {
				rest = "[" + rest + "]"
			}
		}
	}
	if port > 0 && incoming {
		return rest + " on port " + strconv.Itoa(int(port))
	}
	if port > 0 {
		rest += ":" + strconv.Itoa(int(port))
	}
	return rest
}

// Attempts collects what the server has not confirmed yet. Its size is bounded by
// the number of pods, because each has a limited number of keys.
type Attempts struct {
	perPod int
	// Total limits all pods together, 0 not at all. Without it, statistics of
	// deleted pods would pile up while the server is away.
	Total int
	lost  uint64
	mu    sync.Mutex
	m     map[Key]*Attempt
	pods  map[string]int
	fresh chan struct{}
}

// NewAttempts returns an empty collection.
func NewAttempts(perPod int) *Attempts {
	return &Attempts{perPod: perPod, m: map[Key]*Attempt{}, pods: map[string]int{}, fresh: make(chan struct{}, 1)}
}

// Fresh receives a value when there is something to send.
func (a *Attempts) Fresh() <-chan struct{} { return a.fresh }

func (a *Attempts) wake() {
	select {
	case a.fresh <- struct{}{}:
	default:
	}
}

// Add counts one attempt.
func (a *Attempts) Add(podUID string, c *rules.Conn, backends []Backend, now time.Time) {
	a.add(&Attempt{Key: Key{PodUID: podUID}, Backends: backends}, c, now)
}

// AddDecided counts one connection for the statistics.
func (a *Attempts) AddDecided(podUID string, c *rules.Conn, v Verdict, rule string, now time.Time) {
	a.add(&Attempt{Key: Key{PodUID: podUID, Verdict: v}, Rule: rule}, c, now)
}

func (a *Attempts) add(n *Attempt, c *rules.Conn, now time.Time) {
	spec := PeerSpecOf(&c.Peer)
	n.Direction, n.Protocol, n.Port, n.Peer = c.Direction, c.Protocol, c.Port, PeerName(&spec)
	n.Seen, n.Count, n.First, n.Last = c.Peer, 1, now, now
	n.Process = c.Process
	a.mu.Lock()
	a.merge(n)
	a.mu.Unlock()
	a.wake()
}

func (a *Attempts) merge(n *Attempt) {
	old := a.m[n.Key]
	if old == nil && a.pods[n.PodUID] >= a.perPod { // a port scan, for example
		n.Key = Key{PodUID: n.PodUID, Direction: n.Direction, Verdict: n.Verdict}
		old = a.m[n.Key]
	}
	if old == nil {
		if a.Total > 0 && len(a.m) >= a.Total {
			a.lost += n.Count
			return
		}
		a.m[n.Key] = n
		a.pods[n.PodUID]++
		return
	}
	old.Count += n.Count
	if n.First.Before(old.First) {
		old.First = n.First
	}
	if !n.Last.Before(old.Last) {
		old.Last, old.Seen, old.Backends, old.Rule, old.Process = n.Last, n.Seen, n.Backends, n.Rule, n.Process
	}
}

// Lost returns how many connections were not counted since the last call.
func (a *Attempts) Lost() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.lost
	a.lost = 0
	return n
}

// Take removes and returns up to n attempts, the oldest first.
func (a *Attempts) Take(n int) []*Attempt {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*Attempt, 0, len(a.m))
	for _, x := range a.m {
		out = append(out, x)
	}
	slices.SortFunc(out, func(x, y *Attempt) int {
		if c := x.First.Compare(y.First); c != 0 {
			return c
		}
		return strings.Compare(x.PodUID+x.Peer, y.PodUID+y.Peer)
	})
	if len(out) > n {
		out = out[:n]
		a.wake()
	}
	for _, x := range out {
		a.remove(x.Key)
	}
	return out
}

func (a *Attempts) remove(k Key) {
	delete(a.m, k)
	if a.pods[k.PodUID]--; a.pods[k.PodUID] <= 0 {
		delete(a.pods, k.PodUID)
	}
}

// Return puts back what could not be delivered.
func (a *Attempts) Return(list []*Attempt) {
	a.mu.Lock()
	for _, x := range list {
		a.merge(x)
	}
	a.mu.Unlock()
	if len(list) > 0 {
		a.wake()
	}
}

// Forget drops the attempts of a deleted pod that were never delivered to anybody.
func (a *Attempts) Forget(podUID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k := range a.m {
		if k.PodUID == podUID {
			a.remove(k)
		}
	}
}
