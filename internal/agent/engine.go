// Package agent ties the datapath, the rules and the inventory together.
package agent

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"kubeknock/internal/datapath"
	"kubeknock/internal/dnsmap"
	"kubeknock/internal/eventlog"
	"kubeknock/internal/inventory"
	"kubeknock/internal/ocsf"
	"kubeknock/internal/packet"
	"kubeknock/internal/policy"
	"kubeknock/internal/rules"
)

const (
	dnsPort        = 53
	ztunnelInbound = 15008
	peerWait       = 500 * time.Millisecond
	maxWaiting     = 1024
	maxDNSAddrs    = 4096
)

// istioProbeAddr is where kubelet probes come from in Istio ambient.
var istioProbeAddr = netip.MustParseAddr("169.254.7.127")

// Settings are the parts of the configuration that decide connections.
type Settings struct {
	Cluster     string
	AgentMode   string // daemonset or sidecar
	DefaultMode rules.Mode
	OnUnmatched rules.Unmatched
	FailOpen    func(namespace string) bool // nil means never
	Resolvers   []netip.Addr
	DNSGrace    time.Duration
	// Unenforced namespaces are permissive unless a rule file sets the mode of the
	// namespace, or of a workload in it, explicitly.
	Unenforced []string
}

// Mesh recognises the sockets of the mesh proxy.
type Mesh interface {
	// Present reports whether a mesh proxy runs on this node.
	Present() bool
	// Owns reports whether the cgroup belongs to the proxy, from memory only. sure is
	// false if this cgroup was never looked up.
	Owns(cgroup uint64) (owns, sure bool)
	// Lookup answers the same question from the system and may block.
	Lookup(cgroup uint64) bool
}

// Recorder counts decisions.
type Recorder interface {
	Decision(action, wouldBe rules.Action, d time.Duration)
}

// Engine decides connections. All its methods are safe for concurrent use.
type Engine struct {
	set       Settings
	inv       *inventory.Store
	log       *eventlog.Logger
	mesh      Mesh
	rec       Recorder
	now       func() time.Time
	policy    atomic.Pointer[policy.Policy]
	nodeAddrs atomic.Pointer[[]netip.Addr]
	waiting   chan struct{}
}

// NewEngine returns an engine with an empty policy.
func NewEngine(s Settings, inv *inventory.Store, log *eventlog.Logger, mesh Mesh, rec Recorder, now func() time.Time) *Engine {
	e := &Engine{set: s, inv: inv, log: log, mesh: mesh, rec: rec, now: now, waiting: make(chan struct{}, maxWaiting)}
	e.policy.Store(&policy.Policy{})
	e.nodeAddrs.Store(&[]netip.Addr{})
	return e
}

// SetPolicy replaces the policy. Pods use it after their next Update.
func (e *Engine) SetPolicy(p *policy.Policy) { e.policy.Store(p) }

// Policy returns the current policy.
func (e *Engine) Policy() *policy.Policy { return e.policy.Load() }

// SetNodeAddrs sets the node's own addresses, from which the kubelet probes.
func (e *Engine) SetNodeAddrs(a []netip.Addr) { e.nodeAddrs.Store(&a) }

// view is everything about a pod that a decision needs. It is never changed, only
// replaced as a whole.
type view struct {
	pod     *inventory.Pod
	set     *rules.Set
	mode    rules.Mode
	invalid error // the rules could not be compiled
}

// PodEngine decides the connections of one pod. It implements datapath.Handler.
type PodEngine struct {
	e    *Engine
	view atomic.Pointer[view]
	att  atomic.Pointer[datapath.Pod]
	dns  *dnsmap.Map
}

// NewPod returns the engine for a pod.
func (e *Engine) NewPod(p *inventory.Pod) *PodEngine {
	x := &PodEngine{e: e, dns: dnsmap.New(e.set.DNSGrace, maxDNSAddrs)}
	x.Update(p)
	return x
}

// Update recompiles the rules for the current state of the pod and returns the
// ruleset that the datapath must use.
func (x *PodEngine) Update(p *inventory.Pod) datapath.Mode {
	pol := x.e.policy.Load()
	sub := &rules.Subject{Cluster: x.e.set.Cluster, Namespace: p.Namespace, ServiceAccount: p.ServiceAccount, Workload: p.Workload, Labels: p.Labels}
	v := &view{pod: p, mode: x.e.mode(pol, sub)}
	if v.set, v.invalid = rules.Compile(pol.Rules, sub); v.invalid != nil {
		v.set = &rules.Set{}
		slog.Error("rules are invalid; the pod has none", "pod", p.Namespace+"/"+p.Name, "error", v.invalid)
	}
	x.view.Store(v)
	return datapath.Mode{Enforce: v.mode == rules.Restrictive, FailOpen: x.e.set.FailOpen != nil && x.e.set.FailOpen(p.Namespace)}
}

func (e *Engine) mode(p *policy.Policy, s *rules.Subject) rules.Mode {
	if !slices.Contains(e.set.Unenforced, s.Namespace) {
		return p.Mode(s, e.set.DefaultMode)
	}
	own := policy.Policy{Modes: slices.DeleteFunc(slices.Clone(p.Modes), func(m policy.ModeSetting) bool { return m.Namespace == "" })}
	return own.Mode(s, rules.Permissive)
}

// SetPod gives the engine access to the attached pod.
func (x *PodEngine) SetPod(p datapath.Pod) { x.att.Store(&p) }

func (x *PodEngine) cgroup(proto uint8, local, remote netip.AddrPort) (uint64, bool) {
	if p := x.att.Load(); p != nil {
		return (*p).SocketCgroup(proto, local, remote)
	}
	return 0, false
}

// Connection implements datapath.Handler.
func (x *PodEngine) Connection(c *datapath.Connection) datapath.Verdict {
	start := x.e.now()
	if x.e.mesh.Present() {
		if v, done := x.meshVerdict(c, start); done {
			return v
		}
	}
	return x.decide(c, start)
}

// meshVerdict handles the mesh proxy's own connections. Its sockets live in the
// pod's namespace, so they are recognised by owner and never by packet mark.
func (x *PodEngine) meshVerdict(c *datapath.Connection, start time.Time) (v datapath.Verdict, done bool) {
	local, remote := c.Src, c.Dst
	if c.Ingress {
		if c.Protocol != uint8(rules.TCP) || c.Dst.Port() != ztunnelInbound {
			return 0, false
		}
		local, remote = c.Dst, c.Src
	}
	id, ok := x.cgroup(c.Protocol, local, remote)
	if !ok {
		return 0, false
	}
	owns, sure := x.e.mesh.Owns(id)
	if owns {
		// On output this is either the tunnel to another node, or the delivery of an
		// inbound connection, which the input hook checks next.
		return datapath.Skip, true
	}
	if sure {
		return 0, false
	}
	// The proxy may have restarted. Look again without blocking the queue.
	return x.later(c, func() datapath.Verdict {
		if x.e.mesh.Lookup(id) {
			return datapath.Skip
		}
		return x.decide(c, start)
	})
}

// later runs fn in the background, or right away if too many are waiting.
func (x *PodEngine) later(c *datapath.Connection, fn func() datapath.Verdict) (datapath.Verdict, bool) {
	select {
	case x.e.waiting <- struct{}{}:
	default:
		return fn(), true
	}
	go func() {
		defer func() { <-x.e.waiting }()
		if v := fn(); v != datapath.Pending {
			if err := c.Decide(v); err != nil {
				slog.Debug("late verdict", "error", err)
			}
		}
	}()
	return datapath.Pending, true
}

func (x *PodEngine) decide(c *datapath.Connection, start time.Time) datapath.Verdict {
	v := x.view.Load()
	if name := x.exempt(v, c); name != "" {
		o := rules.Outcome{Action: rules.Allow, WouldBe: rules.Allow, Rule: &rules.Rule{ID: "builtin/" + name, Name: "built-in: " + name}}
		p, _ := x.peer(c)
		return x.finish(v, c, p, o, start)
	}
	p, known := x.peer(c)
	if !known && v.mode == rules.Restrictive {
		verdict, _ := x.later(c, func() datapath.Verdict {
			p := x.waitForPeer(c)
			v := x.view.Load() // it may have changed meanwhile
			return x.finish(v, c, p, x.evaluate(v, c, p), start)
		})
		return verdict
	}
	return x.finish(v, c, p, x.evaluate(v, c, p), start)
}

func (x *PodEngine) waitForPeer(c *datapath.Connection) rules.Peer {
	t := time.NewTimer(peerWait)
	defer t.Stop()
	for {
		changed := x.e.inv.Changed()
		p, known := x.peer(c)
		if known {
			return p
		}
		select {
		case <-changed:
		case <-t.C:
			return p
		}
	}
}

// peer resolves the other side of the connection.
func (x *PodEngine) peer(c *datapath.Connection) (rules.Peer, bool) {
	if c.Ingress {
		return x.e.inv.Peer(c.Src.Addr(), inventory.Port{})
	}
	p, known := x.e.inv.Peer(c.Dst.Addr(), inventory.Port{Protocol: rules.Protocol(c.Protocol), Port: c.Dst.Port()})
	p.Hostnames = x.dns.Names(c.Dst.Addr(), x.e.now())
	return p, known
}

// exempt returns the name of the built-in rule that allows the connection.
func (x *PodEngine) exempt(v *view, c *datapath.Connection) string {
	src, dst := c.Src.Addr().Unmap(), c.Dst.Addr().Unmap()
	if c.Loopback && x.own(v, src) && x.own(v, dst) {
		return "loopback"
	}
	if c.Ingress {
		if c.Protocol == uint8(rules.TCP) && slices.Contains(v.pod.ProbePorts, c.Dst.Port()) &&
			(slices.Contains(*x.e.nodeAddrs.Load(), src) || src == istioProbeAddr && x.e.mesh.Present()) {
			return "health-probe"
		}
		return ""
	}
	if c.Dst.Port() == dnsPort && x.isResolver(c.Protocol, dst) {
		return "cluster-dns"
	}
	return ""
}

func (x *PodEngine) isResolver(proto uint8, a netip.Addr) bool {
	a = a.Unmap()
	return slices.Contains(x.e.set.Resolvers, a) || x.e.inv.Behind(a, inventory.Port{Protocol: rules.Protocol(proto), Port: dnsPort}, x.e.set.Resolvers)
}

func (x *PodEngine) own(v *view, a netip.Addr) bool {
	if a.IsLoopback() || slices.Contains(v.pod.IPs, a) {
		return true
	}
	p := x.att.Load()
	return p != nil && slices.Contains((*p).Addrs(), a)
}

func (x *PodEngine) evaluate(v *view, c *datapath.Connection, p rules.Peer) rules.Outcome {
	rc := &rules.Conn{Direction: rules.Egress, Protocol: rules.Protocol(c.Protocol), Port: c.Dst.Port(), Peer: p}
	if c.Ingress {
		rc.Direction = rules.Ingress
	}
	return v.set.Decide(rc, x.e.now(), v.mode, x.e.set.OnUnmatched)
}

func (x *PodEngine) finish(v *view, c *datapath.Connection, p rules.Peer, o rules.Outcome, start time.Time) datapath.Verdict {
	x.e.rec.Decision(o.Action, o.WouldBe, x.e.now().Sub(start))
	x.e.log.Log(x.event(v, c.Flow, c.Ingress, p, o))
	if o.Action == rules.Allow {
		return datapath.Allow
	}
	return datapath.Deny
}

func (x *PodEngine) event(v *view, f packet.Flow, ingress bool, p rules.Peer, o rules.Outcome) *ocsf.Event {
	e := &ocsf.Event{Time: x.e.now(), Ingress: ingress, Protocol: f.Protocol, FlowID: flowID(f),
		Src: ocsf.Endpoint{Addr: f.Src}, Dst: ocsf.Endpoint{Addr: f.Dst},
		Mode: string(v.mode), WouldBe: string(o.WouldBe), AgentMode: x.e.set.AgentMode, Cluster: x.e.set.Cluster}
	self, peer := &e.Src, &e.Dst
	if ingress {
		self, peer = peer, self
	}
	self.Workload, self.PodUID = workloadName(v.pod.Namespace, v.pod.Workload), v.pod.UID
	peer.Hostnames = p.Hostnames
	if p.Namespace != "" {
		peer.Workload = workloadName(p.Namespace, p.Workload)
	}
	if len(p.Services) > 0 {
		peer.Service = p.Services[0].Namespace + "/" + p.Services[0].Name
	}
	if o.Rule != nil {
		e.RuleID, e.RuleName = o.Rule.ID, o.Rule.Name
	}
	switch {
	case o.Action == rules.Hold:
		e.Case = ocsf.Held
	case o.Action == rules.Deny:
		e.Case = ocsf.Denied
	case o.WouldBe != rules.Allow:
		e.Case = ocsf.Observed
	}
	return e
}

func workloadName(ns string, w rules.Workload) string { return ns + "/" + w.Kind + "/" + w.Name }

func flowID(f packet.Flow) string { return fmt.Sprintf("%d-%s-%s", f.Protocol, f.Src, f.Dst) }

// DNSReply implements datapath.Handler.
func (x *PodEngine) DNSReply(from netip.Addr, msg []byte) {
	if !x.isResolver(uint8(rules.UDP), from) {
		return // a workload could forge names with its own server
	}
	if a, err := dnsmap.Parse(msg); err == nil {
		x.dns.Add(a, x.e.now())
	}
}

// Existing implements datapath.Handler.
func (x *PodEngine) Existing(f packet.Flow, ingress bool) {
	v := x.view.Load()
	p, _ := x.peer(&datapath.Connection{Flow: f, Ingress: ingress})
	x.e.log.Log(x.event(v, f, ingress, p, rules.Outcome{Action: rules.Allow, WouldBe: rules.Allow, Rule: &rules.Rule{ID: "builtin/preexisting", Name: "built-in: preexisting"}}))
}

// Error implements datapath.Handler.
func (x *PodEngine) Error(err error) {
	p := x.view.Load().pod
	slog.Warn("datapath", "pod", p.Namespace+"/"+p.Name, "error", err)
}
