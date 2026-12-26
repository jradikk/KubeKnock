// Package convert translates rules between the evaluator and the wire format.
package convert

import (
	"fmt"
	"maps"
	"math"
	"net/netip"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/policy"
	"kubeknock/internal/rules"
)

var (
	actions    = map[apiv1.Action]rules.Action{apiv1.Action_ACTION_ALLOW: rules.Allow, apiv1.Action_ACTION_DENY: rules.Deny}
	directions = map[apiv1.Direction]rules.Direction{apiv1.Direction_DIRECTION_EGRESS: rules.Egress, apiv1.Direction_DIRECTION_INGRESS: rules.Ingress}
	protocols  = map[apiv1.Protocol]rules.Protocol{apiv1.Protocol_PROTOCOL_TCP: rules.TCP, apiv1.Protocol_PROTOCOL_UDP: rules.UDP}
	verdicts   = map[apiv1.Verdict]hold.Verdict{apiv1.Verdict_VERDICT_ALLOWED: hold.Allowed, apiv1.Verdict_VERDICT_DENIED: hold.Denied, apiv1.Verdict_VERDICT_HELD: hold.Held, apiv1.Verdict_VERDICT_OBSERVED: hold.Observed}
	modes      = map[apiv1.Mode]rules.Mode{apiv1.Mode_MODE_PERMISSIVE: rules.Permissive, apiv1.Mode_MODE_RESTRICTIVE: rules.Restrictive}
)

func reverse[K, V comparable](m map[K]V, v V) (k K) {
	for a, b := range m {
		if b == v {
			return a
		}
	}
	return k // the unspecified value, which the other direction refuses
}

func workload(w *apiv1.Workload) *rules.Workload {
	if w == nil {
		return nil
	}
	return &rules.Workload{Kind: w.GetKind(), Name: w.GetName()}
}

func fromWorkload(w *rules.Workload) *apiv1.Workload {
	if w == nil {
		return nil
	}
	return &apiv1.Workload{Kind: w.Kind, Name: w.Name}
}

// Rule reads and validates a rule. A field that this version does not know is an
// error: ignoring it could make the rule match more than its author wanted.
func Rule(p *apiv1.Rule) (rules.Rule, error) {
	fail := func(what string) (rules.Rule, error) {
		return rules.Rule{}, fmt.Errorf("rule %q: %s", p.GetName(), what)
	}
	if err := known(p.ProtoReflect()); err != nil {
		return fail(err.Error())
	}
	r := rules.Rule{ID: p.GetId(), Name: p.GetName(), Process: p.GetProcess(), Reason: p.GetReason()}
	var ok bool
	if r.Action, ok = actions[p.GetAction()]; !ok {
		return fail("the action must be allow or deny")
	}
	if r.Direction, ok = directions[p.GetDirection()]; !ok {
		return fail("the direction must be egress or ingress")
	}
	s := p.GetScope()
	r.Scope = rules.Scope{Cluster: s.GetCluster(), Namespace: s.GetNamespace(), ServiceAccount: s.GetServiceAccount(), Workload: workload(s.GetWorkload()), MatchLabels: maps.Clone(s.GetMatchLabels())}
	switch k := p.GetPeer().GetKind().(type) {
	case *apiv1.Peer_Any:
		r.Peer.Any = k.Any
	case *apiv1.Peer_Workload:
		r.Peer.Workload = &rules.ObjectRef{Namespace: k.Workload.GetNamespace(), Kind: k.Workload.GetWorkload().GetKind(), Name: k.Workload.GetWorkload().GetName()}
	case *apiv1.Peer_Service:
		r.Peer.Service = &rules.ObjectRef{Namespace: k.Service.GetNamespace(), Name: k.Service.GetName()}
	case *apiv1.Peer_Namespace:
		r.Peer.Namespace = k.Namespace
	case *apiv1.Peer_Hostname:
		r.Peer.Hostname = k.Hostname
	case *apiv1.Peer_Cidr:
		c, err := netip.ParsePrefix(k.Cidr)
		if err != nil {
			return fail(err.Error())
		}
		if c != c.Masked() {
			return fail(fmt.Sprintf("the CIDR %s has bits set after its prefix; did you mean %s?", c, c.Masked()))
		}
		r.Peer.CIDR = c
	}
	for _, x := range p.GetPorts() {
		n, ok := protocols[x.GetProtocol()]
		if !ok {
			return fail("the protocol must be TCP or UDP")
		}
		if x.GetPort() > math.MaxUint16 {
			return fail("the port must be at most 65535")
		}
		r.Ports = append(r.Ports, rules.Port{Protocol: n, Port: uint16(x.GetPort())})
	}
	if t := p.GetExpiresAt(); t != nil {
		if err := t.CheckValid(); err != nil {
			return fail(err.Error())
		}
		r.ExpiresAt = t.AsTime()
	}
	if err := r.Validate(); err != nil {
		return fail(err.Error())
	}
	return r, nil
}

// FromRule writes a rule.
func FromRule(r *rules.Rule) *apiv1.Rule {
	p := &apiv1.Rule{Id: r.ID, Name: r.Name, Process: r.Process, Reason: r.Reason, Action: reverse(actions, r.Action), Direction: reverse(directions, r.Direction),
		Scope: &apiv1.Scope{Cluster: r.Scope.Cluster, Namespace: r.Scope.Namespace, ServiceAccount: r.Scope.ServiceAccount, Workload: fromWorkload(r.Scope.Workload), MatchLabels: maps.Clone(r.Scope.MatchLabels)}}
	p.Peer = FromPeerSpec(&r.Peer)
	for _, x := range r.Ports {
		p.Ports = append(p.Ports, &apiv1.Port{Protocol: reverse(protocols, x.Protocol), Port: uint32(x.Port)})
	}
	if !r.ExpiresAt.IsZero() {
		p.ExpiresAt = timestamppb.New(r.ExpiresAt.Truncate(time.Microsecond)) // what PostgreSQL keeps
	}
	return p
}

// Mode reads a mode setting.
func Mode(p *apiv1.ModeSetting) (policy.ModeSetting, error) {
	if err := known(p.ProtoReflect()); err != nil {
		return policy.ModeSetting{}, err
	}
	m, ok := modes[p.GetMode()]
	if !ok {
		return policy.ModeSetting{}, fmt.Errorf("the mode must be permissive or restrictive")
	}
	if w := p.GetWorkload(); w != nil && (p.GetNamespace() == "" || w.GetKind() == "" || w.GetName() == "") {
		return policy.ModeSetting{}, fmt.Errorf("the mode of a workload needs a namespace, a kind and a name")
	}
	return policy.ModeSetting{Cluster: p.GetCluster(), Namespace: p.GetNamespace(), Workload: workload(p.GetWorkload()), Mode: m}, nil
}

// FromMode writes a mode setting.
func FromMode(m *policy.ModeSetting) *apiv1.ModeSetting {
	return &apiv1.ModeSetting{Cluster: m.Cluster, Namespace: m.Namespace, Workload: fromWorkload(m.Workload), Mode: reverse(modes, m.Mode)}
}

// FromPeerSpec writes the peer of a rule.
func FromPeerSpec(q *rules.PeerSpec) *apiv1.Peer {
	switch {
	case q.Any:
		return &apiv1.Peer{Kind: &apiv1.Peer_Any{Any: true}}
	case q.Workload != nil:
		return &apiv1.Peer{Kind: &apiv1.Peer_Workload{Workload: &apiv1.WorkloadRef{Namespace: q.Workload.Namespace, Workload: &apiv1.Workload{Kind: q.Workload.Kind, Name: q.Workload.Name}}}}
	case q.Service != nil:
		return &apiv1.Peer{Kind: &apiv1.Peer_Service{Service: &apiv1.ObjectRef{Namespace: q.Service.Namespace, Name: q.Service.Name}}}
	case q.Namespace != "":
		return &apiv1.Peer{Kind: &apiv1.Peer_Namespace{Namespace: q.Namespace}}
	case q.Hostname != "":
		return &apiv1.Peer{Kind: &apiv1.Peer_Hostname{Hostname: q.Hostname}}
	case q.CIDR.IsValid():
		return &apiv1.Peer{Kind: &apiv1.Peer_Cidr{Cidr: q.CIDR.String()}}
	}
	return nil
}

// Conn reads a real connection.
func Conn(d apiv1.Direction, proto apiv1.Protocol, port uint32, p *apiv1.PeerInfo) (*rules.Conn, error) {
	c := &rules.Conn{}
	var ok bool
	if c.Direction, ok = directions[d]; !ok {
		return nil, fmt.Errorf("unknown direction %d", d)
	}
	if c.Protocol, ok = protocols[proto]; !ok {
		return nil, fmt.Errorf("unknown protocol %d", proto)
	}
	if port > math.MaxUint16 {
		return nil, fmt.Errorf("port %d is too high", port)
	}
	a, err := netip.ParseAddr(p.GetAddress())
	if err != nil {
		return nil, err
	}
	c.Port = uint16(port)
	c.Peer = rules.Peer{Addr: a.Unmap(), Hostnames: p.GetHostnames(), Namespace: p.GetNamespace()}
	if w := workload(p.GetWorkload()); w != nil {
		c.Peer.Workload = *w
	}
	for _, s := range p.GetServices() {
		c.Peer.Services = append(c.Peer.Services, rules.ObjectRef{Namespace: s.GetNamespace(), Name: s.GetName()})
	}
	return c, nil
}

// Attempt writes a held connection for the server.
func Attempt(a *hold.Attempt) *agentv1.Attempt {
	out := &agentv1.Attempt{PodUid: a.PodUID, Direction: reverse(directions, a.Direction), Protocol: reverse(protocols, a.Protocol), Port: uint32(a.Port),
		Count: a.Count, First: timestamppb.New(a.First), Last: timestamppb.New(a.Last), Verdict: reverse(verdicts, a.Verdict), RuleId: a.Rule, Process: a.Process}
	if a.Key.Peer == "" {
		return out
	}
	out.Peer = PeerInfo(a)
	return out
}

// PeerInfo describes the other side of the last connection.
func PeerInfo(a *hold.Attempt) *apiv1.PeerInfo {
	p := &apiv1.PeerInfo{Address: a.Seen.Addr.String(), Hostnames: a.Seen.Hostnames, Namespace: a.Seen.Namespace}
	if p.Namespace != "" {
		p.Workload = fromWorkload(&a.Seen.Workload)
	}
	for _, s := range a.Seen.Services {
		p.Services = append(p.Services, &apiv1.ObjectRef{Namespace: s.Namespace, Name: s.Name})
	}
	for _, b := range a.Backends {
		p.Backends = append(p.Backends, &apiv1.Backend{Namespace: b.Namespace, Workload: &apiv1.Workload{Kind: b.Kind, Name: b.Name}, Port: uint32(b.Port)})
	}
	return p
}

// Exemption reads the setting of a built-in exemption.
func Exemption(p *apiv1.ExemptionSetting) (policy.ExemptionSetting, error) {
	if err := known(p.ProtoReflect()); err != nil {
		return policy.ExemptionSetting{}, err
	}
	e := policy.ExemptionSetting{Exemption: p.GetExemption(), Cluster: p.GetCluster(), Namespace: p.GetNamespace(), Workload: workload(p.GetWorkload()), Enabled: p.GetEnabled()}
	return e, e.Validate()
}

// FromExemption writes the setting of a built-in exemption.
func FromExemption(e *policy.ExemptionSetting) *apiv1.ExemptionSetting {
	return &apiv1.ExemptionSetting{Exemption: e.Exemption, Cluster: e.Cluster, Namespace: e.Namespace, Workload: fromWorkload(e.Workload), Enabled: e.Enabled}
}
