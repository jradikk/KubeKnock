// Package rules decides whether a connection is allowed. It is pure: it does no
// I/O, reads no clock and keeps no state, so the same input always gives the
// same answer in the agent, the server and the tests.
package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type (
	Direction string
	Action    string
	Mode      string
	Unmatched string
	Protocol  uint8
)

const (
	Egress  Direction = "egress"
	Ingress Direction = "ingress"

	Allow Action = "allow"
	Deny  Action = "deny"
	Hold  Action = "hold" // an outcome only; a rule cannot say "hold"

	Permissive  Mode = "permissive"
	Restrictive Mode = "restrictive"

	OnUnmatchedHold Unmatched = "hold"
	OnUnmatchedDeny Unmatched = "deny"

	TCP Protocol = 6
	UDP Protocol = 17
)

// Workload names a workload by its top-level owner, or a bare pod by its name.
type Workload struct{ Kind, Name string }

// Subject is the protected pod that a rule applies to.
type Subject struct {
	Cluster, Namespace, ServiceAccount string
	Workload                           Workload
	Labels                             map[string]string
}

// Scope selects subjects. An empty field matches everything, and all the fields
// that are set must match.
type Scope struct {
	Cluster, Namespace, ServiceAccount string
	Workload                           *Workload
	MatchLabels                        map[string]string
}

// ObjectRef names a namespaced object.
type ObjectRef struct{ Namespace, Kind, Name string }

// PeerSpec says who is on the other side. Exactly one field must be set.
type PeerSpec struct {
	Any       bool
	Workload  *ObjectRef
	Service   *ObjectRef // Kind is not used
	Namespace string
	Hostname  string // "api.example.com" or "*.example.com"
	CIDR      netip.Prefix
}

// Port matches a protocol and, unless Port is 0, one port.
type Port struct {
	Protocol Protocol
	Port     uint16
}

// Rule is one connection rule. Rules have no priority.
type Rule struct {
	ID, Name  string
	Scope     Scope
	Direction Direction
	Peer      PeerSpec
	Ports     []Port // empty matches every port of both protocols
	Process   string // executable path; empty matches every process
	Action    Action
	ExpiresAt time.Time // zero means never
	Reason    string    // for people; it has no effect
}

// Peer is what is known about the other side of one connection.
type Peer struct {
	Addr      netip.Addr
	Hostnames []string // every name that currently maps to Addr
	Namespace string   // empty if the peer is not a known pod
	Workload  Workload
	Services  []ObjectRef // Services with this address, or backed by this pod and port
}

// Conn is one new connection of a subject.
type Conn struct {
	Direction Direction
	Protocol  Protocol
	Port      uint16 // destination port
	Peer      Peer
	Process   string // empty if attribution is missing
}

var errPeer = errors.New("peer must have exactly one of any, workload, service, namespace, hostname and cidr")

// Validate reports the first problem in the rule.
func (r *Rule) Validate() error {
	if r.Direction != Egress && r.Direction != Ingress {
		return fmt.Errorf("unknown direction %q", r.Direction)
	}
	if r.Action != Allow && r.Action != Deny {
		return fmt.Errorf("unknown action %q", r.Action)
	}
	if r.Process != "" {
		if r.Direction != Egress {
			return errors.New("a process path works only with direction egress")
		}
		if !strings.HasPrefix(r.Process, "/") {
			return errors.New("a process path must be absolute")
		}
	}
	for _, p := range r.Ports {
		if p.Protocol != TCP && p.Protocol != UDP {
			return fmt.Errorf("unknown protocol %d", p.Protocol)
		}
	}
	if w := r.Scope.Workload; w != nil && (w.Kind == "" || w.Name == "" || r.Scope.Namespace == "") {
		return errors.New("a workload scope needs a namespace, a kind and a name")
	}
	if r.Scope.ServiceAccount != "" && r.Scope.Namespace == "" {
		return errors.New("a service account scope needs a namespace")
	}
	p, n := r.Peer, 0
	if p.Any {
		n++
	}
	if p.Workload != nil {
		n++
		if p.Workload.Namespace == "" || p.Workload.Kind == "" || p.Workload.Name == "" {
			return errors.New("a workload peer needs a namespace, a kind and a name")
		}
	}
	if p.Service != nil {
		n++
		if p.Service.Namespace == "" || p.Service.Name == "" {
			return errors.New("a service peer needs a namespace and a name")
		}
	}
	if p.Namespace != "" {
		n++
	}
	if p.Hostname != "" {
		n++
		if err := validHostname(p.Hostname); err != nil {
			return err
		}
	}
	if p.CIDR.IsValid() {
		n++
	}
	if n != 1 {
		return errPeer
	}
	return nil
}

func validHostname(h string) error {
	name := strings.TrimPrefix(NormalizeHostname(h), "*.")
	if name == "" || len(name) > 253 || strings.Contains(name, "*") {
		return fmt.Errorf("invalid hostname %q: a wildcard may only be the whole first label", h)
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return fmt.Errorf("invalid hostname %q: only letters, digits, - and _ are possible; write other names in their xn-- form", h)
		}
	}
	return nil
}

// PlainHostname reports whether a name from the network can be used in a rule. It is
// never a pattern: a workload can ask for the address of "*.com" too.
func PlainHostname(h string) bool { return !strings.Contains(h, "*") && validHostname(h) == nil }

// NormalizeHostname gives the form in which names are compared.
func NormalizeHostname(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }

// MatchHostname reports whether a name matches a pattern. "*.example.com" matches
// names below example.com at any depth, but not example.com itself.
func MatchHostname(pattern, name string) bool {
	pattern, name = NormalizeHostname(pattern), NormalizeHostname(name)
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return len(name) > len(suffix) && strings.HasSuffix(name, suffix)
	}
	return name != "" && pattern == name
}

// Matches reports whether the scope selects the subject.
func (s *Scope) Matches(sub *Subject) bool {
	if s.Cluster != "" && s.Cluster != sub.Cluster ||
		s.Namespace != "" && s.Namespace != sub.Namespace ||
		s.ServiceAccount != "" && s.ServiceAccount != sub.ServiceAccount ||
		s.Workload != nil && *s.Workload != sub.Workload {
		return false
	}
	for k, v := range s.MatchLabels {
		if got, ok := sub.Labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

func (p *PeerSpec) matches(c *Peer) bool {
	switch {
	case p.Any:
		return true
	case p.Workload != nil:
		return c.Namespace == p.Workload.Namespace && c.Workload == Workload{p.Workload.Kind, p.Workload.Name}
	case p.Service != nil:
		for _, s := range c.Services {
			if s.Namespace == p.Service.Namespace && s.Name == p.Service.Name {
				return true
			}
		}
	case p.Namespace != "":
		return c.Namespace == p.Namespace
	case p.Hostname != "":
		for _, h := range c.Hostnames {
			if MatchHostname(p.Hostname, h) {
				return true
			}
		}
	case p.CIDR.IsValid():
		// An IPv4 address may arrive in its IPv6-mapped form.
		return p.CIDR.Contains(c.Addr.Unmap())
	}
	return false
}

func (r *Rule) matches(c *Conn, now time.Time) bool {
	if r.Direction != c.Direction || !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt) {
		return false
	}
	if r.Process != "" && r.Process != c.Process {
		return false
	}
	if len(r.Ports) > 0 {
		ok := false
		for _, p := range r.Ports {
			ok = ok || p.Protocol == c.Protocol && (p.Port == 0 || p.Port == c.Port)
		}
		if !ok {
			return false
		}
	}
	return r.Peer.matches(&c.Peer)
}

// Set is the immutable list of rules that apply to one subject. It points to the rules
// that it was compiled from, so that many subjects do not multiply them.
type Set struct{ deny, allow []*Rule }

// Compile keeps the rules that select the subject. It fails on an invalid rule,
// so that a rule the agent does not understand is never silently ignored. The rules
// must not be changed afterwards.
func Compile(all []Rule, sub *Subject) (*Set, error) {
	s := &Set{}
	for i := range all {
		r := &all[i]
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		if !r.Scope.Matches(sub) {
			continue
		}
		if r.Action == Deny {
			s.deny = append(s.deny, r)
		} else {
			s.allow = append(s.allow, r)
		}
	}
	return s, nil
}

// Match returns the rule that decides the connection, or nil if none matches.
// Deny beats allow. If several rules with the same action match, the one with
// the lowest ID is returned, so that the order of the rules never matters.
func (s *Set) Match(c *Conn, now time.Time) *Rule {
	for _, list := range [][]*Rule{s.deny, s.allow} {
		var best *Rule
		for _, r := range list {
			if (best == nil || r.ID < best.ID) && r.matches(c, now) {
				best = r
			}
		}
		if best != nil {
			return best
		}
	}
	return nil
}

// Outcome is what to do with a connection.
type Outcome struct {
	Action  Action // what the agent does: allow, deny or hold
	WouldBe Action // what restrictive mode does; equal to Action in that mode
	Rule    *Rule  // the matching rule, if any
}

// Decide combines the rules with the mode. Permissive mode always allows.
func (s *Set) Decide(c *Conn, now time.Time, m Mode, u Unmatched) Outcome {
	o := Outcome{Rule: s.Match(c, now)}
	switch {
	case o.Rule != nil:
		o.WouldBe = o.Rule.Action
	case u == OnUnmatchedDeny:
		o.WouldBe = Deny
	default:
		o.WouldBe = Hold
	}
	o.Action = o.WouldBe
	if m == Permissive {
		o.Action = Allow
	}
	return o
}

// ResolveMode returns the most specific mode that is set, or restrictive if none
// is: a missing setting must not turn enforcement off.
func ResolveMode(workload, namespace, cluster Mode) Mode {
	for _, m := range []Mode{workload, namespace, cluster} {
		if m != "" {
			return m
		}
	}
	return Restrictive
}
