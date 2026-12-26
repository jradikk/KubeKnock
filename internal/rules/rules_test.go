package rules

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

var (
	now = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	sub = &Subject{Cluster: "c1", Namespace: "billing", ServiceAccount: "api", Workload: Workload{"Deployment", "billing-api"}, Labels: map[string]string{"app": "api"}}
)

func conn(f func(*Conn)) *Conn {
	c := &Conn{Direction: Egress, Protocol: TCP, Port: 443, Peer: Peer{Addr: netip.MustParseAddr("203.0.113.7")}}
	if f != nil {
		f(c)
	}
	return c
}

func rule(id string, a Action, f func(*Rule)) Rule {
	r := Rule{ID: id, Direction: Egress, Action: a, Peer: PeerSpec{Any: true}}
	if f != nil {
		f(&r)
	}
	return r
}

func TestMatch(t *testing.T) {
	host := func(h string) func(*Rule) { return func(r *Rule) { r.Peer = PeerSpec{Hostname: h} } }
	named := func(n ...string) *Conn { return conn(func(c *Conn) { c.Peer.Hostnames = n }) }
	pod := conn(func(c *Conn) {
		c.Peer.Namespace, c.Peer.Workload = "shop", Workload{"Deployment", "web"}
		c.Peer.Services = []ObjectRef{{Namespace: "shop", Name: "web"}}
	})
	for _, tc := range []struct {
		name string
		rule Rule
		conn *Conn
		want bool
	}{
		{"any", rule("1", Allow, nil), conn(nil), true},
		{"other direction", rule("1", Allow, func(r *Rule) { r.Direction = Ingress }), conn(nil), false},
		{"port", rule("1", Allow, func(r *Rule) { r.Ports = []Port{{TCP, 443}} }), conn(nil), true},
		{"wrong port", rule("1", Allow, func(r *Rule) { r.Ports = []Port{{TCP, 80}} }), conn(nil), false},
		{"wrong protocol", rule("1", Allow, func(r *Rule) { r.Ports = []Port{{UDP, 443}} }), conn(nil), false},
		{"every port of a protocol", rule("1", Allow, func(r *Rule) { r.Ports = []Port{{TCP, 0}} }), conn(nil), true},
		{"hostname", rule("1", Allow, host("API.example.com.")), named("api.example.com"), true},
		{"one of several names", rule("1", Allow, host("api.example.com")), named("cdn.example.net", "api.example.com"), true},
		{"hostname, no name known", rule("1", Allow, host("api.example.com")), conn(nil), false},
		{"wildcard", rule("1", Allow, host("*.example.com")), named("a.b.example.com"), true},
		{"wildcard is not the parent", rule("1", Allow, host("*.example.com")), named("example.com"), false},
		{"wildcard needs a label boundary", rule("1", Allow, host("*.example.com")), named("evilexample.com"), false},
		{"cidr", rule("1", Allow, func(r *Rule) { r.Peer = PeerSpec{CIDR: netip.MustParsePrefix("203.0.113.0/24")} }), conn(nil), true},
		{"cidr, mapped address", rule("1", Allow, func(r *Rule) { r.Peer = PeerSpec{CIDR: netip.MustParsePrefix("203.0.113.0/24")} }),
			conn(func(c *Conn) { c.Peer.Addr = netip.MustParseAddr("::ffff:203.0.113.7") }), true},
		{"workload", rule("1", Allow, func(r *Rule) { r.Peer = PeerSpec{Workload: &ObjectRef{"shop", "Deployment", "web"}} }), pod, true},
		{"workload in another namespace", rule("1", Allow, func(r *Rule) { r.Peer = PeerSpec{Workload: &ObjectRef{"dev", "Deployment", "web"}} }), pod, false},
		{"service", rule("1", Allow, func(r *Rule) { r.Peer = PeerSpec{Service: &ObjectRef{Namespace: "shop", Name: "web"}} }), pod, true},
		{"namespace", rule("1", Allow, func(r *Rule) { r.Peer = PeerSpec{Namespace: "shop"} }), pod, true},
		{"namespace, unknown peer", rule("1", Allow, func(r *Rule) { r.Peer = PeerSpec{Namespace: "shop"} }), conn(nil), false},
		{"process", rule("1", Allow, func(r *Rule) { r.Process = "/bin/curl" }), conn(func(c *Conn) { c.Process = "/bin/curl" }), true},
		{"process unknown", rule("1", Allow, func(r *Rule) { r.Process = "/bin/curl" }), conn(nil), false},
		{"not expired", rule("1", Allow, func(r *Rule) { r.ExpiresAt = now.Add(time.Second) }), conn(nil), true},
		{"expires now", rule("1", Allow, func(r *Rule) { r.ExpiresAt = now }), conn(nil), false},
		{"scope", rule("1", Allow, func(r *Rule) {
			r.Scope = Scope{Cluster: "c1", Namespace: "billing", Workload: &Workload{"Deployment", "billing-api"}}
		}), conn(nil), true},
		{"scope, other cluster", rule("1", Allow, func(r *Rule) { r.Scope = Scope{Cluster: "c2"} }), conn(nil), false},
		{"scope, labels", rule("1", Allow, func(r *Rule) { r.Scope = Scope{MatchLabels: map[string]string{"app": "api"}} }), conn(nil), true},
		{"scope, missing label", rule("1", Allow, func(r *Rule) { r.Scope = Scope{MatchLabels: map[string]string{"tier": ""}} }), conn(nil), false},
		{"scope, service account", rule("1", Allow, func(r *Rule) { r.Scope = Scope{Namespace: "billing", ServiceAccount: "other"} }), conn(nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Compile([]Rule{tc.rule}, sub)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Match(tc.conn, now) != nil; got != tc.want {
				t.Errorf("match = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDecide(t *testing.T) {
	allow, deny := rule("a", Allow, nil), rule("d", Deny, nil)
	for _, tc := range []struct {
		name        string
		rules       []Rule
		mode        Mode
		unmatched   Unmatched
		act, wouldB Action
		rule        string
	}{
		{"deny beats allow", []Rule{allow, deny}, Restrictive, OnUnmatchedHold, Deny, Deny, "d"},
		{"allow beats the default", []Rule{allow}, Restrictive, OnUnmatchedDeny, Allow, Allow, "a"},
		{"unmatched holds", nil, Restrictive, OnUnmatchedHold, Hold, Hold, ""},
		{"unmatched denies", nil, Restrictive, OnUnmatchedDeny, Deny, Deny, ""},
		{"permissive never denies", []Rule{deny}, Permissive, OnUnmatchedHold, Allow, Deny, "d"},
		{"permissive never holds", nil, Permissive, OnUnmatchedHold, Allow, Hold, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Compile(tc.rules, sub)
			if err != nil {
				t.Fatal(err)
			}
			o := s.Decide(conn(nil), now, tc.mode, tc.unmatched)
			id := ""
			if o.Rule != nil {
				id = o.Rule.ID
			}
			if o.Action != tc.act || o.WouldBe != tc.wouldB || id != tc.rule {
				t.Errorf("got %s, would be %s, rule %q", o.Action, o.WouldBe, id)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	for name, f := range map[string]func(*Rule){
		"no peer":              func(r *Rule) { r.Peer = PeerSpec{} },
		"two peers":            func(r *Rule) { r.Peer.Namespace = "x" },
		"hold is not a rule":   func(r *Rule) { r.Action = Hold },
		"direction":            func(r *Rule) { r.Direction = "both" },
		"ingress process":      func(r *Rule) { r.Direction, r.Process = Ingress, "/bin/sh" },
		"relative process":     func(r *Rule) { r.Process = "sh" },
		"inner wildcard":       func(r *Rule) { r.Peer = PeerSpec{Hostname: "a.*.com"} },
		"partial wildcard":     func(r *Rule) { r.Peer = PeerSpec{Hostname: "*a.com"} },
		"markup":               func(r *Rule) { r.Peer = PeerSpec{Hostname: "<b>.com"} },
		"not ASCII":            func(r *Rule) { r.Peer = PeerSpec{Hostname: "b\u00fccher.example"} },
		"bare wildcard":        func(r *Rule) { r.Peer = PeerSpec{Hostname: "*"} },
		"protocol":             func(r *Rule) { r.Ports = []Port{{1, 0}} },
		"workload, no ns":      func(r *Rule) { r.Scope.Workload = &Workload{"Pod", "x"} },
		"service account only": func(r *Rule) { r.Scope.ServiceAccount = "x" },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Compile([]Rule{rule("1", Allow, f)}, sub); err == nil {
				t.Error("invalid rule was accepted")
			}
		})
	}
}

func TestResolveMode(t *testing.T) {
	for _, tc := range []struct{ w, n, c, want Mode }{
		{Permissive, Restrictive, Restrictive, Permissive},
		{"", Restrictive, Permissive, Restrictive},
		{"", "", Permissive, Permissive},
		{"", "", "", Restrictive},
	} {
		if got := ResolveMode(tc.w, tc.n, tc.c); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

// FuzzDecide checks the promises of section 6.2 on random rule sets.
func FuzzDecide(f *testing.F) {
	f.Add(uint64(1), uint8(5))
	f.Fuzz(func(t *testing.T, seed uint64, n uint8) {
		r := rand.New(rand.NewPCG(seed, 0))
		peers := []PeerSpec{{Any: true}, {Hostname: "*.example.com"}, {Namespace: "shop"}, {CIDR: netip.MustParsePrefix("203.0.113.0/28")}}
		list := make([]Rule, n)
		for i := range list {
			list[i] = Rule{ID: string(rune('a' + i)), Direction: []Direction{Egress, Ingress}[r.IntN(2)], Action: []Action{Allow, Deny}[r.IntN(2)],
				Peer: peers[r.IntN(len(peers))], Ports: []Port{{TCP, uint16(r.IntN(3))}}, ExpiresAt: now.Add(time.Duration(r.IntN(3)-1) * time.Hour)}
		}
		c := conn(func(c *Conn) {
			c.Port = uint16(r.IntN(3))
			c.Peer.Hostnames = []string{"api.example.com"}
		})
		s, err := Compile(list, sub)
		if err != nil {
			t.Fatal(err)
		}
		want := s.Decide(c, now, Restrictive, OnUnmatchedHold)
		denied := false
		for i := range list {
			denied = denied || list[i].Action == Deny && list[i].matches(c, now)
		}
		if denied != (want.Action == Deny) {
			t.Fatalf("a deny rule matches: %v, but the outcome is %s", denied, want.Action)
		}
		if s.Decide(c, now, Permissive, OnUnmatchedDeny).Action != Allow {
			t.Fatal("permissive mode blocked a connection")
		}
		r.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
		s, _ = Compile(list, sub)
		got := s.Decide(c, now, Restrictive, OnUnmatchedHold)
		if got.Action != want.Action || (got.Rule == nil) != (want.Rule == nil) || got.Rule != nil && got.Rule.ID != want.Rule.ID {
			t.Fatal("the order of the rules changed the outcome")
		}
	})
}

func FuzzMatchHostname(f *testing.F) {
	f.Add("*.example.com", "a.example.com")
	f.Fuzz(func(_ *testing.T, p, n string) { MatchHostname(p, n) })
}

func BenchmarkDecide5000Rules(b *testing.B) {
	list := make([]Rule, 5000)
	for i := range list {
		list[i] = rule(string(rune(i+1000)), Allow, func(r *Rule) { r.Peer = PeerSpec{Hostname: "nomatch.example.org"} })
	}
	s, err := Compile(list, sub)
	if err != nil {
		b.Fatal(err)
	}
	c := conn(func(c *Conn) { c.Peer.Hostnames = []string{"api.example.com"} })
	for b.Loop() {
		s.Decide(c, now, Restrictive, OnUnmatchedHold)
	}
}

// Every pod of a node has its own set. With a copy of the rules in each, 100 pods and
// 5,000 rules once took more memory than the agent may use.
func TestSetsShareTheRules(t *testing.T) {
	all := make([]Rule, 5000)
	for i := range all {
		all[i] = Rule{ID: fmt.Sprint(i), Name: "r", Direction: Egress, Action: Allow, Peer: PeerSpec{CIDR: netip.MustParsePrefix("10.0.0.0/8")}}
	}
	memory := func() uint64 { var m runtime.MemStats; runtime.GC(); runtime.ReadMemStats(&m); return m.HeapAlloc }
	before := memory()
	var sets []*Set
	for range 100 {
		s, err := Compile(all, sub)
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, s)
	}
	if used := int64(memory()-before) >> 20; used > 15 {
		t.Errorf("100 sets take %d MB", used)
	}
	runtime.KeepAlive(sets)
	runtime.KeepAlive(all)
}
