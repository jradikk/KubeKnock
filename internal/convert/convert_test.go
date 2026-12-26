package convert

import (
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/policy"
	"kubeknock/internal/rules"
)

func TestRoundTrip(t *testing.T) {
	f, err := os.Open("../../test/e2e/testdata/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := policy.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	full := rules.Rule{ID: "7", Name: "full", Direction: rules.Egress, Action: rules.Deny, Process: "/bin/x", Reason: "why", ExpiresAt: time.Date(2030, 1, 2, 3, 4, 5, 6000, time.UTC),
		Scope: rules.Scope{Cluster: "c", Namespace: "n", ServiceAccount: "s", Workload: &rules.Workload{Kind: "Deployment", Name: "w"}, MatchLabels: map[string]string{"a": "b"}},
		Peer:  rules.PeerSpec{CIDR: netip.MustParsePrefix("fd00::/8")}, Ports: []rules.Port{{Protocol: rules.UDP}, {Protocol: rules.TCP, Port: 443}}}
	for _, r := range append(p.Rules, full) {
		// Through the wire, as between server and agent.
		b, err := proto.Marshal(FromRule(&r))
		if err != nil {
			t.Fatal(err)
		}
		var w apiv1.Rule
		if err := proto.Unmarshal(b, &w); err != nil {
			t.Fatal(err)
		}
		got, err := Rule(&w)
		if err != nil {
			t.Errorf("%s: %v", r.Name, err)
		} else if !got.ExpiresAt.Equal(r.ExpiresAt) {
			t.Errorf("%s: expires %s, want %s", r.Name, got.ExpiresAt, r.ExpiresAt)
		} else if got.ExpiresAt = r.ExpiresAt; !reflect.DeepEqual(got, r) {
			t.Errorf("%s:\n got %+v\nwant %+v", r.Name, got, r)
		}
	}
	for _, m := range p.Modes {
		if got, err := Mode(FromMode(&m)); err != nil || !reflect.DeepEqual(got, m) {
			t.Errorf("%+v %v", got, err)
		}
	}
}

func TestRefuses(t *testing.T) {
	good := func() *apiv1.Rule {
		return FromRule(&rules.Rule{Name: "x", Direction: rules.Egress, Action: rules.Allow, Peer: rules.PeerSpec{Any: true}, Ports: []rules.Port{{Protocol: rules.TCP, Port: 1}}})
	}
	if _, err := Rule(good()); err != nil {
		t.Fatal(err)
	}
	future := protowire.AppendVarint(protowire.AppendTag(nil, 1000, protowire.VarintType), 1)
	for name, change := range map[string]func(*apiv1.Rule){
		"no action":            func(r *apiv1.Rule) { r.Action = 0 },
		"new action":           func(r *apiv1.Rule) { r.Action = 9 },
		"no direction":         func(r *apiv1.Rule) { r.Direction = 0 },
		"no peer":              func(r *apiv1.Rule) { r.Peer = nil },
		"any is false":         func(r *apiv1.Rule) { r.Peer = &apiv1.Peer{Kind: &apiv1.Peer_Any{}} },
		"bad cidr":             func(r *apiv1.Rule) { r.Peer = &apiv1.Peer{Kind: &apiv1.Peer_Cidr{Cidr: "x"}} },
		"cidr with host bits":  func(r *apiv1.Rule) { r.Peer = &apiv1.Peer{Kind: &apiv1.Peer_Cidr{Cidr: "10.0.0.1/8"}} },
		"port":                 func(r *apiv1.Rule) { r.Ports[0].Port = 65536 + 443 },
		"protocol":             func(r *apiv1.Rule) { r.Ports[0].Protocol = 0 },
		"unknown field":        func(r *apiv1.Rule) { r.ProtoReflect().SetUnknown(future) },
		"unknown field, scope": func(r *apiv1.Rule) { r.Scope.ProtoReflect().SetUnknown(future) },
		"unknown field, port":  func(r *apiv1.Rule) { r.Ports[0].ProtoReflect().SetUnknown(future) },
	} {
		r := good()
		change(r)
		if got, err := Rule(r); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
	if _, err := Mode(&apiv1.ModeSetting{}); err == nil {
		t.Error("accepted a mode setting without a mode")
	}
}
