package ocsf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

var now = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func event(c Case) *Event {
	return &Event{Case: c, Time: now, Protocol: 6, FlowID: "f1", Mode: "restrictive", WouldBe: "allow", AgentMode: "daemonset", Cluster: "c1",
		Src: Endpoint{Addr: netip.MustParseAddrPort("10.42.0.5:40000"), Workload: "billing/Deployment/api", PodUID: "u1"},
		Dst: Endpoint{Addr: netip.MustParseAddrPort("192.0.2.1:443")}}
}

func schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	s, err := jsonschema.NewCompiler().Compile("testdata/network_activity-" + Version + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, b []byte) error {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(v)
}

func TestEveryVariantMatchesTheSchema(t *testing.T) {
	s := schema(t)
	full := func(e *Event) {
		e.Dst.Hostnames, e.Dst.Service = []string{"a.example", "b.example"}, "shop/web"
		e.RuleID, e.RuleName, e.Ingress, e.Protocol = "r1", "to-shop", true, 17
		e.Process = &Process{PID: 7, Path: "/usr/bin/curl"}
		e.Count, e.Start = 12, now.Add(-time.Minute)
	}
	for c := range cases {
		for name, change := range map[string]func(*Event){"minimal": func(*Event) {}, "full": full,
			"pid only": func(e *Event) { e.Process = &Process{PID: 7} },
			"ipv6":     func(e *Event) { e.Dst.Addr = netip.MustParseAddrPort("[fd00::1]:53") }} {
			t.Run(fmt.Sprintf("%d %s", c, name), func(t *testing.T) {
				e := event(c)
				change(e)
				b, err := Marshal("KubeKnock", e)
				if err != nil {
					t.Fatal(err)
				}
				if err := validate(t, s, b); err != nil {
					t.Errorf("%v\n%s", err, b)
				}
			})
		}
	}
}

// The schema must be strict, or the test above proves nothing.
func TestSchemaRejectsBadEvents(t *testing.T) {
	s := schema(t)
	b, _ := Marshal("KubeKnock", event(Allowed))
	for name, change := range map[string]func(map[string]any){
		"unknown field":    func(m map[string]any) { m["workload"] = "x" },
		"missing metadata": func(m map[string]any) { delete(m, "metadata") },
		"unknown action":   func(m map[string]any) { m["action_id"] = 42 },
	} {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		bad, _ := json.Marshal(m)
		if validate(t, s, bad) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// TestTable pins the numbers from section 11 of the specification.
func TestTable(t *testing.T) {
	for c, want := range map[Case][4]int{Allowed: {1, 1, 1, 400101}, Denied: {5, 2, 2, 400105}, Held: {99, 99, 14, 400199}, Observed: {1, 3, 17, 400101}} {
		b, _ := Marshal("KubeKnock", event(c))
		var g struct {
			Activity    int `json:"activity_id"`
			Action      int `json:"action_id"`
			Disposition int `json:"disposition_id"`
			Type        int `json:"type_uid"`
			Unmapped    any `json:"unmapped"`
		}
		if err := json.Unmarshal(b, &g); err != nil {
			t.Fatal(err)
		}
		if got := [4]int{g.Activity, g.Action, g.Disposition, g.Type}; got != want || g.Unmapped != nil {
			t.Errorf("case %d: got %v, want %v", c, got, want)
		}
	}
}

func TestWriterWritesLines(t *testing.T) {
	var out bytes.Buffer
	w := &Writer{Product: "KubeKnock", Out: &out}
	for range 2 {
		if err := w.Write(event(Held)); err != nil {
			t.Fatal(err)
		}
	}
	if n := bytes.Count(out.Bytes(), []byte("\n")); n != 2 {
		t.Errorf("%d lines", n)
	}
}
