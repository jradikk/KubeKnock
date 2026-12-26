package policy

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"kubeknock/internal/rules"
)

// The example from section 6.4 of the specification, word for word.
const example = `apiVersion: kubeknock.io/v1alpha1
kind: ConnectionRule
metadata:
  name: billing-to-stripe
spec:
  scope:
    cluster: prod-eu-1
    namespace: billing
    workload:
      kind: Deployment
      name: billing-api
  direction: egress
  peer:
    hostname: api.stripe.com
  ports:
    - protocol: TCP
      port: 443
  action: allow
  expiresAt: null
  reason: Payment processing
`

func modes(s string) string {
	return "apiVersion: kubeknock.io/v1alpha1\nkind: ModeSetting\nmetadata: {name: x}\nspec: " + s + "\n"
}

func TestSpecExample(t *testing.T) {
	p, err := Parse(strings.NewReader("# a comment\n---\n" + example))
	if err != nil {
		t.Fatal(err)
	}
	sub := &rules.Subject{Cluster: "prod-eu-1", Namespace: "billing", Workload: rules.Workload{Kind: "Deployment", Name: "billing-api"}}
	set, err := rules.Compile(p.Rules, sub)
	if err != nil {
		t.Fatal(err)
	}
	c := &rules.Conn{Direction: rules.Egress, Protocol: rules.TCP, Port: 443, Peer: rules.Peer{Addr: netip.MustParseAddr("192.0.2.1"), Hostnames: []string{"api.stripe.com"}}}
	if r := set.Match(c, time.Now()); r == nil || r.Name != "billing-to-stripe" {
		t.Errorf("no match: %v", r)
	}
}

func TestRejects(t *testing.T) {
	for name, change := range map[string][2]string{
		"unknown field":    {"  action: allow", "  action: allow\n  prot: x"},
		"misspelt scope":   {"    namespace: billing", "    namspace: billing"},
		"other group":      {"kubeknock.io/v1alpha1", "example.com/v1"},
		"unknown kind":     {"kind: ConnectionRule", "kind: Rule"},
		"no name":          {"name: billing-to-stripe", "name: \"\""},
		"two peers":        {"    hostname: api.stripe.com", "    hostname: api.stripe.com\n    any: true"},
		"bad cidr":         {"    hostname: api.stripe.com", "    cidr: 10.0.0.1/8"},
		"protocol":         {"protocol: TCP", "protocol: SCTP"},
		"port too large":   {"port: 443", "port: 70000"},
		"bad action":       {"action: allow", "action: hold"},
		"same field twice": {"  action: allow", "  action: allow\n  action: deny"},
	} {
		in := strings.Replace(example, change[0], change[1], 1)
		if in == example {
			t.Fatalf("%s: the test changes nothing", name)
		}
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := Parse(strings.NewReader(example + "---\n" + example)); err == nil {
		t.Error("the same name was accepted twice")
	}
}

func TestMode(t *testing.T) {
	p, err := Parse(strings.NewReader(modes("{mode: permissive}") + "---\n" + modes("{namespace: a, mode: restrictive}") + "---\n" +
		modes("{namespace: a, workload: {kind: Deployment, name: w}, mode: permissive}") + "---\n" + modes("{cluster: other, mode: restrictive}")))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ns, w string
		want  rules.Mode
	}{{"a", "w", rules.Permissive}, {"a", "x", rules.Restrictive}, {"b", "w", rules.Permissive}} {
		s := &rules.Subject{Cluster: "c", Namespace: tc.ns, Workload: rules.Workload{Kind: "Deployment", Name: tc.w}}
		if got := p.Mode(s, rules.Restrictive); got != tc.want {
			t.Errorf("%s/%s: %s", tc.ns, tc.w, got)
		}
	}
	if got := (&Policy{}).Mode(&rules.Subject{}, rules.Permissive); got != rules.Permissive {
		t.Errorf("fallback: %s", got)
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	write := func(n, s string) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yaml", example)
	write("notes.txt", "not yaml: [")
	if p, err := LoadDir(dir); err != nil || len(p.Rules) != 1 {
		t.Fatalf("%v %v", p, err)
	}
	write("b.yml", example)
	if _, err := LoadDir(dir); err == nil {
		t.Error("the same name in two files was accepted")
	}
	if p, err := LoadDir(filepath.Join(dir, "missing")); err != nil || len(p.Rules) != 0 {
		t.Errorf("missing directory: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(example)
	f.Fuzz(func(t *testing.T, s string) {
		if p, err := Parse(strings.NewReader(s)); err == nil {
			for i := range p.Rules {
				if p.Rules[i].Validate() != nil {
					t.Fatal("an invalid rule was accepted")
				}
			}
		}
	})
}

func TestFormatRoundTrip(t *testing.T) {
	b, err := os.ReadFile("../../test/e2e/testdata/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// Two namespaces may use the same name.
	in := string(b) + "\n---\n" + example + "\n---\n" + strings.Replace(example, "namespace: billing", "namespace: other", 1)
	want, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Format(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(strings.NewReader(string(out)))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("changed on the way:\n%s", out)
	}
	if _, err := Parse(strings.NewReader(example + "---\n" + example)); err == nil {
		t.Error("the same rule twice")
	}
}
