// Package policy reads rules and modes from YAML, in the format for import,
// export and GitOps.
package policy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"kubeknock/internal/product"
	"kubeknock/internal/rules"
)

const (
	KindRule = "ConnectionRule"
	KindMode = "ModeSetting"
	// KindExemption switches a built-in exemption.
	KindExemption = "ExemptionSetting"
)

type meta struct {
	Name string `json:"name"`
}

type header struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   meta   `json:"metadata"`
}

type workload struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type ref struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name"`
}

type scope struct {
	Cluster        string            `json:"cluster,omitempty"`
	Namespace      string            `json:"namespace,omitempty"`
	Workload       *workload         `json:"workload,omitempty"`
	ServiceAccount string            `json:"serviceAccount,omitempty"`
	MatchLabels    map[string]string `json:"matchLabels,omitempty"`
}

type peer struct {
	Any       bool   `json:"any,omitempty"`
	Workload  *ref   `json:"workload,omitempty"`
	Service   *ref   `json:"service,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	CIDR      string `json:"cidr,omitempty"`
}

type port struct {
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port,omitempty"`
}

type ruleDoc struct {
	header `json:",inline"`
	Spec   struct {
		Scope     scope      `json:"scope"`
		Direction string     `json:"direction"`
		Peer      peer       `json:"peer"`
		Ports     []port     `json:"ports,omitempty"`
		Process   string     `json:"process,omitempty"`
		Action    string     `json:"action"`
		ExpiresAt *time.Time `json:"expiresAt"`
		Reason    string     `json:"reason,omitempty"`
	} `json:"spec"`
}

type modeDoc struct {
	header `json:",inline"`
	Spec   struct {
		Cluster   string    `json:"cluster,omitempty"`
		Namespace string    `json:"namespace,omitempty"`
		Workload  *workload `json:"workload,omitempty"`
		Mode      string    `json:"mode"`
	} `json:"spec"`
}

type exemptionDoc struct {
	header `json:",inline"`
	Spec   struct {
		Exemption string    `json:"exemption"`
		Cluster   string    `json:"cluster,omitempty"`
		Namespace string    `json:"namespace,omitempty"`
		Workload  *workload `json:"workload,omitempty"`
		Enabled   *bool     `json:"enabled"`
	} `json:"spec"`
}

// The built-in exemptions that can be switched off.
const (
	Loopback    = "loopback"
	HealthProbe = "health-probe"
	ClusterDNS  = "cluster-dns"
)

// Exemptions are the names of all exemptions that can be switched off.
var Exemptions = []string{Loopback, HealthProbe, ClusterDNS}

// ExemptionSetting switches a built-in exemption for a cluster, a namespace or a
// workload.
type ExemptionSetting struct {
	Exemption          string
	Cluster, Namespace string
	Workload           *rules.Workload
	Enabled            bool
}

// Validate finds settings that would silently do nothing.
func (e *ExemptionSetting) Validate() error {
	if !slices.Contains(Exemptions, e.Exemption) {
		return fmt.Errorf("unknown exemption %q, want one of %s", e.Exemption, strings.Join(Exemptions, ", "))
	}
	if w := e.Workload; w != nil && (e.Namespace == "" || w.Kind == "" || w.Name == "") {
		return errors.New("a workload needs a namespace, a kind and a name")
	}
	return nil
}

// Exempt reports whether an exemption applies to a subject. The most specific
// setting decides; of two equal ones, the one that is off.
func (p *Policy) Exempt(name string, s *rules.Subject) bool {
	best, on := 0, true
	for i := range p.Exemptions {
		e := &p.Exemptions[i]
		if e.Exemption != name || e.Cluster != "" && e.Cluster != s.Cluster || e.Namespace != "" && e.Namespace != s.Namespace || e.Workload != nil && *e.Workload != s.Workload {
			continue
		}
		rank := 1
		if e.Workload != nil {
			rank = 3
		} else if e.Namespace != "" {
			rank = 2
		}
		if rank > best {
			best, on = rank, e.Enabled
		} else if rank == best {
			on = on && e.Enabled
		}
	}
	return on
}

// ModeSetting sets the mode of a cluster, a namespace or a workload.
type ModeSetting struct {
	Cluster, Namespace string
	Workload           *rules.Workload
	Mode               rules.Mode
}

// Policy is everything needed to decide the connections of a cluster.
type Policy struct {
	Rules      []rules.Rule
	Modes      []ModeSetting
	Exemptions []ExemptionSetting
}

// Mode resolves the mode of a subject. fallback applies if nothing is set.
func (p *Policy) Mode(s *rules.Subject, fallback rules.Mode) rules.Mode {
	var w, n, c rules.Mode
	for _, m := range p.Modes {
		if m.Cluster != "" && m.Cluster != s.Cluster {
			continue
		}
		switch {
		case m.Workload != nil:
			if m.Namespace == s.Namespace && *m.Workload == s.Workload {
				w = stricter(w, m.Mode)
			}
		case m.Namespace != "":
			if m.Namespace == s.Namespace {
				n = stricter(n, m.Mode)
			}
		default:
			c = stricter(c, m.Mode)
		}
	}
	if c == "" {
		c = fallback
	}
	return rules.ResolveMode(w, n, c)
}

// stricter keeps the result independent of the order of duplicate settings.
func stricter(a, b rules.Mode) rules.Mode {
	if a == rules.Restrictive {
		return a
	}
	return b
}

// Parse reads any number of YAML documents. Unknown fields and kinds are errors,
// because a misspelt field could otherwise widen a rule without notice.
func Parse(r io.Reader) (*Policy, error) {
	p := &Policy{}
	d := utilyaml.NewYAMLReader(bufio.NewReader(r))
	for i := 1; ; i++ {
		b, err := d.Read()
		if errors.Is(err, io.EOF) {
			return p, nil
		}
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(stripComments(b))) == 0 {
			continue
		}
		if err := p.add(b); err != nil {
			return nil, fmt.Errorf("document %d: %w", i, err)
		}
	}
}

func stripComments(b []byte) []byte {
	var out [][]byte
	for _, l := range bytes.Split(b, []byte("\n")) {
		if t := bytes.TrimSpace(l); len(t) > 0 && t[0] != '#' && !bytes.Equal(t, []byte("---")) {
			out = append(out, l)
		}
	}
	return bytes.Join(out, []byte("\n"))
}

func (p *Policy) add(b []byte) error {
	var h header
	if err := yaml.Unmarshal(b, &h); err != nil {
		return err
	}
	if h.APIVersion != product.APIVersion {
		return fmt.Errorf("apiVersion is %q, want %q", h.APIVersion, product.APIVersion)
	}
	if h.Metadata.Name == "" {
		return errors.New("metadata.name is missing")
	}
	switch h.Kind {
	case KindRule:
		var d ruleDoc
		if err := yaml.UnmarshalStrict(b, &d); err != nil {
			return err
		}
		r, err := d.rule()
		if err != nil {
			return fmt.Errorf("%s: %w", h.Metadata.Name, err)
		}
		for i := range p.Rules {
			if p.Rules[i].ID == r.ID {
				return fmt.Errorf("the rule %q is there twice", r.ID)
			}
		}
		p.Rules = append(p.Rules, r)
	case KindMode:
		var d modeDoc
		if err := yaml.UnmarshalStrict(b, &d); err != nil {
			return err
		}
		m := ModeSetting{Cluster: d.Spec.Cluster, Namespace: d.Spec.Namespace, Mode: rules.Mode(d.Spec.Mode)}
		if m.Mode != rules.Permissive && m.Mode != rules.Restrictive {
			return fmt.Errorf("%s: unknown mode %q", h.Metadata.Name, d.Spec.Mode)
		}
		if w := d.Spec.Workload; w != nil {
			if m.Namespace == "" || w.Kind == "" || w.Name == "" {
				return fmt.Errorf("%s: a workload needs a namespace, a kind and a name", h.Metadata.Name)
			}
			m.Workload = &rules.Workload{Kind: w.Kind, Name: w.Name}
		}
		p.Modes = append(p.Modes, m)
	case KindExemption:
		var d exemptionDoc
		if err := yaml.UnmarshalStrict(b, &d); err != nil {
			return err
		}
		if d.Spec.Enabled == nil {
			return fmt.Errorf("%s: enabled is missing", h.Metadata.Name)
		}
		e := ExemptionSetting{Exemption: d.Spec.Exemption, Cluster: d.Spec.Cluster, Namespace: d.Spec.Namespace, Enabled: *d.Spec.Enabled}
		if w := d.Spec.Workload; w != nil {
			e.Workload = &rules.Workload{Kind: w.Kind, Name: w.Name}
		}
		if err := e.Validate(); err != nil {
			return fmt.Errorf("%s: %w", h.Metadata.Name, err)
		}
		p.Exemptions = append(p.Exemptions, e)
	default:
		return fmt.Errorf("unknown kind %q", h.Kind)
	}
	return nil
}

func (d *ruleDoc) rule() (rules.Rule, error) {
	s := d.Spec
	r := rules.Rule{ID: s.Scope.Cluster + "/" + s.Scope.Namespace + "/" + d.Metadata.Name, Name: d.Metadata.Name, Reason: s.Reason, Direction: rules.Direction(s.Direction), Process: s.Process, Action: rules.Action(s.Action),
		Scope: rules.Scope{Cluster: s.Scope.Cluster, Namespace: s.Scope.Namespace, ServiceAccount: s.Scope.ServiceAccount, MatchLabels: s.Scope.MatchLabels},
		Peer:  rules.PeerSpec{Any: s.Peer.Any, Namespace: s.Peer.Namespace, Hostname: s.Peer.Hostname}}
	if w := s.Scope.Workload; w != nil {
		r.Scope.Workload = &rules.Workload{Kind: w.Kind, Name: w.Name}
	}
	if w := s.Peer.Workload; w != nil {
		r.Peer.Workload = &rules.ObjectRef{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name}
	}
	if v := s.Peer.Service; v != nil {
		if v.Kind != "" {
			return r, errors.New("a service peer has no kind")
		}
		r.Peer.Service = &rules.ObjectRef{Namespace: v.Namespace, Name: v.Name}
	}
	if s.Peer.CIDR != "" {
		c, err := netip.ParsePrefix(s.Peer.CIDR)
		if err != nil {
			return r, err
		}
		if c != c.Masked() {
			return r, fmt.Errorf("cidr %s has bits set after its prefix; did you mean %s?", c, c.Masked())
		}
		r.Peer.CIDR = c
	}
	for _, x := range s.Ports {
		proto, ok := map[string]rules.Protocol{"TCP": rules.TCP, "UDP": rules.UDP}[x.Protocol]
		if !ok {
			return r, fmt.Errorf("unknown protocol %q, want TCP or UDP", x.Protocol)
		}
		r.Ports = append(r.Ports, rules.Port{Protocol: proto, Port: x.Port})
	}
	if s.ExpiresAt != nil {
		r.ExpiresAt = *s.ExpiresAt
	}
	return r, r.Validate()
}

// Format writes a policy in the form that Parse reads.
func Format(p *Policy) ([]byte, error) {
	var out bytes.Buffer
	write := func(doc any) error {
		b, err := yaml.Marshal(doc)
		if err != nil {
			return err
		}
		if out.Len() > 0 {
			out.WriteString("---\n")
		}
		out.Write(b)
		return nil
	}
	toWorkload := func(w *rules.Workload) *workload {
		if w == nil {
			return nil
		}
		return &workload{w.Kind, w.Name}
	}
	for i := range p.Modes {
		m := &p.Modes[i]
		d := modeDoc{header: header{product.APIVersion, KindMode, meta{settingName("mode", m.Cluster, m.Namespace, m.Workload)}}}
		d.Spec.Cluster, d.Spec.Namespace, d.Spec.Workload, d.Spec.Mode = m.Cluster, m.Namespace, toWorkload(m.Workload), string(m.Mode)
		if err := write(d); err != nil {
			return nil, err
		}
	}
	for i := range p.Exemptions {
		e := &p.Exemptions[i]
		d := exemptionDoc{header: header{product.APIVersion, KindExemption, meta{settingName(e.Exemption, e.Cluster, e.Namespace, e.Workload)}}}
		d.Spec.Exemption, d.Spec.Cluster, d.Spec.Namespace, d.Spec.Workload, d.Spec.Enabled = e.Exemption, e.Cluster, e.Namespace, toWorkload(e.Workload), &e.Enabled
		if err := write(d); err != nil {
			return nil, err
		}
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		d := ruleDoc{header: header{product.APIVersion, KindRule, meta{r.Name}}}
		s := &d.Spec
		s.Scope = scope{Cluster: r.Scope.Cluster, Namespace: r.Scope.Namespace, Workload: toWorkload(r.Scope.Workload), ServiceAccount: r.Scope.ServiceAccount, MatchLabels: r.Scope.MatchLabels}
		s.Direction, s.Process, s.Action, s.Reason = string(r.Direction), r.Process, string(r.Action), r.Reason
		s.Peer = peer{Any: r.Peer.Any, Namespace: r.Peer.Namespace, Hostname: r.Peer.Hostname}
		if w := r.Peer.Workload; w != nil {
			s.Peer.Workload = &ref{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name}
		}
		if v := r.Peer.Service; v != nil {
			s.Peer.Service = &ref{Namespace: v.Namespace, Name: v.Name}
		}
		if r.Peer.CIDR.IsValid() {
			s.Peer.CIDR = r.Peer.CIDR.String()
		}
		for _, x := range r.Ports {
			s.Ports = append(s.Ports, port{map[rules.Protocol]string{rules.TCP: "TCP", rules.UDP: "UDP"}[x.Protocol], x.Port})
		}
		if !r.ExpiresAt.IsZero() {
			s.ExpiresAt = &r.ExpiresAt
		}
		if err := write(d); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

func settingName(what, cluster, namespace string, w *rules.Workload) string {
	n := []string{what}
	if cluster != "" {
		n = append(n, cluster)
	}
	if namespace != "" {
		n = append(n, namespace)
	}
	if w != nil {
		n = append(n, strings.ToLower(w.Kind), w.Name)
	}
	return strings.Join(n, "-")
}

// LoadDir reads every .yaml and .yml file of a directory. A missing directory is
// an empty policy.
func LoadDir(dir string) (*Policy, error) {
	es, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return &Policy{}, nil
	}
	if err != nil {
		return nil, err
	}
	var all bytes.Buffer
	for _, e := range es {
		if x := filepath.Ext(e.Name()); x != ".yaml" && x != ".yml" || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if _, err := Parse(bytes.NewReader(b)); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		all.WriteString("\n---\n")
		all.Write(b)
	}
	p, err := Parse(&all) // again as a whole, to find names used in two files
	if err != nil {
		return nil, err
	}
	slices.SortFunc(p.Rules, func(a, b rules.Rule) int { return strings.Compare(a.ID, b.ID) })
	return p, nil
}
