// Package identity holds the certificate authority and the names in its
// certificates.
package identity

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Kind is the role of a client.
type Kind string

const (
	NodeAgent  Kind = "agent"
	Sidecar    Kind = "sidecar"
	Controller Kind = "controller"
)

// ID names one client of the server.
type ID struct {
	TrustDomain string
	Cluster     string
	Kind        Kind
	Node        string // node agents
	Namespace   string // sidecars
	PodUID      string // sidecars
}

// segment is what may appear between two slashes. Everything else is refused, so a
// name can never add or remove a path element.
var segment = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,251}[a-zA-Z0-9])?$`)

func (i ID) path() ([]string, error) {
	p := []string{"cluster", i.Cluster}
	switch i.Kind {
	case NodeAgent:
		p = append(p, "node", i.Node, "agent")
	case Sidecar:
		p = append(p, "ns", i.Namespace, "pod", i.PodUID, "sidecar")
	case Controller:
		p = append(p, "controller")
	default:
		return nil, fmt.Errorf("unknown kind %q", i.Kind)
	}
	for _, s := range append([]string{i.TrustDomain}, p...) {
		if !segment.MatchString(s) {
			return nil, fmt.Errorf("invalid name %q in an identity", s)
		}
	}
	return p, nil
}

// URI returns the SPIFFE ID.
func (i ID) URI() (*url.URL, error) {
	p, err := i.path()
	if err != nil {
		return nil, err
	}
	return &url.URL{Scheme: "spiffe", Host: i.TrustDomain, Path: "/" + strings.Join(p, "/")}, nil
}

func (i ID) String() string {
	u, err := i.URI()
	if err != nil {
		return "invalid identity"
	}
	return u.String()
}

// Parse reads a SPIFFE ID in exactly the form that URI writes.
func Parse(s string) (ID, error) {
	bad := fmt.Errorf("not one of our identities: %q", s)
	rest, ok := strings.CutPrefix(s, "spiffe://")
	if !ok {
		return ID{}, bad
	}
	p := strings.Split(rest, "/")
	if len(p) < 4 || p[1] != "cluster" {
		return ID{}, bad
	}
	i := ID{TrustDomain: p[0], Cluster: p[2]}
	switch t := p[3:]; {
	case len(t) == 1 && t[0] == "controller":
		i.Kind = Controller
	case len(t) == 3 && t[0] == "node" && t[2] == "agent":
		i.Kind, i.Node = NodeAgent, t[1]
	case len(t) == 5 && t[0] == "ns" && t[2] == "pod" && t[4] == "sidecar":
		i.Kind, i.Namespace, i.PodUID = Sidecar, t[1], t[3]
	default:
		return ID{}, bad
	}
	if i.String() != s {
		return ID{}, bad
	}
	return i, nil
}

// FromTLS returns the identity of the client. The handshake must have verified the
// certificate already.
func FromTLS(cs *tls.ConnectionState, trustDomain string) (ID, error) {
	if cs == nil || len(cs.VerifiedChains) == 0 {
		return ID{}, errors.New("no verified client certificate")
	}
	return FromCertificate(cs.VerifiedChains[0][0], trustDomain)
}

// FromCertificate reads the identity from a verified certificate.
func FromCertificate(c *x509.Certificate, trustDomain string) (ID, error) {
	if len(c.URIs) != 1 {
		return ID{}, errors.New("the certificate must name exactly one identity")
	}
	i, err := Parse(c.URIs[0].String())
	if err != nil {
		return ID{}, err
	}
	if i.TrustDomain != trustDomain {
		return ID{}, fmt.Errorf("identity from trust domain %q", i.TrustDomain)
	}
	return i, nil
}
