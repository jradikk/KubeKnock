package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"sync"
	"time"
)

const (
	// LeafLifetime is how long the certificate of a client or a server is valid, unless
	// the CA has a shorter Leaf.
	LeafLifetime = 24 * time.Hour
	// intermediateLifetime is longer than a leaf's, so that no leaf outlives it.
	intermediateLifetime = 7 * 24 * time.Hour
	skew                 = 5 * time.Minute // clocks that are slightly behind
)

// CA signs certificates with an intermediate that exists only in memory. Every
// server replica has its own; they all lead to the same root.
type CA struct {
	// Leaf is how long the certificates of clients and servers are valid. Set it before
	// the first use. It cannot be longer than LeafLifetime.
	Leaf time.Duration

	domain string
	now    func() time.Time
	root   *x509.Certificate
	key    crypto.Signer
	bundle []*x509.Certificate

	mu    sync.Mutex
	inter *x509.Certificate
	ikey  *ecdsa.PrivateKey
}

// NewRoot creates a root certificate and key as PEM.
func NewRoot(name string, lifetime time.Duration, now time.Time) (cert, key []byte, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	t, err := template(name, now, lifetime)
	if err != nil {
		return nil, nil, err
	}
	t.IsCA, t.BasicConstraintsValid, t.MaxPathLen = true, true, 1
	t.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if err != nil {
		return nil, nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return EncodeCerts(der), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), nil
}

func template(name string, now time.Time, lifetime time.Duration) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-skew), NotAfter: now.Add(lifetime)}, nil
}

// NewCA loads the active root and its key. bundle holds every root that clients may
// still have certificates from, for a rotation; the active root is always added.
func NewCA(trustDomain string, rootPEM, keyPEM, bundlePEM []byte, now func() time.Time) (*CA, error) {
	if !segment.MatchString(trustDomain) {
		return nil, fmt.Errorf("invalid trust domain %q", trustDomain)
	}
	pair, err := tls.X509KeyPair(rootPEM, keyPEM) // also checks that they belong together
	if err != nil {
		return nil, fmt.Errorf("root certificate: %w", err)
	}
	c := &CA{domain: trustDomain, now: now, root: pair.Leaf}
	if !c.root.IsCA || c.root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("the root certificate may not sign others")
	}
	if c.root.MaxPathLen == 0 && c.root.MaxPathLenZero {
		return nil, errors.New("the root certificate does not allow an intermediate")
	}
	var ok bool
	if c.key, ok = pair.PrivateKey.(crypto.Signer); !ok {
		return nil, errors.New("the root key cannot sign")
	}
	c.bundle = []*x509.Certificate{c.root}
	if len(bytes.TrimSpace(bundlePEM)) > 0 {
		more, err := ParseCerts(bundlePEM)
		if err != nil {
			return nil, fmt.Errorf("root bundle: %w", err)
		}
		for _, m := range more {
			if !m.IsCA {
				return nil, fmt.Errorf("root bundle: %q is not a CA", m.Subject)
			}
			if !m.Equal(c.root) {
				c.bundle = append(c.bundle, m)
			}
		}
	}
	_, _, err = c.intermediate()
	return c, err
}

// intermediate returns the signing certificate, a new one when half its life is over.
func (c *CA) intermediate() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.inter != nil && now.Before(c.inter.NotBefore.Add(intermediateLifetime/2)) {
		return c.inter, c.ikey, nil
	}
	if now.Add(LeafLifetime).After(c.root.NotAfter) {
		return nil, nil, fmt.Errorf("the root certificate expires on %s; replace it", c.root.NotAfter.Format(time.DateOnly))
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	t, err := template("workload intermediate", now, intermediateLifetime)
	if err != nil {
		return nil, nil, err
	}
	if t.NotAfter.After(c.root.NotAfter) {
		t.NotAfter = c.root.NotAfter
	}
	t.IsCA, t.BasicConstraintsValid, t.MaxPathLenZero = true, true, true
	t.KeyUsage = x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, t, c.root, k.Public(), c.key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	c.inter, c.ikey = cert, k
	return cert, k, nil
}

func (c *CA) sign(t *x509.Certificate, pub crypto.PublicKey) ([][]byte, error) {
	inter, key, err := c.intermediate()
	if err != nil {
		return nil, err
	}
	if t.NotAfter.After(inter.NotAfter) {
		t.NotAfter = inter.NotAfter
	}
	t.KeyUsage, t.BasicConstraintsValid = x509.KeyUsageDigitalSignature, true
	der, err := x509.CreateCertificate(rand.Reader, t, inter, pub, key)
	if err != nil {
		return nil, err
	}
	return [][]byte{der, inter.Raw}, nil
}

func (c *CA) leaf() time.Duration {
	if c.Leaf > 0 {
		return min(c.Leaf, LeafLifetime)
	}
	return LeafLifetime
}

// SignClient answers a certificate signing request. Only the public key is taken
// from the request; the identity comes from the caller, who must have proved it.
func (c *CA) SignClient(csrDER []byte, id ID) (chain [][]byte, notAfter time.Time, err error) {
	r, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("signing request: %w", err)
	}
	if err := r.CheckSignature(); err != nil {
		return nil, time.Time{}, fmt.Errorf("signing request: %w", err)
	}
	if k, ok := r.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, time.Time{}, errors.New("signing request: the key must be ECDSA P-256")
	}
	id.TrustDomain = c.domain
	u, err := id.URI()
	if err != nil {
		return nil, time.Time{}, err
	}
	t, err := template("", c.now(), c.leaf())
	if err != nil {
		return nil, time.Time{}, err
	}
	t.URIs, t.ExtKeyUsage = []*url.URL{u}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	chain, err = c.sign(t, r.PublicKey)
	return chain, t.NotAfter, err
}

// ServerCertificate returns a certificate for the server itself.
func (c *CA) ServerCertificate(names []string) (*tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t, err := template("", c.now(), c.leaf())
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	chain, err := c.sign(t, k.Public())
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(chain[0])
	return &tls.Certificate{Certificate: chain, PrivateKey: k, Leaf: leaf}, err
}

// Bundle returns all trusted roots as PEM, the active one first.
func (c *CA) Bundle() []byte {
	var der [][]byte
	for _, b := range c.bundle {
		der = append(der, b.Raw)
	}
	return EncodeCerts(der...)
}

// Roots returns all trusted roots.
func (c *CA) Roots() *x509.CertPool {
	p := x509.NewCertPool()
	for _, b := range c.bundle {
		p.AddCert(b)
	}
	return p
}

// EncodeCerts writes certificates as PEM.
func EncodeCerts(der ...[]byte) []byte {
	var b bytes.Buffer
	for _, d := range der {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: d}) // a buffer does not fail
	}
	return b.Bytes()
}

// ParseCerts reads one or more PEM certificates and refuses anything else.
func ParseCerts(p []byte) (out []*x509.Certificate, err error) {
	for {
		p = bytes.TrimSpace(p)
		if len(p) == 0 {
			break
		}
		b, rest := pem.Decode(p)
		if b == nil || b.Type != "CERTIFICATE" {
			return nil, errors.New("expected only PEM certificates")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out, p = append(out, c), rest
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate found")
	}
	return out, nil
}

// IssuedAt returns when we signed the certificate. NotBefore is a little earlier.
func IssuedAt(c *x509.Certificate) time.Time { return c.NotBefore.Add(skew) }
