// Package link connects agents and controllers to the server.
package link

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	agentv1 "kubeknock/internal/gen/agent/v1"
	"kubeknock/internal/identity"
)

const (
	callTimeout = 10 * time.Second
	minBackoff  = 500 * time.Millisecond
	maxBackoff  = 15 * time.Second
	// MaxMessage limits one message in both directions.
	MaxMessage = 32 << 20
)

// Config says how to reach the server.
type Config struct {
	Address   string
	CAFile    string // the server is never trusted without it
	CA        []byte // instead of CAFile, as PEM
	TokenFile string // a projected ServiceAccount token, read again for each use
	Cluster   string
	Role      agentv1.Role
	Now       func() time.Time
	// Dial replaces the usual way to connect. It gets the host name.
	Dial func(ctx context.Context, address string) (net.Conn, error)
}

// Credentials gets a certificate and renews it. The private key never leaves this
// process.
type Credentials struct {
	c Config

	mu    sync.Mutex
	cert  *tls.Certificate
	roots []byte // sent by the server, in addition to CAFile
}

// NewCredentials returns credentials that enrol when they are first used.
func NewCredentials(c Config) *Credentials { return &Credentials{c: c} }

// pool returns the trusted roots: those from the installation, and those that an
// already trusted server announced, which makes a root rotation possible.
func (c *Credentials) pool() (*x509.CertPool, error) {
	b, err := slices.Clone(c.c.CA), error(nil)
	if b == nil {
		if b, err = os.ReadFile(c.c.CAFile); err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	b = append(append(b, '\n'), c.roots...)
	c.mu.Unlock()
	certs, err := identity.ParseCerts(b)
	if err != nil {
		return nil, fmt.Errorf("root certificates %s: %w", c.c.CAFile, err)
	}
	p := x509.NewCertPool()
	for _, x := range certs {
		p.AddCert(x)
	}
	return p, nil
}

func (c *Credentials) tlsConfig(cert *tls.Certificate) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(c.c.Address)
	if err != nil {
		return nil, fmt.Errorf("server address: %w", err)
	}
	p, err := c.pool()
	if err != nil {
		return nil, err
	}
	t := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: p, ServerName: host}
	if cert != nil {
		t.Certificates = []tls.Certificate{*cert}
	}
	return t, nil
}

func (c *Credentials) dial(t *tls.Config) (*grpc.ClientConn, error) {
	target, opts := "dns:///"+c.c.Address, []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(t)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxMessage), grpc.MaxCallSendMsgSize(MaxMessage))}
	if c.c.Dial != nil {
		target, opts = "passthrough:///"+c.c.Address, append(opts, grpc.WithContextDialer(c.c.Dial))
	}
	return grpc.NewClient(target, opts...)
}

func half(c *x509.Certificate) time.Time {
	from := identity.IssuedAt(c)
	return from.Add(c.NotAfter.Sub(from) / 2)
}

// certificate returns the current certificate and enrols if there is none, or if
// half its life is over. While renewal fails, the old one is used until it expires.
func (c *Credentials) certificate(ctx context.Context) (*tls.Certificate, error) {
	c.mu.Lock()
	cur := c.cert
	c.mu.Unlock()
	now := c.c.Now()
	if cur != nil && now.Before(half(cur.Leaf)) {
		return cur, nil
	}
	fresh, err := c.enroll(ctx)
	if err != nil {
		if cur != nil && now.Before(cur.Leaf.NotAfter) {
			slog.Warn("cannot renew the certificate yet", "expires", cur.Leaf.NotAfter, "error", err)
			return cur, nil
		}
		return nil, fmt.Errorf("enrol: %w", err)
	}
	return fresh, nil
}

// Forget drops the certificate, for example after the server refused it.
func (c *Credentials) Forget() { c.mu.Lock(); defer c.mu.Unlock(); c.cert = nil }

// Expires returns when the certificate expires, or zero without one.
func (c *Credentials) Expires() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert == nil {
		return time.Time{}
	}
	return c.cert.Leaf.NotAfter
}

func (c *Credentials) enroll(ctx context.Context) (*tls.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	token, err := os.ReadFile(c.c.TokenFile)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	t, err := c.tlsConfig(nil)
	if err != nil {
		return nil, err
	}
	conn, err := c.dial(t)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	r, err := agentv1.NewEnrollmentServiceClient(conn).Enroll(ctx, &agentv1.EnrollRequest{Cluster: c.c.Cluster, Role: c.c.Role, Token: strings.TrimSpace(string(token)), SigningRequest: csr})
	if err != nil {
		return nil, err
	}
	if len(r.Chain) == 0 {
		return nil, errors.New("the server sent no certificate")
	}
	leaf, err := x509.ParseCertificate(r.Chain[0])
	if err != nil {
		return nil, err
	}
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(key.Public()) {
		return nil, errors.New("the server signed another key")
	}
	if _, err := identity.ParseCerts(r.Roots); err != nil {
		return nil, fmt.Errorf("roots from the server: %w", err)
	}
	cert := &tls.Certificate{Certificate: r.Chain, PrivateKey: key, Leaf: leaf}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cert, c.roots = cert, r.Roots
	return cert, nil
}

// Connect opens a connection with a valid certificate. until is when the caller
// should connect again, to use a renewed one.
func (c *Credentials) Connect(ctx context.Context) (conn *grpc.ClientConn, until time.Time, err error) {
	cert, err := c.certificate(ctx)
	if err != nil {
		return nil, until, err
	}
	t, err := c.tlsConfig(cert)
	if err != nil {
		return nil, until, err
	}
	until = half(cert.Leaf)
	if !c.c.Now().Before(until) { // the renewal failed: try again soon
		until = c.c.Now().Add(time.Minute)
	}
	conn, err = c.dial(t)
	return conn, until, err
}
