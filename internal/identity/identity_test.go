package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"testing"
	"time"
)

var agentID = ID{TrustDomain: "kk.test", Cluster: "c1", Kind: NodeAgent, Node: "node-1.example"}

func TestRoundTrip(t *testing.T) {
	for want, id := range map[string]ID{
		"spiffe://kk.test/cluster/c1/node/node-1.example/agent": agentID,
		"spiffe://kk.test/cluster/c1/ns/shop/pod/1-2-3/sidecar": {TrustDomain: "kk.test", Cluster: "c1", Kind: Sidecar, Namespace: "shop", PodUID: "1-2-3"},
		"spiffe://kk.test/cluster/c1/controller":                {TrustDomain: "kk.test", Cluster: "c1", Kind: Controller},
	} {
		if id.String() != want {
			t.Errorf("%s, want %s", id, want)
		}
		if got, err := Parse(want); err != nil || got != id {
			t.Errorf("%s: %+v %v", want, got, err)
		}
	}
}

func TestNamesCannotEscape(t *testing.T) {
	for _, n := range []string{"", "a/b", "../x", "a%2fb", "a b", "x/agent", ".", "ä", "a\n"} {
		i := agentID
		i.Node = n
		if u, err := i.URI(); err == nil {
			t.Errorf("node %q became %s", n, u)
		}
	}
	for _, s := range []string{"", "http://kk.test/cluster/c1/controller", "spiffe://kk.test/cluster/c1/controller/", "spiffe://kk.test/cluster/c1", "spiffe://kk.test/cluster/c1/node//agent",
		"spiffe://kk.test/cluster/c1/node/n/sidecar", "spiffe://kk.test/cluster/c1/controller?x", "spiffe://u@kk.test/cluster/c1/controller", "spiffe://kk.test/cluster/c%31/controller"} {
		if i, err := Parse(s); err == nil {
			t.Errorf("%q was accepted as %+v", s, i)
		}
	}
}

func newCA(t *testing.T, now func() time.Time) (*CA, []byte, []byte) {
	t.Helper()
	cert, key, err := NewRoot("root", 365*24*time.Hour, now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCA("kk.test", cert, key, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return c, cert, key
}

func csr(t *testing.T, key any) []byte {
	t.Helper()
	evil, _ := url.Parse("spiffe://kk.test/cluster/c1/controller")
	b, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{evil}, DNSNames: []string{"server"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ecKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestOnlyTheKeyComesFromTheRequest(t *testing.T) {
	c, _, _ := newCA(t, time.Now)
	chain, until, err := c.SignClient(csr(t, ecKey(t, elliptic.P256())), agentID)
	if err != nil {
		t.Fatal(err)
	}
	l, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	if got, err := FromCertificate(l, "kk.test"); err != nil || got != agentID || len(l.DNSNames) != 0 || l.IsCA {
		t.Errorf("certificate for %+v %v, names %v", got, err, l.DNSNames)
	}
	if d := time.Until(until); d > LeafLifetime || d < LeafLifetime-time.Minute {
		t.Errorf("valid for %s", d)
	}
	if _, err := FromCertificate(l, "other.test"); err == nil {
		t.Error("accepted in another trust domain")
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	broken := csr(t, ecKey(t, elliptic.P256()))
	broken[len(broken)-1] ^= 1
	for what, r := range map[string][]byte{"other key type": csr(t, rk), "other curve": csr(t, ecKey(t, elliptic.P384())), "bad signature": broken, "garbage": []byte("x")} {
		if _, _, err := c.SignClient(r, agentID); err == nil {
			t.Error("signed: ", what)
		}
	}
}

// handshake connects a client to a server and returns the identity that the server
// sees.
func handshake(t *testing.T, serverCA *CA, cert *tls.Certificate, trust *CA) (ID, error) {
	t.Helper()
	sc, err := serverCA.ServerCertificate([]string{"server.test", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	s := tls.Server(a, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*sc}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: serverCA.Roots()})
	cc := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "server.test", RootCAs: trust.Roots()}
	if cert != nil {
		cc.Certificates = []tls.Certificate{*cert}
	}
	errc := make(chan error, 1)
	go func() {
		c := tls.Client(b, cc)
		err := c.Handshake()
		if err == nil {
			_, err = c.Read(make([]byte, 1)) // a refused certificate shows up here
		} else {
			b.Close()
		}
		errc <- err
	}()
	if err := s.Handshake(); err != nil {
		a.Close()
		return ID{}, errors.Join(err, <-errc)
	}
	go func() { _, _ = s.Write([]byte("k")) }()
	if err := <-errc; err != nil && !errors.Is(err, io.EOF) {
		return ID{}, err
	}
	cs := s.ConnectionState()
	return FromTLS(&cs, "kk.test")
}

func client(t *testing.T, c *CA) *tls.Certificate {
	t.Helper()
	k := ecKey(t, elliptic.P256())
	chain, _, err := c.SignClient(csr(t, k), agentID)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: k}
}

func TestMutualTLSAndRootRotation(t *testing.T) {
	old, oldCert, oldKey := newCA(t, time.Now)
	fresh, newCert, newKey := newCA(t, time.Now)
	oldClient := client(t, old)
	if id, err := handshake(t, old, oldClient, old); err != nil || id != agentID {
		t.Fatal(id, err)
	}
	if _, err := handshake(t, old, nil, old); err == nil {
		t.Error("no certificate, but accepted")
	}
	if _, err := handshake(t, fresh, oldClient, fresh); err == nil {
		t.Error("a certificate from a foreign CA was accepted")
	}
	if _, err := handshake(t, old, oldClient, fresh); err == nil {
		t.Error("the client accepted a server from a foreign CA")
	}
	// Step 1: both roots are trusted, the old one signs. Step 2: the new one signs.
	step1, err := NewCA("kk.test", oldCert, oldKey, newCert, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	step2, err := NewCA("kk.test", newCert, newKey, oldCert, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]func() (ID, error){
		"old client, step 1": func() (ID, error) { return handshake(t, step1, oldClient, old) },
		"old client, step 2": func() (ID, error) { return handshake(t, step2, oldClient, step1) },
		"new client, step 1": func() (ID, error) { return handshake(t, step1, client(t, step2), step1) },
		"new client, step 2": func() (ID, error) { return handshake(t, step2, client(t, step2), step1) },
	} {
		if id, err := h(); err != nil || id != agentID {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLifetimes(t *testing.T) {
	now := time.Now()
	c, _, _ := newCA(t, func() time.Time { return now })
	first, _, _ := c.intermediate()
	now = now.Add(intermediateLifetime/2 + time.Hour)
	second, _, err := c.intermediate()
	if err != nil || second.Equal(first) {
		t.Error("the intermediate was not renewed at half its life", err)
	}
	now = now.Add(364 * 24 * time.Hour)
	if _, _, err := c.SignClient(csr(t, ecKey(t, elliptic.P256())), agentID); err == nil {
		t.Error("signed under a root that is about to expire")
	}
}

func TestBadRoots(t *testing.T) {
	c, cert, _ := newCA(t, time.Now)
	_, _, otherKey := newCA(t, time.Now)
	if _, err := NewCA("kk.test", cert, otherKey, nil, time.Now); err == nil {
		t.Error("key of another certificate")
	}
	if _, err := ParseCerts([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")); err == nil {
		t.Error("a key passed for a certificate")
	}
	if l, err := ParseCerts(c.Bundle()); err != nil || len(l) != 1 {
		t.Error(l, err)
	}
}
