package identity

import (
	"crypto/elliptic"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestVerify(t *testing.T) {
	key, foreign := ecKey(t, elliptic.P256()), ecKey(t, elliptic.P256())
	pub, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseKeys(pub)
	if err != nil {
		t.Fatal(err)
	}
	c := &Cluster{Name: "c1", Issuer: "https://k8s", Keys: keys, Audience: "kubeknock-server", Agent: ServiceAccount{"kk", "agent"}, Control: ServiceAccount{"kk", "controller"}}
	now := time.Now()
	type claims struct {
		jwt.Claims
		K map[string]any `json:"kubernetes.io"`
	}
	token := func(k any, kid string, change func(*claims)) string {
		cl := &claims{jwt.Claims{Issuer: "https://k8s", Audience: jwt.Audience{"kubeknock-server"}, Expiry: jwt.NewNumericDate(now.Add(time.Hour)), NotBefore: jwt.NewNumericDate(now)},
			map[string]any{"namespace": "kk", "serviceaccount": objName{"agent", "s"}, "pod": objName{"agent-x", "p1"}, "node": objName{"n1", "u"}}}
		if change != nil {
			change(cl)
		}
		alg := jose.ES256
		if _, ok := k.([]byte); ok {
			alg = jose.HS256
		}
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: k}, (&jose.SignerOptions{}).WithHeader("kid", kid))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(s).Claims(cl).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	sa := func(ns, name string) func(*claims) {
		return func(c *claims) { c.K["namespace"], c.K["serviceaccount"] = ns, objName{name, "s"} }
	}
	for _, ok := range []struct {
		kind   Kind
		change func(*claims)
		want   string
	}{
		{NodeAgent, nil, "spiffe://t/cluster/c1/node/n1/agent"},
		{Controller, sa("kk", "controller"), "spiffe://t/cluster/c1/controller"},
		{Sidecar, sa("shop", "web"), "spiffe://t/cluster/c1/ns/shop/pod/p1/sidecar"},
	} {
		v, err := c.Verify(token(key, "k1", ok.change), ok.kind, now)
		if err != nil {
			t.Errorf("%s: %v", ok.kind, err)
			continue
		}
		if v.ID.TrustDomain = "t"; v.ID.String() != ok.want {
			t.Errorf("%s, want %s", v.ID, ok.want)
		}
	}
	none := strings.Split(token(key, "k1", nil), ".")
	none[0], none[2] = "eyJhbGciOiJub25lIn0", "" // {"alg":"none"}
	for name, tc := range map[string]struct {
		raw  string
		kind Kind
	}{
		"foreign key":         {token(foreign, "k1", nil), NodeAgent},
		"unknown key ID":      {token(key, "k2", nil), NodeAgent},
		"symmetric":           {token([]byte(strings.Repeat("x", 32)), "k1", nil), NodeAgent},
		"no algorithm":        {strings.Join(none, "."), NodeAgent},
		"garbage":             {"a.b.c", NodeAgent},
		"other issuer":        {token(key, "k1", func(c *claims) { c.Issuer = "https://evil" }), NodeAgent},
		"other audience":      {token(key, "k1", func(c *claims) { c.Audience = jwt.Audience{"https://k8s"} }), NodeAgent},
		"two audiences":       {token(key, "k1", func(c *claims) { c.Audience = append(c.Audience, "https://k8s") }), NodeAgent},
		"no audience":         {token(key, "k1", func(c *claims) { c.Audience = nil }), NodeAgent},
		"expired":             {token(key, "k1", func(c *claims) { c.Expiry = jwt.NewNumericDate(now.Add(-time.Minute)) }), NodeAgent},
		"not valid yet":       {token(key, "k1", func(c *claims) { c.NotBefore = jwt.NewNumericDate(now.Add(time.Hour)) }), NodeAgent},
		"no expiry":           {token(key, "k1", func(c *claims) { c.Expiry = nil }), NodeAgent},
		"not bound to a pod":  {token(key, "k1", func(c *claims) { delete(c.K, "pod") }), NodeAgent},
		"without a node":      {token(key, "k1", func(c *claims) { delete(c.K, "node") }), NodeAgent},
		"app as agent":        {token(key, "k1", sa("shop", "agent")), NodeAgent},
		"agent as controller": {token(key, "k1", nil), Controller},
		"unknown role":        {token(key, "k1", nil), "admin"},
		"too long":            {strings.Repeat("x", maxToken+1), NodeAgent},
	} {
		if v, err := c.Verify(tc.raw, tc.kind, now); err == nil {
			t.Errorf("%s: accepted as %s", name, v.ID)
		}
	}
}

func TestParseKeys(t *testing.T) {
	private, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: ecKey(t, elliptic.P256()), KeyID: "k"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", "{}", `{"keys":[]}`, `{"keys":[{"kty":"oct","k":"AAAA"}]}`, string(private)} {
		if _, err := ParseKeys([]byte(s)); err == nil {
			t.Errorf("accepted %.40q", s)
		}
	}
}
