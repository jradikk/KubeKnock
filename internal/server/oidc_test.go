package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"kubeknock/internal/access"
	webui "kubeknock/internal/ui"
)

// idp is a small identity provider that logs everybody in at once.
type idp struct {
	*httptest.Server
	t      *testing.T
	key    *ecdsa.PrivateKey
	codes  map[string]url.Values
	claims map[string]any
}

func newIDP(t *testing.T) *idp {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{t: t, key: key, codes: map[string]url.Values{}, claims: map[string]any{"preferred_username": "ann", "groups": []string{"ops"}}}
	m := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	m.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token", "jwks_uri": p.URL + "/keys", "id_token_signing_alg_values_supported": []string{"ES256"}})
	})
	m.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "ES256"}}})
	})
	m.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := rand.Text()
		p.codes[code] = q
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	m.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		q := p.codes[r.FormValue("code")]
		delete(p.codes, r.FormValue("code"))
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if q == nil || base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		reply(w, map[string]any{"access_token": "x", "token_type": "Bearer", "id_token": p.token(map[string]any{"nonce": q.Get("nonce")})})
	})
	p.Server = httptest.NewTLSServer(m)
	t.Cleanup(p.Close)
	return p
}

func (p *idp) token(change map[string]any) string {
	p.t.Helper()
	c := map[string]any{"iss": p.URL, "aud": "kubeknock", "sub": "1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	maps.Copy(c, p.claims)
	maps.Copy(c, change)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.key}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
	if err != nil {
		p.t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	return raw
}

func TestOIDC(t *testing.T) {
	p, other := newIDP(t), newIDP(t)
	var asked []string
	var broken error
	grants := func(ctx context.Context, user string, groups []string) ([]access.Grant, error) {
		asked = append([]string{user}, groups...)
		if broken != nil {
			if end, ok := ctx.Deadline(); !ok || time.Until(end) > requestLimit {
				t.Error("a request without a limit")
			}
			return nil, broken
		}
		return []access.Grant{{Role: access.Viewer}}, nil
	}
	var h http.Handler
	ui := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	defer ui.Close()
	c := OIDCConfig{Issuer: p.URL, ClientID: "kubeknock", ClientSecret: "s", Audiences: []string{"portal"}, UsernameClaim: "preferred_username", GroupsClaim: "groups", URL: ui.URL, Client: p.Client()}
	o, err := NewOIDC(c, grants)
	if err != nil {
		t.Fatal(err)
	}
	if h, err = NewHandler(t.Context(), &API{}, Authenticators{&BootstrapAdmin{}, o}, func(context.Context) error { return nil }, o.Routes, LoginRoutes(true, &BootstrapAdmin{}), webui.Routes); err != nil {
		t.Fatal(err)
	}

	for name, x := range map[string]struct {
		token string
		ok    bool
	}{
		"good":            {p.token(nil), true},
		"of a partner":    {p.token(map[string]any{"aud": []string{"portal"}}), true},
		"one group":       {p.token(map[string]any{"groups": "ops"}), true},
		"other audience":  {p.token(map[string]any{"aud": "shop"}), false},
		"expired":         {p.token(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}), false},
		"other issuer":    {p.token(map[string]any{"iss": other.URL}), false},
		"other key":       {other.token(map[string]any{"iss": p.URL}), false},
		"no name":         {p.token(map[string]any{"preferred_username": ""}), false},
		"bootstrap admin": {p.token(map[string]any{"preferred_username": BootstrapName}), false},
		"garbage":         {"a.b.c", false},
		"empty":           {"", false},
	} {
		asked = nil
		who, err := o.Authenticate(t.Context(), x.token)
		if (err == nil) != x.ok {
			t.Errorf("%s: %v %v", name, who, err)
		}
		if x.ok && strings.Join(asked, " ") != "ann ops" || !x.ok && asked != nil {
			t.Errorf("%s: asked for the grants of %v", name, asked)
		}
	}
	mail := c
	mail.UsernameClaim = "email"
	om, err := NewOIDC(mail, grants)
	if err != nil {
		t.Fatal(err)
	}
	for v, ok := range map[any]bool{true: true, false: false, "false": false} {
		if _, err := om.Authenticate(t.Context(), p.token(map[string]any{"email": "a@example.com", "email_verified": v})); (err == nil) != ok {
			t.Errorf("email_verified %v: %v", v, err)
		}
	}

	// Without the database, a good login is not refused, and a bad one still is.
	broken = errors.New("secret detail")
	for token, want := range map[string]int{p.token(nil): 503, p.token(map[string]any{"aud": "shop"}): 401, "a.b.c": 401} {
		r := httptest.NewRequest("GET", "/api/v1/whoami", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("without the database: %d %s, want %d", w.Code, w.Body, want)
		}
	}
	broken = nil

	// The browser.
	browser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		x := ui.Client()
		return &http.Client{Transport: x.Transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	// step follows one redirect; the identity provider has another certificate.
	step := func(b *http.Client, method, u string, head ...string) (*http.Response, string) {
		t.Helper()
		r, err := http.NewRequest(method, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range head {
			r.Header.Set(k, "x")
		}
		if strings.HasPrefix(u, p.URL) {
			b = &http.Client{Transport: p.Client().Transport, CheckRedirect: b.CheckRedirect}
		}
		resp, err := b.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, resp.Header.Get("Location") + string(body)
	}
	b := browser()
	if r, _ := step(b, "GET", ui.URL+"/api/v1/whoami"); r.StatusCode != 401 {
		t.Error(r.Status)
	}
	_, at := step(b, "GET", ui.URL+"/auth/login?to=/rules")
	at = strings.SplitN(at, "<", 2)[0]
	_, back := step(b, "GET", at)
	back = strings.SplitN(back, "<", 2)[0]
	if r, _ := step(browser(), "GET", back); r.StatusCode != 403 { // the link of a login that somebody else started
		t.Error("a foreign login was accepted: ", r.Status)
	}
	// The code was not used up by the refused attempt.
	r, to := step(b, "GET", back)
	if r.StatusCode != 302 || !strings.HasPrefix(to, "/rules") {
		t.Fatal(r.Status, to)
	}
	for _, x := range r.Cookies() {
		if !x.HttpOnly || !x.Secure || x.SameSite != http.SameSiteLaxMode {
			t.Errorf("%v", x)
		}
	}
	if r, body := step(b, "GET", ui.URL+"/api/v1/whoami"); r.StatusCode != 200 || !strings.Contains(body, `"ann"`) {
		t.Error(r.Status, body)
	}
	if r, _ := step(b, "DELETE", ui.URL+"/api/v1/rules/x"); r.StatusCode != 403 {
		t.Error("a change without the header: ", r.Status)
	}
	if r, _ := step(b, "GET", back); r.StatusCode != 403 {
		t.Error("a login was used twice: ", r.Status)
	}
	if r, _ := step(b, "POST", ui.URL+"/auth/logout"); r.StatusCode != 403 {
		t.Error(r.Status)
	}
	if r, _ := step(b, "POST", ui.URL+"/auth/logout", csrfHeader); r.StatusCode != 204 {
		t.Error(r.Status)
	}
	if r, _ := step(b, "GET", ui.URL+"/api/v1/whoami"); r.StatusCode != 401 {
		t.Error("still logged in: ", r.Status)
	}
	// The administrator's token never becomes a session if it is wrong.
	for _, head := range [][]string{nil, {csrfHeader}} {
		if r, _ := step(b, "POST", ui.URL+"/auth/token", head...); r.StatusCode < 400 || len(r.Cookies()) != 0 {
			t.Error("logged in with an empty token: ", r.Status)
		}
	}
	for in, want := range map[string]string{"/rules?a=b": "/rules?a=b", "//evil.example": "/", "https://evil.example": "/", "/\\evil.example": "/", "": "/", "javascript:x": "/", "/\t/evil.example": "/"} {
		if got := localPath(in); got != want {
			t.Errorf("%q leads to %q", in, got)
		}
	}
	for _, bad := range []string{"http://ui.example", "https://ui.example/path", "ui.example", ""} {
		x := c
		x.URL = bad
		if _, err := NewOIDC(x, grants); err == nil {
			t.Errorf("accepted the address %q", bad)
		}
	}
}
