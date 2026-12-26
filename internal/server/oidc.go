package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"kubeknock/internal/access"
)

const (
	sessionCookie = "__Host-session"
	loginCookie   = "__Host-login"
	loginLimit    = 10 * time.Minute
	// csrfHeader must be on every change that a browser sends with its cookie.
	// Other sites cannot set it.
	csrfHeader = "X-Requested-With"
)

// OIDCConfig describes the identity provider.
type OIDCConfig struct {
	Issuer, ClientID, ClientSecret string
	// Audiences are further clients whose tokens are accepted, for integrations that
	// call the API with the token of their own user.
	Audiences     []string
	Scopes        []string
	UsernameClaim string
	GroupsClaim   string
	URL           string // where people reach the UI, for the way back after a login
	Client        *http.Client
}

// OIDC accepts tokens of the identity provider.
type OIDC struct {
	c      OIDCConfig
	grants func(ctx context.Context, user string, groups []string) ([]access.Grant, error)

	mu       sync.Mutex
	provider *oidc.Provider
	retry    time.Time
}

// NewOIDC does not need the provider yet, so the server also starts without it.
func NewOIDC(c OIDCConfig, grants func(context.Context, string, []string) ([]access.Grant, error)) (*OIDC, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("the address of the UI must be https://host, without a path")
	}
	c.URL = "https://" + u.Host
	if c.Client == nil {
		c.Client = &http.Client{Timeout: 10 * time.Second}
	}
	return &OIDC{c: c, grants: grants}, nil
}

func (o *OIDC) discover() (*oidc.Provider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.provider, nil
	}
	if time.Now().Before(o.retry) {
		return nil, errors.New("the identity provider cannot be reached")
	}
	// The provider keeps this context for later downloads of its keys.
	p, err := oidc.NewProvider(oidc.ClientContext(context.Background(), o.c.Client), o.c.Issuer)
	if err != nil {
		o.retry = time.Now().Add(5 * time.Second)
		return nil, fmt.Errorf("identity provider: %w", err)
	}
	o.provider = p
	return p, nil
}

func (o *OIDC) verify(ctx context.Context, raw string) (*oidc.IDToken, *access.Principal, error) {
	p, err := o.discover()
	if err != nil {
		return nil, nil, err
	}
	// The audience is checked below, because there can be several.
	t, err := p.VerifierContext(oidc.ClientContext(ctx, o.c.Client), &oidc.Config{SkipClientIDCheck: true}).Verify(ctx, raw)
	if err != nil {
		return nil, nil, err
	}
	if !slices.ContainsFunc(t.Audience, func(a string) bool { return a == o.c.ClientID || slices.Contains(o.c.Audiences, a) }) {
		return nil, nil, fmt.Errorf("the token is for %q", t.Audience)
	}
	claims := map[string]any{}
	if err := t.Claims(&claims); err != nil {
		return nil, nil, err
	}
	name, _ := claims[o.c.UsernameClaim].(string)
	if name == "" || name == BootstrapName {
		return nil, nil, fmt.Errorf("the token has no usable claim %q", o.c.UsernameClaim)
	}
	if v, ok := claims["email_verified"]; o.c.UsernameClaim == "email" && ok && v != true && v != "true" {
		return nil, nil, errors.New("the mail address is not verified")
	}
	var groups []string
	switch g := claims[o.c.GroupsClaim].(type) {
	case string:
		groups = []string{g}
	case []any:
		for _, x := range g {
			if s, ok := x.(string); ok {
				groups = append(groups, s)
			}
		}
	}
	gs, err := o.grants(ctx, name, groups)
	if err != nil {
		return nil, nil, err
	}
	return t, &access.Principal{Name: name, Grants: gs}, nil
}

// Authenticate implements Authenticator.
func (o *OIDC) Authenticate(ctx context.Context, token string) (*access.Principal, error) {
	_, p, err := o.verify(ctx, token)
	return p, err
}

func (o *OIDC) oauth(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{ClientID: o.c.ClientID, ClientSecret: o.c.ClientSecret, Endpoint: p.Endpoint(), RedirectURL: o.c.URL + "/auth/callback", Scopes: append([]string{oidc.ScopeOpenID}, o.c.Scopes...)}
}

func cookie(name, value string, until time.Time) *http.Cookie {
	c := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: until}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}

// localPath keeps a login from being used to send people to another site.
func localPath(p string) string {
	u, err := url.Parse(p)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n\t") {
		return "/"
	}
	return p
}

// Routes adds the login of the UI. The browser keeps the ID token in a cookie that
// scripts cannot read, so no replica has to remember sessions.
func (o *OIDC) Routes(m *http.ServeMux) {
	m.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		p, err := o.discover()
		if err != nil {
			slog.Error("login", "error", err)
			http.Error(w, "The identity provider cannot be reached.", http.StatusBadGateway)
			return
		}
		state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
		back := base64.RawURLEncoding.EncodeToString([]byte(localPath(r.URL.Query().Get("to"))))
		http.SetCookie(w, cookie(loginCookie, strings.Join([]string{state, nonce, verifier, back}, "."), time.Now().Add(loginLimit)))
		http.Redirect(w, r, o.oauth(p).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
	})
	m.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		to, token, until, err := o.callback(r)
		http.SetCookie(w, cookie(loginCookie, "", time.Time{}))
		if err != nil {
			slog.Warn("login refused", "error", err)
			http.Error(w, "The login did not work. Go back to the start page and try again.", http.StatusForbidden)
			return
		}
		http.SetCookie(w, cookie(sessionCookie, token, until))
		http.Redirect(w, r, to, http.StatusFound)
	})
	m.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(csrfHeader) == "" {
			http.Error(w, "missing header", http.StatusForbidden)
			return
		}
		http.SetCookie(w, cookie(sessionCookie, "", time.Time{}))
		w.WriteHeader(http.StatusNoContent)
	})
}

func (o *OIDC) callback(r *http.Request) (to, token string, until time.Time, err error) {
	fail := func(err error) (string, string, time.Time, error) { return "", "", time.Time{}, err }
	c, err := r.Cookie(loginCookie)
	if err != nil {
		return fail(errors.New("the login took too long, or was not started here"))
	}
	f := strings.Split(c.Value, ".")
	q := r.URL.Query()
	if len(f) != 4 || f[0] == "" || subtle.ConstantTimeCompare([]byte(f[0]), []byte(q.Get("state"))) != 1 {
		return fail(errors.New("the state does not match"))
	}
	if e := q.Get("error"); e != "" {
		return fail(fmt.Errorf("the identity provider answered %q", e))
	}
	p, err := o.discover()
	if err != nil {
		return fail(err)
	}
	ctx := oidc.ClientContext(r.Context(), o.c.Client)
	t, err := o.oauth(p).Exchange(ctx, q.Get("code"), oauth2.VerifierOption(f[2]))
	if err != nil {
		return fail(err)
	}
	raw, _ := t.Extra("id_token").(string)
	id, who, err := o.verify(ctx, raw)
	if err != nil {
		return fail(err)
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(f[1])) != 1 || !slices.Contains(id.Audience, o.c.ClientID) {
		return fail(errors.New("the token does not belong to this login"))
	}
	back, _ := base64.RawURLEncoding.DecodeString(f[3])
	slog.Info("logged in", "user", who.Name)
	return localPath(string(back)), raw, id.Expiry, nil
}

// Authenticators tries one after the other.
type Authenticators []Authenticator

// Authenticate implements Authenticator.
func (a Authenticators) Authenticate(ctx context.Context, token string) (*access.Principal, error) {
	var errs []error
	for _, x := range a {
		p, err := x.Authenticate(ctx, token)
		if err == nil {
			return p, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}
