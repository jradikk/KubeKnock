package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"kubeknock/internal/access"
	"kubeknock/internal/store"
)

const (
	codeLife      = time.Minute
	accessLife    = time.Hour
	maxClientID   = 2048
	maxAppName    = 100
	maxRedirects  = 10
	maxClientDoc  = 64 << 10
	clientDocLife = 5 * time.Minute
	clientDocs    = 100 // kept at the same time
	appPrefix     = "app."
)

// Scopes of applications, from the smallest. Each includes those before it. None of
// them reaches the rights of an administrator.
var appScopes = []struct {
	name string
	role access.Role
}{{"read", access.Viewer}, {"decide", access.Approver}, {"write", access.Editor}}

func scopeNames() []string {
	var l []string
	for _, s := range appScopes {
		l = append(l, s.name)
	}
	return l
}

// scopesUpTo returns a scope and all that it includes, or nil if it is unknown.
func scopesUpTo(name string) []string {
	return scopeNames()[:1+slices.Index(scopeNames(), name)]
}

func scopeRole(scopes []string) access.Role {
	r := access.None
	for _, s := range appScopes {
		if slices.Contains(scopes, s.name) {
			r = s.role
		}
	}
	return r
}

// OAuth lets people give applications a part of their own rights, for MCP. It is an
// authorization server as the MCP specification describes: public clients, PKCE and
// opaque tokens that work only for MCP and can be ended at any time.
type OAuth struct {
	Store     *store.Store
	URL       string        // https://host, without a path
	Life      time.Duration // of one login
	Bootstrap *BootstrapAdmin
	// Grants are the present roles of a person. nil: there is no single sign-on.
	Grants func(ctx context.Context, user string, groups []string) ([]access.Grant, error)
	// Documents fetches descriptions of clients. nil: only registered clients.
	Documents *ClientDocuments
}

func (o *OAuth) resource() string { return o.URL + "/mcp" }

// metadataURL is where clients learn how to log in.
func (o *OAuth) metadataURL() string { return o.URL + "/.well-known/oauth-protected-resource/mcp" }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, code int, name, text string) {
	writeJSON(w, code, map[string]string{"error": name, "error_description": text})
}

// Routes adds everything except the page at /oauth/authorize, which is part of the UI.
// auth is for the person in front of it.
func (o *OAuth) Routes(auth Authenticator) func(*http.ServeMux) {
	return func(m *http.ServeMux) {
		resource := func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"resource": o.resource(), "authorization_servers": []string{o.URL}, "scopes_supported": scopeNames(), "bearer_methods_supported": []string{"header"}, "resource_name": "KubeKnock"})
		}
		m.HandleFunc("GET /.well-known/oauth-protected-resource", resource)
		m.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", resource)
		m.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{
				"issuer": o.URL, "authorization_endpoint": o.URL + "/oauth/authorize", "token_endpoint": o.URL + "/oauth/token",
				"registration_endpoint": o.URL + "/oauth/register", "revocation_endpoint": o.URL + "/oauth/revoke",
				"scopes_supported": scopeNames(), "response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"},
				"grant_types_supported": []string{"authorization_code", "refresh_token"}, "code_challenge_methods_supported": []string{"S256"},
				"token_endpoint_auth_methods_supported": []string{"none"}, "revocation_endpoint_auth_methods_supported": []string{"none"},
				"authorization_response_iss_parameter_supported": true, "client_id_metadata_document_supported": o.Documents != nil,
			})
		})
		m.Handle("GET /oauth/details", login(auth, http.HandlerFunc(o.details)))
		m.Handle("POST /oauth/consent", login(auth, http.HandlerFunc(o.consent)))
		m.HandleFunc("POST /oauth/register", o.register)
		m.HandleFunc("POST /oauth/token", o.token)
		m.HandleFunc("POST /oauth/revoke", o.revoke)
	}
}

// client is an application as it describes itself. Nobody has checked its name.
type oauthClient struct {
	ID        string   `json:"client_id,omitempty"`
	Name      string   `json:"client_name"`
	Redirects []string `json:"redirect_uris"`
}

func loopback(u *url.URL) bool {
	h := u.Hostname()
	return u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}

// check accepts only addresses to go back to that nobody else can read: encrypted
// ones, and programs on the computer of the person.
func (c *oauthClient) check() error {
	c.Name = clean(strings.TrimSpace(c.Name))
	if r := []rune(c.Name); len(r) > maxAppName {
		c.Name = string(r[:maxAppName])
	}
	if c.Name == "" {
		c.Name = "Application without a name"
	}
	if len(c.Redirects) == 0 || len(c.Redirects) > maxRedirects {
		return fmt.Errorf("redirect_uris must have 1 to %d addresses", maxRedirects)
	}
	for _, r := range c.Redirects {
		u, err := url.Parse(r)
		if err != nil || u.Host == "" || u.User != nil || strings.Contains(r, "#") || u.Scheme != "https" && !loopback(u) {
			return errors.New("a redirect address must start with https://, or with http:// and localhost, 127.0.0.1 or [::1]")
		}
	}
	return nil
}

// allows compares exactly. Only the port of a program on the same computer may
// differ, because such programs take any free one.
func (c *oauthClient) allows(redirect string) bool {
	if slices.Contains(c.Redirects, redirect) {
		return true
	}
	u, err := url.Parse(redirect)
	if err != nil || !loopback(u) || u.User != nil || strings.Contains(redirect, "#") {
		return false
	}
	return slices.ContainsFunc(c.Redirects, func(s string) bool {
		r, err := url.Parse(s)
		return err == nil && loopback(r) && r.Hostname() == u.Hostname() && r.EscapedPath() == u.EscapedPath() && r.RawQuery == u.RawQuery
	})
}

// register keeps nothing: the ID contains what the client says about itself. So
// nobody can fill the database without a login.
func (o *OAuth) register(w http.ResponseWriter, r *http.Request) {
	c := &oauthClient{}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(c); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "cannot read the request")
		return
	}
	c.ID = ""
	if err := c.check(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
		return
	}
	b, err := json.Marshal(c)
	id := appPrefix + base64.RawURLEncoding.EncodeToString(b)
	if err != nil || len(id) > maxClientID {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "the description is too long")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"client_id": id, "client_id_issued_at": time.Now().Unix(), "client_name": c.Name, "redirect_uris": c.Redirects,
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none"})
}

func (o *OAuth) client(ctx context.Context, id string) (*oauthClient, error) {
	if len(id) > maxClientID {
		return nil, errors.New("the client_id is too long")
	}
	if s, ok := strings.CutPrefix(id, appPrefix); ok {
		b, err := base64.RawURLEncoding.DecodeString(s)
		c := &oauthClient{}
		if err != nil || json.Unmarshal(b, c) != nil {
			return nil, errors.New("the client_id is not valid")
		}
		c.ID = id
		return c, c.check()
	}
	if o.Documents != nil && strings.HasPrefix(id, "https://") {
		return o.Documents.get(ctx, id)
	}
	return nil, errors.New("this application is not registered")
}

// authRequest is a checked question of an application.
type authRequest struct {
	client    *oauthClient
	redirect  *url.URL
	raw       string // the redirect as it was asked for
	state     string
	challenge string
	scopes    []string
}

func (o *OAuth) parse(ctx context.Context, query string) (*authRequest, error) {
	q, err := url.ParseQuery(query)
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	for k, v := range q {
		if len(v) > 1 {
			return nil, fmt.Errorf("%q occurs more than once", clean(k))
		}
	}
	c, err := o.client(ctx, q.Get("client_id"))
	if err != nil {
		return nil, err
	}
	a := &authRequest{client: c, raw: q.Get("redirect_uri"), state: q.Get("state"), challenge: q.Get("code_challenge")}
	if a.raw == "" && len(c.Redirects) == 1 {
		a.raw = c.Redirects[0]
	}
	if !c.allows(a.raw) {
		return nil, errors.New("the application did not register this redirect address")
	}
	if a.redirect, err = url.Parse(a.raw); err != nil {
		return nil, err
	}
	if q.Get("response_type") != "code" {
		return nil, errors.New("response_type must be code")
	}
	if b, err := base64.RawURLEncoding.DecodeString(a.challenge); err != nil || len(b) != sha256.Size || q.Get("code_challenge_method") != "S256" {
		return nil, errors.New("the application must use PKCE with S256")
	}
	if !o.isResource(q.Get("resource")) {
		return nil, errors.New("the application asks for access to another server")
	}
	// Unknown scopes are left out. Without any, the person can choose among all.
	asked := strings.Fields(q.Get("scope"))
	for _, s := range scopeNames() {
		if len(asked) == 0 || slices.Contains(asked, s) {
			a.scopes = scopesUpTo(s)
		}
	}
	if a.scopes == nil {
		a.scopes = scopesUpTo("read")
	}
	return a, nil
}

// isResource accepts a missing one too: older clients do not send it, and the tokens
// are good for nothing else.
func (o *OAuth) isResource(s string) bool {
	return s == "" || strings.EqualFold(strings.TrimSuffix(s, "/"), o.resource())
}

func (o *OAuth) details(w http.ResponseWriter, r *http.Request) {
	a, err := o.parse(r.Context(), r.URL.RawQuery)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		return
	}
	site := ""
	if strings.HasPrefix(a.client.ID, "https://") {
		if u, err := url.Parse(a.client.ID); err == nil {
			site = u.Host
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": a.client.Name, "site": site, "redirect_host": a.redirect.Host, "local": loopback(a.redirect),
		"scopes": a.scopes, "days": int(o.Life / day), "hours": int(o.Life / time.Hour)})
}

func (o *OAuth) consent(w http.ResponseWriter, r *http.Request) {
	bad := func(text string) { writeJSON(w, http.StatusBadRequest, map[string]string{"message": text}) }
	var in struct {
		Query string `json:"query"`
		Scope string `json:"scope"` // empty: refused
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		bad("cannot read the answer")
		return
	}
	a, err := o.parse(r.Context(), in.Query)
	if err != nil {
		bad(err.Error())
		return
	}
	back := a.redirect.Query()
	back.Set("iss", o.URL)
	if a.state != "" {
		back.Set("state", a.state)
	}
	if in.Scope == "" {
		back.Set("error", "access_denied")
	} else {
		if !slices.Contains(a.scopes, in.Scope) {
			bad("the application did not ask for this")
			return
		}
		p := principalFrom(r.Context())
		app := &store.App{ClientID: a.client.ID, Name: a.client.Name, User: p.Name, Groups: p.Groups, Scopes: scopesUpTo(in.Scope), RedirectURI: a.raw, Challenge: a.challenge, Expires: time.Now().Add(o.Life)}
		if p.Name == BootstrapName {
			app.Bootstrap = o.Bootstrap.mark()
		}
		code, hash := randomToken("")
		if err := o.Store.CreateApp(r.Context(), store.Actor{Name: p.Name, Source: "api"}, app, hash, codeLife); err != nil {
			slog.Error("cannot store a login of an application", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"message": "internal error; the log of the server has the reason"})
			return
		}
		back.Set("code", code)
	}
	u := *a.redirect
	u.RawQuery = back.Encode()
	writeJSON(w, http.StatusOK, map[string]string{"redirect": u.String()})
}

func (o *OAuth) token(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "cannot read the request")
		return
	}
	f := r.PostForm
	if !o.isResource(f.Get("resource")) {
		oauthError(w, http.StatusBadRequest, "invalid_target", "this server gives access only to "+o.resource())
		return
	}
	at, ah := randomToken("kka_")
	rt, rh := randomToken("kkr_")
	var a *store.App
	var err error
	switch f.Get("grant_type") {
	case "authorization_code":
		a, err = o.Store.UseCode(ctx, hashToken(f.Get("code")), ah, rh, accessLife, func(a *store.App) error {
			sum := sha256.Sum256([]byte(f.Get("code_verifier")))
			if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(a.Challenge)) != 1 || f.Get("client_id") != a.ClientID || f.Has("redirect_uri") && f.Get("redirect_uri") != a.RedirectURI {
				return store.ErrNotFound
			}
			return nil
		})
	case "refresh_token":
		a, err = o.Store.UseRefresh(ctx, hashToken(f.Get("refresh_token")), ah, rh, accessLife, f.Get("client_id"))
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token")
		return
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		oauthError(w, http.StatusBadRequest, "invalid_grant", "the login has ended or does not belong to this application")
		return
	case err != nil:
		slog.Error("cannot store a token", "error", err)
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the database does not answer")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": at, "token_type": "Bearer", "refresh_token": rt,
		"expires_in": int(min(accessLife, time.Until(a.Expires)).Seconds()), "scope": strings.Join(a.Scopes, " ")})
}

func (o *OAuth) revoke(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || r.PostForm.Get("token") == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "the token is missing")
		return
	}
	if err := o.Store.RevokeToken(ctx, hashToken(r.PostForm.Get("token"))); err != nil {
		slog.Error("cannot end a login", "error", err)
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the database does not answer")
	}
}

// Authenticate finds the person and the rights behind the token of an application.
// The roles are those of now, so a grant that is taken away ends here at once too.
func (o *OAuth) Authenticate(ctx context.Context, token string) (*access.Principal, []string, error) {
	a, _, err := o.Store.AppByToken(ctx, hashToken(token))
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, errors.New("unknown token")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errNoGrants, err)
	}
	p := &access.Principal{Name: a.User, Groups: a.Groups, App: a.Name}
	switch {
	case a.User == BootstrapName:
		// With another token of the administrator, or none, old logins are worth nothing.
		if o.Bootstrap == nil || subtle.ConstantTimeCompare(a.Bootstrap, o.Bootstrap.mark()) != 1 {
			return nil, nil, errors.New("the bootstrap administrator has changed")
		}
		p.Grants = []access.Grant{{Role: access.Admin}}
	case o.Grants == nil:
		return nil, nil, errors.New("single sign-on is off")
	default:
		if p.Grants, err = o.Grants(ctx, a.User, a.Groups); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", errNoGrants, err)
		}
	}
	if err := o.Store.AppWasUsed(ctx, a.ID); err != nil {
		slog.Warn("cannot store when an application was used", "error", err)
	}
	return p.AtMost(scopeRole(a.Scopes)), a.Scopes, nil
}

// ClientDocuments reads what applications publish about themselves under the address
// that is their ID. The address comes from outside, so only public servers are asked.
type ClientDocuments struct {
	client *http.Client

	mu   sync.Mutex
	docs map[string]clientDoc
}

type clientDoc struct {
	c     *oauthClient
	until time.Time
}

// NewClientDocuments uses a TLS and dial configuration that tests can replace.
func NewClientDocuments() *ClientDocuments {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		// This runs after the name was resolved, so a name cannot point inside.
		a, err := netip.ParseAddrPort(address)
		if err != nil || a.Port() != 443 || !public(a.Addr()) {
			return errors.New("only public addresses on port 443 are allowed")
		}
		return nil
	}}
	return newClientDocuments(&http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConns: 1, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10})
}

func newClientDocuments(t http.RoundTripper) *ClientDocuments {
	return &ClientDocuments{docs: map[string]clientDoc{}, client: &http.Client{Transport: t, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

var special = func() (l []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16"} {
		l = append(l, netip.MustParsePrefix(s))
	}
	return l
}()

// public is false for every address that could belong to a private network, also if it
// is written as another kind of address.
func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !slices.ContainsFunc(special, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (d *ClientDocuments) get(ctx context.Context, id string) (*oauthClient, error) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path == "" || u.Path == "/" || u.User != nil || strings.Contains(id, "#") {
		return nil, errors.New("the client_id is not a valid address of a description")
	}
	d.mu.Lock()
	c, ok := d.docs[id]
	d.mu.Unlock()
	if ok && time.Now().Before(c.until) {
		return c.c, nil
	}
	n, err := d.fetch(ctx, id)
	if err != nil {
		slog.Warn("cannot read the description of an application", "client", id, "error", err)
		return nil, errors.New("this server cannot read the description of the application at " + clean(id))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.docs) >= clientDocs {
		clear(d.docs)
	}
	d.docs[id] = clientDoc{n, time.Now().Add(clientDocLife)}
	return n, nil
}

func (d *ClientDocuments) fetch(ctx context.Context, id string) (*oauthClient, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", "application/json")
	resp, err := d.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("answer " + resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxClientDoc+1))
	if err != nil {
		return nil, err
	}
	c := &oauthClient{}
	if len(b) > maxClientDoc {
		return nil, errors.New("it is too long")
	}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	if c.ID != id {
		return nil, errors.New("it is about another client_id")
	}
	return c, c.check()
}
