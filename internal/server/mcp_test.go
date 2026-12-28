package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"kubeknock/internal/access"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"
	webui "kubeknock/internal/ui"
)

// mcpWorld is a server with a person, "ann", in the group "ops", and an administrator.
type mcpWorld struct {
	*world
	t      *testing.T
	srv    *httptest.Server
	oauth  *OAuth
	client *http.Client
	admin  string // token
}

type sessions struct{ w *mcpWorld }

func (s sessions) Authenticate(ctx context.Context, token string) (*access.Principal, error) {
	name, ok := strings.CutPrefix(token, "session-of-")
	if !ok {
		return nil, errors.New("unknown")
	}
	g, err := s.w.st.GrantsFor(ctx, name, []string{"ops"})
	return &access.Principal{Name: name, Groups: []string{"ops"}, Grants: g}, err
}

func newMCPWorld(t *testing.T) *mcpWorld {
	w := &mcpWorld{world: newWorld(t), t: t, admin: strings.Repeat("s3cret", 6)}
	b, err := NewBootstrapAdmin(w.admin)
	if err != nil {
		t.Fatal(err)
	}
	var h http.Handler
	w.srv = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { h.ServeHTTP(rw, r) }))
	t.Cleanup(w.srv.Close)
	w.client = w.srv.Client()
	w.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	w.oauth = &OAuth{Store: w.st, URL: w.srv.URL, Life: 24 * time.Hour, Bootstrap: b, Grants: w.st.GrantsFor}
	a := &API{Store: w.st, MCPURL: w.srv.URL + "/mcp"}
	who := Authenticators{b, sessions{w}}
	if h, err = NewHandler(t.Context(), a, who, func(context.Context) error { return nil }, w.oauth.Routes(who), NewMCP(a, w.oauth).Routes, webui.Routes); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *mcpWorld) grant(kind, name string, r access.Role, cluster string) {
	w.t.Helper()
	if err := w.st.PutGrant(w.t.Context(), admin, &store.Grant{Kind: kind, Subject: name, Grant: access.Grant{Role: r, Cluster: cluster}}); err != nil {
		w.t.Fatal(err)
	}
}

// do sends a request. body is a form, or anything that becomes JSON.
func (w *mcpWorld) do(method, path string, body any, head ...string) (int, http.Header, map[string]any) {
	w.t.Helper()
	var rd io.Reader
	typ := "application/json"
	switch b := body.(type) {
	case nil:
	case url.Values:
		rd, typ = strings.NewReader(b.Encode()), "application/x-www-form-urlencoded"
	default:
		j, err := json.Marshal(b)
		if err != nil {
			w.t.Fatal(err)
		}
		rd = strings.NewReader(string(j))
	}
	r, err := http.NewRequest(method, w.srv.URL+path, rd)
	if err != nil {
		w.t.Fatal(err)
	}
	r.Header.Set("Content-Type", typ)
	r.Header.Set("Accept", "application/json, text/event-stream")
	for i := 0; i < len(head); i += 2 {
		r.Header.Set(head[i], head[i+1])
	}
	resp, err := w.client.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, resp.Header, out
}

const verifier = "a-verifier-that-is-long-enough-for-the-specification"

func challenge(v string) string {
	s := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

func (w *mcpWorld) register(redirects ...string) string {
	w.t.Helper()
	code, _, r := w.do("POST", "/oauth/register", map[string]any{"client_name": "Test app", "redirect_uris": redirects})
	id, _ := r["client_id"].(string)
	if code != 201 || id == "" {
		w.t.Fatal(code, r)
	}
	return id
}

func question(client, redirect string, change ...string) url.Values {
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "state": {"st&ate"}, "code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}, "scope": {"read decide write"}}
	for i := 0; i < len(change); i += 2 {
		q.Set(change[i], change[i+1])
	}
	return q
}

// agree answers the question as a person in the browser and returns the parameters
// that the application gets.
func (w *mcpWorld) agree(session string, q url.Values, scope string) url.Values {
	w.t.Helper()
	code, _, r := w.do("POST", "/oauth/consent", map[string]string{"query": q.Encode(), "scope": scope}, "Cookie", sessionCookie+"="+session, csrfHeader, "x")
	to, _ := r["redirect"].(string)
	u, err := url.Parse(to)
	if code != 200 || err != nil || !strings.HasPrefix(to, q.Get("redirect_uri")) {
		w.t.Fatal(code, r)
	}
	return u.Query()
}

func (w *mcpWorld) exchange(f url.Values) (int, map[string]any) {
	w.t.Helper()
	code, _, r := w.do("POST", "/oauth/token", f)
	return code, r
}

// connect returns the tokens of a new login.
func (w *mcpWorld) connect(session, scope string) (at, rt, client string) {
	w.t.Helper()
	const back = "http://127.0.0.1:4000/cb"
	client = w.register(back)
	code, r := w.exchange(url.Values{"grant_type": {"authorization_code"}, "code": {w.agree(session, question(client, back), scope).Get("code")}, "client_id": {client}, "redirect_uri": {back}, "code_verifier": {verifier}, "resource": {w.srv.URL + "/mcp"}})
	at, _ = r["access_token"].(string)
	rt, _ = r["refresh_token"].(string)
	if code != 200 || at == "" || rt == "" || r["token_type"] != "Bearer" {
		w.t.Fatal(code, r)
	}
	return at, rt, client
}

// call uses a tool without the library, to see what is sent.
func (w *mcpWorld) call(token, tool string, args any, head ...string) (int, http.Header, string) {
	w.t.Helper()
	code, h, r := w.do("POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}},
		append([]string{"Authorization", "Bearer " + token, "MCP-Protocol-Version", "2025-11-25"}, head...)...)
	b, _ := json.Marshal(r)
	return code, h, string(b)
}

func TestOAuth(t *testing.T) {
	w := newMCPWorld(t)
	w.grant("group", "ops", access.Admin, "")
	const back = "http://127.0.0.1:4000/cb"

	// What clients read first.
	code, h, _ := w.do("POST", "/mcp", map[string]any{})
	if want := `resource_metadata="` + w.srv.URL + `/.well-known/oauth-protected-resource/mcp"`; code != 401 || !strings.Contains(h.Get("WWW-Authenticate"), want) || !strings.Contains(h.Get("WWW-Authenticate"), `scope="read decide write"`) {
		t.Error(code, h)
	}
	if _, _, r := w.do("GET", "/.well-known/oauth-protected-resource/mcp", nil); r["resource"] != w.srv.URL+"/mcp" {
		t.Error(r)
	}
	if _, _, r := w.do("GET", "/.well-known/oauth-authorization-server", nil); r["issuer"] != w.srv.URL || r["authorization_response_iss_parameter_supported"] != true || r["client_id_metadata_document_supported"] != false {
		t.Error(r)
	}
	for _, p := range []string{"/oauth/x", "/.well-known/openid-configuration", "/oauth"} {
		if code, _, _ := w.do("GET", p, nil); code != 404 {
			t.Errorf("%s answered %d", p, code)
		}
	}

	// Who may get a code sent.
	for _, bad := range [][]string{nil, {"http://app.example/cb"}, {"javascript:alert(1)"}, {"myapp://cb"}, {"https://a.example/#x"}, {"https://u:p@a.example/"}, {"http://localhost.evil.example/"}, {"http://127.0.0.1.nip.io/"}, {back, "http://10.0.0.1/"}} {
		if code, _, r := w.do("POST", "/oauth/register", map[string]any{"client_name": "x", "redirect_uris": bad}); code != 400 {
			t.Errorf("registered %q: %v", bad, r)
		}
	}
	if code, _, _ := w.do("POST", "/oauth/register", map[string]any{"client_name": "x", "redirect_uris": []string{"https://a.example/" + strings.Repeat("a", 3000)}}); code != 400 {
		t.Error("registered a very long address")
	}
	web, local := w.register("https://a.example/cb"), w.register(back)
	for name, x := range map[string]struct {
		q  url.Values
		ok bool
	}{
		"good":                 {question(web, "https://a.example/cb"), true},
		"local":                {question(local, back), true},
		"local, other port":    {question(local, "http://127.0.0.1:5123/cb"), true},
		"local, other path":    {question(local, "http://127.0.0.1:4000/other"), false},
		"local, other name":    {question(local, "http://localhost:4000/cb"), false},
		"local with a user":    {question(local, "http://x@127.0.0.1:4000/cb"), false},
		"other site":           {question(web, "https://evil.example/cb"), false},
		"prefix":               {question(web, "https://a.example/cb/../evil"), false},
		"more parameters":      {question(web, "https://a.example/cb?x=1"), false},
		"other port":           {question(web, "https://a.example:444/cb"), false},
		"unknown client":       {question("nobody", "https://a.example/cb"), false},
		"document, but off":    {question("https://a.example/client.json", "https://a.example/cb"), false},
		"forged client":        {question("app."+base64.RawURLEncoding.EncodeToString([]byte(`{"client_name":"x","redirect_uris":["http://evil.example/"]}`)), "http://evil.example/"), false},
		"no PKCE":              {question(web, "https://a.example/cb", "code_challenge", ""), false},
		"plain PKCE":           {question(web, "https://a.example/cb", "code_challenge_method", "plain"), false},
		"implicit":             {question(web, "https://a.example/cb", "response_type", "token"), false},
		"for another server":   {question(web, "https://a.example/cb", "resource", "https://other.example/mcp"), false},
		"for this server":      {question(web, "https://a.example/cb", "resource", w.srv.URL+"/mcp/"), true},
		"for the API":          {question(web, "https://a.example/cb", "resource", w.srv.URL+"/api"), false},
		"twice the same field": {url.Values{"client_id": {web, web}}, false},
	} {
		code, _, r := w.do("GET", "/oauth/details?"+x.q.Encode(), nil, "Cookie", sessionCookie+"=session-of-ann")
		if (code == 200) != x.ok || code != 200 && code != 400 {
			t.Errorf("%s: %d %v", name, code, r)
		}
		if code, _, r := w.do("POST", "/oauth/consent", map[string]string{"query": x.q.Encode(), "scope": "read"}, "Cookie", sessionCookie+"=session-of-ann", csrfHeader, "x"); (code == 200) != x.ok {
			t.Errorf("%s, consent: %d %v", name, code, r)
		}
	}
	if _, _, r := w.do("GET", "/oauth/details?"+question(local, back).Encode(), nil, "Cookie", sessionCookie+"=session-of-ann"); r["local"] != true || r["name"] != "Test app" || r["redirect_host"] != "127.0.0.1:4000" {
		t.Error(r)
	}
	// Only the person in front of the browser can agree.
	in := map[string]string{"query": question(local, back).Encode(), "scope": "read"}
	if code, _, _ := w.do("POST", "/oauth/consent", in, "Cookie", sessionCookie+"=session-of-ann"); code != 403 {
		t.Error("another site could agree: ", code)
	}
	if code, _, _ := w.do("POST", "/oauth/consent", in, csrfHeader, "x"); code != 401 {
		t.Error("agreed without a login: ", code)
	}
	if code, _, _ := w.do("GET", "/oauth/details?"+in["query"], nil); code != 401 {
		t.Error(code)
	}
	q := question(local, back, "scope", "read unknown")
	if code, _, r := w.do("POST", "/oauth/consent", map[string]string{"query": q.Encode(), "scope": "write"}, "Cookie", sessionCookie+"=session-of-ann", csrfHeader, "x"); code != 400 {
		t.Error("more than the application asked for: ", r)
	}
	if v := w.agree("session-of-ann", q, ""); v.Get("error") != "access_denied" || v.Has("code") || v.Get("state") != "st&ate" || v.Get("iss") != w.srv.URL {
		t.Error(v)
	}

	// The code.
	fields := func(change ...string) url.Values {
		f := url.Values{"grant_type": {"authorization_code"}, "client_id": {local}, "redirect_uri": {back}, "code_verifier": {verifier}}
		for i := 0; i < len(change); i += 2 {
			f.Set(change[i], change[i+1])
		}
		return f
	}
	for name, change := range map[string][]string{"wrong verifier": {"code_verifier", "x"}, "no verifier": {"code_verifier", ""}, "other client": {"client_id", web}, "other redirect": {"redirect_uri", "http://127.0.0.1:1/cb"}} {
		v := w.agree("session-of-ann", question(local, back), "read")
		if v.Get("iss") != w.srv.URL || v.Get("state") != "st&ate" {
			t.Error(v)
		}
		f := fields(change...)
		f.Set("code", v.Get("code"))
		if code, r := w.exchange(f); code != 400 || r["error"] != "invalid_grant" {
			t.Errorf("%s: %d %v", name, code, r)
		}
		f = fields("code", v.Get("code"))
		if code, r := w.exchange(f); code != 400 {
			t.Errorf("%s: the code still worked: %v", name, r)
		}
	}
	f := fields("code", w.agree("session-of-ann", question(local, back), "decide").Get("code"))
	f.Set("resource", "https://other.example")
	if code, r := w.exchange(f); code != 400 || r["error"] != "invalid_target" {
		t.Error(code, r)
	}
	f.Del("resource")
	_, r := w.exchange(f)
	at, _ := r["access_token"].(string)
	if r["scope"] != "read decide" || r["expires_in"].(float64) < 3500 {
		t.Error(r)
	}
	if code, _, _ := w.call(at, "list_clusters", nil); code != 200 {
		t.Error(code)
	}
	if code, _ := w.exchange(f); code != 400 {
		t.Error("a code worked twice")
	}
	if code, _, _ := w.call(at, "list_clusters", nil); code != 401 {
		t.Error("the tokens of a code that was used twice still work: ", code)
	}

	// Refreshing and ending.
	at, rt, client := w.connect("session-of-ann", "read")
	if code, _ := w.exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {web}}); code != 400 {
		t.Error("another client refreshed")
	}
	code, r = w.exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {client}, "scope": {"write"}})
	if code != 200 || r["scope"] != "read" {
		t.Error(code, r)
	}
	if code, _, _ := w.call(at, "list_clusters", nil); code != 401 {
		t.Error("the replaced token still works")
	}
	at, _ = r["access_token"].(string)
	if code, _, _ := w.do("POST", "/oauth/revoke", url.Values{"token": {r["refresh_token"].(string)}}); code != 200 {
		t.Error(code)
	}
	if code, _, _ := w.call(at, "list_clusters", nil); code != 401 {
		t.Error("the token works after its end")
	}
	if code, r := w.exchange(url.Values{"grant_type": {"password"}}); r["error"] != "unsupported_grant_type" {
		t.Error(code, r)
	}
}

func TestMCP(t *testing.T) {
	w := newMCPWorld(t)
	w.grant("group", "ops", access.Admin, "")
	ctx := t.Context()
	at := time.Now()
	attempt := func(name string) store.Attempt {
		return store.Attempt{Subject: rules.Subject{Cluster: "c1", Namespace: "shop", Workload: rules.Workload{Kind: "Deployment", Name: name}}, Direction: 1, Protocol: 1, Port: 443, Peer: &apiv1.PeerInfo{Address: "192.0.2.1"}, Count: 1, First: at, Last: at}
	}
	if err := w.st.AddAttempts(ctx, "c1", []store.Attempt{attempt("web"), attempt("api")}); err != nil {
		t.Fatal(err)
	}

	// With the client library, from nothing to an answer.
	scope := "decide"
	hand, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{Client: w.client, RedirectURL: "http://localhost:3000/cb",
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{Metadata: &oauthex.ClientRegistrationMetadata{ClientName: "SDK", RedirectURIs: []string{"http://localhost:3000/cb"}}},
		AuthorizationCodeFetcher: func(_ context.Context, a *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			u, err := url.Parse(a.URL)
			if err != nil || !strings.HasPrefix(a.URL, w.srv.URL+"/oauth/authorize?") {
				t.Error(a.URL, err)
			}
			v := w.agree("session-of-ann", u.Query(), scope)
			return &auth.AuthorizationResult{Code: v.Get("code"), State: v.Get("state"), Iss: v.Get("iss")}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, &mcp.StreamableClientTransport{Endpoint: w.srv.URL + "/mcp", HTTPClient: w.client, OAuthHandler: hand}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	l, err := s.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range l.Tools {
		names = append(names, x.Name)
		if x.Description == "" || x.Annotations == nil || x.Annotations.ReadOnlyHint != !slices.Contains([]string{"decide_request", "dismiss_request"}, x.Name) {
			t.Errorf("%s: %+v", x.Name, x.Annotations)
		}
	}
	if len(names) != 10 || slices.Contains(names, "apply_rules") || slices.Contains(names, "delete_rule") {
		t.Errorf("tools with the scope %q: %v", scope, names)
	}
	use := func(name string, args any) (string, bool) {
		t.Helper()
		r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return r.Content[0].(*mcp.TextContent).Text, r.IsError
	}
	for _, x := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"list_clusters", nil, `["c1","c2"]`}, {"get_overview", map[string]any{"hours": 1}, "pending_requests"}, {"list_workloads", map[string]any{"cluster": "c1"}, "{"},
		{"list_requests", nil, `"web"`}, {"list_connections", map[string]any{"verdict": "denied", "direction": "egress"}, "{"}, {"list_rules", nil, "{"}, {"export_rules", nil, ""}, {"suggest_rules", map[string]any{"cluster": "c1", "namespace": "shop"}, "yaml"},
	} {
		if s, bad := use(x.name, x.args); bad || !strings.Contains(s, x.want) || strings.Contains(s, `"kty"`) {
			t.Errorf("%s: %v %s", x.name, bad, s)
		}
	}
	for name, args := range map[string]map[string]any{"list_requests": {"state": "x"}, "decide_request": {"id": "x", "action": "allow", "comment": ""}, "dismiss_request": {"id": "7e7e7e7e-0000-0000-0000-000000000000"}, "list_connections": {"typo": 1}} {
		if s, bad := use(name, args); !bad {
			t.Errorf("%s %v: %s", name, args, s)
		}
	}
	req, _, err := w.st.Requests(ctx, []access.Grant{{Role: access.Admin}}, "c1", 1, 10)
	if err != nil || len(req) != 2 {
		t.Fatal(req, err)
	}
	if s, bad := use("decide_request", map[string]any{"id": req[0].Id, "action": "allow", "minutes": 5, "comment": "asked"}); bad || !strings.Contains(s, "REQUEST_STATE_ALLOWED") {
		t.Error(s)
	}
	rs, err := w.st.Rules(ctx, "c1")
	if err != nil || len(rs) != 1 || time.Until(rs[0].ExpiresAt.AsTime()) > 5*time.Minute {
		t.Error(rs, err)
	}
	log, err := w.st.Audit(ctx, 0, 20)
	if err != nil || !slices.ContainsFunc(log, func(e store.AuditEntry) bool { return e.Actor == "ann" && strings.Contains(string(e.Detail), `"SDK"`) }) {
		t.Errorf("the audit log does not name the application: %v", err)
	}

	// Scopes. The administrator ann cannot give more than the role of an editor.
	read, _, _ := w.connect("session-of-ann", "read")
	write, _, _ := w.connect("session-of-ann", "write")
	_, yaml, _ := strings.Cut(ruleExample, "namespace:\n")
	yaml = strings.NewReplacer("prod-eu-1", "c1", "billing-to-stripe", "from-mcp").Replace(yaml)
	code, h, _ := w.call(read, "apply_rules", map[string]any{"yaml": yaml, "comment": "x"})
	if code != 403 || !strings.Contains(h.Get("WWW-Authenticate"), `error="insufficient_scope"`) || !strings.Contains(h.Get("WWW-Authenticate"), `scope="read decide write"`) {
		t.Error(code, h)
	}
	if code, _, _ := w.call(read, "decide_request", map[string]any{"id": req[1].Id, "action": "allow", "comment": "x"}); code != 403 {
		t.Error(code)
	}
	// Even if the first check is passed by, nothing happens.
	if _, _, r := w.do("POST", "/mcp", []any{map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "decide_request", "arguments": map[string]any{"id": req[1].Id, "action": "allow", "comment": "x"}}}},
		"Authorization", "Bearer "+read, "MCP-Protocol-Version", "2025-03-26"); r["result"] != nil {
		t.Error(r)
	}
	if code, _, s := w.call(write, "apply_rules", map[string]any{"yaml": yaml, "comment": "x", "check_only": true}); code != 200 || !strings.Contains(s, "from-mcp") {
		t.Error(code, s)
	}
	if rs, _ := w.st.Rules(ctx, "c1"); len(rs) != 1 {
		t.Error("check_only changed something")
	}
	if code, _, s := w.call(write, "apply_rules", map[string]any{"yaml": yaml, "comment": "x"}); code != 200 || !strings.Contains(s, "from-mcp") || strings.Contains(s, `"isError":true`) {
		t.Error(code, s)
	}
	rs, err = w.st.Rules(ctx, "c1")
	i := slices.IndexFunc(rs, func(r *apiv1.Rule) bool { return r.Name == "from-mcp" })
	if err != nil || i < 0 || rs[i].Source != "mcp" || rs[i].Author != "ann" {
		t.Fatal(rs, err)
	}
	const mode = "apiVersion: kubeknock.io/v1alpha1\nkind: ModeSetting\nmetadata: {name: x}\nspec: {scope: {cluster: c1}, mode: permissive}\n"
	if err := w.st.SetMode(ctx, admin, &apiv1.ModeSetting{Cluster: "c1", Mode: apiv1.Mode_MODE_RESTRICTIVE}); err != nil {
		t.Fatal(err)
	}
	if _, _, s := w.call(write, "apply_rules", map[string]any{"yaml": mode, "comment": "x"}); !strings.Contains(s, `"isError":true`) {
		t.Error("an application changed the mode: ", s)
	}
	if ms, err := w.st.Modes(ctx, "c1"); err != nil || len(ms) != 1 || ms[0].Mode != apiv1.Mode_MODE_RESTRICTIVE {
		t.Error(ms, err)
	}
	if _, _, s := w.call(write, "delete_rule", map[string]any{"id": rs[i].Id, "revision": 1, "comment": "x"}); strings.Contains(s, `"isError":true`) {
		t.Error(s)
	}

	// Tokens are good for one thing only.
	if code, _, _ := w.do("GET", "/api/v1/rules", nil, "Authorization", "Bearer "+write); code != 401 {
		t.Error("the API accepts the token of an application: ", code)
	}
	if code, _, _ := w.do("GET", "/oauth/details?"+question(w.register("https://a.example/"), "https://a.example/").Encode(), nil, "Cookie", sessionCookie+"="+write); code != 401 {
		t.Error("an application can agree for the person: ", code)
	}
	for name, token := range map[string]string{"the administrator": w.admin, "a session": "session-of-ann", "nobody": "x", "empty": ""} {
		if code, _, _ := w.call(token, "list_clusters", nil); code != 401 {
			t.Errorf("MCP accepts the token of %s: %d", name, code)
		}
	}
	if code, _, _ := w.do("POST", "/mcp?access_token="+read, map[string]any{}, "Cookie", sessionCookie+"=session-of-ann"); code != 401 {
		t.Error("MCP accepts something else than the header: ", code)
	}
	for o, want := range map[string]int{"https://evil.example": 403, "null": 403, w.srv.URL: 200} {
		if code, _, _ := w.call(read, "list_clusters", nil, "Origin", o); code != want {
			t.Errorf("origin %s: %d", o, code)
		}
	}

	// The rights are those of now.
	w.grant("group", "ops", access.Viewer, "c2")
	if err := w.st.PutGrant(ctx, admin, &store.Grant{Kind: "group", Subject: "ops"}); err != nil {
		t.Fatal(err)
	}
	if _, _, s := w.call(write, "list_clusters", nil); strings.Contains(s, "c1") || !strings.Contains(s, "c2") {
		t.Error("still sees all clusters: ", s)
	}
	if _, _, s := w.call(write, "delete_rule", map[string]any{"id": rs[0].Id, "revision": 1, "comment": "x"}); strings.Contains(s, `"result":{"content":[{"type":"text","text":"{}"`) {
		t.Error("a viewer deleted a rule: ", s)
	}

	// Logins as the administrator end with the token that they were made with.
	root, _, _ := w.connect(w.admin, "write")
	if code, _, s := w.call(root, "list_clusters", nil); code != 200 || !strings.Contains(s, "c1") {
		t.Error(code, s)
	}
	apps := func(session string) []any {
		t.Helper()
		code, _, r := w.do("GET", "/api/v1/apps", nil, "Cookie", sessionCookie+"="+session)
		if code != 200 || r["mcpUrl"] != w.srv.URL+"/mcp" {
			t.Error(code, r)
		}
		l, _ := r["apps"].([]any)
		return l
	}
	mine, all := apps("session-of-ann"), apps(w.admin)
	if len(mine) != 3 || len(all) != 4 {
		t.Errorf("%d and %d applications", len(mine), len(all))
	}
	id := all[0].(map[string]any)["id"].(string)
	if code, _, _ := w.do("DELETE", "/api/v1/apps/"+id, nil, "Cookie", sessionCookie+"=session-of-ann", csrfHeader, "x"); code != 404 {
		t.Error("ended the login of somebody else: ", code)
	}
	id = mine[0].(map[string]any)["id"].(string) // the latest: "write"
	if code, _, _ := w.do("DELETE", "/api/v1/apps/"+id, nil, "Cookie", sessionCookie+"=session-of-ann", csrfHeader, "x"); code != 200 {
		t.Error(code)
	}
	if code, _, _ := w.call(write, "list_clusters", nil); code != 401 {
		t.Error("the application still works: ", code)
	}
	if w.oauth.Bootstrap, err = NewBootstrapAdmin(strings.Repeat("other!", 6)); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := w.call(root, "list_clusters", nil); code != 401 {
		t.Error("works with the old administrator: ", code)
	}
	w.oauth.Bootstrap = nil
	if code, _, _ := w.call(root, "list_clusters", nil); code != 401 {
		t.Error("works without an administrator: ", code)
	}
	w.oauth.Grants = nil
	if code, _, _ := w.call(read, "list_clusters", nil); code != 401 {
		t.Error("works without single sign-on: ", code)
	}
}

func TestClientDocuments(t *testing.T) {
	for s, want := range map[string]bool{"1.1.1.1": true, "2606:4700::1111": true, "10.1.2.3": false, "172.20.0.1": false, "192.168.1.1": false, "127.0.0.1": false, "169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false,
		"224.0.0.1": false, "255.255.255.255": false, "::1": false, "::": false, "fe80::1": false, "fc00::1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false, "2002:a00:1::": false} {
		if got := public(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
	asked := 0
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		id := srv.URL + r.URL.Path
		switch r.URL.Path {
		case "/other":
			id = srv.URL + "/good"
		case "/redirect":
			http.Redirect(w, r, "/good", http.StatusFound)
			return
		case "/long":
			_, _ = io.WriteString(w, strings.Repeat(" ", maxClientDoc))
		case "/missing":
			w.WriteHeader(404)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": id, "client_name": "Doc\u202e", "redirect_uris": []string{"https://a.example/cb"}})
	}))
	defer srv.Close()

	real := NewClientDocuments()
	real.client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	if _, err := real.get(t.Context(), srv.URL+"/good"); err == nil || asked != 0 {
		t.Error("asked a private address")
	}
	d := newClientDocuments(srv.Client().Transport)
	for path, ok := range map[string]bool{"/good": true, "/other": false, "/redirect": false, "/long": false, "/missing": false, "": false, "/": false, "/good#x": false} {
		c, err := d.get(t.Context(), srv.URL+path)
		if (err == nil) != ok || ok && (c.Name != "Doc" || !c.allows("https://a.example/cb")) {
			t.Errorf("%q: %v %v", path, c, err)
		}
	}
	n := asked
	if _, err := d.get(t.Context(), srv.URL+"/good"); err != nil || asked != n {
		t.Error("asked again: ", err)
	}
}
