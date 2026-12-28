package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"google.golang.org/protobuf/types/known/durationpb"
	"io"
	"kubeknock/internal/access"
	"kubeknock/internal/convert"
	"kubeknock/internal/hold"
	"kubeknock/internal/rules"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
	"kubeknock/internal/inventory"
	"kubeknock/internal/link"
	"kubeknock/internal/store"
	"kubeknock/internal/store/pgtest"
)

var admin = store.Actor{Name: "admin", Source: "api"}

type world struct {
	dsn  string // of the database
	t    *testing.T
	st   *store.Store
	key  *ecdsa.PrivateKey
	addr string
	ca   string // file
	stop func()
	run  func(addr string) // starts the server
}

func newWorld(t *testing.T) *world {
	dsn := pgtest.Start(t)
	st, err := store.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	w := &world{t: t, dsn: dsn, st: st, ca: filepath.Join(t.TempDir(), "ca.crt")}
	if w.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: w.key.Public(), KeyID: "k"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"c1", "c2"} { // c2 has the same keys but another issuer
		if err := st.PutCluster(t.Context(), admin, &store.Cluster{Name: c, Issuer: "https://" + c, JWKS: jwks, AgentNamespace: "kk", AgentAccount: "agent", ControllerAccount: "controller"}); err != nil {
			t.Fatal(err)
		}
	}
	root, rkey, err := identity.NewRoot("r", 24*365*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := identity.NewCA("kk.test", root, rkey, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.ca, ca.Bundle(), 0o600); err != nil {
		t.Fatal(err)
	}
	w.run = func(addr string) {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		w.addr = l.Addr().String()
		ctx, cancel := context.WithCancel(context.Background())
		acc := NewAccess(st, "kk.test")
		if err := acc.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		state := NewState(st, acc)
		done := make(chan struct{})
		go func() { defer close(done); state.Run(ctx) }()
		cert, err := ca.ServerCertificate([]string{"127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*cert}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: ca.Roots()})))
		agentv1.RegisterEnrollmentServiceServer(g, &Enrollment{Access: acc, CA: ca, Now: time.Now})
		agentv1.RegisterAgentServiceServer(g, &Agents{Access: acc, State: state, Store: st, Now: time.Now})
		agentv1.RegisterInventoryServiceServer(g, &Inventory{Access: acc, Store: st, Now: time.Now})
		go func() { _ = g.Serve(l) }()
		w.stop = sync.OnceFunc(func() { g.Stop(); cancel(); <-done })
	}
	w.run("127.0.0.1:0")
	t.Cleanup(func() { w.stop() })
	return w
}

func (w *world) creds(cluster, account, node string, role agentv1.Role) *link.Credentials {
	w.t.Helper()
	return w.podCreds(cluster, "kk", account, node, "u", role)
}

func (w *world) podCreds(cluster, ns, account, node, uid string, role agentv1.Role) *link.Credentials {
	w.t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: w.key}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
	if err != nil {
		w.t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(map[string]any{"iss": "https://" + cluster, "aud": []string{Audience}, "exp": time.Now().Add(time.Hour).Unix(),
		"kubernetes.io": map[string]any{"namespace": ns, "serviceaccount": map[string]string{"name": account}, "pod": map[string]string{"name": "p", "uid": uid}, "node": map[string]string{"name": node}}}).Serialize()
	if err != nil {
		w.t.Fatal(err)
	}
	f := filepath.Join(w.t.TempDir(), "token")
	if err := os.WriteFile(f, []byte(raw+"\n"), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return link.NewCredentials(link.Config{Address: w.addr, CAFile: w.ca, TokenFile: f, Cluster: cluster, Role: role, Now: time.Now})
}

type agent struct {
	*link.Syncer
	snaps chan *link.Snapshot
	conn  chan bool
}

func (w *world) agent(node, cache string) *agent {
	a := &agent{snaps: make(chan *link.Snapshot, 100), conn: make(chan bool, 100)}
	a.Syncer = &link.Syncer{Creds: w.creds("c1", "agent", node, agentv1.Role_ROLE_NODE_AGENT), Interval: 100 * time.Millisecond, CacheFile: cache,
		Status: func() *agentv1.AgentStatus { return &agentv1.AgentStatus{Version: "test"} }, Apply: func(s *link.Snapshot) { a.snaps <- s }, Connected: func(b bool) { a.conn <- b }}
	return a
}

func (a *agent) start(t *testing.T) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.Run(ctx) }()
	stop = sync.OnceFunc(func() { cancel(); <-done })
	t.Cleanup(stop)
	return stop
}

// until waits for a snapshot with exactly these rules.
func (a *agent) until(t *testing.T, names ...string) *link.Snapshot {
	t.Helper()
	var last *link.Snapshot
	for end := time.After(5 * time.Second); ; {
		select {
		case last = <-a.snaps:
			got := map[string]bool{}
			for _, r := range last.Policy.Rules {
				got[r.Name] = true
			}
			ok := len(got) == len(names)
			for _, n := range names {
				ok = ok && got[n]
			}
			if ok {
				return last
			}
		case <-end:
			t.Fatalf("never got the rules %v; last: %+v", names, last)
		}
	}
}

func (w *world) rule(name, cluster, ns string) *apiv1.Rule {
	w.t.Helper()
	r, err := w.st.CreateRule(w.t.Context(), admin, &apiv1.Rule{Name: name, Scope: &apiv1.Scope{Cluster: cluster, Namespace: ns}, Direction: 1, Action: 1, Peer: &apiv1.Peer{Kind: &apiv1.Peer_Any{Any: true}}})
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) pods(l ...*agentv1.Pod) {
	w.t.Helper()
	if err := w.st.ApplyInventory(w.t.Context(), "c1", &store.Inventory{Pods: l}); err != nil {
		w.t.Fatal(err)
	}
}

func TestAgentsGetOnlyTheirRules(t *testing.T) {
	w := newWorld(t)
	w.pods(&agentv1.Pod{Uid: "1", Namespace: "shop", Node: "n1"}, &agentv1.Pod{Uid: "2", Namespace: "bank", Node: "n2"})
	shop := w.rule("shop", "c1", "shop")
	w.rule("bank", "c1", "bank")
	w.rule("other-cluster", "c2", "shop")
	a, b := w.agent("n1", ""), w.agent("n2", "")
	a.start(t)
	b.start(t)
	if s := a.until(t, "shop"); !s.Pods["1"] || len(s.Pods) != 1 {
		t.Errorf("pods %v", s.Pods)
	}
	b.until(t, "bank")

	// Changes are pushed, and do not wait for the next poll.
	a.Interval, b.Interval = time.Hour, time.Hour
	all := w.rule("all", "", "")
	a.until(t, "shop", "all")
	b.until(t, "bank", "all")
	shop.Action = apiv1.Action_ACTION_DENY
	if _, err := w.st.UpdateRule(t.Context(), admin, shop); err != nil {
		t.Fatal(err)
	}
	for s := a.until(t, "shop", "all"); ; s = a.until(t, "shop", "all") {
		denied := false
		for _, r := range s.Policy.Rules {
			denied = denied || r.Name == "shop" && r.Action == "deny"
		}
		if denied {
			break
		}
	}
	if err := w.st.DeleteRule(t.Context(), admin, all.Id, 1); err != nil {
		t.Fatal(err)
	}
	a.until(t, "shop")
	if err := w.st.SetMode(t.Context(), admin, &apiv1.ModeSetting{Cluster: "c1", Mode: apiv1.Mode_MODE_RESTRICTIVE}); err != nil {
		t.Fatal(err)
	}
	if s := a.until(t, "shop"); len(s.Policy.Modes) != 1 {
		t.Errorf("modes %+v", s.Policy.Modes)
	}
	// A pod moves to the node, and its rules follow.
	w.pods(&agentv1.Pod{Uid: "3", Namespace: "bank", Node: "n1"})
	a.until(t, "shop", "bank")
}

func TestServerOutage(t *testing.T) {
	w := newWorld(t)
	w.pods(&agentv1.Pod{Uid: "1", Namespace: "shop", Node: "n1"})
	w.rule("one", "c1", "shop")
	cache := filepath.Join(t.TempDir(), "state", "rules")
	a := w.agent("n1", cache)
	stop := a.start(t)
	a.until(t, "one")
	addr := w.addr
	w.stop()
	for up := range a.conn {
		if !up {
			break
		}
	}
	w.rule("two", "c1", "shop")
	w.run(addr)
	a.until(t, "one", "two") // by itself, after the server is back
	stop()
	w.stop()

	// A new agent process starts while the server is down.
	if st, err := os.Stat(cache); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	b := w.agent("n1", cache)
	if ok, err := b.LoadCache(); !ok || err != nil {
		t.Fatal(ok, err)
	}
	b.until(t, "one", "two")
	if ok, err := w.agent("n1", cache+"-none").LoadCache(); ok || err != nil {
		t.Error(ok, err)
	}
	if err := os.WriteFile(cache, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := w.agent("n1", cache).LoadCache(); ok || err == nil {
		t.Error("a damaged cache was used")
	}
}

func TestReporter(t *testing.T) {
	w := newWorld(t)
	inv := inventory.New()
	const n = 1200 // more than two parts
	for i := range n {
		inv.SetPod(&inventory.Pod{UID: fmt.Sprint(i), Namespace: "a", Name: fmt.Sprint(i), Node: fmt.Sprint("n", i%3)})
	}
	inv.SetService(&inventory.Service{Namespace: "a", Name: "s", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}})
	w.pods(&agentv1.Pod{Uid: "old", Node: "n1"}) // from a time before the controller restarted
	r := &link.Reporter{Creds: w.creds("c1", "controller", "n1", agentv1.Role_ROLE_CONTROLLER), Inv: inv}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go r.Run(ctx)
	wait := func(what string, want int) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			l, err := w.st.Pods(ctx, "c1", "")
			if err != nil {
				t.Fatal(err)
			}
			old := slices.ContainsFunc(l, func(p *agentv1.Pod) bool { return p.Uid == "old" })
			if len(l) == want && !old {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%s: %d pods, want %d, old pod still there: %v", what, len(l), want, old)
			}
		}
	}
	wait("snapshot", n)
	inv.DeletePod("5")
	inv.DeletePod("6")
	inv.SetPod(&inventory.Pod{UID: "new", Node: "n1"})
	wait("changes", n-1)
	addr := w.addr
	w.stop()
	inv.DeletePod("7") // while the server is down
	w.run(addr)
	wait("after an outage", n-2)
}

func TestWhoMayConnect(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	// sync tries to read rules, report tries to write the inventory.
	sync := func(c *grpc.ClientConn) error {
		s, err := agentv1.NewAgentServiceClient(c).Sync(ctx)
		if err != nil {
			return err
		}
		_ = s.Send(&agentv1.SyncRequest{Message: &agentv1.SyncRequest_Poll{Poll: &agentv1.Poll{}}})
		_, err = s.Recv()
		return err
	}
	report := func(c *grpc.ClientConn, m ...*agentv1.ReportRequest) error {
		s, err := agentv1.NewInventoryServiceClient(c).Report(ctx)
		if err != nil {
			return err
		}
		for _, x := range m {
			_ = s.Send(x)
		}
		_, err = s.Recv()
		return err
	}
	connect := func(c *link.Credentials) *grpc.ClientConn {
		t.Helper()
		conn, _, err := c.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	agentCreds := w.creds("c1", "agent", "n1", agentv1.Role_ROLE_NODE_AGENT)
	ag, ctl := connect(agentCreds), connect(w.creds("c1", "controller", "n1", agentv1.Role_ROLE_CONTROLLER))
	snap := &agentv1.ReportRequest{Sequence: 1, Snapshot: true, SnapshotEnd: true, Pods: []*agentv1.Pod{{Uid: "1", Node: "n1"}}}
	if err := sync(ag); err != nil {
		t.Error("agent: ", err)
	}
	if err := report(ctl, snap); err != nil {
		t.Error("controller: ", err)
	}
	for name, err := range map[string]error{"agent as controller": report(ag, snap), "controller as agent": sync(ctl)} {
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := report(ctl, &agentv1.ReportRequest{Pods: snap.Pods}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("a change without a snapshot: %v", err)
	}
	for name, c := range map[string]*link.Credentials{
		"wrong account":        w.creds("c1", "app", "n1", agentv1.Role_ROLE_NODE_AGENT),
		"unregistered cluster": w.creds("c3", "agent", "n1", agentv1.Role_ROLE_NODE_AGENT),
		"no role":              w.creds("c1", "agent", "n1", agentv1.Role_ROLE_UNSPECIFIED),
	} {
		if _, _, err := c.Connect(ctx); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without a certificate only enrolment is possible.
	pem, _ := os.ReadFile(w.ca)
	roots, err := identity.ParseCerts(pem)
	if err != nil {
		t.Fatal(err)
	}
	pool := roots[0]
	cp := tls.Config{MinVersion: tls.VersionTLS13, RootCAs: certPool(pool)}
	bare, err := grpc.NewClient(w.addr, grpc.WithTransportCredentials(credentials.NewTLS(&cp)))
	if err != nil {
		t.Fatal(err)
	}
	defer bare.Close()
	if err := sync(bare); status.Code(err) != codes.Unauthenticated {
		t.Errorf("without a certificate: %v", err)
	}

	// A revoked certificate stops working, also on a stream that is already open.
	a := w.agent("n1", "")
	a.start(t)
	a.until(t)
	id := identity.ID{TrustDomain: "kk.test", Cluster: "c1", Kind: identity.NodeAgent, Node: "n1"}
	if err := w.st.Revoke(ctx, admin, id); err != nil {
		t.Fatal(err)
	}
	for end := time.After(5 * time.Second); ; {
		select {
		case up := <-a.conn:
			if up {
				continue
			}
		case <-end:
			t.Fatal("the open stream survived the revocation")
		}
		break
	}
	if err := sync(ag); status.Code(err) != codes.Unauthenticated {
		t.Errorf("revoked: %v", err)
	}
	time.Sleep(time.Second) // certificates have a resolution of one second
	agentCreds.Forget()     // the real agent enrols again with its token
	if err := sync(connect(agentCreds)); err != nil {
		t.Errorf("after enrolling again: %v", err)
	}
	if err := w.st.DeleteCluster(ctx, admin, "c1"); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); status.Code(sync(connect(w.creds("c2", "agent", "n1", agentv1.Role_ROLE_NODE_AGENT)))) != codes.OK || status.Code(report(ctl, snap)) != codes.Unauthenticated; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a deleted cluster can still connect, or another one cannot")
		}
	}
}

func certPool(c *x509.Certificate) *x509.CertPool { p := x509.NewCertPool(); p.AddCert(c); return p }

func TestRemoveCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	write := func(name string) {
		if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, name), nil, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	write("rules")
	write(".rules-1")
	write("other")
	if err := link.RemoveCache(filepath.Join(dir, "rules")); err != nil {
		t.Fatal(err)
	}
	if e, _ := os.ReadDir(dir); len(e) != 1 || e[0].Name() != "other" {
		t.Fatal("left in the directory:", e)
	}
	os.Remove(filepath.Join(dir, "other"))
	for range 2 { // also when there is nothing to remove
		if err := link.RemoveCache(filepath.Join(dir, "rules")); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("the empty directory is still there")
		}
	}
}

// TestApprovals goes the whole way: an agent reports, an approver decides, and the
// agent gets the rule.
func TestApprovals(t *testing.T) {
	w := newWorld(t)
	w.pods(&agentv1.Pod{Uid: "mine", Namespace: "shop", Name: "web-1", Node: "n1", Workload: &apiv1.Workload{Kind: "Deployment", Name: "web"}},
		&agentv1.Pod{Uid: "other", Namespace: "shop", Name: "db-0", Node: "n2", Workload: &apiv1.Workload{Kind: "StatefulSet", Name: "db"}})
	a := w.agent("n1", "")
	a.Attempts = hold.NewAttempts(hold.MaxPending)
	conn := func(ip string) *rules.Conn {
		return &rules.Conn{Direction: rules.Egress, Protocol: rules.TCP, Port: 443, Peer: rules.Peer{Addr: netip.MustParseAddr(ip), Hostnames: []string{"api.example.com"}}}
	}
	a.Attempts.Add("mine", conn("192.0.2.1"), nil, time.Now())  // before there is a connection
	a.Attempts.Add("other", conn("192.0.2.2"), nil, time.Now()) // a pod of another node
	defer a.start(t)()
	a.until(t)
	api := &API{Store: w.st}
	ctx := context.WithValue(t.Context(), principalKey{}, &access.Principal{Name: "ann", Grants: []access.Grant{{Role: access.Admin}}})
	pending := func(n int, attempts uint64) []*apiv1.ApprovalRequest {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			l, err := api.ListRequests(ctx, &apiv1.ListRequestsRequest{Cluster: "c1"})
			if err != nil {
				t.Fatal(err)
			}
			if len(l.Requests) == n && (n == 0 || l.Requests[0].Attempts == attempts) {
				return l.Requests
			}
			if time.Now().After(end) {
				t.Fatalf("want %d requests with %d attempts, got %v", n, attempts, l.Requests)
			}
		}
	}
	r := pending(1, 1)[0]
	if r.Workload.Name != "web" || r.GetPeer().GetHostname() != "api.example.com" || r.WorkloadGone {
		t.Fatalf("%v", r)
	}
	a.Attempts.Add("mine", conn("192.0.2.77"), nil, time.Now()) // the host has more addresses
	pending(1, 2)

	for _, bad := range []*apiv1.DecideRequestRequest{{Id: r.Id}, {Id: r.Id, Action: apiv1.Action_ACTION_ALLOW, Always: true, Period: durationpb.New(time.Hour)}, {Id: r.Id, Action: apiv1.Action_ACTION_ALLOW, Period: durationpb.New(-time.Hour)}, {Id: "nope", Action: apiv1.Action_ACTION_ALLOW}} {
		if _, err := api.DecideRequest(ctx, bad); err == nil {
			t.Errorf("accepted: %v", bad)
		}
	}
	d, err := api.DecideRequest(ctx, &apiv1.DecideRequestRequest{Id: r.Id, Action: apiv1.Action_ACTION_ALLOW, Comment: "fine"})
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(d.Rules[0].ExpiresAt.AsTime()); left < 59*time.Minute || left > time.Hour {
		t.Errorf("the default period is %s", left)
	}
	decided := time.Now()
	a.until(t, d.Rules[0].Name)
	t.Logf("the agent had the rule %s after the decision", time.Since(decided).Round(time.Millisecond))
	pending(0, 0)
	if d.Request.State != apiv1.RequestState_REQUEST_STATE_ALLOWED || d.Request.DecidedBy != "ann" {
		t.Errorf("%v", d.Request)
	}

	// The server is away: nothing is lost.
	w.stop()
	a.Attempts.Add("mine", &rules.Conn{Direction: rules.Ingress, Protocol: rules.UDP, Port: 53, Peer: rules.Peer{Addr: netip.MustParseAddr("192.0.2.5")}}, nil, time.Now())
	time.Sleep(300 * time.Millisecond)
	w.run(w.addr)
	if r := pending(1, 1)[0]; r.Direction != apiv1.Direction_DIRECTION_INGRESS {
		t.Errorf("%v", r)
	}
	// The pod of the other node still belongs to nobody we know, so it is kept.
	if left := a.Attempts.Take(10); len(left) > 1 {
		t.Errorf("%v", left)
	}
}

// TestStatistics goes from the agent's counts to the screens' questions.
func TestStatistics(t *testing.T) {
	w := newWorld(t)
	mine := &agentv1.Pod{Uid: "mine", Namespace: "shop", Name: "web-1", Node: "n1", Workload: &apiv1.Workload{Kind: "Deployment", Name: "web"}}
	job := &agentv1.Pod{Uid: "job", Namespace: "shop", Name: "job-1", Node: "n1", Workload: &apiv1.Workload{Kind: "Job", Name: "report"}}
	w.pods(mine, job, &agentv1.Pod{Uid: "other", Namespace: "shop", Name: "db-0", Node: "n2", Workload: &apiv1.Workload{Kind: "StatefulSet", Name: "db"}})
	a := w.agent("n1", "")
	a.Stats = hold.NewAttempts(hold.MaxPending)
	conn := func(ip string, port uint16) *rules.Conn {
		return &rules.Conn{Direction: rules.Egress, Protocol: rules.TCP, Port: port, Peer: rules.Peer{Addr: netip.MustParseAddr(ip), Hostnames: []string{"api.example.com"}}}
	}
	defer a.start(t)()
	a.until(t)
	// A pod that is deleted before the report still counts.
	if err := w.st.ApplyInventory(t.Context(), "c1", &store.Inventory{RemovedPods: []string{"job"}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	now := time.Now()
	a.Stats.AddDecided("mine", conn("192.0.2.1", 443), hold.Observed, "", now)
	a.Stats.AddDecided("mine", conn("192.0.2.2", 80), hold.Observed, "", now)
	a.Stats.AddDecided("mine", conn("192.0.2.2", 25), hold.Denied, "r", now)
	a.Stats.AddDecided("job", conn("192.0.2.2", 80), hold.Allowed, "builtin/x", now)
	a.Stats.AddDecided("other", conn("192.0.2.2", 80), hold.Allowed, "", now)
	api := &API{Store: w.st}
	as := func(g access.Grant) context.Context {
		return context.WithValue(t.Context(), principalKey{}, &access.Principal{Name: "ann", Grants: []access.Grant{g}})
	}
	ctx := as(access.Grant{Role: access.Viewer})
	var l *apiv1.ListConnectionsResponse
	var err error
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if l, err = api.ListConnections(ctx, &apiv1.ListConnectionsRequest{Cluster: "c1"}); err != nil {
			t.Fatal(err)
		}
		if len(l.Connections) >= 4 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("not reported: ", l.Connections)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if l, err = api.ListConnections(ctx, &apiv1.ListConnectionsRequest{Cluster: "c1"}); err != nil || len(l.Connections) != 4 {
		t.Fatal("an agent reported for a pod of another node: ", l, err)
	}
	s, err := api.SuggestRules(ctx, &apiv1.SuggestRulesRequest{Cluster: "c1", Namespace: "shop"})
	if err != nil || len(s.Suggestions) != 1 {
		t.Fatal(s, err)
	}
	r := s.Suggestions[0].Rule
	if len(r.Ports) != 2 || r.Ports[0].Port != 80 || r.Peer.GetHostname() != "api.example.com" || s.Suggestions[0].Connections != 2 || !strings.HasPrefix(r.Name, "web-to-api-example-com-") {
		t.Error(s)
	}
	// A suggestion can be saved as it is, and is then not suggested again.
	admin := as(access.Grant{Role: access.Editor, Cluster: "c1", Namespace: "shop"})
	if _, err := api.CreateRule(admin, &apiv1.CreateRuleRequest{Rule: r}); err != nil {
		t.Fatal(err)
	}
	if s, err = api.SuggestRules(ctx, &apiv1.SuggestRulesRequest{Cluster: "c1", Namespace: "shop"}); err != nil || len(s.Suggestions) != 0 {
		t.Error(s, err)
	}
	o, err := api.GetOverview(ctx, &apiv1.GetOverviewRequest{})
	if err != nil || o.Totals[3].Count != 2 || len(o.Clusters) != 2 || o.Clusters[0].Agents != 1 || o.Clusters[0].AgentsSilent != 0 {
		t.Error(o, err)
	}
	if o, err = api.GetOverview(admin, &apiv1.GetOverviewRequest{}); err != nil || len(o.Clusters) != 0 || o.Totals[3].Count != 2 {
		t.Error("the health of a cluster needs a grant for all of it: ", o, err)
	}
	wl, err := api.ListWorkloads(ctx, &apiv1.ListWorkloadsRequest{Cluster: "c1"})
	if err != nil || len(wl.Workloads) != 2 || wl.Workloads[0].PodsCovered != 1 || wl.Workloads[0].AgentMode != "daemonset" || wl.Workloads[1].PodsCovered != 0 {
		t.Error(wl, err)
	}
	// What the labels say goes from the controller to the list, without the leftovers of an update.
	pod := func(uid, name string, unmanaged, restrictive bool) *agentv1.Pod {
		return convert.FromPod(convert.Pod(&agentv1.Pod{Uid: uid, Namespace: "labels", Node: "n1", Unmanaged: unmanaged, Restrictive: restrictive, Workload: &apiv1.Workload{Kind: "Deployment", Name: name}}))
	}
	w.pods(pod("l1", "alone", true, false), pod("l2", "strict", false, true), pod("l3", "strict", true, false))
	if wl, err = api.ListWorkloads(ctx, &apiv1.ListWorkloadsRequest{Cluster: "c1"}); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, x := range wl.Workloads {
		switch x.Workload.Name {
		case "alone":
			if seen++; !x.Unmanaged || x.PodsCovered != 0 || x.AgentMode != "" || x.ModeFromLabel {
				t.Error(x)
			}
		case "strict":
			if seen++; x.Unmanaged || x.Pods != 1 || x.PodsCovered != 1 || !x.ModeFromLabel || x.Mode != apiv1.Mode_MODE_RESTRICTIVE {
				t.Error(x)
			}
		}
	}
	if seen != 2 {
		t.Error(wl)
	}
	if _, err := api.ListConnections(ctx, &apiv1.ListConnectionsRequest{Since: durationpb.New(1000 * time.Hour)}); err == nil {
		t.Error("accepted a period that is too long")
	}
}

// TestWebhooks checks delivery, signatures and what happens while a receiver is down.
func TestWebhooks(t *testing.T) {
	w := newWorld(t)
	secret := []byte("a secret of enough bytes!")
	var mu sync.Mutex
	broken, got := true, map[string]string{}
	calls := 0
	rcv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		calls++
		if r.Header.Get("webhook-signature") != signWebhook(secret, r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), b) {
			t.Error("wrong signature")
		}
		if broken {
			http.Redirect(rw, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		var m struct {
			Type string
			Data struct{ State, Namespace string }
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Error(err)
		}
		if got[r.Header.Get("webhook-id")] != "" {
			t.Error("delivered twice")
		}
		got[r.Header.Get("webhook-id")] = m.Type + " " + m.Data.State + " " + m.Data.Namespace
	}))
	defer rcv.Close()
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	for range 2 { // replicas
		x := &Webhooks{Store: w.st, Hooks: []Webhook{{Name: "one", URL: rcv.URL, Secret: secret}}, Client: NewWebhookClient()}
		wg.Go(func() { x.Run(ctx) })
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			mu.Lock()
			done := ok()
			mu.Unlock()
			if done {
				return
			}
			if time.Now().After(end) {
				t.Fatal(what, got)
			}
		}
	}
	time.Sleep(500 * time.Millisecond) // until the webhook is registered
	if err := w.st.AddAttempts(ctx, "c1", []store.Attempt{{Subject: rules.Subject{Cluster: "c1", Namespace: "shop", Workload: rules.Workload{Kind: "Pod", Name: "a"}}, Direction: apiv1.Direction_DIRECTION_EGRESS, Protocol: apiv1.Protocol_PROTOCOL_TCP, Port: 1,
		Peer: &apiv1.PeerInfo{Address: "10.0.0.1"}, Count: 1, First: time.Now(), Last: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	wait("no attempt", func() bool { return calls > 0 })
	mu.Lock()
	broken = false
	mu.Unlock()
	wait("not repeated", func() bool { return len(got) == 1 })
	l, _, err := w.st.Requests(ctx, nil, "c1", apiv1.RequestState_REQUEST_STATE_PENDING, 10)
	if err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	if _, err := w.st.Dismiss(ctx, store.Actor{Name: "ann"}, l[0].Id); err != nil {
		t.Fatal(err)
	}
	wait("not resolved", func() bool { return len(got) == 2 })
	all := strings.Join(slices.Sorted(maps.Values(got)), ",")
	if all != "request.created REQUEST_STATE_PENDING shop,request.resolved REQUEST_STATE_DISMISSED shop" {
		t.Error(all)
	}
}
