package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	"kubeknock/internal/access"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/rules"
	"kubeknock/internal/store"
)

type received struct {
	method, path string
	head         http.Header
	body         []byte
}

// receiver answers with the codes of its list, and then with 200.
type receiver struct {
	*httptest.Server
	mu    sync.Mutex
	got   []received
	codes []int
	reply string
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.got = append(r.got, received{q.Method, q.URL.EscapedPath(), q.Header, b})
		if len(r.codes) > 0 {
			c := r.codes[0]
			r.codes = r.codes[1:]
			w.Header().Set("Location", "http://127.0.0.1:1/")
			w.WriteHeader(c)
			_, _ = io.WriteString(w, r.reply)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) wait(t *testing.T, n int) []received {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		r.mu.Lock()
		l := r.got
		r.mu.Unlock()
		if len(l) >= n {
			return l
		}
		if time.Now().After(end) {
			t.Fatalf("%d messages, want %d", len(l), n)
		}
	}
}

func as(ctx context.Context, name string, role access.Role, cluster string) context.Context {
	return context.WithValue(ctx, principalKey{}, &access.Principal{Name: name, Grants: []access.Grant{{Role: role, Cluster: cluster}}})
}

func TestAlerts(t *testing.T) {
	w := newWorld(t)
	seal, err := NewSealer(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSealer("short"); err == nil {
		t.Error("accepted a weak key")
	}
	a := &API{Store: w.st, Alerts: &Alerts{Store: w.st, Seal: seal, Client: NewWebhookClient(), URL: "https://kk.example"}}
	ctx := as(t.Context(), "root", access.Admin, "")
	hook, matrix := newReceiver(t), newReceiver(t)
	const key, token, room = "a-secret-of-24-characters", "syt_token", "!room/1:example.org"

	// Only an administrator of everything.
	for name, c := range map[string]context.Context{"editor": as(t.Context(), "e", access.Editor, ""), "admin of one cluster": as(t.Context(), "c", access.Admin, "c1")} {
		_, e1 := a.GetAlerts(c, &apiv1.GetAlertsRequest{})
		_, e2 := a.PutAlertDestination(c, &apiv1.PutAlertDestinationRequest{Destination: &apiv1.AlertDestination{Name: "x", Type: 1, Url: hook.URL}})
		_, e3 := a.SetAlert(c, &apiv1.SetAlertRequest{Alert: &apiv1.Alert{Kind: 1}})
		_, e4 := a.SetAlertRepeat(c, &apiv1.SetAlertRepeatRequest{RepeatAfter: durationpb.New(time.Hour)})
		_, e5 := a.TestAlertDestination(c, &apiv1.TestAlertDestinationRequest{Id: "x"})
		_, e6 := a.DeleteAlertDestination(c, &apiv1.DeleteAlertDestinationRequest{Id: "x"})
		for i, err := range []error{e1, e2, e3, e4, e5, e6} {
			if status.Code(err) != codes.PermissionDenied {
				t.Errorf("%s, call %d: %v", name, i, err)
			}
		}
	}
	put := func(d *apiv1.AlertDestination) (*apiv1.AlertDestination, error) {
		return a.PutAlertDestination(ctx, &apiv1.PutAlertDestinationRequest{Destination: d})
	}
	for name, d := range map[string]*apiv1.AlertDestination{
		"nothing":          nil,
		"no name":          {Type: 1, Url: hook.URL},
		"no type":          {Name: "x", Url: hook.URL},
		"other scheme":     {Name: "x", Type: 1, Url: "file:///etc/passwd"},
		"short secret":     {Name: "x", Type: 1, Url: hook.URL, Secret: "short"},
		"webhook and room": {Name: "x", Type: 1, Url: hook.URL, Room: room},
		"alias":            {Name: "x", Type: 2, Url: matrix.URL, Room: "#ops:example.org", Secret: token},
		"no token":         {Name: "x", Type: 2, Url: matrix.URL, Room: room},
		"broken token":     {Name: "x", Type: 2, Url: matrix.URL, Room: room, Secret: "a\r\nb"},
	} {
		if _, err := put(d); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	d1, err := put(&apiv1.AlertDestination{Name: "hook", Type: 1, Url: hook.URL + "/in", Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := put(&apiv1.AlertDestination{Name: "chat", Type: 2, Url: matrix.URL + "/", Room: room, Secret: token})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := a.GetAlerts(ctx, nil); err != nil || strings.Contains(s.String(), key) || strings.Contains(s.String(), token) || len(s.Destinations) != 2 || !s.Destinations[0].HasSecret {
		t.Errorf("%v %v", s, err)
	}

	// Tests of a destination.
	try := func(id string) *apiv1.TestAlertDestinationResponse {
		t.Helper()
		r, err := a.TestAlertDestination(ctx, &apiv1.TestAlertDestinationRequest{Id: id})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := try(d1.Id); !r.Ok {
		t.Error(r)
	}
	g := hook.wait(t, 1)[0]
	if g.method != "POST" || g.path != "/in" || g.head.Get("webhook-signature") != signWebhook([]byte(key), g.head.Get("webhook-id"), g.head.Get("webhook-timestamp"), g.body) || !bytes.Contains(g.body, []byte(`"text":"KubeKnock: This is a test`)) {
		t.Errorf("%+v %s", g, g.body)
	}
	if r := try(d2.Id); !r.Ok {
		t.Error(r)
	}
	g = matrix.wait(t, 1)[0]
	if g.method != "PUT" || !strings.HasPrefix(g.path, "/_matrix/client/v3/rooms/%21room%2F1:example.org/send/m.room.message/") || g.head.Get("Authorization") != "Bearer "+token {
		t.Errorf("%+v", g)
	}
	for reply, want := range map[string]string{`{"errcode":"M_FORBIDDEN","error":"<x>"}`: "invite", `{"errcode":"M_UNKNOWN_TOKEN"}`: "access token", `{"errcode":"M_X"}`: "403 M_X", `<html>`: "403"} {
		matrix.mu.Lock()
		matrix.codes, matrix.reply = []int{403}, reply
		matrix.mu.Unlock()
		if r := try(d2.Id); r.Ok || !strings.Contains(r.Error, want) || strings.Contains(r.Error, "<") {
			t.Errorf("%s: %v", reply, r)
		}
	}
	hook.mu.Lock()
	hook.codes = []int{302}
	hook.mu.Unlock()
	if r := try(d1.Id); r.Ok { // the message would go to an address that nobody entered
		t.Error("followed a redirect")
	}

	// A secret never goes to another address than the one it was entered for.
	other := newReceiver(t)
	d1.Secret, d1.Url = "", other.URL
	if _, err := put(d1); status.Code(err) != codes.InvalidArgument {
		t.Error("the old secret was kept for a new address: ", err)
	}
	d1.Url, d1.Name = hook.URL+"/in", "hook 2"
	if _, err := put(d1); err != nil {
		t.Error(err)
	}
	// With another key of the server, the reason is said, and nothing is sent.
	wrong, _ := NewSealer(strings.Repeat("x", 32))
	a.Alerts.Seal = wrong
	if r := try(d1.Id); r.Ok || !strings.Contains(r.Error, "enter the secret again") {
		t.Error(r)
	}
	a.Alerts.Seal = seal

	// The real thing, with two replicas. The first answer is an error.
	for k, id := range map[apiv1.AlertKind]string{apiv1.AlertKind_ALERT_KIND_REQUEST_WAITING: d2.Id, apiv1.AlertKind_ALERT_KIND_RESTRICTIVE_OFF: d1.Id} {
		if _, err := a.SetAlert(ctx, &apiv1.SetAlertRequest{Alert: &apiv1.Alert{Kind: k, Enabled: true, DestinationId: id}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []*apiv1.Alert{nil, {Kind: 9}, {Kind: 3, Limit: 0}, {Kind: 2, Limit: 1}, {Kind: 4, Limit: 1}} {
		if _, err := a.SetAlert(ctx, &apiv1.SetAlertRequest{Alert: bad}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if _, err := a.SetAlertRepeat(ctx, &apiv1.SetAlertRepeatRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Error(err)
	}
	for _, m := range []apiv1.Mode{apiv1.Mode_MODE_RESTRICTIVE, apiv1.Mode_MODE_PERMISSIVE} {
		if _, err := a.SetMode(ctx, &apiv1.SetModeRequest{Mode: &apiv1.ModeSetting{Cluster: "c1", Namespace: "shop", Mode: m}}); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-time.Minute)
	host := &apiv1.PeerInfo{Address: "192.0.2.1", Hostnames: []string{"<img src=x>@room.example"}}
	if err := w.st.AddAttempts(ctx, "c1", []store.Attempt{{Subject: rules.Subject{Cluster: "c1", Namespace: "shop", Workload: rules.Workload{Kind: "Deployment", Name: "web"}}, Direction: 1, Protocol: 1, Port: 443, Peer: host, Count: 1, First: at, Last: at}}); err != nil {
		t.Fatal(err)
	}
	hook.mu.Lock()
	hook.got, hook.codes = nil, []int{500}
	hook.mu.Unlock()
	matrix.mu.Lock()
	matrix.got, matrix.codes = nil, []int{429}
	matrix.mu.Unlock()
	run, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { a.Alerts.Run(run) })
	}
	defer wg.Wait()
	defer stop()
	h, m := hook.wait(t, 2), matrix.wait(t, 2)
	time.Sleep(1500 * time.Millisecond) // for one too many
	if n := len(hook.wait(t, 2)) + len(matrix.wait(t, 2)); n != 4 {
		t.Errorf("%d messages in all, want 4", n)
	}
	if h[0].head.Get("webhook-id") != h[1].head.Get("webhook-id") || m[0].path != m[1].path {
		t.Error("the repeated message has another ID")
	}
	var x struct {
		Type string
		Data struct {
			Link  string
			Items []store.AlertItem
		}
	}
	if err := json.Unmarshal(h[1].body, &x); err != nil || x.Type != "alert.restrictive_off" || x.Data.Link != "https://kk.example/workloads" || len(x.Data.Items) != 1 || x.Data.Items[0].By != "root" {
		t.Errorf("%s", h[1].body)
	}
	var e struct {
		Body, Formatted_body string
		Mentions             *struct{} `json:"m.mentions"`
	}
	if err := json.Unmarshal(m[1].body, &e); err != nil || !strings.Contains(e.Body, "shop/web in c1") || strings.Contains(e.Formatted_body, "<img") || e.Mentions == nil {
		t.Errorf("%s", m[1].body)
	}
	s, err := a.GetAlerts(ctx, nil)
	if err != nil || s.Destinations[0].LastSent == nil || s.Destinations[0].Error != "" {
		t.Errorf("%v %v", s, err)
	}
	// Nothing was decided by any of this.
	l, err := a.ListRequests(ctx, &apiv1.ListRequestsRequest{})
	if err != nil || l.Pending != 1 {
		t.Errorf("%v %v", l, err)
	}
}
