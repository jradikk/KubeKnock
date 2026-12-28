package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"kubeknock/internal/access"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/product"
	"kubeknock/internal/store"
)

const (
	alertsEvery       = 10 * time.Second
	alertBatch        = 10 // sent at the same time
	maxDestinations   = 50
	minWebhookSecret  = 24
	maxRepeat         = 30 * day
	maxTextInMessages = 300 // of one name, which can come from outside
)

// Alerts finds out what people should hear about, and tells them. All replicas do
// this together.
type Alerts struct {
	Store  *store.Store
	Seal   *Sealer
	Client *http.Client
	URL    string // of the UI, for links. It can be empty
}

// Run works until the context ends. Nothing here can change a request or a rule.
func (a *Alerts) Run(ctx context.Context) {
	wg := sync.WaitGroup{}
	wg.Go(func() {
		every(ctx, alertsEvery, func() {
			if err := a.Store.CheckAlerts(ctx); err != nil && ctx.Err() == nil {
				slog.Error("cannot look for alerts", "error", err)
			}
		})
	})
	every(ctx, webhookEvery, func() {
		for a.round(ctx) == alertBatch {
		}
	})
	wg.Wait()
}

func every(ctx context.Context, d time.Duration, fn func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *Alerts) round(ctx context.Context) int {
	l, err := a.Store.DueAlertEvents(ctx, webhookLease, alertBatch)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("cannot read the alerts to send", "error", err)
		}
		return 0
	}
	var wg sync.WaitGroup
	for _, e := range l {
		wg.Go(func() {
			if err := a.deliver(ctx, &e); err != nil && ctx.Err() == nil {
				slog.Error("cannot store the state of an alert", "error", err)
			}
		})
	}
	wg.Wait()
	return len(l)
}

func (a *Alerts) deliver(ctx context.Context, e *store.AlertEvent) error {
	d, err := a.Store.Destination(ctx, e.Destination)
	if errors.Is(err, store.ErrNotFound) {
		return nil // deleted, together with the event
	}
	if err != nil {
		return err
	}
	b := &store.AlertBody{}
	if err := json.Unmarshal(e.Body, b); err != nil {
		slog.Error("an alert cannot be read", "error", err)
		return a.Store.AlertEventDone(ctx, e.ID)
	}
	after, err := a.send(ctx, d, e.ID, e.At, a.message(b))
	if ctx.Err() != nil {
		return nil // the lease ends by itself
	}
	if err == nil {
		return errors.Join(a.Store.AlertEventDone(ctx, e.ID), a.Store.DestinationResult(ctx, d.Id, ""))
	}
	res := a.Store.DestinationResult(ctx, d.Id, err.Error())
	if time.Since(e.At) > webhookGiveUp {
		slog.Error("an alert is lost", "destination", d.Name, "error", err)
		return errors.Join(res, a.Store.AlertEventDone(ctx, e.ID))
	}
	wait := min(webhookMaxWait, time.Second<<min(e.Attempts, 12))
	wait = max(wait+rand.N(wait/4), min(after, webhookMaxWait))
	slog.Warn("an alert was not delivered", "destination", d.Name, "attempt", e.Attempts, "again_in", wait.Round(time.Second), "error", err)
	return errors.Join(res, a.Store.AlertEventRetry(ctx, e.ID, wait))
}

// message is an alert in the words for people. Items stay with it for programs.
type message struct {
	Type  string
	Title string
	Lines []string
	Link  string
	Body  *store.AlertBody // nil for a test
}

// clean makes a text from outside safe to show in one line.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxTextInMessages {
		s = string(r[:maxTextInMessages]) + "…"
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return fmt.Sprintf(many, n)
}

func place(i *store.AlertItem) string {
	s := i.Workload
	switch {
	case i.Namespace == "":
		s = "the whole cluster"
	case s == "":
		s = "namespace " + i.Namespace
	default:
		s = i.Namespace + "/" + s
	}
	if i.Cluster == "" {
		if i.Namespace == "" {
			return "all clusters"
		}
		return s + " in all clusters"
	}
	return s + " in " + i.Cluster
}

func (a *Alerts) message(b *store.AlertBody) *message {
	m := &message{Body: b}
	n := len(b.Items) + b.More
	at := func(t *time.Time) string {
		if t == nil {
			return "?"
		}
		return t.UTC().Format("2 Jan, 15:04 UTC")
	}
	var line func(i *store.AlertItem) string
	path := "/"
	switch b.Kind {
	case apiv1.AlertKind_ALERT_KIND_REQUEST_WAITING:
		m.Type, m.Title, path = "alert.request_waiting", plural(n, "A workload waits for a decision", "%d workloads wait for a decision"), "/approvals"
		line = func(i *store.AlertItem) string {
			s := fmt.Sprintf("%s: %s, first at %s. Connections: %s", place(i), plural(int(i.Count), "1 request", "%d requests"), at(i.Since), strings.Join(i.To, ", "))
			if int(i.Count) > len(i.To) {
				s += " and more"
			}
			return s
		}
	case apiv1.AlertKind_ALERT_KIND_AGENT_SILENT:
		m.Type, m.Title, path = "alert.agent_silent", plural(n, "An agent stopped reporting", "%d agents stopped reporting"), "/settings"
		line = func(i *store.AlertItem) string {
			return fmt.Sprintf("%s in %s: last report at %s. New connections there may be blocked.", i.Agent, i.Cluster, at(i.Since))
		}
	case apiv1.AlertKind_ALERT_KIND_DENIED_JUMP:
		m.Type, m.Title, path = "alert.denied_jump", plural(n, "Many denied connections from one workload", "Many denied connections from %d workloads"), "/connections"
		line = func(i *store.AlertItem) string {
			return fmt.Sprintf("%s: %d denied in the hour from %s", place(i), i.Count, at(i.Since))
		}
	case apiv1.AlertKind_ALERT_KIND_RESTRICTIVE_OFF:
		m.Type, m.Title, path = "alert.restrictive_off", "Restrictive mode was switched off", "/workloads"
		line = func(i *store.AlertItem) string {
			return fmt.Sprintf("%s is now %s, changed by %s", place(i), i.Mode, i.By)
		}
	case apiv1.AlertKind_ALERT_KIND_RULE_ENDING:
		m.Type, m.Title, path = "alert.rule_ending", plural(n, "A rule ends soon", "%d rules end soon"), "/rules"
		line = func(i *store.AlertItem) string {
			return fmt.Sprintf("%s (%s) ends at %s", i.Rule, place(i), at(i.Until))
		}
	}
	for i := range b.Items {
		m.Lines = append(m.Lines, clean(line(&b.Items[i])))
	}
	if b.More > 0 {
		m.Lines = append(m.Lines, fmt.Sprintf("and %d more", b.More))
	}
	if a.URL != "" {
		m.Link = a.URL + path
	}
	return m
}

func (m *message) text() string {
	s := product.Name + ": " + m.Title
	for _, l := range m.Lines {
		s += "\n- " + l
	}
	if m.Link != "" {
		s += "\n" + m.Link
	}
	return s
}

func (m *message) html() string {
	b := &strings.Builder{}
	fmt.Fprintf(b, "<strong>%s: %s</strong>", product.Name, html.EscapeString(m.Title))
	if len(m.Lines) > 0 {
		b.WriteString("<ul>")
		for _, l := range m.Lines {
			fmt.Fprintf(b, "<li>%s</li>", html.EscapeString(l))
		}
		b.WriteString("</ul>")
	}
	if m.Link != "" {
		fmt.Fprintf(b, `<a href="%s">Open %s</a>`, html.EscapeString(m.Link), product.Name)
	}
	return b.String()
}

// send delivers one message. The ID stays the same when it is repeated, so a receiver
// can tell. On an error it can also say how long to wait at least.
func (a *Alerts) send(ctx context.Context, d *store.AlertDestination, id string, at time.Time, m *message) (after time.Duration, err error) {
	secret := ""
	if len(d.Secret) > 0 {
		if secret, err = a.Seal.Open(d.Id, d.Secret); err != nil {
			return 0, err
		}
	}
	var r *http.Request
	switch d.Type {
	case apiv1.AlertDestinationType_ALERT_DESTINATION_TYPE_WEBHOOK:
		r, err = webhookRequest(ctx, d.Url, secret, id, at, m)
	case apiv1.AlertDestinationType_ALERT_DESTINATION_TYPE_MATRIX:
		r, err = matrixRequest(ctx, d.Url, d.Room, secret, id, m)
	default:
		return 0, errors.New("unknown type of destination")
	}
	if err != nil {
		return 0, err
	}
	resp, err := a.Client.Do(r)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) { // without the address, which can hold a secret
			err = u.Err
		}
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		return 0, nil
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 86400 {
		after = time.Duration(s) * time.Second
	}
	problem := "the address answered " + strconv.Itoa(resp.StatusCode)
	if d.Type == apiv1.AlertDestinationType_ALERT_DESTINATION_TYPE_MATRIX {
		problem = matrixProblem(resp.StatusCode, body)
	}
	return after, errors.New(problem)
}

// webhookRequest follows the Standard Webhooks specification. The field "text" makes
// chat programs with simple incoming webhooks show the message as well.
func webhookRequest(ctx context.Context, to, secret, id string, at time.Time, m *message) (*http.Request, error) {
	data := map[string]any{"title": m.Title, "lines": m.Lines}
	if m.Link != "" {
		data["link"] = m.Link
	}
	if m.Body != nil {
		data["items"], data["more"] = m.Body.Items, m.Body.More
	}
	b, err := json.Marshal(map[string]any{"type": m.Type, "timestamp": at.UTC(), "text": m.text(), "data": data})
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("webhook-id", id)
	r.Header.Set("webhook-timestamp", ts)
	if secret != "" {
		key, err := WebhookKey(secret)
		if err != nil {
			return nil, err
		}
		r.Header.Set("webhook-signature", signWebhook(key, id, ts, b))
	}
	return r, nil
}

// matrixRequest sends a message event. The homeserver recognizes a repeated
// transaction ID and does not show the message twice.
func matrixRequest(ctx context.Context, homeserver, room, token, id string, m *message) (*http.Request, error) {
	b, err := json.Marshal(map[string]any{"msgtype": "m.text", "body": m.text(), "format": "org.matrix.custom.html", "formatted_body": m.html(),
		// Without this, a name with "@room" in it could notify everybody.
		"m.mentions": map[string]any{}})
	if err != nil {
		return nil, err
	}
	to := strings.TrimSuffix(homeserver, "/") + "/_matrix/client/v3/rooms/" + url.PathEscape(room) + "/send/m.room.message/" + url.PathEscape(id)
	r, err := http.NewRequestWithContext(ctx, http.MethodPut, to, bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	return r, nil
}

var matrixCode = regexp.MustCompile(`^M_[A-Z_]{1,60}$`)

func matrixProblem(code int, body []byte) string {
	var e struct{ Errcode string }
	_ = json.Unmarshal(body, &e)
	switch {
	case e.Errcode == "M_UNKNOWN_TOKEN" || e.Errcode == "M_MISSING_TOKEN":
		return "the homeserver does not accept the access token"
	case e.Errcode == "M_FORBIDDEN":
		return "the account may not write in this room: invite it, and accept the invitation"
	case matrixCode.MatchString(e.Errcode):
		return fmt.Sprintf("the homeserver answered %d %s", code, e.Errcode)
	}
	return fmt.Sprintf("the homeserver answered %d", code)
}

// --- the API

func (a *API) alerts(ctx context.Context) error {
	return need(ctx, access.Admin, "", "")
}

// GetAlerts implements AlertService.
func (a *API) GetAlerts(ctx context.Context, _ *apiv1.GetAlertsRequest) (*apiv1.GetAlertsResponse, error) {
	if err := a.alerts(ctx); err != nil {
		return nil, err
	}
	out, err := a.Store.Alerts(ctx)
	return out, fail(err)
}

// SetAlertRepeat implements AlertService.
func (a *API) SetAlertRepeat(ctx context.Context, q *apiv1.SetAlertRepeatRequest) (*apiv1.SetAlertRepeatResponse, error) {
	if err := a.alerts(ctx); err != nil {
		return nil, err
	}
	by, err := actor(ctx, "api", "")
	if err != nil {
		return nil, err
	}
	d := q.RepeatAfter.AsDuration()
	if !q.RepeatAfter.IsValid() || d < time.Minute || d > maxRepeat {
		return nil, invalid("the time for repeats must be between one minute and 30 days")
	}
	return &apiv1.SetAlertRepeatResponse{}, fail(a.Store.SetAlertRepeat(ctx, by, d))
}

// alertLimits are the smallest and the largest limit of each kind.
var alertLimits = map[apiv1.AlertKind][2]uint32{
	apiv1.AlertKind_ALERT_KIND_REQUEST_WAITING: {0, 7 * 86400},
	apiv1.AlertKind_ALERT_KIND_AGENT_SILENT:    {60, 86400},
	apiv1.AlertKind_ALERT_KIND_DENIED_JUMP:     {1, 1e9},
	apiv1.AlertKind_ALERT_KIND_RESTRICTIVE_OFF: {0, 0},
	apiv1.AlertKind_ALERT_KIND_RULE_ENDING:     {60, 30 * 86400},
}

// SetAlert implements AlertService.
func (a *API) SetAlert(ctx context.Context, q *apiv1.SetAlertRequest) (*apiv1.SetAlertResponse, error) {
	if err := a.alerts(ctx); err != nil {
		return nil, err
	}
	by, err := actor(ctx, "api", "")
	if err != nil {
		return nil, err
	}
	l, ok := alertLimits[q.Alert.GetKind()]
	if !ok {
		return nil, invalid("unknown kind of alert")
	}
	if q.Alert.Limit < l[0] || q.Alert.Limit > l[1] {
		return nil, invalid("the limit must be between %d and %d", l[0], l[1])
	}
	return &apiv1.SetAlertResponse{}, fail(a.Store.SetAlert(ctx, by, q.Alert))
}

func checkDestination(d *apiv1.AlertDestination) error {
	if d == nil {
		return invalid("the destination is missing")
	}
	if d.Name = strings.TrimSpace(d.Name); d.Name == "" || len(d.Name) > 100 || clean(d.Name) != d.Name {
		return invalid("a destination needs a name of at most 100 characters")
	}
	u, err := url.Parse(d.Url)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.Fragment != "" || len(d.Url) > 2000 {
		return invalid("the address must begin with https:// or http://")
	}
	switch d.Type {
	case apiv1.AlertDestinationType_ALERT_DESTINATION_TYPE_WEBHOOK:
		if d.Room != "" {
			return invalid("a webhook has no room")
		}
		if d.Secret != "" {
			if _, err := WebhookKey(d.Secret); err != nil {
				return invalid("%s", err)
			}
		}
	case apiv1.AlertDestinationType_ALERT_DESTINATION_TYPE_MATRIX:
		if u.RawQuery != "" {
			return invalid("the address of a homeserver has no parameters")
		}
		if !strings.HasPrefix(d.Room, "!") || len(d.Room) < 2 || len(d.Room) > 255 || clean(d.Room) != d.Room {
			return invalid("the room must be the ID of a room, which begins with \"!\". Element shows it in the settings of the room, under Advanced")
		}
		if strings.ContainsFunc(d.Secret, func(r rune) bool { return r <= ' ' || r > '~' }) || len(d.Secret) > 4096 {
			return invalid("this is not an access token")
		}
	default:
		return invalid("the type must be webhook or Matrix")
	}
	return nil
}

// PutAlertDestination implements AlertService.
func (a *API) PutAlertDestination(ctx context.Context, q *apiv1.PutAlertDestinationRequest) (*apiv1.AlertDestination, error) {
	if err := a.alerts(ctx); err != nil {
		return nil, err
	}
	by, err := actor(ctx, "api", "")
	if err != nil {
		return nil, err
	}
	d := q.Destination
	if err := checkDestination(d); err != nil {
		return nil, err
	}
	var old *store.AlertDestination
	if d.Id != "" {
		if old, err = a.Store.Destination(ctx, d.Id); err != nil {
			return nil, fail(err)
		}
		// Otherwise whoever may change the address could have the secret sent to it.
		if d.Secret == "" && old.HasSecret && (old.Url != d.Url || old.Type != d.Type) {
			return nil, invalid("enter the secret again, because the address has changed")
		}
	} else {
		all, err := a.Store.Alerts(ctx)
		if err != nil {
			return nil, fail(err)
		}
		if len(all.Destinations) >= maxDestinations {
			return nil, invalid("there can be at most %d destinations", maxDestinations)
		}
	}
	if d.Type == apiv1.AlertDestinationType_ALERT_DESTINATION_TYPE_MATRIX && d.Secret == "" && (old == nil || !old.HasSecret) {
		return nil, invalid("Matrix needs an access token")
	}
	var seal func(string) ([]byte, error)
	if d.Secret != "" {
		if a.Alerts == nil || a.Alerts.Seal == nil {
			return nil, status.Error(codes.FailedPrecondition, "this server has no key to store secrets with: set secretKeyFile")
		}
		seal = func(id string) ([]byte, error) { return a.Alerts.Seal.Seal(id, d.Secret), nil }
	}
	out, err := a.Store.PutDestination(ctx, by, d, old, seal)
	return out, fail(err)
}

// DeleteAlertDestination implements AlertService.
func (a *API) DeleteAlertDestination(ctx context.Context, q *apiv1.DeleteAlertDestinationRequest) (*apiv1.DeleteAlertDestinationResponse, error) {
	if err := a.alerts(ctx); err != nil {
		return nil, err
	}
	by, err := actor(ctx, "api", "")
	if err != nil {
		return nil, err
	}
	return &apiv1.DeleteAlertDestinationResponse{}, fail(a.Store.DeleteDestination(ctx, by, q.Id))
}

// TestAlertDestination implements AlertService.
func (a *API) TestAlertDestination(ctx context.Context, q *apiv1.TestAlertDestinationRequest) (*apiv1.TestAlertDestinationResponse, error) {
	if err := a.alerts(ctx); err != nil {
		return nil, err
	}
	by, err := actor(ctx, "api", "")
	if err != nil {
		return nil, err
	}
	d, err := a.Store.Destination(ctx, q.Id)
	if err != nil {
		return nil, fail(err)
	}
	if a.Alerts == nil {
		return nil, status.Error(codes.FailedPrecondition, "this server sends no alerts")
	}
	id, _ := randomToken("test-")
	m := &message{Type: "alert.test", Title: "This is a test", Lines: []string{clean("Sent by " + by.Name + " to check this destination.")}, Link: a.Alerts.URL}
	out := &apiv1.TestAlertDestinationResponse{Ok: true}
	if _, err := a.Alerts.send(ctx, d, id, time.Now(), m); err != nil {
		out.Ok, out.Error = false, err.Error()
	}
	return out, fail(a.Store.DestinationResult(ctx, q.Id, out.Error))
}
