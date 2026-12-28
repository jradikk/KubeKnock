package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"kubeknock/internal/store"
)

const (
	webhookEvery   = time.Second
	webhookTimeout = 10 * time.Second
	webhookLease   = time.Minute
	webhookBatch   = 20 // sent at the same time
	webhookGiveUp  = 3 * 24 * time.Hour
	webhookMaxWait = time.Hour
)

// Webhook is an address that hears about new and resolved requests. The messages
// follow the Standard Webhooks specification, so receivers can use its libraries.
type Webhook struct {
	Name, URL string
	Secret    []byte
}

// Webhooks delivers events. All replicas do this together.
type Webhooks struct {
	Store  *store.Store
	Hooks  []Webhook
	Client *http.Client
}

// NewWebhookClient does not follow redirects: the configured address is the only
// one that may get the events.
func NewWebhookClient() *http.Client {
	return &http.Client{Timeout: webhookTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Run delivers until the context ends.
func (w *Webhooks) Run(ctx context.Context) {
	names, hooks := []string{}, map[string]*Webhook{}
	for i := range w.Hooks {
		names, hooks[w.Hooks[i].Name] = append(names, w.Hooks[i].Name), &w.Hooks[i]
	}
	t := time.NewTicker(webhookEvery)
	defer t.Stop()
	for known := false; ; {
		if !known {
			err := w.Store.SetWebhooks(ctx, names)
			if known = err == nil; !known && ctx.Err() == nil {
				slog.Error("cannot store the webhooks", "error", err)
			}
		}
		if known && len(hooks) == 0 {
			return
		}
		for known && w.round(ctx, hooks) == webhookBatch {
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (w *Webhooks) round(ctx context.Context, hooks map[string]*Webhook) int {
	l, err := w.Store.DueWebhookEvents(ctx, webhookLease, webhookBatch)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("cannot read the events for webhooks", "error", err)
		}
		return 0
	}
	var wg sync.WaitGroup
	for _, e := range l {
		h := hooks[e.Hook]
		if h == nil {
			continue // of a replica with a newer configuration
		}
		wg.Go(func() {
			err := w.send(ctx, h, &e)
			switch {
			case err == nil:
				err = w.Store.WebhookDone(ctx, e.ID)
			case ctx.Err() != nil:
				return // the lease ends by itself
			case time.Since(e.At) > webhookGiveUp:
				slog.Error("a webhook event is lost", "webhook", h.Name, "event", e.ID, "error", err)
				err = w.Store.WebhookDone(ctx, e.ID)
			default:
				wait := min(webhookMaxWait, time.Second<<min(e.Attempts, 12))
				wait += rand.N(wait / 4)
				slog.Warn("a webhook failed", "webhook", h.Name, "event", e.ID, "attempt", e.Attempts, "again_in", wait.Round(time.Second), "error", err)
				err = w.Store.WebhookRetry(ctx, e.ID, wait)
			}
			if err != nil {
				slog.Error("cannot store the state of a webhook event", "error", err)
			}
		})
	}
	wg.Wait()
	return len(l)
}

// WebhookKey reads a secret, also as other senders of Standard Webhooks write it:
// "whsec_" and base64.
func WebhookKey(s string) ([]byte, error) {
	key := []byte(s)
	if b, ok := strings.CutPrefix(s, "whsec_"); ok {
		var err error
		if key, err = base64.StdEncoding.DecodeString(b); err != nil {
			return nil, errors.New("the secret is not valid base64")
		}
	}
	if len(key) < minWebhookSecret {
		return nil, fmt.Errorf("the secret must have at least %d bytes", minWebhookSecret)
	}
	return key, nil
}

// signWebhook returns the signature over the ID, the time and the body.
func signWebhook(secret []byte, id, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%s.%s.%s", id, ts, body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func (w *Webhooks) send(ctx context.Context, h *Webhook, e *store.WebhookEvent) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(e.Body))
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("webhook-id", e.ID)
	r.Header.Set("webhook-timestamp", ts)
	r.Header.Set("webhook-signature", signWebhook(h.Secret, e.ID, ts, e.Body))
	resp, err := w.Client.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // to use the connection again
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return errors.New("answer " + resp.Status)
	}
	return nil
}
