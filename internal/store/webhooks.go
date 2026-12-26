package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"
)

// The types of events.
const (
	RequestCreated  = "request.created"
	RequestResolved = "request.resolved"
)

// WebhookEvent waits for delivery.
type WebhookEvent struct {
	ID, Hook string
	Body     []byte
	At       time.Time
	Attempts int // including the one that is about to happen
}

// SetWebhooks stores which webhooks exist. Events of others are dropped.
func (s *Store) SetWebhooks(ctx context.Context, names []string) error {
	if names == nil {
		names = []string{}
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM webhooks WHERE name <> ALL($1)", names); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO webhooks SELECT unnest($1::text[]) ON CONFLICT DO NOTHING", names)
		return err
	})
}

// announce queues an event about a request for every webhook.
func announce(ctx context.Context, tx pgx.Tx, event, id string) error {
	var wanted bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM webhooks)").Scan(&wanted); err != nil || !wanted {
		return err
	}
	r, err := getRequest(ctx, tx, id, "")
	if err != nil {
		return err
	}
	data, err := protojson.Marshal(r.ApprovalRequest)
	if err != nil {
		return err
	}
	b, err := json.Marshal(map[string]any{"type": event, "timestamp": time.Now().UTC(), "data": json.RawMessage(data)})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO webhook_events (hook, body) SELECT name, $1 FROM webhooks", b)
	return err
}

// DueWebhookEvents reserves events for one replica. They become due again after the
// lease, in case the replica dies.
func (s *Store) DueWebhookEvents(ctx context.Context, lease time.Duration, limit int) ([]WebhookEvent, error) {
	rows, err := s.db.Query(ctx, `UPDATE webhook_events SET attempts = attempts + 1, next_try = now() + $1::interval
		WHERE id IN (SELECT id FROM webhook_events WHERE next_try <= now() ORDER BY at LIMIT $2 FOR UPDATE SKIP LOCKED) RETURNING id::text, hook, body::text, at, attempts`, lease, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (e WebhookEvent, err error) {
		var body string
		err = row.Scan(&e.ID, &e.Hook, &body, &e.At, &e.Attempts)
		e.Body = []byte(body)
		return e, err
	})
}

// WebhookDone removes an event.
func (s *Store) WebhookDone(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, "DELETE FROM webhook_events WHERE id::text = $1", id)
	return err
}

// WebhookRetry sets when to try again.
func (s *Store) WebhookRetry(ctx context.Context, id string, after time.Duration) error {
	_, err := s.db.Exec(ctx, "UPDATE webhook_events SET next_try = now() + $2::interval WHERE id::text = $1", id, after)
	return err
}
