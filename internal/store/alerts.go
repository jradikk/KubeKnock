package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"kubeknock/internal/convert"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/policy"
	"kubeknock/internal/rules"
)

const (
	alertLock = 0x616c65727473 // any number that only we use
	// maxAlertGap is how long nobody may look for alerts before the watch starts anew.
	maxAlertGap = time.Minute
	// maxAlertItems are named in one message. The rest is only counted.
	maxAlertItems = 20
	// maxAlertQueue limits what waits for one destination that does not answer.
	maxAlertQueue = 1000
	alertMemory   = 40 * 24 * time.Hour // longer than any alert can be repeated or limited
)

// AlertItem is one thing that an alert is about.
type AlertItem struct {
	Cluster   string     `json:"cluster,omitempty"`
	Namespace string     `json:"namespace,omitempty"`
	Workload  string     `json:"workload,omitempty"`
	Agent     string     `json:"agent,omitempty"`
	Rule      string     `json:"rule,omitempty"`
	By        string     `json:"by,omitempty"`
	Mode      string     `json:"mode,omitempty"`
	Count     int64      `json:"count,omitempty"`
	Since     *time.Time `json:"since,omitempty"`
	Until     *time.Time `json:"until,omitempty"`
	// To are the peers of waiting requests, at most three.
	To      []string `json:"to,omitempty"`
	subject string
}

// AlertBody is the stored form of a message. Each kind of destination makes its own
// text of it.
type AlertBody struct {
	Kind  apiv1.AlertKind `json:"kind"`
	Items []AlertItem     `json:"items"`
	More  int             `json:"more,omitempty"`
}

// AlertDestination is a destination with its secret as it is stored.
type AlertDestination struct {
	*apiv1.AlertDestination
	Secret []byte
}

const destinationColumns = "id::text, name, type, url, room, secret, last_sent, last_failed, error"

func scanDestination(row pgx.CollectableRow) (*AlertDestination, error) {
	d := &AlertDestination{AlertDestination: &apiv1.AlertDestination{}}
	var typ int16
	var sent, failed *time.Time
	if err := row.Scan(&d.Id, &d.Name, &typ, &d.Url, &d.Room, &d.Secret, &sent, &failed, &d.Error); err != nil {
		return nil, err
	}
	d.Type, d.HasSecret = apiv1.AlertDestinationType(typ), len(d.Secret) > 0
	if sent != nil {
		d.LastSent = timestamppb.New(*sent)
	}
	if failed != nil {
		d.LastFailed = timestamppb.New(*failed)
	}
	return d, nil
}

// Alerts returns the settings and the destinations, without their secrets.
func (s *Store) Alerts(ctx context.Context) (*apiv1.GetAlertsResponse, error) {
	out := &apiv1.GetAlertsResponse{}
	var repeat time.Duration
	if err := s.db.QueryRow(ctx, "SELECT repeat_after FROM alert_state").Scan(&repeat); err != nil {
		return nil, err
	}
	out.RepeatAfter = durationpb.New(repeat)
	rows, err := s.db.Query(ctx, "SELECT kind, enabled, threshold, coalesce(destination::text, '') FROM alerts ORDER BY kind")
	if err != nil {
		return nil, err
	}
	if out.Alerts, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Alert, error) {
		a := &apiv1.Alert{}
		var kind int16
		var limit int32
		err := row.Scan(&kind, &a.Enabled, &limit, &a.DestinationId)
		a.Kind, a.Limit = apiv1.AlertKind(kind), uint32(limit)
		return a, err
	}); err != nil {
		return nil, err
	}
	if rows, err = s.db.Query(ctx, "SELECT "+destinationColumns+" FROM alert_destinations ORDER BY name"); err != nil {
		return nil, err
	}
	l, err := pgx.CollectRows(rows, scanDestination)
	for _, d := range l {
		out.Destinations = append(out.Destinations, d.AlertDestination)
	}
	return out, err
}

// SetAlertRepeat sets after how much time an alert may be repeated.
func (s *Store) SetAlertRepeat(ctx context.Context, by Actor, d time.Duration) error {
	return translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE alert_state SET repeat_after = $1", d); err != nil {
			return err
		}
		return audit(ctx, tx, by, "alert.repeat", d.String(), map[string]string{})
	}))
}

// SetAlert changes one kind of alert.
func (s *Store) SetAlert(ctx context.Context, by Actor, a *apiv1.Alert) error {
	return translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		name := ""
		if a.DestinationId != "" {
			if err := tx.QueryRow(ctx, "SELECT name FROM alert_destinations WHERE id::text = $1", a.DestinationId).Scan(&name); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE alerts SET enabled = $2, threshold = $3, destination = nullif($4, '')::uuid WHERE kind = $1", int16(a.Kind), a.Enabled, int32(a.Limit), a.DestinationId); err != nil {
			return err
		}
		return audit(ctx, tx, by, "alert.set", a.Kind.String(), map[string]any{"enabled": a.Enabled, "limit": a.Limit, "destination": name})
	}))
}

// Destination returns one destination with its secret.
func (s *Store) Destination(ctx context.Context, id string) (*AlertDestination, error) {
	rows, err := s.db.Query(ctx, "SELECT "+destinationColumns+" FROM alert_destinations WHERE id::text = $1", id)
	if err != nil {
		return nil, err
	}
	d, err := pgx.CollectExactlyOneRow(rows, scanDestination)
	return d, translate(err)
}

// PutDestination creates a destination, or changes the one with the ID. seal encrypts
// the secret for an ID; it is not called to keep the old secret, for which old must
// be the destination that the caller has checked.
func (s *Store) PutDestination(ctx context.Context, by Actor, d *apiv1.AlertDestination, old *AlertDestination, seal func(id string) ([]byte, error)) (out *apiv1.AlertDestination, err error) {
	return out, translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		id, action := d.Id, "destination.update"
		if old == nil {
			action = "destination.create"
			if err := tx.QueryRow(ctx, "INSERT INTO alert_destinations (name, type, url, room) VALUES ($1, $2, $3, $4) RETURNING id::text", d.Name, int16(d.Type), d.Url, d.Room).Scan(&id); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE alerts SET destination = $1 WHERE destination IS NULL AND (SELECT count(*) FROM alert_destinations) = 1", id); err != nil {
				return err
			}
		} else {
			// The address must still be the one that the secret was checked for.
			t, err := tx.Exec(ctx, "UPDATE alert_destinations SET name = $2, type = $3, url = $4, room = $5 WHERE id::text = $1 AND url = $6 AND type = $7", id, d.Name, int16(d.Type), d.Url, d.Room, old.Url, int16(old.Type))
			if err != nil {
				return err
			}
			if t.RowsAffected() == 0 {
				return ErrConflict
			}
		}
		if seal != nil {
			b, err := seal(id)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE alert_destinations SET secret = $2 WHERE id::text = $1", id, b); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, "SELECT "+destinationColumns+" FROM alert_destinations WHERE id::text = $1", id)
		if err != nil {
			return err
		}
		n, err := pgx.CollectExactlyOneRow(rows, scanDestination)
		if err != nil {
			return err
		}
		out = n.AlertDestination
		// The address itself can hold a secret, so the log does not have it.
		return audit(ctx, tx, by, action, d.Name, map[string]string{"type": d.Type.String()})
	}))
}

// DeleteDestination removes a destination and what still waits for it.
func (s *Store) DeleteDestination(ctx context.Context, by Actor, id string) error {
	return translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, "DELETE FROM alert_destinations WHERE id::text = $1 RETURNING name", id).Scan(&name); err != nil {
			return err
		}
		return audit(ctx, tx, by, "destination.delete", name, map[string]string{})
	}))
}

// DestinationResult stores how the last delivery went. problem is empty if it worked.
func (s *Store) DestinationResult(ctx context.Context, id, problem string) error {
	sql := "UPDATE alert_destinations SET last_sent = now(), error = $2 WHERE id::text = $1"
	if problem != "" {
		sql = "UPDATE alert_destinations SET last_failed = now(), error = $2 WHERE id::text = $1"
	}
	_, err := s.db.Exec(ctx, sql, id, problem)
	return err
}

// AlertEvent waits for delivery.
type AlertEvent struct {
	ID, Destination string
	Body            []byte
	At              time.Time
	Attempts        int // including the one that is about to happen
}

// DueAlertEvents reserves events for one replica, as DueWebhookEvents does.
func (s *Store) DueAlertEvents(ctx context.Context, lease time.Duration, limit int) ([]AlertEvent, error) {
	rows, err := s.db.Query(ctx, `UPDATE alert_events SET attempts = attempts + 1, next_try = now() + $1::interval
		WHERE id IN (SELECT id FROM alert_events WHERE next_try <= now() ORDER BY at LIMIT $2 FOR UPDATE SKIP LOCKED) RETURNING id::text, destination::text, body::text, at, attempts`, lease, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (e AlertEvent, err error) {
		var body string
		err = row.Scan(&e.ID, &e.Destination, &body, &e.At, &e.Attempts)
		e.Body = []byte(body)
		return e, err
	})
}

// AlertEventDone removes an event.
func (s *Store) AlertEventDone(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, "DELETE FROM alert_events WHERE id::text = $1", id)
	return err
}

// AlertEventRetry sets when to try again.
func (s *Store) AlertEventRetry(ctx context.Context, id string, after time.Duration) error {
	_, err := s.db.Exec(ctx, "UPDATE alert_events SET next_try = now() + $2::interval WHERE id::text = $1", id, after)
	return err
}

// queueAlert stores a message for the destination of an alert. It reports whether
// there is one that wants it.
func queueAlert(ctx context.Context, tx pgx.Tx, b *AlertBody) (bool, error) {
	if len(b.Items) > maxAlertItems {
		b.Items, b.More = b.Items[:maxAlertItems], len(b.Items)-maxAlertItems
	}
	j, err := json.Marshal(b)
	if err != nil {
		return false, err
	}
	t, err := tx.Exec(ctx, `INSERT INTO alert_events (destination, body) SELECT destination, $2 FROM alerts a WHERE kind = $1 AND enabled AND destination IS NOT NULL
		AND (SELECT count(*) FROM alert_events e WHERE e.destination = a.destination) < $3`, int16(b.Kind), j, maxAlertQueue)
	return t.RowsAffected() > 0, err
}

// modeChanged queues an alert if a change ends restrictive mode for a place. before
// has the settings from before the change.
func modeChanged(ctx context.Context, tx pgx.Tx, by Actor, before []*apiv1.ModeSetting, m *apiv1.ModeSetting) error {
	after := slices.DeleteFunc(slices.Clone(before), func(o *apiv1.ModeSetting) bool {
		return o.Cluster == m.Cluster && o.Namespace == m.Namespace && o.GetWorkload().GetKind() == m.GetWorkload().GetKind() && o.GetWorkload().GetName() == m.GetWorkload().GetName()
	})
	if m.Mode != apiv1.Mode_MODE_UNSPECIFIED {
		after = append(after, m)
	}
	place := &rules.Subject{Cluster: m.Cluster, Namespace: m.Namespace, Workload: rules.Workload{Kind: m.GetWorkload().GetKind(), Name: m.GetWorkload().GetName()}}
	mode := func(l []*apiv1.ModeSetting) (rules.Mode, error) {
		p := &policy.Policy{}
		for _, x := range l {
			c, err := convert.Mode(x)
			if err != nil {
				return "", err
			}
			p.Modes = append(p.Modes, c)
		}
		return p.Mode(place, rules.Permissive), nil
	}
	a, err := mode(before)
	if err != nil {
		return err
	}
	b, err := mode(after)
	if err != nil || a != rules.Restrictive || b == rules.Restrictive {
		return err
	}
	_, err = queueAlert(ctx, tx, &AlertBody{Kind: apiv1.AlertKind_ALERT_KIND_RESTRICTIVE_OFF, Items: []AlertItem{{Cluster: m.Cluster, Namespace: m.Namespace, Workload: m.GetWorkload().GetName(), By: by.Name, Mode: string(b)}}})
	return err
}

// CheckAlerts looks for everything that somebody wants to hear about and queues it.
// Only one replica does this at a time.
func (s *Store) CheckAlerts(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var mine bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", int64(alertLock)).Scan(&mine); err != nil || !mine {
			return err
		}
		var repeat time.Duration
		var now, watching time.Time
		if err := tx.QueryRow(ctx, "UPDATE alert_state SET since = CASE WHEN checked_at < now() - $1::interval THEN now() ELSE since END, checked_at = now() RETURNING repeat_after, now(), since", maxAlertGap).Scan(&repeat, &now, &watching); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT kind, threshold FROM alerts WHERE enabled AND destination IS NOT NULL ORDER BY kind")
		if err != nil {
			return err
		}
		limits := map[apiv1.AlertKind]int32{}
		var kind int16
		var limit int32
		if _, err := pgx.ForEachRow(rows, []any{&kind, &limit}, func() error { limits[apiv1.AlertKind(kind)] = limit; return nil }); err != nil {
			return err
		}
		for k, find := range map[apiv1.AlertKind]func(limit int32) ([]AlertItem, error){
			apiv1.AlertKind_ALERT_KIND_REQUEST_WAITING: func(l int32) ([]AlertItem, error) { return waitingRequests(ctx, tx, l, repeat) },
			apiv1.AlertKind_ALERT_KIND_AGENT_SILENT:    func(l int32) ([]AlertItem, error) { return silentAgents(ctx, tx, l, repeat, watching) },
			apiv1.AlertKind_ALERT_KIND_DENIED_JUMP:     func(l int32) ([]AlertItem, error) { return manyDenied(ctx, tx, l, repeat) },
			apiv1.AlertKind_ALERT_KIND_RULE_ENDING: func(l int32) ([]AlertItem, error) {
				return endingRules(ctx, tx, time.Duration(l)*time.Second, now)
			},
		} {
			l, ok := limits[k]
			if !ok {
				continue
			}
			items, err := find(l)
			if err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
			if len(items) == 0 {
				continue
			}
			subjects := make([]string, len(items))
			for i := range items {
				subjects[i] = items[i].subject
			}
			queued, err := queueAlert(ctx, tx, &AlertBody{Kind: k, Items: items})
			if err != nil {
				return err
			}
			if !queued {
				continue // the queue is full; the next round tries again
			}
			if _, err := tx.Exec(ctx, "INSERT INTO alert_sent SELECT $1, unnest($2::text[]), now() ON CONFLICT (kind, subject) DO UPDATE SET at = now()", int16(k), subjects); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, "DELETE FROM alert_sent WHERE at < now() - $1::interval", alertMemory)
		return err
	})
}

// An alert is repeated only if the thing happened again after the last one, and not
// before the time for repeats is over. The queries below have the same condition: "s"
// is the last alert, $2 the time.
const notYet = "(s.at IS NULL OR s.at < now() - $2::interval AND s.at < "

func waitingRequests(ctx context.Context, tx pgx.Tx, limit int32, repeat time.Duration) ([]AlertItem, error) {
	const subject = "cluster || '/' || namespace || '/' || workload_kind || '/' || workload_name"
	rows, err := tx.Query(ctx, `SELECT w.* FROM (SELECT `+subject+` AS subject, cluster, namespace, workload_name, count(*) AS n, min(first_seen) AS first, max(last_seen) AS last,
			array_agg(peer ORDER BY last_seen DESC, id) AS peers, array_agg(port ORDER BY last_seen DESC, id) AS ports, array_agg(direction ORDER BY last_seen DESC, id) AS directions
		FROM requests WHERE state = 1 AND first_seen <= now() - make_interval(secs => $1) GROUP BY cluster, namespace, workload_kind, workload_name) w
		LEFT JOIN alert_sent s ON s.kind = 1 AND s.subject = w.subject WHERE `+notYet+`w.last) ORDER BY w.first`, float64(limit), repeat)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (i AlertItem, err error) {
		var first, last time.Time
		var peers []string
		var ports, directions []int32
		err = row.Scan(&i.subject, &i.Cluster, &i.Namespace, &i.Workload, &i.Count, &first, &last, &peers, &ports, &directions)
		i.Since = &first
		for k, p := range peers[:min(len(peers), 3)] {
			in, way := apiv1.Direction(directions[k]) == apiv1.Direction_DIRECTION_INGRESS, "to "
			if in {
				way = "from "
			}
			i.To = append(i.To, way+hold.PeerText(p, uint32(ports[k]), in))
		}
		return i, err
	})
}

func silentAgents(ctx context.Context, tx pgx.Tx, limit int32, repeat time.Duration, watching time.Time) ([]AlertItem, error) {
	rows, err := tx.Query(ctx, `SELECT a.identity, a.cluster, a.last_seen FROM agents a LEFT JOIN alert_sent s ON s.kind = 2 AND s.subject = a.identity
		WHERE greatest(a.last_seen, $3) <= now() - make_interval(secs => $1) AND a.last_seen > now() - interval '7 days' AND `+notYet+`a.last_seen) ORDER BY a.cluster, a.identity`, float64(limit), repeat, watching)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (i AlertItem, err error) {
		var last time.Time
		err = row.Scan(&i.subject, &i.Cluster, &last)
		i.Agent, i.Since = AgentName(i.subject), &last
		return i, err
	})
}

// AgentName is what people call an agent: its node, or the UID of the pod it is in.
func AgentName(identity string) string {
	p := strings.Split(identity, "/")
	if len(p) < 2 {
		return identity
	}
	return p[len(p)-2]
}

func manyDenied(ctx context.Context, tx pgx.Tx, limit int32, repeat time.Duration) ([]AlertItem, error) {
	// The last hour counts for ten more minutes, because agents report a little later.
	rows, err := tx.Query(ctx, `SELECT d.* FROM (SELECT DISTINCT ON (1) cluster || '/' || namespace || '/' || workload_kind || '/' || workload_name AS subject, cluster, namespace, workload_name, sum(count)::bigint AS n, hour, max(last_seen) AS last
		FROM connections WHERE verdict = $3 AND hour >= date_trunc('hour', now() - interval '10 minutes') GROUP BY cluster, namespace, workload_kind, workload_name, hour HAVING sum(count) >= $1 ORDER BY 1, hour DESC) d
		LEFT JOIN alert_sent s ON s.kind = 3 AND s.subject = d.subject WHERE `+notYet+`d.last) ORDER BY d.n DESC, d.subject`, int64(limit), repeat, int16(apiv1.Verdict_VERDICT_DENIED))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (i AlertItem, err error) {
		var hour, last time.Time
		err = row.Scan(&i.subject, &i.Cluster, &i.Namespace, &i.Workload, &i.Count, &hour, &last)
		i.Since = &hour
		return i, err
	})
}

// endingRules leaves out rules that were made for less time than the limit: whoever
// allows something for an hour knows that it ends today.
func endingRules(ctx context.Context, tx pgx.Tx, limit time.Duration, now time.Time) ([]AlertItem, error) {
	rows, err := tx.Query(ctx, "SELECT "+ruleColumns+" FROM rules")
	if err != nil {
		return nil, err
	}
	l, err := pgx.CollectRows(rows, scanRule)
	if err != nil {
		return nil, err
	}
	var out []AlertItem
	for _, r := range l {
		end := r.GetExpiresAt().AsTime()
		if r.ExpiresAt == nil || !end.After(now) || end.Sub(now) > limit || end.Sub(r.UpdatedAt.AsTime()) <= limit {
			continue
		}
		i := AlertItem{subject: fmt.Sprintf("%s/%d", r.Id, end.Unix()), Rule: r.Name, Cluster: r.GetScope().GetCluster(), Namespace: r.GetScope().GetNamespace(), Workload: r.GetScope().GetWorkload().GetName(), Until: &end}
		var known bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM alert_sent WHERE kind = 5 AND subject = $1)", i.subject).Scan(&known); err != nil {
			return nil, err
		}
		if !known {
			out = append(out, i)
		}
	}
	slices.SortFunc(out, func(a, b AlertItem) int { return a.Until.Compare(*b.Until) })
	return out, nil
}
