package store

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"kubeknock/internal/access"
	"kubeknock/internal/convert"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/rules"
)

const (
	// maxPeers limits the separate peers of a workload in one hour. Clients from the
	// internet could otherwise fill the database.
	maxPeers = 1000
	// maxAge of a report. Agents keep their counts while the server is away.
	maxAge = 7 * 24 * time.Hour
	// recentStep and recentAge are for the numbers of the last hour.
	recentStep = 5 * time.Minute
	recentAge  = 2 * time.Hour
	// maxStats is how many groups of connections one question reads.
	maxStats = 20_000
	// BuiltinPrefix starts the ID of every built-in rule.
	BuiltinPrefix = "builtin/"
)

// Connections counts connections for the statistics.
type Connections struct {
	Attempt
	Verdict apiv1.Verdict
	Rule    string
	peer    string
	hour    time.Time
}

// AddConnections adds to the counts.
func (s *Store) AddConnections(ctx context.Context, cluster string, list []Connections) error {
	now := time.Now()
	list = slices.Clone(list)
	for i := range list {
		c := &list[i]
		if c.Peer != nil {
			x, err := c.conn()
			if err != nil {
				return err
			}
			spec := hold.PeerSpecOf(&x.Peer)
			c.peer = hold.PeerName(&spec)
		} else {
			c.Protocol, c.Port = 0, 0
		}
		if c.Last.After(now) || c.Last.Before(now.Add(-maxAge)) { // a wrong clock
			c.Last = now
		}
		if c.First.After(c.Last) || c.First.Before(now.Add(-maxAge)) {
			c.First = c.Last
		}
		c.hour = c.Last.UTC().Truncate(time.Hour)
	}
	// All replicas write in the same order, so they cannot block each other.
	slices.SortFunc(list, func(a, b Connections) int {
		x, y := &a.Subject, &b.Subject
		return cmp.Or(a.hour.Compare(b.hour), strings.Compare(x.Namespace, y.Namespace), strings.Compare(x.Workload.Kind, y.Workload.Kind), strings.Compare(x.Workload.Name, y.Workload.Name),
			cmp.Compare(a.Direction, b.Direction), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Port, b.Port), strings.Compare(a.peer, b.peer), cmp.Compare(a.Verdict, b.Verdict))
	})
	return translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		type group struct {
			hour time.Time
			ns   string
			w    rules.Workload
		}
		peers := map[group]int{}
		var more []Connections
		for i := range list {
			c := &list[i]
			g := group{c.hour, c.Subject.Namespace, c.Subject.Workload}
			n, ok := peers[g]
			if !ok {
				if err := tx.QueryRow(ctx, "SELECT count(*) FROM connections WHERE cluster = $1 AND hour = $2 AND namespace = $3 AND workload_kind = $4 AND workload_name = $5", cluster, g.hour, g.ns, g.w.Kind, g.w.Name).Scan(&n); err != nil {
					return err
				}
			}
			added, err := addConnections(ctx, tx, cluster, c, n >= maxPeers && c.peer != "")
			if err != nil {
				return err
			}
			if added == nil { // no room for another peer
				x := *c
				x.peer, x.Peer, x.Protocol, x.Port = "", nil, 0, 0
				more = append(more, x)
			} else if *added {
				n++
			}
			peers[g] = n
		}
		for i := range more {
			if _, err := addConnections(ctx, tx, cluster, &more[i], false); err != nil {
				return err
			}
		}
		return addRecent(ctx, tx, cluster, list, now)
	}))
}

// addRecent counts the connections of the last hours in short steps.
func addRecent(ctx context.Context, tx pgx.Tx, cluster string, list []Connections, now time.Time) error {
	type key struct {
		step    int64
		ns      string
		w       rules.Workload
		verdict apiv1.Verdict
	}
	n := map[key]int64{}
	for i := range list {
		if c := &list[i]; now.Sub(c.Last) < recentAge {
			n[key{c.Last.Truncate(recentStep).Unix(), c.Subject.Namespace, c.Subject.Workload, c.Verdict}] += int64(c.Count)
		}
	}
	keys := slices.SortedFunc(maps.Keys(n), func(a, b key) int { // in the same order on all replicas
		return cmp.Or(cmp.Compare(a.step, b.step), strings.Compare(a.ns, b.ns), strings.Compare(a.w.Kind, b.w.Kind), strings.Compare(a.w.Name, b.w.Name), cmp.Compare(a.verdict, b.verdict))
	})
	for _, k := range keys {
		if _, err := tx.Exec(ctx, `INSERT INTO recent_connections VALUES (to_timestamp($1), $2, $3, $4, $5, $6, $7)
			ON CONFLICT (cluster, hour, namespace, workload_kind, workload_name, verdict) DO UPDATE SET count = recent_connections.count + excluded.count`, k.step, cluster, k.ns, k.w.Kind, k.w.Name, int16(k.verdict), n[k]); err != nil {
			return err
		}
	}
	return nil
}

// addConnections reports whether there is a new row. nil means that one was needed
// but not allowed.
func addConnections(ctx context.Context, tx pgx.Tx, cluster string, c *Connections, full bool) (*bool, error) {
	info, err := proto.Marshal(peerInfo(&c.Attempt))
	if err != nil {
		return nil, err
	}
	labels := c.Subject.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	const set = ` SET count = connections.count + $15, first_seen = least(connections.first_seen, $16), last_seen = greatest(connections.last_seen, $17), peer_info = $11, service_account = $12, labels = $13, rule_id = $14`
	args := []any{c.hour, cluster, c.Subject.Namespace, c.Subject.Workload.Kind, c.Subject.Workload.Name, int16(c.Direction), int16(c.Protocol), int32(c.Port), c.peer, int16(c.Verdict),
		info, c.Subject.ServiceAccount, labels, c.Rule, int64(c.Count), c.First, c.Last}
	added := false
	if full {
		t, err := tx.Exec(ctx, "UPDATE connections"+set+" WHERE hour = $1 AND cluster = $2 AND namespace = $3 AND workload_kind = $4 AND workload_name = $5 AND direction = $6 AND protocol = $7 AND port = $8 AND peer = $9 AND verdict = $10", args...)
		if err != nil || t.RowsAffected() == 0 {
			return nil, err
		}
		return &added, nil
	}
	err = tx.QueryRow(ctx, `INSERT INTO connections (hour, cluster, namespace, workload_kind, workload_name, direction, protocol, port, peer, verdict, peer_info, service_account, labels, rule_id, count, first_seen, last_seen)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		ON CONFLICT (cluster, hour, namespace, workload_kind, workload_name, direction, protocol, port, peer, verdict) DO UPDATE`+set+` RETURNING xmax = 0`, args...).Scan(&added)
	return &added, err
}

// DeleteConnections removes the hours before a time.
func (s *Store) DeleteConnections(ctx context.Context, before time.Time) error {
	if _, err := s.db.Exec(ctx, "DELETE FROM connections WHERE hour < $1", before); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, "DELETE FROM recent_connections WHERE hour < now() - $1::interval", recentAge)
	return err
}

// ConnectionFilter selects connections. Zero values select everything.
type ConnectionFilter struct {
	Grants                       []access.Grant // nil: everything
	Cluster, Namespace, Workload string
	Direction                    apiv1.Direction
	Verdict                      apiv1.Verdict
	Since                        time.Time
	Blocked                      bool // only what restrictive mode would not allow now
	Limit                        int
}

// Connections returns counts for the whole period, the latest first.
func (s *Store) Connections(ctx context.Context, f ConnectionFilter) (out []*apiv1.ConnectionStat, more bool, err error) {
	cs, ns := places(f.Grants)
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT cluster, namespace, workload_kind, workload_name, direction, protocol, port, verdict, peer = '', sum(count)::bigint, min(first_seen), max(last_seen),
			(array_agg(peer_info ORDER BY last_seen DESC))[1], (array_agg(service_account ORDER BY last_seen DESC))[1], (array_agg(labels ORDER BY last_seen DESC))[1], (array_agg(rule_id ORDER BY last_seen DESC))[1]
			FROM connections WHERE ($1 = '' OR cluster = $1) AND ($2 = '' OR namespace = $2) AND ($3 = '' OR strpos(lower(workload_name), lower($3)) > 0) AND ($4 = 0 OR direction = $4) AND ($5 = 0 OR verdict = $5) AND hour >= date_trunc('hour', $6::timestamptz)
			AND `+fmt.Sprintf(visible, 7, 7, 8)+`
			GROUP BY cluster, namespace, workload_kind, workload_name, direction, protocol, port, peer, verdict ORDER BY max(last_seen) DESC, cluster, namespace, workload_kind, workload_name, peer, port LIMIT $9`,
			f.Cluster, f.Namespace, f.Workload, int16(f.Direction), int16(f.Verdict), f.Since, cs, ns, maxStats+1)
		if err != nil {
			return err
		}
		type stat struct {
			*apiv1.ConnectionStat
			sub rules.Subject
		}
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x stat, err error) {
			x.ConnectionStat = &apiv1.ConnectionStat{Workload: &apiv1.Workload{}, LastPeer: &apiv1.PeerInfo{}}
			var dir, pro, verdict int16
			var port int32
			var count int64
			var first, last time.Time
			var info []byte
			var grouped bool
			if err := row.Scan(&x.Cluster, &x.Namespace, &x.Workload.Kind, &x.Workload.Name, &dir, &pro, &port, &verdict, &grouped, &count, &first, &last, &info, &x.sub.ServiceAccount, &x.sub.Labels, &x.RuleId); err != nil {
				return x, err
			}
			x.Direction, x.Protocol, x.Port, x.Verdict, x.Count = apiv1.Direction(dir), apiv1.Protocol(pro), uint32(port), apiv1.Verdict(verdict), uint64(count)
			x.FirstSeen, x.LastSeen = timestamppb.New(first), timestamppb.New(last)
			x.sub.Cluster, x.sub.Namespace, x.sub.Workload = x.Cluster, x.Namespace, rules.Workload{Kind: x.Workload.Kind, Name: x.Workload.Name}
			if grouped {
				x.LastPeer = nil
				return x, nil
			}
			return x, proto.Unmarshal(info, x.LastPeer)
		})
		if err != nil {
			return err
		}
		if len(list) > maxStats {
			list, more = list[:maxStats], true
		}
		sets := &ruleSets{tx: tx, now: time.Now()}
		for _, x := range list {
			builtin := strings.HasPrefix(x.RuleId, BuiltinPrefix)
			blocked := !builtin && x.Verdict != apiv1.Verdict_VERDICT_ALLOWED
			if x.LastPeer != nil {
				c, err := convert.Conn(x.Direction, x.Protocol, x.Port, x.LastPeer)
				if err != nil {
					return err
				}
				spec := hold.PeerSpecOf(&c.Peer)
				x.Peer = convert.FromPeerSpec(&spec)
				r, err := sets.match(ctx, &x.sub, c)
				if err != nil {
					return err
				}
				switch {
				case builtin:
					x.CurrentAction, x.CurrentRuleId = apiv1.Action_ACTION_ALLOW, x.RuleId
				case r != nil:
					x.CurrentRuleId, x.CurrentRuleName = r.ID, r.Name
					if x.CurrentAction = apiv1.Action_ACTION_ALLOW; r.Action == rules.Deny {
						x.CurrentAction = apiv1.Action_ACTION_DENY
					}
				}
				blocked = x.CurrentAction != apiv1.Action_ACTION_ALLOW
			}
			if f.Blocked && !blocked {
				continue
			}
			if len(out) == f.Limit {
				more = true
				break
			}
			out = append(out, x.ConnectionStat)
		}
		return nil
	})
	return out, more, err
}

// Overview fills the numbers about connections.
func (s *Store) Overview(ctx context.Context, grants []access.Grant, cluster string, since time.Time, talkers int) (*apiv1.GetOverviewResponse, error) {
	out := &apiv1.GetOverviewResponse{}
	cs, ns := places(grants)
	table, step := "connections", time.Hour
	if time.Since(since) <= time.Hour+time.Minute { // with the time that the request took
		table, step = "recent_connections", recentStep
	}
	since = since.Truncate(step)
	out.Step = durationpb.New(step)
	where := " FROM " + table + " WHERE ($1 = '' OR cluster = $1) AND hour >= $2 AND " + fmt.Sprintf(visible, 3, 3, 4)
	return out, pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT hour, verdict, sum(count)::bigint"+where+" GROUP BY hour, verdict ORDER BY hour, verdict", cluster, since, cs, ns)
		if err != nil {
			return err
		}
		var hour time.Time
		var verdict int16
		var count int64
		totals := map[apiv1.Verdict]uint64{}
		if _, err := pgx.ForEachRow(rows, []any{&hour, &verdict, &count}, func() error {
			v := apiv1.Verdict(verdict)
			totals[v] += uint64(count)
			out.Hours = append(out.Hours, &apiv1.HourCount{Hour: timestamppb.New(hour), Verdict: v, Count: uint64(count)})
			return nil
		}); err != nil {
			return err
		}
		for _, v := range []apiv1.Verdict{apiv1.Verdict_VERDICT_ALLOWED, apiv1.Verdict_VERDICT_DENIED, apiv1.Verdict_VERDICT_HELD, apiv1.Verdict_VERDICT_OBSERVED} {
			out.Totals = append(out.Totals, &apiv1.VerdictCount{Verdict: v, Count: totals[v]})
		}
		if rows, err = tx.Query(ctx, "SELECT cluster, namespace, workload_kind, workload_name, sum(count)::bigint, coalesce(sum(count) FILTER (WHERE verdict IN (2, 3)), 0)::bigint"+where+" GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC, 1, 2, 3, 4 LIMIT $5", cluster, since, cs, ns, talkers); err != nil {
			return err
		}
		out.TopTalkers, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Talker, error) {
			t := &apiv1.Talker{Workload: &apiv1.Workload{}}
			var stopped int64
			err := row.Scan(&t.Cluster, &t.Namespace, &t.Workload.Kind, &t.Workload.Name, &count, &stopped)
			t.Count, t.Stopped = uint64(count), uint64(stopped)
			return t, err
		})
		return err
	})
}
