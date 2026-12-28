package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"kubeknock/internal/access"
	"kubeknock/internal/convert"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/hold"
	"kubeknock/internal/rules"
)

var (
	// ErrGrouped means that the item stands for many destinations.
	ErrGrouped = errors.New("this item stands for many destinations, so there is no single rule for it")
	// ErrOtherSide means that no rule can be made for the peer.
	ErrOtherSide = errors.New("the other side is not a known workload of this cluster")
)

const pending = int16(apiv1.RequestState_REQUEST_STATE_PENDING)

// Attempt counts connections of one workload that no rule covered.
type Attempt struct {
	Subject     rules.Subject // from the inventory, never from the agent
	Direction   apiv1.Direction
	Protocol    apiv1.Protocol
	Port        uint32
	Peer        *apiv1.PeerInfo // nil: more destinations
	Process     string          // of the last one, if known
	Count       uint64
	First, Last time.Time
}

func (a *Attempt) conn() (*rules.Conn, error) {
	return withProcess(a.Process)(convert.Conn(a.Direction, a.Protocol, a.Port, a.Peer))
}

// A rule and a request that are written at the same moment must see each other, or
// the request would stay open although the rule covers it. So writers of rules
// exclude everybody, and writers of requests only those of the same cluster.
func lockForRules(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('requests', 0))")
	return err
}

func lockForAttempts(ctx context.Context, tx pgx.Tx, cluster string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended('requests', 0)), pg_advisory_xact_lock(hashtextextended('requests/' || $1, 0))", cluster)
	return err
}

// ruleSets compiles the rules of clusters when they are first needed.
type ruleSets struct {
	tx    pgx.Tx
	now   time.Time
	rules map[string][]rules.Rule
	sets  map[string]*rules.Set // by subject
}

func (s *ruleSets) match(ctx context.Context, sub *rules.Subject, c *rules.Conn) (*rules.Rule, error) {
	key := fmt.Sprintf("%q %q %q %q %q %q", sub.Cluster, sub.Namespace, sub.ServiceAccount, sub.Workload.Kind, sub.Workload.Name, sub.Labels)
	if set := s.sets[key]; set != nil {
		return set.Match(c, s.now), nil
	}
	all, ok := s.rules[sub.Cluster]
	if !ok {
		rows, err := s.tx.Query(ctx, "SELECT "+ruleColumns+" FROM rules WHERE cluster IN ('', $1)", sub.Cluster)
		if err != nil {
			return nil, err
		}
		list, err := pgx.CollectRows(rows, scanRule)
		if err != nil {
			return nil, err
		}
		for _, p := range list {
			r, err := convert.Rule(p)
			if err != nil {
				return nil, err
			}
			all = append(all, r)
		}
		if s.rules == nil {
			s.rules = map[string][]rules.Rule{}
		}
		s.rules[sub.Cluster] = all
	}
	set, err := rules.Compile(all, sub)
	if err != nil {
		return nil, err
	}
	if s.sets == nil {
		s.sets = map[string]*rules.Set{}
	}
	s.sets[key] = set
	return set.Match(c, s.now), nil
}

// AddAttempts stores attempts, merging them into the pending request of the same
// workload, peer and port if there is one.
func (s *Store) AddAttempts(ctx context.Context, cluster string, list []Attempt) error {
	return s.change(ctx, Change{RequestsChanged, cluster}, func(tx pgx.Tx) error {
		if err := lockForAttempts(ctx, tx, cluster); err != nil {
			return err
		}
		sets := &ruleSets{tx: tx, now: time.Now()}
		for i := range list {
			if err := addAttempt(ctx, tx, sets, &list[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

func addAttempt(ctx context.Context, tx pgx.Tx, sets *ruleSets, a *Attempt) error {
	peer := ""
	var c *rules.Conn
	if a.Peer != nil {
		var err error
		if c, err = a.conn(); err != nil {
			return err
		}
		spec := hold.PeerSpecOf(&c.Peer)
		peer = hold.PeerName(&spec)
	}
	done, err := countAttempt(ctx, tx, a, peer)
	if err != nil || done {
		return err
	}
	if peer != "" {
		// The agent may not have the newest rules yet.
		if r, err := sets.match(ctx, &a.Subject, c); err != nil || r != nil {
			return err
		}
		var n int
		w := a.Subject.Workload
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM requests WHERE state = 1 AND cluster = $1 AND namespace = $2 AND workload_kind = $3 AND workload_name = $4", a.Subject.Cluster, a.Subject.Namespace, w.Kind, w.Name).Scan(&n); err != nil {
			return err
		}
		if n >= hold.MaxPending {
			peer = ""
			if done, err := countAttempt(ctx, tx, a, peer); err != nil || done {
				return err
			}
		}
	}
	info, err := proto.Marshal(peerInfo(a))
	if err != nil {
		return err
	}
	proto, port := a.Protocol, a.Port
	if peer == "" {
		proto, port = 0, 0
	}
	labels := a.Subject.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO requests (cluster, namespace, workload_kind, workload_name, direction, protocol, port, peer, peer_info, service_account, labels, attempts, first_seen, last_seen, process)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id::text`,
		a.Subject.Cluster, a.Subject.Namespace, a.Subject.Workload.Kind, a.Subject.Workload.Name, int16(a.Direction), int16(proto), int32(port), peer, info, a.Subject.ServiceAccount, labels, int64(a.Count), a.First, a.Last, a.Process).Scan(&id)
	if err != nil {
		return err
	}
	return announce(ctx, tx, RequestCreated, id)
}

func peerInfo(a *Attempt) *apiv1.PeerInfo {
	if a.Peer == nil {
		return &apiv1.PeerInfo{}
	}
	return a.Peer
}

// countAttempt adds to a pending request, if there is one.
func countAttempt(ctx context.Context, tx pgx.Tx, a *Attempt, peer string) (bool, error) {
	info, err := proto.Marshal(peerInfo(a))
	if err != nil {
		return false, err
	}
	protocol, port := a.Protocol, a.Port
	if peer == "" {
		protocol, port = 0, 0
	}
	t, err := tx.Exec(ctx, `UPDATE requests SET attempts = attempts + $9, first_seen = least(first_seen, $10), last_seen = greatest(last_seen, $11), peer_info = CASE WHEN $12::bytea = ''::bytea THEN peer_info ELSE $12 END, process = $13
		WHERE state = 1 AND cluster = $1 AND namespace = $2 AND workload_kind = $3 AND workload_name = $4 AND direction = $5 AND protocol = $6 AND port = $7 AND peer = $8`,
		a.Subject.Cluster, a.Subject.Namespace, a.Subject.Workload.Kind, a.Subject.Workload.Name, int16(a.Direction), int16(protocol), int32(port), peer, int64(a.Count), a.First, a.Last, info, a.Process)
	return t.RowsAffected() > 0, err
}

type requestRow struct {
	*apiv1.ApprovalRequest
	subject rules.Subject
}

const requestColumns = "id::text, cluster, namespace, workload_kind, workload_name, direction, protocol, port, peer, peer_info, service_account, labels, attempts, first_seen, last_seen, state, decided_by, decided_at, comment, rule_id, process"

func scanRequest(row pgx.CollectableRow) (*requestRow, error) {
	r := &requestRow{ApprovalRequest: &apiv1.ApprovalRequest{Workload: &apiv1.Workload{}, LastPeer: &apiv1.PeerInfo{}}}
	var peer string
	var info []byte
	var first, last time.Time
	var decided *time.Time
	var direction, protocol, state int16
	var port int32
	var attempts int64
	if err := row.Scan(&r.Id, &r.Cluster, &r.Namespace, &r.Workload.Kind, &r.Workload.Name, &direction, &protocol, &port, &peer, &info, &r.subject.ServiceAccount, &r.subject.Labels, &attempts, &first, &last, &state, &r.DecidedBy, &decided, &r.Comment, &r.RuleId, &r.Process); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(info, r.LastPeer); err != nil {
		return nil, err
	}
	r.Direction, r.Protocol, r.Port, r.State = apiv1.Direction(direction), apiv1.Protocol(protocol), uint32(port), apiv1.RequestState(state)
	r.Attempts, r.FirstSeen, r.LastSeen = uint64(attempts), timestamppb.New(first), timestamppb.New(last)
	if decided != nil {
		r.DecidedAt = timestamppb.New(*decided)
	}
	r.subject.Cluster, r.subject.Namespace, r.subject.Workload = r.Cluster, r.Namespace, rules.Workload{Kind: r.Workload.Kind, Name: r.Workload.Name}
	if peer != "" {
		c, err := r.conn()
		if err != nil {
			return nil, err
		}
		spec := hold.PeerSpecOf(&c.Peer)
		r.Peer = convert.FromPeerSpec(&spec)
	}
	return r, nil
}

func (r *requestRow) conn() (*rules.Conn, error) {
	return withProcess(r.Process)(convert.Conn(r.Direction, r.Protocol, r.Port, r.LastPeer))
}

func withProcess(path string) func(*rules.Conn, error) (*rules.Conn, error) {
	return func(c *rules.Conn, err error) (*rules.Conn, error) {
		if err == nil && c.Direction == rules.Egress {
			c.Process = path
		}
		return c, err
	}
}

// visible limits a query to the places of some grants. nil means everything.
const visible = "($%d::text[] IS NULL OR EXISTS (SELECT FROM unnest($%d::text[], $%d::text[]) AS g(c, n) WHERE g.c IN ('', cluster) AND g.n IN ('', namespace)))"

func places(gs []access.Grant) (clusters, namespaces []string) {
	if gs == nil {
		return nil, nil
	}
	clusters, namespaces = []string{}, []string{}
	for _, g := range gs {
		if g.Role >= access.Viewer {
			clusters, namespaces = append(clusters, g.Cluster), append(namespaces, g.Namespace)
		}
	}
	return clusters, namespaces
}

// Requests returns the requests in a state, those with the latest attempts first,
// that somebody with these grants may see. nil means all.
func (s *Store) Requests(ctx context.Context, grants []access.Grant, cluster string, state apiv1.RequestState, limit int) (out []*apiv1.ApprovalRequest, npending int, err error) {
	cs, ns := places(grants)
	rows, err := s.db.Query(ctx, "SELECT "+requestColumns+" FROM requests WHERE ($1 = '' OR cluster = $1) AND state = $2 AND "+fmt.Sprintf(visible, 4, 4, 5)+" ORDER BY last_seen DESC, id LIMIT $3", cluster, int16(state), limit, cs, ns)
	if err != nil {
		return nil, 0, err
	}
	list, err := pgx.CollectRows(rows, scanRequest)
	if err != nil {
		return nil, 0, err
	}
	for _, r := range list {
		out = append(out, r.ApprovalRequest)
	}
	return out, npending, s.db.QueryRow(ctx, "SELECT count(*) FROM requests WHERE state = 1 AND ($1 = '' OR cluster = $1) AND "+fmt.Sprintf(visible, 2, 2, 3), cluster, cs, ns).Scan(&npending)
}

func getRequest(ctx context.Context, q querier, id, lock string) (*requestRow, error) {
	rows, err := q.Query(ctx, "SELECT "+requestColumns+" FROM requests WHERE id::text = $1 "+lock, id)
	if err != nil {
		return nil, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, scanRequest)
	return r, translate(err)
}

// Request returns one request.
func (s *Store) Request(ctx context.Context, id string) (*apiv1.ApprovalRequest, error) {
	r, err := getRequest(ctx, s.db, id, "")
	if err != nil {
		return nil, err
	}
	return r.ApprovalRequest, nil
}

// closeCovered closes every pending request that the rules cover now. Each change of
// rules calls it, so it does not matter how a rule was created.
func closeCovered(ctx context.Context, tx pgx.Tx, by Actor) error {
	rows, err := tx.Query(ctx, "SELECT "+requestColumns+" FROM requests WHERE state = 1 AND peer <> '' FOR UPDATE")
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, scanRequest)
	if err != nil {
		return err
	}
	sets := &ruleSets{tx: tx, now: time.Now()}
	clusters := map[string]bool{}
	for _, r := range list {
		c, err := r.conn()
		if err != nil {
			return err
		}
		m, err := sets.match(ctx, &r.subject, c)
		if err != nil {
			return err
		}
		if m == nil {
			continue
		}
		state := apiv1.RequestState_REQUEST_STATE_ALLOWED
		if m.Action == rules.Deny {
			state = apiv1.RequestState_REQUEST_STATE_DENIED
		}
		if err := closeRequest(ctx, tx, by, r, state, m.ID); err != nil {
			return err
		}
		clusters[r.Cluster] = true
	}
	for c := range clusters {
		if err := notify(ctx, tx, Change{RequestsChanged, c}); err != nil {
			return err
		}
	}
	return nil
}

func closeRequest(ctx context.Context, tx pgx.Tx, by Actor, r *requestRow, state apiv1.RequestState, rule string) error {
	var peer string
	var port int32
	if err := tx.QueryRow(ctx, `UPDATE requests SET state = $2, decided_by = $3, decided_at = now(), comment = $4, rule_id = $5 WHERE id::text = $1 RETURNING peer, port`,
		r.Id, int16(state), by.Name, by.Reason, rule).Scan(&peer, &port); err != nil {
		return err
	}
	if err := announce(ctx, tx, RequestResolved, r.Id); err != nil {
		return err
	}
	return audit(ctx, tx, by, "request.close", r.Cluster+"/"+r.Namespace+"/"+r.Workload.Kind+"/"+r.Workload.Name,
		map[string]string{"id": r.Id, "state": state.String(), "peer": hold.PeerText(peer, uint32(port), r.Direction == apiv1.Direction_DIRECTION_INGRESS), "direction": r.Direction.String(), "rule": rule, "reason": by.Reason})
}

// Decision is what an approver chose.
type Decision struct {
	Action    apiv1.Action
	ExpiresAt time.Time // zero: never
	BothSides bool
	// May is asked for every rule before it is made. nil allows all.
	May func(*apiv1.Scope) error
}

// Decide creates the rule for a request, which closes it and every other request
// that the rule covers.
func (s *Store) Decide(ctx context.Context, by Actor, id string, d Decision) (out *apiv1.ApprovalRequest, made []*apiv1.Rule, err error) {
	err = s.change(ctx, Change{Topic: RulesChanged}, func(tx pgx.Tx) error {
		if err := lockForRules(ctx, tx); err != nil {
			return err
		}
		q, err := getRequest(ctx, tx, id, "FOR UPDATE")
		if err != nil {
			return err
		}
		if q.State != apiv1.RequestState_REQUEST_STATE_PENDING {
			return fmt.Errorf("%w: the request is closed", ErrConflict)
		}
		if q.Peer == nil {
			return ErrGrouped
		}
		want := []*apiv1.Rule{ruleFor(q)}
		if d.BothSides {
			other := otherSide(q)
			if len(other) == 0 {
				return ErrOtherSide
			}
			want = append(want, other...)
		}
		for i, r := range want {
			r.Name = "approval-" + q.Id[:8]
			if i > 0 {
				r.Name += fmt.Sprintf("-peer%d", i)
			}
			r.Action, r.Reason = d.Action, by.Reason
			if !d.ExpiresAt.IsZero() {
				r.ExpiresAt = timestamppb.New(d.ExpiresAt.Truncate(time.Microsecond))
			}
			if d.May != nil {
				if err := d.May(r.Scope); err != nil {
					return err
				}
			}
			n, err := create(ctx, tx, by, r)
			if err != nil {
				return err
			}
			made = append(made, n)
		}
		if err := closeCovered(ctx, tx, by); err != nil {
			return err
		}
		if q, err = getRequest(ctx, tx, id, ""); err != nil {
			return err
		}
		if q.State == apiv1.RequestState_REQUEST_STATE_PENDING {
			return errors.New("the new rule does not cover its own request")
		}
		out = q.ApprovalRequest
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, made, nil
}

func ruleFor(q *requestRow) *apiv1.Rule {
	return &apiv1.Rule{Scope: &apiv1.Scope{Cluster: q.Cluster, Namespace: q.Namespace, Workload: q.Workload}, Direction: q.Direction, Peer: q.Peer,
		Ports: []*apiv1.Port{{Protocol: q.Protocol, Port: q.Port}}}
}

// otherSide returns the rules that the workloads on the other side need.
func otherSide(q *requestRow) (out []*apiv1.Rule) {
	dir := apiv1.Direction_DIRECTION_INGRESS
	sides := q.LastPeer.GetBackends()
	if q.LastPeer.GetNamespace() != "" {
		sides = []*apiv1.Backend{{Namespace: q.LastPeer.Namespace, Workload: q.LastPeer.Workload, Port: q.Port}}
	}
	if q.Direction == apiv1.Direction_DIRECTION_INGRESS {
		dir = apiv1.Direction_DIRECTION_EGRESS
	}
	self := &apiv1.Peer{Kind: &apiv1.Peer_Workload{Workload: &apiv1.WorkloadRef{Namespace: q.Namespace, Workload: q.Workload}}}
	for _, s := range sides {
		out = append(out, &apiv1.Rule{Scope: &apiv1.Scope{Cluster: q.Cluster, Namespace: s.Namespace, Workload: s.Workload}, Direction: dir, Peer: self,
			Ports: []*apiv1.Port{{Protocol: q.Protocol, Port: s.Port}}})
	}
	return out
}

// Dismiss closes a request without a rule.
func (s *Store) Dismiss(ctx context.Context, by Actor, id string) (out *apiv1.ApprovalRequest, err error) {
	return out, s.change(ctx, Change{Topic: RequestsChanged}, func(tx pgx.Tx) error {
		q, err := getRequest(ctx, tx, id, "FOR UPDATE")
		if err != nil {
			return err
		}
		if q.State != apiv1.RequestState_REQUEST_STATE_PENDING {
			return fmt.Errorf("%w: the request is closed", ErrConflict)
		}
		if err := closeRequest(ctx, tx, by, q, apiv1.RequestState_REQUEST_STATE_DISMISSED, ""); err != nil {
			return err
		}
		if q, err = getRequest(ctx, tx, id, ""); err == nil {
			out = q.ApprovalRequest
		}
		return err
	})
}

// PendingByWorkload counts the pending requests of "namespace/kind/name".
func (s *Store) PendingByWorkload(ctx context.Context, cluster string) (map[string]uint32, error) {
	rows, err := s.db.Query(ctx, "SELECT namespace || '/' || workload_kind || '/' || workload_name, count(*) FROM requests WHERE state = 1 AND cluster = $1 GROUP BY 1", cluster)
	if err != nil {
		return nil, err
	}
	out := map[string]uint32{}
	var k string
	var n int64
	_, err = pgx.ForEachRow(rows, []any{&k, &n}, func() error { out[k] = uint32(n); return nil })
	return out, err
}
