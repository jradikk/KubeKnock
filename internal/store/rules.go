package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"kubeknock/internal/convert"
	apiv1 "kubeknock/internal/gen/api/v1"
)

const ruleColumns = "id::text, body, author, source, revision, created_at, updated_at"

func scanRule(row pgx.CollectableRow) (*apiv1.Rule, error) {
	var id, author, source string
	var body []byte
	var rev int64
	var created, updated time.Time
	if err := row.Scan(&id, &body, &author, &source, &rev, &created, &updated); err != nil {
		return nil, err
	}
	r := &apiv1.Rule{}
	if err := proto.Unmarshal(body, r); err != nil {
		return nil, err
	}
	r.Id, r.Author, r.Source, r.Revision, r.CreatedAt, r.UpdatedAt = id, author, source, rev, timestamppb.New(created), timestamppb.New(updated)
	return r, nil
}

// encode validates the rule and drops the fields that the server sets.
func encode(r *apiv1.Rule) ([]byte, error) {
	c := proto.Clone(r).(*apiv1.Rule)
	c.Id, c.Author, c.Source, c.Revision, c.CreatedAt, c.UpdatedAt = "", "", "", 0, nil, nil
	if c.Name == "" {
		return nil, errors.New("a rule needs a name")
	}
	if _, err := convert.Rule(c); err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(c)
}

// Rules returns the rules that can apply in a cluster, or all of them for "".
func (s *Store) Rules(ctx context.Context, cluster string) ([]*apiv1.Rule, error) {
	rows, err := s.db.Query(ctx, "SELECT "+ruleColumns+" FROM rules WHERE $1 = '' OR cluster IN ('', $1) ORDER BY cluster, namespace, name", cluster)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRule)
}

// Rule returns one rule.
func (s *Store) Rule(ctx context.Context, id string) (*apiv1.Rule, error) {
	return getRule(ctx, s.db, id, "")
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func getRule(ctx context.Context, q querier, id, lock string) (*apiv1.Rule, error) {
	rows, err := q.Query(ctx, "SELECT "+ruleColumns+" FROM rules WHERE id::text = $1 "+lock, id)
	if err != nil {
		return nil, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, scanRule)
	return r, translate(err)
}

type ruleDetail struct {
	Name     string `json:"name"`
	Revision int64  `json:"revision"`
	Reason   string `json:"reason,omitempty"`
	Source   string `json:"source,omitempty"`
}

// CreateRule adds a rule and returns it with its ID.
func (s *Store) CreateRule(ctx context.Context, by Actor, r *apiv1.Rule) (*apiv1.Rule, error) {
	body, err := encode(r)
	if err != nil {
		return nil, err
	}
	cl, ns := r.GetScope().GetCluster(), r.GetScope().GetNamespace()
	var out *apiv1.Rule
	err = s.change(ctx, by, "rule.create", cl+"/"+ns+"/"+r.Name, ruleDetail{r.Name, 1, by.Reason, by.Source}, Change{RulesChanged, cl}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "INSERT INTO rules (name, cluster, namespace, body, author, source, revision) VALUES ($1, $2, $3, $4, $5, $6, 1) RETURNING "+ruleColumns,
			r.Name, cl, ns, body, by.Name, by.Source)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, scanRule); err != nil {
			return err
		}
		return addRevision(ctx, tx, out.Id, 1, by, nil, body)
	})
	return out, err
}

func addRevision(ctx context.Context, tx pgx.Tx, id string, rev int64, by Actor, before, after []byte) error {
	_, err := tx.Exec(ctx, "INSERT INTO rule_revisions (rule_id, revision, author, reason, before, after) VALUES ($1, $2, $3, $4, $5, $6)", id, rev, by.Name, by.Reason, before, after)
	return err
}

// UpdateRule replaces a rule. r.Revision must be the revision that the author saw,
// so that nobody overwrites a change without knowing about it.
func (s *Store) UpdateRule(ctx context.Context, by Actor, r *apiv1.Rule) (*apiv1.Rule, error) {
	body, err := encode(r)
	if err != nil {
		return nil, err
	}
	cl, ns := r.GetScope().GetCluster(), r.GetScope().GetNamespace()
	var out *apiv1.Rule
	err = s.change(ctx, by, "rule.update", cl+"/"+ns+"/"+r.Name, ruleDetail{r.Name, r.Revision + 1, by.Reason, by.Source}, Change{Topic: RulesChanged}, func(tx pgx.Tx) error {
		old, err := getRule(ctx, tx, r.Id, "FOR UPDATE")
		if err != nil {
			return err
		}
		if old.Revision != r.Revision {
			return ErrConflict
		}
		before, err := encode(old)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "UPDATE rules SET name = $2, cluster = $3, namespace = $4, body = $5, author = $6, source = $7, revision = revision + 1, updated_at = now() WHERE id::text = $1 RETURNING "+ruleColumns,
			r.Id, r.Name, cl, ns, body, by.Name, by.Source)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, scanRule); err != nil {
			return err
		}
		return addRevision(ctx, tx, r.Id, out.Revision, by, before, body)
	})
	return out, err
}

// DeleteRule removes a rule. Its history stays.
func (s *Store) DeleteRule(ctx context.Context, by Actor, id string, revision int64) error {
	old, err := s.Rule(ctx, id)
	if err != nil {
		return err
	}
	sc := old.GetScope()
	return s.change(ctx, by, "rule.delete", sc.GetCluster()+"/"+sc.GetNamespace()+"/"+old.Name, ruleDetail{old.Name, revision + 1, by.Reason, by.Source}, Change{RulesChanged, sc.GetCluster()}, func(tx pgx.Tx) error {
		old, err := getRule(ctx, tx, id, "FOR UPDATE")
		if err != nil {
			return err
		}
		if old.Revision != revision {
			return ErrConflict
		}
		before, err := encode(old)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM rules WHERE id::text = $1", id); err != nil {
			return err
		}
		return addRevision(ctx, tx, id, revision+1, by, before, nil)
	})
}

// Revision is one step in the history of a rule.
type Revision struct {
	Revision       int64
	Author, Reason string
	At             time.Time
	Before, After  *apiv1.Rule // nil before the creation and after the deletion
}

// History returns every revision of a rule, newest first, also of a deleted one.
func (s *Store) History(ctx context.Context, id string) ([]Revision, error) {
	rows, err := s.db.Query(ctx, "SELECT revision, author, reason, at, before, after FROM rule_revisions WHERE rule_id::text = $1 ORDER BY revision DESC", id)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (v Revision, err error) {
		var b, a []byte
		if err := row.Scan(&v.Revision, &v.Author, &v.Reason, &v.At, &b, &a); err != nil {
			return v, err
		}
		for _, p := range []struct {
			raw []byte
			to  **apiv1.Rule
		}{{b, &v.Before}, {a, &v.After}} {
			if p.raw != nil {
				*p.to = &apiv1.Rule{}
				if err := proto.Unmarshal(p.raw, *p.to); err != nil {
					return v, err
				}
			}
		}
		return v, nil
	})
	if err == nil && len(out) == 0 {
		err = ErrNotFound
	}
	return out, err
}

// Modes returns the mode settings of a cluster, or all of them for "".
func (s *Store) Modes(ctx context.Context, cluster string) ([]*apiv1.ModeSetting, error) {
	rows, err := s.db.Query(ctx, "SELECT cluster, namespace, workload_kind, workload_name, mode FROM modes WHERE $1 = '' OR cluster IN ('', $1) ORDER BY 1, 2, 3, 4", cluster)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.ModeSetting, error) {
		m, w := &apiv1.ModeSetting{}, &apiv1.Workload{}
		if err := row.Scan(&m.Cluster, &m.Namespace, &w.Kind, &w.Name, &m.Mode); err != nil {
			return nil, err
		}
		if w.Name != "" {
			m.Workload = w
		}
		return m, nil
	})
}

// SetMode sets a mode, or removes the setting if the mode is unspecified.
func (s *Store) SetMode(ctx context.Context, by Actor, m *apiv1.ModeSetting) error {
	remove := m.Mode == apiv1.Mode_MODE_UNSPECIFIED
	if !remove {
		if _, err := convert.Mode(m); err != nil {
			return err
		}
	}
	w := m.GetWorkload()
	target := m.Cluster + "/" + m.Namespace + "/" + w.GetKind() + "/" + w.GetName()
	return s.change(ctx, by, "mode.set", target, map[string]string{"mode": m.Mode.String(), "reason": by.Reason}, Change{RulesChanged, m.Cluster}, func(tx pgx.Tx) error {
		if remove {
			_, err := tx.Exec(ctx, "DELETE FROM modes WHERE cluster = $1 AND namespace = $2 AND workload_kind = $3 AND workload_name = $4", m.Cluster, m.Namespace, w.GetKind(), w.GetName())
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO modes VALUES ($1, $2, $3, $4, $5) ON CONFLICT (cluster, namespace, workload_kind, workload_name) DO UPDATE SET mode = excluded.mode",
			m.Cluster, m.Namespace, w.GetKind(), w.GetName(), int16(m.Mode))
		return err
	})
}
