package store

import (
	"bytes"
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
	ID       string `json:"id"`
	Name     string `json:"name"`
	Revision int64  `json:"revision"`
	Reason   string `json:"reason,omitempty"`
	Source   string `json:"source,omitempty"`
}

// CreateRule adds a rule and returns it with its ID.
func (s *Store) CreateRule(ctx context.Context, by Actor, r *apiv1.Rule) (out *apiv1.Rule, err error) {
	return out, s.changeRules(ctx, by, r.GetScope().GetCluster(), func(tx pgx.Tx) error {
		out, err = create(ctx, tx, by, r)
		return err
	})
}

// changeRules runs fn and then closes the requests that the rules now cover.
func (s *Store) changeRules(ctx context.Context, by Actor, cluster string, fn func(pgx.Tx) error) error {
	return s.change(ctx, Change{RulesChanged, cluster}, func(tx pgx.Tx) error {
		if err := lockForRules(ctx, tx); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		return closeCovered(ctx, tx, by)
	})
}

func ruleTarget(r *apiv1.Rule) string {
	return r.GetScope().GetCluster() + "/" + r.GetScope().GetNamespace() + "/" + r.Name
}

func create(ctx context.Context, tx pgx.Tx, by Actor, r *apiv1.Rule) (*apiv1.Rule, error) {
	body, err := encode(r)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, "INSERT INTO rules (name, cluster, namespace, body, author, source, revision) VALUES ($1, $2, $3, $4, $5, $6, 1) RETURNING "+ruleColumns,
		r.Name, r.GetScope().GetCluster(), r.GetScope().GetNamespace(), body, by.Name, by.Source)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectExactlyOneRow(rows, scanRule)
	if err != nil {
		return nil, err
	}
	if err := addRevision(ctx, tx, out.Id, 1, by, nil, body); err != nil {
		return nil, err
	}
	return out, audit(ctx, tx, by, "rule.create", ruleTarget(r), ruleDetail{out.Id, r.Name, 1, by.Reason, by.Source})
}

func addRevision(ctx context.Context, tx pgx.Tx, id string, rev int64, by Actor, before, after []byte) error {
	_, err := tx.Exec(ctx, "INSERT INTO rule_revisions (rule_id, revision, author, reason, before, after) VALUES ($1, $2, $3, $4, $5, $6)", id, rev, by.Name, by.Reason, before, after)
	return err
}

// UpdateRule replaces a rule. r.Revision must be the revision that the author saw,
// so that nobody overwrites a change without knowing about it.
func (s *Store) UpdateRule(ctx context.Context, by Actor, r *apiv1.Rule) (out *apiv1.Rule, err error) {
	// The rule may move from one cluster to another, so all of them must look.
	return out, s.changeRules(ctx, by, "", func(tx pgx.Tx) error {
		out, err = update(ctx, tx, by, r)
		return err
	})
}

func update(ctx context.Context, tx pgx.Tx, by Actor, r *apiv1.Rule) (*apiv1.Rule, error) {
	body, err := encode(r)
	if err != nil {
		return nil, err
	}
	old, err := getRule(ctx, tx, r.Id, "FOR UPDATE")
	if err != nil {
		return nil, err
	}
	if old.Revision != r.Revision {
		return nil, ErrConflict
	}
	before, err := encode(old)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, "UPDATE rules SET name = $2, cluster = $3, namespace = $4, body = $5, author = $6, source = $7, revision = revision + 1, updated_at = now() WHERE id::text = $1 RETURNING "+ruleColumns,
		r.Id, r.Name, r.GetScope().GetCluster(), r.GetScope().GetNamespace(), body, by.Name, by.Source)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectExactlyOneRow(rows, scanRule)
	if err != nil {
		return nil, err
	}
	if err := addRevision(ctx, tx, r.Id, out.Revision, by, before, body); err != nil {
		return nil, err
	}
	return out, audit(ctx, tx, by, "rule.update", ruleTarget(r), ruleDetail{r.Id, r.Name, out.Revision, by.Reason, by.Source})
}

// Imported is the result of an import.
type Imported struct {
	Created, Updated []string
	Unchanged        int
}

var errDryRun = errors.New("dry run")

// Import creates or updates rules by cluster, namespace and name, and sets modes.
// Everything happens in one transaction. A dry run goes the same way and is then
// undone, so it finds the same errors.
func (s *Store) Import(ctx context.Context, by Actor, rs []*apiv1.Rule, ms []*apiv1.ModeSetting, es []*apiv1.ExemptionSetting, dry bool) (*Imported, error) {
	out := &Imported{}
	err := s.changeRules(ctx, by, "", func(tx pgx.Tx) error {
		for _, r := range rs {
			var id string
			err := tx.QueryRow(ctx, "SELECT id::text FROM rules WHERE cluster = $1 AND namespace = $2 AND name = $3 FOR UPDATE", r.GetScope().GetCluster(), r.GetScope().GetNamespace(), r.Name).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				if _, err := create(ctx, tx, by, r); err != nil {
					return err
				}
				out.Created = append(out.Created, ruleTarget(r))
				continue
			}
			if err != nil {
				return err
			}
			old, err := getRule(ctx, tx, id, "")
			if err != nil {
				return err
			}
			a, err := encode(old)
			if err != nil {
				return err
			}
			b, err := encode(r)
			if err != nil {
				return err
			}
			if bytes.Equal(a, b) {
				out.Unchanged++
				continue
			}
			n := proto.Clone(r).(*apiv1.Rule)
			n.Id, n.Revision = id, old.Revision
			if _, err := update(ctx, tx, by, n); err != nil {
				return err
			}
			out.Updated = append(out.Updated, ruleTarget(r))
		}
		for _, m := range ms {
			if err := setMode(ctx, tx, by, m); err != nil {
				return err
			}
		}
		for _, e := range es {
			if err := setExemption(ctx, tx, by, e, false); err != nil {
				return err
			}
		}
		if dry {
			return errDryRun
		}
		return nil
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return out, err
}

// DeleteRule removes a rule. Its history stays.
func (s *Store) DeleteRule(ctx context.Context, by Actor, id string, revision int64) error {
	return s.change(ctx, Change{Topic: RulesChanged}, func(tx pgx.Tx) error {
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
		if err := addRevision(ctx, tx, id, revision+1, by, before, nil); err != nil {
			return err
		}
		return audit(ctx, tx, by, "rule.delete", ruleTarget(old), ruleDetail{id, old.Name, revision + 1, by.Reason, by.Source})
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
	return modes(ctx, s.db, cluster)
}

func modes(ctx context.Context, q querier, cluster string) ([]*apiv1.ModeSetting, error) {
	rows, err := q.Query(ctx, "SELECT cluster, namespace, workload_kind, workload_name, mode FROM modes WHERE $1 = '' OR cluster IN ('', $1) ORDER BY 1, 2, 3, 4", cluster)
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
	return s.change(ctx, Change{RulesChanged, m.Cluster}, func(tx pgx.Tx) error { return setMode(ctx, tx, by, m) })
}

func setMode(ctx context.Context, tx pgx.Tx, by Actor, m *apiv1.ModeSetting) error {
	w := m.GetWorkload()
	target := m.Cluster + "/" + m.Namespace + "/" + w.GetKind() + "/" + w.GetName()
	before, err := modes(ctx, tx, m.Cluster)
	if err != nil {
		return err
	}
	if m.Mode == apiv1.Mode_MODE_UNSPECIFIED {
		_, err = tx.Exec(ctx, "DELETE FROM modes WHERE cluster = $1 AND namespace = $2 AND workload_kind = $3 AND workload_name = $4", m.Cluster, m.Namespace, w.GetKind(), w.GetName())
	} else {
		if _, err := convert.Mode(m); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO modes VALUES ($1, $2, $3, $4, $5) ON CONFLICT (cluster, namespace, workload_kind, workload_name) DO UPDATE SET mode = excluded.mode",
			m.Cluster, m.Namespace, w.GetKind(), w.GetName(), int16(m.Mode))
	}
	if err != nil {
		return err
	}
	if err := modeChanged(ctx, tx, by, before, m); err != nil {
		return err
	}
	return audit(ctx, tx, by, "mode.set", target, map[string]string{"mode": m.Mode.String(), "reason": by.Reason})
}
