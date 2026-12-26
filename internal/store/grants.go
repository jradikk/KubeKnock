package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	"kubeknock/internal/access"
)

// Grant is a role for a user or a group.
type Grant struct {
	Kind, Subject string // Kind is "user" or "group"
	access.Grant
}

func (g *Grant) target() string { return g.Kind + "/" + g.Subject }

// Grants returns all grants.
func (s *Store) Grants(ctx context.Context) ([]Grant, error) {
	return s.grants(ctx, "SELECT kind, subject, cluster, namespace, role FROM grants ORDER BY 1, 2, 3, 4")
}

// GrantsFor returns the grants of a user, those of the groups included. It is asked
// for each request, so a removed grant ends at once.
func (s *Store) GrantsFor(ctx context.Context, user string, groups []string) ([]access.Grant, error) {
	if groups == nil {
		groups = []string{}
	}
	l, err := s.grants(ctx, "SELECT kind, subject, cluster, namespace, role FROM grants WHERE kind = 'user' AND subject = $1 OR kind = 'group' AND subject = ANY($2)", user, groups)
	out := make([]access.Grant, len(l))
	for i := range l {
		out[i] = l[i].Grant
	}
	return out, err
}

func (s *Store) grants(ctx context.Context, sql string, args ...any) ([]Grant, error) {
	rows, err := s.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (g Grant, err error) {
		var r int16
		err = row.Scan(&g.Kind, &g.Subject, &g.Cluster, &g.Namespace, &r)
		g.Role = access.Role(r)
		return g, err
	})
}

// PutGrant sets the role of a user or group for a place. access.None removes it.
func (s *Store) PutGrant(ctx context.Context, by Actor, g *Grant) error {
	return translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if g.Role == access.None {
			t, err := tx.Exec(ctx, "DELETE FROM grants WHERE kind = $1 AND subject = $2 AND cluster = $3 AND namespace = $4", g.Kind, g.Subject, g.Cluster, g.Namespace)
			if err != nil {
				return err
			}
			if t.RowsAffected() == 0 {
				return ErrNotFound
			}
		} else if _, err := tx.Exec(ctx, "INSERT INTO grants (kind, subject, cluster, namespace, role) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (kind, subject, cluster, namespace) DO UPDATE SET role = excluded.role",
			g.Kind, g.Subject, g.Cluster, g.Namespace, int16(g.Role)); err != nil {
			return err
		}
		return audit(ctx, tx, by, "grant.set", g.target(), map[string]string{"role": g.Role.String(), "cluster": g.Cluster, "namespace": g.Namespace, "reason": by.Reason})
	}))
}
