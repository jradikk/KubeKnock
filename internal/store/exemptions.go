package store

import (
	"context"

	"github.com/jackc/pgx/v5"

	"kubeknock/internal/convert"
	apiv1 "kubeknock/internal/gen/api/v1"
)

// Exemptions returns the settings of built-in exemptions for a cluster, or all of
// them for "".
func (s *Store) Exemptions(ctx context.Context, cluster string) ([]*apiv1.ExemptionSetting, error) {
	rows, err := s.db.Query(ctx, "SELECT exemption, cluster, namespace, workload_kind, workload_name, enabled FROM exemptions WHERE $1 = '' OR cluster IN ('', $1) ORDER BY 1, 2, 3, 4, 5", cluster)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.ExemptionSetting, error) {
		e, w := &apiv1.ExemptionSetting{}, &apiv1.Workload{}
		if err := row.Scan(&e.Exemption, &e.Cluster, &e.Namespace, &w.Kind, &w.Name, &e.Enabled); err != nil {
			return nil, err
		}
		if w.Name != "" {
			e.Workload = w
		}
		return e, nil
	})
}

// SetExemption stores or removes a setting.
func (s *Store) SetExemption(ctx context.Context, by Actor, e *apiv1.ExemptionSetting, remove bool) error {
	return s.change(ctx, Change{RulesChanged, e.Cluster}, func(tx pgx.Tx) error { return setExemption(ctx, tx, by, e, remove) })
}

func setExemption(ctx context.Context, tx pgx.Tx, by Actor, e *apiv1.ExemptionSetting, remove bool) error {
	if _, err := convert.Exemption(e); err != nil {
		return err
	}
	w, state := e.GetWorkload(), "off"
	if e.Enabled {
		state = "on"
	}
	var err error
	if remove {
		state = "removed"
		_, err = tx.Exec(ctx, "DELETE FROM exemptions WHERE exemption = $1 AND cluster = $2 AND namespace = $3 AND workload_kind = $4 AND workload_name = $5", e.Exemption, e.Cluster, e.Namespace, w.GetKind(), w.GetName())
	} else {
		_, err = tx.Exec(ctx, "INSERT INTO exemptions VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (exemption, cluster, namespace, workload_kind, workload_name) DO UPDATE SET enabled = excluded.enabled",
			e.Exemption, e.Cluster, e.Namespace, w.GetKind(), w.GetName(), e.Enabled)
	}
	if err != nil {
		return err
	}
	return audit(ctx, tx, by, "exemption.set", e.Cluster+"/"+e.Namespace+"/"+w.GetKind()+"/"+w.GetName(), map[string]string{"exemption": e.Exemption, "state": state, "reason": by.Reason})
}
