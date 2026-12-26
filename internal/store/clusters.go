package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	agentv1 "kubeknock/internal/gen/agent/v1"
	apiv1 "kubeknock/internal/gen/api/v1"
	"kubeknock/internal/identity"
)

// Cluster is a registered cluster.
type Cluster struct {
	Name, Issuer                                    string
	JWKS                                            json.RawMessage
	AgentNamespace, AgentAccount, ControllerAccount string
}

// Clusters lists all registered clusters.
func (s *Store) Clusters(ctx context.Context) ([]Cluster, error) {
	rows, err := s.db.Query(ctx, "SELECT name, issuer, jwks, agent_namespace, agent_account, controller_account FROM clusters ORDER BY name")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Cluster])
}

// PutCluster registers a cluster, or changes its issuer and keys.
func (s *Store) PutCluster(ctx context.Context, by Actor, c *Cluster) error {
	if _, err := identity.ParseKeys(c.JWKS); err != nil {
		return err
	}
	if _, err := (identity.ID{TrustDomain: "x", Cluster: c.Name, Kind: identity.Controller}).URI(); err != nil {
		return err // the name must fit into certificates
	}
	return s.change(ctx, Change{AccessChanged, c.Name}, func(tx pgx.Tx) error {
		if err := audit(ctx, tx, by, "cluster.put", c.Name, map[string]string{"issuer": c.Issuer, "reason": by.Reason}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO clusters (name, issuer, jwks, agent_namespace, agent_account, controller_account) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (name) DO UPDATE SET issuer = excluded.issuer, jwks = excluded.jwks, agent_namespace = excluded.agent_namespace,
			agent_account = excluded.agent_account, controller_account = excluded.controller_account, updated_at = now()`,
			c.Name, c.Issuer, c.JWKS, c.AgentNamespace, c.AgentAccount, c.ControllerAccount)
		return err
	})
}

// DeleteCluster removes a cluster and its inventory. Its agents are refused from
// now on. Rules stay, because deleting them could widen access elsewhere.
func (s *Store) DeleteCluster(ctx context.Context, by Actor, name string) error {
	return s.change(ctx, Change{AccessChanged, name}, func(tx pgx.Tx) error {
		if err := audit(ctx, tx, by, "cluster.delete", name, map[string]string{"reason": by.Reason}); err != nil {
			return err
		}
		t, err := tx.Exec(ctx, "DELETE FROM clusters WHERE name = $1", name)
		if err == nil && t.RowsAffected() == 0 {
			err = ErrNotFound
		}
		return err
	})
}

// Revoke refuses every certificate that the identity has now.
func (s *Store) Revoke(ctx context.Context, by Actor, id identity.ID) error {
	return s.change(ctx, Change{AccessChanged, id.Cluster}, func(tx pgx.Tx) error {
		if err := audit(ctx, tx, by, "identity.revoke", id.String(), map[string]string{"reason": by.Reason}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO revocations VALUES ($1, now()) ON CONFLICT (identity) DO UPDATE SET issued_before = now()", id.String())
		return err
	})
}

// Revocations maps identities to the time before which certificates are refused.
func (s *Store) Revocations(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.Query(ctx, "SELECT identity, issued_before FROM revocations")
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	var id string
	var t time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &t}, func() error { out[id] = t; return nil })
	return out, err
}

// Inventory is a change to the pods and Services of a cluster.
type Inventory struct {
	Pods            []*agentv1.Pod
	RemovedPods     []string
	Services        []*agentv1.Service
	RemovedServices []*apiv1.ObjectRef
	// Complete means that everything else is gone.
	Complete bool
}

// ApplyInventory stores a change in one transaction.
func (s *Store) ApplyInventory(ctx context.Context, cluster string, inv *Inventory) error {
	return translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// One writer per cluster at a time, or two controllers could mix snapshots.
		var one int
		if err := tx.QueryRow(ctx, "SELECT 1 FROM clusters WHERE name = $1 FOR UPDATE", cluster).Scan(&one); err != nil {
			return err
		}
		b := &pgx.Batch{}
		if inv.Complete {
			b.Queue("DELETE FROM pods WHERE cluster = $1", cluster)
			b.Queue("DELETE FROM services WHERE cluster = $1", cluster)
		}
		for _, p := range inv.Pods {
			body, err := proto.Marshal(p)
			if err != nil {
				return err
			}
			b.Queue("INSERT INTO pods VALUES ($1, $2, $3, $4) ON CONFLICT (cluster, uid) DO UPDATE SET node = excluded.node, body = excluded.body", cluster, p.Uid, p.Node, body)
		}
		if len(inv.RemovedPods) > 0 {
			b.Queue("DELETE FROM pods WHERE cluster = $1 AND uid = ANY($2)", cluster, inv.RemovedPods)
			b.Queue("DELETE FROM agents WHERE cluster = $1 AND split_part(split_part(identity, '/pod/', 2), '/', 1) = ANY($2)", cluster, inv.RemovedPods)
		}
		for _, v := range inv.Services {
			body, err := proto.Marshal(v)
			if err != nil {
				return err
			}
			b.Queue("INSERT INTO services VALUES ($1, $2, $3, $4) ON CONFLICT (cluster, namespace, name) DO UPDATE SET body = excluded.body", cluster, v.Namespace, v.Name, body)
		}
		for _, v := range inv.RemovedServices {
			b.Queue("DELETE FROM services WHERE cluster = $1 AND namespace = $2 AND name = $3", cluster, v.Namespace, v.Name)
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return err
		}
		return notify(ctx, tx, Change{InventoryChanged, cluster})
	}))
}

// Pods returns the pods of a cluster, or only those of one node.
func (s *Store) Pods(ctx context.Context, cluster, node string) ([]*agentv1.Pod, error) {
	rows, err := s.db.Query(ctx, "SELECT body FROM pods WHERE cluster = $1 AND ($2 = '' OR node = $2)", cluster, node)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*agentv1.Pod, error) {
		var b []byte
		if err := row.Scan(&b); err != nil {
			return nil, err
		}
		p := &agentv1.Pod{}
		return p, proto.Unmarshal(b, p)
	})
}

// Services returns the Services of a cluster in a fixed order.
func (s *Store) Services(ctx context.Context, cluster string) ([]*agentv1.Service, error) {
	rows, err := s.db.Query(ctx, "SELECT body FROM services WHERE cluster = $1 ORDER BY namespace, name", cluster)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*agentv1.Service, error) {
		var b []byte
		if err := row.Scan(&b); err != nil {
			return nil, err
		}
		v := &agentv1.Service{}
		return v, proto.Unmarshal(b, v)
	})
}

// Agent is the last report of an agent.
type Agent struct {
	Identity, Cluster string
	Status            *agentv1.AgentStatus
	Revision          string
	LastSeen          time.Time
}

// SawAgent records a report.
func (s *Store) SawAgent(ctx context.Context, id identity.ID, revision string, st *agentv1.AgentStatus) error {
	b, err := proto.Marshal(st)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, "INSERT INTO agents VALUES ($1, $2, $3, $4, now()) ON CONFLICT (identity) DO UPDATE SET body = excluded.body, revision = excluded.revision, last_seen = now()",
		id.String(), id.Cluster, b, revision)
	return translate(err)
}

// ForgetSidecars deletes the status of sidecars whose pod is gone. The agent of a
// node stays, because a node without an agent is worth knowing.
func (s *Store) ForgetSidecars(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM agents a WHERE a.identity LIKE '%/sidecar' AND a.last_seen < now() - interval '10 minutes'
		AND NOT EXISTS (SELECT FROM pods p WHERE p.cluster = a.cluster AND a.identity LIKE '%/pod/' || p.uid || '/sidecar')`)
	return err
}

// Agents lists the agents of a cluster, or all of them for "".
func (s *Store) Agents(ctx context.Context, cluster string) ([]Agent, error) {
	rows, err := s.db.Query(ctx, "SELECT identity, cluster, body, revision, last_seen FROM agents WHERE $1 = '' OR cluster = $1 ORDER BY identity", cluster)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (a Agent, err error) {
		var b []byte
		if err := row.Scan(&a.Identity, &a.Cluster, &b, &a.Revision, &a.LastSeen); err != nil {
			return a, err
		}
		a.Status = &agentv1.AgentStatus{}
		return a, proto.Unmarshal(b, a.Status)
	})
}
