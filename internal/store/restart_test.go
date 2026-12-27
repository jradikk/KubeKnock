package store

import (
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"kubeknock/internal/store/pgtest"
)

// TestDatabaseRestart ends all connections, as a restart of the database does, right
// after they were used. No request that comes later may fail because of that.
func TestDatabaseRestart(t *testing.T) {
	url, ctx := pgtest.Start(t), t.Context()
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	for range 5 {
		var open []*pgxpool.Conn
		for range s.db.Config().MaxConns {
			c, err := s.db.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			open = append(open, c)
		}
		for _, c := range open {
			c.Release()
		}
		if _, err := admin.Exec(ctx, "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND backend_type = 'client backend'"); err != nil {
			t.Fatal(err)
		}
		for i := range open {
			if err := pgx.BeginFunc(ctx, s.db, func(pgx.Tx) error { return nil }); err != nil {
				t.Errorf("request %d after the restart: %v", i, err)
			}
		}
	}
}
