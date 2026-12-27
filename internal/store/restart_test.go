package store

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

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

// TestRedial checks that silence leads to another try, and an answer or the end of the
// time does not.
func TestRedial(t *testing.T) {
	refused := errors.New("refused")
	for _, c := range []struct {
		name   string
		silent int // tries without an answer
		err    error
		limit  time.Duration
		tries  int
	}{
		{"answer", 0, nil, time.Minute, 1}, {"refusal", 0, refused, time.Minute, 1}, {"silence", 2, nil, time.Minute, 3},
		{"silence, then refusal", 1, refused, time.Minute, 2}, {"only silence", 99, context.DeadlineExceeded, connectLimit, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), c.limit)
				defer cancel()
				tries := 0
				_, err := redial(func(ctx context.Context, _, _ string) (net.Conn, error) {
					if tries++; tries <= c.silent {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return nil, c.err
				})(ctx, "tcp", "db:5432")
				if !errors.Is(err, c.err) || tries != c.tries {
					t.Errorf("%d tries, %v", tries, err)
				}
			})
		})
	}
}
