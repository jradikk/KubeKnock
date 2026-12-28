// Package store keeps the state of the server in PostgreSQL.
package store

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

const (
	channel     = "kubeknock_changes"
	migrateLock = 0x6b6e6f636b // any number that only we use
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("changed or created by somebody else meanwhile")
)

// Topic says what kind of data changed.
type Topic string

const (
	RulesChanged     Topic = "rules" // and modes
	InventoryChanged Topic = "inventory"
	RequestsChanged  Topic = "requests"
	AccessChanged    Topic = "access" // clusters and revocations
)

// Change is a notification from any server replica.
type Change struct {
	Topic   Topic  `json:"t"`
	Cluster string `json:"c,omitempty"` // empty: every cluster
}

// Actor is who caused a change, for the audit log.
type Actor struct {
	Name, Source, Reason string
	// App is the application that acted for the person, if there was one.
	App string
}

// Store is safe for concurrent use.
type Store struct{ db *pgxpool.Pool }

const (
	pingLimit    = 2 * time.Second  // for a connection that is used again
	connectLimit = 10 * time.Second // for a new one, with the login. The default is 2 minutes
	firstTry     = time.Second      // each further try waits twice as long
)

// redial tries again with a new connection when the database does not answer at all. While
// a Service in Kubernetes gets its endpoint back, a node can send the first packet of a
// connection to nowhere, and then all repetitions of that packet as well. The pool is
// small, so a few such connections would stop the server. A refusal is an answer.
func redial(dial pgconn.DialFunc) pgconn.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		for wait := firstTry; ; wait *= 2 {
			tctx, cancel := context.WithTimeout(ctx, wait)
			conn, err := dial(tctx, network, addr)
			silent := err != nil && tctx.Err() != nil
			cancel()
			if !silent || ctx.Err() != nil {
				return conn, err
			}
		}
	}
}

// Open connects and brings the schema up to date.
func Open(ctx context.Context, url string) (*Store, error) {
	c, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("invalid database URL") // the original error could show the password
	}
	// Without this, only connections that were idle for a second are checked, and after a
	// quick restart of the database the first requests would get dead ones and fail.
	c.ShouldPing = func(context.Context, pgxpool.ShouldPingParams) bool { return true }
	c.PingTimeout = pingLimit
	if t := c.ConnConfig.ConnectTimeout; t == 0 || t > connectLimit { // 0: without a limit
		c.ConnConfig.ConnectTimeout = connectLimit
	}
	c.ConnConfig.DialFunc = redial((&net.Dialer{}).DialContext)
	db, err := pgxpool.NewWithConfig(ctx, c)
	if err != nil {
		return nil, err
	}
	s := &Store{db}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("database schema: %w", err)
	}
	return s, nil
}

// Close ends all connections.
func (s *Store) Close() { s.db.Close() }

// Ping reports whether the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.db.Ping(ctx) }

// migrate runs the files that were not run yet, in one transaction. Replicas that
// start together wait for each other. An older server accepts a newer schema, so that
// an upgrade can be taken back, unless one of the newer files begins with "-- breaking".
func (s *Store) migrate(ctx context.Context) error {
	files, err := fs.Glob(migrations, "migrations/*.sql") // sorted by name
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(migrateLock)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_version (version int NOT NULL, oldest int NOT NULL)"); err != nil {
			return err
		}
		var have, oldest int // the schema, and the oldest version whose servers can use it
		if err := tx.QueryRow(ctx, "SELECT coalesce(max(version), 0), coalesce(max(oldest), 1) FROM schema_version").Scan(&have, &oldest); err != nil {
			return err
		}
		if oldest > len(files) {
			return fmt.Errorf("version %d needs a server that knows at least version %d, and this one knows %d", have, oldest, len(files))
		}
		if have > len(files) {
			slog.Warn("the database was upgraded by a newer server", "schema", have, "known", len(files))
			return nil
		}
		for i, f := range files[have:] {
			b, err := migrations.ReadFile(f)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, string(b)); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			if bytes.HasPrefix(b, []byte("-- breaking")) {
				oldest = have + i + 1
			}
			if _, err := tx.Exec(ctx, "INSERT INTO schema_version VALUES ($1, $2)", have+i+1, oldest); err != nil {
				return err
			}
		}
		return nil
	})
}

// change runs fn in a transaction and then notifies all replicas. PostgreSQL
// delivers the notification only if the transaction commits.
func (s *Store) change(ctx context.Context, c Change, fn func(pgx.Tx) error) error {
	return translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		return notify(ctx, tx, c)
	}))
}

func audit(ctx context.Context, tx pgx.Tx, by Actor, action, target string, detail any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	if by.App != "" {
		m := map[string]any{}
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		m["app"] = by.App
		if b, err = json.Marshal(m); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, "INSERT INTO audit_log (actor, action, target, detail) VALUES ($1, $2, $3, $4)", by.Name, action, target, b)
	return err
}

func notify(ctx context.Context, tx pgx.Tx, c Change) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "SELECT pg_notify($1, $2)", channel, string(b))
	return err
}

func translate(err error) error {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case errors.As(err, &pg) && pg.Code == "23505": // unique violation
		return fmt.Errorf("%w: %s", ErrConflict, pg.ConstraintName)
	case errors.As(err, &pg) && pg.Code == "23503": // foreign key
		return fmt.Errorf("%w: the cluster is not registered", ErrNotFound)
	}
	return err
}

// Listen calls fn for every change until the context ends. After each connection
// it first calls lost, because changes may have been missed before.
func (s *Store) Listen(ctx context.Context, lost func(), fn func(Change)) error {
	pooled, err := s.db.Acquire(ctx)
	if err != nil {
		return err
	}
	conn := pooled.Hijack() // a listening connection must not go back to the pool
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = conn.Close(cctx)
	}()
	if _, err := conn.Exec(ctx, "LISTEN "+channel); err != nil {
		return err
	}
	lost()
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		var c Change
		if err := json.Unmarshal([]byte(n.Payload), &c); err != nil {
			lost()
			continue
		}
		fn(c)
	}
}

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	ID                    int64
	At                    time.Time
	Actor, Action, Target string
	Detail                json.RawMessage
}

// Audit returns entries older than before, newest first. 0 starts at the end.
func (s *Store) Audit(ctx context.Context, before int64, limit int) ([]AuditEntry, error) {
	rows, err := s.db.Query(ctx, "SELECT id, at, actor, action, target, detail FROM audit_log WHERE $1 = 0 OR id < $1 ORDER BY id DESC LIMIT $2", before, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[AuditEntry])
}
