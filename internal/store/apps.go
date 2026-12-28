package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	maxApps    = 20 // of one user; the oldest one ends for a new one
	reuseGrace = 30 * time.Second
)

// App is an application that acts for a user. The tokens are only known as hashes.
type App struct {
	ID, ClientID, Name, User     string
	Groups                       []string
	Bootstrap                    []byte // of the token of the bootstrap administrator
	Scopes                       []string
	RedirectURI, Challenge       string
	CreatedAt, LastUsed, Expires time.Time
}

const appColumns = "id::text, client_id, name, username, groups, bootstrap, scopes, redirect_uri, challenge, created_at, last_used, expires_at"

// CreateApp stores a login with its code, which can be used once.
func (s *Store) CreateApp(ctx context.Context, by Actor, a *App, code []byte, codeLife time.Duration) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if a.Groups == nil {
			a.Groups = []string{}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO apps (client_id, name, username, groups, bootstrap, scopes, redirect_uri, challenge, code, code_expires, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + $10::interval, $11)`, a.ClientID, a.Name, a.User, a.Groups, a.Bootstrap, a.Scopes, a.RedirectURI, a.Challenge, code, codeLife, a.Expires); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM apps WHERE id IN (SELECT id FROM apps WHERE username = $1 ORDER BY created_at DESC OFFSET $2)", a.User, maxApps); err != nil {
			return err
		}
		return audit(ctx, tx, by, "app.connect", a.Name, map[string]any{"client": a.ClientID, "scopes": a.Scopes})
	})
}

func oneApp(rows pgx.Rows, err error) (*App, error) {
	if err != nil {
		return nil, err
	}
	a, err := pgx.CollectExactlyOneRow(rows, pgx.RowToAddrOfStructByPos[App])
	return a, translate(err)
}

// UseCode exchanges a code for tokens. check gets the login that the code belongs to;
// if it refuses, the code is used up nevertheless. A code that comes a second time was
// stolen from somebody, so the tokens that it gave end.
func (s *Store) UseCode(ctx context.Context, code, access, refresh []byte, life time.Duration, check func(*App) error) (a *App, err error) {
	var refused error
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, "SELECT access IS NULL AND code_expires > now() FROM apps WHERE code = $1 FOR UPDATE", code).Scan(&ok); err != nil {
			return translate(err)
		}
		if a, err = oneApp(tx.Query(ctx, "SELECT "+appColumns+" FROM apps WHERE code = $1", code)); err != nil {
			return err
		}
		if !ok {
			refused = ErrNotFound
		} else {
			refused = check(a)
		}
		if refused != nil {
			_, err := tx.Exec(ctx, "DELETE FROM apps WHERE code = $1", code)
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE apps SET access = $2, access_expires = least(now() + $4::interval, expires_at), refresh = $3, last_used = now() WHERE code = $1", code, access, refresh, life)
		return err
	})
	if err == nil {
		err = refused
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// UseRefresh replaces both tokens. A refresh token that was replaced before belongs to
// two parties, so the login ends, unless a client has only repeated its request.
func (s *Store) UseRefresh(ctx context.Context, old, access, refresh []byte, life time.Duration, clientID string) (a *App, err error) {
	reused := false
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		t, err := tx.Exec(ctx, `UPDATE apps SET access = $2, access_expires = least(now() + $4::interval, expires_at), refresh = $3, refresh_before = $1, last_used = now()
			WHERE refresh = $1 AND client_id = $5 AND expires_at > now()`, old, access, refresh, life, clientID)
		if err != nil {
			return err
		}
		if t.RowsAffected() == 0 {
			reused = true
			_, err := tx.Exec(ctx, "DELETE FROM apps WHERE refresh_before = $1 AND access_expires < now() + $2::interval", old, life-reuseGrace)
			return err
		}
		a, err = oneApp(tx.Query(ctx, "SELECT "+appColumns+" FROM apps WHERE refresh = $1", refresh))
		return err
	})
	if err == nil && reused {
		err = ErrNotFound
	}
	return a, err
}

// AppByToken returns the login of a valid access token.
func (s *Store) AppByToken(ctx context.Context, access []byte) (*App, time.Time, error) {
	var end time.Time
	if err := s.db.QueryRow(ctx, "SELECT access_expires FROM apps WHERE access = $1 AND access_expires > now()", access).Scan(&end); err != nil {
		return nil, end, translate(err)
	}
	a, err := oneApp(s.db.Query(ctx, "SELECT "+appColumns+" FROM apps WHERE access = $1", access))
	return a, end, err
}

// AppWasUsed records the time, at most once a minute.
func (s *Store) AppWasUsed(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, "UPDATE apps SET last_used = now() WHERE id::text = $1 AND last_used < now() - interval '1 minute'", id)
	return err
}

// Apps lists the logins that were completed, of one user or, for "", of all.
func (s *Store) Apps(ctx context.Context, user string) ([]*App, error) {
	rows, err := s.db.Query(ctx, "SELECT "+appColumns+" FROM apps WHERE ($1 = '' OR username = $1) AND access IS NOT NULL AND expires_at > now() ORDER BY created_at DESC LIMIT 1000", user)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToAddrOfStructByPos[App])
}

// DeleteApp ends a login, of one user or, for "", of anybody.
func (s *Store) DeleteApp(ctx context.Context, by Actor, id, user string) error {
	return translate(pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var name, whose string
		if err := tx.QueryRow(ctx, "DELETE FROM apps WHERE id::text = $1 AND ($2 = '' OR username = $2) RETURNING name, username", id, user).Scan(&name, &whose); err != nil {
			return err
		}
		return audit(ctx, tx, by, "app.disconnect", name, map[string]string{"user": whose})
	}))
}

// RevokeToken ends the login that an access or refresh token belongs to.
func (s *Store) RevokeToken(ctx context.Context, token []byte) error {
	_, err := s.db.Exec(ctx, "DELETE FROM apps WHERE access = $1 OR refresh = $1", token)
	return err
}

// CleanApps deletes logins that have ended and codes that nobody used.
func (s *Store) CleanApps(ctx context.Context) error {
	_, err := s.db.Exec(ctx, "DELETE FROM apps WHERE expires_at < now() OR access IS NULL AND code_expires < now()")
	return err
}
