package store

import (
	"database/sql"
	"errors"
	"time"
)

// SSOPut stores a one-time sign-on token (its hash) for login until
// expires, dropping expired ones on the way.
func (s *Store) SSOPut(hash, login string, expires time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM sso_tokens WHERE expires <= ?`, time.Now().Unix()); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO sso_tokens (hash, login, expires) VALUES (?,?,?)`, hash, login, expires.Unix())
	return err
}

// SSOTake uses a token: it is deleted in the same statement, so it works
// once (two racing uses: one wins). Unknown or expired: ok=false.
func (s *Store) SSOTake(hash string, now time.Time) (login string, ok bool, err error) {
	var exp int64
	err = s.db.QueryRow(`DELETE FROM sso_tokens WHERE hash = ? RETURNING login, expires`, hash).Scan(&login, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if now.Unix() >= exp {
		return "", false, nil
	}
	return login, true, nil
}
