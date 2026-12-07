package store

import (
	"database/sql"
	"errors"
	"time"
)

// ProvisionOwner is the client a provisioned login was made for ("" and
// false: not made by provisioning).
func (s *Store) ProvisionOwner(login string) (string, bool, error) {
	var c string
	err := s.db.QueryRow(`SELECT client FROM provision_logins WHERE login = ?`, login).Scan(&c)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return c, err == nil, err
}

// ProvisionOwnerPut records that login is being made for client. Called only
// for a login that doesn't exist, so a leftover row (a crash between this
// and the login's creation) is replaced: nobody owns a login that isn't there.
func (s *Store) ProvisionOwnerPut(login, client string) error {
	_, err := s.db.Exec(`INSERT INTO provision_logins (login, client, at) VALUES (?,?,?)
		ON CONFLICT(login) DO UPDATE SET client=excluded.client, at=excluded.at`, login, client, time.Now().Unix())
	return err
}

// ProvisionOwnerDel forgets login's client (its creation failed).
func (s *Store) ProvisionOwnerDel(login string) error {
	_, err := s.db.Exec(`DELETE FROM provision_logins WHERE login = ?`, login)
	return err
}
