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

// ProvisionOwnerPut records that login was made for client. It never moves
// a login to another client.
func (s *Store) ProvisionOwnerPut(login, client string) error {
	_, err := s.db.Exec(`INSERT INTO provision_logins (login, client, at) VALUES (?,?,?)`, login, client, time.Now().Unix())
	return err
}

// ProvisionOwnerDel forgets login's client (its creation failed).
func (s *Store) ProvisionOwnerDel(login string) error {
	_, err := s.db.Exec(`DELETE FROM provision_logins WHERE login = ?`, login)
	return err
}
