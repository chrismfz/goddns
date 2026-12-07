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
	err := s.db.QueryRow(`SELECT client FROM provision_logins WHERE login = ? COLLATE NOCASE`, login).Scan(&c)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return c, err == nil, err
}

// ProvisionOwnerPut records that login is being made for client. Called only
// for a login that doesn't exist, so a leftover row (a crash between this
// and the login's creation) is replaced: nobody owns a login that isn't there.
// Login names match in any letter case (as in goauth).
func (s *Store) ProvisionOwnerPut(login, client string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM provision_logins WHERE login = ? COLLATE NOCASE`, login); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO provision_logins (login, client, at) VALUES (?,?,?)`, login, client, time.Now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// ProvisionOwnerDel forgets login's client (its creation failed).
func (s *Store) ProvisionOwnerDel(login string) error {
	_, err := s.db.Exec(`DELETE FROM provision_logins WHERE login = ? COLLATE NOCASE`, login)
	return err
}

// ProvisionOwners is every provisioned login's client, by login.
func (s *Store) ProvisionOwners() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT login, client FROM provision_logins`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var l, c string
		if err := rows.Scan(&l, &c); err != nil {
			return nil, err
		}
		out[l] = c
	}
	return out, rows.Err()
}
