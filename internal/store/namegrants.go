package store

import (
	"database/sql"
	"strings"
	"time"
)

// Login names match in any letter case, as in goauth (COLLATE NOCASE).
//
// Name grants give a "user"-role login one DynDNS name (kind "ddns") or one
// proxy host (kind "proxy"), without the zone around it. Several logins may
// hold the same name. Names are stored lowercase without the trailing dot;
// a grant never covers sub-names.
const (
	NameKindDDNS  = "ddns"
	NameKindProxy = "proxy"
)

// NameGrant is one (user, kind, name) grant.
type NameGrant struct {
	User, Kind, Name string
	CreatedBy        string
	CreatedAt        time.Time
}

func migrateNameGrants(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS name_grants (
		user       TEXT NOT NULL,
		kind       TEXT NOT NULL CHECK (kind IN ('ddns','proxy')),
		name       TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		created_by TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (kind, name, user)
	);`); err != nil {
		return err
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_name_grants_user ON name_grants(user);`)
	return err
}

// NormName is the stored form of a granted name: lowercase, trimmed, no
// trailing dot.
func NormName(n string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".") }

// NameGrantAdd grants kind/name to user. Granting twice is a no-op.
func (s *Store) NameGrantAdd(user, kind, name, by string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO name_grants (user, kind, name, created_at, created_by) VALUES (?, ?, ?, ?, ?)`,
		user, kind, NormName(name), time.Now().Unix(), by)
	return err
}

// NameGrantDel revokes one name grant (ErrNoGrant if it wasn't there).
func (s *Store) NameGrantDel(user, kind, name string) error {
	res, err := s.db.Exec(`DELETE FROM name_grants WHERE user = ? COLLATE NOCASE AND kind = ? AND name = ?`, user, kind, NormName(name))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoGrant
	}
	return nil
}

// HasNameGrant reports whether user holds kind/name.
func (s *Store) HasNameGrant(user, kind, name string) (bool, error) {
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM name_grants WHERE user = ? COLLATE NOCASE AND kind = ? AND name = ? LIMIT 1`, user, kind, NormName(name)).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// NameGrantsFor returns user's name grants, sorted by kind then name.
func (s *Store) NameGrantsFor(user string) ([]NameGrant, error) {
	return s.nameGrants(`WHERE user = ? COLLATE NOCASE ORDER BY kind, name`, user)
}

// NameGrantsAll returns every name grant, sorted by user, kind, name.
func (s *Store) NameGrantsAll() ([]NameGrant, error) {
	return s.nameGrants(`ORDER BY user, kind, name`)
}

func (s *Store) nameGrants(where string, args ...any) ([]NameGrant, error) {
	rows, err := s.db.Query(`SELECT user, kind, name, created_by, created_at FROM name_grants `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NameGrant
	for rows.Next() {
		var g NameGrant
		var at int64
		if err := rows.Scan(&g.User, &g.Kind, &g.Name, &g.CreatedBy, &at); err != nil {
			return nil, err
		}
		g.CreatedAt = time.Unix(at, 0)
		out = append(out, g)
	}
	return out, rows.Err()
}

// NameGrantsDropName drops every grant on kind/name (the DynDNS name or the
// proxy host was deleted) and returns how many there were.
func (s *Store) NameGrantsDropName(kind, name string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM name_grants WHERE kind = ? AND name = ?`, kind, NormName(name))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// NameGrantsDropDDNSInZone drops the grants on the DynDNS names whose
// record belongs to zone (the zone was deleted) and returns how many there
// were. It goes by the record's own zone, never by suffix: a name in a
// child zone that is still served (ddns.example.com under example.com)
// keeps its grants.
func (s *Store) NameGrantsDropDDNSInZone(zone string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM name_grants WHERE kind = 'ddns' AND name IN (
		SELECT lower(rtrim(fqdn, '.')) FROM records WHERE lower(rtrim(zone, '.')) = ?)`, NormName(zone))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
