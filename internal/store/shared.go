package store

import (
	"database/sql"
	"time"
)

// SharedDomain is a zone (kind "ddns") or a domain (kind "proxy") an admin
// declared shared: customers with a plan make their own names in it
// (docs/PROPOSAL-plans-free-paid.md). Names are stored lowercase without the
// trailing dot; the service normalizes them.
type SharedDomain struct {
	Name      string
	Kind      string
	CreatedAt time.Time
	CreatedBy string
}

func migrateShared(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS shared_domains (
		name       TEXT NOT NULL,
		kind       TEXT NOT NULL CHECK (kind IN ('ddns','proxy')),
		created_at INTEGER NOT NULL,
		created_by TEXT NOT NULL,
		PRIMARY KEY (name, kind)
	);`)
	return err
}

// SharedAdd declares name shared for kind. ok is false when it already was.
func (s *Store) SharedAdd(kind, name, by string) (bool, error) {
	res, err := s.db.Exec(`INSERT OR IGNORE INTO shared_domains (name, kind, created_at, created_by) VALUES (?, ?, ?, ?)`,
		name, kind, time.Now().Unix(), by)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SharedDel takes the declaration back. ok is false when there was none.
func (s *Store) SharedDel(kind, name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM shared_domains WHERE kind = ? AND name = ?`, kind, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SharedList returns the shared domains of kind ("" = every kind), sorted.
func (s *Store) SharedList(kind string) ([]SharedDomain, error) {
	rows, err := s.db.Query(`SELECT name, kind, created_at, created_by FROM shared_domains
		WHERE ? = '' OR kind = ? ORDER BY kind, name`, kind, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SharedDomain
	for rows.Next() {
		var d SharedDomain
		var at int64
		if err := rows.Scan(&d.Name, &d.Kind, &at, &d.CreatedBy); err != nil {
			return nil, err
		}
		d.CreatedAt = time.Unix(at, 0)
		out = append(out, d)
	}
	return out, rows.Err()
}

// IsShared reports whether name is shared for kind.
func (s *Store) IsShared(kind, name string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM shared_domains WHERE kind = ? AND name = ?`, kind, name).Scan(&n)
	return n > 0, err
}
