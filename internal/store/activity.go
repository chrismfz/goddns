package store

import (
	"database/sql"
	"strings"
	"time"
)

// AuditEntry is one audited action, kept in the database so it outlives the
// log file's rotation (the Activity page reads these).
type AuditEntry struct {
	ID     int64
	At     time.Time
	User   string // the login, "cli:<unix user>", "migration"
	Via    string // how it came in when not a session or the CLI ("api:ci")
	Peer   string // client address, "local"
	Action string // "ddns-add"
	Detail string // "fqdn=home.example.com. zone=example.com. ttl=60"
}

// AuditFilter picks entries: Text in any field and/or User (exact, any letter
// case); newest first, Limit from Offset.
type AuditFilter struct {
	Text, User    string
	Limit, Offset int
}

func migrateAudit(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS audit (
		id     INTEGER PRIMARY KEY AUTOINCREMENT,
		at     INTEGER NOT NULL,
		user   TEXT NOT NULL,
		via    TEXT NOT NULL DEFAULT '',
		peer   TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		detail TEXT NOT NULL DEFAULT ''
	);`); err != nil {
		return err
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);`)
	return err
}

const auditInsert = `INSERT INTO audit (at, user, via, peer, action, detail) VALUES (?, ?, ?, ?, ?, ?)`

// AuditAdd stores one entry (At zero = now).
func (s *Store) AuditAdd(e AuditEntry) error {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	_, err := s.db.Exec(auditInsert, e.At.Unix(), e.User, e.Via, e.Peer, e.Action, e.Detail)
	return err
}

// likeText makes s a LIKE pattern matching it literally anywhere (ESCAPE '\').
func likeText(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

// AuditList returns the entries f picks, newest first.
func (s *Store) AuditList(f AuditFilter) ([]AuditEntry, error) {
	var where []string
	var args []any
	if f.Text != "" {
		where = append(where, `(action LIKE ? ESCAPE '\' OR detail LIKE ? ESCAPE '\' OR user LIKE ? ESCAPE '\' OR via LIKE ? ESCAPE '\' OR peer LIKE ? ESCAPE '\')`)
		p := likeText(f.Text)
		args = append(args, p, p, p, p, p)
	}
	if f.User != "" {
		where = append(where, `user = ? COLLATE NOCASE`)
		args = append(args, f.User)
	}
	q := `SELECT id, at, user, via, peer, action, detail FROM audit`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	// by time, not id: imported entries are older than their ids
	rows, err := s.db.Query(q+` ORDER BY at DESC, id DESC LIMIT ? OFFSET ?`, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.User, &e.Via, &e.Peer, &e.Action, &e.Detail); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditPrune deletes entries older than before.
func (s *Store) AuditPrune(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM audit WHERE at < ?`, before.Unix())
	return err
}

// AuditImport stores entries read from old log files and returns how many
// were new. An entry already here is skipped, so importing twice is harmless
// (the log's stamp and the database's may differ by a second). It also fills
// in who made a DynDNS name that has no creator recorded, from the name's
// last ddns-add. All of it in one transaction.
func (s *Store) AuditImport(entries []AuditEntry) (added, names int64, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	// Take the write lock before the first read: a transaction that starts by
	// reading fails at once ("database is locked", no busy timeout) if the
	// daemon writes in between.
	if _, err := tx.Exec(`DELETE FROM audit WHERE id < 0`); err != nil {
		return 0, 0, err
	}
	// only what was here before counts as a duplicate: two alike actions a
	// second apart in the files are two actions
	var top int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM audit`).Scan(&top); err != nil {
		return 0, 0, err
	}
	last := map[string]AuditEntry{} // fqdn → its last ddns-add; dropped by a ddns-del after it
	for _, e := range entries {
		at := e.At.Unix()
		var seen int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM audit WHERE id <= ? AND at BETWEEN ? AND ?
			AND user = ? AND via = ? AND peer = ? AND action = ? AND detail = ?`,
			top, at-1, at+1, e.User, e.Via, e.Peer, e.Action, e.Detail).Scan(&seen); err != nil {
			return 0, 0, err
		}
		if seen == 0 {
			if _, err := tx.Exec(auditInsert, at, e.User, e.Via, e.Peer, e.Action, e.Detail); err != nil {
				return 0, 0, err
			}
			added++
		}
		if e.Action != "ddns-add" && e.Action != "ddns-del" {
			continue
		}
		first, _, _ := strings.Cut(e.Detail, " ")
		fqdn, ok := strings.CutPrefix(first, "fqdn=")
		if prev, had := last[fqdn]; ok && (!had || !e.At.Before(prev.At)) {
			last[fqdn] = e
		}
	}
	for fqdn, e := range last {
		if e.Action != "ddns-add" {
			continue
		}
		res, err := tx.Exec(`UPDATE records SET created_at = ?, created_by = ?, created_via = ? WHERE fqdn = ? AND created_at = 0`,
			e.At.Unix(), e.User, e.Via, FQDN(fqdn))
		if err != nil {
			return 0, 0, err
		}
		n, _ := res.RowsAffected()
		names += n
	}
	return added, names, tx.Commit()
}
