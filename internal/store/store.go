// Package store is the SQLite-backed token store: one bearer token
// authorises updates to exactly one FQDN in one zone. Only the SHA-256
// hash of a token is ever persisted.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Record is a token→FQDN binding.
type Record struct {
	ID         int64
	FQDN       string // home.myip.gr.
	Zone       string // myip.gr.
	TTL        uint32
	TokenHash  string // sha256 hex of the bearer token
	LastIP     string
	LastUpdate time.Time // when the IP last CHANGED (a DNS write happened)
	LastSeen   time.Time // when the client last checked in (incl. nochg polls)
	Disabled   bool
	Owner      string // the user-role login that created it ("" = an admin / the CLI)

	// Who made it, when and how; CreatedAt is Unix 0 for a name older than
	// these columns. Information only: nothing is authorized by them (Owner
	// and the grants are what count).
	CreatedAt  time.Time
	CreatedBy  string // the login or "cli:<unix user>"
	CreatedVia string // "" = the web UI or the CLI, else "api:<token>"
	Note       string // staff's: whom or what the name is for

	// The client of the last accepted update: who is calling, which is not
	// always the address it sets (?myip=).
	LastPeer  string
	LastProto string // "dyndns2" | "simple"
	LastAgent string // its User-Agent
}

// Client is who made an update (Record.LastPeer, LastProto, LastAgent).
type Client struct{ Peer, Proto, Agent string }

// NewRecord is what AddNew creates.
type NewRecord struct {
	FQDN, Zone            string
	TTL                   uint32
	Owner                 string // as Record.Owner
	CreatedBy, CreatedVia string
	Note                  string
}

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	// Pragmas go in the DSN so they apply to EVERY pooled connection —
	// a bare `PRAGMA` Exec only configures whichever connection the pool
	// happens to hand out, and concurrent CLI+server access would then
	// hit "database is locked" on the unconfigured ones.
	db, err := sql.Open("sqlite",
		"file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	schema := `CREATE TABLE IF NOT EXISTS records (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		fqdn        TEXT NOT NULL UNIQUE,
		zone        TEXT NOT NULL,
		ttl         INTEGER NOT NULL DEFAULT 60,
		token_hash  TEXT NOT NULL UNIQUE,
		last_ip     TEXT NOT NULL DEFAULT '',
		last_update INTEGER NOT NULL DEFAULT 0,
		last_seen   INTEGER NOT NULL DEFAULT 0,
		disabled    INTEGER NOT NULL DEFAULT 0
	);`
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	// Migrate DBs created before last_seen existed. ADD COLUMN errors with
	// "duplicate column name" once the column is present, so the column-already-
	// exists case is the expected no-op, not a failure.
	if _, err := db.Exec(`ALTER TABLE records ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0`); err != nil &&
		!strings.Contains(err.Error(), "duplicate column name") {
		return nil, err
	}
	// owner: the user-role login that created the record. Such a token
	// works only while that login is enabled and still holds the zone (see
	// Lookup); "" is an admin/CLI record, unaffected by grants.
	if _, err := db.Exec(`ALTER TABLE records ADD COLUMN owner TEXT NOT NULL DEFAULT ''`); err != nil &&
		!strings.Contains(err.Error(), "duplicate column name") {
		return nil, err
	}
	// Who made a name, staff's note on it, and the client that updates it.
	for _, col := range []string{
		"created_at INTEGER NOT NULL DEFAULT 0", "created_by TEXT NOT NULL DEFAULT ''", "created_via TEXT NOT NULL DEFAULT ''",
		"note TEXT NOT NULL DEFAULT ''",
		"last_peer TEXT NOT NULL DEFAULT ''", "last_proto TEXT NOT NULL DEFAULT ''", "last_agent TEXT NOT NULL DEFAULT ''",
	} {
		if _, err := db.Exec(`ALTER TABLE records ADD COLUMN ` + col); err != nil &&
			!strings.Contains(err.Error(), "duplicate column name") {
			return nil, err
		}
	}
	// Zone history snapshots (Phase 1): one row per captured zone state.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS snapshots (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		zone      TEXT NOT NULL,
		serial    INTEGER NOT NULL,
		taken_at  INTEGER NOT NULL,
		content   TEXT NOT NULL
	);`); err != nil {
		return nil, err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_snap_zone ON snapshots(zone, id DESC);`); err != nil {
		return nil, err
	}
	// Persisted proxy traffic: one row per host per UTC day, accumulated from
	// the in-memory counters by the serve loop's periodic flush. Survives
	// restarts; monthly totals are derived by summing the days.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS proxy_traffic (
		host       TEXT NOT NULL,
		day        TEXT NOT NULL,
		requests   INTEGER NOT NULL DEFAULT 0,
		bytes_in   INTEGER NOT NULL DEFAULT 0,
		bytes_out  INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (host, day)
	);`); err != nil {
		return nil, err
	}
	// DynDNS address changes per UTC day, for the overview's chart (one small
	// row a day; written by MarkUpdated).
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS ddns_daily (
		day     TEXT PRIMARY KEY,
		changes INTEGER NOT NULL DEFAULT 0
	);`); err != nil {
		return nil, err
	}
	// The latest automatic Insights check of each zone served here: what it
	// found wrong (JSON), for the overview's "needs a look".
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS zone_insights (
		zone       TEXT PRIMARY KEY,
		checked_at INTEGER NOT NULL,
		errors     INTEGER NOT NULL,
		warnings   INTEGER NOT NULL,
		problems   TEXT NOT NULL
	);`); err != nil {
		return nil, err
	}
	// Insights findings someone chose to ignore for a zone ("by design"):
	// still in the report, left out of "needs a look".
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS insights_ignore (
		zone  TEXT NOT NULL,
		title TEXT NOT NULL,
		by    TEXT NOT NULL,
		at    INTEGER NOT NULL,
		PRIMARY KEY (zone, title)
	);`); err != nil {
		return nil, err
	}
	// Logins made by a provisioning client (WHMCS), and for which of its
	// customers: a later order of the same customer may add a zone to that
	// login, never to a login someone else made.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS provision_logins (
		login  TEXT PRIMARY KEY,
		client TEXT NOT NULL,
		at     INTEGER NOT NULL
	);`); err != nil {
		return nil, err
	}
	// One-time single sign-on tokens (WHMCS → the admin UI): only a hash is
	// kept; a token is taken (deleted) on its one use.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS sso_tokens (
		hash    TEXT PRIMARY KEY,
		login   TEXT NOT NULL,
		expires INTEGER NOT NULL
	);`); err != nil {
		return nil, err
	}
	if err := migrateUsers(db); err != nil {
		return nil, err
	}
	if err := migrateGrants(db); err != nil {
		return nil, err
	}
	if err := migrateNameGrants(db); err != nil {
		return nil, err
	}
	if err := migrateLimits(db); err != nil {
		return nil, err
	}
	if err := migrateShared(db); err != nil {
		return nil, err
	}
	if err := migrateAPITokens(db); err != nil {
		return nil, err
	}
	if err := migrateAudit(db); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// FQDN lower-cases and dot-terminates a DNS name.
func FQDN(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// newToken returns a 256-bit URL-safe token. Only its hash is stored.
func newToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

var ErrNotFound = errors.New("record not found")

// Add creates a binding and returns the plaintext token exactly once.
func (s *Store) Add(name, zone string, ttl uint32) (Record, string, error) {
	return s.AddFor("", name, zone, ttl)
}

// AddFor is Add with an owner (a user-role login; "" for admin/CLI records).
func (s *Store) AddFor(owner, name, zone string, ttl uint32) (Record, string, error) {
	return s.AddNew(NewRecord{FQDN: name, Zone: zone, TTL: ttl, Owner: owner})
}

// AddNew creates a record and returns the plaintext token exactly once.
func (s *Store) AddNew(n NewRecord) (Record, string, error) {
	tok := newToken()
	now := time.Now().Unix()
	rec := Record{FQDN: FQDN(n.FQDN), Zone: FQDN(n.Zone), TTL: n.TTL, TokenHash: hashToken(tok), Owner: n.Owner,
		CreatedAt: time.Unix(now, 0), CreatedBy: n.CreatedBy, CreatedVia: n.CreatedVia, Note: n.Note}
	res, err := s.db.Exec(
		`INSERT INTO records (fqdn, zone, ttl, token_hash, owner, created_at, created_by, created_via, note) VALUES (?,?,?,?,?,?,?,?,?)`,
		rec.FQDN, rec.Zone, rec.TTL, rec.TokenHash, rec.Owner, now, rec.CreatedBy, rec.CreatedVia, rec.Note)
	if err != nil {
		return Record{}, "", err
	}
	rec.ID, _ = res.LastInsertId()
	return rec, tok, nil
}

// SetNote replaces a record's note ("" clears it).
func (s *Store) SetNote(name, note string) error {
	res, err := s.db.Exec(`UPDATE records SET note=? WHERE fqdn=?`, note, FQDN(name))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) scan(row interface{ Scan(...any) error }) (Record, error) {
	var r Record
	var updTs, seenTs, madeTs int64
	var dis int
	err := row.Scan(&r.ID, &r.FQDN, &r.Zone, &r.TTL, &r.TokenHash, &r.LastIP, &updTs, &seenTs, &dis, &r.Owner,
		&madeTs, &r.CreatedBy, &r.CreatedVia, &r.Note, &r.LastPeer, &r.LastProto, &r.LastAgent)
	if err != nil {
		return Record{}, err
	}
	r.LastUpdate = time.Unix(updTs, 0)
	r.LastSeen = time.Unix(seenTs, 0)
	r.CreatedAt = time.Unix(madeTs, 0)
	r.Disabled = dis != 0
	return r, nil
}

const cols = `id, fqdn, zone, ttl, token_hash, last_ip, last_update, last_seen, disabled, owner,
	created_at, created_by, created_via, note, last_peer, last_proto, last_agent`

// Lookup finds an enabled record by plaintext token (matched on its hash).
// It does NOT authorize: a record a user login owns comes back even if that
// login was disabled, deleted or lost the zone. A caller that acts on the
// token must also ask service.DDNSTokenAllowed (the DDNS server does, in
// lookupToken).
func (s *Store) Lookup(tok string) (Record, error) {
	// Only the token and the record's own switch are checked here. Whether
	// a login-owned record's token may still be used (owner enabled, admin
	// or holding the zone) is the service's call — logins live in goauth,
	// not in this database: see service.DDNSTokenAllowed. The DDNS server
	// asks it after every Lookup.
	row := s.db.QueryRow(`SELECT `+cols+` FROM records WHERE token_hash=? AND disabled=0`, hashToken(tok))
	r, err := s.scan(row)
	if err == sql.ErrNoRows {
		return Record{}, ErrNotFound
	}
	return r, err
}

func (s *Store) List() ([]Record, error) {
	rows, err := s.db.Query(`SELECT ` + cols + ` FROM records ORDER BY fqdn`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		r, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) Del(name string) error {
	res, err := s.db.Exec(`DELETE FROM records WHERE fqdn=?`, FQDN(name))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Rotate issues a fresh token for an existing FQDN (the old token stops
// working immediately) and returns the new plaintext exactly once. last_ip
// and history are preserved.
func (s *Store) Rotate(name string) (Record, string, error) {
	tok := newToken()
	res, err := s.db.Exec(`UPDATE records SET token_hash=? WHERE fqdn=?`, hashToken(tok), FQDN(name))
	if err != nil {
		return Record{}, "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Record{}, "", ErrNotFound
	}
	row := s.db.QueryRow(`SELECT `+cols+` FROM records WHERE fqdn=?`, FQDN(name))
	r, err := s.scan(row)
	return r, tok, err
}

// Get returns the record for an FQDN (without exposing the token).
func (s *Store) Get(name string) (Record, error) {
	row := s.db.QueryRow(`SELECT `+cols+` FROM records WHERE fqdn=?`, FQDN(name))
	r, err := s.scan(row)
	if err == sql.ErrNoRows {
		return Record{}, ErrNotFound
	}
	return r, err
}

// MarkUpdated records an IP change: it stamps both last_update (the change)
// and last_seen (a change is also a check-in), and who called.
func (s *Store) MarkUpdated(id int64, ip string, c Client) error {
	now := time.Now().Unix()
	if _, err := s.db.Exec(`UPDATE records SET last_ip=?, last_update=?, last_seen=?, last_peer=?, last_proto=?, last_agent=? WHERE id=?`,
		ip, now, now, c.Peer, c.Proto, c.Agent, id); err != nil {
		return err
	}
	// the overview's per-day count; best-effort (the change itself is stored)
	_, _ = s.db.Exec(`INSERT INTO ddns_daily (day, changes) VALUES (date(?, 'unixepoch'), 1)
		ON CONFLICT(day) DO UPDATE SET changes = changes + 1`, now)
	return nil
}

// MarkSeen records a check-in without an IP change (a nochg poll): it stamps
// last_seen and who called, leaving last_ip/last_update untouched. This is the liveness
// signal — proof the client is still polling even though DNS didn't change.
func (s *Store) MarkSeen(id int64, c Client) error {
	_, err := s.db.Exec(`UPDATE records SET last_seen=?, last_peer=?, last_proto=?, last_agent=? WHERE id=?`,
		time.Now().Unix(), c.Peer, c.Proto, c.Agent, id)
	return err
}

// TrafficRow is one host's traffic over a period (a day "YYYY-MM-DD" or a
// month "YYYY-MM"), for the admin history view.
type TrafficRow struct {
	Host     string
	Period   string
	Requests int64
	BytesIn  int64
	BytesOut int64
}

// AddTraffic accumulates a day's traffic delta for a host (UPSERT-add). day is
// "YYYY-MM-DD". A zero delta is a no-op the caller may skip.
func (s *Store) AddTraffic(host, day string, dReq, dIn, dOut int64) error {
	_, err := s.db.Exec(
		`INSERT INTO proxy_traffic (host, day, requests, bytes_in, bytes_out) VALUES (?,?,?,?,?)
		 ON CONFLICT(host, day) DO UPDATE SET
		   requests  = requests  + excluded.requests,
		   bytes_in  = bytes_in  + excluded.bytes_in,
		   bytes_out = bytes_out + excluded.bytes_out`,
		host, day, dReq, dIn, dOut)
	return err
}

// TrafficDaily returns per-host, per-day rows for the last `days` days (most
// recent first), summing nothing — the stored granularity is already daily.
func (s *Store) TrafficDaily(days int) ([]TrafficRow, error) {
	return s.trafficQuery(`SELECT host, day, requests, bytes_in, bytes_out
		FROM proxy_traffic
		WHERE day >= date('now', ?)
		ORDER BY day DESC, host ASC`, fmt.Sprintf("-%d days", days))
}

// TrafficMonthly returns per-host, per-month totals for the last `months`
// months (most recent first), summing the daily rows.
func (s *Store) TrafficMonthly(months int) ([]TrafficRow, error) {
	return s.trafficQuery(`SELECT host, substr(day,1,7) AS m, SUM(requests), SUM(bytes_in), SUM(bytes_out)
		FROM proxy_traffic
		WHERE day >= date('now', 'start of month', ?)
		GROUP BY host, m
		ORDER BY m DESC, host ASC`, fmt.Sprintf("-%d months", months-1))
}

func (s *Store) trafficQuery(q, arg string) ([]TrafficRow, error) {
	rows, err := s.db.Query(q, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficRow
	for rows.Next() {
		var r TrafficRow
		if err := rows.Scan(&r.Host, &r.Period, &r.Requests, &r.BytesIn, &r.BytesOut); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneTraffic deletes day rows older than keepDays, bounding the table.
func (s *Store) PruneTraffic(keepDays int) error {
	_, err := s.db.Exec(`DELETE FROM proxy_traffic WHERE day < date('now', ?)`,
		fmt.Sprintf("-%d days", keepDays))
	return err
}

func (r Record) String() string {
	fmtTime := func(t time.Time) string {
		if t.IsZero() || t.Unix() <= 0 {
			return "never"
		}
		return t.Format(time.RFC3339)
	}
	state := "enabled"
	if r.Disabled {
		state = "disabled"
	}
	out := fmt.Sprintf("#%d %-30s zone=%-20s ttl=%-4d last=%-15s (changed %s, seen %s) %s",
		r.ID, r.FQDN, r.Zone, r.TTL, r.LastIP, fmtTime(r.LastUpdate), fmtTime(r.LastSeen), state)
	if r.CreatedBy != "" {
		out += fmt.Sprintf(" created-by=%s (%s)", r.CreatedBy, fmtTime(r.CreatedAt))
	}
	if r.LastPeer != "" {
		out += " called-from=" + r.LastPeer
	}
	if r.Note != "" {
		out += fmt.Sprintf(" note=%q", r.Note)
	}
	return out
}
