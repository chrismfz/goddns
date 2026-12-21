package store

import (
	"database/sql"
	"strings"
	"time"
)

// Unlimited is a limit with no cap.
const Unlimited = -1

// Limits is what a user-role login may make, set by a billing system's
// product (provisioning) or an admin. Each field is a count (proxy traffic:
// GB a month); 0 = none, Unlimited (-1) = no cap.
type Limits struct {
	DDNSNames  int `json:"ddns_names"`  // DynDNS names the login owns
	ProxyHosts int `json:"proxy_hosts"` // proxy hosts the login made
	Tunnels    int `json:"tunnels"`
	DynZones   int `json:"dyn_zones"`  // DynDNS zones under its own domains (the wizard)
	TrafficGB  int `json:"traffic_gb"` // proxy traffic a month
}

// NoLimits is every field Unlimited: what a login with no row gets.
var NoLimits = Limits{Unlimited, Unlimited, Unlimited, Unlimited, Unlimited}

// LoginLimits is one login's row.
type LoginLimits struct {
	User string
	Limits
	UpdatedAt time.Time
	UpdatedBy string
}

// A login with no row has no limits (today's behaviour for a hand-made
// login); a row is written only by provisioning or an admin.
func migrateLimits(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS login_limits (
		user        TEXT PRIMARY KEY COLLATE NOCASE,
		ddns_names  INTEGER NOT NULL,
		proxy_hosts INTEGER NOT NULL,
		tunnels     INTEGER NOT NULL,
		dyn_zones   INTEGER NOT NULL,
		traffic_gb  INTEGER NOT NULL,
		updated_at  INTEGER NOT NULL,
		updated_by  TEXT NOT NULL
	);`)
	return err
}

// LimitsGet returns user's limits; ok is false when it has no row.
func (s *Store) LimitsGet(user string) (LoginLimits, bool, error) {
	var l LoginLimits
	var at int64
	err := s.db.QueryRow(`SELECT user, ddns_names, proxy_hosts, tunnels, dyn_zones, traffic_gb, updated_at, updated_by
		FROM login_limits WHERE user = ? COLLATE NOCASE`, user).
		Scan(&l.User, &l.DDNSNames, &l.ProxyHosts, &l.Tunnels, &l.DynZones, &l.TrafficGB, &at, &l.UpdatedBy)
	if err == sql.ErrNoRows {
		return LoginLimits{}, false, nil
	}
	if err != nil {
		return LoginLimits{}, false, err
	}
	l.UpdatedAt = time.Unix(at, 0)
	return l, true, nil
}

// LimitsPut sets user's limits, replacing the whole row.
func (s *Store) LimitsPut(user string, l Limits, by string) error {
	_, err := s.db.Exec(`INSERT INTO login_limits (user, ddns_names, proxy_hosts, tunnels, dyn_zones, traffic_gb, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user) DO UPDATE SET ddns_names = excluded.ddns_names, proxy_hosts = excluded.proxy_hosts,
			tunnels = excluded.tunnels, dyn_zones = excluded.dyn_zones, traffic_gb = excluded.traffic_gb,
			updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		user, l.DDNSNames, l.ProxyHosts, l.Tunnels, l.DynZones, l.TrafficGB, time.Now().Unix(), by)
	return err
}

// LimitsDel removes user's row (back to no limits). ok is false when there was none.
func (s *Store) LimitsDel(user string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM login_limits WHERE user = ? COLLATE NOCASE`, user)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// LimitsAll returns every row, keyed by the lowercase login name.
func (s *Store) LimitsAll() (map[string]LoginLimits, error) {
	rows, err := s.db.Query(`SELECT user, ddns_names, proxy_hosts, tunnels, dyn_zones, traffic_gb, updated_at, updated_by FROM login_limits`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]LoginLimits{}
	for rows.Next() {
		var l LoginLimits
		var at int64
		if err := rows.Scan(&l.User, &l.DDNSNames, &l.ProxyHosts, &l.Tunnels, &l.DynZones, &l.TrafficGB, &at, &l.UpdatedBy); err != nil {
			return nil, err
		}
		l.UpdatedAt = time.Unix(at, 0)
		out[strings.ToLower(l.User)] = l
	}
	return out, rows.Err()
}

// OwnedRecords counts the DynDNS records user owns.
func (s *Store) OwnedRecords(user string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM records WHERE owner = ? COLLATE NOCASE`, user).Scan(&n)
	return n, err
}
