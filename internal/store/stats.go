package store

import "fmt"

// Per-UTC-day counts for the overview's charts, keyed "YYYY-MM-DD". A day
// with nothing is absent; the caller fills the gaps.

// DDNSChangesDaily is how many DynDNS address changes each day of the last
// days had (today included).
func (s *Store) DDNSChangesDaily(days int) (map[string]int64, error) {
	return s.dayCounts(`SELECT day, changes FROM ddns_daily WHERE day >= date('now', ?)`, days)
}

// ZoneChangesDaily is how many zone changes the history recorded each day:
// every snapshot that has an earlier one of the same zone (a zone's first
// snapshot is where its history starts, not a change).
func (s *Store) ZoneChangesDaily(days int) (map[string]int64, error) {
	return s.dayCounts(`SELECT date(s.taken_at, 'unixepoch') AS d, COUNT(*) FROM snapshots s
		WHERE s.taken_at >= CAST(strftime('%s', date('now', ?)) AS INTEGER)
		AND EXISTS (SELECT 1 FROM snapshots p WHERE p.zone = s.zone AND p.id < s.id)
		GROUP BY d`, days)
}

// RequestsDaily is the proxy's requests per day, all hosts together.
func (s *Store) RequestsDaily(days int) (map[string]int64, error) {
	return s.dayCounts(`SELECT day, SUM(requests) FROM proxy_traffic WHERE day >= date('now', ?) GROUP BY day`, days)
}

func (s *Store) dayCounts(q string, days int) (map[string]int64, error) {
	rows, err := s.db.Query(q, fmt.Sprintf("-%d days", days-1))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var d string
		var n int64
		if err := rows.Scan(&d, &n); err != nil {
			return nil, err
		}
		out[d] = n
	}
	return out, rows.Err()
}
