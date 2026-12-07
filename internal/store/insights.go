package store

import (
	"strings"
	"time"
)

// ZoneInsight is the latest automatic Insights check of a zone.
type ZoneInsight struct {
	Zone             string
	CheckedAt        time.Time
	Errors, Warnings int
	Problems         string // JSON: the report's errors and warnings
}

// ZoneInsightPut replaces zone's latest result.
func (s *Store) ZoneInsightPut(z ZoneInsight) error {
	_, err := s.db.Exec(`INSERT INTO zone_insights (zone, checked_at, errors, warnings, problems) VALUES (?,?,?,?,?)
		ON CONFLICT(zone) DO UPDATE SET checked_at=excluded.checked_at, errors=excluded.errors, warnings=excluded.warnings, problems=excluded.problems`,
		strings.ToLower(strings.TrimSuffix(z.Zone, ".")), z.CheckedAt.Unix(), z.Errors, z.Warnings, z.Problems)
	return err
}

// ZoneInsights is every zone's latest result, by zone name.
func (s *Store) ZoneInsights() (map[string]ZoneInsight, error) {
	rows, err := s.db.Query(`SELECT zone, checked_at, errors, warnings, problems FROM zone_insights`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ZoneInsight{}
	for rows.Next() {
		var z ZoneInsight
		var at int64
		if err := rows.Scan(&z.Zone, &at, &z.Errors, &z.Warnings, &z.Problems); err != nil {
			return nil, err
		}
		z.CheckedAt = time.Unix(at, 0)
		out[z.Zone] = z
	}
	return out, rows.Err()
}

// ZoneInsightsPrune drops results of zones no longer in keep.
func (s *Store) ZoneInsightsPrune(keep map[string]bool) error {
	all, err := s.ZoneInsights()
	if err != nil {
		return err
	}
	for z := range all {
		if !keep[z] {
			if _, err := s.db.Exec(`DELETE FROM zone_insights WHERE zone = ?`, z); err != nil {
				return err
			}
		}
	}
	return nil
}
