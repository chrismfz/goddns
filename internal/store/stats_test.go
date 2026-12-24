package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDailyCounts(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	today := time.Now().UTC().Format("2006-01-02")

	r, _, _ := s.Add("home.example.com", "example.com", 60)
	s.MarkUpdated(r.ID, "192.0.2.1", Client{})
	s.MarkUpdated(r.ID, "192.0.2.2", Client{})
	s.MarkSeen(r.ID, Client{}) // a check-in is not a change
	if m, err := s.DDNSChangesDaily(14); err != nil || m[today] != 2 || len(m) != 1 {
		t.Fatalf("ddns: %v %v", m, err)
	}

	s.SnapshotPut("example.com", 1, "a", 50) // where history starts: not a change
	s.SnapshotPut("example.com", 2, "b", 50)
	s.SnapshotPut("example.com", 3, "c", 50)
	s.SnapshotPut("example.org", 1, "a", 50)
	if m, err := s.ZoneChangesDaily(14); err != nil || m[today] != 2 {
		t.Fatalf("zones: %v %v", m, err)
	}

	s.AddTraffic("a.example.net", today, 5, 0, 0)
	s.AddTraffic("b.example.net", today, 7, 0, 0)
	s.AddTraffic("a.example.net", "2000-01-01", 99, 0, 0) // outside the window
	if m, err := s.RequestsDaily(14); err != nil || m[today] != 12 || len(m) != 1 {
		t.Fatalf("requests: %v %v", m, err)
	}
}
