package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestZoneInsights(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Unix(1796600000, 0)
	s.ZoneInsightPut(ZoneInsight{Zone: "Example.com.", CheckedAt: at, Errors: 1, Problems: `[{"title":"x"}]`})
	s.ZoneInsightPut(ZoneInsight{Zone: "example.com", CheckedAt: at.Add(time.Hour), Warnings: 2, Problems: `[]`})
	s.ZoneInsightPut(ZoneInsight{Zone: "gone.example", CheckedAt: at, Problems: `[]`})
	m, err := s.ZoneInsights()
	if err != nil || len(m) != 2 || m["example.com"].Warnings != 2 || m["example.com"].Errors != 0 || !m["example.com"].CheckedAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("%+v %v", m, err)
	}
	if err := s.ZoneInsightsPrune(map[string]bool{"example.com": true}); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.ZoneInsights(); len(m) != 1 {
		t.Fatalf("pruned: %+v", m)
	}
}
