package service

import (
	"context"
	"errors"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
)

func TestPointsHere(t *testing.T) {
	cfg := &config.Config{PublicHost: "sdns.example"}
	s := New(func() *config.Config { return cfg }, nil)
	s.LookupHost = func(_ context.Context, n string) ([]string, error) {
		switch n {
		case "sdns.example":
			return []string{"192.0.2.1", "2001:db8::1"}, nil
		case "here.example":
			return []string{"2001:db8::1"}, nil
		case "away.example":
			return []string{"198.51.100.9"}, nil
		}
		return nil, errors.New("no such host")
	}
	if p := s.PointsHere("Here.example."); !p.Here || p.Name != "here.example" {
		t.Errorf("%+v", p)
	}
	if p := s.PointsHere("away.example"); p.Here || p.Err != "" || len(p.Ours) != 2 {
		t.Errorf("%+v", p)
	}
	if p := s.PointsHere("none.example"); p.Here || p.Err == "" {
		t.Errorf("%+v", p)
	}
	// no public_host: the admin UI's name stands in for this server
	cfg = &config.Config{Admin: config.AdminConfig{Enabled: true, Host: "sdns.example"}}
	if p := s.PointsHere("here.example"); !p.Here {
		t.Errorf("admin host fallback: %+v", p)
	}
}
