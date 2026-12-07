package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/insights"
	"github.com/chrismfz/goddns/internal/named"
)

// offline is a checker with no network: every query fails (so a report
// says the delegation can't be checked). runs counts the checks made.
func offline(runs *int) func() *insights.Checker {
	return func() *insights.Checker {
		*runs++
		return &insights.Checker{Resolver: "x:53", Roots: []string{"r:53"},
			Exchange: func(context.Context, *dns.Msg, string, bool) (*dns.Msg, error) { return nil, errors.New("offline") }}
	}
}

func TestInsights(t *testing.T) {
	s, _, lines, _ := newSvc(t, "")
	runs := 0
	s.Checker = offline(&runs)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x/a"}}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }

	if _, err := s.Insights(Actor{User: "x"}, "example.com", false); !IsForbidden(err) {
		t.Fatalf("no role: %v", err)
	}
	if _, err := s.Insights(who, "not a domain", false); !IsInvalid(err) {
		t.Fatalf("bad name: %v", err)
	}
	r, err := s.Insights(who, "EXAMPLE.com.", false)
	if err != nil || r.Domain != "example.com" || r.Cached || r.ServedHere != "example.com" || r.Errors != 1 || runs != 1 {
		t.Fatalf("first: %+v %v runs=%d", r, err, runs)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "insights user=chris peer=192.0.2.1 domain=example.com errors=1") {
		t.Fatalf("log: %v", *lines)
	}
	if r, _ := s.Insights(who, "example.com", false); !r.Cached || runs != 1 {
		t.Fatalf("cached: %+v runs=%d", r, runs)
	}
	if r, _ := s.Insights(who, "example.com", true); r.Cached || runs != 2 {
		t.Fatalf("fresh: %+v runs=%d", r, runs)
	}
	// again within the minute: the report just made
	if r, _ := s.Insights(who, "example.com", true); !r.Cached || runs != 2 {
		t.Fatalf("throttled fresh: %+v runs=%d", r, runs)
	}
	// a user may check any domain, but "served here" only for a granted zone
	s.UserAdd(who, "ann", "annpass1234", RoleUser)
	if r, err := s.Insights(Actor{User: "ann", Role: RoleUser}, "example.com", false); err != nil || r.ServedHere != "" {
		t.Fatalf("ungranted user: %+v %v", r, err)
	}
	s.Grant(who, "ann", "example.com")
	if r, _ := s.Insights(Actor{User: "ann", Role: RoleUser}, "example.com", false); r.ServedHere != "example.com" {
		t.Fatalf("granted user: %+v", r)
	}
}

// Requests for a domain being checked wait for that check.
func TestInsightsOnce(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	s.Inv = func(*config.Config) (*named.Inventory, error) { return &named.Inventory{}, nil }
	var mu sync.Mutex
	runs := 0
	release := make(chan struct{})
	s.Checker = func() *insights.Checker {
		mu.Lock()
		runs++
		mu.Unlock()
		return &insights.Checker{Resolver: "x:53", Roots: []string{"r:53"},
			Exchange: func(context.Context, *dns.Msg, string, bool) (*dns.Msg, error) {
				<-release
				return nil, errors.New("offline")
			}}
	}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.Insights(who, "example.org", false) }()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if runs != 1 {
		t.Fatalf("runs: %d", runs)
	}
}

// A check that panics releases its waiters; the next request checks again.
func TestInsightsPanicReleases(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	s.Inv = func(*config.Config) (*named.Inventory, error) { return &named.Inventory{}, nil }
	s.Checker = func() *insights.Checker {
		return &insights.Checker{Resolver: "x:53", Roots: []string{"r:53"},
			Exchange: func(context.Context, *dns.Msg, string, bool) (*dns.Msg, error) { panic("boom") }}
	}
	func() {
		defer func() { recover() }()
		s.Insights(who, "example.net", false)
	}()
	runs := 0
	s.Checker = offline(&runs)
	done := make(chan struct{})
	go func() { s.Insights(who, "example.net", false); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a request after a panicked check hangs")
	}
	if runs != 1 {
		t.Fatalf("runs: %d", runs)
	}
}
