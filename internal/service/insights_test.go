package service

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/insights"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/store"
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

// Public checks: only with [insights] public; each new check counts against
// the address's hourly quota (an IPv6 /64 as one) and the total; a cached
// report is free; "served here" is never said.
func TestPublicInsights(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	runs := 0
	s.Checker = offline(&runs)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x/a"}}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	ip := net.ParseIP("203.0.113.7")
	if _, err := s.PublicInsights(ip, "example.com"); !IsForbidden(err) {
		t.Fatalf("public off: %v", err)
	}
	cfg := s.cfg()
	cfg.Insights.Public, cfg.Insights.PerHour, cfg.Insights.TotalPerHour = true, 2, 3
	if r, err := s.PublicInsights(ip, "example.com"); err != nil || r.ServedHere != "" {
		t.Fatalf("first: %+v %v", r, err)
	}
	if _, err := s.PublicInsights(ip, "example.com"); err != nil { // cached
		t.Fatal(err)
	}
	if _, err := s.PublicInsights(ip, "example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PublicInsights(ip, "example.net"); !IsRateLimited(err) {
		t.Fatalf("over the address quota: %v", err)
	}
	// two addresses in one IPv6 /64 share a quota
	a, b := net.ParseIP("2001:db8:1:2::1"), net.ParseIP("2001:db8:1:2::99")
	s.PublicInsights(a, "example.info")
	if _, err := s.PublicInsights(b, "example.biz"); !IsRateLimited(err) || !strings.Contains(err.Error(), "too many checks") {
		t.Fatalf("the total (3) is used up: %v", err)
	}
	if runs != 3 {
		t.Fatalf("runs: %d", runs)
	}
}

// Two services (the UI's and the API's) sharing one state: one cache, one
// set of public quotas.
func TestInsightsShared(t *testing.T) {
	s1, _, _, _ := newSvc(t, "")
	s2, _, _, _ := newSvc(t, "")
	st := NewInsightsState()
	s1.ShareInsights(st)
	s2.ShareInsights(st)
	runs := 0
	for _, s := range []*Service{s1, s2} {
		s.Checker = offline(&runs)
		s.Inv = func(*config.Config) (*named.Inventory, error) { return &named.Inventory{}, nil }
		c := s.cfg()
		c.Insights.Public, c.Insights.PerHour, c.Insights.TotalPerHour = true, 2, 100
	}
	ip := net.ParseIP("203.0.113.7")
	if _, err := s1.PublicInsights(ip, "example.com"); err != nil {
		t.Fatal(err)
	}
	if r, err := s2.PublicInsights(ip, "example.com"); err != nil || !r.Cached || runs != 1 {
		t.Fatalf("the other service's report: %+v %v runs=%d", r, err, runs)
	}
	if _, err := s2.PublicInsights(ip, "example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.PublicInsights(ip, "example.net"); !IsRateLimited(err) {
		t.Fatalf("2 checks between both services: %v", err)
	}
	// an unshared service still has its own
	s3, _, _, _ := newSvc(t, "")
	s3.Checker = offline(&runs)
	s3.Inv = s1.Inv
	if r, _ := s3.Insights(who, "example.com", false); r.Cached {
		t.Fatal("s3 has a state of its own")
	}
}

// One automatic round: every master zone served here is checked once, its
// problems stored; a zone no longer served is forgotten; ZoneProblems
// returns only fresh results.
func TestZoneInsightsRound(t *testing.T) {
	s, st, lines, _ := newSvc(t, "")
	runs := 0
	s.Checker = offline(&runs)
	inv := &named.Inventory{Zones: []named.Zone{
		{Name: "example.com", Type: "master", Path: "/x/a"},
		{Name: "dyn.example.com", Type: "master", Path: "/x/b", Dynamic: true},
		{Name: ".", Type: "hint"}, {Name: "sec.example", Type: "slave"},
	}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	st.ZoneInsightPut(store.ZoneInsight{Zone: "gone.example", CheckedAt: time.Now(), Problems: "[]"})

	if n := s.ZoneInsightsRound(context.Background(), 0); n != 2 || runs != 2 {
		t.Fatalf("checked %d, runs %d", n, runs)
	}
	all, _ := st.ZoneInsights()
	if len(all) != 2 || all["example.com"].Errors != 1 || !strings.Contains(all["example.com"].Problems, "Delegation") {
		t.Fatalf("stored: %+v", all)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "insights auto: 2 zones checked, 2 with errors") {
		t.Fatalf("log: %v", *lines)
	}
	// the page gets the same report from the cache
	if r, _ := s.Insights(who, "example.com", false); !r.Cached || runs != 2 {
		t.Fatalf("cache: %+v runs=%d", r, runs)
	}
	p := s.ZoneProblems([]string{"example.com", "other.example"}, time.Hour)
	if len(p) != 1 || len(p["example.com"]) != 1 || p["example.com"][0].State != insights.Err {
		t.Fatalf("problems: %+v", p)
	}
	if p := s.ZoneProblems([]string{"example.com"}, 0); len(p) != 0 {
		t.Fatalf("too old: %+v", p)
	}
	if s.ProblemsMaxAge() != 18*time.Hour {
		t.Fatalf("max age: %v", s.ProblemsMaxAge())
	}
}
