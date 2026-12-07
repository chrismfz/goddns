package service

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/chrismfz/goddns/internal/insights"
)

// InsightsResult is a report plus what goddns knows about the domain itself.
type InsightsResult struct {
	*insights.Report
	ServedHere string // the zone, when it's served here and the actor may open it
	Cached     bool   // from the last few minutes, not checked just now
}

// insightsTTL is how long a report is reused: a domain checked again within
// it gets the same report (no new burst of queries and handshakes).
const insightsTTL = 10 * time.Minute

type insightsCache struct {
	mu sync.Mutex
	m  map[string]*insights.Report
}

// Insights checks domain (see package insights) for a signed-in admin or
// user. A report younger than insightsTTL is reused unless fresh is set.
// Read-only: DNS queries and TLS handshakes, nothing written, so not audited;
// each check is logged for abuse tracing.
func (s *Service) Insights(a Actor, domain string, fresh bool) (*InsightsResult, error) {
	if a.Role != RoleAdmin && a.Role != RoleUser {
		return nil, ErrForbidden
	}
	d, err := insights.NormDomain(domain)
	if err != nil {
		return nil, invalid("%v", err)
	}
	cfg := s.cfg()
	s.insightsOnce.Do(func() { s.insights = &insightsCache{m: map[string]*insights.Report{}} })
	c := s.insights
	c.mu.Lock()
	r, ok := c.m[d]
	c.mu.Unlock()
	out := &InsightsResult{}
	if ok && !fresh && time.Since(r.At) < insightsTTL {
		out.Report, out.Cached = r, true
	} else {
		ch := s.Checker
		if ch == nil {
			ch = func() *insights.Checker { return insights.New(server(cfg)) }
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		r = ch().Run(ctx, d)
		logf := s.Logf
		if logf == nil {
			logf = log.Printf
		}
		logf("insights user=%s peer=%s domain=%s errors=%d warnings=%d", auditSafe(a.User), auditSafe(a.Peer), d, r.Errors, r.Warnings)
		c.mu.Lock()
		for k, v := range c.m { // keep the cache small: drop what's stale
			if time.Since(v.At) >= insightsTTL {
				delete(c.m, k)
			}
		}
		c.m[d] = r
		c.mu.Unlock()
		out.Report = r
	}
	// served here? (only said to someone who may open the zone)
	if inv, err := s.inventory(cfg); err == nil {
		for _, z := range inv.UserZones() {
			if NormZone(z.Name) == d && s.authZone(a, d) == nil {
				out.ServedHere = d
			}
		}
	}
	return out, nil
}
