package service

import (
	"context"
	"fmt"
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
	mu       sync.Mutex
	m        map[string]*insights.Report
	inflight map[string]*insightsCall // a check running now, per domain
	fresh    map[string]time.Time     // login|domain → its last fresh check
}

type insightsCall struct {
	done chan struct{}
	r    *insights.Report
}

// freshEvery: how often one login may re-check one domain past the cache.
const freshEvery = time.Minute

// Insights checks domain (see package insights) for a signed-in admin or
// user. A report younger than insightsTTL is reused unless fresh is set (at
// most once a minute per login and domain); requests for a domain being
// checked wait for that check instead of starting another. Read-only: DNS
// queries and TLS handshakes, nothing written, so not audited; each check is
// logged for abuse tracing.
func (s *Service) Insights(a Actor, domain string, fresh bool) (*InsightsResult, error) {
	if a.Role != RoleAdmin && a.Role != RoleUser {
		return nil, ErrForbidden
	}
	d, err := insights.NormDomain(domain)
	if err != nil {
		return nil, invalid("%v", err)
	}
	cfg := s.cfg()
	s.insightsOnce.Do(func() {
		s.insights = &insightsCache{m: map[string]*insights.Report{}, inflight: map[string]*insightsCall{}, fresh: map[string]time.Time{}}
	})
	c := s.insights
	key := a.User + "|" + d
	out := &InsightsResult{}

	c.mu.Lock()
	r, ok := c.m[d]
	if fresh && time.Since(c.fresh[key]) < freshEvery {
		fresh = false // re-checked a moment ago: the report is that fresh
	}
	switch call := c.inflight[d]; {
	case ok && !fresh && time.Since(r.At) < insightsTTL:
		c.mu.Unlock()
		out.Report, out.Cached = r, true
	case call != nil:
		c.mu.Unlock()
		<-call.done
		if call.r == nil {
			return nil, fmt.Errorf("the check of %s failed; try again", d)
		}
		out.Report = call.r
	default:
		call := &insightsCall{done: make(chan struct{})}
		c.inflight[d] = call
		if fresh {
			c.fresh[key] = time.Now()
		}
		c.mu.Unlock()
		// whatever happens, the waiters are released and the next request
		// starts a new check (call.r stays nil if Run panicked)
		defer func() {
			c.mu.Lock()
			if c.inflight[d] == call {
				delete(c.inflight, d)
			}
			c.mu.Unlock()
			select {
			case <-call.done:
			default:
				close(call.done)
			}
		}()

		ch := s.Checker
		if ch == nil {
			ch = func() *insights.Checker { return insights.New(server(cfg)) }
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		r = ch().Run(ctx, d)
		cancel()
		logf := s.Logf
		if logf == nil {
			logf = log.Printf
		}
		logf("insights user=%s peer=%s domain=%s errors=%d warnings=%d", auditSafe(a.User), auditSafe(a.Peer), d, r.Errors, r.Warnings)

		c.mu.Lock()
		for k, v := range c.m { // keep the maps small: drop what's stale
			if time.Since(v.At) >= insightsTTL {
				delete(c.m, k)
			}
		}
		for k, t := range c.fresh {
			if time.Since(t) >= freshEvery {
				delete(c.fresh, k)
			}
		}
		c.m[d] = r
		call.r = r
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
