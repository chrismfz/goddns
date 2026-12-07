package service

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/chrismfz/goddns/internal/insights"
)

// InsightsResult is a report plus what goddns knows about the domain itself.
type InsightsResult struct {
	*insights.Report
	ServedHere string `json:"served_here,omitempty"` // the zone, when it's served here and the actor may open it
	Cached     bool   `json:"cached"`                // from the last few minutes, not checked just now
}

// insightsTTL is how long a report is reused: a domain checked again within
// it gets the same report (no new burst of queries and handshakes).
const insightsTTL = 10 * time.Minute

// InsightsState is what Insights keeps between checks: the report cache,
// the checks running now, and the quotas. One per process: serve hands the
// same one to the admin UI's and the API's services (ShareInsights), so the
// page and the JSON share one cache and one set of limits.
type InsightsState struct {
	mu       sync.Mutex
	m        map[string]*insights.Report
	inflight map[string]*insightsCall // a check running now, per domain
	fresh    map[string]time.Time     // login|domain → its last fresh check
	byAddr   map[string][]time.Time   // public checks in the last hour, per client address
	all      []time.Time              // all public checks in the last hour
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
	return s.insightsCheck(a, domain, fresh, nil)
}

// PublicInsights is Insights for someone not signed in, when [insights]
// public is on: no fresh re-checks, never "served by us", and each NEW check
// (a cached report is free) counts against per_hour for the client's address
// (an IPv6 /64 as one) and total_per_hour for everyone.
func (s *Service) PublicInsights(peer net.IP, domain string) (*InsightsResult, error) {
	cfg := s.cfg()
	if !cfg.Insights.Public {
		return nil, ErrForbidden
	}
	if peer == nil {
		return nil, invalid("no client address")
	}
	key := peer.String()
	if peer.To4() == nil {
		key = peer.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	a := Actor{User: "public", Peer: peer.String(), Via: "public"}
	return s.insightsCheck(a, domain, false, func() error { return s.publicQuota(key, cfg.Insights.PerHour, cfg.Insights.TotalPerHour) })
}

// publicQuota takes one public check from key's hourly quota and the total.
// Called with the cache's lock held, right before a new check is registered,
// so a request that ends up waiting for someone else's check isn't charged.
func (s *Service) publicQuota(key string, perHour, total int) error {
	c := s.insights
	now := time.Now()
	keep := func(ts []time.Time) []time.Time {
		out := ts[:0]
		for _, t := range ts {
			if now.Sub(t) < time.Hour {
				out = append(out, t)
			}
		}
		return out
	}
	c.all = keep(c.all)
	for k, ts := range c.byAddr {
		if ts = keep(ts); len(ts) == 0 {
			delete(c.byAddr, k)
		} else {
			c.byAddr[k] = ts
		}
	}
	if len(c.byAddr[key]) >= perHour {
		return rateLimited("%d checks an hour from one address: try again later, or sign in", perHour)
	}
	if len(c.all) >= total {
		return rateLimited("too many checks right now: try again later")
	}
	c.byAddr[key] = append(c.byAddr[key], now)
	c.all = append(c.all, now)
	return nil
}

// NewInsightsState is an empty Insights state.
func NewInsightsState() *InsightsState {
	return &InsightsState{m: map[string]*insights.Report{}, inflight: map[string]*insightsCall{},
		fresh: map[string]time.Time{}, byAddr: map[string][]time.Time{}}
}

// ShareInsights makes s use st (shared with other services of this process)
// instead of a state of its own. Call it before serving.
func (s *Service) ShareInsights(st *InsightsState) { s.insights = st }

func (s *Service) initInsights() {
	if s.insights == nil {
		s.insights = NewInsightsState()
	}
}

// insightsCheck is the shared part: the cache, one check per domain at a
// time, and quota (nil for signed-in logins) taken before a NEW check runs.
func (s *Service) insightsCheck(a Actor, domain string, fresh bool, quota func() error) (*InsightsResult, error) {
	d, err := insights.NormDomain(domain)
	if err != nil {
		return nil, invalid("%v", err)
	}
	cfg := s.cfg()
	s.insightsOnce.Do(s.initInsights)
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
		if quota != nil {
			if err := quota(); err != nil { // under the lock: see publicQuota
				c.mu.Unlock()
				return nil, err
			}
		}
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
	if inv, err := s.inventory(cfg); err == nil && a.Role != "" {
		for _, z := range inv.UserZones() {
			if NormZone(z.Name) == d && s.authZone(a, d) == nil {
				out.ServedHere = d
			}
		}
	}
	return out, nil
}

// InsightsPublic reports whether [insights] public is on, and the origins
// allowed to read the JSON from a browser.
func (s *Service) InsightsPublic() (public bool, cors []string) {
	c := s.cfg().Insights
	return c.Public, c.CORS
}
