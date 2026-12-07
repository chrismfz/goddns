package service

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"time"

	"github.com/chrismfz/goddns/internal/insights"
	"github.com/chrismfz/goddns/internal/store"
)

// RunZoneInsights checks every zone served here every [insights] auto_hours
// (0: off; read each round, so a reload applies), a pause between zones so
// a round is a trickle, not a burst. The results feed "needs a look" and the
// Insights cache. Blocks until ctx ends; serve runs it in a goroutine.
func (s *Service) RunZoneInsights(ctx context.Context) {
	if !sleepCtx(ctx, 2*time.Minute) { // let the daemon settle after a start
		return
	}
	for {
		every := time.Duration(s.cfg().Insights.AutoHours) * time.Hour
		if every > 0 {
			s.ZoneInsightsRound(ctx, 20*time.Second)
		} else {
			every = time.Hour // off: look again later, in case it's turned on
		}
		if !sleepCtx(ctx, every) {
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ZoneInsightsRound checks each zone served here (the ones with a record
// set of their own: masters, as the history keeps) once, stores what it found
// wrong per zone, and forgets zones no longer served. It returns how many it
// checked.
func (s *Service) ZoneInsightsRound(ctx context.Context, pause time.Duration) int {
	logf := s.Logf
	if logf == nil {
		logf = log.Printf
	}
	cfg := s.cfg()
	inv, err := s.inventory(cfg)
	if err != nil {
		logf("insights auto: zone list: %v", err)
		return 0
	}
	served := map[string]bool{}
	var zones []string
	for _, z := range inv.UserZones() {
		if n := NormZone(z.Name); hasHistory(z) && !served[n] {
			served[n] = true
			zones = append(zones, n)
		}
	}
	ch := s.Checker
	if ch == nil {
		ch = func() *insights.Checker { return insights.New(server(cfg)) }
	}
	s.insightsOnce.Do(s.initInsights)
	withErr, withWarn := 0, 0
	for i, z := range zones {
		if i > 0 && !sleepCtx(ctx, pause) {
			return i
		}
		rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		r := ch().Run(rctx, z)
		cancel()
		if ctx.Err() != nil {
			return i
		}
		if r.Unreachable { // this host's network, not the zone: keep the last result
			logf("insights auto: %s not checked (the DNS servers didn't answer); its last result stays", z)
			continue
		}
		c := s.insights
		c.mu.Lock()
		c.m[z] = r // the page shows the same report
		c.mu.Unlock()
		probs, _ := json.Marshal(r.Problems())
		if err := s.store.ZoneInsightPut(store.ZoneInsight{Zone: z, CheckedAt: r.At, Errors: r.Errors, Warnings: r.Warnings, Problems: string(probs)}); err != nil {
			logf("insights auto: store %s: %v", z, err)
		}
		if r.Errors > 0 {
			withErr++
		} else if r.Warnings > 0 {
			withWarn++
		}
	}
	if len(zones) > 0 { // an empty list is more likely a hiccup than "nothing served"
		if err := s.store.ZoneInsightsPrune(served); err != nil {
			logf("insights auto: prune: %v", err)
		}
	}
	logf("insights auto: %d zones checked, %d with errors, %d with warnings only", len(zones), withErr, withWarn)
	return len(zones)
}

// ZoneProblems is what the latest automatic check found wrong in each of
// zones: an entry (maybe empty) for every zone with a result younger than
// maxAge. A zone without one is absent.
func (s *Service) ZoneProblems(zones []string, maxAge time.Duration) map[string][]insights.Check {
	all, err := s.store.ZoneInsights()
	if err != nil {
		return nil
	}
	ignored, _ := s.store.InsightsIgnored() // best-effort: on error, nothing is hidden
	out := map[string][]insights.Check{}
	for _, z := range zones {
		zi, ok := all[NormZone(z)]
		if !ok || time.Since(zi.CheckedAt) > maxAge {
			continue
		}
		var probs []insights.Check
		if json.Unmarshal([]byte(zi.Problems), &probs) != nil {
			continue
		}
		kept := []insights.Check{}
		for _, p := range probs {
			if !ignored[NormZone(z)][IgnoreKey(p.State, p.Title)] {
				kept = append(kept, p)
			}
		}
		out[NormZone(z)] = kept
	}
	return out
}

// ProblemsMaxAge: results older than this are too old to show (three
// rounds missed, or the automatic checks turned off).
func (s *Service) ProblemsMaxAge() time.Duration {
	h := s.cfg().Insights.AutoHours
	if h <= 0 {
		return 0
	}
	return time.Duration(3*h) * time.Hour
}

// IgnoreKey names an ignorable finding: its state and title, so ignoring a
// warning doesn't also hide it when it becomes an error.
func IgnoreKey(state insights.State, title string) string { return string(state) + "|" + title }

// IgnoreFinding marks (ignore) or unmarks one finding of a zone as known and
// accepted ("by design"): it stays in the Insights report but leaves "needs
// a look". key is IgnoreKey(state, title). For whoever may open the zone;
// audited.
func (s *Service) IgnoreFinding(a Actor, zone, key string, ignore bool) error {
	zone, key = NormZone(zone), strings.TrimSpace(key)
	state, title, _ := strings.Cut(key, "|")
	if zone == "" || title == "" || len(key) > 200 {
		return missing("zone and finding are needed")
	}
	if state != string(insights.Err) && state != string(insights.Warn) {
		return invalid("only an error or a warning can be ignored")
	}
	title = key // stored and audited as state|title
	if err := s.authZone(a, zone); err != nil {
		return err
	}
	if ignore {
		if err := s.store.InsightsIgnore(zone, title, a.User); err != nil {
			return err
		}
		s.Audit(a, "insights-ignore zone=%s finding=%q", zone, title)
		return nil
	}
	if err := s.store.InsightsUnignore(zone, title); err != nil {
		return err
	}
	s.Audit(a, "insights-unignore zone=%s finding=%q", zone, title)
	return nil
}

// IgnoredFindings is zone's ignored findings (titles), for whoever may open it.
func (s *Service) IgnoredFindings(a Actor, zone string) (map[string]bool, error) {
	if err := s.authZone(a, zone); err != nil {
		return nil, err
	}
	all, err := s.store.InsightsIgnored()
	if err != nil {
		return nil, err
	}
	if m := all[NormZone(zone)]; m != nil {
		return m, nil
	}
	return map[string]bool{}, nil
}
