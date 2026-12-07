package service

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chrismfz/goddns/internal/backup"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/insights"
	"github.com/chrismfz/goddns/internal/named"
)

// Check is one line of the overview's health list or of "needs a look".
type Check struct {
	State  string // "ok", "warn", "err", "info"
	Title  string
	Detail string
	Href   string // where to fix it, if anywhere
}

// DaySeries is one chart: a count per UTC day, oldest first.
type DaySeries struct {
	Days  []string // "2026-12-07"
	Count []int64
	Total int64
	Max   int64
}

// HostCount is one proxy host's requests over a period.
type HostCount struct {
	Host     string
	Requests int64
}

// Stats is the admin overview: what's served, how busy it was, and whether
// everything that should be running is.
type Stats struct {
	Zones, Static, Dynamic int
	DDNSChanges            DaySeries // address changes per day
	ZoneChanges            DaySeries // new serials the history recorded
	Requests               DaySeries // proxy requests, all hosts
	TopHosts               []HostCount
	Backup                 *backup.Status // nil: no scheduled backup recorded yet
	CertDays               int            // days until the TLS certificate expires; -1 unknown
	CertNames              string
	Health                 []Check
}

// statsDays is how far back the overview's charts go.
const statsDays = 14

// Stats gathers the admin overview from the zone cards the page already
// read (ZoneCards and its error: the BIND inventory is read once per page).
// Best-effort throughout: a part that can't be read is reported in Health,
// never fails the page.
func (s *Service) Stats(a Actor, cards []ZoneCard, cardsErr error) (*Stats, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	cfg := s.cfg()
	st := &Stats{CertDays: -1}
	var health []Check

	// zones, and whether named answers for each
	if cardsErr != nil {
		health = append(health, Check{"err", "BIND config", "can't be read: " + cardsErr.Error(), "/zones"})
	} else {
		zones := make([]string, 0, len(cards))
		for _, c := range cards {
			zones = append(zones, c.Name)
			if c.Dynamic {
				st.Dynamic++
			} else {
				st.Static++
			}
		}
		st.Zones = len(zones)
		health = append(health, s.namedCheck(cfg, zones))
	}

	// charts
	series := func(get func(int) (map[string]int64, error), what string) DaySeries {
		m, err := get(statsDays)
		if err != nil {
			health = append(health, Check{"warn", what, "can't be read: " + err.Error(), ""})
		}
		return daySeries(m, time.Now().UTC(), statsDays)
	}
	st.DDNSChanges = series(s.store.DDNSChangesDaily, "DynDNS counts")
	st.ZoneChanges = series(s.store.ZoneChangesDaily, "zone history counts")
	st.Requests = series(s.store.RequestsDaily, "proxy traffic")
	if rows, err := s.store.TrafficDaily(6); err == nil {
		by := map[string]int64{}
		for _, r := range rows {
			by[r.Host] += r.Requests
		}
		for h, n := range by {
			st.TopHosts = append(st.TopHosts, HostCount{h, n})
		}
		sort.Slice(st.TopHosts, func(i, j int) bool {
			if st.TopHosts[i].Requests != st.TopHosts[j].Requests {
				return st.TopHosts[i].Requests > st.TopHosts[j].Requests
			}
			return st.TopHosts[i].Host < st.TopHosts[j].Host
		})
	}

	// the root helper, the backup, the certificate
	health = append(health, zonedCheck(cfg))
	b, bc := backupCheck(filepath.Dir(cfg.DBPath), time.Now())
	st.Backup = b
	health = append(health, bc)
	if cfg.TLSMode == config.TLSFiles || cfg.TLSMode == config.TLSHybrid {
		days, names, c := certCheck(cfg.CertFile, time.Now())
		st.CertDays, st.CertNames = days, names
		health = append(health, c)
	}
	st.Health = health
	return st, nil
}

// daySeries lays m out over the n days ending today (UTC), gaps as 0.
func daySeries(m map[string]int64, today time.Time, n int) DaySeries {
	var d DaySeries
	for i := n - 1; i >= 0; i-- {
		day := today.AddDate(0, 0, -i).Format("2006-01-02")
		c := m[day]
		d.Days, d.Count = append(d.Days, day), append(d.Count, c)
		d.Total += c
		if c > d.Max {
			d.Max = c
		}
	}
	return d
}

// namedCheck asks named for every zone's SOA (local, in parallel).
func (s *Service) namedCheck(cfg *config.Config, zones []string) Check {
	live := s.LiveSerial
	if live == nil {
		live = func(cfg *config.Config, zone string) (uint32, bool) { return named.CurrentSerial(zone, server(cfg)) }
	}
	var mu sync.Mutex
	var failed []string
	var wg sync.WaitGroup
	slots := make(chan struct{}, 16) // at most 16 queries in flight, however many zones
	start := time.Now()
	for _, z := range zones {
		wg.Add(1)
		slots <- struct{}{}
		go func(z string) {
			defer func() { <-slots; wg.Done() }()
			if _, ok := live(cfg, z); !ok {
				mu.Lock()
				failed = append(failed, z)
				mu.Unlock()
			}
		}(z)
	}
	wg.Wait()
	took := time.Since(start).Round(time.Millisecond)
	if len(failed) > 0 {
		sort.Strings(failed)
		return Check{"err", "named", fmt.Sprintf("no SOA for %d of %d zones: %s", len(failed), len(zones), strings.Join(failed, ", ")), "/zones"}
	}
	return Check{"ok", "named answers", fmt.Sprintf("SOA of all %d zones in %v", len(zones), took), ""}
}

// zonedCheck: the root helper's socket is there. (It isn't dialled: an empty
// connection would show up in the helper's log on every page view.)
func zonedCheck(cfg *config.Config) Check {
	if cfg.ZonedSocket == "" {
		return Check{"info", "goddns-zoned", "not configured: static zones are read-only", ""}
	}
	fi, err := os.Stat(cfg.ZonedSocket)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return Check{"err", "goddns-zoned", "no socket at " + cfg.ZonedSocket + ": static-zone edits will fail", ""}
	}
	return Check{"ok", "goddns-zoned", "static-zone helper listening", ""}
}

// backupStale: the scheduled backup runs daily; older than this is late.
const backupStale = 36 * time.Hour

func backupCheck(stateDir string, now time.Time) (*backup.Status, Check) {
	st, ok, err := backup.ReadStatus(stateDir)
	switch {
	case err != nil:
		return nil, Check{"warn", "Backup", "status can't be read: " + err.Error(), ""}
	case !ok:
		return nil, Check{"warn", "Backup", "no scheduled backup recorded yet (goddns-backup.timer)", ""}
	case !st.OK:
		return &st, Check{"err", "Backup failed", st.Time.Local().Format("2006-01-02 15:04") + ": " + st.Error, ""}
	case now.Sub(st.Time) > backupStale:
		return &st, Check{"warn", "Backup is late", "last good one " + st.Time.Local().Format("2006-01-02 15:04"), ""}
	}
	return &st, Check{"ok", "Nightly backup", fmt.Sprintf("%s · %d files, verified", st.Time.Local().Format("2006-01-02 15:04"), st.Files), ""}
}

// certCheck reads the served certificate (the first one in cert_file).
func certCheck(path string, now time.Time) (int, string, Check) {
	b, err := os.ReadFile(path)
	if err != nil {
		return -1, "", Check{"warn", "Certificate", "can't be read: " + err.Error(), ""}
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return -1, "", Check{"warn", "Certificate", path + " has no PEM certificate", ""}
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return -1, "", Check{"warn", "Certificate", "doesn't parse: " + err.Error(), ""}
	}
	names := strings.Join(c.DNSNames, ", ")
	days := int(c.NotAfter.Sub(now).Hours() / 24)
	when := c.NotAfter.Local().Format("2006-01-02")
	switch {
	case days < 0:
		return days, names, Check{"err", "Certificate expired", when + " · " + names, ""}
	case days <= 7:
		return days, names, Check{"err", "Certificate expires in " + plural(days, "day"), "renewal hasn't happened · " + names, ""}
	case days <= 21:
		return days, names, Check{"warn", "Certificate expires in " + plural(days, "day"), "certbot renews at 30; check certbot-renew.timer · " + names, ""}
	}
	return days, names, Check{"ok", "Certificate", "valid until " + when + " (" + plural(days, "day") + ") · " + names, ""}
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Attention is the overview's "needs a look": mail set-ups that receivers
// will reject or misread, and DynDNS routers that went quiet. Built from the
// zone cards and the quiet names the page already has (admin and user alike).
//
// probs is the latest automatic Insights result per zone (ZoneProblems):
// for a zone that has one, its errors and warnings stand in for the mail
// checks read from the snapshot (Insights covers SPF/DMARC as receivers see
// them, and more: delegation, nameservers, certificates).
func Attention(cards []ZoneCard, quiet []string, probs map[string][]insights.Check) []Check {
	var out []Check
	// a sub-zone without _dmarc inherits its organizational domain's policy:
	// receivers look one level up, so a parent here with DMARC covers it
	coveredByParent := func(name string) bool {
		for _, p := range cards {
			if p.Mail.DMARC && strings.HasSuffix(name, "."+p.Name) {
				return true
			}
		}
		return false
	}
	for _, c := range cards {
		if ps, ok := probs[c.Name]; ok {
			for _, p := range ps {
				state := "warn"
				if p.State == insights.Err {
					state = "err"
				}
				detail := p.Detail
				if p.Fix != "" {
					detail += " · fix: " + p.Fix
				}
				out = append(out, Check{state, c.Name + ": " + p.Title, detail, "/insights?d=" + c.Name})
			}
			continue
		}
		m := c.Mail
		href := "/zone?name=" + c.Name + "&t=mail"
		switch {
		case m.SPFCount > 1:
			out = append(out, Check{"err", c.Name + " has " + plural(m.SPFCount, "SPF record"), "receivers fail SPF altogether; merge them into one", href})
		case m.SPF && m.SPFLookups > 10:
			out = append(out, Check{"err", c.Name + " SPF needs " + fmt.Sprint(m.SPFLookups) + " DNS lookups", "more than 10: receivers fail it", href})
		case m.SPF && m.SPFLookups >= 9:
			out = append(out, Check{"warn", c.Name + " SPF uses " + fmt.Sprint(m.SPFLookups) + " of 10 lookups", "one more include and receivers fail it", href})
		case m.MX > 0 && !m.SPF:
			out = append(out, Check{"warn", c.Name + " receives mail but has no SPF", "anyone can send as @" + c.Name, href})
		}
		if m.MX > 0 && !m.DMARC && !coveredByParent(c.Name) {
			out = append(out, Check{"warn", c.Name + " has no DMARC record", "add one (p=none to start)", href})
		}
	}
	for _, n := range quiet {
		out = append(out, Check{"warn", n + " hasn't called in over a week", "router quiet? see its set-up help", "/ddns?name=" + n + "#setup"})
	}
	return out
}
