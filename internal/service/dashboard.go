package service

import (
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/history"
	"github.com/chrismfz/goddns/internal/named"
)

// ZoneCard is one zone on the overview page, read from its stored snapshots
// (the history poller keeps them current): no zone transfer, no DNS query, so
// the overview stays fast with many zones.
type ZoneCard struct {
	Name     string
	Snapshot bool      // false: no snapshot yet (a new zone, or history off)
	Serial   uint32    // the newest snapshot's
	Changed  time.Time // when the newest snapshot was taken (the last change seen)
	Records  int
	Mail     MailSetup
	HasMail  bool // the zone has mail at all (an MX or any SPF/DKIM/DMARC)
	Dynamic  bool // updated over RFC 2136 (journal), not a hand-kept file

	// The latest change: the newest two snapshots' difference, SOA dropped.
	FromSerial     uint32
	Added, Removed []string
}

// ZoneCards is the overview of the zones a may work on: every zone served
// here for an admin, the granted ones for a user.
func (s *Service) ZoneCards(a Actor) ([]ZoneCard, error) {
	var zones []string
	dynamic := map[string]bool{}
	switch a.Role {
	case RoleAdmin:
		inv, err := s.inventory(s.cfg())
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, z := range inv.UserZones() {
			if n := NormZone(z.Name); hasHistory(z) && !seen[n] { // once, even if in several views
				seen[n] = true
				zones = append(zones, n)
				dynamic[n] = z.Kind() == "dynamic"
			}
		}
		sort.Strings(zones)
	case RoleUser:
		zs, err := s.MyZones(a)
		if err != nil {
			return nil, err
		}
		zones = zs
	default:
		return nil, ErrForbidden
	}
	cards := make([]ZoneCard, 0, len(zones))
	for _, z := range zones {
		c := s.zoneCard(z)
		c.Dynamic = dynamic[z]
		cards = append(cards, c)
	}
	return cards, nil
}

// hasHistory: the zone is one the history poller snapshots (a master, static
// or dynamic), so its card can fill in. Not the root hints ("." type hint),
// a slave, a forward or a stub zone.
func hasHistory(z named.Zone) bool {
	switch z.Kind() {
	case "static file", "dynamic":
		return true
	}
	return false
}

func (s *Service) zoneCard(zone string) ZoneCard {
	c := ZoneCard{Name: zone}
	snaps, err := s.store.SnapshotList(zone, 2)
	if err != nil || len(snaps) == 0 {
		return c
	}
	newest, ok, err := s.store.SnapshotByID(snaps[0].ID)
	if err != nil || !ok {
		return c
	}
	c.Snapshot, c.Serial, c.Changed = true, newest.Serial, newest.TakenAt
	rrs := snapshotRecords(newest.Content)
	for _, rr := range rrs { // as the zone page lists them: not SOA, the zone's NS or DNSSEC
		if TypeGroup(zone, rr) != "managed" {
			c.Records++
		}
	}
	c.Mail = ZoneMailSetup(zone, rrs)
	c.HasMail = c.Mail.MX > 0 || c.Mail.SPF || len(c.Mail.DKIM) > 0 || c.Mail.DMARC
	if len(snaps) > 1 {
		if older, ok, err := s.store.SnapshotByID(snaps[1].ID); err == nil && ok {
			added, removed := history.Diff(older.Content, newest.Content)
			c.FromSerial, c.Added, c.Removed = older.Serial, history.DropSOA(added), history.DropSOA(removed)
		}
	}
	return c
}

// snapshotRecords reads a snapshot (one record per line, zone-file form);
// a line that doesn't parse is skipped (the overview is best-effort).
func snapshotRecords(content string) []dns.RR {
	var out []dns.RR
	for _, line := range strings.Split(content, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if rr, err := dns.NewRR(line); err == nil && rr != nil {
			out = append(out, rr)
		}
	}
	return out
}

// RecentChanges is the latest change of each zone that has one, newest
// first, at most n.
func RecentChanges(cards []ZoneCard, n int) []ZoneCard {
	var out []ZoneCard
	for _, c := range cards {
		if c.FromSerial != 0 && len(c.Added)+len(c.Removed) > 0 {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Changed.After(out[j].Changed) })
	if len(out) > n {
		out = out[:n]
	}
	return out
}
