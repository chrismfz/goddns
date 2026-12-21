package service

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/insights"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

// DynSetupResult is what the DynDNS wizard does (apply) or would do: a
// dynamic child zone under a static parent, like ddns.myip.gr under myip.gr.
type DynSetupResult struct {
	Parent, Child string
	File, Stanza  string   // the child zone's file and include stanza
	Content       string   // its first zone file
	Delegation    []string // the NS records added to the parent
	ParentSerial  uint32   // apply: the parent's new serial
	PreSnapshot   int64    // apply: the parent before the change
	PublicNS      []string // who answers for the parent on the internet ("" lookup failed)
	PublicHere    bool     // ... our nameservers: the delegation needs nothing else
	PublicErr     string
	Granted       []string // logins given the child zone
}

// dynLabelRe: one DNS label for the child (dyn, home, ddns, …).
var dynLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// DynSetup is the DynDNS wizard: under parent (a static zone edited here
// that the actor holds) it makes the dynamic zone <label>.<parent> — DDNS
// updates with goddns' key, A/AAAA, inside that zone only — and delegates
// it from the parent (NS records, one checked write, snapshotted). The
// child goes to the parent's holders. apply=false runs every check and
// writes nothing. One child per parent; a name that already has records in
// the parent is refused (they'd stop being answered).
func (s *Service) DynSetup(a Actor, parent, label string, apply bool) (_ *DynSetupResult, err error) {
	parent, label = NormZone(parent), strings.ToLower(strings.TrimSpace(label))
	defer func() {
		if apply && err != nil && !IsForbidden(err) && !IsMissing(err) {
			s.Audit(a, "dyndns-setup-%s parent=%s label=%s err=%q", refusedOrFailed(err), parent, auditSafe(label), err.Error())
		}
	}()
	if err := s.authZone(a, parent); err != nil {
		return nil, err
	}
	if !dynLabelRe.MatchString(label) {
		return nil, invalid("%q: one label of a-z 0-9 - (e.g. dyn)", label)
	}
	// the login's plan: one DynDNS zone more, held to the create (a
	// preview only reads, and may wait on public DNS: no lock)
	if apply {
		limitMu.Lock()
		defer limitMu.Unlock()
	}
	if err := s.underLimit(a, s.kindDynZones()); err != nil {
		return nil, err
	}
	cfg := s.cfg()
	fed := s.fileEditor(cfg)
	if !EditsInPlace(fed, parent) {
		return nil, invalid("%s isn't a static zone edited here — DynDNS on it isn't possible from goddns", parent)
	}
	if len(cfg.ZoneNS) == 0 {
		return nil, invalid("no nameservers configured (zone_ns)")
	}
	child := label + "." + parent
	out := &DynSetupResult{Parent: parent, Child: child}

	inv, err := s.inventory(cfg)
	if err != nil {
		return nil, err
	}
	if c := dynChildOf(inv, parent); c != "" {
		return nil, invalid("%s already has a zone below it (%s) — one DynDNS zone per domain", parent, c)
	}
	for _, z := range inv.UserZones() { // a deeper zone below the chosen name
		if zn := NormZone(z.Name); zn != child && dns.IsSubDomain(dns.Fqdn(child), dns.Fqdn(zn)) {
			return nil, invalid("%s is served here below %s — pick another name", zn, child)
		}
	}
	live, err := s.zoneRecords(parent)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", parent, err)
	}
	var taken []string
	for _, rr := range live {
		if dns.IsSubDomain(dns.Fqdn(child), strings.ToLower(rr.Header().Name)) {
			taken = append(taken, PrettyRR(rr.String()))
		}
	}
	if len(taken) > 0 {
		return nil, invalid("%s already has records in %s (they would stop being answered): %s — pick another name", child, parent, strings.Join(taken, "; "))
	}

	p, err := s.zoneOpDyn(cfg, "zone-create", child, cfg.ZoneNS, true, false)
	if err != nil {
		return nil, err
	}
	out.File, out.Stanza, out.Content = p.File, p.Stanza, p.Content
	var ops []ddns.Op
	for _, ns := range cfg.ZoneNS {
		rr, err := dns.NewRR(fmt.Sprintf("%s 3600 IN NS %s", dns.Fqdn(child), dns.Fqdn(zonemgr.NormName(ns))))
		if err != nil {
			return nil, invalid("nameserver %q: %v", ns, err)
		}
		ops = append(ops, ddns.Op{Action: ddns.AddRR, RR: rr})
		out.Delegation = append(out.Delegation, rr.String())
	}
	if _, err := s.staticBatch(cfg, fed, parent, ops, false); err != nil {
		return nil, err
	}
	s.publicNS(cfg, out)
	if !apply {
		return out, nil
	}

	// the child first (rolled back by zonemgr on any failure), then the
	// delegation; if that is refused, the child goes again
	if _, err := s.zoneOpDyn(cfg, "zone-create", child, cfg.ZoneNS, true, true); err != nil {
		return nil, err
	}
	var serial uint32
	if soa := named.SOAOf(live); soa != nil {
		serial = soa.Serial
	}
	pre, err := s.store.SnapshotPut(parent, serial, named.Canonical(live), cfg.HistoryKeep)
	if err == nil {
		out.PreSnapshot = pre
		var b *batchResult
		if b, err = s.staticBatch(cfg, fed, parent, ops, true); err == nil {
			out.ParentSerial = b.Serial
		}
	}
	if err != nil {
		if _, derr := s.zoneOp(cfg, "zone-delete", child, nil, true); derr != nil {
			return nil, fmt.Errorf("delegating %s failed (%v), and removing it again failed too (%v) — remove it by hand", child, err, derr)
		}
		return nil, fmt.Errorf("delegating %s in %s failed, so it was removed again: %w", child, parent, err)
	}
	// the child goes to whoever holds the parent (and the actor, a user)
	_ = s.store.GrantsDelZone(child)
	holders, _ := s.zoneHolders(parent)
	if a.Role == RoleUser {
		holders = appendUniqStr(holders, a.User)
	}
	for _, u := range holders {
		if err := s.store.GrantAdd(u, child); err == nil {
			out.Granted = append(out.Granted, u)
		}
	}
	s.Audit(a, "dyndns-setup parent=%s zone=%s file=%s parent-serial=%d pre-snapshot=%d granted=%s",
		parent, child, out.File, out.ParentSerial, pre, strings.Join(out.Granted, ","))
	return out, nil
}

// DynRemoveResult is what removing a DynDNS zone does (or would do).
type DynRemoveResult struct {
	Parent, Child string
	Names         []string // the DynDNS names (and their tokens) that go with it
	Delegation    []string // the NS records removed from the parent
	MovedTo       string
}

// DynRemove undoes DynSetup: the parent's NS records for the child go (one
// checked write), the child zone is deleted (its file and journal moved
// aside), and so are its DynDNS names and their tokens. Only a dynamic
// child zone goddns manages, by a login that holds its parent.
func (s *Service) DynRemove(a Actor, child string, apply bool) (_ *DynRemoveResult, err error) {
	child = NormZone(child)
	defer func() {
		if apply && err != nil && !IsForbidden(err) && !IsMissing(err) {
			s.Audit(a, "dyndns-remove-%s zone=%s err=%q", refusedOrFailed(err), child, err.Error())
		}
	}()
	cfg := s.cfg()
	inv, err := s.inventory(cfg)
	if err != nil {
		return nil, err
	}
	z := inv.ZoneByName(child)
	if z == nil || !z.Dynamic {
		return nil, invalid("%s isn't a DynDNS zone", child)
	}
	managed, err := zonemgr.ManagedZones(cfg.ManagedInclude)
	if err != nil || !containsStr(managed, child) {
		return nil, invalid("%s wasn't made by goddns — remove it by hand", child)
	}
	parent := ""
	if i := strings.IndexByte(child, '.'); i > 0 {
		parent = child[i+1:]
	}
	if parent == "" || inv.ZoneByName(parent) == nil {
		return nil, invalid("%s has no parent zone here", child)
	}
	if err := s.authZone(a, parent); err != nil {
		return nil, err
	}
	out := &DynRemoveResult{Parent: parent, Child: child}
	recs, err := s.store.List()
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		if NormZone(r.Zone) == child {
			out.Names = append(out.Names, strings.TrimSuffix(r.FQDN, "."))
		}
	}
	sort.Strings(out.Names)
	live, err := s.zoneRecords(parent)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", parent, err)
	}
	var ops []ddns.Op
	for _, rr := range live {
		if rr.Header().Rrtype == dns.TypeNS && strings.EqualFold(rr.Header().Name, dns.Fqdn(child)) {
			ops = append(ops, ddns.Op{Action: ddns.DelRR, RR: rr})
			out.Delegation = append(out.Delegation, rr.String())
		}
	}
	fed := s.fileEditor(cfg)
	if len(ops) > 0 {
		if _, err := s.staticBatch(cfg, fed, parent, ops, false); err != nil {
			return nil, err
		}
	}
	if _, err := s.zoneOp(cfg, "zone-delete", child, nil, false); err != nil {
		return nil, err
	}
	if !apply {
		return out, nil
	}
	if len(ops) > 0 {
		var serial uint32
		if soa := named.SOAOf(live); soa != nil {
			serial = soa.Serial
		}
		if _, err := s.store.SnapshotPut(parent, serial, named.Canonical(live), cfg.HistoryKeep); err != nil {
			return nil, fmt.Errorf("snapshot before the change failed (%w) — nothing removed", err)
		}
		if _, err := s.staticBatch(cfg, fed, parent, ops, true); err != nil {
			return nil, err
		}
	}
	p, err := s.zoneOp(cfg, "zone-delete", child, nil, true)
	if err != nil {
		return nil, fmt.Errorf("the delegation was removed from %s, but deleting %s failed: %w", parent, child, err)
	}
	out.MovedTo = p.MovedTo
	for _, n := range out.Names {
		_ = s.store.Del(n)
		s.dropNameGrants(a, NameKindDDNS, n, "zone-removed")
	}
	_ = s.store.GrantsDelZone(child)
	s.Audit(a, "dyndns-remove zone=%s parent=%s names=%d moved_to=%s", child, parent, len(out.Names), out.MovedTo)
	return out, nil
}

// DynChild is the DynDNS zone below parent, if goddns made one ("" if not).
func (s *Service) DynChild(a Actor, parent string) (string, error) {
	parent = NormZone(parent)
	if err := s.authZone(a, parent); err != nil {
		return "", err
	}
	cfg := s.cfg()
	inv, err := s.inventory(cfg)
	if err != nil {
		return "", err
	}
	c := dynChildOf(inv, parent)
	if c == "" {
		return "", nil
	}
	if z := inv.ZoneByName(c); z == nil || !z.Dynamic {
		return "", nil
	}
	return c, nil
}

// dynChildOf: a zone served here directly below parent ("" if none).
func dynChildOf(inv *named.Inventory, parent string) string {
	for _, z := range inv.UserZones() {
		zn := NormZone(z.Name)
		if zn != parent && strings.HasSuffix(zn, "."+parent) && !strings.Contains(strings.TrimSuffix(zn, "."+parent), ".") {
			return zn
		}
	}
	return ""
}

// publicNS fills in who answers for the parent on the internet (from the
// root down, not this host's view), and whether that is us (zone_ns): then
// the delegation needs nothing else; otherwise the customer adds the NS
// records at the provider that does.
func (s *Service) publicNS(cfg *config.Config, out *DynSetupResult) {
	lookup := s.PublicNS
	if lookup == nil {
		lookup = func(domain string) ([]string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			return insights.New(server(cfg)).PublicNS(ctx, domain)
		}
	}
	ns, err := lookup(out.Parent)
	if err != nil {
		out.PublicErr = err.Error()
		return
	}
	out.PublicNS = ns
	ours := map[string]bool{}
	for _, n := range cfg.ZoneNS {
		ours[zonemgr.NormName(n)] = true
	}
	out.PublicHere = len(ns) > 0
	for _, n := range ns {
		out.PublicHere = out.PublicHere && ours[n]
	}
}

// zoneHolders is the logins granted zone.
func (s *Service) zoneHolders(zone string) ([]string, error) {
	all, err := s.store.GrantsAll()
	if err != nil {
		return nil, err
	}
	var out []string
	for u, zs := range all {
		for _, z := range zs {
			if NormZone(z) == zone {
				out = append(out, u)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func appendUniqStr(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if NormZone(x) == v {
			return true
		}
	}
	return false
}
