package service

import (
	"errors"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/store"
)

// Zone grants: a "user"-role login manages exactly the zones granted to it —
// each grant is one zone, never its subzones (a more specific zone served
// here is its own grant). An admin reaches every zone without grants.

// NormZone is the canonical spelling of a zone name in grants and checks:
// lowercase, no surrounding space, no trailing dot.
func NormZone(z string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z)), ".") }

// QualifyName resolves a hostname typed for zone into a FQDN:
//
//	"" or "@"            → the zone apex
//	"name."              → as written (absolute)
//	"x.zone" or "zone"   → absolute: it already ends in the zone (typing the
//	                       full name without the trailing dot must not become
//	                       x.zone.zone, which nobody ever means)
//	anything else        → relative to the zone ("test" → test.zone.)
//
// The UI's DDNS form and the CLI's name arguments share it.
func QualifyName(name, zone string) string {
	name = strings.TrimSpace(name)
	zone = NormZone(zone)
	switch {
	case name == "" || name == "@":
		return dns.Fqdn(zone)
	case strings.HasSuffix(name, "."):
		return name
	}
	l := strings.ToLower(name)
	if l == zone || strings.HasSuffix(l, "."+zone) {
		return dns.Fqdn(name)
	}
	return dns.Fqdn(name + "." + zone)
}

// NormalizeRRLine applies QualifyName's "already ends in the zone" rule to
// the owner (first field) of a zone-file record line: a full name typed
// without the trailing dot gets one, instead of zone-file semantics turning
// test.ddns.example into test.ddns.example.ddns.example. Everything else in
// the line keeps zone-file meaning (relative names, "@", absolute names).
func NormalizeRRLine(line, zone string) string {
	line = strings.TrimSpace(line)
	i := strings.IndexAny(line, " \t")
	if i <= 0 {
		return line
	}
	owner := line[:i]
	if owner == "@" || strings.HasSuffix(owner, ".") {
		return line
	}
	l, z := strings.ToLower(owner), NormZone(zone)
	if l == z || strings.HasSuffix(l, "."+z) {
		return owner + "." + line[i:]
	}
	return line
}

// grantSet returns the zones granted to a user-role actor.
func (s *Service) grantSet(a Actor) (map[string]bool, error) {
	zs, err := s.store.GrantsFor(a.User)
	if err != nil {
		return nil, err
	}
	m := make(map[string]bool, len(zs))
	for _, z := range zs {
		m[NormZone(z)] = true
	}
	return m, nil
}

// CanEditZone reports whether a may work on zone's records (an admin: any
// zone; a user: a granted one) — for pages that only show a form.
func (s *Service) CanEditZone(a Actor, zone string) error { return s.authZone(a, zone) }

// authZone allows an admin everything and a user only a granted zone. Any
// other role, or an empty one, is refused.
func (s *Service) authZone(a Actor, zone string) error {
	switch a.Role {
	case RoleAdmin:
		return nil
	case RoleUser:
		g, err := s.grantSet(a)
		if err != nil {
			return err
		}
		if g[NormZone(zone)] {
			return nil
		}
	}
	return ErrForbidden
}

// ownerZone returns the most specific zone served here that contains name
// ("" if none), the rule RFC2136 edits already follow: a record belongs to
// the deepest zone above it, so an edit through a parent zone can't write
// into a child zone's namespace.
func ownerZone(inv *named.Inventory, name string) string {
	name = dns.CanonicalName(name)
	best := ""
	for _, z := range inv.UserZones() {
		zn := dns.CanonicalName(z.Name)
		if dns.IsSubDomain(zn, name) && len(zn) > len(best) {
			best = zn
		}
	}
	return NormZone(best)
}

// grantToLogin stores a grant of zone to the login user, under userMu and
// only while the login exists: a UserDel running at the same time can't
// purge first and have the grant land after it, left for a later login of
// that name. It returns the login's stored spelling.
func (s *Service) grantToLogin(user, zone string) (string, error) {
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(user)
	if err != nil {
		return "", err
	}
	return u.Name, s.store.GrantAdd(u.Name, zone)
}

// Grant gives a database user one zone. The zone must be a zone named.conf
// serves (not a built-in): a typo, or "arpa", must not become a grant.
func (s *Service) Grant(a Actor, user, zone string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	zone = NormZone(zone)
	if user == "" || zone == "" {
		return missing("user and zone are required")
	}
	if _, err := s.account(user); err != nil {
		return err
	}
	inv, err := s.inventory(s.cfg())
	if err != nil {
		return err
	}
	found := false
	for _, z := range inv.UserZones() {
		if NormZone(z.Name) == zone {
			found = true
			break
		}
	}
	if !found {
		return invalid("zone %q is not served by this BIND (see the zones page)", zone)
	}
	name, err := s.grantToLogin(user, zone)
	if err != nil {
		return err
	}
	s.Audit(a, "grant-add user=%s zone=%s", name, zone)
	return nil
}

// Revoke removes one grant. It works for any name, so a grant can be
// cleaned up even after the zone left named.conf.
func (s *Service) Revoke(a Actor, user, zone string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	zone = NormZone(zone)
	if user == "" || zone == "" {
		return missing("user and zone are required")
	}
	if err := s.store.GrantDel(user, zone); err != nil {
		if errors.Is(err, store.ErrNoGrant) {
			return invalid("%s has no grant for %s", user, zone)
		}
		return err
	}
	s.Audit(a, "grant-del user=%s zone=%s", user, zone)
	// its DynDNS zone (made by the wizard below it) goes with it
	if inv, err := s.inventory(s.cfg()); err == nil {
		if c := dynChildOf(inv, zone); c != "" {
			if z := inv.ZoneByName(c); z != nil && z.Dynamic {
				if err := s.store.GrantDel(user, c); err == nil {
					s.Audit(a, "grant-del user=%s zone=%s (with its parent %s)", user, c, zone)
				}
			}
		}
	}
	return nil
}

// DDNSZones is the zones the actor can make DynDNS names in: the dynamic
// zones among its grants, then the zones shared for DynDNS when its plan
// gives names (an admin: nil, any zone).
func (s *Service) DDNSZones(a Actor) ([]string, error) {
	zs, err := s.MyZones(a)
	if err != nil {
		return zs, err
	}
	var out []string
	if len(zs) > 0 {
		if inv, err := s.inventory(s.cfg()); err != nil {
			out = append(out, zs...) // can't tell: offer them all, DDNSAdd still refuses a static one
		} else {
			for _, z := range zs {
				if iz := inv.ZoneByName(z); iz == nil || iz.Dynamic {
					out = append(out, z)
				}
			}
		}
	}
	if a.Role != RoleUser {
		return out, nil
	}
	if ok, err := s.sharedEntitled(a); err != nil || !ok {
		return out, err
	}
	shared, err := s.store.SharedList(SharedDDNS)
	if err != nil {
		return out, err
	}
	for _, d := range shared {
		if !containsStr(out, d.Name) {
			out = append(out, d.Name)
		}
	}
	return out, nil
}

// MyZones returns the zones the actor can manage by grant (an admin gets an
// empty list: they manage everything through the zones page).
func (s *Service) MyZones(a Actor) ([]string, error) {
	if a.Role != RoleUser {
		if a.Role == RoleAdmin {
			return nil, nil
		}
		return nil, ErrForbidden
	}
	zs, err := s.store.GrantsFor(a.User)
	sort.Strings(zs)
	return zs, err
}
