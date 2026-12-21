package service

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/store"
)

// Shared domains (docs/PROPOSAL-plans-free-paid.md, phase 2): an admin
// declares a zone "shared" for DynDNS, and a user-role login whose plan gives
// DynDNS names makes its own names there, <label>.<zone>, without holding the
// zone. The zone is the operator's, made once (by hand or with the wizard as
// admin); goddns only adds and removes names in it by UPDATE, as in any
// dynamic zone. Proxy hosts on a shared domain come with phase 2b.

// Shared kinds.
const (
	SharedDDNS  = "ddns"
	SharedProxy = "proxy"
)

// sharedLabelRe: a customer's label on a shared domain — one label, 3-32 of
// a-z 0-9 -, not starting or ending with a hyphen.
var sharedLabelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$`)

// reservedLabels are never a customer's on a shared domain: names people
// trust on any domain, and the operator's own.
var reservedLabels = map[string]bool{
	"www": true, "mail": true, "smtp": true, "imap": true, "pop": true, "pop3": true, "webmail": true,
	"admin": true, "administrator": true, "root": true, "api": true, "login": true, "signin": true, "secure": true,
	"account": true, "accounts": true, "billing": true, "pay": true, "payment": true, "support": true, "help": true,
	"ns": true, "ns1": true, "ns2": true, "ns3": true, "ns4": true, "dns": true, "ddns": true, "dyn": true,
	"proxy": true, "ftp": true, "cpanel": true, "whm": true, "autodiscover": true, "autoconfig": true,
	"localhost": true, "status": true, "panel": true, "clients": true, "portal": true, "vpn": true,
}

// SharedList returns the shared domains of kind ("" = all) (admin).
func (s *Service) SharedList(a Actor, kind string) ([]store.SharedDomain, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	return s.store.SharedList(kind)
}

// SharedAdd declares a zone shared for DynDNS (admin). The zone must be
// served here and dynamic (names are added to it by UPDATE).
func (s *Service) SharedAdd(a Actor, kind, name string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	kind, name = strings.TrimSpace(kind), NormZone(name)
	switch kind {
	case SharedDDNS:
	case SharedProxy:
		return invalid("shared proxy domains come with customer proxy hosts (phase 2b)")
	default:
		return invalid("kind %q: use %s", kind, SharedDDNS)
	}
	if name == "" {
		return missing("a zone is required")
	}
	inv, err := s.inventory(s.cfg())
	if err != nil {
		return err
	}
	z := inv.ZoneByName(name)
	if z == nil {
		return invalid("%s isn't a zone served here", name)
	}
	if !z.Dynamic {
		return invalid("%s is a static zone: DynDNS names need a dynamic one (update-policy for goddns's key)", name)
	}
	// only the operator's own zones: sharing a customer's zone would let every
	// plan make names inside that customer's domain
	grants, err := s.store.GrantsAll()
	if err != nil {
		return err
	}
	for login, zs := range grants {
		if containsStr(zs, name) {
			return invalid("%s is held by the login %s — only a zone no login holds can be shared", name, login)
		}
	}
	ok, err := s.store.SharedAdd(kind, name, a.User)
	if err != nil {
		return err
	}
	if !ok {
		return noChange("%s is already shared for %s", name, kind)
	}
	s.Audit(a, "shared-add kind=%s name=%s", kind, name)
	return nil
}

// SharedDel takes a declaration back (admin). Refused while customers' names
// are still in it (they'd stop working): those go first, on purpose (delete
// them, or purge the logins).
func (s *Service) SharedDel(a Actor, kind, name string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	kind, name = strings.TrimSpace(kind), NormZone(name)
	ok, err := s.store.IsShared(kind, name)
	if err != nil {
		return err
	}
	if !ok {
		return noChange("%s isn't shared for %s", name, kind)
	}
	if kind == SharedDDNS {
		names, err := s.customerNamesIn(name)
		if err != nil {
			return err
		}
		if len(names) > 0 {
			return invalid("%s still has customers' DynDNS names (%s) — delete them first", name, strings.Join(names, ", "))
		}
	}
	if _, err := s.store.SharedDel(kind, name); err != nil {
		return err
	}
	s.Audit(a, "shared-del kind=%s name=%s", kind, name)
	return nil
}

// customerNamesIn lists the names user-role logins made in zone without
// holding it (on it as a shared zone).
func (s *Service) customerNamesIn(zone string) ([]string, error) {
	recs, err := s.store.List()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range recs {
		if r.Owner == "" || NormZone(r.Zone) != zone {
			continue
		}
		if held, err := s.holds(r.Owner, zone); err != nil {
			return nil, err
		} else if !held {
			out = append(out, strings.TrimSuffix(r.FQDN, "."))
		}
	}
	sort.Strings(out)
	return out, nil
}

// holds reports whether login holds zone by grant.
func (s *Service) holds(login, zone string) (bool, error) {
	zs, err := s.store.GrantsFor(login)
	if err != nil {
		return false, err
	}
	for _, z := range zs {
		if NormZone(z) == NormZone(zone) {
			return true, nil
		}
	}
	return false, nil
}

// sharedDDNS reports whether zone is shared for DynDNS (false when the store
// can't answer: a shared zone is never reached on a guess).
func (s *Service) sharedDDNS(zone string) bool {
	ok, err := s.store.IsShared(SharedDDNS, NormZone(zone))
	return err == nil && ok
}

// sharedDDNSSet is every zone shared for DynDNS.
func (s *Service) sharedDDNSSet() (map[string]bool, error) {
	list, err := s.store.SharedList(SharedDDNS)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(list))
	for _, d := range list {
		out[d.Name] = true
	}
	return out, nil
}

// sharedEntitled: a may make names on shared domains — an admin, or a user
// whose plan (limits row) gives DynDNS names. A login without a plan gets
// nothing there.
func (s *Service) sharedEntitled(a Actor) (bool, error) {
	if a.Role == RoleAdmin {
		return true, nil
	}
	if a.Role != RoleUser {
		return false, nil
	}
	row, ok, err := s.store.LimitsGet(a.User)
	if err != nil || !ok {
		return false, err
	}
	return row.DDNSNames != 0, nil
}

// checkSharedName vets a customer's new name on a shared zone: exactly
// <label>.<zone>, a label of sharedLabelRe and not reserved, not taken by
// another DynDNS name, and with no records in the zone already (the
// operator's own names there are never taken over).
func (s *Service) checkSharedName(fqdn, zone string) error {
	name := strings.TrimSuffix(strings.ToLower(fqdn), ".")
	label, rest, ok := strings.Cut(name, ".")
	if !ok || rest != NormZone(zone) {
		return invalid("on %s a DynDNS name is one label: <name>.%s", NormZone(zone), NormZone(zone))
	}
	if !sharedLabelRe.MatchString(label) {
		return invalid("%q: use 3-32 of a-z 0-9 - (not starting or ending with -)", label)
	}
	// "xn--…" (and any "??--" prefix RFC 5891 keeps for encodings) is an IDN:
	// a look-alike of another name in a browser, never a customer's here
	if len(label) >= 4 && label[2:4] == "--" {
		return invalid("%q: a name with -- in its 3rd and 4th place (an IDN, xn--…) isn't allowed here", label)
	}
	if reservedLabels[label] {
		return invalid("%q is reserved — pick another name", label)
	}
	if _, err := s.store.Get(name); err == nil {
		return invalid("%s is taken — pick another name", name)
	}
	live, err := s.zoneRecords(NormZone(zone))
	if err != nil {
		return fmt.Errorf("read %s: %w", NormZone(zone), err) // fail closed
	}
	for _, rr := range live {
		if strings.EqualFold(strings.TrimSuffix(rr.Header().Name, "."), name) {
			return invalid("%s is taken — pick another name", name)
		}
	}
	return nil
}

// dropNames removes the A and AAAA records DynDNS wrote at names in zone, in
// one UPDATE (snapshotted), so a name freed on a shared zone stops answering
// before another customer can take it. Other types at the name are left.
func (s *Service) dropNames(zone string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	var ops []ddns.Op
	for _, n := range names {
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
			ops = append(ops, ddns.Op{Action: ddns.DelRRset, RR: &dns.ANY{Hdr: dns.RR_Header{Name: dns.Fqdn(n), Rrtype: t, Class: dns.ClassINET}}})
		}
	}
	if _, err := s.dynamicEditor(s.cfg()).Apply(NormZone(zone), ops); err != nil {
		return staleErr(NormZone(zone), err)
	}
	return nil
}

// PurgeKinds are what /provision/purge deletes.
var PurgeKinds = []string{SharedDDNS}

// PurgeResult is what a purge removed.
type PurgeResult struct {
	DDNS []string `json:"ddns"` // DynDNS names (no trailing dot)
}

// ProvisionPurge deletes what a billing client's login made on shared
// domains, for the kinds given (admin; the API's provision scope) — a
// terminated plan. "ddns": its DynDNS names in shared zones (their A/AAAA
// records go from the zone first, then the names and their tokens). Never a
// zone, and never a name in a zone the login holds (an own domain stays with
// staff). Only a user-role login linked to that same client.
func (s *Service) ProvisionPurge(a Actor, login, client string, kinds []string) (*PurgeResult, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	login, client = strings.TrimSpace(login), strings.TrimSpace(client)
	switch {
	case login == "" || client == "":
		return nil, missing("login and client are required")
	case !provisionClientRe.MatchString(client):
		return nil, invalid("client %q: use <system>:<id>, e.g. whmcs:842", client)
	case len(kinds) == 0:
		return nil, missing("kinds required: " + strings.Join(PurgeKinds, ", "))
	}
	for _, k := range kinds {
		if !containsStr(PurgeKinds, k) {
			return nil, invalid("kind %q: use %s", k, strings.Join(PurgeKinds, ", "))
		}
	}
	userMu.Lock()
	u, err := s.account(login)
	if err == nil {
		var owner string
		var ok bool
		if owner, ok, err = s.store.ProvisionOwner(u.Name); err == nil && (!ok || owner != client || u.Role != RoleUser) {
			err = conflict("%s isn't %s's login — not touching it", u.Name, client)
		}
	}
	userMu.Unlock()
	if err != nil {
		return nil, err
	}
	out := &PurgeResult{DDNS: []string{}}
	if containsStr(kinds, SharedDDNS) {
		if out.DDNS, err = s.purgeDDNS(a, u.Name, client); err != nil {
			return out, err
		}
	}
	return out, nil
}

// sharedNamesOf is login's DynDNS names on shared zones it doesn't hold, by
// zone (no trailing dots).
func (s *Service) sharedNamesOf(login string) (map[string][]string, error) {
	shared, err := s.sharedDDNSSet()
	if err != nil || len(shared) == 0 {
		return nil, err
	}
	recs, err := s.store.List()
	if err != nil {
		return nil, err
	}
	byZone := map[string][]string{}
	for _, r := range recs {
		z := NormZone(r.Zone)
		if r.Owner == "" || !sameLogin(r.Owner, login) || !shared[z] {
			continue
		}
		if held, err := s.holds(login, z); err != nil {
			return nil, err
		} else if held {
			continue // its own zone: staff's
		}
		byZone[z] = append(byZone[z], strings.TrimSuffix(r.FQDN, "."))
	}
	return byZone, nil
}

// dropSharedNames takes login's names on shared zones out of those zones
// (their records in goddns.db stay: the caller deletes them), so a deleted
// login's names stop answering and their labels are free again.
func (s *Service) dropSharedNames(login string) error {
	byZone, err := s.sharedNamesOf(login)
	if err != nil {
		return err
	}
	for z, names := range byZone {
		if err := s.dropNames(z, names); err != nil {
			return err
		}
	}
	return nil
}

// purgeDDNS deletes login's DynDNS names on shared zones it doesn't hold.
func (s *Service) purgeDDNS(a Actor, login, client string) ([]string, error) {
	byZone, err := s.sharedNamesOf(login)
	if err != nil {
		return nil, err
	}
	zones := make([]string, 0, len(byZone))
	for z := range byZone {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	done := []string{}
	for _, z := range zones {
		names := byZone[z]
		sort.Strings(names)
		if err := s.dropNames(z, names); err != nil {
			return done, err
		}
		for _, n := range names {
			if err := s.store.Del(n); err != nil {
				return done, err
			}
			s.dropNameGrants(a, NameKindDDNS, n, "purged")
			s.Audit(a, "provision-purge login=%s client=%s ddns=%s", login, auditSafe(client), n)
			done = append(done, n)
		}
	}
	return done, nil
}
