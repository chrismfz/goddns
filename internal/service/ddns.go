package service

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/store"
)

// DefaultDDNSTTL is the TTL a new DDNS record gets when none is given.
const DefaultDDNSTTL = 60

// DDNSList returns every DDNS record (token → hostname binding); a user-role
// actor gets the records it created in zones it still holds or that are
// shared for DynDNS, plus the names assigned to it by name grant. A user never sees an admin's records just
// for holding the zone (they may serve the admin's own infrastructure):
// assigning one is how it's shared.
func (s *Service) DDNSList(a Actor) ([]store.Record, error) {
	switch a.Role {
	case RoleAdmin:
		return s.store.List()
	case RoleUser:
		g, err := s.grantSet(a)
		if err != nil {
			return nil, err
		}
		names, err := s.MyNames(a)
		if err != nil {
			return nil, err
		}
		assigned := map[string]bool{}
		for _, n := range names.DDNS {
			assigned[n] = true
		}
		shared, err := s.sharedDDNSSet()
		if err != nil {
			return nil, err
		}
		all, err := s.store.List()
		if err != nil {
			return nil, err
		}
		var out []store.Record
		for _, r := range all {
			z := NormZone(r.Zone)
			if (r.Owner != "" && sameLogin(r.Owner, a.User) && (g[z] || shared[z])) || assigned[store.NormName(r.FQDN)] {
				out = append(out, forActor(a, r))
			}
		}
		return out, nil
	}
	return nil, ErrForbidden
}

// DDNSTokenAllowed decides, when a DDNS token is used, whether its record
// may still be updated. A record made by an admin or the CLI (no owner)
// always may. A record a user-role login made may only while that login
// exists in the account store, is active, and is an admin or still holds the
// record's zone (or the zone is shared for DynDNS): revoking the grant, disabling or deleting the login stops
// the token at once, and re-granting restores it (decided at use, never
// copied onto the token).
//
// It returns (true, nil) to allow, (false, nil) to refuse — the caller
// answers as for a wrong token, so nobody learns why — and an error when the
// account store can't answer. Without an account store (it failed to open)
// every owned token fails with an error — still closed, but answered as a
// server error (911), not badauth: routers back off or give up on badauth,
// and would stay stale after the store is fixed. Admin tokens keep working.
func (s *Service) DDNSTokenAllowed(rec store.Record) (bool, error) {
	if rec.Owner == "" {
		return true, nil
	}
	acc, err := s.accounts()
	if err != nil {
		s.noAcctWarn.Do(func() {
			logf := s.Logf
			if logf == nil {
				logf = log.Printf
			}
			logf("WARNING: DDNS tokens of names made by user logins are refused: the account store (goauth) is not open (%v)", err)
		})
		return false, err
	}
	u, err := acc.Get(rec.Owner)
	if errors.Is(err, accounts.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !u.Active {
		return false, nil
	}
	switch u.Role {
	case RoleAdmin:
		return true, nil
	case RoleUser:
		zs, err := s.store.GrantsFor(u.Name)
		if err != nil {
			return false, err
		}
		zone := NormZone(rec.Zone)
		for _, z := range zs {
			if NormZone(z) == zone {
				return true, nil
			}
		}
		// its own name on a shared zone (a plan's)
		if s.sharedDDNS(zone) {
			return true, nil
		}
		// the name assigned to the owner by name grant counts too
		return s.store.HasNameGrant(u.Name, NameKindDDNS, rec.FQDN)
	}
	return false, nil
}

// forActor leaves out what is staff's on a record a user-role login sees:
// the note, and who made or owns the name unless it is that login (a name
// lent to it may be another customer's).
func forActor(a Actor, r store.Record) store.Record {
	if a.Role != RoleAdmin {
		r.Note = ""
		if !sameLogin(r.Owner, a.User) {
			// whose it is, and that customer's router
			r.Owner, r.LastPeer, r.LastProto, r.LastAgent = "", "", "", ""
		}
		if !sameLogin(r.CreatedBy, a.User) {
			r.CreatedBy, r.CreatedVia = "", ""
		}
	}
	return r
}

// ddnsRecord loads a record the actor may touch, and how a user reaches it
// ("zone": it made it and holds the zone; "name": a name grant; "" for an
// admin). A user gets ErrForbidden for a record it can't reach and for one
// that doesn't exist alike, so it can't probe which hostnames others hold.
func (s *Service) ddnsRecord(a Actor, fqdn string) (store.Record, string, error) {
	rec, err := s.store.Get(strings.TrimSpace(fqdn))
	if err != nil {
		if a.Role != RoleAdmin {
			return store.Record{}, "", ErrForbidden
		}
		return store.Record{}, "", err
	}
	switch a.Role {
	case RoleAdmin:
		return rec, "", nil
	case RoleUser:
		via, err := s.ddnsVia(a, rec)
		if err != nil {
			return store.Record{}, "", err
		}
		if via != "" {
			return forActor(a, rec), via, nil
		}
	}
	return store.Record{}, "", ErrForbidden
}

// DDNSGet returns one DDNS record by hostname.
func (s *Service) DDNSGet(a Actor, fqdn string) (store.Record, error) {
	rec, _, err := s.ddnsRecord(a, fqdn)
	return rec, err
}

// NewDDNS is a DDNS record to create.
type NewDDNS struct {
	FQDN, Zone string
	TTL        int
	// Staff's (an admin's only): a note on whom or what the name is for, and
	// the login it is for — which gets it by name grant (NameGrant).
	Note, For string
}

// maxNoteLen bounds a DynDNS name's note, in characters.
const maxNoteLen = 200

// cleanNote makes a note one line: control characters and runs of spaces
// become one space.
func cleanNote(n string) (string, error) {
	n = strings.Join(strings.FieldsFunc(n, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }), " ")
	if utf8.RuneCountInString(n) > maxNoteLen {
		return "", invalid("the note is too long (at most %d characters)", maxNoteLen)
	}
	return n, nil
}

// DDNSSetNote replaces the note on a DynDNS name (admin only; "" clears it).
func (s *Service) DDNSSetNote(a Actor, fqdn, note string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	note, err := cleanNote(note)
	if err != nil {
		return err
	}
	if err := s.store.SetNote(fqdn, note); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return invalid("no DynDNS name %q", strings.TrimSpace(fqdn))
		}
		return err
	}
	s.Audit(a, "ddns-note fqdn=%s note=%q", store.FQDN(fqdn), note)
	return nil
}

// DDNSAdd is DDNSCreate with no note and for nobody in particular.
func (s *Service) DDNSAdd(a Actor, fqdn, zone string, ttl int) (store.Record, string, error) {
	return s.DDNSCreate(a, NewDDNS{FQDN: fqdn, Zone: zone, TTL: ttl})
}

// DDNSCreate creates a DDNS record and returns it with its bearer token — the
// only time the token exists in clear (the store keeps its hash).
//
// The hostname must be inside the zone (an out-of-zone token could never
// update anything). For a user-role actor the zone must be granted and the
// hostname must belong to it, not to a more specific zone served here — or
// the zone is shared for DynDNS and its plan gives names: then the name is
// one label, <label>.<zone> (checkSharedName).
func (s *Service) DDNSCreate(a Actor, n NewDDNS) (store.Record, string, error) {
	fqdn, zone, ttl := strings.TrimSpace(n.FQDN), strings.TrimSpace(n.Zone), n.TTL
	forLogin := strings.TrimSpace(n.For)
	if fqdn == "" || zone == "" {
		return store.Record{}, "", missing("fqdn and zone are required")
	}
	if strings.ContainsFunc(fqdn+zone, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
		return store.Record{}, "", invalid("a name can't have spaces or control characters: %q in %q", fqdn, zone)
	}
	// "test" in zone ddns.example → test.ddns.example. A dotted name that
	// is neither absolute (trailing dot) nor inside the zone is ambiguous —
	// most likely a full name from another zone typed by mistake — so it is
	// refused rather than silently turned into name.zone.
	q := QualifyName(fqdn, zone)
	if !strings.HasSuffix(fqdn, ".") && strings.Contains(fqdn, ".") &&
		!strings.EqualFold(strings.TrimSuffix(q, "."), fqdn) {
		return store.Record{}, "", invalid("%q is ambiguous: use a name in the zone (e.g. %s), or a trailing dot for an absolute name", fqdn, strings.TrimSuffix(q, "."))
	}
	fqdn = q
	note, err := cleanNote(n.Note)
	if err != nil {
		return store.Record{}, "", err
	}
	if note != "" || forLogin != "" {
		if err := s.requireAdmin(a); err != nil {
			return store.Record{}, "", err
		}
	}
	if forLogin != "" { // before anything is made: the token is shown only once
		if _, err := s.account(forLogin); err != nil {
			return store.Record{}, "", err
		}
	}
	shared := false
	if err := s.authZone(a, zone); err != nil {
		if !IsForbidden(err) || a.Role != RoleUser || !s.sharedDDNS(zone) {
			return store.Record{}, "", err
		}
		ok, eerr := s.sharedEntitled(a)
		if eerr != nil {
			return store.Record{}, "", eerr
		}
		if !ok {
			return store.Record{}, "", ErrForbidden
		}
		shared = true
	}
	if ttl <= 0 {
		ttl = DefaultDDNSTTL
	}
	if _, ok := dns.IsDomainName(fqdn); !ok || !dns.IsSubDomain(dns.CanonicalName(zone), dns.CanonicalName(fqdn)) {
		return store.Record{}, "", invalid("%s is not a name inside zone %s", fqdn, zone)
	}
	// A DDNS token updates its name with a signed RFC2136 UPDATE, which only
	// a dynamic zone accepts: a token in a static zone would fail every time.
	// (Checked when the inventory is readable; a zone BIND doesn't serve is
	// left to the in-zone checks.)
	if inv, err := s.inventory(s.cfg()); err == nil {
		if z := inv.ZoneByName(NormZone(zone)); z != nil && !z.Dynamic {
			return store.Record{}, "", invalid("%s is a static zone: DDNS needs a dynamic zone (update-policy for goddns's key) — use one, e.g. a ddns.<domain> zone, or put the name in it", NormZone(zone))
		}
	}
	if a.Role != RoleAdmin {
		inv, err := s.inventory(s.cfg())
		if err != nil {
			return store.Record{}, "", err
		}
		if owner := ownerZone(inv, fqdn); owner != NormZone(zone) {
			return store.Record{}, "", invalid("%s belongs to zone %q, not %s", fqdn, owner, NormZone(zone))
		}
	}
	// the login's plan: one name more, held to the create (and, on a shared
	// zone, the name's own checks: two customers can't both take it)
	limitMu.Lock()
	defer limitMu.Unlock()
	if err := s.underLimit(a, s.kindDDNSNames()); err != nil {
		return store.Record{}, "", err
	}
	if shared {
		if err := s.checkSharedName(fqdn, zone); err != nil {
			return store.Record{}, "", err
		}
	}
	// A user's record is owned by it: the token then works only while the
	// user is enabled and holds the zone (store.Lookup decides at use).
	owner := ""
	if a.Role != RoleAdmin {
		owner = a.User
	}
	rec, tok, err := s.store.AddNew(store.NewRecord{FQDN: fqdn, Zone: zone, TTL: uint32(ttl), Owner: owner,
		CreatedBy: a.User, CreatedVia: a.Via, Note: note})
	if err != nil {
		return store.Record{}, "", err
	}
	if note != "" {
		s.Audit(a, "ddns-add fqdn=%s zone=%s ttl=%d note=%q", rec.FQDN, rec.Zone, rec.TTL, note)
	} else {
		s.Audit(a, "ddns-add fqdn=%s zone=%s ttl=%d", rec.FQDN, rec.Zone, rec.TTL)
	}
	// A new name starts with no grants: one left behind by a delete that
	// bypassed the service must not come back to life on it.
	s.dropNameGrants(a, NameKindDDNS, rec.FQDN, "name-created")
	if forLogin != "" {
		if err := s.NameGrant(a, forLogin, NameKindDDNS, rec.FQDN); err != nil {
			// not half-made: no name whose token nobody saw
			if derr := s.DDNSDel(a, rec.FQDN); derr != nil {
				return store.Record{}, "", fmt.Errorf("%w (and the new name %s is still there: %v)", err, rec.FQDN, derr)
			}
			return store.Record{}, "", err
		}
	}
	return rec, tok, nil
}

// DDNSRotate replaces a record's token; the old one stops working at once.
func (s *Service) DDNSRotate(a Actor, fqdn string) (store.Record, string, error) {
	_, via, err := s.ddnsRecord(a, fqdn)
	if err != nil {
		return store.Record{}, "", err
	}
	rec, tok, err := s.store.Rotate(strings.TrimSpace(fqdn))
	if err != nil {
		return store.Record{}, "", err
	}
	if via == "name" {
		s.Audit(a, "ddns-rotate fqdn=%s via=name-grant", rec.FQDN)
	} else {
		s.Audit(a, "ddns-rotate fqdn=%s", rec.FQDN)
	}
	return forActor(a, rec), tok, nil
}

// DDNSDel removes a record (its token stops working at once) and every name
// grant on it. A name a user holds only by name grant is lent, not its own:
// it can't delete it. A customer's name on a shared zone also leaves the
// zone (its A/AAAA records), so it stops answering before someone else takes
// it.
func (s *Service) DDNSDel(a Actor, fqdn string) error {
	rec, via, err := s.ddnsRecord(a, fqdn)
	if err != nil {
		return err
	}
	if via == "name" {
		return ErrForbidden
	}
	if rec.Owner != "" && s.sharedDDNS(rec.Zone) {
		if held, err := s.holds(rec.Owner, NormZone(rec.Zone)); err != nil {
			return err
		} else if !held {
			if err := s.dropNames(NormZone(rec.Zone), []string{strings.TrimSuffix(rec.FQDN, ".")}); err != nil {
				return err
			}
		}
	}
	fqdn = strings.TrimSpace(fqdn)
	if err := s.store.Del(fqdn); err != nil {
		return err
	}
	s.Audit(a, "ddns-del fqdn=%s", store.FQDN(fqdn))
	s.dropNameGrants(a, NameKindDDNS, fqdn, "record-deleted")
	return nil
}

// TrafficMonthly returns per-month proxy traffic totals (last n months).
func (s *Service) TrafficMonthly(a Actor, n int) ([]store.TrafficRow, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	return s.store.TrafficMonthly(n)
}

// TrafficDaily returns per-day proxy traffic rows (last n days).
func (s *Service) TrafficDaily(a Actor, n int) ([]store.TrafficRow, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	return s.store.TrafficDaily(n)
}
