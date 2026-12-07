package service

import (
	"errors"
	"regexp"
	"strings"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/auth"
)

// ProvisionResult is what one provisioning call did (or, dry, would do).
type ProvisionResult struct {
	Login        string `json:"login"`
	Zone         string `json:"zone"`
	LoginCreated bool   `json:"login_created"` // a new login (else: the client's own, from an earlier order)
	ZoneCreated  bool   `json:"zone_created"`  // a new zone (else: already this login's — a retry)
	Warning      string `json:"warning,omitempty"`
}

// provisionClientRe: a billing system's customer id, e.g. "whmcs:842".
var provisionClientRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,15}:[A-Za-z0-9_.-]{1,64}$`)

// Provision is a billing system's order (admin; the API's provision scope):
// make client's login if it has none yet, then the zone domain, given to
// that login. It only ever adds:
//   - a login that exists is used only if provisioning made it for this same
//     client (a second order); any other login of that name is refused
//     (Conflict), never adopted;
//   - a zone that exists here is fine only if it is already that login's
//     (a retried order); anyone else's is refused (Conflict).
//
// Nothing is deleted, suspended or changed here: termination and the rest
// stay with staff. dry runs every check and writes nothing.
func (s *Service) Provision(a Actor, login, pass, client, domain string, dry bool) (_ *ProvisionResult, err error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	login, client = strings.TrimSpace(login), strings.TrimSpace(client)
	zone := NormZone(domain)
	defer func() {
		if !dry && err != nil && !IsForbidden(err) {
			s.Audit(a, "provision-%s login=%s client=%s zone=%s err=%q", refusedOrFailed(err), auditSafe(login), auditSafe(client), auditSafe(zone), err.Error())
		}
	}()
	switch {
	case login == "" || zone == "" || client == "":
		return nil, missing("login, client and domain are required")
	case !usernameRe.MatchString(login):
		return nil, invalid("login %q: use 1-32 of a-z 0-9 . _ - (starting with a letter or digit)", login)
	case !provisionClientRe.MatchString(client):
		return nil, invalid("client %q: use <system>:<id>, e.g. whmcs:842", client)
	case strings.Contains(domain, "/") || !strings.Contains(zone, "."):
		return nil, invalid("domain %q: give the domain name, e.g. example.com", domain)
	}
	out := &ProvisionResult{Login: login, Zone: zone}

	// The login: the client's own, or a new one.
	acc, err := s.accounts()
	if err != nil {
		return nil, err
	}
	userMu.Lock()
	u, gerr := acc.Get(login)
	switch {
	case errors.Is(gerr, accounts.ErrNotFound):
		out.LoginCreated = true
	case gerr != nil:
		userMu.Unlock()
		return nil, gerr
	default:
		owner, ok, err := s.store.ProvisionOwner(login)
		if err != nil {
			userMu.Unlock()
			return nil, err
		}
		if !ok || owner != client || u.Role != RoleUser {
			userMu.Unlock()
			return nil, conflict("login %q already exists and wasn't made for %s — not using it; pick another login", login, client)
		}
	}
	userMu.Unlock()

	// The zone: new, or already this login's.
	cfg := s.cfg()
	inv, err := s.inventory(cfg)
	if err != nil {
		return nil, err
	}
	exists := false
	for _, z := range inv.UserZones() {
		zn := NormZone(z.Name)
		if zn == "" || z.Type == "hint" {
			continue // the root hints ("."): everything is "inside" them
		}
		switch {
		case zn == zone:
			exists = true
		case dns.IsSubDomain(dns.Fqdn(zn), dns.Fqdn(zone)):
			// a zone inside one served here would shadow its records
			return nil, conflict("%s is inside the zone %s served here — not creating it", zone, zn)
		case dns.IsSubDomain(dns.Fqdn(zone), dns.Fqdn(zn)):
			return nil, conflict("%s contains the zone %s served here — not creating it", zone, zn)
		}
	}
	if exists {
		mine := false
		if !out.LoginCreated {
			gs, err := s.store.GrantsFor(login)
			if err != nil {
				return nil, err
			}
			for _, g := range gs {
				mine = mine || NormZone(g) == zone
			}
		}
		if !mine {
			return nil, conflict("zone %s already exists here and isn't %s's — not touching it", zone, login)
		}
	} else {
		out.ZoneCreated = true
	}
	// the zone's own checks first: a zone refused changes nothing, so no
	// login is left behind without it
	if out.ZoneCreated {
		if _, err := s.zoneOp(cfg, "zone-create", zone, cfg.ZoneNS, false); err != nil {
			return nil, err
		}
	}
	if dry {
		if out.LoginCreated {
			if err := s.checkNewLogin(login, pass); err != nil {
				return nil, err
			}
		}
		return out, nil
	}

	if out.LoginCreated {
		// the tag first: a crash after the login leaves it the client's, so
		// the retry finds it; a failed creation takes the tag back
		if err := s.store.ProvisionOwnerPut(login, client); err != nil {
			return nil, err
		}
		if err := s.UserAdd(a, login, pass, RoleUser); err != nil {
			_ = s.store.ProvisionOwnerDel(login)
			return nil, err
		}
	}
	if out.ZoneCreated {
		zc, err := s.ZoneCreate(a, zone, nil, login, true)
		if err != nil {
			return nil, err
		}
		out.Warning = zc.Warning
	}
	s.Audit(a, "provision login=%s client=%s zone=%s login-created=%t zone-created=%t", login, auditSafe(client), zone, out.LoginCreated, out.ZoneCreated)
	return out, nil
}

// checkNewLogin is UserAdd's checks without creating anything.
func (s *Service) checkNewLogin(login, pass string) error {
	if pass == "" {
		return missing("a password is required for a new login")
	}
	if err := auth.CheckPolicy(pass); err != nil {
		return invalid("%v", err)
	}
	return nil
}
