package service

import (
	"errors"
	"regexp"
	"strings"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/auth"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/store"
)

// ProvisionResult is what one provisioning call did (or, dry, would do).
type ProvisionResult struct {
	Login        string `json:"login"`
	Zone         string `json:"zone"`
	LoginCreated bool   `json:"login_created"` // a new login (else: the client's own, from an earlier order)
	ZoneCreated  bool   `json:"zone_created"`  // a new zone (else: already this login's — a retry)
	LimitsSet    bool   `json:"limits_set"`    // the login's limits were written (else: none given, or already so)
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
func (s *Service) Provision(a Actor, login, pass, client, domain string, dry bool) (*ProvisionResult, error) {
	return s.ProvisionWithLimits(a, login, pass, client, domain, nil, dry)
}

// ProvisionWithLimits is Provision with the order's plan: domain may be
// empty (a plan with no zone of its own, e.g. DynDNS on a shared domain),
// and lim, when given, becomes the login's limits — the billing system's
// total over that client's products, as absolute values.
func (s *Service) ProvisionWithLimits(a Actor, login, pass, client, domain string, lim *store.Limits, dry bool) (_ *ProvisionResult, err error) {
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
	case login == "" || client == "":
		return nil, missing("login and client are required")
	case !usernameRe.MatchString(login):
		return nil, invalid("login %q: use 1-32 of a-z 0-9 . _ - (starting with a letter or digit)", login)
	case !provisionClientRe.MatchString(client):
		return nil, invalid("client %q: use <system>:<id>, e.g. whmcs:842", client)
	case strings.TrimSpace(domain) != "" && (strings.Contains(domain, "/") || !strings.Contains(zone, ".")):
		return nil, invalid("domain %q: give the domain name, e.g. example.com", domain)
	}
	if lim != nil {
		if err := checkLimits(*lim); err != nil {
			return nil, err
		}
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

	// The zone: new, or already this login's (none for a plan without one).
	cfg := s.cfg()
	if zone != "" {
		if err := s.provisionZoneCheck(cfg, out, login); err != nil {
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
	if lim != nil {
		// under userMu, the login looked up again: a login deleted since
		// (UserDel purges its row under the same lock) gets no row back
		// for a later login of that name to inherit
		userMu.Lock()
		if _, err = s.account(login); err == nil {
			out.LimitsSet, err = s.putLimits(a, login, client, *lim)
		}
		userMu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	s.Audit(a, "provision login=%s client=%s zone=%s login-created=%t zone-created=%t", login, auditSafe(client), zone, out.LoginCreated, out.ZoneCreated)
	return out, nil
}

// provisionZoneCheck decides whether the order's zone (out.Zone) is new or
// already login's, and runs a new zone's own checks; it writes nothing.
func (s *Service) provisionZoneCheck(cfg *config.Config, out *ProvisionResult, login string) error {
	zone := out.Zone
	inv, err := s.inventory(cfg)
	if err != nil {
		return err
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
			return conflict("%s is inside the zone %s served here — not creating it", zone, zn)
		case dns.IsSubDomain(dns.Fqdn(zone), dns.Fqdn(zn)):
			return conflict("%s contains the zone %s served here — not creating it", zone, zn)
		}
	}
	if exists {
		mine := false
		if !out.LoginCreated {
			gs, err := s.store.GrantsFor(login)
			if err != nil {
				return err
			}
			for _, g := range gs {
				mine = mine || NormZone(g) == zone
			}
		}
		if !mine {
			return conflict("zone %s already exists here and isn't %s's — not touching it", zone, login)
		}
	} else {
		out.ZoneCreated = true
	}
	// the zone's own checks first: a zone refused changes nothing, so no
	// login is left behind without it
	if out.ZoneCreated {
		if _, err := s.zoneOp(cfg, "zone-create", zone, cfg.ZoneNS, false); err != nil {
			return err
		}
	}
	return nil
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

// ProvisionLink says, as staff (admin), that an existing user-role login
// belongs to a billing client (e.g. whmcs:842): a later order of that
// client then adds its zone to this login instead of being refused.
// Provisioning never makes this link by itself — a login of the same name
// may well be someone else's. Changing a link to another client is allowed
// (audited with the old one).
func (s *Service) ProvisionLink(a Actor, login, client string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	login, client = strings.TrimSpace(login), strings.TrimSpace(client)
	if !provisionClientRe.MatchString(client) {
		return invalid("client %q: use <system>:<id>, e.g. whmcs:842", client)
	}
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(login)
	if err != nil {
		return err
	}
	if u.Role != RoleUser {
		return invalid("%s is an admin: only a user-role login can belong to a customer", u.Name)
	}
	was, _, err := s.store.ProvisionOwner(u.Name)
	if err != nil {
		return err
	}
	if was == client {
		return noChange("%s already belongs to %s", u.Name, client)
	}
	if err := s.store.ProvisionOwnerPut(u.Name, client); err != nil {
		return err
	}
	s.Audit(a, "provision-link login=%s client=%s was=%s", u.Name, auditSafe(client), auditSafe(was))
	return nil
}

// ProvisionUnlink removes a login's billing client (admin): later orders
// can no longer add zones to it. Its zones and grants stay as they are.
func (s *Service) ProvisionUnlink(a Actor, login string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	login = strings.TrimSpace(login)
	was, ok, err := s.store.ProvisionOwner(login)
	if err != nil {
		return err
	}
	if !ok {
		return noChange("%s isn't linked to a billing client", login)
	}
	if err := s.store.ProvisionOwnerDel(login); err != nil {
		return err
	}
	s.Audit(a, "provision-unlink login=%s was=%s", auditSafe(login), auditSafe(was))
	return nil
}

// ProvisionSuspend switches a billing client's login off (suspend) or back
// on (admin; the API's provision scope): a suspended service of the
// billing system locks the customer out of the panel, the API and DynDNS
// updates (their open sessions end), while every zone keeps answering —
// an unpaid invoice never takes a site's DNS down. Only a user-role login
// linked to this same client (made by Provision or linked by staff) is
// touched, never an admin's or another customer's. Idempotent: changed
// says whether the login's state moved. Deleting stays with staff.
func (s *Service) ProvisionSuspend(a Actor, login, client string, suspend bool) (changed bool, err error) {
	if err := s.requireAdmin(a); err != nil {
		return false, err
	}
	login, client = strings.TrimSpace(login), strings.TrimSpace(client)
	switch {
	case login == "" || client == "":
		return false, missing("login and client are required")
	case !provisionClientRe.MatchString(client):
		return false, invalid("client %q: use <system>:<id>, e.g. whmcs:842", client)
	}
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(login)
	if err != nil {
		return false, err
	}
	owner, ok, err := s.store.ProvisionOwner(u.Name)
	if err != nil {
		return false, err
	}
	if !ok || owner != client || u.Role != RoleUser {
		return false, conflict("%s isn't %s's login — not touching it", u.Name, client)
	}
	if u.Active != suspend {
		return false, nil // already so
	}
	if err := s.Accounts.SetActive(u.Name, !suspend); err != nil {
		return false, err
	}
	verb := "provision-unsuspend"
	if suspend {
		verb = "provision-suspend"
	}
	s.Audit(a, "%s login=%s client=%s", verb, u.Name, auditSafe(client))
	return true, nil
}
