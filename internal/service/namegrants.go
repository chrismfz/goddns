package service

import (
	"errors"
	"sort"
	"strings"

	"github.com/chrismfz/goddns/internal/store"
	"github.com/chrismfz/goddns/internal/vhostmut"
)

// Name grants: an admin gives a "user"-role login one DynDNS name or one
// proxy host, without the zone around it (docs/PROPOSAL-name-grants.md).
// A name grant never covers sub-names. It adds to a zone grant, never
// conflicts with it: either one is enough for what it allows.
//
// With a DynDNS name grant a user sees the name, its set-up help, and may
// replace its token — never delete, rename or change it. With a proxy host
// grant it sees the host and may turn it off and on (a goddns-managed
// fragment only) — never change its upstream, access list or ports.

// Name grant kinds (the store's).
const (
	NameKindDDNS  = store.NameKindDDNS
	NameKindProxy = store.NameKindProxy
)

// UserNames is what a login holds by name grant.
type UserNames struct {
	DDNS  []string // DynDNS names, without the trailing dot
	Proxy []string // proxy hosts
}

func validKind(k string) bool { return k == NameKindDDNS || k == NameKindProxy }

// hasName reports whether a user-role actor holds kind/name by name grant.
func (s *Service) hasName(a Actor, kind, name string) bool {
	if a.Role != RoleUser {
		return false
	}
	ok, err := s.store.HasNameGrant(a.User, kind, name)
	return err == nil && ok
}

// NameGrant gives user one DynDNS name or proxy host (admin only). The name
// must exist: a DynDNS name the DynDNS page made, a proxy host configured
// here (enabled or not, goddns.conf or proxy.d).
func (s *Service) NameGrant(a Actor, user, kind, name string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	name = store.NormName(name)
	if user == "" || name == "" || kind == "" {
		return missing("user, kind and name are required")
	}
	if !validKind(kind) {
		return invalid("kind must be %q or %q", NameKindDDNS, NameKindProxy)
	}
	u, err := s.account(user)
	if err != nil {
		return err
	}
	switch kind {
	case NameKindDDNS:
		if _, err := s.store.Get(name); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return invalid("no DynDNS name %q (make it on the DynDNS page first)", name)
			}
			return err
		}
	case NameKindProxy:
		if !s.VhostEditing() {
			return errVhostOff
		}
		if !s.proxyHostExists(name) {
			return invalid("no proxy host %q is configured here", name)
		}
	}
	if err := s.store.NameGrantAdd(u.Name, kind, name, a.User); err != nil {
		return err
	}
	s.Audit(a, "name-grant-add user=%s kind=%s name=%s", u.Name, kind, name)
	return nil
}

// NameRevoke takes one name grant back (admin only). For a DynDNS name,
// rotate=true also replaces its token — the login may know the current one —
// and returns the new token (shown once); the name's router then needs it.
// It works for any name, so a grant can be cleaned up after the name left.
func (s *Service) NameRevoke(a Actor, user, kind, name string, rotate bool) (string, error) {
	if err := s.requireAdmin(a); err != nil {
		return "", err
	}
	name = store.NormName(name)
	if user == "" || name == "" || kind == "" {
		return "", missing("user, kind and name are required")
	}
	if !validKind(kind) {
		return "", invalid("kind must be %q or %q", NameKindDDNS, NameKindProxy)
	}
	// the login's own spelling when it still exists (a grant is stored under
	// it); the name as given for cleaning up after a deleted login
	if u, err := s.account(user); err == nil {
		user = u.Name
	}
	if err := s.store.NameGrantDel(user, kind, name); err != nil {
		if errors.Is(err, store.ErrNoGrant) {
			return "", invalid("%s has no %s grant for %s", user, kind, name)
		}
		return "", err
	}
	tok, rotated := "", false
	var rerr error
	if kind == NameKindDDNS && rotate {
		if _, t, err := s.store.Rotate(name); err == nil {
			tok, rotated = t, true
		} else if !errors.Is(err, store.ErrNotFound) {
			rerr = err
		}
	}
	s.Audit(a, "name-grant-del user=%s kind=%s name=%s rotated=%t", user, kind, name, rotated)
	if rerr != nil {
		return "", invalid("grant revoked, but replacing the token failed: %v — use New token on the DynDNS page", rerr)
	}
	return tok, nil
}

// MyNames returns what the actor holds by name grant (an admin: nothing,
// it reaches everything).
func (s *Service) MyNames(a Actor) (UserNames, error) {
	switch a.Role {
	case RoleAdmin:
		return UserNames{}, nil
	case RoleUser:
		gs, err := s.store.NameGrantsFor(a.User)
		if err != nil {
			return UserNames{}, err
		}
		return splitNames(gs), nil
	}
	return UserNames{}, ErrForbidden
}

// NameGrantsAll returns every login's name grants (admin only).
func (s *Service) NameGrantsAll(a Actor) (map[string]UserNames, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	gs, err := s.store.NameGrantsAll()
	if err != nil {
		return nil, err
	}
	by := map[string][]store.NameGrant{} // by loginKey: names match in any case, as in goauth
	for _, g := range gs {
		by[loginKey(g.User)] = append(by[loginKey(g.User)], g)
	}
	out := make(map[string]UserNames, len(by))
	for u, l := range by {
		out[u] = splitNames(l)
	}
	return out, nil
}

// NameHolders returns, for kind, each name → the logins holding it (admin
// only): the "Assigned to" column.
func (s *Service) NameHolders(a Actor, kind string) (map[string][]string, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	gs, err := s.store.NameGrantsAll()
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, g := range gs {
		if g.Kind == kind {
			out[g.Name] = append(out[g.Name], g.User)
		}
	}
	return out, nil
}

func splitNames(gs []store.NameGrant) UserNames {
	var n UserNames
	for _, g := range gs {
		switch g.Kind {
		case NameKindDDNS:
			n.DDNS = append(n.DDNS, g.Name)
		case NameKindProxy:
			n.Proxy = append(n.Proxy, g.Name)
		}
	}
	sort.Strings(n.DDNS)
	sort.Strings(n.Proxy)
	return n
}

// proxyHostExists reports whether host is a configured proxy host, served
// or disabled, from goddns.conf or proxy.d (read from disk, so a host added
// a moment ago counts before the reload). Proxy hosts can only be assigned
// where vhost editing is on: a user's proxy page needs it.
func (s *Service) proxyHostExists(host string) bool {
	entries, err := s.allVhosts()
	if err != nil {
		return false
	}
	for _, e := range entries {
		if normHost(e.Host) == host {
			return true
		}
	}
	return false
}

// dropNameGrants removes every grant on a deleted DynDNS name or proxy host
// and says so in the audit trail.
func (s *Service) dropNameGrants(a Actor, kind, name, reason string) {
	n, err := s.store.NameGrantsDropName(kind, name)
	if err != nil {
		s.Audit(a, "name-grant-drop-failed kind=%s name=%s reason=%s err=%v", kind, store.NormName(name), reason, err)
		return
	}
	if n > 0 {
		s.Audit(a, "name-grant-drop kind=%s name=%s reason=%s count=%d", kind, store.NormName(name), reason, n)
	}
}

// MyVhosts returns the proxy hosts a user-role actor holds by name grant,
// as configured now (a host that left the config is skipped). An admin
// uses VhostList.
func (s *Service) MyVhosts(a Actor) ([]vhostmut.Entry, error) {
	if a.Role != RoleUser {
		return nil, ErrForbidden
	}
	names, err := s.MyNames(a)
	if err != nil {
		return nil, err
	}
	if len(names.Proxy) == 0 {
		return nil, nil
	}
	mine := map[string]bool{}
	for _, h := range names.Proxy {
		mine[h] = true
	}
	entries, err := s.allVhosts()
	if err != nil {
		return nil, err
	}
	var out []vhostmut.Entry
	for _, e := range entries {
		if mine[normHost(e.Host)] {
			out = append(out, e)
		}
	}
	return out, nil
}

// MyVhostTraffic returns requests per host over the last 7 days for the
// hosts the actor may see (an admin: all of them).
func (s *Service) MyVhostTraffic(a Actor) (map[string]int64, error) {
	allowed := map[string]bool{}
	if a.Role != RoleAdmin {
		names, err := s.MyNames(a)
		if err != nil {
			return nil, err
		}
		for _, h := range names.Proxy {
			allowed[h] = true
		}
	}
	rows, err := s.store.TrafficDaily(6)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, t := range rows {
		h := normHost(t.Host)
		if a.Role == RoleAdmin || allowed[h] {
			out[h] += t.Requests
		}
	}
	return out, nil
}

// allVhosts lists every configured vhost with its provenance (no role
// check: callers filter).
func (s *Service) allVhosts() ([]vhostmut.Entry, error) {
	if !s.VhostEditing() {
		return nil, errVhostOff
	}
	return s.vhostEditor().List()
}

// VhostSetDisabled turns a proxy host off (disabled=true) or back on. An
// admin may for any goddns-managed host; a user only for one it holds by
// name grant. A host defined in goddns.conf can't be switched here (goddns
// never rewrites that file). apply=false previews.
func (s *Service) VhostSetDisabled(a Actor, host string, disabled, apply bool) (*vhostmut.Result, error) {
	host = normHost(host)
	via := ""
	switch {
	case a.Role == RoleAdmin:
	case a.Role == RoleUser && s.hasName(a, NameKindProxy, host):
		via = " via=name-grant"
	default:
		return nil, ErrForbidden
	}
	entries, err := s.allVhosts()
	if err != nil {
		return nil, err
	}
	var e *vhostmut.Entry
	for i := range entries {
		if normHost(entries[i].Host) == host {
			e = &entries[i]
			break
		}
	}
	if e == nil {
		return nil, invalid("no proxy host %q", host)
	}
	if !e.Managed {
		return nil, invalid("%s is defined in goddns.conf: only staff can turn it off or on there", host)
	}
	rule := e.Rule
	rule.Disabled = disabled
	if !disabled {
		if err := s.checkConsolePorts(rule); err != nil {
			return nil, err
		}
	}
	// The fragment is re-rendered from its rule, as the admin's toggle does:
	// hand-written comments in it don't survive a switch.
	ed := s.vhostEditor()
	res, err := ed.PreviewSet(host, rule)
	if err != nil || !apply {
		return res, err
	}
	if _, err := ed.Set(host, rule); err != nil {
		return nil, err
	}
	verb := "vhost-enable"
	if disabled {
		verb = "vhost-disable"
	}
	s.Audit(a, "%s host=%s%s", verb, host, via)
	s.reload()
	return res, nil
}

// ddnsVia says how a user-role actor reaches rec: "zone" (it made the record
// and holds the zone), "name" (a name grant), or "" (it doesn't).
func (s *Service) ddnsVia(a Actor, rec store.Record) (string, error) {
	if rec.Owner != "" && sameLogin(rec.Owner, a.User) {
		if err := s.authZone(a, rec.Zone); err == nil {
			return "zone", nil
		} else if !errors.Is(err, ErrForbidden) {
			return "", err
		}
		if s.sharedDDNS(rec.Zone) {
			return "zone", nil // its own name on a shared zone
		}
	}
	ok, err := s.store.HasNameGrant(a.User, NameKindDDNS, rec.FQDN)
	if err != nil {
		return "", err
	}
	if ok {
		return "name", nil
	}
	return "", nil
}

// DDNSAssigned returns the DynDNS names (no trailing dot) a user-role actor
// reaches only by name grant — the UI's "assigned to you", which has no
// Delete. Empty for an admin.
func (s *Service) DDNSAssigned(a Actor) (map[string]bool, error) {
	out := map[string]bool{}
	if a.Role != RoleUser {
		return out, nil
	}
	recs, err := s.DDNSList(a)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		if v, err := s.ddnsVia(a, r); err == nil && v == "name" {
			out[strings.TrimSuffix(r.FQDN, ".")] = true
		}
	}
	return out, nil
}
