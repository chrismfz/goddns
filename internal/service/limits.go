package service

import (
	"fmt"
	"strings"
	"sync"

	"github.com/chrismfz/goddns/internal/store"
)

// Per-login limits: what a user-role login may make, set by a billing
// system's product (provisioning) or an admin. A login with no limits row
// has none (today's behaviour). Admins are never limited, and neither is what
// an admin makes for a user (an admin-made DynDNS name is owned by no one).
// Lowering a limit deletes nothing: new items are refused until the count is
// under it. See docs/PROPOSAL-plans-free-paid.md.

// LimitsInput is a full set of limits as a client sends it (the API's
// "limits" object): every field is required, so a missing key can't turn
// into a silent 0 or a silent "unlimited".
type LimitsInput struct {
	DDNSNames  *int `json:"ddns_names"`
	ProxyHosts *int `json:"proxy_hosts"`
	Tunnels    *int `json:"tunnels"`
	DynZones   *int `json:"dyn_zones"`
	TrafficGB  *int `json:"traffic_gb"`
}

// Limits checks the input and returns it as store.Limits.
func (in LimitsInput) Limits() (store.Limits, error) {
	var miss []string
	get := func(name string, v *int) int {
		if v == nil {
			miss = append(miss, name)
			return 0
		}
		return *v
	}
	l := store.Limits{
		DDNSNames:  get("ddns_names", in.DDNSNames),
		ProxyHosts: get("proxy_hosts", in.ProxyHosts),
		Tunnels:    get("tunnels", in.Tunnels),
		DynZones:   get("dyn_zones", in.DynZones),
		TrafficGB:  get("traffic_gb", in.TrafficGB),
	}
	if len(miss) > 0 {
		return store.Limits{}, missing("limits: " + strings.Join(miss, ", ") + " required (a count, 0 = none, -1 = unlimited)")
	}
	return l, checkLimits(l)
}

// checkLimits refuses a value below Unlimited.
func checkLimits(l store.Limits) error {
	for _, f := range []struct {
		name string
		v    int
	}{{"ddns_names", l.DDNSNames}, {"proxy_hosts", l.ProxyHosts}, {"tunnels", l.Tunnels}, {"dyn_zones", l.DynZones}, {"traffic_gb", l.TrafficGB}} {
		if f.v < store.Unlimited {
			return invalid("limits: %s = %d: use a count, 0 = none, -1 = unlimited", f.name, f.v)
		}
	}
	return nil
}

// FormatLimits is a short one-line form, for audit lines and the CLI.
func FormatLimits(l store.Limits) string {
	n := func(v int) string {
		if v == store.Unlimited {
			return "unlimited"
		}
		return fmt.Sprint(v)
	}
	return fmt.Sprintf("ddns_names=%s proxy_hosts=%s tunnels=%s dyn_zones=%s traffic_gb=%s",
		n(l.DDNSNames), n(l.ProxyHosts), n(l.Tunnels), n(l.DynZones), n(l.TrafficGB))
}

// LimitsInfo is one login's limits and what it uses of them.
type LimitsInfo struct {
	Login  string       `json:"login"`
	Set    bool         `json:"set"` // false: no row, no limits
	Limits store.Limits `json:"limits"`
	// Used counts what the login has made: DynDNS names it owns in zones it
	// still holds, its zones with a DynDNS zone below them. (Proxy hosts, tunnels and traffic come
	// with the features that make them.)
	Used      store.Limits `json:"used"`
	UpdatedAt string       `json:"updated_at,omitempty"`
	UpdatedBy string       `json:"updated_by,omitempty"`
}

// LimitsOf returns login's limits and use: an admin for anyone, a login
// for itself.
func (s *Service) LimitsOf(a Actor, login string) (LimitsInfo, error) {
	login = strings.TrimSpace(login)
	if a.Role != RoleAdmin && !strings.EqualFold(a.User, login) {
		return LimitsInfo{}, ErrForbidden
	}
	out := LimitsInfo{Login: login, Limits: store.NoLimits}
	row, ok, err := s.store.LimitsGet(login)
	if err != nil {
		return out, err
	}
	if ok {
		out.Set, out.Limits = true, row.Limits
		out.UpdatedAt, out.UpdatedBy = row.UpdatedAt.UTC().Format("2006-01-02 15:04"), row.UpdatedBy
	}
	if out.Used.DDNSNames, err = s.ddnsNamesUsed(login); err != nil {
		return out, err
	}
	if out.Used.DynZones, err = s.dynZonesUsed(login); err != nil {
		return out, err
	}
	if hosts, err := s.customerHostsOf(login); err != nil {
		return out, err
	} else {
		out.Used.ProxyHosts = len(hosts)
	}
	return out, nil
}

// LimitsSet sets a user-role login's limits (admin); nil removes them (back
// to no limits).
func (s *Service) LimitsSet(a Actor, login string, l *store.Limits) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(strings.TrimSpace(login))
	if err != nil {
		return err
	}
	if l == nil {
		ok, err := s.store.LimitsDel(u.Name)
		if err != nil {
			return err
		}
		if !ok {
			return noChange("%s has no limits", u.Name)
		}
		s.Audit(a, "limits-clear login=%s", u.Name)
		return nil
	}
	if u.Role != RoleUser {
		return invalid("%s is an admin: limits are for user logins", u.Name)
	}
	if err := checkLimits(*l); err != nil {
		return err
	}
	if err := s.store.LimitsPut(u.Name, *l, a.User); err != nil {
		return err
	}
	s.Audit(a, "limits-set login=%s %s", u.Name, FormatLimits(*l))
	return nil
}

// ProvisionLimits sets the limits of a billing client's login (admin; the
// API's provision scope): the client's products, summed by the billing
// system, as absolute values. Only a user-role login linked to that same
// client is touched. changed says whether anything moved.
func (s *Service) ProvisionLimits(a Actor, login, client string, l store.Limits) (changed bool, err error) {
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
	if err := checkLimits(l); err != nil {
		return false, err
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
	return s.putLimits(a, u.Name, client, l)
}

// putLimits writes l for login unless it is already so; audited.
func (s *Service) putLimits(a Actor, login, client string, l store.Limits) (bool, error) {
	row, ok, err := s.store.LimitsGet(login)
	if err != nil {
		return false, err
	}
	if ok && row.Limits == l {
		return false, nil
	}
	if err := s.store.LimitsPut(login, l, a.User); err != nil {
		return false, err
	}
	s.Audit(a, "provision-limits login=%s client=%s %s", login, auditSafe(client), FormatLimits(l))
	return true, nil
}

// limitMu serialises a limit check with the create it guards, so two
// requests of one login can't both pass at the count below the limit. (A
// concurrent CLI run is a separate process; the CLI acts as admin, which has
// no limits anyway.)
var limitMu sync.Mutex

// limitKind names one counted thing, for the refusal.
type limitKind struct {
	what string                          // "DynDNS names"
	of   func(store.Limits) int          // its limit
	used func(login string) (int, error) // what the login has
}

func (s *Service) kindDDNSNames() limitKind {
	return limitKind{"DynDNS names", func(l store.Limits) int { return l.DDNSNames }, s.ddnsNamesUsed}
}

func (s *Service) kindDynZones() limitKind {
	return limitKind{"DynDNS zones on your domains", func(l store.Limits) int { return l.DynZones }, s.dynZonesUsed}
}

// underLimit refuses one more k for a's login when its limits don't allow
// it. Admins, and logins with no limits row, always pass. Call with limitMu
// held, up to the create.
func (s *Service) underLimit(a Actor, k limitKind) error {
	if a.Role == RoleAdmin {
		return nil
	}
	row, ok, err := s.store.LimitsGet(a.User)
	if err != nil || !ok {
		return err
	}
	max := k.of(row.Limits)
	if max == store.Unlimited {
		return nil
	}
	used, err := k.used(a.User)
	if err != nil {
		return err
	}
	if used < max {
		return nil
	}
	if max == 0 {
		return invalid("your plan has no %s — ask us, or upgrade it", k.what)
	}
	return invalid("your plan allows %d %s and you have %d — remove one to add another, or upgrade it", max, k.what, used)
}

// ddnsNamesUsed counts the DynDNS names login owns in zones it still holds
// or that are shared: the ones it sees and can delete (DDNSList). A name left in a zone taken
// from it no longer counts, or the login could be stuck at its limit with
// names it can't remove.
func (s *Service) ddnsNamesUsed(login string) (int, error) {
	zones, err := s.store.GrantsFor(login)
	if err != nil {
		return 0, err
	}
	held, err := s.sharedDDNSSet() // its names on shared zones count too
	if err != nil {
		return 0, err
	}
	for _, z := range zones {
		held[NormZone(z)] = true
	}
	recs, err := s.store.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range recs {
		if r.Owner != "" && sameLogin(r.Owner, login) && held[NormZone(r.Zone)] {
			n++
		}
	}
	return n, nil
}

// dynZonesUsed counts login's zones that have a dynamic zone directly below
// them (the wizard's DynDNS zone: one per zone).
func (s *Service) dynZonesUsed(login string) (int, error) {
	zones, err := s.store.GrantsFor(login)
	if err != nil || len(zones) == 0 {
		return 0, err
	}
	inv, err := s.inventory(s.cfg())
	if err != nil {
		return 0, err
	}
	n := 0
	for _, z := range zones {
		if c := dynChildOf(inv, NormZone(z)); c != "" {
			if cz := inv.ZoneByName(c); cz != nil && cz.Dynamic {
				n++
			}
		}
	}
	return n, nil
}
