package service

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/miekg/dns"
	"golang.org/x/crypto/bcrypt"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/proxy"
	"github.com/chrismfz/goddns/internal/store"
	"github.com/chrismfz/goddns/internal/vhostmut"
)

// Customers' proxy hosts (docs/PROPOSAL-plans-free-paid.md, phase 2b): a
// user login whose plan gives proxy hosts makes its own, either
// <label>.<shared proxy domain> or a name inside a zone it holds. Its rule is
// guarded (the proxy dials the upstream at public addresses only, checked at
// each dial) and has only the fields a customer may set: where it goes, who
// may open it. The host is a proxy.d fragment like any other, given to the
// login by name grant.

// CustomerRule is what a customer sets on its own proxy host.
type CustomerRule struct {
	Upstream       string   // http(s)://<its own DynDNS name or a public IP>[:port]
	Allow          []string // client CIDRs; empty = anyone
	BasicUser      string   // one login for the host (with BasicPass); empty = none,
	BasicPass      string   // or, with KeepAuth, the host's current ones
	KeepAuth       bool
	PreserveHost   bool
	UpstreamVerify bool
}

// MyProxyDomains is the shared proxy domains a user may make hosts on (its
// plan gives proxy hosts), and whether it may make any host at all.
func (s *Service) MyProxyDomains(a Actor) (domains []string, canAdd bool, err error) {
	if a.Role != RoleUser || !s.VhostEditing() {
		return nil, false, nil
	}
	row, ok, err := s.store.LimitsGet(a.User)
	if err != nil || !ok || row.ProxyHosts == 0 {
		return nil, false, err
	}
	list, err := s.store.SharedList(SharedProxy)
	if err != nil {
		return nil, false, err
	}
	for _, d := range list {
		domains = append(domains, d.Name)
	}
	return domains, true, nil
}

// customerHostEntry finds host among the configured vhosts.
func (s *Service) customerHostEntry(host string) (*vhostmut.Entry, error) {
	entries, err := s.allVhosts()
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if normHost(entries[i].Host) == host {
			return &entries[i], nil
		}
	}
	return nil, nil
}

// ownCustomerHost: e is a's own host (a guarded, goddns-managed host it holds
// by name grant).
func (s *Service) ownCustomerHost(a Actor, e *vhostmut.Entry) bool {
	return e != nil && e.Managed && e.Rule.Guarded && s.hasName(a, NameKindProxy, normHost(e.Host))
}

// CustomerHostSet makes a user's own proxy host, or changes one it made.
// apply=false previews the fragment.
func (s *Service) CustomerHostSet(a Actor, host string, in CustomerRule, apply bool) (*vhostmut.Result, error) {
	if a.Role != RoleUser {
		return nil, ErrForbidden
	}
	if !s.VhostEditing() {
		return nil, errVhostOff
	}
	host = normHost(host)
	if _, ok := dns.IsDomainName(host); !ok || !strings.Contains(host, ".") {
		return nil, invalid("%q isn't a host name", host)
	}
	limitMu.Lock()
	defer limitMu.Unlock()
	e, err := s.customerHostEntry(host)
	if err != nil {
		return nil, err
	}
	var rule config.ProxyRule
	if e != nil {
		if !s.ownCustomerHost(a, e) {
			return nil, invalid("%s is taken — pick another name", host)
		}
		rule.Disabled = e.Rule.Disabled
		if in.KeepAuth {
			rule.BasicAuth = e.Rule.BasicAuth
		}
	} else {
		if err := s.underLimit(a, s.kindProxyHosts()); err != nil {
			return nil, err
		}
		if row, ok, err := s.store.LimitsGet(a.User); err != nil {
			return nil, err
		} else if !ok {
			return nil, invalid("your plan has no proxy hosts — ask us, or upgrade it")
		} else if row.ProxyHosts == 0 {
			return nil, invalid("your plan has no proxy hosts — ask us, or upgrade it")
		}
		if err := s.customerHostPlace(a, host); err != nil {
			return nil, err
		}
	}
	rule.Guarded = true
	rule.PreserveHost, rule.UpstreamVerify = in.PreserveHost, in.UpstreamVerify
	if rule.Upstream, err = s.checkCustomerUpstream(a, in.Upstream); err != nil {
		return nil, err
	}
	for _, c := range in.Allow {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(c); err != nil {
			return nil, invalid("who can open it: %q isn't an IP range (e.g. 203.0.113.0/24)", c)
		}
		rule.Allow = append(rule.Allow, c)
	}
	if u := strings.TrimSpace(in.BasicUser); u != "" || in.BasicPass != "" {
		if u == "" || strings.ContainsAny(u, ": ") || len(in.BasicPass) < 10 {
			return nil, invalid("a login needs a name (no ':' or spaces) and a password of at least 10 characters")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(in.BasicPass), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		rule.BasicAuth = []string{u + ":" + string(hash)}
	}
	ed := s.vhostEditor()
	res, err := ed.PreviewSet(host, rule)
	if err != nil || !apply {
		return res, err
	}
	if _, err := ed.Set(host, rule); err != nil {
		return nil, err
	}
	s.Audit(a, "customer-host-%s host=%s upstream=%s allow=%d login=%t", res.Action, res.Host, rule.Upstream, len(rule.Allow), len(rule.BasicAuth) > 0)
	if res.Action == "add" {
		s.dropNameGrants(a, NameKindProxy, res.Host, "host-created")
		if err := s.store.NameGrantAdd(a.User, NameKindProxy, res.Host, a.User); err != nil {
			return nil, err
		}
	}
	s.reload()
	return res, nil
}

// customerHostPlace vets where a new customer host goes: <label> on a shared
// proxy domain (the label rules of shared DynDNS names), or inside a zone the
// login holds.
func (s *Service) customerHostPlace(a Actor, host string) error {
	label, parent, _ := strings.Cut(host, ".")
	if ok, err := s.store.IsShared(SharedProxy, parent); err != nil {
		return err
	} else if ok {
		return sharedLabelErr(label)
	}
	inv, err := s.inventory(s.cfg())
	if err != nil {
		return err
	}
	zone := ownerZone(inv, host)
	if zone == "" {
		return invalid("%s is neither on a shared domain nor in a zone of yours", host)
	}
	if held, err := s.holds(a.User, zone); err != nil {
		return err
	} else if !held {
		return invalid("%s is in %s, which isn't yours", host, zone)
	}
	return nil
}

// checkCustomerUpstream vets where a customer host goes: http(s) to one of
// the login's own DynDNS names or a public IP, with a port. Advisory: the
// proxy's guard decides at each dial (the name can point anywhere later).
func (s *Service) checkCustomerUpstream(a Actor, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", invalid("where it goes: http:// or https:// and a name or address, e.g. http://home.dyn.example.net:8080")
	}
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		if !proxy.PublicIP(ip) || s.cfg().GuardDenied(ip) {
			return "", invalid("%s isn't a public address this proxy may reach", host)
		}
		return raw, nil
	}
	recs, err := s.DDNSList(a)
	if err != nil {
		return "", err
	}
	for _, r := range recs {
		if strings.TrimSuffix(strings.ToLower(r.FQDN), ".") == host {
			return raw, nil
		}
	}
	return "", invalid("where it goes: one of your DynDNS names or a public IP address, not %s", host)
}

// CustomerHostRemove deletes a user's own proxy host.
func (s *Service) CustomerHostRemove(a Actor, host string, apply bool) (*vhostmut.Result, error) {
	if a.Role != RoleUser {
		return nil, ErrForbidden
	}
	if !s.VhostEditing() {
		return nil, errVhostOff
	}
	host = normHost(host)
	e, err := s.customerHostEntry(host)
	if err != nil {
		return nil, err
	}
	if !s.ownCustomerHost(a, e) {
		return nil, ErrForbidden
	}
	return s.removeCustomerHost(a, host, apply)
}

func (s *Service) removeCustomerHost(a Actor, host string, apply bool) (*vhostmut.Result, error) {
	ed := s.vhostEditor()
	res, err := ed.PreviewRemove(host)
	if err != nil || !apply {
		return res, err
	}
	if _, err := ed.Remove(host); err != nil {
		return nil, err
	}
	s.Audit(a, "customer-host-remove host=%s", res.Host)
	s.dropNameGrants(a, NameKindProxy, res.Host, "host-removed")
	s.reload()
	return res, nil
}

// customerHostsOf lists login's own hosts (guarded, held by name grant).
func (s *Service) customerHostsOf(login string) ([]string, error) {
	grants, err := s.store.NameGrantsFor(login)
	if err != nil {
		return nil, err
	}
	var held []string
	for _, g := range grants {
		if g.Kind == NameKindProxy {
			held = append(held, normHost(g.Name))
		}
	}
	if len(held) == 0 || !s.VhostEditing() {
		return nil, nil
	}
	entries, err := s.allVhosts()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if h := normHost(e.Host); e.Managed && e.Rule.Guarded && containsStr(held, h) {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *Service) kindProxyHosts() limitKind {
	return limitKind{"proxy hosts", func(l store.Limits) int { return l.ProxyHosts }, func(login string) (int, error) {
		hs, err := s.customerHostsOf(login)
		return len(hs), err
	}}
}

// sharedProxyHostsOf is login's own hosts on shared proxy domains.
func (s *Service) sharedProxyHostsOf(login string) ([]string, error) {
	hosts, err := s.customerHostsOf(login)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, h := range hosts {
		_, parent, _ := strings.Cut(h, ".")
		if ok, err := s.store.IsShared(SharedProxy, parent); err != nil {
			return nil, err
		} else if ok {
			out = append(out, h)
		}
	}
	return out, nil
}

// purgeProxy removes login's own hosts on shared proxy domains.
func (s *Service) purgeProxy(a Actor, login, client string) ([]string, error) {
	hosts, err := s.sharedProxyHostsOf(login)
	if err != nil {
		return nil, err
	}
	done := []string{}
	for _, h := range hosts {
		if _, err := s.removeCustomerHost(a, h, true); err != nil {
			return done, err
		}
		s.Audit(a, "provision-purge login=%s client=%s proxy=%s", login, auditSafe(client), h)
		done = append(done, h)
	}
	return done, nil
}

// certCovers reports whether the file certificate (cert_file) names name —
// a shared proxy domain needs a wildcard one, so no host on it ever orders
// its own certificate.
func (s *Service) certCovers(name string) bool {
	if s.CertCovers != nil {
		return s.CertCovers(name)
	}
	b, err := os.ReadFile(s.cfg().CertFile)
	if err != nil {
		return false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	return err == nil && leaf.VerifyHostname(name) == nil
}
