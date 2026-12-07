// Package insights checks a domain the way the rest of the internet sees it:
// its delegation from the root down, its nameservers, SOA, mail records,
// CAA/DNSSEC, and the TLS certificates on its web and mail ports. Read-only:
// it sends DNS queries and opens TLS connections, and writes nothing.
//
// Every network access goes through the Checker's functions, so tests run on
// a fake network, and every TLS connection goes through Allowed, so a domain
// pointed at a private address can't make the server probe its own network.
package insights

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

// State is a check's outcome.
type State string

const (
	OK   State = "ok"
	Warn State = "warn"
	Err  State = "err"
	Info State = "info"
)

// Check is one line of the report.
type Check struct {
	Group  string `json:"group"` // "Parent & nameservers", "SOA", "Mail", "CAA & DNSSEC", "Web"
	State  State  `json:"state"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"` // what to change, when there is something to change
}

// Cert is what one port's TLS handshake showed.
type Cert struct {
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Label     string    `json:"label"` // "Web", "Mail (STARTTLS)", …
	State     State     `json:"state"`
	Issuer    string    `json:"issuer"`
	Trusted   bool      `json:"trusted"` // verifies against the system roots, for Host
	Chain     string    `json:"chain"`   // "complete", "incomplete (intermediate missing)", "self-signed", …
	NameOK    bool      `json:"name_ok"`
	TLS       string    `json:"tls"` // "TLS 1.3"
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DaysLeft  int       `json:"days_left"`
	Names     []string  `json:"names"`
	Note      string    `json:"note"`
}

// Group is the checks of one section, in report order.
type Group struct {
	Name     string  `json:"name"`
	Checks   []Check `json:"checks"`
	Errors   int     `json:"errors"`
	Warnings int     `json:"warnings"`
}

// Report is everything Run found.
type Report struct {
	Domain   string    `json:"domain"`
	At       time.Time `json:"at"`
	Groups   []Group   `json:"groups"`
	Certs    []Cert    `json:"certs"`
	Errors   int       `json:"errors"`
	Warnings int       `json:"warnings"`
	Passed   int       `json:"passed"`
	Total    int       `json:"total"`
	// Unreachable: the DNS servers on the way down didn't answer, so the
	// domain wasn't checked at all (this host's network, not the domain).
	Unreachable bool `json:"unreachable,omitempty"`
}

// Checker runs the checks. The zero value isn't usable: New sets the real
// network; tests replace the functions.
type Checker struct {
	Resolver string   // a recursive resolver, host:port (goddns: dns_server)
	Roots    []string // root server addresses (host:port)

	// Exchange sends one DNS query (tcp: over TCP). Tests use a fake network.
	Exchange func(ctx context.Context, m *dns.Msg, addr string, tcp bool) (*dns.Msg, error)
	// Dial opens a TCP connection for a TLS probe.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// Allowed says whether a TLS probe may connect to ip. Default PublicIP.
	Allowed func(ip net.IP) bool
	// Roots for certificate verification; nil: the system's.
	CertRoots CertPool
	Now       func() time.Time
	Timeout   time.Duration // per query / handshake
	// LocalNets are the networks this checker runs in (New: the /24 or /64
	// of each of this host's addresses). A nameserver there that offers
	// recursion may just be letting its own network in: info, not a warning.
	LocalNets []*net.IPNet
}

// isLocal: is addr in one of the checker's own networks?
func (c *Checker) isLocal(addr string) bool {
	ip := net.ParseIP(addr)
	for _, n := range c.LocalNets {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// localNets is the /24 (IPv4) or /64 (IPv6) of each global address of this host.
func localNets() []*net.IPNet {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []*net.IPNet
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || !ipn.IP.IsGlobalUnicast() {
			continue
		}
		bits := 64
		if ipn.IP.To4() != nil {
			bits = 24
		}
		mask := net.CIDRMask(bits, len(ipn.IP)*8)
		if ipn.IP.To4() != nil {
			mask = net.CIDRMask(24, 32)
			out = append(out, &net.IPNet{IP: ipn.IP.To4().Mask(mask), Mask: mask})
			continue
		}
		out = append(out, &net.IPNet{IP: ipn.IP.Mask(mask), Mask: mask})
	}
	return out
}

// New is a Checker on the real network, asking resolver for recursive lookups.
func New(resolver string) *Checker {
	d := &net.Dialer{Timeout: 4 * time.Second}
	return &Checker{
		Resolver: resolver,
		Roots:    RootServers,
		Exchange: func(ctx context.Context, m *dns.Msg, addr string, tcp bool) (*dns.Msg, error) {
			c := &dns.Client{Timeout: 3 * time.Second}
			if tcp {
				c.Net = "tcp"
			}
			r, _, err := c.ExchangeContext(ctx, m, addr)
			return r, err
		},
		Dial:      func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp", addr) },
		Allowed:   PublicIP,
		Now:       time.Now,
		Timeout:   4 * time.Second,
		LocalNets: localNets(),
	}
}

// RootServers: a.root to e.root (IPv4), enough to start a walk down.
var RootServers = []string{"198.41.0.4:53", "170.247.170.2:53", "192.33.4.12:53", "199.7.91.13:53", "192.203.230.10:53"}

// NormDomain checks and normalizes what someone typed: an http(s):// URL, a
// trailing dot, upper case and an IDN (ελληνικά.gr → xn--…) are accepted; the
// result is a lower-case ASCII name with at least two labels.
func NormDomain(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", fmt.Errorf("give a domain, e.g. example.com")
	}
	a, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("%q is not a domain name", s)
	}
	a = strings.ToLower(a)
	if _, ok := dns.IsDomainName(a); !ok || !strings.Contains(a, ".") || len(a) > 253 {
		return "", fmt.Errorf("%q is not a domain name", s)
	}
	for _, l := range strings.Split(a, ".") {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return "", fmt.Errorf("%q is not a domain name", s)
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("%q is not a domain name", s)
			}
		}
	}
	return a, nil
}

// groupOrder is the report's section order.
var groupOrder = []string{GParent, GSOA, GMail, GSec, GWeb}

const (
	GParent = "Parent & nameservers"
	GSOA    = "SOA"
	GMail   = "Mail"
	GSec    = "CAA & DNSSEC"
	GWeb    = "Web"
)

// Run checks domain (already NormDomain'd). It never fails as a whole: what
// can't be checked is a check of its own.
func (c *Checker) Run(ctx context.Context, domain string) *Report {
	r := &Report{Domain: domain, At: c.now()}
	var checks []Check
	add := func(cs ...Check) { checks = append(checks, cs...) }

	del, dcs, unreachable := c.delegation(ctx, domain)
	r.Unreachable = unreachable
	add(dcs...)
	var mxHost string
	if del != nil {
		ns := c.probeNameservers(ctx, domain, del)
		add(c.nsChecks(domain, del, ns)...)
		add(c.soaChecks(ns)...)
		add(c.dnssecCheck(ctx, domain, del, ns))
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	run := func(f func() []Check) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cs := f()
			mu.Lock()
			add(cs...)
			mu.Unlock()
		}()
	}
	if del != nil {
		run(func() []Check {
			cs, mx := c.mailChecks(ctx, domain, del.Parent)
			mu.Lock()
			mxHost = mx
			mu.Unlock()
			return cs
		})
		run(func() []Check { return []Check{c.caaCheck(ctx, domain)} })
		run(func() []Check { return c.webChecks(ctx, domain) })
	}
	wg.Wait()
	if del != nil {
		r.Certs = c.certs(ctx, domain, mxHost)
	}

	for _, g := range groupOrder {
		grp := Group{Name: g}
		for _, ch := range checks {
			if ch.Group != g {
				continue
			}
			grp.Checks = append(grp.Checks, ch)
			switch ch.State {
			case Err:
				grp.Errors++
			case Warn:
				grp.Warnings++
			}
		}
		if len(grp.Checks) > 0 {
			r.Groups = append(r.Groups, grp)
		}
	}
	count := func(s State) {
		r.Total++
		switch s {
		case Err:
			r.Errors++
		case Warn:
			r.Warnings++
		case OK:
			r.Passed++
		}
	}
	for _, ch := range checks {
		if ch.State != Info {
			count(ch.State)
		}
	}
	for _, ct := range r.Certs {
		if ct.State != Info {
			count(ct.State)
		}
	}
	return r
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Problems is the report's errors and warnings, errors first (for a
// one-line summary or "needs a look").
func (r *Report) Problems() []Check {
	var errs, warns []Check
	for _, g := range r.Groups {
		for _, ch := range g.Checks {
			switch ch.State {
			case Err:
				errs = append(errs, ch)
			case Warn:
				warns = append(warns, ch)
			}
		}
	}
	for _, ct := range r.Certs {
		ch := Check{Group: "Certificates", State: ct.State, Title: fmt.Sprintf("%s certificate (:%d)", ct.Label, ct.Port), Detail: ct.Note}
		switch ct.State {
		case Err:
			errs = append(errs, ch)
		case Warn:
			warns = append(warns, ch)
		}
	}
	return append(errs, warns...)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
