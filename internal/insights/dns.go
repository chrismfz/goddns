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
)

// query asks addr directly (no recursion), over UDP, retrying over TCP when
// the answer is truncated.
func (c *Checker) query(ctx context.Context, addr, name string, t uint16, rd bool) (*dns.Msg, error) {
	if !c.mayAsk(addr) {
		return nil, errPrivate
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), t)
	m.RecursionDesired = rd
	m.SetEdns0(1232, false)
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	r, err := c.Exchange(ctx, m, addr, false)
	if err == nil && r != nil && r.Truncated {
		r, err = c.Exchange(ctx, m, addr, true)
	}
	if err == nil && r == nil {
		err = fmt.Errorf("no answer")
	}
	return r, err
}

// errPrivate: the server's address is private or reserved, so it isn't asked.
var errPrivate = fmt.Errorf("private or reserved address: not asked")

// mayAsk: may a query go to addr? The configured resolver and root servers
// always; any other server (a domain's nameservers, from glue or DNS) only
// at a public address, like the TLS probes, so a domain can't make this
// host query its own or private networks.
func (c *Checker) mayAsk(addr string) bool {
	if addr == c.Resolver {
		return true
	}
	for _, r := range c.Roots {
		if addr == r {
			return true
		}
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	allowed := c.Allowed
	if allowed == nil {
		allowed = PublicIP
	}
	return allowed(ip)
}

// lookup is a recursive lookup through the resolver: the answer's records of
// type t (CNAMEs followed by the resolver).
func (c *Checker) lookup(ctx context.Context, name string, t uint16) ([]dns.RR, int, error) {
	r, err := c.query(ctx, c.Resolver, name, t, true)
	if err != nil {
		return nil, 0, err
	}
	var out []dns.RR
	for _, rr := range r.Answer {
		if rr.Header().Rrtype == t {
			out = append(out, rr)
		}
	}
	return out, r.Rcode, nil
}

func (c *Checker) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 4 * time.Second
}

// addrs4 resolves name's IPv4 addresses through the resolver.
func (c *Checker) addrs4(ctx context.Context, name string) []string {
	rrs, _, _ := c.lookup(ctx, name, dns.TypeA)
	var out []string
	for _, rr := range rrs {
		out = append(out, rr.(*dns.A).A.String())
	}
	return out
}

// Delegation is what the parent zone says about the domain.
type Delegation struct {
	Parent       string // the parent zone, e.g. "gr."
	ParentServer string // the server that answered (its name, or address)
	NS           []string
	Glue         map[string][]string // NS name → addresses the parent sent
	TTL          uint32
}

// delegation walks down from the root to the domain's parent zone and asks
// it for the domain's NS (a referral).
// unreachable says the walk failed for want of answers (the network), not
// because of something about the domain.
func (c *Checker) delegation(ctx context.Context, domain string) (d *Delegation, checks []Check, unreachable bool) {
	d, checks, unreachable = c.walk(ctx, domain)
	return
}

func (c *Checker) walk(ctx context.Context, domain string) (*Delegation, []Check, bool) {
	fq := dns.Fqdn(domain)
	zone, servers := ".", append([]string(nil), c.Roots...)
	names := map[string]string{} // address → server name, for the report
	for step := 0; step < 10; step++ {
		var r *dns.Msg
		var asked string
		private := 0
		for _, s := range servers {
			if !c.mayAsk(s) {
				private++
				continue
			}
			if m, err := c.query(ctx, s, fq, dns.TypeNS, false); err == nil {
				r, asked = m, s
				break
			}
		}
		if r == nil && private == len(servers) {
			return nil, []Check{{Group: GParent, State: Err, Title: "Delegation",
				Detail: fmt.Sprintf("the %s servers are at private or reserved addresses: not asked from here", zone)}}, false
		}
		if r == nil {
			return nil, []Check{{Group: GParent, State: Err, Title: "Delegation",
				Detail: fmt.Sprintf("none of the %s servers answered", zone)}}, true
		}
		if r.Rcode == dns.RcodeNameError {
			return nil, []Check{{Group: GParent, State: Err, Title: "Delegation",
				Detail: fmt.Sprintf("%s doesn't exist: the %s servers answer NXDOMAIN (not registered, or expired?)", domain, zone)}}, false
		}
		// the server is authoritative for the domain itself (parent and
		// child on the same servers): its answer is the delegation
		var nsAns []*dns.NS
		for _, rr := range r.Answer {
			if ns, ok := rr.(*dns.NS); ok && strings.EqualFold(ns.Hdr.Name, fq) {
				nsAns = append(nsAns, ns)
			}
		}
		var auth []*dns.NS
		owner := ""
		for _, rr := range r.Ns {
			if ns, ok := rr.(*dns.NS); ok {
				auth = append(auth, ns)
				owner = strings.ToLower(ns.Hdr.Name)
			}
		}
		if len(nsAns) > 0 && r.Authoritative {
			auth, owner = nsAns, strings.ToLower(fq)
		}
		glue := map[string][]string{}
		for _, rr := range r.Extra {
			switch a := rr.(type) {
			case *dns.A:
				n := strings.ToLower(a.Hdr.Name)
				glue[n] = append(glue[n], a.A.String())
			case *dns.AAAA:
				n := strings.ToLower(a.Hdr.Name)
				glue[n] = append(glue[n], a.AAAA.String())
			}
		}
		switch {
		case owner == strings.ToLower(fq):
			d := &Delegation{Parent: zone, ParentServer: names[asked], Glue: map[string][]string{}}
			if d.ParentServer == "" {
				d.ParentServer = strings.TrimSuffix(asked, ":53")
			}
			seen := map[string]bool{}
			for _, ns := range auth {
				n := strings.ToLower(ns.Ns)
				if !seen[n] {
					seen[n] = true
					d.NS = append(d.NS, n)
					d.TTL = ns.Hdr.Ttl
				}
				if g := glue[n]; len(g) > 0 {
					d.Glue[n] = g
				}
			}
			sort.Strings(d.NS)
			var lines []string
			for _, n := range d.NS {
				g := ""
				if len(d.Glue[n]) > 0 {
					g = " [" + strings.Join(d.Glue[n], ", ") + "]"
				}
				lines = append(lines, strings.TrimSuffix(n, ".")+g)
			}
			return d, []Check{{Group: GParent, State: Info, Title: "Delegation",
				Detail: fmt.Sprintf("%s (asked %s) lists %s · TTL %d", strings.TrimSuffix(d.Parent, ".")+".", d.ParentServer, strings.Join(lines, " · "), d.TTL)}}, false
		case owner != "" && dns.IsSubDomain(owner, fq) && owner != zone && dns.IsSubDomain(zone, owner):
			zone, servers = owner, nil
			for _, ns := range auth {
				n := strings.ToLower(ns.Ns)
				ips := glue[n]
				if len(ips) == 0 {
					ips = c.addrs4(ctx, n)
				}
				for _, ip := range ips {
					if net.ParseIP(ip).To4() != nil { // IPv4: this host may have no IPv6 route
						a := net.JoinHostPort(ip, "53")
						servers = append(servers, a)
						names[a] = strings.TrimSuffix(n, ".")
					}
				}
			}
			if len(servers) == 0 {
				return nil, []Check{{Group: GParent, State: Err, Title: "Delegation", Detail: "the " + zone + " servers can't be reached"}}, true
			}
		default:
			return nil, []Check{{Group: GParent, State: Err, Title: "Delegation",
				Detail: fmt.Sprintf("the %s servers don't delegate %s: it isn't a zone of its own (a name inside %s?)", zone, domain, zone)}}, false
		}
	}
	return nil, []Check{{Group: GParent, State: Err, Title: "Delegation", Detail: "too many referrals"}}, true
}

// nsProbe is what one nameserver address answered.
type nsProbe struct {
	Name, Addr string
	OK, AA, RA bool // answered SOA; authoritatively; offers recursion
	TCP        bool
	Serial     uint32
	SOA        *dns.SOA
	NS         []string // the zone's NS as this server serves them
	Err        string
}

// probeNameservers asks every nameserver (IPv4 addresses: glue, else
// resolved) for the zone's SOA and NS, over UDP and TCP.
func (c *Checker) probeNameservers(ctx context.Context, domain string, d *Delegation) []nsProbe {
	var targets []nsProbe
	for _, n := range d.NS {
		ips := d.Glue[n]
		if len(ips) == 0 {
			ips = c.addrs4(ctx, n)
		}
		v4 := 0
		for _, ip := range ips {
			if net.ParseIP(ip).To4() != nil {
				p := nsProbe{Name: n, Addr: ip}
				if !c.mayAsk(net.JoinHostPort(ip, "53")) {
					p.Err = "private"
				}
				targets = append(targets, p)
				v4++
			}
		}
		if v4 == 0 {
			targets = append(targets, nsProbe{Name: n, Err: "no IPv4 address"})
		}
	}
	var wg sync.WaitGroup
	for i := range targets {
		if targets[i].Addr == "" || targets[i].Err == "private" {
			continue
		}
		wg.Add(1)
		go func(p *nsProbe) {
			defer wg.Done()
			addr := net.JoinHostPort(p.Addr, "53")
			r, err := c.query(ctx, addr, domain, dns.TypeSOA, false)
			if err != nil {
				p.Err = "no answer"
				return
			}
			p.OK, p.AA, p.RA = r.Rcode == dns.RcodeSuccess, r.Authoritative, r.RecursionAvailable
			for _, rr := range r.Answer {
				if soa, ok := rr.(*dns.SOA); ok {
					p.SOA, p.Serial = soa, soa.Serial
				}
			}
			if p.SOA == nil {
				p.OK = false
				p.Err = dns.RcodeToString[r.Rcode]
			}
			m := new(dns.Msg)
			m.SetQuestion(dns.Fqdn(domain), dns.TypeSOA)
			if tr, err := c.Exchange(ctx, m, addr, true); err == nil && tr != nil {
				p.TCP = true
			}
			if nr, err := c.query(ctx, addr, domain, dns.TypeNS, false); err == nil {
				for _, rr := range nr.Answer {
					if ns, ok := rr.(*dns.NS); ok {
						p.NS = append(p.NS, strings.ToLower(ns.Ns))
					}
				}
			}
		}(&targets[i])
	}
	wg.Wait()
	return targets
}

func (c *Checker) nsChecks(domain string, d *Delegation, probes []nsProbe) []Check {
	var out []Check
	add := func(s State, title, detail, fix string) {
		out = append(out, Check{Group: GParent, State: s, Title: title, Detail: detail, Fix: fix})
	}
	fq := dns.Fqdn(domain)

	// glue for nameservers inside the domain
	var noGlue []string
	for _, n := range d.NS {
		if dns.IsSubDomain(fq, n) && len(d.Glue[n]) == 0 {
			noGlue = append(noGlue, strings.TrimSuffix(n, "."))
		}
	}
	if len(noGlue) > 0 {
		add(Err, "Glue", "the parent sends no address for "+strings.Join(noGlue, ", ")+", which is inside "+domain+": nobody can find it", "register glue (the nameserver's IP) at the registrar")
	}

	var lame, down, noTCP, recursive, recursiveOurs, private []string
	serials := map[uint32][]string{}
	atZone := map[string]bool{}
	answered := 0
	for _, p := range probes {
		label := strings.TrimSuffix(p.Name, ".")
		if p.Addr != "" {
			label += " (" + p.Addr + ")"
		}
		switch {
		case p.Err == "private":
			private = append(private, label)
			continue
		case p.Addr == "" || p.Err == "no answer":
			down = append(down, label)
			continue
		case !p.OK || !p.AA:
			lame = append(lame, label)
			continue
		}
		answered++
		serials[p.Serial] = append(serials[p.Serial], strings.TrimSuffix(p.Name, "."))
		if !p.TCP {
			noTCP = append(noTCP, label)
		}
		if p.RA {
			if c.isLocal(p.Addr) {
				recursiveOurs = append(recursiveOurs, label)
			} else {
				recursive = append(recursive, label)
			}
		}
		for _, n := range p.NS {
			atZone[n] = true
		}
	}
	if len(private) > 0 {
		add(Err, "Nameservers' addresses", strings.Join(private, ", ")+" is a private or reserved address: nobody on the internet can reach it (not asked from here)", "point the nameserver at a public address")
	}
	switch {
	case len(down) > 0:
		add(Err, "Nameservers answer", "no answer from "+strings.Join(down, ", "), "")
	case len(lame) > 0, answered == 0:
	default:
		add(OK, "Nameservers answer", fmt.Sprintf("all %d answer authoritatively", answered), "")
	}
	if len(lame) > 0 {
		add(Err, "Lame nameservers", strings.Join(lame, ", ")+" answer, but not authoritatively for "+domain+": they don't serve the zone", "add the zone there, or take them out of the delegation")
	}
	if answered > 0 {
		if len(noTCP) > 0 {
			add(Warn, "DNS over TCP", "no TCP answer from "+strings.Join(noTCP, ", ")+": large answers (DNSSEC, long TXT) will fail", "allow TCP port 53")
		} else {
			add(OK, "DNS over TCP", "every nameserver answers over TCP too", "")
		}
		switch {
		case len(recursive) > 0:
			add(Warn, "Recursion", strings.Join(recursive, ", ")+" offer recursion even to this checker: an open resolver can be abused for amplification", "allow recursion only for your own networks")
		case len(recursiveOurs) > 0:
			// asked from inside the same network: its ACL may well let us
			// in and keep strangers out, which can't be told from here
			add(Info, "Recursion", strings.Join(recursiveOurs, ", ")+" offer recursion to this checker, which runs on that server: fine if it's limited to your own networks (it can't be tested from inside)", "")
		default:
			add(OK, "Recursion", "the nameservers don't offer recursion to strangers", "")
		}
	}

	// NS at the parent vs at the zone
	parent := map[string]bool{}
	for _, n := range d.NS {
		parent[n] = true
	}
	if len(atZone) > 0 {
		var notAtZone, notAtParent []string
		for _, n := range d.NS {
			if !atZone[n] {
				notAtZone = append(notAtZone, strings.TrimSuffix(n, "."))
			}
		}
		for _, n := range sortedKeys(atZone) {
			if !parent[n] {
				notAtParent = append(notAtParent, strings.TrimSuffix(n, "."))
			}
		}
		switch {
		case len(notAtZone) > 0:
			fix := ""
			for _, n := range notAtZone {
				fix += fq + " NS " + n + ". "
			}
			add(Err, "NS at the zone vs the parent", "the parent lists "+strings.Join(notAtZone, ", ")+", the zone itself doesn't (its NS: "+trimJoin(sortedKeys(atZone))+"); resolvers that ask "+notAtZone[0]+" may get different answers", "add to the zone: "+strings.TrimSpace(fix))
		case len(notAtParent) > 0:
			add(Warn, "NS at the zone vs the parent", "the zone lists "+strings.Join(notAtParent, ", ")+", the parent doesn't: resolvers never ask "+notAtParent[0], "add it at the registrar, or remove it from the zone")
		default:
			add(OK, "NS at the zone vs the parent", "the same "+fmt.Sprint(len(d.NS))+" nameservers at the parent and in the zone", "")
		}
	}
	if len(serials) > 1 {
		var parts []string
		for s, ns := range serials {
			parts = append(parts, fmt.Sprintf("%d on %s", s, strings.Join(ns, ", ")))
		}
		sort.Strings(parts)
		add(Warn, "Same serial everywhere", "the nameservers serve different versions: "+strings.Join(parts, "; ")+" (a change still copying, or a secondary that stopped transferring)", "")
	} else if len(serials) == 1 {
		for s := range serials {
			add(OK, "Same serial everywhere", fmt.Sprintf("%d on every nameserver", s), "")
		}
	}
	switch n := len(d.NS); {
	case n < 2:
		add(Err, "Number of nameservers", fmt.Sprintf("only %d: when it's down the domain is gone", n), "add a second nameserver, elsewhere")
	case n > 7:
		add(Warn, "Number of nameservers", fmt.Sprintf("%d: more than 7 make referrals large", n), "")
	default:
		add(OK, "Number of nameservers", fmt.Sprintf("%d", n), "")
	}
	nets := map[string]bool{}
	for _, p := range probes {
		if ip := net.ParseIP(p.Addr).To4(); ip != nil {
			nets[fmt.Sprintf("%d.%d.%d", ip[0], ip[1], ip[2])] = true
		}
	}
	if len(probes) > 1 && len(nets) == 1 {
		add(Warn, "Different networks", "all nameservers are in one /24: one network problem takes them all down", "put one elsewhere")
	} else if len(nets) > 1 {
		add(OK, "Different networks", fmt.Sprintf("%d different /24 networks", len(nets)), "")
	}
	return out
}

func trimJoin(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strings.TrimSuffix(n, ".")
	}
	return strings.Join(out, ", ")
}

func (c *Checker) soaChecks(probes []nsProbe) []Check {
	var soa *dns.SOA
	for _, p := range probes {
		if p.SOA != nil {
			soa = p.SOA
			break
		}
	}
	if soa == nil {
		return nil
	}
	out := []Check{{Group: GSOA, State: Info, Title: "SOA", Detail: fmt.Sprintf("primary %s · contact %s · serial %d · refresh %d · retry %d · expire %d · negative TTL %d",
		strings.TrimSuffix(soa.Ns, "."), strings.TrimSuffix(soa.Mbox, "."), soa.Serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minttl)}}
	var bad []string
	if soa.Refresh < 1200 || soa.Refresh > 86400 {
		bad = append(bad, fmt.Sprintf("refresh %d (1200–86400)", soa.Refresh))
	}
	if soa.Retry < 180 || soa.Retry >= soa.Refresh {
		bad = append(bad, fmt.Sprintf("retry %d (180 up to refresh)", soa.Retry))
	}
	if soa.Expire < 604800 || soa.Expire > 2419200 {
		bad = append(bad, fmt.Sprintf("expire %d (1–4 weeks)", soa.Expire))
	}
	if soa.Minttl < 300 || soa.Minttl > 86400 {
		bad = append(bad, fmt.Sprintf("negative TTL %d (300–86400)", soa.Minttl))
	}
	if len(bad) > 0 {
		out = append(out, Check{Group: GSOA, State: Warn, Title: "SOA timers", Detail: "outside the usual ranges (RFC 1912): " + strings.Join(bad, ", ")})
	} else {
		out = append(out, Check{Group: GSOA, State: OK, Title: "SOA timers", Detail: "within the usual ranges (RFC 1912)"})
	}
	return out
}

// dnssecCheck compares the parent's DS with the zone's DNSKEY.
func (c *Checker) dnssecCheck(ctx context.Context, domain string, d *Delegation, probes []nsProbe) Check {
	ch := Check{Group: GSec, Title: "DNSSEC"}
	var ds []*dns.DS
	if r, _, err := c.lookup(ctx, domain, dns.TypeDS); err == nil {
		for _, rr := range r {
			ds = append(ds, rr.(*dns.DS))
		}
	}
	if len(ds) == 0 {
		ch.State, ch.Detail = Info, "unsigned (no DS at the parent)"
		return ch
	}
	var keys []*dns.DNSKEY
	for _, p := range probes {
		if p.Addr == "" || !p.AA {
			continue
		}
		if r, err := c.query(ctx, net.JoinHostPort(p.Addr, "53"), domain, dns.TypeDNSKEY, false); err == nil {
			for _, rr := range r.Answer {
				if k, ok := rr.(*dns.DNSKEY); ok {
					keys = append(keys, k)
				}
			}
			break
		}
	}
	if len(keys) == 0 {
		ch.State, ch.Detail, ch.Fix = Err, "the parent has a DS, the zone serves no DNSKEY: validating resolvers can't resolve "+domain, "remove the DS at the registrar, or sign the zone again"
		return ch
	}
	for _, d := range ds {
		for _, k := range keys {
			if k.KeyTag() == d.KeyTag && k.Algorithm == d.Algorithm {
				if x := k.ToDS(d.DigestType); x != nil && strings.EqualFold(x.Digest, d.Digest) {
					ch.State, ch.Detail = OK, fmt.Sprintf("signed: the parent's DS (key %d, algorithm %d) matches a DNSKEY of the zone", d.KeyTag, d.Algorithm)
					return ch
				}
			}
		}
	}
	ch.State, ch.Detail, ch.Fix = Err, "the parent's DS matches none of the zone's DNSKEYs: validating resolvers can't resolve "+domain, "put the current key's DS at the registrar"
	return ch
}

// PublicNS is the nameservers the domain's parent lists for it, walking
// down from the root servers: who answers for it on the internet (not what
// this host's own BIND says). Lower case, no trailing dot.
func (c *Checker) PublicNS(ctx context.Context, domain string) ([]string, error) {
	d, _, unreachable := c.walk(ctx, domain)
	if d == nil {
		if unreachable {
			return nil, fmt.Errorf("the DNS servers on the way down didn't answer")
		}
		return nil, fmt.Errorf("%s isn't delegated", domain)
	}
	out := make([]string, 0, len(d.NS))
	for _, n := range d.NS {
		out = append(out, strings.TrimSuffix(strings.ToLower(n), "."))
	}
	sort.Strings(out)
	return out, nil
}
