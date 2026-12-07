package insights

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(s + ": " + err.Error())
	}
	return r
}

// fakeNet answers queries by server address. Each server is a func from the
// question to an answer.
type fakeNet map[string]func(q dns.Question) *dns.Msg

func (f fakeNet) exchange(ctx context.Context, m *dns.Msg, addr string, tcp bool) (*dns.Msg, error) {
	h, ok := f[addr]
	if !ok {
		return nil, fmt.Errorf("unreachable %s", addr)
	}
	r := h(m.Question[0])
	if r == nil {
		return nil, fmt.Errorf("timeout")
	}
	rc := r.Rcode
	r.SetReply(m)
	r.Rcode = rc
	return r, nil
}

func msg(aa bool, ans, ns, extra []string) *dns.Msg {
	m := &dns.Msg{}
	m.Authoritative = aa
	for _, s := range ans {
		m.Answer = append(m.Answer, rr(s))
	}
	for _, s := range ns {
		m.Ns = append(m.Ns, rr(s))
	}
	for _, s := range extra {
		m.Extra = append(m.Extra, rr(s))
	}
	return m
}

// world: example.com delegated to ns1.example.com (in the zone, with glue)
// and ns2.example.net; the zone itself lists only ns1. The resolver knows the
// rest.
func world(records map[string][]string) fakeNet {
	auth := func(serial int) func(q dns.Question) *dns.Msg {
		return func(q dns.Question) *dns.Msg {
			switch q.Qtype {
			case dns.TypeSOA:
				return msg(true, []string{fmt.Sprintf("example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. %d 3600 900 1209600 3600", serial)}, nil, nil)
			case dns.TypeNS:
				return msg(true, []string{"example.com. 3600 IN NS ns1.example.com."}, nil, nil)
			}
			return msg(true, nil, nil, nil)
		}
	}
	return fakeNet{
		"198.41.0.4:53": func(q dns.Question) *dns.Msg {
			if strings.HasSuffix(q.Name, "nope.invalid.") {
				m := msg(true, nil, nil, nil)
				m.Rcode = dns.RcodeNameError
				return m
			}
			return msg(false, nil, []string{"com. 172800 IN NS a.gtld.test."}, []string{"a.gtld.test. 172800 IN A 192.0.2.53"})
		},
		"192.0.2.53:53": func(q dns.Question) *dns.Msg {
			if q.Name == "inside.example.com." { // not a zone of its own
				return msg(false, nil, []string{"example.com. 172800 IN NS ns1.example.com."}, []string{"ns1.example.com. 172800 IN A 198.51.100.1"})
			}
			return msg(false, nil, []string{"example.com. 172800 IN NS ns1.example.com.", "example.com. 172800 IN NS ns2.example.net."},
				[]string{"ns1.example.com. 172800 IN A 198.51.100.1"})
		},
		"198.51.100.1:53": func(q dns.Question) *dns.Msg {
			if q.Name == "inside.example.com." {
				return msg(true, nil, []string{"example.com. 3600 IN SOA ns1.example.com. h.example.com. 7 3600 900 1209600 3600"}, nil)
			}
			return auth(7)(q)
		},
		"203.0.113.2:53": auth(8),
		"res:53": func(q dns.Question) *dns.Msg {
			var ans []string
			for _, s := range records[strings.ToLower(q.Name)+"/"+dns.TypeToString[q.Qtype]] {
				ans = append(ans, s)
			}
			return msg(false, ans, nil, nil)
		},
	}
}

// checker runs on the fake network. Its servers sit in documentation ranges,
// which the guard refuses; the tests open it for them (not for 10/8).
func checker(n fakeNet) *Checker {
	return &Checker{Resolver: "res:53", Roots: []string{"198.41.0.4:53"}, Exchange: n.exchange,
		Allowed: func(ip net.IP) bool { return !ip.IsPrivate() && !ip.IsLoopback() },
		Dial:    func(ctx context.Context, addr string) (net.Conn, error) { return nil, fmt.Errorf("no TLS here") },
		Now:     time.Now, Timeout: time.Second}
}

func find(r *Report, title string) *Check {
	for _, g := range r.Groups {
		for i := range g.Checks {
			if g.Checks[i].Title == title {
				return &g.Checks[i]
			}
		}
	}
	return nil
}

func TestRunDNS(t *testing.T) {
	recs := map[string][]string{
		"ns2.example.net./A":              {"ns2.example.net. 300 IN A 203.0.113.2"},
		"example.com./MX":                 {"example.com. 300 IN MX 10 mail.example.com."},
		"mail.example.com./A":             {"mail.example.com. 300 IN A 198.51.100.25"},
		"25.100.51.198.in-addr.arpa./PTR": {"25.100.51.198.in-addr.arpa. 300 IN PTR mail.example.com."},
		"example.com./TXT":                {`example.com. 300 IN TXT "v=spf1 mx include:_spf.example.net ~all"`},
		"_spf.example.net./TXT":           {`_spf.example.net. 300 IN TXT "v=spf1 include:a.example.net include:b.example.net -all"`},
		"example.com./A":                  {"example.com. 300 IN A 198.51.100.80"},
		"www.example.com./CNAME":          {"www.example.com. 300 IN CNAME example.com."},
		"www.example.com./A":              {"www.example.com. 300 IN CNAME example.com.", "example.com. 300 IN A 198.51.100.80"},
	}
	r := checker(world(recs)).Run(context.Background(), "example.com")

	if c := find(r, "Delegation"); c == nil || c.State != Info || !strings.Contains(c.Detail, "ns1.example.com [198.51.100.1]") || !strings.Contains(c.Detail, "ns2.example.net") {
		t.Fatalf("delegation: %+v", c)
	}
	if c := find(r, "NS at the zone vs the parent"); c == nil || c.State != Err || !strings.Contains(c.Fix, "example.com. NS ns2.example.net.") {
		t.Errorf("ns mismatch: %+v", c)
	}
	if c := find(r, "Same serial everywhere"); c == nil || c.State != Warn {
		t.Errorf("serials 7 and 8: %+v", c)
	}
	if c := find(r, "Number of nameservers"); c == nil || c.State != OK {
		t.Errorf("count: %+v", c)
	}
	if c := find(r, "SPF"); c == nil || c.State != OK || !strings.Contains(c.Detail, "4 of 10 DNS lookups (includes counted)") {
		t.Errorf("spf: %+v", c)
	}
	if c := find(r, "DMARC"); c == nil || c.State != Warn {
		t.Errorf("dmarc: %+v", c)
	}
	if c := find(r, "PTR of the mail server"); c == nil || c.State != OK {
		t.Errorf("ptr: %+v", c)
	}
	if c := find(r, "www.example.com"); c == nil || c.State != OK || !strings.Contains(c.Detail, "CNAME example.com") {
		t.Errorf("www: %+v", c)
	}
	if c := find(r, "DNSSEC"); c == nil || c.State != Info {
		t.Errorf("dnssec: %+v", c)
	}
	if r.Errors < 1 || r.Warnings < 2 || r.Total < r.Errors+r.Warnings+r.Passed || len(r.Problems()) != r.Errors+r.Warnings {
		t.Errorf("counts: %d %d %d %d", r.Errors, r.Warnings, r.Passed, r.Total)
	}
	if p := r.Problems(); p[0].State != Err {
		t.Errorf("errors first: %+v", p)
	}
}

func TestRunNotDelegated(t *testing.T) {
	r := checker(world(nil)).Run(context.Background(), "nope.invalid")
	if c := find(r, "Delegation"); c == nil || c.State != Err || !strings.Contains(c.Detail, "NXDOMAIN") || r.Errors != 1 {
		t.Fatalf("nxdomain: %+v", r.Groups)
	}
	r = checker(world(nil)).Run(context.Background(), "inside.example.com")
	if c := find(r, "Delegation"); c == nil || c.State != Err || !strings.Contains(c.Detail, "isn't a zone of its own") {
		t.Fatalf("not a zone: %+v", r.Groups)
	}
}

func TestNormDomain(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":                "example.com",
		"https://www.example.com/a?b": "www.example.com",
		"ελληνικά.gr":                 "xn--hxargifdar.gr",
	} {
		if got, err := NormDomain(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "com", "a..b", "-a.com", "a b.com", "exa_mple.com", "127.0.0.1:53", strings.Repeat("a", 64) + ".com"} {
		if got, err := NormDomain(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"84.54.49.3": true, "1.1.1.1": true, "2a14:4281::1": true,
		"10.23.21.100": false, "127.0.0.1": false, "169.254.169.254": false, "100.64.1.1": false, "192.168.1.1": false,
		"172.16.5.5": false, "0.0.0.0": false, "::1": false, "fd00::1": false, "fe80::1": false, "::ffff:10.0.0.1": false, "224.0.0.1": false,
	} {
		if got := PublicIP(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

// TLS on 443 (https) and STARTTLS on 25, against local servers: the probe
// may connect only because Allowed is opened for the test.
func TestCerts(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	smtp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer smtp.Close()
	go func() {
		for {
			conn, err := smtp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rd := bufio.NewReader(c)
				fmt.Fprintf(c, "220 mail ESMTP\r\n")
				rd.ReadString('\n')
				fmt.Fprintf(c, "250-mail\r\n250 STARTTLS\r\n")
				rd.ReadString('\n')
				fmt.Fprintf(c, "220 go ahead\r\n")
				tc := tls.Server(c, srv.TLS)
				tc.Handshake()
			}(conn)
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	recs := map[string][]string{
		"example.com./A":             {"example.com. 300 IN A 127.0.0.1"},
		"mx.other.test./A":           {"mx.other.test. 300 IN A 127.0.0.1"},
		"10.0.0.9.in-addr.arpa./PTR": nil,
	}
	c := checker(world(recs))
	c.Allowed = func(net.IP) bool { return true } // only here: local test servers
	c.CertRoots = roots
	c.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
		switch {
		case strings.HasSuffix(addr, ":443"):
			return net.Dial("tcp", srv.Listener.Addr().String())
		case strings.HasSuffix(addr, ":25"):
			return net.Dial("tcp", smtp.Addr().String())
		}
		return nil, fmt.Errorf("closed")
	}
	certs := c.certs(context.Background(), "example.com", "mx.other.test")
	if len(certs) != 2 {
		t.Fatalf("certs: %+v", certs)
	}
	web, mail := certs[0], certs[1]
	if web.Port != 443 || web.State != OK || !web.Trusted || !web.NameOK || web.Chain != "complete" || web.DaysLeft < 30 {
		t.Errorf("443: %+v", web)
	}
	// the test certificate names example.com, not mx.other.test: on a mail
	// port that's a warning, not an error
	if mail.Port != 25 || mail.State != Warn || !mail.Trusted || mail.NameOK || !strings.Contains(mail.Note, "doesn't name mx.other.test") || mail.Issuer != "Acme Co" {
		t.Errorf("25: %+v", mail)
	}

	// against the system roots the test CA is unknown: an error on 443
	c.CertRoots = nil
	if certs := c.certs(context.Background(), "example.com", ""); len(certs) != 1 || certs[0].State != Err || certs[0].Trusted {
		t.Errorf("untrusted: %+v", certs)
	}
	// the default guard never connects to a private address
	c.Allowed = nil
	dialed := false
	c.Dial = func(ctx context.Context, addr string) (net.Conn, error) { dialed = true; return nil, fmt.Errorf("x") }
	certs = c.certs(context.Background(), "example.com", "mx.other.test")
	if dialed || len(certs) != 1 || certs[0].State != Info || !strings.Contains(certs[0].Note, "private or reserved address") {
		t.Errorf("guard: dialed=%v %+v", dialed, certs)
	}
}

// A nameserver glued to a private address is reported and never asked.
func TestPrivateNameserver(t *testing.T) {
	n := world(map[string][]string{"ns2.example.net./A": {"ns2.example.net. 300 IN A 10.0.0.53"}})
	var asked []string
	inner := n.exchange
	c := checker(n)
	c.Exchange = func(ctx context.Context, m *dns.Msg, addr string, tcp bool) (*dns.Msg, error) {
		asked = append(asked, addr)
		return inner(ctx, m, addr, tcp)
	}
	r := c.Run(context.Background(), "example.com")
	for _, a := range asked {
		if strings.HasPrefix(a, "10.") {
			t.Fatalf("asked %s", a)
		}
	}
	if ch := find(r, "Nameservers' addresses"); ch == nil || ch.State != Err || !strings.Contains(ch.Detail, "ns2.example.net (10.0.0.53)") {
		t.Fatalf("private ns: %+v", ch)
	}
	// with the default guard, even the documentation-range servers aren't asked
	c.Allowed = nil
	asked = nil
	r = c.Run(context.Background(), "example.com")
	for _, a := range asked {
		if a != "198.41.0.4:53" && a != "res:53" {
			t.Fatalf("default guard asked %s", a)
		}
	}
	if ch := find(r, "Delegation"); ch == nil || ch.State != Err || !strings.Contains(ch.Detail, "private or reserved") {
		t.Fatalf("default guard: %+v", r.Groups)
	}
}

// A wide include tree: one check fetches at most spfFetchMax SPF records,
// and says "more than 10".
func TestSPFFetchCap(t *testing.T) {
	recs := map[string][]string{}
	var inc []string
	for i := 0; i < 40; i++ {
		name := fmt.Sprintf("i%d.evil.test", i)
		inc = append(inc, "include:"+name)
		recs[name+"./TXT"] = []string{name + `. 300 IN TXT "v=spf1 -all"`}
	}
	c := checker(world(recs))
	txt := 0
	inner := c.Exchange
	c.Exchange = func(ctx context.Context, m *dns.Msg, addr string, tcp bool) (*dns.Msg, error) {
		if m.Question[0].Qtype == dns.TypeTXT && strings.HasSuffix(m.Question[0].Name, ".evil.test.") {
			txt++
		}
		return inner(ctx, m, addr, tcp)
	}
	budget := spfFetchMax
	n, _ := c.spfLookups(context.Background(), "v=spf1 "+strings.Join(inc, " ")+" -all", map[string]bool{}, 0, &budget)
	if n <= 10 || txt > spfFetchMax {
		t.Fatalf("n=%d fetched=%d", n, txt)
	}
}

// A sub-zone without DMARC of its own inherits the parent's.
func TestDMARCInherited(t *testing.T) {
	recs := map[string][]string{
		"sub.example.com./MX":     {"sub.example.com. 300 IN MX 10 mail.example.com."},
		"_dmarc.example.com./TXT": {`_dmarc.example.com. 300 IN TXT "v=DMARC1; p=reject"`},
	}
	cs, _ := checker(world(recs)).mailChecks(context.Background(), "sub.example.com", "example.com.")
	for _, ch := range cs {
		if ch.Title == "DMARC" {
			if ch.State != Info || !strings.Contains(ch.Detail, "example.com's policy") {
				t.Fatalf("%+v", ch)
			}
			return
		}
	}
	t.Fatal("no DMARC line")
}

// Recursion offered by this host itself is info (its ACL may just let it
// in); by anyone else, even a neighbour, a warning.
func TestRecursionLocal(t *testing.T) {
	_, local, _ := net.ParseCIDR("84.54.49.3/32") // this host
	c := &Checker{LocalNets: []*net.IPNet{local}}
	d := &Delegation{NS: []string{"ns.example.com."}}
	probe := func(addr string) []nsProbe {
		return []nsProbe{{Name: "ns.example.com.", Addr: addr, OK: true, AA: true, RA: true, TCP: true, Serial: 1, NS: []string{"ns.example.com."}}}
	}
	state := func(cs []Check) State {
		for _, ch := range cs {
			if ch.Title == "Recursion" {
				return ch.State
			}
		}
		return ""
	}
	if s := state(c.nsChecks("example.com", d, probe("84.54.49.3"))); s != Info {
		t.Errorf("ours: %s", s)
	}
	if s := state(c.nsChecks("example.com", d, probe("84.54.49.77"))); s != Warn {
		t.Errorf("a neighbour in the same /24: %s", s)
	}
	if s := state(c.nsChecks("example.com", d, probe("198.51.100.9"))); s != Warn {
		t.Errorf("elsewhere: %s", s)
	}
}
