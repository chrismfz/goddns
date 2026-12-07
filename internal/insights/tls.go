package insights

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

// CertPool is the roots certificates are verified against (nil: the system's).
type CertPool = *x509.CertPool

// blocked are the ranges a TLS probe never connects to, whatever a domain's
// DNS says: this host's own and private networks, and everything not unicast
// on the internet.
var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// PublicIP: may a probe connect to ip? Only to public unicast addresses.
func PublicIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return a.IsGlobalUnicast()
}

// probe is one port to try on one host.
type probe struct {
	host  string
	port  int
	label string
	smtp  bool // STARTTLS over SMTP first
}

// certs probes the web host's 443 and the preferred MX host's mail ports.
// Ports that don't answer are left out, except 443 on the web host.
func (c *Checker) certs(ctx context.Context, domain, mxHost string) []Cert {
	web := domain
	if len(c.addrs4(ctx, web)) == 0 {
		web = "www." + domain
	}
	ps := []probe{{web, 443, "Web", false}}
	if mxHost != "" {
		ps = append(ps, probe{mxHost, 25, "Mail (STARTTLS)", true}, probe{mxHost, 465, "Mail submission (TLS)", false},
			probe{mxHost, 587, "Mail submission (STARTTLS)", true}, probe{mxHost, 993, "IMAP", false})
	}
	out := make([]*Cert, len(ps))
	var wg sync.WaitGroup
	for i, p := range ps {
		wg.Add(1)
		go func(i int, p probe) {
			defer wg.Done()
			out[i] = c.probeCert(ctx, p)
		}(i, p)
	}
	wg.Wait()
	var certs []Cert
	for i, ct := range out {
		if ct != nil {
			certs = append(certs, *ct)
		} else if ps[i].port == 443 {
			certs = append(certs, Cert{Host: ps[i].host, Port: 443, Label: "Web", State: Info, Note: "nothing answers on 443"})
		}
	}
	sort.SliceStable(certs, func(i, j int) bool { return certs[i].Port == 443 && certs[j].Port != 443 })
	return certs
}

// probeCert connects to one host:port and reads its certificate; nil when
// nothing answers (or the host resolves only to addresses it may not reach,
// which it says).
func (c *Checker) probeCert(ctx context.Context, p probe) *Cert {
	ips := c.addrs4(ctx, p.host)
	if len(ips) == 0 {
		return nil
	}
	allowed := c.Allowed
	if allowed == nil {
		allowed = PublicIP
	}
	var ip string
	for _, x := range ips {
		if allowed(net.ParseIP(x)) {
			ip = x
			break
		}
	}
	if ip == "" {
		if p.port != 443 {
			return nil
		}
		return &Cert{Host: p.host, Port: p.port, Label: p.label, State: Info, Note: p.host + " points to a private or reserved address (" + strings.Join(ips, ", ") + "): not checked from here"}
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	conn, err := c.Dial(ctx, net.JoinHostPort(ip, fmt.Sprint(p.port)))
	if err != nil {
		return nil
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if p.smtp {
		if err := startTLS(conn, p.host); err != nil {
			return &Cert{Host: p.host, Port: p.port, Label: p.label, State: Warn, Note: "answers, but " + err.Error()}
		}
	}
	tc := tls.Client(conn, &tls.Config{ServerName: p.host, InsecureSkipVerify: true}) // verified below, by hand, to say WHAT is wrong
	if err := tc.HandshakeContext(ctx); err != nil {
		return &Cert{Host: p.host, Port: p.port, Label: p.label, State: Err, Note: "TLS handshake failed: " + err.Error()}
	}
	st := tc.ConnectionState()
	return c.judge(p, st)
}

// startTLS speaks just enough SMTP to upgrade the connection.
func startTLS(conn net.Conn, host string) error {
	rd := bufio.NewReader(conn)
	read := func() (string, error) {
		var last string
		for {
			l, err := rd.ReadString('\n')
			if err != nil {
				return "", err
			}
			last = l
			if len(l) < 4 || l[3] != '-' {
				return last, nil
			}
		}
	}
	if l, err := read(); err != nil || !strings.HasPrefix(l, "220") {
		return errors.New("no SMTP greeting")
	}
	fmt.Fprintf(conn, "EHLO insights.goddns\r\n")
	if l, err := read(); err != nil || !strings.HasPrefix(l, "250") {
		return errors.New("EHLO refused")
	}
	fmt.Fprintf(conn, "STARTTLS\r\n")
	if l, err := read(); err != nil || !strings.HasPrefix(l, "220") {
		return errors.New("it offers no STARTTLS: mail to it travels unencrypted")
	}
	return nil
}

// judge reads the handshake: who issued the certificate, whether it chains
// to a trusted root for this name, when it expires.
func (c *Checker) judge(p probe, st tls.ConnectionState) *Cert {
	ct := &Cert{Host: p.host, Port: p.port, Label: p.label, TLS: tls.VersionName(st.Version)}
	if len(st.PeerCertificates) == 0 {
		ct.State, ct.Note = Err, "no certificate"
		return ct
	}
	leaf := st.PeerCertificates[0]
	ct.NotBefore, ct.NotAfter, ct.Names = leaf.NotBefore, leaf.NotAfter, leaf.DNSNames
	if len(ct.Names) == 0 && leaf.Subject.CommonName != "" {
		ct.Names = []string{leaf.Subject.CommonName}
	}
	ct.Issuer = leaf.Issuer.CommonName
	if o := leaf.Issuer.Organization; len(o) > 0 && o[0] != ct.Issuer {
		if ct.Issuer != "" {
			ct.Issuer += " · "
		}
		ct.Issuer += o[0]
	}
	now := c.now()
	ct.DaysLeft = int(leaf.NotAfter.Sub(now).Hours() / 24)
	ct.NameOK = leaf.VerifyHostname(p.host) == nil

	inter := x509.NewCertPool()
	for _, x := range st.PeerCertificates[1:] {
		inter.AddCert(x)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: c.CertRoots, Intermediates: inter, CurrentTime: now})
	selfSigned := leaf.Issuer.String() == leaf.Subject.String() && leaf.CheckSignatureFrom(leaf) == nil
	var ua x509.UnknownAuthorityError
	switch {
	case err == nil:
		ct.Trusted, ct.Chain = true, "complete"
	case selfSigned:
		ct.Chain = "self-signed"
	case errors.As(err, &ua):
		ct.Chain = "incomplete or untrusted: the server sends no path to a trusted root (a missing intermediate?)"
	default:
		var inv x509.CertificateInvalidError
		if errors.As(err, &inv) && inv.Reason == x509.Expired {
			ct.Chain = "complete, but expired"
			ct.Trusted = true
		} else {
			ct.Chain = err.Error()
		}
	}
	mailPort := p.port == 25 || p.port == 587
	switch {
	case now.After(leaf.NotAfter):
		ct.State, ct.Note = Err, "expired on "+leaf.NotAfter.Format("2 Jan 2006")
	case now.Before(leaf.NotBefore):
		ct.State, ct.Note = Err, "not valid yet (from "+leaf.NotBefore.Format("2 Jan 2006")+")"
	case !ct.Trusted && mailPort:
		ct.State, ct.Note = Warn, "not trusted ("+ct.Chain+"): most servers deliver anyway (opportunistic TLS); MTA-STS or DANE would refuse it"
	case !ct.Trusted:
		ct.State, ct.Note = Err, "not trusted: "+ct.Chain
	case !ct.NameOK && mailPort:
		ct.State, ct.Note = Warn, "doesn't name "+p.host
	case !ct.NameOK:
		ct.State, ct.Note = Err, "doesn't cover "+p.host+": browsers refuse it"
	case ct.DaysLeft <= 7:
		ct.State, ct.Note = Err, fmt.Sprintf("expires in %d days: renewal hasn't happened", ct.DaysLeft)
	case ct.DaysLeft <= 21:
		ct.State, ct.Note = Warn, fmt.Sprintf("expires in %d days: automatic renewal usually happens at 30", ct.DaysLeft)
	default:
		ct.State = OK
	}
	return ct
}
