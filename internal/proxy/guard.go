package proxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/chrismfz/goddns/internal/config"
)

// A customer's (guarded) proxy host is dialed only at public addresses: never
// loopback, private, CGNAT, link-local or the operator's proxy_guard_deny,
// checked on every dial against the address actually dialed (a name the
// customer controls can point anywhere a second later: DNS rebinding), so a
// free proxy host can't reach this server's own services, the management
// network or machines that trust this server's address.

// nonPublic are ranges netip's predicates don't cover.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64: reaches IPv4 behind it
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2002::/16"),      // 6to4: embeds an IPv4
}

// PublicIP reports whether a guarded upstream may be dialed at ip.
func PublicIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// selfAddrs is this server's own addresses: every interface's, and what its
// public name (public_host) resolves to (behind a NAT the public address
// isn't on an interface). A guarded upstream never reaches them: no other
// listener of this server from its own address, no proxy calling itself in a
// loop. Read at each reload; tests stand one in.
var selfAddrs = func(cfg *config.Config) []net.IP {
	var out []net.IP
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				out = append(out, n.IP)
			}
		}
	}
	if host := strings.TrimSpace(cfg.PublicHost); host != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host); err == nil {
			out = append(out, ips...)
		}
	}
	return out
}

// guardLookup resolves a guarded upstream's name (tests stand one in).
var guardLookup = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// guardedDial dials addr only at an address PublicIP allows and denied
// doesn't, trying each allowed one in turn; the connection goes to the very
// address checked (an IP literal), never to the name again.
func guardedDial(denied func(net.IP) bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else if ips, err = guardLookup(ctx, host); err != nil {
			return nil, err
		}
		var refused []string
		var lastErr error
		for _, ip := range ips {
			if !PublicIP(ip) || (denied != nil && denied(ip)) {
				refused = append(refused, ip.String())
				continue
			}
			c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("guarded upstream %s: no public address to dial (refused: %s)", host, strings.Join(refused, ", "))
	}
}
