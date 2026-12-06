package service

import (
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Reverse DNS: the zone a prefix needs (the zone-create wizard), the zone an
// address's PTR goes in (the PTR helper), and the forward check of a PTR.

// ReverseZones returns the reverse zone(s) that cover prefix ("192.0.2.0/24",
// "2001:db8::/32"). A prefix between zone boundaries (IPv4 every 8 bits, IPv6
// every 4) is covered by several zones: a /22 by four /24 zones. An IPv4
// prefix longer than /24 has no zone of its own (RFC 2317).
func ReverseZones(prefix string) ([]string, error) {
	ip, n, err := net.ParseCIDR(strings.TrimSpace(prefix))
	if err != nil {
		return nil, invalid("%q is not a prefix — e.g. 192.0.2.0/24 or 2001:db8::/48", prefix)
	}
	bits, size := n.Mask.Size()
	step := 4
	if ip.To4() != nil {
		step = 8
		if bits > 24 {
			return nil, invalid("a /%d has no reverse zone of its own: in-addr.arpa zones are per /8, /16 or /24 — "+
				"create the /24 zone if you hold it, or ask whoever holds the /24 to delegate it (RFC 2317)", bits)
		}
	}
	if bits < step {
		return nil, invalid("/%d is too short — the shortest reverse zone is a /%d", bits, step)
	}
	zbits := (bits + step - 1) / step * step // round up to the next zone boundary
	count := 1 << (zbits - bits)
	base := new(big.Int).SetBytes(normIP(n.IP))
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		v := new(big.Int).Add(base, new(big.Int).Lsh(big.NewInt(int64(i)), uint(size-zbits)))
		b := v.FillBytes(make([]byte, size/8))
		out = append(out, reverseZoneOf(net.IP(b), zbits))
	}
	return out, nil
}

func normIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

// reverseZoneOf is the reverse zone of ip's first bits (a multiple of 8 for
// IPv4, of 4 for IPv6), without the final dot.
func reverseZoneOf(ip net.IP, bits int) string {
	var labels []string
	if v4 := ip.To4(); v4 != nil {
		for i := bits/8 - 1; i >= 0; i-- {
			labels = append(labels, strconv.Itoa(int(v4[i])))
		}
		return strings.Join(append(labels, "in-addr", "arpa"), ".")
	}
	ip = ip.To16()
	for i := bits/4 - 1; i >= 0; i-- {
		nib := ip[i/2] >> 4
		if i%2 == 1 {
			nib = ip[i/2] & 0x0f
		}
		labels = append(labels, strconv.FormatInt(int64(nib), 16))
	}
	return strings.Join(append(labels, "ip6", "arpa"), ".")
}

// IPFromReverse is the address a full reverse name stands for
// ("9.2.0.192.in-addr.arpa." → 192.0.2.9), nil for anything else.
func IPFromReverse(name string) net.IP {
	l := strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".")
	switch {
	case len(l) == 6 && l[4] == "in-addr" && l[5] == "arpa":
		b := make([]byte, 4)
		for i := 0; i < 4; i++ {
			v, err := strconv.ParseUint(l[3-i], 10, 8)
			if err != nil || (len(l[3-i]) > 1 && l[3-i][0] == '0') {
				return nil
			}
			b[i] = byte(v)
		}
		return net.IP(b)
	case len(l) == 34 && l[32] == "ip6" && l[33] == "arpa":
		b := make([]byte, 16)
		for i := 0; i < 32; i++ {
			v, err := strconv.ParseUint(l[31-i], 16, 4)
			if err != nil || len(l[31-i]) != 1 {
				return nil
			}
			if i%2 == 0 {
				b[i/2] = byte(v) << 4
			} else {
				b[i/2] |= byte(v)
			}
		}
		return net.IP(b)
	}
	return nil
}

// PTRZone is the zone served here that an address's PTR record goes in: the
// most specific reverse zone containing it, which a must be able to edit.
// A user without a grant on it hears only that none of theirs contains it.
func (s *Service) PTRZone(a Actor, addr string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return "", invalid("%q is not an IP address", addr)
	}
	rev, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return "", invalid("%q: %v", addr, err)
	}
	inv, err := s.inventory(s.cfg())
	if err != nil {
		return "", err
	}
	zone := ownerZone(inv, rev)
	if zone != "" && s.authZone(a, zone) == nil {
		return zone, nil
	}
	if a.Role != RoleAdmin {
		return "", invalid("none of your zones holds the reverse record of %s (%s)", ip, rev)
	}
	return "", invalid("no reverse zone served here contains %s (%s) — create one from the zones page with its prefix, e.g. %s",
		ip, rev, examplePrefix(ip))
}

func examplePrefix(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String()
}

// ptrWarnings checks a PTR against its forward record: receivers of mail
// (and many tools) want host → IP and IP → host to agree. Only checked when
// the host's zone is served here and a may read it; silent otherwise.
func (s *Service) ptrWarnings(a Actor, p *dns.PTR) []string {
	ip := IPFromReverse(p.Hdr.Name)
	if ip == nil {
		return nil
	}
	inv, err := s.inventory(s.cfg())
	if err != nil {
		return nil
	}
	fz := ownerZone(inv, p.Ptr)
	if fz == "" || s.authZone(a, fz) != nil {
		return nil
	}
	recs, err := s.zoneRecords(fz)
	if err != nil {
		return []string{fmt.Sprintf("couldn't read %s to check that %s points back to %s", fz, p.Ptr, ip)}
	}
	for _, r := range recs {
		if !strings.EqualFold(r.Header().Name, p.Ptr) {
			continue
		}
		switch x := r.(type) {
		case *dns.A:
			if x.A.Equal(ip) {
				return nil
			}
		case *dns.AAAA:
			if x.AAAA.Equal(ip) {
				return nil
			}
		}
	}
	typ := "A"
	if ip.To4() == nil {
		typ = "AAAA"
	}
	return []string{fmt.Sprintf("%s has no %s record for %s in %s — mail servers check that the name points back to the address (forward-confirmed reverse DNS): add %s %s %s there too",
		p.Ptr, typ, ip, fz, p.Ptr, typ, ip)}
}
