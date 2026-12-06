package service

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
)

func TestReverseZones(t *testing.T) {
	for prefix, want := range map[string]string{
		"192.0.2.0/24":      "2.0.192.in-addr.arpa",
		"192.0.2.77/24":     "2.0.192.in-addr.arpa", // host bits are dropped
		"10.0.0.0/8":        "10.in-addr.arpa",
		"172.16.0.0/16":     "16.172.in-addr.arpa",
		"198.51.100.0/22":   "100.51.198.in-addr.arpa 101.51.198.in-addr.arpa 102.51.198.in-addr.arpa 103.51.198.in-addr.arpa",
		"2001:db8::/32":     "8.b.d.0.1.0.0.2.ip6.arpa",
		"2a14:4281::/32":    "1.8.2.4.4.1.a.2.ip6.arpa",
		"2001:db8::/47":     "0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa 1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
		"2001:db8:1:2::/64": "2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
	} {
		got, err := ReverseZones(prefix)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %v %v, want %s", prefix, got, err, want)
		}
	}
	for _, bad := range []string{"192.0.2.0/25", "192.0.2.9/32", "10.0.0.0/4", "::/2", "192.0.2.0", "nope/24"} {
		if _, err := ReverseZones(bad); !IsInvalid(err) {
			t.Errorf("%s: want refused, got %v", bad, err)
		}
	}
	// a full-length IPv6 zone is the address's own reverse name
	got, _ := ReverseZones("2001:db8::9/128")
	rev, _ := dns.ReverseAddr("2001:db8::9")
	if len(got) != 1 || got[0]+"." != rev {
		t.Fatalf("/128: %v vs %s", got, rev)
	}
}

func TestIPFromReverse(t *testing.T) {
	for _, ip := range []string{"192.0.2.9", "0.0.0.0", "255.255.255.255", "2001:db8::9", "2a14:4281:ff::1"} {
		rev, _ := dns.ReverseAddr(ip)
		if got := IPFromReverse(strings.ToUpper(rev)); !got.Equal(net.ParseIP(ip)) {
			t.Errorf("%s → %s → %v", ip, rev, got)
		}
	}
	for _, name := range []string{"2.0.192.in-addr.arpa.", "09.2.0.192.in-addr.arpa.", "256.2.0.192.in-addr.arpa.",
		"8.b.d.0.1.0.0.2.ip6.arpa.", "www.example.com.", ""} {
		if got := IPFromReverse(name); got != nil {
			t.Errorf("%q: want nil, got %v", name, got)
		}
	}
}

func TestBuildPTRFromIP(t *testing.T) {
	zone := "2.0.192.in-addr.arpa"
	got, err := BuildRecord(zone, form("PTR", "", "ip", "192.0.2.9", "target", "mail.example.com"))
	if err != nil || got != "9.2.0.192.in-addr.arpa. 300 IN PTR mail.example.com." {
		t.Fatalf("PTR from IP: %q %v", got, err)
	}
	rr, _ := dns.NewRR(got)
	f := FormFromRR(zone, rr)
	if f.F["ip"] != "192.0.2.9" {
		t.Fatalf("form ip: %v", f.F)
	}
	if again, err := BuildRecord(zone, f); err != nil || again != got {
		t.Fatalf("round trip: %q %v", again, err)
	}
	if _, err := BuildRecord(zone, form("PTR", "", "ip", "198.51.100.9", "target", "mail.example.com.")); !IsInvalid(err) || !strings.Contains(err.Error(), "another reverse zone") {
		t.Fatalf("address outside the zone: %v", err)
	}
	if _, err := BuildRecord(zone, form("PTR", "", "ip", "192.0.2.9", "target", "mail")); !IsInvalid(err) {
		t.Fatalf("short host name: %v", err)
	}
	// the name typed by hand still works
	if got, err := BuildRecord(zone, form("PTR", "10", "target", "web.example.com.")); err != nil || got != "10.2.0.192.in-addr.arpa. 300 IN PTR web.example.com." {
		t.Fatalf("PTR by name: %q %v", got, err)
	}
	// an IPv6 PTR
	z6 := "8.b.d.0.1.0.0.2.ip6.arpa"
	got, err = BuildRecord(z6, form("PTR", "", "ip", "2001:db8::9", "target", "v6.example.com"))
	if rev, _ := dns.ReverseAddr("2001:db8::9"); err != nil || !strings.HasPrefix(got, rev+" ") {
		t.Fatalf("IPv6 PTR: %q %v", got, err)
	}
}

// ptrRig: a forward zone and two reverse zones (a /16 and a /24 inside it),
// with live records per zone.
func ptrRig(t *testing.T, recs map[string][]string) *Service {
	t.Helper()
	s, _, _, _ := newSvc(t, "")
	inv := &named.Inventory{Zones: []named.Zone{
		{Name: "example.com", Type: "master", Path: "/x/fwd"},
		{Name: "0.192.in-addr.arpa", Type: "master", Path: "/x/r16"},
		{Name: "2.0.192.in-addr.arpa", Type: "master", Path: "/x/r24"},
		{Name: "5.0.192.in-addr.arpa", Type: "master", Path: "/x/r24b"}, // served, not enabled for editing
	}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	s.cfg().EditableZones = []string{"example.com", "0.192.in-addr.arpa", "2.0.192.in-addr.arpa"}
	s.ZoneRecords = func(_ *config.Config, zone string) ([]dns.RR, error) {
		var out []dns.RR
		for _, l := range recs[NormZone(zone)] {
			rr, err := dns.NewRR(l)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, rr)
		}
		return out, nil
	}
	return s
}

func TestPTRZone(t *testing.T) {
	s := ptrRig(t, nil)
	for ip, want := range map[string]string{"192.0.2.9": "2.0.192.in-addr.arpa", "192.0.3.9": "0.192.in-addr.arpa"} {
		if z, err := s.PTRZone(who, ip); err != nil || z != want {
			t.Errorf("%s: %q %v, want %s", ip, z, err, want)
		}
	}
	if _, err := s.PTRZone(who, "198.51.100.1"); !IsInvalid(err) || !strings.Contains(err.Error(), "198.51.100.0/24") {
		t.Fatalf("no zone: %v", err)
	}
	// served here but not enabled for editing: say so, never "only dynamic zones"
	if _, err := s.PTRZone(who, "192.0.5.9"); !IsInvalid(err) || !strings.Contains(err.Error(), "goddns zone enable 5.0.192.in-addr.arpa") {
		t.Fatalf("not editable: %v", err)
	}
	if _, err := s.PTRZone(who, "nope"); !IsInvalid(err) {
		t.Fatalf("not an IP: %v", err)
	}
	// a user: only a granted zone, and nothing said about the others
	s.UserAdd(who, "rae", "raepass123", RoleUser)
	s.Grant(who, "rae", "0.192.in-addr.arpa")
	rae := Actor{User: "rae", Role: RoleUser}
	if z, err := s.PTRZone(rae, "192.0.3.9"); err != nil || z != "0.192.in-addr.arpa" {
		t.Fatalf("granted: %q %v", z, err)
	}
	_, err := s.PTRZone(rae, "192.0.2.9") // in the /24, which rae doesn't hold
	if !IsInvalid(err) || strings.Contains(err.Error(), " 2.0.192.in-addr.arpa") || strings.Contains(err.Error(), "create") || strings.Contains(err.Error(), "served here") {
		t.Fatalf("ungranted zone must not be named: %v", err)
	}
}

func TestPTRForwardCheck(t *testing.T) {
	s := ptrRig(t, map[string][]string{
		"example.com": {"mail.example.com. 300 IN A 192.0.2.9", "web.example.com. 300 IN A 192.0.2.10"},
	})
	zone := "2.0.192.in-addr.arpa"
	if w, err := s.CheckRecord(who, zone, "", "9.2.0.192.in-addr.arpa. 300 IN PTR mail.example.com."); err != nil || len(w) != 0 {
		t.Fatalf("matching A: %v %v", w, err)
	}
	w, err := s.CheckRecord(who, zone, "", "9.2.0.192.in-addr.arpa. 300 IN PTR web.example.com.")
	if err != nil || len(w) != 1 || !strings.Contains(w[0], "web.example.com. A 192.0.2.9") {
		t.Fatalf("A for another address: %v %v", w, err)
	}
	// a host outside the zones served here: nothing to check
	if w, _ := s.CheckRecord(who, zone, "", "9.2.0.192.in-addr.arpa. 300 IN PTR host.other.net."); len(w) != 0 {
		t.Fatalf("foreign host: %v", w)
	}
	// a user who can't read the forward zone gets no hint about it
	s.UserAdd(who, "sam", "sampass123", RoleUser)
	s.Grant(who, "sam", zone)
	if w, _ := s.CheckRecord(Actor{User: "sam", Role: RoleUser}, zone, "", "9.2.0.192.in-addr.arpa. 300 IN PTR web.example.com."); len(w) != 0 {
		t.Fatalf("ungranted forward zone leaked: %v", w)
	}
}

func TestZoneCreateFromPrefix(t *testing.T) {
	s, _, _ := zoneRig(t)
	p, err := s.ZoneCreate(who, " 192.0.2.0/24 ", nil, "", false)
	if err != nil || p.Zone != "2.0.192.in-addr.arpa" {
		t.Fatalf("prefix: %+v %v", p, err)
	}
	if _, err := s.ZoneCreate(who, "198.51.100.0/23", nil, "", false); !IsInvalid(err) || !strings.Contains(err.Error(), "101.51.198.in-addr.arpa") {
		t.Fatalf("two zones: %v", err)
	}
	if _, err := s.ZoneCreate(who, "192.0.2.64/26", nil, "", false); !IsInvalid(err) || !strings.Contains(err.Error(), "RFC 2317") || !strings.Contains(err.Error(), "64-26.2.0.192.in-addr.arpa") {
		t.Fatalf("/26: %v", err)
	}
}

// The forward check follows CNAMEs and wildcards inside the host's zone.
func TestPTRForwardCNAMEAndWildcard(t *testing.T) {
	s := ptrRig(t, map[string][]string{"example.com": {
		"mx.example.com. 300 IN CNAME real.example.com.", "real.example.com. 300 IN A 192.0.2.9",
		"*.dyn.example.com. 300 IN A 192.0.2.9",
		"loop.example.com. 300 IN CNAME loop.example.com.",
	}})
	zone := "2.0.192.in-addr.arpa"
	for _, host := range []string{"mx.example.com.", "x.dyn.example.com.", "a.b.dyn.example.com."} {
		if w, err := s.CheckRecord(who, zone, "", "9.2.0.192.in-addr.arpa. 300 IN PTR "+host); err != nil || len(w) != 0 {
			t.Errorf("%s: %v %v", host, w, err)
		}
	}
	if w, _ := s.CheckRecord(who, zone, "", "9.2.0.192.in-addr.arpa. 300 IN PTR loop.example.com."); len(w) != 1 {
		t.Fatalf("CNAME loop: %v", w)
	}
}

// A record that belongs to a more specific zone served here is never seen
// from the parent: warned (delegation NS and glue excepted).
func TestShadowWarning(t *testing.T) {
	s := ptrRig(t, nil)
	parent := "0.192.in-addr.arpa"
	w, _ := s.CheckRecord(who, parent, "", "9.2.0.192.in-addr.arpa. 300 IN PTR mail.other.net.")
	if len(w) != 1 || !strings.Contains(w[0], "add it to 2.0.192.in-addr.arpa instead") {
		t.Fatalf("shadowed PTR: %v", w)
	}
	for _, line := range []string{"2.0.192.in-addr.arpa. 300 IN NS ns1.other.net.", "9.4.0.192.in-addr.arpa. 300 IN PTR mail.other.net."} {
		if w, _ := s.CheckRecord(who, parent, "", line); len(w) != 0 && strings.Contains(strings.Join(w, ""), "never seen") {
			t.Errorf("%s: %v", line, w)
		}
	}
}
