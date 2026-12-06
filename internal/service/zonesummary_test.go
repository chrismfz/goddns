package service

import (
	"fmt"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
)

func rrs(t *testing.T, lines ...string) []dns.RR {
	t.Helper()
	var out []dns.RR
	for _, l := range lines {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rr)
	}
	return out
}

func TestZoneMailSetup(t *testing.T) {
	m := ZoneMailSetup("example.com", rrs(t,
		"example.com. 60 IN MX 10 mail.example.com.",
		`example.com. 60 IN TXT "v=spf1 mx include:_spf.example.net ~all"`,
		`default._domainkey.example.com. 60 IN TXT "v=DKIM1; k=rsa; p=MIIB"`,
		`_dmarc.example.com. 60 IN TXT "v=DMARC1; p=quarantine; rua=mailto:d@example.com"`,
		`sub.example.com. 60 IN TXT "v=spf1 -all"`, // not the apex
	))
	if m.MX != 1 || !m.SPF || m.SPFCount != 1 || m.SPFLookups != 2 || len(m.DKIM) != 1 || m.DKIM[0] != "default" || !m.DMARC || m.DMARCPolicy != "quarantine" {
		t.Fatalf("%+v", m)
	}
	two := ZoneMailSetup("example.com", rrs(t, `example.com. 60 IN TXT "v=spf1 mx -all"`, `example.com. 60 IN TXT "v=spf1 a -all"`))
	if two.SPFCount != 2 || two.DMARC || len(two.DKIM) != 0 {
		t.Fatalf("two SPF: %+v", two)
	}
}

func TestRecordNoteAndTypeGroup(t *testing.T) {
	r := rrs(t,
		`example.com. 60 IN TXT "v=spf1 mx include:a.example.net -all"`,
		`_dmarc.example.com. 60 IN TXT "v=DMARC1; p=none"`,
		`s1._domainkey.example.com. 60 IN TXT "k=rsa; p=MIIB"`,
		`example.com. 60 IN TXT "site-verification=x"`,
		"example.com. 60 IN NS ns1.example.net.",
		"sub.example.com. 60 IN NS ns1.example.net.",
		"example.com. 60 IN MX 10 mail.example.com.",
		"www.example.com. 60 IN CNAME example.com.",
		"_sip._tcp.example.com. 60 IN SRV 1 1 5060 sip.example.com.",
	)
	notes := []string{"SPF · 2/10 lookups", "DMARC · p=none", "DKIM", "", "", "", "", "", ""}
	groups := []string{"mail", "mail", "mail", "txt", "managed", "other", "mail", "addr", "other"}
	for i, rr := range r {
		if got := RecordNote(rr); got != notes[i] {
			t.Errorf("note %v: %q, want %q", rr, got, notes[i])
		}
		if got := TypeGroup("example.com", rr); got != groups[i] {
			t.Errorf("group %v: %q, want %q", rr, got, groups[i])
		}
	}
}

func TestHumanTTL(t *testing.T) {
	for s, want := range map[uint32]string{0: "0 s", 45: "45 s", 60: "1 min", 300: "5 min", 3600: "1 h", 7200: "2 h", 86400: "1 d", 90: "90 s"} {
		if got := HumanTTL(s); got != want {
			t.Errorf("%d: %q, want %q", s, got, want)
		}
	}
}

func TestSPFLookupsOf(t *testing.T) {
	if n := SPFLookupsOf(`example.com. 60 IN TXT "v=spf1 mx include:a.example.net -all"`, "example.com"); n != 2 {
		t.Fatalf("spf: %d", n)
	}
	if n := SPFLookupsOf("www.example.com. 60 IN A 192.0.2.1", "example.com"); n != -1 {
		t.Fatalf("not spf: %d", n)
	}
}

// The overview's zone cards come from the stored snapshots alone.
func TestZoneCards(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x/a"}, {Name: "example.org", Type: "master", Path: "/x/b"},
		{Name: ".", Type: "hint", Path: "/x/named.ca"}, {Name: "fwd.example", Type: "forward"}, {Name: "sec.example", Type: "slave"}, // no history: no card
		{Name: "example.com", Type: "master", View: "other", Path: "/x/c"}}} // a second view: still one card
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	soa := "example.com. 60 IN SOA ns.example.net. h.example.com. %d 1 2 3 4\n"
	if _, err := s.store.SnapshotPut("example.com", 1, fmt.Sprintf(soa, 1)+"example.com. 60 IN MX 10 mail.example.com.\n", 50); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.SnapshotPut("example.com", 2, fmt.Sprintf(soa, 2)+"example.com. 60 IN MX 10 mail.example.com.\nexample.com. 60 IN TXT \"v=spf1 mx -all\"\n", 50); err != nil {
		t.Fatal(err)
	}
	cards, err := s.ZoneCards(who)
	if err != nil || len(cards) != 2 {
		t.Fatalf("cards: %v %v", cards, err)
	}
	c := cards[0]
	if c.Name != "example.com" || !c.Snapshot || c.Serial != 2 || c.Records != 2 || !c.HasMail || !c.Mail.SPF ||
		c.FromSerial != 1 || len(c.Added) != 1 || len(c.Removed) != 0 {
		t.Fatalf("example.com: %+v", c)
	}
	if o := cards[1]; o.Name != "example.org" || o.Snapshot || o.HasMail {
		t.Fatalf("example.org (no history): %+v", o)
	}
	if r := RecentChanges(cards, 5); len(r) != 1 || r[0].Name != "example.com" {
		t.Fatalf("recent: %+v", r)
	}
	// a user sees only granted zones; a role-less actor nothing
	s.UserAdd(who, "ann", "annpass1234", RoleUser)
	s.Grant(who, "ann", "example.org")
	if uc, err := s.ZoneCards(Actor{User: "ann", Role: RoleUser}); err != nil || len(uc) != 1 || uc[0].Name != "example.org" {
		t.Fatalf("user cards: %v %v", uc, err)
	}
	if _, err := s.ZoneCards(Actor{User: "x"}); !IsForbidden(err) {
		t.Fatalf("no role: %v", err)
	}
}
