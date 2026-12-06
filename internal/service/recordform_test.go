package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
)

func form(typ, name string, kv ...string) RecordForm {
	f := RecordForm{Type: typ, Name: name, TTL: 300, F: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.F[kv[i]] = kv[i+1]
	}
	return f
}

func TestBuildRecordPerType(t *testing.T) {
	for _, c := range []struct {
		f    RecordForm
		want string
	}{
		{form("A", "www", "address", "203.0.113.9"), "www.example.com. 300 IN A 203.0.113.9"},
		{form("A", "@", "address", "203.0.113.9"), "example.com. 300 IN A 203.0.113.9"},
		{form("AAAA", "v6", "address", "2001:db8::1"), "v6.example.com. 300 IN AAAA 2001:db8::1"},
		{form("CNAME", "blog", "target", "www"), "blog.example.com. 300 IN CNAME www.example.com."},
		{form("CNAME", "ext", "target", "host.other.net."), "ext.example.com. 300 IN CNAME host.other.net."},
		{form("MX", "@", "priority", "10", "target", "mail"), "example.com. 300 IN MX 10 mail.example.com."},
		{form("TXT", "@", "text", `hello "world"`), `example.com. 300 IN TXT "hello \"world\""`},
		{form("SRV", "_sip._tcp", "priority", "10", "weight", "5", "port", "5060", "target", "sip"), "_sip._tcp.example.com. 300 IN SRV 10 5 5060 sip.example.com."},
		{form("CAA", "@", "tag", "issue", "value", "letsencrypt.org"), `example.com. 300 IN CAA 0 issue "letsencrypt.org"`},
		{form("NS", "sub", "target", "ns1.other.net."), "sub.example.com. 300 IN NS ns1.other.net."},
		{form("SPF", "@", "mx", "on", "ip4", "192.0.2.0/24, 198.51.100.7", "include", "_spf.google.com", "all", "-all"),
			`example.com. 300 IN TXT "v=spf1 mx ip4:192.0.2.0/24 ip4:198.51.100.7 include:_spf.google.com -all"`},
		{form("DMARC", "@", "p", "quarantine", "rua", "dmarc@example.com", "pct", "50", "adkim", "s"),
			`_dmarc.example.com. 300 IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com; pct=50; adkim=s"`},
	} {
		got, err := BuildRecord("example.com", c.f)
		if err != nil || got != c.want {
			t.Errorf("%s %s:\n got  %q %v\n want %q", c.f.Type, c.f.Name, got, err, c.want)
		}
	}
}

func TestBuildRecordRefuses(t *testing.T) {
	for name, f := range map[string]RecordForm{
		"v6 in A":          form("A", "x", "address", "2001:db8::1"),
		"v4 in AAAA":       form("AAAA", "x", "address", "192.0.2.1"),
		"not an IP":        form("A", "x", "address", "1.2.3"),
		"MX priority":      form("MX", "@", "priority", "99999", "target", "mail"),
		"SRV name":         form("SRV", "sip", "priority", "1", "weight", "1", "port", "1", "target", "x"),
		"CAA tag":          form("CAA", "@", "tag", "evil", "value", "x"),
		"CAA iodef":        form("CAA", "@", "tag", "iodef", "value", "example.com"),
		"SPF nobody":       form("SPF", "@"),
		"SPF bad ip4":      form("SPF", "@", "ip4", "2001:db8::/32"),
		"DMARC policy":     form("DMARC", "@", "p", "maybe"),
		"DMARC rua":        form("DMARC", "@", "p", "none", "rua", "not an address"),
		"DKIM short key":   form("DKIM", "@", "selector", "mail", "key", "QUJD"),
		"DKIM not base64":  form("DKIM", "@", "selector", "mail", "key", "@@@"),
		"outside the zone": form("A", "www.other.net.", "address", "192.0.2.1"),
		"unknown type":     form("LOC", "x"),
		"empty TXT":        form("TXT", "x"),
	} {
		if _, err := BuildRecord("example.com", f); !IsInvalid(err) {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
	}
}

// A DKIM key as panels show it (PEM armour, or a whole record) becomes one
// record at <selector>._domainkey, split into 255-byte strings.
func TestDKIMHelper(t *testing.T) {
	key := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo", 12) + "MTI="
	pem := "-----BEGIN PUBLIC KEY-----\n" + key[:64] + "\n" + key[64:] + "\n-----END PUBLIC KEY-----\n"
	for _, in := range []string{pem, "v=DKIM1; k=rsa; p=" + key, `"p=` + key + `"`} {
		line, err := BuildRecord("example.com", form("DKIM", "@", "selector", "Mail", "key", in))
		if err != nil {
			t.Fatalf("%.30q: %v", in, err)
		}
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		txt := rr.(*dns.TXT)
		if rr.Header().Name != "mail._domainkey.example.com." || strings.Join(txt.Txt, "") != "v=DKIM1; k=rsa; p="+key {
			t.Fatalf("dkim: %s / %q", rr.Header().Name, strings.Join(txt.Txt, ""))
		}
		for _, s := range txt.Txt {
			if len(s) > 255 {
				t.Fatalf("a TXT string over 255 bytes: %d", len(s))
			}
		}
	}
}

// Editing starts from the record: the form built from it builds it back.
func TestFormFromRRRoundTrip(t *testing.T) {
	for _, line := range []string{
		"www.example.com. 300 IN A 203.0.113.9",
		"example.com. 300 IN MX 10 mail.example.com.",
		"_sip._tcp.example.com. 300 IN SRV 10 5 5060 sip.example.com.",
		`example.com. 300 IN CAA 0 issue "letsencrypt.org"`,
		`example.com. 300 IN TXT "v=spf1 mx -all"`,
		"blog.example.com. 300 IN CNAME host.other.net.",
	} {
		rr, _ := dns.NewRR(line)
		got, err := BuildRecord("example.com", FormFromRR("example.com", rr))
		if err != nil || got != line {
			t.Errorf("round trip:\n got  %q %v\n want %q", got, err, line)
		}
	}
}

func TestSPFLookups(t *testing.T) {
	for v, want := range map[string]int{
		"v=spf1 mx a ip4:192.0.2.1 -all":                            2,
		"v=spf1 include:a.com include:b.com ~mx a:x.com redirect=c": 5,
		"v=spf1 all":               0,
		"v=spf1 exists:%{i}.x ptr": 2,
	} {
		if got := spfLookups(v); got != want {
			t.Errorf("%q: %d, want %d", v, got, want)
		}
	}
}

func TestCheckRecord(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	live := []dns.RR{}
	for _, l := range []string{
		"example.com. 300 IN TXT \"v=spf1 mx -all\"",
		"www.example.com. 300 IN A 192.0.2.1",
		"blog.example.com. 300 IN CNAME www.example.com.",
	} {
		rr, _ := dns.NewRR(l)
		live = append(live, rr)
	}
	s.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { return live, nil }

	if _, err := s.CheckRecord(who, "example.com", "", "www.example.com. 300 IN CNAME other.net."); !IsInvalid(err) {
		t.Fatalf("CNAME next to an A must be refused: %v", err)
	}
	if _, err := s.CheckRecord(who, "example.com", "", "blog.example.com. 300 IN A 192.0.2.2"); !IsInvalid(err) {
		t.Fatalf("an A at a CNAME's name must be refused: %v", err)
	}
	// Replacing the CNAME itself is fine.
	if _, err := s.CheckRecord(who, "example.com", "blog.example.com. 300 IN CNAME www.example.com.", "blog.example.com. 300 IN CNAME other.net."); err != nil {
		t.Fatalf("replacing a CNAME: %v", err)
	}
	w, err := s.CheckRecord(who, "example.com", "", `example.com. 300 IN TXT "v=spf1 a -all"`)
	if err != nil || len(w) != 1 || !strings.Contains(w[0], "already has an SPF") {
		t.Fatalf("second SPF: %v %v", w, err)
	}
	// Editing the existing SPF isn't a second one.
	if w, _ := s.CheckRecord(who, "example.com", `example.com. 300 IN TXT "v=spf1 mx -all"`, `example.com. 300 IN TXT "v=spf1 a -all"`); len(w) != 0 {
		t.Fatalf("editing the SPF: %v", w)
	}
	many := `example.com. 300 IN TXT "v=spf1 include:a.x include:b.x include:c.x include:d.x include:e.x include:f.x include:g.x include:h.x include:i.x include:j.x mx -all"`
	if w, _ := s.CheckRecord(who, "example.com", `example.com. 300 IN TXT "v=spf1 mx -all"`, many); len(w) != 1 || !strings.Contains(w[0], "11 DNS lookups") {
		t.Fatalf("lookups: %v", w)
	}
	if w, _ := s.CheckRecord(who, "example.com", "", `x.example.com. 300 IN TXT "v=DMARC1; p=none"`); len(w) != 1 || !strings.Contains(w[0], "_dmarc") {
		t.Fatalf("dmarc name: %v", w)
	}
	s.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { return nil, errors.New("refused") }
	if _, err := s.CheckRecord(who, "example.com", "", "x.example.com. 300 IN A 192.0.2.3"); err == nil {
		t.Fatal("an unreadable zone must not pass the check")
	}
}

// staticZone sets up an enabled static zone edited in place (direct).
func staticZone(t *testing.T, s *Service, checkErr error) string {
	t.Helper()
	dir := t.TempDir()
	zonePath := filepath.Join(dir, "example.db")
	os.WriteFile(zonePath, []byte("$ORIGIN example.\n$TTL 60\n@ IN SOA ns.example. host.example. 1 3 4 5 6\n@ IN NS ns.example.\nwww IN A 1.1.1.1\n"), 0o640)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zonePath}}}
	s.FileEd = func(*config.Config) *filezone.Editor {
		return &filezone.Editor{
			Editable: []string{"example"}, LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			HostPanel: func() string { return "" },
			Inv:       func() (*named.Inventory, error) { return inv, nil },
			CheckZone: func(string, []byte) error { return checkErr },
			Reload:    func(string) error { return nil },
			Verify:    func(string, uint32) error { return nil },
		}
	}
	return zonePath
}

// An edit is ONE change: the old record goes and the new one comes in the
// same write; a stale old record or a failing checkzone changes nothing.
func TestReplaceRecordStatic(t *testing.T) {
	s, _, lines, _ := newSvc(t, `editable_zones = ["example"]`)
	zp := staticZone(t, s, nil)
	res, err := s.ReplaceRecord(who, "example", "www.example. 60 IN A 1.1.1.1", "www.example. 300 IN A 2.2.2.2", false)
	if err != nil || len(res.Added) != 1 || len(res.Removed) != 1 || len(*lines) != 0 {
		t.Fatalf("preview: %+v %v %v", res, err, *lines)
	}
	if _, err := s.ReplaceRecord(who, "example", "www.example. 60 IN A 1.1.1.1", "www.example. 300 IN A 2.2.2.2", true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(zp)
	if strings.Contains(string(b), "1.1.1.1") || !strings.Contains(string(b), "2.2.2.2") {
		t.Fatalf("zone after replace:\n%s", b)
	}
	if len(*lines) != 1 || !strings.Contains((*lines)[0], "record-replace zone=example") {
		t.Fatalf("audit: %v", *lines)
	}
	// The old record is gone now: replacing it again writes nothing.
	before, _ := os.ReadFile(zp)
	if _, err := s.ReplaceRecord(who, "example", "www.example. 60 IN A 1.1.1.1", "www.example. 300 IN A 3.3.3.3", true); !IsInvalid(err) {
		t.Fatalf("stale old record: %v", err)
	}
	if after, _ := os.ReadFile(zp); string(after) != string(before) {
		t.Fatal("a stale replace wrote the zone")
	}
	if _, err := s.ReplaceRecord(who, "example", "www.example. 300 IN A 2.2.2.2", "www.example. 300 IN A 2.2.2.2", true); !IsInvalid(err) {
		t.Fatalf("no change: %v", err)
	}
}

func TestReplaceRecordCheckzoneFailureKeepsOld(t *testing.T) {
	s, _, _, _ := newSvc(t, `editable_zones = ["example"]`)
	zp := staticZone(t, s, errors.New("checkzone: bad"))
	before, _ := os.ReadFile(zp)
	if _, err := s.ReplaceRecord(who, "example", "www.example. 60 IN A 1.1.1.1", "www.example. 60 IN A 2.2.2.2", true); err == nil {
		t.Fatal("a failing checkzone must fail the replace")
	}
	if after, _ := os.ReadFile(zp); string(after) != string(before) {
		t.Fatal("the old record was touched although the new one failed")
	}
}
