package service

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/zoned"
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
	// A TTL different from the rest of its RRset: warned (BIND shares one TTL).
	if w, _ := s.CheckRecord(who, "example.com", "", "www.example.com. 60 IN A 192.0.2.9"); len(w) != 1 || !strings.Contains(w[0], "have TTL 300") {
		t.Fatalf("TTL in RRset: %v", w)
	}
	if w, _ := s.CheckRecord(who, "example.com", "", "www.example.com. 300 IN A 192.0.2.9"); len(w) != 0 {
		t.Fatalf("same TTL: %v", w)
	}
	if w, _ := s.CheckRecord(who, "example.com", "www.example.com. 300 IN A 192.0.2.1", "www.example.com. 60 IN A 192.0.2.1"); len(w) != 0 {
		t.Fatalf("TTL of a lone record: %v", w)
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

// An edit of a TXT record that changes nothing writes the same strings:
// quotes, backslashes, several strings, non-ASCII bytes.
func TestTXTRoundTripExact(t *testing.T) {
	long := strings.Repeat("k", 300)
	for _, line := range []string{
		`example.com. 300 IN TXT "say \"hi\""`,
		`example.com. 300 IN TXT "a\\b"`,
		`example.com. 300 IN TXT "abc" "def"`,
		`example.com. 300 IN TXT "καλημέρα κόσμε"`,
		`example.com. 300 IN TXT "semi;colon (paren)"`,
		`example.com. 300 IN TXT "` + long[:255] + `" "` + long[255:] + `"`,
	} {
		want, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		f := FormFromRR("example.com", want)
		got, err := BuildRecord("example.com", f)
		if err != nil {
			t.Errorf("%s: %v (form text %q)", line, err, f.F["text"])
			continue
		}
		rr, err := dns.NewRR(got)
		if err != nil {
			t.Fatalf("%q: %v", got, err)
		}
		if !dns.IsDuplicate(rr, want) || strings.Join(rr.(*dns.TXT).Txt, "|") != strings.Join(want.(*dns.TXT).Txt, "|") {
			t.Errorf("round trip changed the record:\n got  %v\n want %v (form text %q)", rr, want, f.F["text"])
		}
	}
	// a new value typed as plain text keeps its quotes and backslashes literally
	got, err := BuildRecord("example.com", form("TXT", "@", "text", `say "hi" \o/ καλημέρα`))
	if err != nil {
		t.Fatal(err)
	}
	rr, _ := dns.NewRR(got)
	if b, _ := txtBytes(rr.(*dns.TXT).Txt[0]); string(b) != `say "hi" \o/ καλημέρα` {
		t.Errorf("plain text: %q", got)
	}
}

// txtBytes undoes miekg's presentation escapes (\" \\ \DDD).
func txtBytes(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		if i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			n, err := strconv.Atoi(s[i+1 : i+4])
			if err != nil {
				return nil, err
			}
			out = append(out, byte(n))
			i += 3
			continue
		}
		out = append(out, s[i+1])
		i++
	}
	return out, nil
}

func TestCAAQuotingAndFormWarnings(t *testing.T) {
	got, err := BuildRecord("example.com", form("CAA", "@", "flags", "0", "tag", "iodef", "value", `mailto:a\b@example.com`))
	if err != nil || got != `example.com. 300 IN CAA 0 iodef "mailto:a\\b@example.com"` {
		t.Fatalf("CAA quoting: %q %v", got, err)
	}
	if _, err := BuildRecord("example.com", form("CAA", "@", "flags", "0", "tag", "iodef", "value", "mailto:ü@example.com")); !IsInvalid(err) {
		t.Fatalf("non-ASCII CAA: %v", err)
	}
	if w := FormWarnings("example.com", form("MX", "@", "target", "mx.other.net")); len(w) != 1 || !strings.Contains(w[0], "mx.other.net.example.com.") {
		t.Fatalf("dotted target: %v", w)
	}
	for _, tgt := range []string{"mail", "mx.other.net.", "@"} {
		if w := FormWarnings("example.com", form("MX", "@", "target", tgt)); w != nil {
			t.Errorf("%q: unexpected warning %v", tgt, w)
		}
	}
}

// Line breaks: between quoted strings they separate (a pasted DKIM key),
// anywhere else they are refused — never a silently shortened record.
func TestTXTLineBreaks(t *testing.T) {
	got, err := BuildRecord("example.com", form("TXT", "@", "text", "\"p1\"\r\n\"p2\"\n"))
	if err != nil || got != `example.com. 300 IN TXT "p1" "p2"` {
		t.Fatalf("quoted strings on lines: %q %v", got, err)
	}
	if got, err := BuildRecord("example.com", form("TXT", "@", "text", "plain value\r\n")); err != nil || got != `example.com. 300 IN TXT "plain value"` {
		t.Fatalf("trailing newline: %q %v", got, err)
	}
	for _, v := range []string{"line1\r\nline2", "\"a\nb\"", "tab\there", "\"a\x00\""} {
		if _, err := BuildRecord("example.com", form("TXT", "@", "text", v)); !IsInvalid(err) {
			t.Errorf("%q: want refused, got %v", v, err)
		}
	}
	// and a line with a second record is refused on every path
	if _, err := ParseRR("example.com. 300 IN TXT \"a\"\nwww 300 IN A 192.0.2.1", "example.com"); err == nil {
		t.Fatal("two records in one line accepted")
	}
}

func TestTXTEdgeSpacesRoundTrip(t *testing.T) {
	for _, line := range []string{`example.com. 300 IN TXT " token "`, `example.com. 300 IN TXT ""`} {
		want, _ := dns.NewRR(line)
		got, err := BuildRecord("example.com", FormFromRR("example.com", want))
		if err != nil || got != line {
			t.Errorf("round trip:\n got  %q %v\n want %q", got, err, line)
		}
	}
}

// An enabled static zone restores in place: the delta as one guarded write,
// a snapshot of the zone before it, and nothing written when the zone moved.
func TestRestoreStatic(t *testing.T) {
	s, _, lines, _ := newSvc(t, `editable_zones = ["example"]`)
	zp := staticZone(t, s, nil)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zp}}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	live := func() ([]dns.RR, error) { // the zone as BIND would serve it: the file
		b, err := os.ReadFile(zp)
		if err != nil {
			return nil, err
		}
		var out []dns.RR
		zp := dns.NewZoneParser(strings.NewReader(string(b)), "example.", "")
		for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
			out = append(out, rr)
		}
		return out, zp.Err()
	}
	s.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { return live() }

	snapText := "example. 60 IN SOA ns.example. host.example. 1 3 4 5 6\nexample. 60 IN NS ns.example.\nwww.example. 60 IN A 2.2.2.2\nmail.example. 60 IN A 3.3.3.3\n"
	id, err := s.store.SnapshotPut("example", 1, snapText, 50)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := s.History(who, "example"); err != nil || !h.Restorable {
		t.Fatalf("an enabled static zone must be restorable: %+v %v", h, err)
	}
	res, err := s.Restore(who, "example", id, false)
	if err != nil || !res.Static || len(res.Removed) != 1 || len(res.Added) != 2 {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if b, _ := os.ReadFile(zp); strings.Contains(string(b), "2.2.2.2") {
		t.Fatal("the preview wrote")
	}
	*lines = nil
	res, err = s.Restore(who, "example", id, true)
	if err != nil || res.PreSnapshot == 0 || res.Backup == "" {
		t.Fatalf("apply: %+v %v", res, err)
	}
	b, _ := os.ReadFile(zp)
	if strings.Contains(string(b), "1.1.1.1") || !strings.Contains(string(b), "2.2.2.2") || !strings.Contains(string(b), "3.3.3.3") {
		t.Fatalf("zone after restore:\n%s", b)
	}
	if pre, ok, _ := s.store.SnapshotByID(res.PreSnapshot); !ok || !strings.Contains(pre.Content, "1.1.1.1") {
		t.Fatalf("pre-restore snapshot: %+v", pre)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "record-restore zone=example") {
		t.Fatalf("audit: %v", *lines)
	}
	if _, err := s.Restore(who, "example", id, false); !IsInvalid(err) || !IsNoChange(err) || !strings.Contains(err.Error(), "already matches") {
		t.Fatalf("restore twice: %v", err)
	}
	// computed from a stale view (the zone moved under it): nothing written
	before, _ := os.ReadFile(zp)
	s.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) {
		rrs, err := live()
		return append(rrs, mustNewRR(t, "gone.example. 60 IN A 4.4.4.4")), err
	}
	nSnaps := func() int { l, _ := s.store.SnapshotList("example", 100); return len(l) }
	n := nSnaps()
	if _, err := s.Restore(who, "example", id, true); !IsInvalid(err) || !strings.Contains(err.Error(), "changed since") || IsNoChange(err) {
		t.Fatalf("stale restore: %v", err)
	}
	if after, _ := os.ReadFile(zp); string(after) != string(before) {
		t.Fatal("a refused restore wrote the zone")
	}
	if nSnaps() != n {
		t.Fatal("a refused restore left a pre-restore snapshot")
	}
}

// The same restore through the goddns-zoned root helper (the daemon's path):
// one batch request, refusals come back as 400-class errors.
func TestRestoreStaticViaZoned(t *testing.T) {
	s, _, _, _ := newSvc(t, `editable_zones = ["example"]`)
	zp := staticZone(t, s, nil)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zp}}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	fed := s.FileEd
	srv := &zoned.Server{Cfg: func() (*config.Config, error) { return s.cfg(), nil }, Editor: fed}
	sock := filepath.Join(t.TempDir(), "z.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go srv.Serve(ctx, ln)
	s.cfg().ZonedSocket = sock // a test socket, never the live one

	liveRRs := []dns.RR{mustNewRR(t, "example. 60 IN SOA ns.example. host.example. 1 3 4 5 6"),
		mustNewRR(t, "example. 60 IN NS ns.example."), mustNewRR(t, "www.example. 60 IN A 1.1.1.1")}
	s.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { return liveRRs, nil }
	id, _ := s.store.SnapshotPut("example", 1, "example. 60 IN NS ns.example.\nwww.example. 60 IN A 2.2.2.2\n", 50)

	res, err := s.Restore(who, "example", id, true)
	if err != nil || res.Via != "zoned" || len(res.Added) != 1 || len(res.Removed) != 1 || res.PreSnapshot == 0 {
		t.Fatalf("restore via zoned: %+v %v", res, err)
	}
	if b, _ := os.ReadFile(zp); strings.Contains(string(b), "1.1.1.1") || !strings.Contains(string(b), "2.2.2.2") {
		t.Fatalf("zone after restore:\n%s", b)
	}
	// the live view is now stale (still 1.1.1.1): the helper refuses, as a 400
	if _, err := s.Restore(who, "example", id, true); !IsInvalid(err) || !strings.Contains(err.Error(), "changed since") {
		t.Fatalf("stale restore via zoned: %v", err)
	}
}

func mustNewRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

// named-checkzone runs in the preview: a change it refuses is refused before
// the confirm page, as a form error; a refused apply is logged.
func TestCheckzoneInPreviewAndRefusalLogged(t *testing.T) {
	s, _, lines, _ := newSvc(t, `editable_zones = ["example"]`)
	zp := staticZone(t, s, errors.New(`MX 'mx.example' has no address records`))
	before, _ := os.ReadFile(zp)
	_, err := s.EditRecord(who, "example", ActionAdd, "example. 60 IN MX 10 mx.example.", false)
	if !IsInvalid(err) || !strings.Contains(err.Error(), "checkzone") || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("preview: %v", err)
	}
	*lines = nil
	if _, err := s.EditRecord(who, "example", ActionAdd, "example. 60 IN MX 10 mx.example.", true); !IsInvalid(err) {
		t.Fatalf("apply: %v", err)
	}
	if after, _ := os.ReadFile(zp); string(after) != string(before) {
		t.Fatal("a refused change wrote the zone")
	}
	if l := strings.Join(*lines, "\n"); !strings.Contains(l, "record-add-refused zone=example") || !strings.Contains(l, "checkzone") {
		t.Fatalf("refusal not logged: %v", *lines)
	}
}

// The history says when the zone has moved past its newest snapshot (just
// edited or restored), until the poller catches up.
func TestHistoryPending(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	id, _ := s.store.SnapshotPut("example", 7, "example. 60 IN NS ns.example.\n", 50)
	_ = id
	s.LiveSerial = func(*config.Config, string) (uint32, bool) { return 8, true }
	h, err := s.History(who, "example")
	if err != nil || !h.Pending || h.LiveSerial != 8 {
		t.Fatalf("moved on: %+v %v", h, err)
	}
	s.LiveSerial = func(*config.Config, string) (uint32, bool) { return 7, true }
	if h, _ := s.History(who, "example"); h.Pending {
		t.Fatal("same serial is not pending")
	}
	s.LiveSerial = func(*config.Config, string) (uint32, bool) { return 0, false }
	if h, _ := s.History(who, "example"); h.Pending {
		t.Fatal("an unreadable serial is not pending")
	}
	s.LiveSerial = func(*config.Config, string) (uint32, bool) { return 9, true }
	if h, _ := s.History(who, "other.example"); h.Pending {
		t.Fatal("a zone with no snapshot yet has nothing to be newer than")
	}
}

func TestSPFImport(t *testing.T) {
	f, err := SPFImport(`"v=spf1 mx a ip4:192.0.2.0/24 ip4:198.51.100.7 include:_spf.google.com " "include:spf.protection.outlook.com a:relay.example.com exists:%{i}.spf.example.net ~all"`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"mx": "on", "a": "on", "ip4": "192.0.2.0/24 198.51.100.7",
		"include": "_spf.google.com spf.protection.outlook.com", "other": "a:relay.example.com exists:%{i}.spf.example.net", "all": "~all"}
	for k, v := range want {
		if f[k] != v {
			t.Errorf("%s = %q, want %q", k, f[k], v)
		}
	}
	// and back: the helper writes the same policy
	got, err := BuildRecord("example.com", RecordForm{Type: "SPF", Name: "@", TTL: 300, F: f})
	if err != nil || !strings.Contains(got, `"v=spf1 mx a ip4:192.0.2.0/24 ip4:198.51.100.7 include:_spf.google.com include:spf.protection.outlook.com a:relay.example.com exists:%{i}.spf.example.net ~all"`) {
		t.Fatalf("rebuilt: %q %v", got, err)
	}
	// order-sensitive records (qualified mechanisms) keep their terms in order
	rebuild := func(in string) string {
		f, err := SPFImport(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		got, err := BuildRecord("example.com", RecordForm{Type: "SPF", Name: "@", TTL: 300, F: f})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		return got
	}
	for in, want := range map[string]string{
		"v=spf1 -ip4:192.0.2.5 ip4:192.0.2.0/24 ~all": `"v=spf1 -ip4:192.0.2.5 ip4:192.0.2.0/24 ~all"`,
		"v=spf1 redirect=_spf.example.net":            `"v=spf1 redirect=_spf.example.net"`, // no all added
		"v=spf1 mx ?include:x.example.net -all":       `"v=spf1 mx ?include:x.example.net -all"`,
	} {
		if got := rebuild(in); !strings.HasSuffix(got, want) {
			t.Errorf("%q → %s, want %s", in, got, want)
		}
	}
	if _, err := BuildRecord("example.com", form("SPF", "@", "other", "redirect=_spf.example.net", "all", "~all")); !IsInvalid(err) {
		t.Fatalf("redirect with an all: %v", err)
	}
	for _, bad := range []string{"", "hello", "v=spf1 +all", "v=spf1 mx all", "v=spf1 mx v=spf1 -all"} {
		if _, err := SPFImport(bad); !IsInvalid(err) {
			t.Errorf("%q: want refused, got %v", bad, err)
		}
	}
	// "other" keeps only SPF terms
	for _, bad := range []string{`a:"x"`, `back\slash`, "-all", "v=spf1"} {
		if _, err := BuildRecord("example.com", form("SPF", "@", "mx", "on", "other", bad, "all", "-all")); !IsInvalid(err) {
			t.Errorf("other %q: want refused, got %v", bad, err)
		}
	}
}

func TestRefusedOrFailed(t *testing.T) {
	if refusedOrFailed(invalid("checkzone: no")) != "refused" || refusedOrFailed(errors.New("dial unix: no such file")) != "failed" {
		t.Fatal("refused vs failed")
	}
}
