package admin

import (
	"context"
	"errors"
	"github.com/chrismfz/goddns/internal/insights"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

// formRig: an admin signed in, an enabled static zone "example" edited in
// place (direct), and the live records CheckRecord sees.
func formRig(t *testing.T, live ...string) (*Handler, *http.Cookie, string, string) {
	t.Helper()
	c := mkConfig(t, "")
	c.EditableZones = []string{"example"}
	h, _ := newHandler(t, c)
	dir := t.TempDir()
	zonePath := filepath.Join(dir, "example.db")
	os.WriteFile(zonePath, []byte("$ORIGIN example.\n$TTL 60\n@ IN SOA ns.example. host.example. 1 3 4 5 6\n@ IN NS ns.example.\nwww IN A 1.1.1.1\n"), 0o640)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zonePath}}}
	h.svc.FileEd = func(*config.Config) *filezone.Editor {
		return &filezone.Editor{
			Editable: []string{"example"}, LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			HostPanel: func() string { return "" },
			Inv:       func() (*named.Inventory, error) { return inv, nil },
			CheckZone: func(string, []byte) error { return nil },
			Reload:    func(string) error { return nil },
			Verify:    func(string, uint32) error { return nil },
		}
	}
	var rrs []dns.RR
	for _, l := range live {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatal(err)
		}
		rrs = append(rrs, rr)
	}
	h.svc.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { return rrs, nil }
	cookie := login(t, h)
	return h, cookie, h.csrfFor("admin"), zonePath
}

func enc(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = url.QueryEscape(v)
	}
	return out
}

func TestRecordFormAddMX(t *testing.T) {
	h, cookie, csrf, zp := formRig(t)
	page := do(h, "GET", "/zone/record/form?zone=example&type=MX", "127.0.0.1:1", nil, cookie)
	if page.Code != 200 || !strings.Contains(page.Body.String(), `name="f_priority"`) || !strings.Contains(page.Body.String(), `name="f_target"`) {
		t.Fatalf("MX form: %d", page.Code)
	}
	rr := do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "MX",
		"name": "@", "ttl": "300", "f_priority": "10", "f_target": "mail"}), cookie)
	body := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(body, "example. 300 IN MX 10 mail.example.") {
		t.Fatalf("confirm page: %d\n%s", rr.Code, body)
	}
	if b, _ := os.ReadFile(zp); strings.Contains(string(b), "MX") {
		t.Fatal("the form wrote before the confirm")
	}
	rr = do(h, "POST", "/zone/record", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "action": "add",
		"rr": "example. 300 IN MX 10 mail.example.", "confirm": "1"}), cookie)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("apply: %d %s", rr.Code, rr.Body.String())
	}
	if b, _ := os.ReadFile(zp); !strings.Contains(string(b), "mail.example.") {
		t.Fatalf("zone:\n%s", b)
	}
}

// Edit: the form starts from the record, and the change is one replace.
func TestRecordFormEdit(t *testing.T) {
	h, cookie, csrf, zp := formRig(t, "www.example. 60 IN A 1.1.1.1")
	old := "www.example. 60 IN A 1.1.1.1"
	page := do(h, "GET", "/zone/record/form?zone=example&rr="+url.QueryEscape(old), "127.0.0.1:1", nil, cookie).Body.String()
	if !strings.Contains(page, `value="1.1.1.1"`) || !strings.Contains(page, `name="old" value="www.example. 60 IN A 1.1.1.1"`) || !strings.Contains(page, `value="www"`) {
		t.Fatalf("edit form not prefilled:\n%s", page)
	}
	rr := do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "A",
		"name": "www", "ttl": "60", "f_address": "2.2.2.2", "old": old}), cookie)
	body := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(body, "− www.example.") || !strings.Contains(body, "+ www.example.") || !strings.Contains(body, `name="action" value="replace"`) {
		t.Fatalf("edit confirm: %d\n%s", rr.Code, body)
	}
	rr = do(h, "POST", "/zone/record", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "action": "replace",
		"old": old, "rr": "www.example. 60 IN A 2.2.2.2", "confirm": "1"}), cookie)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("apply edit: %d %s", rr.Code, rr.Body.String())
	}
	b, _ := os.ReadFile(zp)
	if strings.Contains(string(b), "1.1.1.1") || !strings.Contains(string(b), "2.2.2.2") {
		t.Fatalf("zone after edit:\n%s", b)
	}
}

// A bad value comes back to the form with the error and the values kept;
// a CNAME conflict is refused; an SPF warning is shown on the confirm page.
func TestRecordFormChecks(t *testing.T) {
	h, cookie, csrf, _ := formRig(t, "www.example. 60 IN A 1.1.1.1", `example. 60 IN TXT "v=spf1 mx -all"`)
	rr := do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "A",
		"name": "x", "ttl": "60", "f_address": "300.1.1.1"}), cookie)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "not an IP address") || !strings.Contains(rr.Body.String(), `value="300.1.1.1"`) {
		t.Fatalf("bad address: %d\n%s", rr.Code, rr.Body.String())
	}
	rr = do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "CNAME",
		"name": "www", "ttl": "60", "f_target": "other.net."}), cookie)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "can&#39;t share its name") {
		t.Fatalf("CNAME conflict: %d\n%s", rr.Code, rr.Body.String())
	}
	rr = do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "SPF",
		"name": "@", "ttl": "60", "f_a": "on", "f_all": "-all"}), cookie)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "already has an SPF record") {
		t.Fatalf("SPF warning: %d\n%s", rr.Code, rr.Body.String())
	}
	// And the raw-line path gets the same CNAME refusal.
	rr = do(h, "POST", "/zone/record", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "action": "add",
		"rr": "www.example. 60 IN CNAME other.net."}), cookie)
	if b := rr.Body.String(); !strings.Contains(b, "can&#39;t share its name") || strings.Contains(b, `name="confirm"`) {
		t.Fatalf("raw CNAME conflict not refused: %d\n%s", rr.Code, b)
	}
	if do(h, "GET", "/zone/record/form?zone=example&type=LOC", "127.0.0.1:1", nil, cookie).Code != http.StatusBadRequest {
		t.Fatal("unknown type must be refused")
	}
}

// The zone page (normally fed by AXFR) renders the add menu, the helpers,
// the raw-line fallback, an edit link on form-editable rows, records grouped
// by name, the filters, and the mail panel.
func TestZonePageRecordControls(t *testing.T) {
	rr := httptest.NewRecorder()
	render(rr, zoneViewTmpl, map[string]any{
		"Version": "t", "User": "admin", "Name": "example", "InConf": true, "Editable": true, "FileEdit": true, "CSRF": "c",
		"RecordTypes": []string{"A", "MX"}, "Helpers": []string{"SPF"},
		"Groups": []recGroup{
			{Name: "www.example.", Records: []rrRow{{Name: "www.example.", Rel: "www", TTL: 60, TTLText: "1 min", Type: "A", Data: "1.1.1.1", Full: "www.example. 60 IN A 1.1.1.1", Form: true}}},
			{Name: "example.", Records: []rrRow{{Name: "example.", Rel: "@", TTL: 60, TTLText: "1 min", Type: "LOC", Data: "x", Full: "example. 60 IN LOC x"},
				{Name: "example.", Rel: "@", TTL: 60, TTLText: "1 min", Type: "TXT", Data: `"v=spf1 mx -all"`, Full: `example. 60 IN TXT "v=spf1 mx -all"`, Form: true, Note: "SPF · 1/10 lookups"}}},
		},
		"Shown": 3, "Hidden": 4, "AllHref": "/zone?all=1&name=example",
		"Chips": []map[string]any{{"Label": "All", "On": true, "Href": "/zone?name=example"}, {"Label": "Mail", "On": false, "Href": "/zone?name=example&t=mail"}},
		"Mail":  &service.MailSetup{SPF: true, SPFCount: 1, SPFLookups: 1},
	})
	b := rr.Body.String()
	for _, want := range []string{
		`/zone/record/form?zone=example&amp;type=A`, `/zone/record/form?zone=example&amp;type=MX`,
		`/zone/record/form?zone=example&amp;type=SPF`, `Advanced: add a zone-file line`,
		`/zone/record/form?zone=example&amp;rr=www.example.%2060%20IN%20A%201.1.1.1`,
		`<tr class="grp"><td colspan="5" class="mono">www.example.</td></tr>`, `SPF · 1/10 lookups`, `title="60 seconds">1 min`,
		`class="on" aria-current="true">All`, `show them`, `Mail setup`, `▲ missing`, `Set up DKIM`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("zone page lacks %s", want)
		}
	}
	if strings.Count(b, ">Edit</a>") != 2 {
		t.Errorf("an edit link only on form-editable rows (want 2, got %d)", strings.Count(b, ">Edit</a>"))
	}
	if strings.Contains(b, "read-only") {
		t.Error("an editable zone must not say read-only")
	}
}

func TestRelativeName(t *testing.T) {
	for in, want := range map[string]string{"example.com.": "@", "www.example.com.": "www", "a.b.EXAMPLE.com.": "a.b", "other.net.": "other.net."} {
		if got := relativeName(in, "example.com"); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// The form page itself is only for a zone the user may edit, and a bad TTL
// or a dotted target without its final dot is caught before the confirm.
func TestRecordFormGrantTTLAndTarget(t *testing.T) {
	h, cookie, csrf, _ := formRig(t)
	if err := h.svc.Accounts.Create("una", "unapass1234", accounts.RoleUser); err != nil {
		t.Fatal(err)
	}
	ucookie := signIn(t, h, "una", "unapass1234")
	if c := do(h, "GET", "/zone/record/form?zone=example&type=A", "127.0.0.1:1", nil, ucookie).Code; c != http.StatusForbidden {
		t.Fatalf("ungranted zone form: %d", c)
	}
	rr := do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "A",
		"name": "x", "ttl": "1h", "f_address": "192.0.2.1"}), cookie)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "the TTL is a number of seconds") {
		t.Fatalf("bad TTL: %d\n%s", rr.Code, rr.Body.String())
	}
	rr = do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "CNAME",
		"name": "blog", "ttl": "60", "f_target": "host.other.net"}), cookie)
	if b := rr.Body.String(); rr.Code != 200 || !strings.Contains(b, "has no final dot") || !strings.Contains(b, "host.other.net.example.") {
		t.Fatalf("dotted target warning: %d\n%s", rr.Code, b)
	}
}

// The PTR helper finds the reverse zone from the address and goes through
// the record form's checks and confirm page.
func TestPTRHelper(t *testing.T) {
	c := mkConfig(t, "")
	zone := "2.0.192.in-addr.arpa"
	c.EditableZones = []string{zone}
	h, _ := newHandler(t, c)
	dir := t.TempDir()
	zp := filepath.Join(dir, "rev.db")
	os.WriteFile(zp, []byte("$ORIGIN "+zone+".\n$TTL 60\n@ IN SOA ns.example. host.example. 1 3 4 5 6\n@ IN NS ns.example.\n"), 0o640)
	inv := &named.Inventory{Zones: []named.Zone{{Name: zone, Type: "master", Path: zp}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	h.svc.FileEd = func(*config.Config) *filezone.Editor {
		return &filezone.Editor{
			Editable: []string{zone}, LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			HostPanel: func() string { return "" },
			Inv:       func() (*named.Inventory, error) { return inv, nil },
			CheckZone: func(string, []byte) error { return nil },
			Reload:    func(string) error { return nil },
			Verify:    func(string, uint32) error { return nil },
		}
	}
	h.svc.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { return nil, nil }
	cookie := login(t, h)
	csrf := h.csrfFor("admin")

	if page := do(h, "GET", "/ptr", "127.0.0.1:1", nil, cookie); page.Code != 200 || !strings.Contains(page.Body.String(), `name="host"`) {
		t.Fatalf("ptr page: %d", page.Code)
	}
	rr := do(h, "POST", "/ptr", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "ip": "192.0.2.9", "host": "mail.example.com", "ttl": "3600"}), cookie)
	if b := rr.Body.String(); rr.Code != 200 || !strings.Contains(b, "9.2.0.192.in-addr.arpa. 3600 IN PTR mail.example.com.") || !strings.Contains(b, `name="zone" value="2.0.192.in-addr.arpa"`) {
		t.Fatalf("confirm: %d\n%s", rr.Code, b)
	}
	if b, _ := os.ReadFile(zp); strings.Contains(string(b), "PTR") {
		t.Fatal("the helper wrote before the confirm")
	}
	rr = do(h, "POST", "/ptr", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "ip": "198.51.100.1", "host": "mail.example.com"}), cookie)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "no reverse zone served here") || !strings.Contains(rr.Body.String(), `value="198.51.100.1"`) {
		t.Fatalf("no zone: %d\n%s", rr.Code, rr.Body.String())
	}
}

// An enabled static zone's history page offers restore (it was dynamic-only).
func TestHistoryRestoreOnStaticZone(t *testing.T) {
	c := mkConfig(t, "")
	c.EditableZones = []string{"example"}
	h, st := newHandler(t, c)
	dir := t.TempDir()
	zp := filepath.Join(dir, "example.db")
	os.WriteFile(zp, []byte("$ORIGIN example.\n$TTL 60\n@ IN SOA ns.example. host.example. 1 3 4 5 6\n@ IN NS ns.example.\n"), 0o640)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zp}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil } // never the live named.conf
	h.svc.FileEd = func(*config.Config) *filezone.Editor {
		return &filezone.Editor{Editable: []string{"example"}, LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			HostPanel: func() string { return "" }, Inv: func() (*named.Inventory, error) { return inv, nil }}
	}
	if _, err := st.SnapshotPut("example", 1, "example. 60 IN NS ns.example.\n", 50); err != nil {
		t.Fatal(err)
	}
	page := do(h, "GET", "/zone?name=example&history=1", "127.0.0.1:1", nil, login(t, h))
	if b := page.Body.String(); page.Code != 200 || !strings.Contains(b, `action="/zone/restore"`) {
		t.Fatalf("history page: %d\n%s", page.Code, b)
	}
}

// Pasting a provider's SPF fills the helper's fields (nothing written yet);
// the checkboxes have labels tied to them.
func TestSPFImportForm(t *testing.T) {
	h, cookie, csrf, zp := formRig(t)
	rr := do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "SPF",
		"name": "@", "ttl": "300", "f_import": `"v=spf1 mx include:_spf.example.net ~all"`}), cookie)
	b := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(b, "Filled from the pasted record") || !strings.Contains(b, `value="_spf.example.net"`) ||
		!strings.Contains(b, `id="rf-mx" name="f_mx" value="on" checked`) || !strings.Contains(b, `<label for="rf-mx">`) {
		t.Fatalf("import: %d\n%s", rr.Code, b)
	}
	if z, _ := os.ReadFile(zp); strings.Contains(string(z), "spf1") {
		t.Fatal("the import wrote the zone")
	}
	rr = do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "SPF",
		"name": "@", "f_import": "v=spf1 +all"}), cookie)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "lets anyone send") {
		t.Fatalf("+all: %d", rr.Code)
	}
}

// Greek text reads as Greek on the confirm page, not as \DDD escapes.
func TestConfirmShowsUTF8(t *testing.T) {
	h, cookie, csrf, _ := formRig(t)
	rr := do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "TXT",
		"name": "note", "ttl": "60", "f_text": "καλημέρα"}), cookie)
	if b := rr.Body.String(); rr.Code != 200 || !strings.Contains(b, "καλημέρα") || strings.Contains(b, `\206`) {
		t.Fatalf("confirm: %d\n%s", rr.Code, b)
	}
}

// The one stylesheet: served before sign-in (the login page uses it), as
// CSS, and every page links it under a CSP that allows it.
func TestStylesheet(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	rr := do(h, "GET", "/static/goddns.css", "127.0.0.1:1", nil, nil)
	if rr.Code != 200 || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/css") ||
		rr.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(rr.Body.String(), "--accent") {
		t.Fatalf("css: %d %v", rr.Code, rr.Header())
	}
	req := httptest.NewRequest("GET", "/static/goddns.css", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("If-None-Match", rr.Header().Get("ETag"))
	again := httptest.NewRecorder()
	h.ServeHTTP(again, req)
	if rr.Header().Get("ETag") == "" || again.Code != http.StatusNotModified || again.Body.Len() != 0 {
		t.Fatalf("revalidation: etag %q → %d", rr.Header().Get("ETag"), again.Code)
	}
	page := do(h, "GET", "/login", "127.0.0.1:1", nil, nil)
	if !strings.Contains(page.Body.String(), `<link rel="stylesheet" href="/static/goddns.css">`) ||
		!strings.Contains(page.Header().Get("Content-Security-Policy"), "style-src 'self' 'unsafe-inline'") {
		t.Fatalf("login page: %s", page.Header().Get("Content-Security-Policy"))
	}
	home := do(h, "GET", "/", "127.0.0.1:1", nil, login(t, h))
	if b := home.Body.String(); !strings.Contains(b, `class="logo"`) || !strings.Contains(b, `aria-current="page"`) {
		t.Fatalf("header: %s", b[:min(len(b), 800)])
	}
}

func TestListZone(t *testing.T) {
	var recs []dns.RR
	for _, l := range []string{
		"example.com. 60 IN SOA ns1.example.net. h.example.com. 1 2 3 4 5",
		"example.com. 60 IN NS ns1.example.net.",
		"example.com. 60 IN NS ns2.example.net.",
		"example.com. 60 IN MX 10 mail.example.com.",
		`example.com. 60 IN TXT "v=spf1 mx -all"`,
		`example.com. 60 IN TXT "καλημέρα"`,
		"mail.example.com. 300 IN A 192.0.2.25",
		"www.example.com. 3600 IN CNAME example.com.",
	} {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rr)
	}
	l := listZone("example.com", recs, "", "", false)
	if l.Hidden != 3 || l.Shown != 5 || len(l.Groups) != 3 || len(l.ApexNS) != 2 || l.ApexNS[0] != "ns1.example.net" {
		t.Fatalf("all: hidden %d shown %d groups %d ns %v", l.Hidden, l.Shown, len(l.Groups), l.ApexNS)
	}
	if g := l.Groups[0]; g.Name != "example.com." || len(g.Records) != 3 || g.Records[0].Rel != "@" || g.Records[1].Note != "SPF · 1/10 lookups" {
		t.Fatalf("apex group: %+v", g)
	}
	if r := l.Groups[1].Records[0]; r.Rel != "mail" || r.TTLText != "5 min" {
		t.Fatalf("mail row: %+v", r)
	}
	if m := listZone("example.com", recs, "", "mail", false); m.Shown != 2 { // the MX and the SPF
		t.Fatalf("t=mail: %d", m.Shown)
	}
	if g := listZone("example.com", recs, "Καλημέρα", "", false); g.Shown != 1 { // Greek, any case
		t.Fatalf("Greek search: %d", g.Shown)
	}
	if a := listZone("example.com", recs, "", "", true); a.Hidden != 0 || a.Shown != 8 {
		t.Fatalf("all=1: %+v", a)
	}
	if n := listZone("example.com", recs, "nothing-like-this", "", false); n.Shown != 0 || len(n.Groups) != 0 {
		t.Fatalf("no match: %+v", n)
	}
}

// The record page: type tabs and a waiting preview before Review; after
// Review the same page shows the change, the checks and Apply.
func TestRecordPagePreview(t *testing.T) {
	h, cookie, csrf, zp := formRig(t)
	page := do(h, "GET", "/zone/record/form?zone=example&type=SPF", "127.0.0.1:1", nil, cookie).Body.String()
	for _, want := range []string{`aria-current="page">SPF</a>`, `href="/zone/record/form?type=A&amp;zone=example"`,
		"press <b>Review</b>", `name="f_all" value="~all" checked`, `<legend>Everything else</legend>`} {
		if !strings.Contains(page, want) {
			t.Errorf("before review: lacks %s", want)
		}
	}
	rr := do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "SPF",
		"name": "@", "ttl": "300", "f_mx": "on", "f_include": "_spf.example.net", "f_all": "-all"}), cookie)
	b := rr.Body.String()
	for _, want := range []string{
		"+ example.\t300\tIN\tTXT\t&#34;v=spf1 mx include:_spf.example.net -all&#34;", // the diff
		"passes the server's check (named-checkzone)", "DNS lookups: 2 of 10", `style="width:20%"`,
		`name="confirm" value="1"`, `name="action" value="add"`, "Apply change", "Review again",
		`name="f_all" value="-all" checked`, `value="_spf.example.net"`, // the form keeps its values
	} {
		if !strings.Contains(b, want) {
			t.Errorf("after review: lacks %s", want)
		}
	}
	if z, _ := os.ReadFile(zp); strings.Contains(string(z), "spf1") {
		t.Fatal("review wrote the zone")
	}
}

// A redirect-only SPF imports with no "all" chosen, and reviews as one.
func TestRecordPageSPFRedirect(t *testing.T) {
	h, cookie, csrf, _ := formRig(t)
	rr := do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "SPF",
		"name": "@", "ttl": "300", "f_import": "v=spf1 redirect=_spf.example.net"}), cookie)
	if b := rr.Body.String(); !strings.Contains(b, `name="f_all" value="" checked`) || strings.Contains(b, `value="~all" checked`) {
		t.Fatalf("import: %d", rr.Code)
	}
	rr = do(h, "POST", "/zone/record/form", "127.0.0.1:1", enc(map[string]string{"csrf": csrf, "zone": "example", "type": "SPF",
		"name": "@", "ttl": "300", "f_other": "redirect=_spf.example.net", "f_all": ""}), cookie)
	if b := rr.Body.String(); rr.Code != 200 || !strings.Contains(b, "&#34;v=spf1 redirect=_spf.example.net&#34;") {
		t.Fatalf("review: %d\n%s", rr.Code, b)
	}
}

func TestAgoText(t *testing.T) {
	now := time.Now()
	for d, want := range map[time.Duration]string{10 * time.Second: "just now", 12 * time.Minute: "12 min ago", 3 * time.Hour: "3 h ago", 72 * time.Hour: "3 days ago"} {
		if got := agoText(now.Add(-d)); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
	if agoText(time.Time{}) != "" {
		t.Error("zero time is never")
	}
}

// A customer's overview: zone cards from snapshots, their DynDNS names, the
// recent changes, and what needs a look.
func TestOverviewPage(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x/a"}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	st.SnapshotPut("example.com", 1, "example.com. 60 IN SOA ns. h. 1 1 2 3 4\n", 50)
	st.SnapshotPut("example.com", 2, "example.com. 60 IN SOA ns. h. 2 1 2 3 4\nwww.example.com. 60 IN A 192.0.2.7\nexample.com. 60 IN MX 10 mx.example.com.\n", 50)
	admin := service.Actor{User: "admin", Role: service.RoleAdmin}
	if err := h.svc.UserAdd(admin, "ann", "annpass1234", service.RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Grant(admin, "ann", "example.com"); err != nil {
		t.Fatal(err)
	}
	page := do(h, "GET", "/", "127.0.0.1:1", nil, loginAs(t, h, "ann", "annpass1234")).Body.String()
	for _, want := range []string{`<h1>Overview</h1>`, `href="/zone?name=example.com"`, "2 records", "serial 2", "changed just now",
		"+ www.example.com.", `href="/ddns#ddns-add"`, "No DynDNS names yet.", `href="/zone/record/form?type=A&amp;zone=example.com"`,
		"Needs a look", "example.com receives mail but has no SPF"} {
		if !strings.Contains(page, want) {
			t.Errorf("overview lacks %s", want)
		}
	}
}

func TestRecordViewsQuiet(t *testing.T) {
	rv := recordViews([]store.Record{
		{FQDN: "home.example.com", LastSeen: time.Now().Add(-time.Hour)},
		{FQDN: "cam.example.com", LastSeen: time.Now().Add(-9 * 24 * time.Hour)},
		{FQDN: "new.example.com"},
		{FQDN: "stored.example.com", LastSeen: time.Unix(0, 0)}, // how the store reads "never"
	})
	if rv[0].Quiet || !rv[1].Quiet || rv[2].Quiet || rv[2].SeenAgo != "" || rv[1].SeenAgo != "9 days ago" || rv[3].Quiet || rv[3].SeenAgo != "" {
		t.Fatalf("%+v", rv)
	}
}

// The admin overview: figures, charts, health, needs a look; it still renders
// when the zone list can't be read.
func TestAdminOverview(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x/a"}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	h.svc.LiveSerial = func(*config.Config, string) (uint32, bool) { return 2, true }
	r, _, _ := st.Add("home.example.com", "example.com", 60)
	st.MarkUpdated(r.ID, "192.0.2.1", store.Client{})
	st.SnapshotPut("example.com", 1, "example.com. 60 IN SOA ns. h. 1 1 2 3 4\n", 50)
	st.SnapshotPut("example.com", 2, "example.com. 60 IN SOA ns. h. 2 1 2 3 4\nexample.com. 60 IN MX 10 mx.example.com.\n", 50)
	cookie := login(t, h)
	b := do(h, "GET", "/", "127.0.0.1:1", nil, cookie).Body.String()
	for _, want := range []string{"<h1>Overview</h1>", `<span class="t-v">1</span><span class="t-s">1 static · 0 dynamic</span>`,
		`<svg class="chart"`, "address changes per day, last 14 days: 1 in total", "zone changes per day, last 14 days: 1 in total",
		"named answers", "SOA of all 1 zones", "Backup", "example.com has no DMARC record", "mx.example.com.",
		"thing", "mydns test"} {
		if !strings.Contains(b, want) {
			t.Errorf("overview lacks %s", want)
		}
	}
	if strings.Contains(b, "zone-card") || strings.Contains(b, `id="ddns-add"`) {
		t.Error("the admin overview no longer lists zone cards or the DynDNS form")
	}

	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return nil, errors.New("named.conf:3: unknown option") }
	rr := do(h, "GET", "/", "127.0.0.1:1", nil, cookie)
	if b := rr.Body.String(); rr.Code != 200 || !strings.Contains(b, "couldn&#39;t be read") || !strings.Contains(b, "</html>") {
		t.Fatalf("%d\n%s", rr.Code, b)
	}
}

func TestBarChart(t *testing.T) {
	d := service.DaySeries{Days: []string{"2026-12-06", "2026-12-07"}, Count: []int64{0, 3}, Total: 3, Max: 3}
	svg := string(barChart(d, "changes"))
	if strings.Count(svg, `class="bar"`) != 1 || !strings.Contains(svg, "<title>7 Dec: 3 changes</title>") ||
		!strings.Contains(svg, "<title>6 Dec: 0 changes</title>") || !strings.Contains(svg, ">7 Dec</text>") {
		t.Fatal(svg)
	}
	if barChart(service.DaySeries{}, "x") != "" {
		t.Fatal("empty series")
	}
}

// The Insights page: the form, then a report; any signed-in login may use it.
func TestInsightsPage(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	h.svc.Checker = func() *insights.Checker {
		return &insights.Checker{Resolver: "x:53", Roots: []string{"r:53"},
			Exchange: func(context.Context, *dns.Msg, string, bool) (*dns.Msg, error) { return nil, errors.New("offline") }}
	}
	cookie := login(t, h)
	if b := do(h, "GET", "/insights", "127.0.0.1:1", nil, cookie).Body.String(); !strings.Contains(b, "<h1>Insights</h1>") || !strings.Contains(b, `name="d"`) || strings.Contains(b, "Errors</span>") {
		t.Fatalf("empty page:\n%s", b)
	}
	b := do(h, "GET", "/insights?d=example.com", "127.0.0.1:1", nil, cookie).Body.String()
	for _, want := range []string{"checked just now", "/insights?d=example.com", "Parent &amp; nameservers", "Delegation", "none of the . servers answered", "elsewhere"} {
		if !strings.Contains(b, want) {
			t.Errorf("report lacks %s", want)
		}
	}
	if b := do(h, "GET", "/insights?d=a+b", "127.0.0.1:1", nil, cookie).Body.String(); !strings.Contains(b, "is not a domain name") {
		t.Error("bad name")
	}
}

// Without signing in: the login page, unless [insights] public is on.
func TestPublicInsightsPage(t *testing.T) {
	c := mkConfig(t, "")
	h, _ := newHandler(t, c)
	h.svc.Checker = func() *insights.Checker {
		return &insights.Checker{Resolver: "x:53", Roots: []string{"r:53"},
			Exchange: func(context.Context, *dns.Msg, string, bool) (*dns.Msg, error) { return nil, errors.New("offline") }}
	}
	if rr := do(h, "GET", "/insights?d=example.com", "127.0.0.1:1", nil, nil); rr.Code != http.StatusSeeOther {
		t.Fatalf("public off: %d", rr.Code)
	}
	c.Insights.Public, c.Insights.PerHour, c.Insights.TotalPerHour = true, 1, 10
	rr := do(h, "GET", "/insights?d=example.com", "127.0.0.1:1", nil, nil)
	b := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(b, `href="/login">Sign in</a>`) || !strings.Contains(b, "Delegation") ||
		strings.Contains(b, "Check again") || strings.Contains(b, "Served by") || strings.Contains(b, "/zones") {
		t.Fatalf("public page: %d\n%s", rr.Code, b)
	}
	if rr := do(h, "GET", "/insights?d=example.org", "127.0.0.1:1", nil, nil); rr.Code != http.StatusTooManyRequests || !strings.Contains(rr.Body.String(), "an hour from one address") {
		t.Fatalf("quota: %d", rr.Code)
	}
	// other pages still need a login
	if rr := do(h, "GET", "/zones", "127.0.0.1:1", nil, nil); rr.Code != http.StatusSeeOther {
		t.Fatalf("zones: %d", rr.Code)
	}
	// an admin sees that it's public
	if b := do(h, "GET", "/insights", "127.0.0.1:1", nil, login(t, h)).Body.String(); !strings.Contains(b, "public · 1 an hour per address") {
		t.Fatal("admin badge")
	}
}

// A customer's "needs a look" shows the automatic Insights result of their zone.
func TestOverviewInsightsProblems(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x/a"}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	st.SnapshotPut("example.com", 1, "example.com. 60 IN SOA ns. h. 1 1 2 3 4\nexample.com. 60 IN MX 10 mx.example.com.\n", 50)
	st.ZoneInsightPut(store.ZoneInsight{Zone: "example.com", CheckedAt: time.Now(), Errors: 1,
		Problems: `[{"group":"Parent & nameservers","state":"err","title":"NS at the zone vs the parent","detail":"the parent lists ns3.example.net","fix":"add example.com. NS ns3.example.net."}]`})
	admin := service.Actor{User: "admin", Role: service.RoleAdmin}
	h.svc.UserAdd(admin, "ann", "annpass1234", service.RoleUser)
	h.svc.Grant(admin, "ann", "example.com")
	page := do(h, "GET", "/", "127.0.0.1:1", nil, loginAs(t, h, "ann", "annpass1234")).Body.String()
	for _, want := range []string{"example.com: NS at the zone vs the parent", "fix: add example.com. NS ns3.example.net.", `href="/insights?d=example.com"`} {
		if !strings.Contains(page, want) {
			t.Errorf("overview lacks %s", want)
		}
	}
	if strings.Contains(page, "receives mail but has no SPF") {
		t.Error("the snapshot's mail checks should give way to the Insights result")
	}
}

// The Insights page of a zone one may open: "Ignore for this zone" on each
// error/warning; after it, "ignored here" and "Stop ignoring". Not on the
// public page, nor for a zone one may not open.
func TestInsightsIgnoreButtons(t *testing.T) {
	c := mkConfig(t, "")
	h, _ := newHandler(t, c)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x/a"}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	h.svc.Checker = func() *insights.Checker { // root answers nothing: one error, "Delegation"
		return &insights.Checker{Resolver: "x:53", Roots: []string{"r:53"},
			Exchange: func(context.Context, *dns.Msg, string, bool) (*dns.Msg, error) { return nil, errors.New("offline") }}
	}
	cookie := login(t, h)
	csrf := h.csrfFor("admin")
	b := do(h, "GET", "/insights?d=example.com", "127.0.0.1:1", nil, cookie).Body.String()
	if !strings.Contains(b, `action="/insights/ignore"`) || !strings.Contains(b, `name="title" value="err|Delegation"`) || !strings.Contains(b, ">Ignore for this zone</button>") {
		t.Fatalf("no ignore button:\n%s", b)
	}
	if rr := do(h, "POST", "/insights/ignore", "127.0.0.1:1", map[string]string{"zone": "example.com", "title": "err|Delegation"}, cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("no csrf: %d", rr.Code)
	}
	rr := do(h, "POST", "/insights/ignore", "127.0.0.1:1", map[string]string{"csrf": csrf, "zone": "example.com", "title": "err|Delegation"}, cookie)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/insights?d=example.com" {
		t.Fatalf("ignore: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	b = do(h, "GET", "/insights?d=example.com", "127.0.0.1:1", nil, cookie).Body.String()
	if !strings.Contains(b, "ignored here") || !strings.Contains(b, ">Stop ignoring</button>") {
		t.Fatal("ignored state not shown")
	}
	// a domain not served here: no buttons
	if b := do(h, "GET", "/insights?d=example.org", "127.0.0.1:1", nil, cookie).Body.String(); strings.Contains(b, "/insights/ignore") {
		t.Fatal("buttons for a zone not served here")
	}
	// the public page never has them
	c.Insights.Public = true
	if b := do(h, "GET", "/insights?d=example.com", "127.0.0.1:1", nil, nil).Body.String(); strings.Contains(b, "/insights/ignore") || strings.Contains(b, "ignored here") {
		t.Fatal("buttons on the public page")
	}
}

// The UI calls the product mydns. The package still has the old name, so
// "goddns" may appear only as a real path, command, unit or system user.
func TestPagesSayMydns(t *testing.T) {
	real := regexp.MustCompile(`goddns\.(conf|css|db)|goddns-(zoned|backup)|` +
		`goddns (zones?|record|passwd|user)\b|<code>goddns</code> user|named goddns\b|restart goddns\b|/(etc|var/lib|run|var/log)/[a-z/]*goddns`)
	h, _ := newHandler(t, mkConfig(t, ""))
	check := func(path string, c *http.Cookie) {
		t.Helper()
		rr := do(h, "GET", path, "127.0.0.1:1", nil, c)
		if rr.Code != 200 {
			t.Fatalf("%s: %d", path, rr.Code)
		}
		b := real.ReplaceAllString(rr.Body.String(), "")
		if !strings.Contains(b, "<title>mydns</title>") {
			t.Errorf("%s: no mydns title", path)
		}
		if i := strings.Index(b, "goddns"); i >= 0 {
			t.Errorf("%s still says goddns: …%s…", path, b[max(0, i-60):min(len(b), i+60)])
		}
		if c != nil && !strings.Contains(b, `>mydns</a>`) {
			t.Errorf("%s: no mydns logo", path)
		}
	}
	check("/login", nil)
	c := login(t, h)
	for _, p := range []string{"/", "/ddns", "/zones", "/proxy", "/users", "/activity", "/traffic", "/insights", "/account"} {
		check(p, c)
	}
}
