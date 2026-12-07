package admin

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
)

// importRig: an enabled static zone "example" that BIND "serves" from its file.
func importRig(t *testing.T) (*Handler, string) {
	t.Helper()
	c := mkConfig(t, "")
	h, _ := newHandler(t, c)
	dir := t.TempDir()
	zp := filepath.Join(dir, "example.db")
	os.WriteFile(zp, []byte("$ORIGIN example.\n$TTL 60\n@ IN SOA ns.example. host.example. 1 3 4 5 6\n@ IN NS ns.example.\nwww IN A 1.1.1.1\n"), 0o640)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zp}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	h.svc.FileEd = func(*config.Config) *filezone.Editor {
		return &filezone.Editor{Editable: []string{"example"}, LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			HostPanel: func() string { return "" }, Inv: func() (*named.Inventory, error) { return inv, nil },
			CheckZone: func(string, []byte) error { return nil }, Reload: func(string) error { return nil },
			Verify: func(string, uint32) error { return nil }}
	}
	h.svc.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) {
		b, err := os.ReadFile(zp)
		if err != nil {
			return nil, err
		}
		var out []dns.RR
		p := dns.NewZoneParser(strings.NewReader(string(b)), "example.", "")
		for rr, ok := p.Next(); ok; rr, ok = p.Next() {
			out = append(out, rr)
		}
		return out, p.Err()
	}
	return h, zp
}

func TestZoneImportUI(t *testing.T) {
	h, zp := importRig(t)
	admin := login(t, h)
	csrf := h.csrfFor("admin")
	file := "$TTL 300\nexample. IN A 192.0.2.202\ncpanel IN A 192.0.2.202\nwww IN A 1.1.1.1\nshop IN A 2.2.2.2\n"

	if page := do(h, "GET", "/zone/import?name=example", "127.0.0.1:1", nil, admin).Body.String(); !strings.Contains(page, `enctype="multipart/form-data"`) ||
		!strings.Contains(page, `value="replace"`) {
		t.Fatal("import form")
	}
	rr := do(h, "POST", "/zone/import", "127.0.0.1:1", map[string]string{"csrf": csrf, "name": "example", "mode": "add", "data": url.QueryEscape(file)}, admin)
	body := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(body, "cPanel only") || !strings.Contains(body, "old server") || !strings.Contains(body, "+ shop") ||
		!strings.Contains(body, `name="ticks" value="1"`) {
		t.Fatalf("check: %d %s", rr.Code, body)
	}
	if b, _ := os.ReadFile(zp); strings.Contains(string(b), "2.2.2.2") {
		t.Fatal("the check wrote")
	}
	// apply with only shop (record 4) ticked
	rr = do(h, "POST", "/zone/import", "127.0.0.1:1", map[string]string{"csrf": csrf, "name": "example", "mode": "add", "ticks": "1", "keep": "4", "confirm": "1", "data": url.QueryEscape(file)}, admin)
	if rr.Code != http.StatusSeeOther || !strings.Contains(rr.Header().Get("Location"), "imported=1") {
		t.Fatalf("apply: %d %s", rr.Code, rr.Body.String())
	}
	if b, _ := os.ReadFile(zp); !strings.Contains(string(b), "2.2.2.2") || strings.Contains(string(b), "192.0.2.202") {
		t.Fatalf("zone:\n%s", b)
	}
	// a broken file: the form again, with what's wrong
	rr = do(h, "POST", "/zone/import", "127.0.0.1:1", map[string]string{"csrf": csrf, "name": "example", "mode": "add", "data": url.QueryEscape("www.other.org. IN A 1.2.3.4\n")}, admin)
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), "not in example") {
		t.Fatalf("broken: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(h, "POST", "/zone/import", "127.0.0.1:1", map[string]string{"csrf": csrf, "name": "example", "mode": "add", "data": strings.Repeat("a", importBody)}, admin); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "too big") {
		t.Fatalf("too big: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(h, "POST", "/zone/import", "127.0.0.1:1", map[string]string{"csrf": "nope", "name": "example", "mode": "add", "data": "x"}, admin); rr.Code != http.StatusBadRequest {
		t.Fatalf("csrf: %d", rr.Code)
	}

	// an upload
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("csrf", csrf)
	mw.WriteField("name", "example")
	mw.WriteField("mode", "add")
	fw, _ := mw.CreateFormFile("file", "example.db")
	fw.Write([]byte("blog.example. IN A 3.3.3.3\n"))
	mw.Close()
	req := httptest.NewRequest("POST", "/zone/import", &buf)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(admin)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "+ blog") {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}

	// a user without the zone, and the staff-only pages
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "add", "name": "lee", "pass": "leepass123", "role": "user"}, admin)
	lee := loginAs(t, h, "lee", "leepass123")
	if rr := do(h, "POST", "/zone/import", "127.0.0.1:1", map[string]string{"csrf": h.csrfFor("lee"), "name": "example", "mode": "add", "data": "x"}, lee); rr.Code == http.StatusSeeOther || rr.Code == 200 {
		t.Fatalf("user import: %d", rr.Code)
	}
	if rr := do(h, "GET", "/zones/import", "127.0.0.1:1", nil, lee); rr.Code != http.StatusForbidden {
		t.Fatalf("user new-zone import: %d", rr.Code)
	}
	if rr := do(h, "GET", "/zone/export?name=example&dl=1", "127.0.0.1:1", nil, lee); rr.Code == 200 {
		t.Fatalf("user export: %d", rr.Code)
	}
}

func TestZoneImportNewForm(t *testing.T) {
	h, _ := importRig(t)
	admin := login(t, h)
	page := do(h, "GET", "/zones/import", "127.0.0.1:1", nil, admin).Body.String()
	if !strings.Contains(page, `name="zone"`) || !strings.Contains(page, `action="/zones/import"`) {
		t.Fatal("new-zone import form")
	}
	if page := do(h, "GET", "/zones", "127.0.0.1:1", nil, admin).Body.String(); !strings.Contains(page, `href="/zones/import"`) {
		t.Fatal("zones page lacks the import link")
	}
}

func TestZoneExportUI(t *testing.T) {
	h, _ := importRig(t)
	admin := login(t, h)
	rr := do(h, "GET", "/zone/export?name=example", "127.0.0.1:1", nil, admin)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "$ORIGIN example.") || !strings.Contains(rr.Body.String(), "Download example.zone") {
		t.Fatalf("page: %d %s", rr.Code, rr.Body.String())
	}
	rr = do(h, "GET", "/zone/export?name=example&fmt=csv&nosoa=1&dl=1", "127.0.0.1:1", nil, admin)
	if rr.Code != 200 || !strings.Contains(rr.Header().Get("Content-Disposition"), `filename="example.csv"`) ||
		!strings.HasPrefix(rr.Body.String(), "name,type,ttl,data") || strings.Contains(rr.Body.String(), "SOA") {
		t.Fatalf("csv: %d %v %s", rr.Code, rr.Header(), rr.Body.String())
	}
	if rr := do(h, "GET", "/zone/export?name=example&fmt=xml", "127.0.0.1:1", nil, admin); rr.Code == 200 {
		t.Fatalf("xml: %d", rr.Code)
	}
}
