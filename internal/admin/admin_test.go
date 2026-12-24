package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/bcrypt"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/accounts/acctest"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/store"
	"github.com/chrismfz/goddns/internal/zoned"
)

// loginStatus posts goauth's JSON login and returns the status.
func loginStatus(h *Handler, remote, user, pass string) int {
	b, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest("POST", "/auth/login", bytes.NewReader(b))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr.Code
}

// goauth rate-limits the login per source IP (and per username); a fresh IP
// trying another name is unaffected.
func TestLoginThrottle(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	locked := false
	for i := 0; i < 40; i++ {
		if loginStatus(h, "203.0.113.9:1", "admin", "wrong-"+strconv.Itoa(i)) == http.StatusTooManyRequests {
			locked = true
			break
		}
	}
	if !locked {
		t.Fatal("login never throttled after repeated failures")
	}
	if c := loginStatus(h, "198.51.100.7:1", "nobody", "wrong"); c != http.StatusUnauthorized {
		t.Fatalf("fresh IP should not be pre-throttled: %d", c)
	}
}

func TestAdminAllowIgnoresXFF(t *testing.T) {
	// The admin CIDR gate must use the TCP peer, never a spoofable header.
	h, _ := newHandler(t, mkConfig(t, `allow = ["127.0.0.0/8"]`))
	req := httptest.NewRequest("GET", "/login", nil)
	req.RemoteAddr = "8.8.8.8:1" // outside allow
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	req.Header.Set("X-Real-IP", "127.0.0.1")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("XFF spoof bypassed admin allowlist: %d", rr.Code)
	}
}

func mkConfig(t *testing.T, extra string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	conf := filepath.Join(dir, "goddns.conf")
	body := `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
proxy_enabled = true
[admin]
enabled = true
host = "admin.myip.gr"
require_mfa = false
` + extra
	if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(conf)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	c.EditableZonesFile = filepath.Join(filepath.Dir(conf), "editable-zones") // never the live /etc/goddns one
	c.ZonedSocket = ""                                                        // never the live root helper
	c.NamedConf = filepath.Join(filepath.Dir(conf), "named.conf")             // never the live /etc/named.conf
	c.DBPath = filepath.Join(filepath.Dir(conf), "goddns.db")                 // nor /var/lib/goddns (the backup status is read next to it)
	return c
}

func newHandler(t *testing.T, c *config.Config) (*Handler, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	secret := []byte("0123456789abcdef0123456789abcdef")
	h := New(func() *config.Config { return c }, st, acctest.Manager(t), secret, "test")
	h.svc.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) { return nil, nil }        // never AXFR the live BIND
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return &named.Inventory{}, nil } // never the live named.conf
	h.svc.LiveSerial = func(*config.Config, string) (uint32, bool) { return 0, false }            // nor SOA-query it
	h.svc.LookupHost = fakeLookup                                                                 // never the real resolver
	// The bootstrap admin every test signs in as (goauth, argon2id).
	if err := h.svc.Accounts.Create("admin", "s3cretpass", accounts.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	return h, st
}

// sessionCookie is goauth's session cookie name.
const sessionCookie = "__Host-sid"

// signIn posts goauth's JSON login and returns the session cookie.
func signIn(t *testing.T, h *Handler, user, pass string) *http.Cookie {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest("POST", "/auth/login", bytes.NewReader(b))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login %s: %d %s", user, rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	t.Fatal("no session cookie set")
	return nil
}

func do(h *Handler, method, target, remote string, form map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
	var body strings.Reader
	if form != nil {
		vals := []string{}
		for k, v := range form {
			vals = append(vals, k+"="+v)
		}
		body = *strings.NewReader(strings.Join(vals, "&"))
	}
	req := httptest.NewRequest(method, target, &body)
	if remote != "" {
		req.RemoteAddr = remote
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func login(t *testing.T, h *Handler) *http.Cookie {
	t.Helper()
	return signIn(t, h, "admin", "s3cretpass")
}

func TestTrafficPage(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	cookie := login(t, h)
	day := time.Now().UTC().Format("2006-01-02")
	if err := st.AddTraffic("idrac.internal.myip.gr", day, 7, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	rr := do(h, "GET", "/traffic", "127.0.0.1:1", nil, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /traffic: %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "idrac.internal.myip.gr") || !strings.Contains(body, day[:7]) {
		t.Fatalf("traffic page missing host/month:\n%s", body)
	}
	if !strings.Contains(body, "4.0 KB") { // 4096 bytes out, humanBytes-formatted
		t.Fatalf("traffic page missing formatted bytes:\n%s", body)
	}
}

func TestPasswdHelper(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	cookie := login(t, h)
	csrf := h.csrfFor("admin")
	if rr := do(h, "GET", "/passwd", "127.0.0.1:1", nil, cookie); rr.Code != http.StatusOK ||
		!strings.Contains(rr.Body.String(), "generate a password hash") {
		t.Fatalf("GET /passwd: %d", rr.Code)
	}
	rr := do(h, "POST", "/passwd", "127.0.0.1:1",
		map[string]string{"csrf": csrf, "u": "chris", "pw": "hunter2pass"}, cookie)
	body := rr.Body.String()
	if !strings.Contains(body, "chris:$2a$") {
		t.Fatalf("expected a bcrypt entry for chris, got:\n%s", body)
	}
	if strings.Contains(body, "hunter2pass") {
		t.Fatalf("the plaintext password must never appear in the response")
	}
}

func TestProxyFormPasswordHashed(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	confPath := filepath.Join(t.TempDir(), "goddns.conf")
	if err := os.WriteFile(confPath, []byte(""), 0o640); err != nil {
		t.Fatal(err)
	}
	h.EnableVhostEditing(confPath, nil)
	cookie := login(t, h)
	csrf := h.csrfFor("admin")
	// First POST (no confirm) previews the fragment; a typed password must be
	// bcrypt-hashed into basic_auth and never echoed in clear.
	rr := do(h, "POST", "/proxy/set", "127.0.0.1:1", map[string]string{
		"csrf": csrf, "host": "idrac.example", "upstream": "https://1.1.1.1",
		"auth_user": "chris", "auth_pass": "s3kritpw",
	}, cookie)
	body := rr.Body.String()
	if !strings.Contains(body, "basic_auth") || !strings.Contains(body, "$2a$") {
		t.Fatalf("expected a bcrypt basic_auth entry in the preview, got:\n%s", body)
	}
	if strings.Contains(body, "s3kritpw") {
		t.Fatalf("the plaintext password must never appear in the preview/fragment")
	}

	// Confirm phase: resubmit the preview's hidden fields (auth = the HASH, no
	// plaintext) with confirm=1 — this is where a regression that re-introduced
	// the plaintext into the round-trip would surface. The written fragment must
	// carry the bcrypt hash, never the password.
	entry := regexp.MustCompile(`chris:\$2a\$[./A-Za-z0-9$]+`).FindString(body)
	if entry == "" {
		t.Fatalf("could not locate the hashed entry in the preview")
	}
	rr2 := do(h, "POST", "/proxy/set", "127.0.0.1:1", map[string]string{
		"csrf": csrf, "host": "idrac.example", "upstream": "https://1.1.1.1",
		"auth": entry, "confirm": "1",
	}, cookie)
	if rr2.Code != http.StatusSeeOther {
		t.Fatalf("confirm POST: got %d, want 303\n%s", rr2.Code, rr2.Body.String())
	}
	frag, err := os.ReadFile(filepath.Join(filepath.Dir(confPath), "proxy.d", "idrac.example.conf"))
	if err != nil {
		t.Fatalf("read written fragment: %v", err)
	}
	if !strings.Contains(string(frag), "$2a$") || strings.Contains(string(frag), "s3kritpw") {
		t.Fatalf("written fragment must carry the hash, not the plaintext:\n%s", frag)
	}
}

func TestZoneHistoryDiffAndEscaping(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	// Two snapshots: a record changes A -> TXT, and the new TXT rdata carries
	// an XSS payload (as a hostile panel client could).
	if _, err := st.SnapshotPut("evil.example", 1,
		"evil.example. 60 IN SOA ns. h. 1 3600 600 1209600 60\nx.evil.example. 60 IN A 1.1.1.1\n", 50); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SnapshotPut("evil.example", 2,
		"evil.example. 60 IN SOA ns. h. 2 3600 600 1209600 60\nx.evil.example. 60 IN TXT \"</span><script>alert(1)</script>\"\n", 50); err != nil {
		t.Fatal(err)
	}

	cookie := login(t, h)
	rr := do(h, "GET", "/zone?name=evil.example&history=1", "127.0.0.1:1", nil, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("history page: %d", rr.Code)
	}
	body := rr.Body.String()

	if !strings.Contains(body, "+ x.evil.example. 60 IN TXT") {
		t.Errorf("added record missing from diff:\n%s", body)
	}
	if !strings.Contains(body, "− x.evil.example. 60 IN A 1.1.1.1") {
		t.Errorf("removed record missing from diff")
	}
	if strings.Contains(body, "IN SOA") {
		t.Errorf("SOA line should be filtered out of the diff")
	}
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Errorf("record rdata was rendered unescaped (XSS)")
	}
}

func TestRecordHandlerGates(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	cookie := login(t, h)

	// missing CSRF -> 400 (the gate before any mutation)
	rr := do(h, "POST", "/zone/record", "127.0.0.1:1",
		map[string]string{"zone": "ddns.myip.gr", "action": "add", "rr": "x.ddns.myip.gr.60INA1.2.3.4"}, cookie)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("missing CSRF should be 400, got %d", rr.Code)
	}

	// valid CSRF but an unparseable record -> a rendered error, no mutation
	csrf := h.csrfFor("admin")
	rr = do(h, "POST", "/zone/record", "127.0.0.1:1",
		map[string]string{"csrf": csrf, "zone": "ddns.myip.gr", "action": "add", "rr": "notarecord"}, cookie)
	// (a 400 page that leads back to the zone)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "parse record") || !strings.Contains(rr.Body.String(), `href="/zone?name=ddns.myip.gr"`) {
		t.Fatalf("bad record should render a parse error: %d\n%s", rr.Code, rr.Body.String())
	}
}

func TestAllowListDenies(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, `allow = ["127.0.0.0/8"]`))
	if rr := do(h, "GET", "/", "8.8.8.8:1", nil, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("outside allow should be 403: %d", rr.Code)
	}
	if rr := do(h, "GET", "/login", "127.0.0.1:1", nil, nil); rr.Code != http.StatusOK {
		t.Fatalf("inside allow login page: %d", rr.Code)
	}
}

func TestLoginAndDashboard(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	if _, _, err := st.Add("home.ddns.myip.gr", "ddns.myip.gr", 60); err != nil {
		t.Fatal(err)
	}

	// no session -> redirect to /login
	if rr := do(h, "GET", "/", "127.0.0.1:1", nil, nil); rr.Code != http.StatusSeeOther {
		t.Fatalf("no session should redirect: %d", rr.Code)
	}
	// wrong password -> 401
	if c := loginStatus(h, "127.0.0.1:1", "admin", "nope"); c != http.StatusUnauthorized {
		t.Fatalf("bad login: %d", c)
	}

	cookie := login(t, h)
	rr := do(h, "GET", "/", "127.0.0.1:1", nil, cookie)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `<span class="t-k">DynDNS names</span><span class="t-v">1</span>`) {
		t.Fatalf("dashboard doesn't count the record: %d", rr.Code)
	}
}

func TestDDNSCrudWithCSRF(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	cookie := login(t, h)
	csrf := h.csrfFor("admin")

	// add without CSRF -> 400
	if rr := do(h, "POST", "/ddns/add", "127.0.0.1:1",
		map[string]string{"fqdn": "a.ddns.myip.gr", "zone": "ddns.myip.gr", "ttl": "60"}, cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("add without csrf should be 400: %d", rr.Code)
	}
	// add with CSRF -> token shown
	rr := do(h, "POST", "/ddns/add", "127.0.0.1:1",
		map[string]string{"fqdn": "a.ddns.myip.gr", "zone": "ddns.myip.gr", "ttl": "60", "csrf": csrf, "note": "test site"}, cookie)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "token for") {
		t.Fatalf("add with csrf: %d %s", rr.Code, rr.Body.String())
	}
	if recs, _ := st.List(); len(recs) != 1 || recs[0].FQDN != "a.ddns.myip.gr." {
		t.Fatalf("record not stored: %+v", recs)
	}

	// delete step 1 (CSRF, no confirm) -> confirmation page, NOT deleted yet
	rr = do(h, "POST", "/ddns/del", "127.0.0.1:1",
		map[string]string{"fqdn": "a.ddns.myip.gr", "csrf": csrf}, cookie)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "yes, delete") {
		t.Fatalf("del step1 should confirm: %d", rr.Code)
	}
	if recs, _ := st.List(); len(recs) != 1 {
		t.Fatalf("record deleted before confirm: %+v", recs)
	}
	// delete step 2 (confirm=1) -> redirect, record gone
	rr = do(h, "POST", "/ddns/del", "127.0.0.1:1",
		map[string]string{"fqdn": "a.ddns.myip.gr", "csrf": csrf, "confirm": "1"}, cookie)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("del step2: %d", rr.Code)
	}
	if recs, _ := st.List(); len(recs) != 0 {
		t.Fatalf("record not deleted: %+v", recs)
	}
}

func TestBasicAuthGate(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("gatepass"), bcrypt.MinCost)
	h, _ := newHandler(t, mkConfig(t, `basic_auth = ["gate:`+string(hash)+`"]`))
	// no basic creds -> 401 before even the login page
	if rr := do(h, "GET", "/login", "127.0.0.1:1", nil, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("basic gate should 401: %d", rr.Code)
	}
	req := httptest.NewRequest("GET", "/login", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.SetBasicAuth("gate", "gatepass")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("with basic creds login page should load: %d", rr.Code)
	}
}

func TestRotateAndHelp(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	_, tok1, _ := st.Add("home.ddns.myip.gr", "ddns.myip.gr", 60)
	cookie := login(t, h)
	csrf := h.csrfFor("admin")

	// help page (read-only) lists the client snippets with a placeholder
	rr := do(h, "GET", "/ddns/help?fqdn=home.ddns.myip.gr", "127.0.0.1:1", nil, cookie)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "MikroTik") || !strings.Contains(rr.Body.String(), "&lt;token&gt;") {
		t.Fatalf("help page: %d", rr.Code)
	}

	// rotate step1 (no confirm) -> confirm page, token unchanged
	rr = do(h, "POST", "/ddns/rotate", "127.0.0.1:1",
		map[string]string{"fqdn": "home.ddns.myip.gr", "csrf": csrf}, cookie)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "yes, rotate") {
		t.Fatalf("rotate confirm: %d", rr.Code)
	}
	if _, err := st.Lookup(tok1); err != nil {
		t.Fatal("token rotated before confirm")
	}
	// rotate step2 -> new token shown, old invalid
	rr = do(h, "POST", "/ddns/rotate", "127.0.0.1:1",
		map[string]string{"fqdn": "home.ddns.myip.gr", "csrf": csrf, "confirm": "1"}, cookie)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "token for") {
		t.Fatalf("rotate result: %d", rr.Code)
	}
	if _, err := st.Lookup(tok1); err == nil {
		t.Fatal("old token still valid after rotate")
	}
	// rotate without CSRF -> 400
	if rr := do(h, "POST", "/ddns/rotate", "127.0.0.1:1",
		map[string]string{"fqdn": "home.ddns.myip.gr", "confirm": "1"}, cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("rotate without csrf: %d", rr.Code)
	}
}

func TestStaticZoneRecordEditing(t *testing.T) {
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
			Inv:       func() (*named.Inventory, error) { return inv, nil },
			CheckZone: func(string, []byte) error { return nil },
			Reload:    func(string) error { return nil },
			Verify:    func(string, uint32) error { return nil },
		}
	}
	cookie := login(t, h)
	csrf := h.csrfFor("admin")
	add := map[string]string{"csrf": csrf, "zone": "example", "action": "add", "rr": "new 60 IN A 9.9.9.9"}

	// no CSRF -> 400 (same gate as the dynamic path)
	noCSRF := map[string]string{"zone": "example", "action": "add", "rr": "new 60 IN A 9.9.9.9"}
	if rr := do(h, "POST", "/zone/record", "127.0.0.1:1", noCSRF, cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("CSRF-missing static edit must be 400, got %d", rr.Code)
	}
	// phase 1: preview shows the diff and writes nothing
	rr := do(h, "POST", "/zone/record", "127.0.0.1:1", add, cookie)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "new.example.") {
		t.Fatalf("preview phase: %d\n%s", rr.Code, rr.Body.String())
	}
	if b, _ := os.ReadFile(zonePath); strings.Contains(string(b), "9.9.9.9") {
		t.Fatal("preview must not write the zone file")
	}
	// phase 2: confirm applies it in place
	add["confirm"] = "1"
	rr2 := do(h, "POST", "/zone/record", "127.0.0.1:1", add, cookie)
	if rr2.Code != http.StatusSeeOther {
		t.Fatalf("apply phase: %d\n%s", rr2.Code, rr2.Body.String())
	}
	if b, _ := os.ReadFile(zonePath); !strings.Contains(string(b), "9.9.9.9") || !strings.Contains(string(b), "www IN A 1.1.1.1") {
		t.Fatalf("static edit didn't apply surgically:\n%s", b)
	}
}

func TestStaticEditRoutesToZonedSocket(t *testing.T) {
	c := mkConfig(t, "")
	c.EditableZones = []string{"example"}
	dir := t.TempDir()
	sock := filepath.Join(dir, "z.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	// a stub helper: echo a success response so we can see the admin routed here
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req zoned.Request
			json.NewDecoder(conn).Decode(&req)
			json.NewEncoder(conn).Encode(zoned.Response{OK: true, Added: []string{req.RR + " (via socket)"}, Serial: 42, Backup: "/bk/1"})
			conn.Close()
		}
	}()
	c.ZonedSocket = sock
	h, _ := newHandler(t, c)
	// routing needs CanEdit(Lookup) true — a static master example zone
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: filepath.Join(dir, "x.db")}}}
	h.svc.FileEd = func(*config.Config) *filezone.Editor {
		return &filezone.Editor{Editable: []string{"example"}, Inv: func() (*named.Inventory, error) { return inv, nil }}
	}
	cookie := login(t, h)
	csrf := h.csrfFor("admin")
	rr := do(h, "POST", "/zone/record", "127.0.0.1:1",
		map[string]string{"csrf": csrf, "zone": "example", "action": "add", "rr": "new 60 IN A 9.9.9.9"}, cookie)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "via socket") {
		t.Fatalf("static edit must route to the zoned socket: %d\n%s", rr.Code, rr.Body.String())
	}
}

func TestStaticEditNoDirectFallbackWhenSocketDown(t *testing.T) {
	c := mkConfig(t, "")
	c.EditableZones = []string{"example"}
	c.ZonedSocket = "/nonexistent/zoned.sock" // configured, but no helper running
	h, _ := newHandler(t, c)
	dir := t.TempDir()
	zonePath := filepath.Join(dir, "example.db")
	os.WriteFile(zonePath, []byte("$ORIGIN example.\n$TTL 60\n@ IN SOA ns.example. host.example. 1 3 4 5 6\n@ IN NS ns.example.\n"), 0o640)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zonePath}}}
	// A direct editor that WOULD succeed — so if the code fell back, the file
	// would change. It must not.
	h.svc.FileEd = func(*config.Config) *filezone.Editor {
		return &filezone.Editor{Editable: []string{"example"}, LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			Inv:       func() (*named.Inventory, error) { return inv, nil },
			CheckZone: func(string, []byte) error { return nil }, Reload: func(string) error { return nil }, Verify: func(string, uint32) error { return nil }}
	}
	cookie := login(t, h)
	csrf := h.csrfFor("admin")
	rr := do(h, "POST", "/zone/record", "127.0.0.1:1",
		map[string]string{"csrf": csrf, "zone": "example", "action": "add", "rr": "new 60 IN A 9.9.9.9", "confirm": "1"}, cookie)
	if rr.Code == http.StatusSeeOther {
		t.Fatal("a configured-but-down helper must error, not silently fall back to a direct write")
	}
	if !strings.Contains(rr.Body.String(), "not reachable") {
		t.Fatalf("expected a helper-unreachable error, got: %s", rr.Body.String())
	}
	if b, _ := os.ReadFile(zonePath); strings.Contains(string(b), "9.9.9.9") {
		t.Fatal("the zone file was written directly despite zoned_socket being set")
	}
}

// Login CSRF: the JSON login refuses a non-JSON body (a plain cross-site
// form) and a foreign browser Origin; this UI's own Origin is fine.
func TestLoginRefusesCrossSite(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	post := func(ct, origin string) int {
		req := httptest.NewRequest("POST", "/auth/login", strings.NewReader(`{"username":"admin","password":"s3cretpass"}`))
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set("Content-Type", ct)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	if c := post("text/plain", ""); c != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain form: %d", c)
	}
	if c := post("application/json", "https://evil.example"); c != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", c)
	}
	if c := post("application/json", "http://admin.myip.gr"); c != http.StatusForbidden {
		t.Fatalf("plain-http origin: %d", c)
	}
	if c := post("application/json", "https://admin.myip.gr"); c != http.StatusOK {
		t.Fatalf("own origin: %d", c)
	}
}

// The login form is shaped like gsc-mcp's, which password managers fill
// completely (user, password AND the TOTP code): ids + <label for>,
// username/password/code names, and a 6-digit numeric code field.
func TestLoginFormIsAutofillFriendly(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	body := do(h, "GET", "/login", "127.0.0.1:1", nil, nil).Body.String()
	for _, want := range []string{
		`<label for="login-username">`, `id="login-username" name="username" type="text" autocomplete="username"`,
		`<label for="login-password">`, `id="login-password" name="password" type="password" autocomplete="current-password"`,
		`<label for="login-code"`, `id="login-code" name="code" type="text" inputmode="numeric" autocomplete="off" pattern="[0-9]*" maxlength="6"`,
		`id="use-recovery"`, `autocomplete="on"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("login page lacks %s", want)
		}
	}
}

// An extra admin name works like the primary: its own login (the cookie is
// per name) and its own Origin accepted; a foreign Origin still refused.
func TestLoginOnExtraAdminHost(t *testing.T) {
	c := mkConfig(t, `hosts = ["dns.myip.gr"]`)
	h, _ := newHandler(t, c)
	post := func(origin string) int {
		req := httptest.NewRequest("POST", "https://dns.myip.gr/auth/login", strings.NewReader(`{"username":"admin","password":"s3cretpass"}`))
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}
	if c := post("https://dns.myip.gr"); c != http.StatusOK {
		t.Fatalf("login from the extra name: %d", c)
	}
	if c := post("https://admin.myip.gr"); c != http.StatusOK {
		t.Fatalf("login from the primary: %d", c)
	}
	if c := post("https://evil.example"); c != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", c)
	}
}

// The zone timeline and undoing one change through the UI: the card's Undo
// previews, Confirm writes, and the page shows both buttons only where
// goddns can write.
func TestZoneTimelineUndo(t *testing.T) {
	c := mkConfig(t, "")
	c.EditableZones = []string{"example"}
	h, st := newHandler(t, c)
	dir := t.TempDir()
	zonePath := filepath.Join(dir, "example.db")
	os.WriteFile(zonePath, []byte("$ORIGIN example.\n$TTL 60\n@ IN SOA ns.example. host.example. 2 3 4 5 6\n@ IN NS ns.example.\nwww IN A 1.1.1.1\nnew IN A 7.7.7.7\n"), 0o640)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example", Type: "master", Path: zonePath}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	h.svc.FileEd = func(*config.Config) *filezone.Editor {
		return &filezone.Editor{
			Editable: []string{"example"}, LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			Inv:       func() (*named.Inventory, error) { return inv, nil },
			CheckZone: func(string, []byte) error { return nil },
			Reload:    func(string) error { return nil },
			Verify:    func(string, uint32) error { return nil },
		}
	}
	h.svc.ZoneRecords = func(*config.Config, string) ([]dns.RR, error) {
		b, _ := os.ReadFile(zonePath)
		var out []dns.RR
		p := dns.NewZoneParser(strings.NewReader(string(b)), "example.", "")
		for rr, ok := p.Next(); ok; rr, ok = p.Next() {
			out = append(out, rr)
		}
		return out, p.Err()
	}
	head := "example. 60 IN SOA ns.example. host.example. %s 3 4 5 6\nexample. 60 IN NS ns.example.\nwww.example. 60 IN A 1.1.1.1\n"
	st.SnapshotPut("example", 1, strings.Replace(head, "%s", "1", 1)+"old.example. 60 IN A 9.9.9.9\n", 50)
	id, _ := st.SnapshotPut("example", 2, strings.Replace(head, "%s", "2", 1)+"new.example. 60 IN A 7.7.7.7\n", 50)
	cookie := login(t, h)
	csrf := h.csrfFor("admin")

	page := do(h, "GET", "/zone?name=example&history=1", "127.0.0.1:1", nil, cookie).Body.String()
	for _, want := range []string{"<h1>History of", "serial 1 → 2", "+ new.example.", "− old.example.", ">Undo this change</button>", "Restore the zone to before this", "All snapshots (2)"} {
		if !strings.Contains(page, want) {
			t.Errorf("timeline lacks %s", want)
		}
	}
	ids := fmt.Sprint(id)
	if rr := do(h, "POST", "/zone/undo", "127.0.0.1:1", map[string]string{"zone": "example", "id": ids}, cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("undo without csrf: %d", rr.Code)
	}
	pre := do(h, "POST", "/zone/undo", "127.0.0.1:1", map[string]string{"csrf": csrf, "zone": "example", "id": ids}, cookie)
	if b := pre.Body.String(); pre.Code != 200 || !strings.Contains(b, "Undo a change in") || !strings.Contains(b, "− new.example.") || !strings.Contains(b, "+ old.example.") {
		t.Fatalf("preview: %d\n%s", pre.Code, b)
	}
	if b, _ := os.ReadFile(zonePath); strings.Contains(string(b), "9.9.9.9") {
		t.Fatal("the preview wrote")
	}
	rr := do(h, "POST", "/zone/undo", "127.0.0.1:1", map[string]string{"csrf": csrf, "zone": "example", "id": ids, "confirm": "1"}, cookie)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/zone?name=example&history=1" {
		t.Fatalf("apply: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if b, _ := os.ReadFile(zonePath); strings.Contains(string(b), "7.7.7.7") || !strings.Contains(string(b), "9.9.9.9") {
		t.Fatalf("zone after undo:\n%s", b)
	}
	// again: refused, explained, back to the zone
	again := do(h, "POST", "/zone/undo", "127.0.0.1:1", map[string]string{"csrf": csrf, "zone": "example", "id": ids, "confirm": "1"}, cookie)
	if again.Code != http.StatusBadRequest || !strings.Contains(again.Body.String(), "is no longer there") {
		t.Fatalf("undo twice: %d %s", again.Code, again.Body.String())
	}
}
