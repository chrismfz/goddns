package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/store"
)

type fakeBackend struct {
	mu    sync.Mutex
	calls []string
	fail  bool
}

func (f *fakeBackend) Update(fqdn, zone string, ip net.IP, ttl uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return fmt.Errorf("boom")
	}
	f.calls = append(f.calls, fmt.Sprintf("%s %s %s %d", fqdn, zone, ip, ttl))
	return nil
}

func newTestServer(t *testing.T, conf string) (*Server, *store.Store, *fakeBackend) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "goddns.conf")
	if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	fb := &fakeBackend{}
	return &Server{
		Cfg:     func() *config.Config { return cfg },
		Backend: func() ddns.Backend { return fb },
		Store:   st,
	}, st, fb
}

const baseConf = `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
`

func get(t *testing.T, h http.Handler, url string, hdr map[string]string, remote string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("GET", url, nil)
	if remote != "" {
		req.RemoteAddr = remote
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	b, _ := io.ReadAll(rr.Result().Body)
	return rr.Code, strings.TrimSpace(string(b))
}

func TestSimpleUpdateFlow(t *testing.T) {
	s, st, fb := newTestServer(t, baseConf)
	_, tok, err := st.Add("home.myip.gr", "myip.gr", 60)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	// IP from connection peer
	code, body := get(t, h, "/update/"+tok, nil, "2.85.101.222:55555")
	if code != 200 || body != "good 2.85.101.222" {
		t.Fatalf("first update: %d %q", code, body)
	}
	// same IP again -> nochg, no backend call, but the check-in is recorded
	// (last_seen) so a stable-IP client still shows as alive on the dashboard.
	code, body = get(t, h, "/update/"+tok, nil, "2.85.101.222:55555")
	if code != 200 || body != "nochg 2.85.101.222" {
		t.Fatalf("nochg: %d %q", code, body)
	}
	if len(fb.calls) != 1 {
		t.Fatalf("backend calls: %v", fb.calls)
	}
	if rec, err := st.Get("home.myip.gr"); err != nil {
		t.Fatalf("get: %v", err)
	} else if rec.LastSeen.Unix() <= 0 || rec.LastIP != "2.85.101.222" {
		t.Fatalf("nochg poll should record a check-in without changing the IP, got seen=%v ip=%q",
			rec.LastSeen, rec.LastIP)
	}

	// explicit override via query
	code, body = get(t, h, "/update/"+tok+"?ip=203.0.113.7", nil, "2.85.101.222:55555")
	if code != 200 || body != "good 203.0.113.7" {
		t.Fatalf("override: %d %q", code, body)
	}
	// path-style override
	code, body = get(t, h, "/update/"+tok+"/203.0.113.8", nil, "2.85.101.222:55555")
	if code != 200 || body != "good 203.0.113.8" {
		t.Fatalf("path override: %d %q", code, body)
	}

	// bad token
	code, body = get(t, h, "/update/not-a-token", nil, "2.85.101.222:55555")
	if code != http.StatusForbidden || body != "badauth" {
		t.Fatalf("badauth: %d %q", code, body)
	}
}

func TestBackendErrorIsDNSErr(t *testing.T) {
	s, st, fb := newTestServer(t, baseConf)
	fb.fail = true
	_, tok, _ := st.Add("home.myip.gr", "myip.gr", 60)
	code, body := get(t, s.Handler(), "/update/"+tok, nil, "2.85.101.222:1")
	if code != http.StatusBadGateway || body != "dnserr" {
		t.Fatalf("dnserr: %d %q", code, body)
	}
}

func TestXFFIgnoredFromUntrustedPeer(t *testing.T) {
	// The exact cpsrvd bug class this project replaces: XFF must be ignored
	// unless the peer is an explicitly configured trusted proxy.
	s, st, _ := newTestServer(t, baseConf)
	_, tok, _ := st.Add("home.myip.gr", "myip.gr", 60)
	code, body := get(t, s.Handler(), "/update/"+tok,
		map[string]string{"X-Forwarded-For": "9.9.9.9"}, "2.85.101.222:1")
	if code != 200 || body != "good 2.85.101.222" {
		t.Fatalf("untrusted XFF honoured: %d %q", code, body)
	}
}

func TestXFFHonouredFromTrustedProxy(t *testing.T) {
	s, st, _ := newTestServer(t, baseConf+`trusted_proxies = ["127.0.0.1/32"]`)
	_, tok, _ := st.Add("home.myip.gr", "myip.gr", 60)
	code, body := get(t, s.Handler(), "/update/"+tok,
		map[string]string{"X-Forwarded-For": "2.85.101.222, 127.0.0.1"}, "127.0.0.1:1")
	if code != 200 || body != "good 2.85.101.222" {
		t.Fatalf("trusted XFF: %d %q", code, body)
	}
}

func TestDynDNS2(t *testing.T) {
	s, st, _ := newTestServer(t, baseConf)
	_, tok, _ := st.Add("home.myip.gr", "myip.gr", 60)
	h := s.Handler()

	// token as query param + explicit myip
	code, body := get(t, h, "/nic/update?token="+tok+"&hostname=home.myip.gr&myip=203.0.113.9", nil, "1.2.3.4:1")
	if code != 200 || body != "good 203.0.113.9" {
		t.Fatalf("dyndns2: %d %q", code, body)
	}
	// wrong hostname for this token
	code, body = get(t, h, "/nic/update?token="+tok+"&hostname=other.myip.gr", nil, "1.2.3.4:1")
	if body != "nohost" {
		t.Fatalf("nohost: %d %q", code, body)
	}
	// basic auth password carries the token
	req := httptest.NewRequest("GET", "/nic/update?hostname=home.myip.gr&myip=203.0.113.11", nil)
	req.RemoteAddr = "1.2.3.4:1"
	req.SetBasicAuth("ignored", tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	b, _ := io.ReadAll(rr.Result().Body)
	if got := strings.TrimSpace(string(b)); got != "good 203.0.113.11" {
		t.Fatalf("basic auth: %q", got)
	}
	// no token at all
	_, body = get(t, h, "/nic/update", nil, "1.2.3.4:1")
	if body != "badauth" {
		t.Fatalf("badauth: %q", body)
	}
}

func TestHealthz(t *testing.T) {
	s, _, _ := newTestServer(t, baseConf)
	code, body := get(t, s.Handler(), "/healthz", nil, "1.2.3.4:1")
	if code != 200 || body != "ok" {
		t.Fatalf("healthz: %d %q", code, body)
	}
}

// A login-owned record's token goes through TokenAllowed: refused reads as
// a wrong token, an undecidable one as a server error, and with no
// TokenAllowed only unowned records work (fail closed).
func TestTokenAllowedHook(t *testing.T) {
	s, st, fb := newTestServer(t, baseConf)
	_, owned, _ := st.AddFor("alice", "cam.example.com", "example.com", 60)
	_, admin, _ := st.Add("gw.example.com", "example.com", 60)
	h := s.Handler()
	peer := "198.51.100.9:4000"

	// nil hook: owned refused on both endpoints, unowned fine
	if code, body := get(t, h, "/update/"+owned, nil, peer); code != http.StatusForbidden || body != "badauth" {
		t.Fatalf("nil hook, simple: %d %q", code, body)
	}
	if _, body := get(t, h, "/nic/update?token="+owned, nil, peer); body != "badauth" {
		t.Fatalf("nil hook, dyndns2: %q", body)
	}
	if code, body := get(t, h, "/update/"+admin, nil, peer); code != 200 || !strings.HasPrefix(body, "good") {
		t.Fatalf("nil hook, unowned: %d %q", code, body)
	}

	var seen []string
	allow, fail := false, false
	s.TokenAllowed = func(r store.Record) (bool, error) {
		seen = append(seen, r.Owner)
		if fail {
			return false, fmt.Errorf("auth store down")
		}
		return allow, nil
	}
	if code, body := get(t, h, "/update/"+owned, nil, peer); code != http.StatusForbidden || body != "badauth" {
		t.Fatalf("refused, simple: %d %q", code, body)
	}
	if _, body := get(t, h, "/nic/update?token="+owned, nil, peer); body != "badauth" {
		t.Fatalf("refused, dyndns2: %q", body)
	}
	allow = true
	if code, body := get(t, h, "/update/"+owned, nil, peer); code != 200 || !strings.HasPrefix(body, "good") {
		t.Fatalf("allowed, simple: %d %q", code, body)
	}
	if _, body := get(t, h, "/nic/update?token="+owned+"&myip=198.51.100.10", nil, peer); !strings.HasPrefix(body, "good") {
		t.Fatalf("allowed, dyndns2: %q", body)
	}
	fail = true
	if code, _ := get(t, h, "/update/"+owned, nil, peer); code != http.StatusInternalServerError {
		t.Fatalf("undecidable, simple: %d", code)
	}
	if _, body := get(t, h, "/nic/update?token="+owned, nil, peer); body != "911" {
		t.Fatalf("undecidable, dyndns2: %q", body)
	}
	if len(seen) == 0 || seen[0] != "alice" {
		t.Fatalf("hook not consulted with the record: %v", seen)
	}
	// backend only ever saw the allowed updates (+1 for the unowned one)
	if len(fb.calls) != 3 {
		t.Fatalf("backend calls: %v", fb.calls)
	}
}

// Who called is kept beside the address the name got, for nochg polls too,
// and a refused call changes nothing.
func TestClientIsRecorded(t *testing.T) {
	s, st, _ := newTestServer(t, baseConf)
	_, tok, _ := st.Add("gw.example.com", "example.com", 60)
	h := s.Handler()
	call := func(path, peer, agent string) {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = peer
		req.Header.Set("User-Agent", agent)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	want := func(peer, proto, agent string) {
		t.Helper()
		r, err := st.Get("gw.example.com")
		if err != nil || r.LastPeer != peer || r.LastProto != proto || r.LastAgent != agent {
			t.Fatalf("client: %q %q %q %v", r.LastPeer, r.LastProto, r.LastAgent, err)
		}
	}
	call("/update/"+tok+"?ip=203.0.113.10", "198.51.100.9:4000", "MikroTik/7")
	want("198.51.100.9", "simple", "MikroTik/7")
	call("/nic/update?token="+tok+"&myip=203.0.113.10", "198.51.100.10:4000", "inadyn\x01 "+strings.Repeat("ω", 300)) // nochg
	want("198.51.100.10", "dyndns2", "inadyn? "+strings.Repeat("ω", maxAgentLen-8))
	call("/update/wrong", "198.51.100.66:4000", "scanner")
	call("/nic/update?hostname=other.example.com&token="+tok, "198.51.100.66:4000", "scanner")
	want("198.51.100.10", "dyndns2", "inadyn? "+strings.Repeat("ω", maxAgentLen-8))
}
