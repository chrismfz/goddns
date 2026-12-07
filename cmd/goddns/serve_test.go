package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
)

// fakeLis is a net.Listener whose Accept blocks until Close, so the manager's
// accept goroutine exits cleanly without a real socket.
type fakeLis struct {
	port    int
	closed  chan struct{}
	once    sync.Once
	onClose func(int)
}

func (f *fakeLis) Accept() (net.Conn, error) { <-f.closed; return nil, errors.New("closed") }
func (f *fakeLis) Addr() net.Addr            { return &net.TCPAddr{} }
func (f *fakeLis) Close() error {
	f.once.Do(func() {
		if f.onClose != nil {
			f.onClose(f.port)
		}
		close(f.closed)
	})
	return nil
}

func TestConsoleManagerSync(t *testing.T) {
	var mu sync.Mutex
	var opened, closed []int
	m := &consoleManager{
		active: map[int]net.Listener{},
		open: func(p int) (net.Listener, error) {
			mu.Lock()
			opened = append(opened, p)
			mu.Unlock()
			return &fakeLis{port: p, closed: make(chan struct{}), onClose: func(cp int) {
				mu.Lock()
				closed = append(closed, cp)
				mu.Unlock()
			}}, nil
		},
	}
	activePorts := func() []int {
		var ps []int
		for p := range m.active {
			ps = append(ps, p)
		}
		sort.Ints(ps)
		return ps
	}

	// open 5900
	m.sync([]int{5900})
	if got := activePorts(); len(got) != 1 || got[0] != 5900 {
		t.Fatalf("after sync([5900]) active = %v", got)
	}

	// add 5901 — 5900 stays open (not reopened), 5901 opens
	m.sync([]int{5900, 5901})
	if got := activePorts(); len(got) != 2 || got[0] != 5900 || got[1] != 5901 {
		t.Fatalf("after sync([5900,5901]) active = %v", got)
	}

	// drop 5900 — it closes, 5901 stays
	m.sync([]int{5901})
	if got := activePorts(); len(got) != 1 || got[0] != 5901 {
		t.Fatalf("after sync([5901]) active = %v", got)
	}

	// drop all
	m.sync(nil)
	if got := activePorts(); len(got) != 0 {
		t.Fatalf("after sync(nil) active = %v", got)
	}

	mu.Lock()
	defer mu.Unlock()
	// 5900 opened once (not reopened on the second sync), 5901 opened once
	sort.Ints(opened)
	if len(opened) != 2 || opened[0] != 5900 || opened[1] != 5901 {
		t.Fatalf("opened = %v, want each port opened exactly once", opened)
	}
	sort.Ints(closed)
	if len(closed) != 2 || closed[0] != 5900 || closed[1] != 5901 {
		t.Fatalf("closed = %v, want both ports closed exactly once", closed)
	}
}

func TestFrontHandlerMachinePaths(t *testing.T) {
	tag := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(name)) })
	}
	admin := config.AdminConfig{Enabled: true, Host: "admin.example.com", Hosts: []string{"admin.example.com", "sdns.example.com"}} // as after Load
	h := frontHandler(admin, tag("proxy"), tag("ui"), tag("machine"))
	for _, c := range []struct{ host, path, want string }{
		{"sdns.example.com", "/api/v1/me", "machine"},
		{"sdns.example.com:443", "/api/v1/provision", "machine"},
		{"admin.example.com", "/nic/update", "machine"},
		{"admin.example.com", "/update/abc", "machine"},
		{"sdns.example.com", "/", "ui"},
		{"sdns.example.com", "/api/v10", "ui"},
		{"sdns.example.com", "/healthz", "ui"},
		{"ha.example.com", "/api/v1/me", "proxy"}, // a proxied vhost keeps its own
		{"ha.example.com", "/nic/update", "proxy"},
	} {
		req := httptest.NewRequest("GET", "https://"+c.host+c.path, nil)
		req.Host = c.host
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Body.String() != c.want {
			t.Errorf("%s%s → %q, want %q", c.host, c.path, rr.Body.String(), c.want)
		}
	}
	// no admin UI: everything is the proxy's
	noUI := frontHandler(admin, tag("proxy"), nil, tag("machine"))
	rr := httptest.NewRecorder()
	noUI.ServeHTTP(rr, httptest.NewRequest("GET", "https://sdns.example.com/api/v1/me", nil))
	if rr.Body.String() != "proxy" {
		t.Errorf("no admin: %q", rr.Body.String())
	}
}

func TestNoPlainAPI(t *testing.T) {
	admin := config.AdminConfig{Enabled: true, Hosts: []string{"sdns.example.com"}}
	h := noPlainAPI(admin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(307) }))
	for url, want := range map[string]int{
		"http://sdns.example.com/api/v1/me": 403, "http://sdns.example.com/nic/update": 403, "http://sdns.example.com/update/x": 403,
		"http://sdns.example.com/": 307, "http://sdns.example.com/login": 307,
		"http://app.example.com/api/v1/x": 307, "http://app.example.com/update/": 307, // a proxied vhost keeps its redirect
	} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", url, nil))
		if rr.Code != want {
			t.Errorf("%s: %d, want %d", url, rr.Code, want)
		}
	}
}
