package admin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/service"
)

func loginAs(t *testing.T, h *Handler, user, pass string) *http.Cookie {
	t.Helper()
	return signIn(t, h, user, pass)
}

func TestUsersPageAndUserRole(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	admin := login(t, h)
	csrf := h.csrfFor("admin")

	// add a user-role login through the page
	rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{
		"csrf": csrf, "op": "add", "name": "alice", "pass": "alicepass1", "role": "user"}, admin)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("add user: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(h, "GET", "/users", "127.0.0.1:1", nil, admin); !strings.Contains(rr.Body.String(), "alice") {
		t.Fatal("users page does not list alice")
	}
	// no CSRF -> 400
	if rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"op": "del", "name": "alice", "confirm": "1"}, admin); rr.Code != http.StatusBadRequest {
		t.Fatalf("users POST without csrf: %d", rr.Code)
	}

	alice := loginAs(t, h, "alice", "alicepass1")
	if rr := do(h, "GET", "/", "127.0.0.1:1", nil, alice); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "No zones are assigned") {
		t.Fatalf("user home: %d", rr.Code)
	}
	// every admin page is 403 for the user role, GET and POST alike
	for _, p := range []string{"/zone?name=x", "/zone?name=x&history=1", "/logs?which=access", "/traffic", "/users", "/passwd",
		"/ddns/help?fqdn=x", "/ddns?name=x", "/proxy/edit?host=x"} {
		if rr := do(h, "GET", p, "127.0.0.1:1", nil, alice); rr.Code != http.StatusForbidden {
			t.Errorf("GET %s as user: %d", p, rr.Code)
		}
	}
	// /proxy is a user's own page: the hosts assigned to it (none here)
	if rr := do(h, "GET", "/proxy", "127.0.0.1:1", nil, alice); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "No proxy host yet. Ask us if you need one.") || strings.Contains(rr.Body.String(), "mine-form") {
		t.Errorf("GET /proxy as user: %d", rr.Code)
	}
	aliceCSRF := h.csrfFor("alice")
	for _, p := range []string{"/ddns/add", "/ddns/del", "/zone/record", "/zone/restore", "/proxy/set", "/proxy/del", "/users", "/ddns/shared", "/proxy/shared", "/ddns/note"} {
		if rr := do(h, "POST", p, "127.0.0.1:1", map[string]string{"csrf": aliceCSRF, "op": "add", "name": "eve",
			"pass": "evepass123", "role": "admin", "fqdn": "a.b", "zone": "b", "confirm": "1", "id": "1", "action": "add", "rr": "a.b 60 IN A 1.1.1.1"}, alice); rr.Code != http.StatusForbidden {
			t.Errorf("POST %s as user: %d", p, rr.Code)
		}
	}
	if _, _, ok := h.svc.Lookup("eve"); ok {
		t.Fatal("a user-role login created an account")
	}

	// A role change applies to her open session on the very next request
	// (the role is resolved per request): promoted, she reaches /users...
	if rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "role", "name": "alice", "role": "admin"}, admin); rr.Code != http.StatusSeeOther {
		t.Fatalf("set role: %d", rr.Code)
	}
	if rr := do(h, "GET", "/users", "127.0.0.1:1", nil, alice); rr.Code != http.StatusOK {
		t.Fatalf("promoted session: %d", rr.Code)
	}
	// ...demoted again, she doesn't.
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "role", "name": "alice", "role": "user"}, admin)
	if rr := do(h, "GET", "/users", "127.0.0.1:1", nil, alice); rr.Code != http.StatusForbidden {
		t.Fatalf("demoted session still reaches /users: %d", rr.Code)
	}
	// disabling ends her session and blocks login
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "disable", "name": "alice"}, admin)
	if rr := do(h, "GET", "/", "127.0.0.1:1", nil, alice); rr.Code != http.StatusSeeOther {
		t.Fatalf("disabled session survived: %d", rr.Code)
	}
	if c := loginStatus(h, "127.0.0.1:2", "alice", "alicepass1"); c == http.StatusOK {
		t.Fatalf("disabled login accepted: %d", c)
	}
	// you can't demote yourself (the last-admin guard)
	rr = do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "role", "name": "admin", "role": "user"}, admin)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "your own account") {
		t.Fatalf("self-demote: %d", rr.Code)
	}
	// delete is two-phase
	rr = do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "del", "name": "alice"}, admin)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "yes, delete") {
		t.Fatalf("delete preview: %d", rr.Code)
	}
	if _, _, ok := h.svc.Lookup("alice"); !ok {
		// disabled users don't resolve; check the list instead
		if rr := do(h, "GET", "/users", "127.0.0.1:1", nil, admin); !strings.Contains(rr.Body.String(), "alice") {
			t.Fatal("preview deleted the user")
		}
	}
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "del", "name": "alice", "confirm": "1"}, admin)
	if rr := do(h, "GET", "/users", "127.0.0.1:1", nil, admin); strings.Contains(rr.Body.String(), "<b>alice</b>") {
		t.Fatal("alice still listed after delete")
	}
}

// Changing your own password signs out every session of the login, this one
// too (goauth); the new password works, the old session doesn't.
func TestAccountPasswordChangeEndsSessions(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	admin := login(t, h)
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": h.csrfFor("admin"), "op": "add", "name": "bob", "pass": "bobpass123", "role": "user"}, admin)
	bob := loginAs(t, h, "bob", "bobpass123")
	csrf := h.csrfFor("bob")
	rr := do(h, "POST", "/account", "127.0.0.1:1", map[string]string{"csrf": csrf, "current": "bobpass123", "new": "newpass123", "repeat": "nope"}, bob)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("mismatched repeat: %d", rr.Code)
	}
	rr = do(h, "POST", "/account", "127.0.0.1:1", map[string]string{"csrf": csrf, "current": "bobpass123", "new": "newpass123", "repeat": "newpass123"}, bob)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Password changed") || !strings.Contains(rr.Body.String(), "sign in again") {
		t.Fatalf("change: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(h, "GET", "/", "127.0.0.1:1", nil, bob); rr.Code != http.StatusSeeOther {
		t.Fatalf("the pre-change session still works: %d", rr.Code)
	}
	fresh := loginAs(t, h, "bob", "newpass123")
	if rr := do(h, "GET", "/", "127.0.0.1:1", nil, fresh); rr.Code != http.StatusOK {
		t.Fatalf("new session: %d", rr.Code)
	}
}

// The current-password check is throttled per account, and error pages keep
// the security headers (they must be set before WriteHeader).
func TestAccountThrottleAndErrorHeaders(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	admin := login(t, h)
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": h.csrfFor("admin"), "op": "add", "name": "bob", "pass": "bobpass123", "role": "user"}, admin)
	bob := loginAs(t, h, "bob", "bobpass123")
	csrf := h.csrfFor("bob")
	var last *httptest.ResponseRecorder
	for i := 0; i < 20; i++ {
		last = do(h, "POST", "/account", "127.0.0.1:1", map[string]string{"csrf": csrf, "current": "guess" + strconv.Itoa(i) + "xx", "new": "newpass123", "repeat": "newpass123"}, bob)
		if last.Code == http.StatusTooManyRequests {
			break
		}
		if last.Code != http.StatusBadRequest {
			t.Fatalf("wrong current password: %d", last.Code)
		}
		if csp := last.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
			t.Fatalf("error page lost its CSP: %q", csp)
		}
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatal("guessing the current password was never throttled")
	}
	// the right password is refused too while throttled
	if rr := do(h, "POST", "/account", "127.0.0.1:9", map[string]string{"csrf": csrf, "current": "bobpass123", "new": "newpass123", "repeat": "newpass123"}, bob); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("per-account throttle didn't hold from another IP: %d", rr.Code)
	}
	// The login page itself: CSP allows only this server's script.
	if rr := do(h, "GET", "/login", "192.0.2.50:7", nil, nil); rr.Code != http.StatusOK ||
		!strings.Contains(rr.Header().Get("Content-Security-Policy"), "script-src 'self'") ||
		!strings.Contains(rr.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("login page: %d csp=%q", rr.Code, rr.Header().Get("Content-Security-Policy"))
	}
}

// Resetting your own password on the users page signs you out too.
func TestOwnResetOnUsersPageEndsSession(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	admin := login(t, h)
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": h.csrfFor("admin"), "op": "add", "name": "carol", "pass": "carolpass1", "role": "admin"}, admin)
	carol := loginAs(t, h, "carol", "carolpass1")
	rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": h.csrfFor("carol"), "op": "passwd", "name": "carol", "pass": "carolpass2"}, carol)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("own reset: %d", rr.Code)
	}
	if rr := do(h, "GET", "/users", "127.0.0.1:1", nil, carol); rr.Code != http.StatusSeeOther {
		t.Fatalf("old session after own reset: %d", rr.Code)
	}
	loginAs(t, h, "carol", "carolpass2")
}

func TestGrantedUserUI(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	inv := &named.Inventory{Zones: []named.Zone{
		{Name: "example.com", Type: "master", Path: "/var/named/example.com.db", Dynamic: true},
		{Name: "other.net", Type: "master", Path: "/var/named/other.net.db", Dynamic: true},
	}, Keys: []named.Key{{Name: "goddns-key", Algorithm: "hmac-sha256"}}}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	admin := login(t, h)
	csrf := h.csrfFor("admin")
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "add", "name": "alice", "pass": "alicepass1", "role": "user"}, admin)
	if rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "grant", "name": "alice", "zone": "example.com"}, admin); rr.Code != http.StatusSeeOther {
		t.Fatalf("grant: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "grant", "name": "alice", "zone": "typo.example"}, admin); rr.Code != http.StatusBadRequest {
		t.Fatalf("grant of an unserved zone: %d", rr.Code)
	}
	if rr := do(h, "GET", "/users", "127.0.0.1:1", nil, admin); !strings.Contains(rr.Body.String(), `name="zone" value="example.com"`) {
		t.Fatal("users page doesn't show the grant with its revoke form")
	}

	alice := loginAs(t, h, "alice", "alicepass1")
	home := do(h, "GET", "/", "127.0.0.1:1", nil, alice).Body.String()
	if !strings.Contains(home, `/zone?name=example.com`) || strings.Contains(home, "other.net") {
		t.Fatal("home doesn't list exactly the granted zone")
	}
	zones := do(h, "GET", "/zones", "127.0.0.1:1", nil, alice)
	body := zones.Body.String()
	if zones.Code != http.StatusOK || !strings.Contains(body, "example.com") || strings.Contains(body, "other.net") ||
		strings.Contains(body, "goddns-key") || strings.Contains(body, "/var/named") {
		t.Fatalf("zones page leaks beyond the grant (%d):\n%s", zones.Code, body)
	}
	if rr := do(h, "GET", "/zone?name=other.net", "127.0.0.1:1", nil, alice); rr.Code != http.StatusForbidden {
		t.Fatalf("ungranted zone view: %d", rr.Code)
	}
	if rr := do(h, "GET", "/zone?name=example.com", "127.0.0.1:1", nil, alice); rr.Code == http.StatusForbidden {
		t.Fatal("granted zone view refused")
	}
	ac := h.csrfFor("alice")
	if rr := do(h, "POST", "/ddns/add", "127.0.0.1:1", map[string]string{"csrf": ac, "fqdn": "cam.other.net", "zone": "other.net"}, alice); rr.Code != http.StatusForbidden {
		t.Fatalf("DDNS add in an ungranted zone: %d", rr.Code)
	}
	if rr := do(h, "POST", "/ddns/add", "127.0.0.1:1", map[string]string{"csrf": ac, "fqdn": "cam.example.com", "zone": "example.com"}, alice); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "cam.example.com") {
		t.Fatalf("DDNS add in the granted zone: %d", rr.Code)
	}
	if home := do(h, "GET", "/", "127.0.0.1:1", nil, alice).Body.String(); !strings.Contains(home, "cam.example.com") {
		t.Fatal("home doesn't list the user's DDNS record")
	}
	// revoking ends access at once (no session change needed)
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "revoke", "name": "alice", "zone": "example.com"}, admin)
	if rr := do(h, "GET", "/zone?name=example.com", "127.0.0.1:1", nil, alice); rr.Code != http.StatusForbidden {
		t.Fatalf("after revoke: %d", rr.Code)
	}
}

func TestAccountAPITokens(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	admin := login(t, h)
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": h.csrfFor("admin"), "op": "add", "name": "fay", "pass": "faypass123", "role": "user"}, admin)
	fay := loginAs(t, h, "fay", "faypass123")
	csrf := h.csrfFor("fay")
	page := do(h, "GET", "/account", "127.0.0.1:1", nil, fay).Body.String()
	if !strings.Contains(page, `value="ddns:write"`) || strings.Contains(page, `value="users:admin"`) {
		t.Fatal("account page offers scopes beyond the user role")
	}
	rr := do(h, "POST", "/account/apitoken", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "add", "name": "ci", "scope": "zones:read", "expires": "30"}, fay)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "gdapi_") {
		t.Fatalf("create: %d", rr.Code)
	}
	if again := do(h, "GET", "/account", "127.0.0.1:1", nil, fay).Body.String(); strings.Contains(again, "gdapi_") {
		t.Fatal("the token was shown a second time")
	}
	rr = do(h, "POST", "/account/apitoken", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "add", "name": "x", "scope": "users:admin"}, fay)
	if rr.Code != 400 {
		t.Fatalf("admin scope for a user: %d", rr.Code)
	}
	toks, _ := h.svc.APITokens(service.Actor{User: "fay", Role: service.RoleUser}, "fay")
	if len(toks) != 1 {
		t.Fatalf("tokens: %+v", toks)
	}
	if rr := do(h, "POST", "/account/apitoken", "127.0.0.1:1", map[string]string{"op": "revoke", "id": fmt.Sprint(toks[0].ID)}, fay); rr.Code != 400 {
		t.Fatalf("revoke without csrf: %d", rr.Code)
	}
	if rr := do(h, "POST", "/account/apitoken", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "revoke", "id": fmt.Sprint(toks[0].ID)}, fay); rr.Code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", rr.Code)
	}
}

func TestUsersPageCustomerLink(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	admin := login(t, h)
	csrf := h.csrfFor("admin")
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "add", "name": "kim", "pass": "kimpass123", "role": "user"}, admin)
	page := do(h, "GET", "/users", "127.0.0.1:1", nil, admin).Body.String()
	if !strings.Contains(page, `name="op" value="link"`) {
		t.Fatal("no link form")
	}
	if rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "link", "name": "kim", "client": "whmcs:842"}, admin); rr.Code != http.StatusSeeOther {
		t.Fatalf("link: %d %s", rr.Code, rr.Body.String())
	}
	if page := do(h, "GET", "/users", "127.0.0.1:1", nil, admin).Body.String(); !strings.Contains(page, "whmcs:842") || !strings.Contains(page, `value="unlink"`) {
		t.Fatal("link not shown")
	}
	if rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "link", "name": "kim", "client": "bad"}, admin); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad client: %d", rr.Code)
	}
	if rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "unlink", "name": "kim"}, admin); rr.Code != http.StatusSeeOther {
		t.Fatalf("unlink: %d", rr.Code)
	}
}

// The users page keeps a row to its facts and puts every change in one
// Actions menu per login: each op the handler takes is still there, the
// menus are exclusive <details> (no script), and the page stays usable for
// an admin row too (no name/customer forms for an admin).
func TestUsersPageActionsMenu(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	admin := login(t, h)
	csrf := h.csrfFor("admin")
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "add", "name": "kim", "pass": "kimpass123", "role": "user"}, admin)
	page := do(h, "GET", "/users", "127.0.0.1:1", nil, admin).Body.String()
	for _, op := range []string{"grant", "assign", "link", "role", "disable", "passwd", "del", "add"} {
		if !strings.Contains(page, `name="op" value="`+op+`"`) {
			t.Errorf("op %s missing from the users page", op)
		}
	}
	// one menu per login: admin + kim
	if n := strings.Count(page, `<details class="menu" name="user-actions">`); n != 2 {
		t.Errorf("menus: %d, want 2", n)
	}
	if strings.Count(page, `name="op" value="link"`) != 1 {
		t.Error("the link form is for a user login only")
	}
	if strings.Count(page, "<script") != strings.Count(page, `<script src="/static/`) {
		t.Error("inline script on the users page")
	}
}
