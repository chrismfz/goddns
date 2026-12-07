package admin

import (
	"net/http"
	"strings"
	"testing"
)

func TestSSOLink(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, ""))
	admin := login(t, h)
	csrf := h.csrfFor("admin")
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "add", "name": "kim", "pass": "kimpass123", "role": "user"}, admin)
	do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "link", "name": "kim", "client": "whmcs:842"}, admin)
	tok, err := h.svc.SSOIssue(adminActor("admin"), "kim", "whmcs:842")
	if err != nil {
		t.Fatal(err)
	}
	rr := do(h, "GET", "/sso?t="+tok, "127.0.0.1:1", nil, nil)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("sso: %d %v", rr.Code, rr.Header())
	}
	var sess *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.MaxAge >= 0 && c.Value != "" {
			sess = c
		}
	}
	if sess == nil {
		t.Fatal("no session cookie")
	}
	home := do(h, "GET", "/", "127.0.0.1:1", nil, sess)
	if home.Code != 200 || !strings.Contains(home.Body.String(), "kim") {
		t.Fatalf("home as kim: %d", home.Code)
	}
	// the user-role session reaches no admin page
	if rr := do(h, "GET", "/users", "127.0.0.1:1", nil, sess); rr.Code != http.StatusForbidden {
		t.Fatalf("users page: %d", rr.Code)
	}
	// spent; garbage: the login page with a note, no session
	for _, q := range []string{tok, "nope", ""} {
		rr := do(h, "GET", "/sso?t="+q, "127.0.0.1:1", nil, nil)
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "expired or was already used") {
			t.Fatalf("%q: %d", q, rr.Code)
		}
	}
}
