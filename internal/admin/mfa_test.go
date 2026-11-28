package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/accounts/acctest"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

const (
	mfaHost   = "admin.myip.gr"
	mfaOrigin = "https://admin.myip.gr"
)

// mfaHandler is newHandler with passkeys on and require_mfa as given.
func mfaHandler(t *testing.T, requireMFA bool) *Handler {
	t.Helper()
	c := mkConfig(t, "")
	c.Admin.RequireMFA = requireMFA
	st, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h := New(func() *config.Config { return c }, st, acctest.ManagerFor(t, mfaHost, mfaOrigin),
		[]byte("0123456789abcdef0123456789abcdef"), "test")
	if err := h.svc.Accounts.Create("admin", "s3cretpass", accounts.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	return h
}

// client is a browser: one session cookie, JSON posts from this UI's origin.
type client struct {
	t      *testing.T
	h      *Handler
	cookie *http.Cookie
}

func (c *client) req(method, path string, body any) *httptest.ResponseRecorder {
	c.t.Helper()
	var rd *bytes.Reader
	if raw, ok := body.([]byte); ok {
		rd = bytes.NewReader(raw)
	} else {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", mfaOrigin)
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	rr := httptest.NewRecorder()
	c.h.ServeHTTP(rr, r)
	for _, ck := range rr.Result().Cookies() {
		if ck.Name == sessionCookie {
			c.cookie = ck
		}
	}
	return rr
}

func (c *client) ok(method, path string, body any) map[string]any {
	c.t.Helper()
	rr := c.req(method, path, body)
	if rr.Code != http.StatusOK {
		c.t.Fatalf("%s %s: %d %s", method, path, rr.Code, rr.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return out
}

func (c *client) get(path string) *httptest.ResponseRecorder {
	return do(c.h, "GET", path, "127.0.0.1:1", nil, c.cookie)
}

// An admin without a second factor only reaches the account page (to set
// one up) until it does; with require_mfa = false nothing is forced.
func TestAdminMFARequiredGate(t *testing.T) {
	h := mfaHandler(t, true)
	c := &client{t: t, h: h}
	c.ok("POST", "/auth/login", map[string]string{"username": "admin", "password": "s3cretpass"})
	for _, p := range []string{"/", "/users", "/zones", "/logs"} {
		if rr := c.get(p); rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/account" {
			t.Fatalf("%s without MFA: %d %s", p, rr.Code, rr.Header().Get("Location"))
		}
	}
	rr := c.get("/account")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Set up two-factor sign-in to continue") ||
		!strings.Contains(rr.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("account page: %d", rr.Code)
	}

	off := mfaHandler(t, false)
	c2 := &client{t: t, h: off}
	c2.ok("POST", "/auth/login", map[string]string{"username": "admin", "password": "s3cretpass"})
	if rr := c2.get("/"); rr.Code != http.StatusOK {
		t.Fatalf("require_mfa = false: %d", rr.Code)
	}
}

func secretOf(t *testing.T, uri string) string {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil || u.Query().Get("secret") == "" {
		t.Fatalf("otpauth uri %q", uri)
	}
	return u.Query().Get("secret")
}

// The whole TOTP life: enrol (QR + confirm), recovery codes, the gate lifts,
// the next login asks for a code, a recovery code works once, and an admin
// can't turn MFA off under require_mfa — another admin's reset can.
func TestTOTPEnrolAndLogin(t *testing.T) {
	h := mfaHandler(t, true)
	c := &client{t: t, h: h}
	c.ok("POST", "/auth/login", map[string]string{"username": "admin", "password": "s3cretpass"})

	if rr := c.req("POST", "/me/security/mfa/totp/enroll/start", map[string]string{"password": "wrong"}); rr.Code == http.StatusOK {
		t.Fatal("enrolment must re-check the password")
	}
	start := c.ok("POST", "/me/security/mfa/totp/enroll/start", map[string]string{"password": "s3cretpass"})
	if qr, _ := start["qr"].(string); !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("no QR data URL: %v", start["qr"])
	}
	secret := secretOf(t, start["otpauth_uri"].(string))
	code, _ := totp.GenerateCode(secret, time.Now())
	c.ok("POST", "/me/security/mfa/totp/enroll/confirm", map[string]string{"code": code})
	codes := c.ok("POST", "/me/security/recovery-codes/regenerate", map[string]string{"password": "s3cretpass"})["codes"].([]any)
	if len(codes) < 5 {
		t.Fatalf("recovery codes: %v", codes)
	}
	if rr := c.get("/"); rr.Code != http.StatusOK {
		t.Fatalf("gate should lift after enrolment: %d", rr.Code)
	}
	if rr := c.req("POST", "/me/security/mfa/disable", map[string]string{"password": "s3cretpass"}); rr.Code != http.StatusForbidden {
		t.Fatalf("an admin must not turn off its own MFA under require_mfa: %d", rr.Code)
	}

	// Next login: password, then the authenticator code (the next step's
	// code — the one used to confirm can't be replayed).
	c2 := &client{t: t, h: h}
	if out := c2.ok("POST", "/auth/login", map[string]string{"username": "admin", "password": "s3cretpass"}); out["mfa_required"] != true {
		t.Fatalf("login without asking for MFA: %v", out)
	}
	if rr := c2.get("/"); rr.Code != http.StatusSeeOther {
		t.Fatalf("a password alone must not open the UI: %d", rr.Code)
	}
	if rr := c2.req("POST", "/auth/login/mfa/verify", map[string]string{"method": "totp", "code": "000000"}); rr.Code == http.StatusOK {
		t.Fatal("a wrong code was accepted")
	}
	next, _ := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
	c2.ok("POST", "/auth/login/mfa/verify", map[string]string{"method": "totp", "code": next})
	if rr := c2.get("/"); rr.Code != http.StatusOK {
		t.Fatalf("after the code: %d", rr.Code)
	}

	// A recovery code works once.
	rc := codes[0].(string)
	for i, want := range []int{http.StatusOK, http.StatusUnauthorized} {
		c3 := &client{t: t, h: h}
		c3.ok("POST", "/auth/login", map[string]string{"username": "admin", "password": "s3cretpass"})
		if rr := c3.req("POST", "/auth/login/mfa/verify", map[string]string{"method": "recovery_code", "code": rc}); rr.Code != want {
			t.Fatalf("recovery code use %d: %d", i+1, rr.Code)
		}
	}

	// Another admin resets it (lost phone): the next login needs no code.
	h.svc.Accounts.Create("other", "otherpass1", accounts.RoleAdmin)
	if err := h.svc.UserResetMFA(adminActor("other"), "admin"); err != nil {
		t.Fatal(err)
	}
	c4 := &client{t: t, h: h}
	if out := c4.ok("POST", "/auth/login", map[string]string{"username": "admin", "password": "s3cretpass"}); out["mfa_required"] == true {
		t.Fatal("MFA still asked after a reset")
	}
}

// The security endpoints keep the login's CSRF guard.
func TestSecurityEndpointsRefuseCrossSite(t *testing.T) {
	h := mfaHandler(t, true)
	c := &client{t: t, h: h}
	c.ok("POST", "/auth/login", map[string]string{"username": "admin", "password": "s3cretpass"})
	r := httptest.NewRequest("POST", "/me/security/mfa/totp/enroll/start", strings.NewReader(`{"password":"s3cretpass"}`))
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Content-Type", "text/plain")
	r.AddCookie(c.cookie)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain: %d", rr.Code)
	}
	r = httptest.NewRequest("POST", "/me/security/mfa/totp/enroll/start", strings.NewReader(`{"password":"s3cretpass"}`))
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://evil.example")
	r.AddCookie(c.cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", rr.Code)
	}
	if rr := (&client{t: t, h: h}).req("POST", "/me/security/mfa/totp/enroll/start", map[string]string{"password": "s3cretpass"}); rr.Code == http.StatusOK {
		t.Fatal("no session, yet enrolment started")
	}
}

func adminActor(name string) service.Actor {
	return service.Actor{User: name, Peer: "local", Role: service.RoleAdmin}
}
