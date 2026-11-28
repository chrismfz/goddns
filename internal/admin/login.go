package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// One-step login: user, password and the authenticator code (or a recovery
// code) in ONE request. goauth's own flow is two steps, and its first answer
// ("password OK, now the code") tells whoever is guessing passwords that one
// was right, without them ever holding the phone. Here both steps run inside
// this request and every failure — unknown user, wrong password, disabled
// account, missing or wrong code, a second-factor rate limit — gets the SAME
// answer, status, body and cookie alike, so a correct password is never
// distinguishable from a wrong one. Only the first step's rate limit (429)
// is answered as such: goauth applies it before checking the password, so it
// reveals nothing about it.

const loginFailed = "invalid username, password or code"

var sixDigits = regexp.MustCompile(`^[0-9]{6}$`)

type loginForm struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (h *Handler) handleAuthLogin(w http.ResponseWriter, r *http.Request, peer string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Login CSRF: a cross-site page must not sign the victim's browser into
	// another account (see jsonGuard).
	if !h.jsonGuard(w, r, peer) {
		return
	}
	var f loginForm
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&f); err != nil {
		h.loginFail(w, r, peer, "bad-request")
		return
	}
	user := strings.TrimSpace(f.Username)

	// Step 1: the password (goauth: rate limit, argon2id, audit).
	pw := h.step(r, h.auth.LoginHandler(), map[string]string{"username": user, "password": f.Password})
	if pw.status == http.StatusTooManyRequests {
		h.audit("?", peer, "login-throttled")
		copyResponse(w, pw)
		return
	}
	var first struct {
		Username    string `json:"username"`
		MFARequired bool   `json:"mfa_required"`
	}
	_ = json.Unmarshal(pw.body.Bytes(), &first)
	if pw.status != http.StatusOK {
		h.loginFail(w, r, peer, "password")
		return
	}
	if !first.MFARequired {
		// No second factor on this login: the password alone signs in (an
		// admin under require_mfa is then sent to set one up). A code typed
		// anyway is ignored.
		h.audit(first.Username, peer, "login-ok")
		copyResponse(w, pw)
		return
	}

	// Step 2: the code, in the same session goauth just marked pending.
	code := strings.ReplaceAll(strings.TrimSpace(f.Code), " ", "")
	if code == "" {
		h.loginFail(w, r, peer, "no-code")
		return
	}
	method := "recovery_code"
	if sixDigits.MatchString(code) {
		method = "totp"
	}
	mfa := h.step(r, h.auth.LoginMFAVerifyHandler(), map[string]string{"method": method, "code": code})
	if mfa.status == http.StatusTooManyRequests {
		h.loginFail(w, r, peer, "code-throttled") // answered like any failure: only a right password gets here
		return
	}
	if mfa.status != http.StatusOK {
		h.loginFail(w, r, peer, "code")
		return
	}
	var done struct {
		Username string `json:"username"`
	}
	_ = json.Unmarshal(mfa.body.Bytes(), &done)
	h.audit(done.Username, peer, "login-ok method=%s", method)
	copyResponse(w, mfa)
}

// step runs one goauth login handler on r's session with a JSON body of
// its own, capturing the response (the session lives in r's context, so the
// next step sees what this one stored).
func (h *Handler) step(r *http.Request, next http.Handler, body any) *bufferWriter {
	b, _ := json.Marshal(body)
	req := r.Clone(r.Context())
	req.Body = io.NopCloser(bytes.NewReader(b))
	req.ContentLength = int64(len(b))
	req.Header.Set("Content-Type", "application/json")
	buf := &bufferWriter{header: http.Header{}, status: http.StatusOK}
	next.ServeHTTP(buf, req)
	return buf
}

// loginFail answers every failed login the same way and ends whatever the
// attempt left in the session (a password-verified, code-pending login must
// not survive, and destroying it on every path keeps even the cookie the
// same). The reason only reaches goddns's own log; goauth's auth_log has
// the exact outcome.
func (h *Handler) loginFail(w http.ResponseWriter, r *http.Request, peer, reason string) {
	_ = h.auth.Destroy(r)
	h.audit("?", peer, "login-failed")
	h.loginReasons(reason)
	writeJSONError(w, http.StatusUnauthorized, loginFailed)
}

// loginReasons is a test hook (nil in production): it sees why a login
// failed, which the HTTP answer deliberately hides.
func (h *Handler) loginReasons(reason string) {
	if h.onLoginFail != nil {
		h.onLoginFail(reason)
	}
}
