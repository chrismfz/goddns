package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"rsc.io/qr"

	"github.com/chrismfz/goauth"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/service"
)

// Second factors. goauth does the work — TOTP enrolment and recovery codes,
// each re-checking the password — behind its JSON
// endpoints under /me/security/; the account page drives them with one
// small script (security.js). goddns adds three things around them:
//   - the same login-CSRF guard as the login (JSON body, this UI's Origin);
//   - a QR code for the authenticator app, rendered here as a data: URL so
//     the secret never travels in a URL;
//   - the admin MFA policy: under require_mfa an admin can't remove its own
//     second factor (another admin can reset it).

// securityMux is goauth's self-service security routes.
func (h *Handler) securityMux() http.Handler {
	mux := http.NewServeMux()
	h.auth.RegisterMeSecurityRoutes(mux)
	return mux
}

// jsonGuard refuses a POST that isn't JSON from this UI (login CSRF and
// friends: a cross-site form can't send application/json without a CORS
// preflight, and a browser's Origin must be this UI).
func (h *Handler) jsonGuard(w http.ResponseWriter, r *http.Request, peer string) bool {
	if r.Method != http.MethodPost {
		return true
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && !h.sameOrigin(o) {
		h.audit("?", peer, "refused cross-origin=%q path=%s", o, r.URL.Path)
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}

// serveSecurity handles /me/security/*.
func (h *Handler) serveSecurity(w http.ResponseWriter, r *http.Request, peer string) {
	if !h.jsonGuard(w, r, peer) {
		return
	}
	h.auth.Require()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.serveSecurityAuthed(w, r, peer)
	})).ServeHTTP(w, r)
}

func (h *Handler) serveSecurityAuthed(w http.ResponseWriter, r *http.Request, peer string) {
	var u string
	gu, ok := goauth.UserFromContext(r.Context())
	if ok {
		u = gu.Username
	}
	switch r.URL.Path {
	case "/me/security/mfa/totp/enroll/start":
		h.totpEnrollWithQR(w, r)
		return
	case "/me/security/mfa/disable":
		if ok && h.mfaRequiredFor(u) {
			writeJSONError(w, http.StatusForbidden, "admins must keep a second factor here (require_mfa) — another admin can reset it on the users page")
			return
		}
	}
	rec := &loginRecorder{ResponseWriter: w, status: http.StatusOK}
	h.secMux.ServeHTTP(rec, r)
	if r.Method == http.MethodPost && rec.status == http.StatusOK && ok {
		h.audit(u, peer, "account-security %s", strings.TrimPrefix(r.URL.Path, "/me/security/"))
	}
}

// totpEnrollWithQR runs goauth's enrolment start and adds the QR code of
// its otpauth:// URI (a PNG data: URL; img-src data: is allowed).
func (h *Handler) totpEnrollWithQR(w http.ResponseWriter, r *http.Request) {
	buf := &bufferWriter{header: http.Header{}, status: http.StatusOK}
	h.secMux.ServeHTTP(buf, r)
	if buf.status != http.StatusOK {
		copyResponse(w, buf)
		return
	}
	var resp map[string]any
	if err := json.Unmarshal(buf.body.Bytes(), &resp); err != nil {
		copyResponse(w, buf)
		return
	}
	if uri, _ := resp["otpauth_uri"].(string); uri != "" {
		if code, err := qr.Encode(uri, qr.M); err == nil {
			resp["qr"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

// mfaRequiredFor reports whether login name must hold a second factor:
// an admin, while [admin] require_mfa is on (the default).
func (h *Handler) mfaRequiredFor(name string) bool {
	if !h.cfg().Admin.RequireMFA {
		return false
	}
	p, _, ok := h.svc.Lookup(name)
	return ok && p.Role == service.RoleAdmin
}

// mfaMissing reports whether name must enrol a second factor before using
// the UI (fail closed: an unreadable account counts as missing it).
func (h *Handler) mfaMissing(name string) bool {
	if !h.mfaRequiredFor(name) {
		return false
	}
	f, err := h.factors(name)
	return err != nil || !f.TOTP
}

func (h *Handler) factors(name string) (accounts.Factors, error) {
	return accounts.Store{U: h.auth.Users}.Factors(name)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// bufferWriter captures a whole response (for rewriting a small JSON body).
type bufferWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferWriter) Header() http.Header         { return b.header }
func (b *bufferWriter) WriteHeader(code int)        { b.status = code }
func (b *bufferWriter) Write(p []byte) (int, error) { return b.body.Write(p) }

func copyResponse(w http.ResponseWriter, b *bufferWriter) {
	for k, v := range b.header {
		w.Header()[k] = v
	}
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body.Bytes())
}
