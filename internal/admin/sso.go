package admin

import (
	"log"
	"net/http"

	"github.com/chrismfz/goddns/internal/service"
)

// handleSSO is GET /sso?t=<token>: a one-time sign-on link the billing system
// asked for (POST /api/v1/sso). A valid, unused, unexpired token signs the
// browser in as its customer login (a normal session; whoever was signed in
// here is replaced) and lands on the home page; anything else is the login
// page with a note. The token is spent either way.
func (h *Handler) handleSSO(w http.ResponseWriter, r *http.Request, peer string) {
	w.Header().Set("Referrer-Policy", "no-referrer") // the token is in this URL
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	login, err := h.svc.SSOTake(r.URL.Query().Get("t"))
	if err != nil {
		if !service.IsInvalid(err) {
			log.Printf("admin: sso: %v", err)
		}
		renderStatus(w, http.StatusForbidden, loginTmpl, map[string]any{"Version": h.version, "Note": "That sign-on link has expired or was already used. Open it again from your client area, or sign in below."})
		return
	}
	if err := h.auth.SignInAs(r, login, "whmcs"); err != nil {
		log.Printf("admin: sso sign-in %s: %v", login, err)
		renderStatus(w, http.StatusForbidden, loginTmpl, map[string]any{"Version": h.version, "Note": "Sign-on failed. Sign in below."})
		return
	}
	h.audit(login, peer, "sso-login via=whmcs")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
