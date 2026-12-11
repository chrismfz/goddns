package tlsmgr

import (
	"crypto/tls"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// certSource is the subset of a cert provider hybrid needs from ACME; kept an
// interface so tests can inject a fake without a live CA.
type certSource interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Hybrid serves the static file certificate whenever it covers the requested
// SNI and is in date, and falls back to ACME on-demand for any other name on
// the allowlist. It is the "tls_mode = hybrid" source:
//
//  1. file cert is valid and covers the name        -> serve it (free, instant)
//  2. else name is on the allowlist and ACME is set  -> ACME on-demand (cached)
//  3. else                                           -> file cert as a last
//     resort (a clear expired/mismatch error beats aborting the handshake)
//
// The allowlist is the security boundary: the proxy listener is public, so
// only names goddns already knows (proxy hosts / acme_domain / admin host /
// public_host) may trigger an ACME order. It is swapped atomically on reload.
type Hybrid struct {
	files *Files     // the static base; may be nil if the file pair won't load
	acme  certSource // ACME on-demand fallback; nil = files-only (degraded)
	allow atomic.Pointer[map[string]struct{}]

	// Backoff after a failed issuance: certmagic's on-demand path tries a new
	// order on every handshake, so a listed name that doesn't point here (a
	// customer domain saved before its record moved, or a scanner sending its
	// SNI) would otherwise burn the CA's failed-validation and new-order
	// limits, which are per account and also stop our other renewals.
	mu     sync.Mutex
	failed map[string]failState
	now    func() time.Time // tests
}

type failState struct {
	until time.Time
	wait  time.Duration
}

// Backoff bounds: the first retry after 10 minutes, doubling to 6 hours.
const (
	backoffFirst = 10 * time.Minute
	backoffMax   = 6 * time.Hour
)

// inBackoff reports whether name's last issuance failed recently.
func (h *Hybrid) inBackoff(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	f, ok := h.failed[name]
	return ok && h.now().Before(f.until)
}

// acmeHolds reports whether ACME has an in-date certificate for name in
// memory: serving it places no order, so the backoff doesn't apply (an obtain
// can finish after the handshake that started it gave up). Memory only, so a
// client looping on a backed-off name costs no disk reads; a backoff starts
// empty at each start, when certs on disk are loaded on first use anyway.
func (h *Hybrid) acmeHolds(name string) bool {
	c, ok := h.acme.(interface{ Holds(string) bool })
	return ok && c.Holds(name)
}

// noteResult records an ACME attempt for name: a failure starts or doubles
// its backoff, a success clears it.
func (h *Hybrid) noteResult(name string, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ok {
		delete(h.failed, name)
		return
	}
	f := h.failed[name]
	switch {
	case f.wait == 0:
		f.wait = backoffFirst
	case f.wait < backoffMax:
		f.wait = min(2*f.wait, backoffMax)
	}
	f.until = h.now().Add(f.wait)
	h.failed[name] = f
}

// NewHybrid builds a hybrid source over an optional file base. Call SetACME to
// attach the fallback and SetAllowed to seed the allowlist before serving.
func NewHybrid(files *Files) *Hybrid {
	h := &Hybrid{files: files, failed: map[string]failState{}, now: time.Now}
	empty := map[string]struct{}{}
	h.allow.Store(&empty)
	return h
}

// SetACME attaches (or clears) the ACME on-demand fallback.
func (h *Hybrid) SetACME(a certSource) { h.acme = a }

// SetAllowed replaces the set of names ACME on-demand may be invoked for.
// Names are normalised (lowercased, trailing dot stripped) to match SNI.
func (h *Hybrid) SetAllowed(names []string) {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		if n = NormName(n); n != "" {
			m[n] = struct{}{}
		}
	}
	h.allow.Store(&m)
	// A config change (a host saved or re-saved in the UI, a reload) is the
	// operator's "try again": forget the backoffs, one attempt per name.
	h.mu.Lock()
	h.failed = map[string]failState{}
	h.mu.Unlock()
}

// Decide is the gate handed to ACME's on-demand solver: nil = allowed.
func (h *Hybrid) Decide(name string) error {
	if h.allowed(name) {
		return nil
	}
	return fmt.Errorf("on-demand issuance for %q refused: not a configured host", name)
}

func (h *Hybrid) allowed(name string) bool {
	m := *h.allow.Load()
	_, ok := m[NormName(name)]
	return ok
}

// GetCertificate is plugged into tls.Config.GetCertificate.
func (h *Hybrid) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := NormName(hello.ServerName)

	// 0. A TLS-ALPN-01 validation from the CA (one protocol, "acme-tls/1"):
	//    only ACME can answer it, with the challenge certificate, and only for
	//    a name on the allowlist.
	if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == ACMETLS1 {
		if h.acme == nil || name == "" || !h.allowed(name) {
			return nil, fmt.Errorf("hybrid: no TLS-ALPN-01 challenge for %q", name)
		}
		return h.acme.GetCertificate(hello)
	}

	// 1. The static file cert, if it actually covers this name and is in date.
	if h.files != nil {
		if cert := h.files.matching(name, time.Now()); cert != nil {
			return cert, nil
		}
	}

	// 2. ACME on-demand, but only for names on the allowlist (the gate). The
	//    allowlist check here mirrors Decide so an off-list name never even
	//    reaches the solver.
	held := h.acme != nil && name != "" && h.allowed(name)
	if held && (!h.inBackoff(name) || h.acmeHolds(name)) {
		if cert, err := h.acme.GetCertificate(hello); err == nil && cert != nil {
			h.noteResult(name, true)
			return cert, nil
		} else if err != nil {
			h.noteResult(name, false)
			log.Printf("hybrid: ACME fallback for %q failed: %v (the last challenge's error; with TLS-ALPN-01 tried "+
				"first, its reason is in the journal; next try after a backoff, or on the next config reload)", name, err)
		}
	}

	// 3. Last resort: serve the file cert even if stale/mismatched (the client
	//    gets a clear certificate error rather than a dead handshake), else the
	//    ACME source, else fail.
	if h.files != nil {
		return h.files.GetCertificate(hello)
	}
	if h.acme != nil && !held {
		// an off-list name: certmagic's gate refuses an order, it may still
		// have a certificate to serve
		return h.acme.GetCertificate(hello)
	}
	if held {
		// a listed name ACME just failed for, or one in its backoff: never a
		// second order in the same handshake
		return nil, fmt.Errorf("hybrid: no certificate for %q yet (issuance failed; retrying after a backoff)", name)
	}
	return nil, fmt.Errorf("hybrid: no certificate source available for %q", name)
}

// ACMETLS1 is the ALPN protocol of the TLS-ALPN-01 challenge (RFC 8737). The
// proxy listener must offer it in NextProtos for the CA's validation to
// complete.
const ACMETLS1 = "acme-tls/1"

// FileCovers reports whether the static file certificate names name (its
// SANs, wildcards included), in date or not: those are our own names, whose
// _acme-challenge records the ACME key can write, so they use DNS-01.
func (h *Hybrid) FileCovers(name string) bool {
	if h.files == nil {
		return false
	}
	return h.files.covers(NormName(name))
}

// CertStatus is what the admin UI shows for one host's certificate.
type CertStatus struct {
	Source    string    // "file" (our certificate file), "acme" (Let's Encrypt), "" (none yet)
	Challenge string    // for acme, or the one a first visit would use: DNS-01 / TLS-ALPN-01
	NotAfter  time.Time // zero when there is no certificate yet
	Listed    bool      // on the allowlist: a certificate may be issued for it
	ACME      bool      // an ACME source is attached (without it nothing is ever issued)
	RetryAt   time.Time // issuance failed: the next try is after this (zero = none pending)
}

// acmeInfo is what Status needs from the ACME source (the real *ACME has it;
// test fakes may not).
type acmeInfo interface {
	Challenge(name string) string
	Expiry(name string) (time.Time, bool)
}

// Status reports how name's certificate is served now.
func (h *Hybrid) Status(name string) CertStatus {
	name = NormName(name)
	st := CertStatus{Listed: h.allowed(name), ACME: h.acme != nil}
	h.mu.Lock()
	if f, ok := h.failed[name]; ok && h.now().Before(f.until) {
		st.RetryAt = f.until
	}
	h.mu.Unlock()
	if h.files != nil {
		if c := h.files.matching(name, time.Now()); c != nil {
			st.Source, st.NotAfter = "file", h.files.notAfter()
			return st
		}
	}
	if ai, ok := h.acme.(acmeInfo); ok {
		st.Challenge = ai.Challenge(name)
		if na, ok := ai.Expiry(name); ok {
			st.Source, st.NotAfter = "acme", na
		}
	}
	return st
}

// NormName canonicalises a hostname for SNI/allowlist comparison: trimmed,
// lowercased, trailing dot stripped. Exported so callers building the allowlist
// (serve.go) normalise names exactly as the matcher does.
func NormName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}
