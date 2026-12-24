// Package server implements the HTTPS update endpoints:
//
//	/update/<token>            IP from connection, or ?ip= / ?myip=
//	/update/<token>/<ip>       path style
//	/nic/update                DynDNS2-compatible (router "Custom DDNS" clients)
//	/healthz
//
// Responses follow DynDNS2 conventions: good <ip>, nochg <ip>, badauth,
// nohost. nochg skips the DNS write entirely.
package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/store"
)

// Server reads its config and backend through accessor funcs so the serve
// loop can hot-swap them on config reload without restarting the listener.
type Server struct {
	Cfg     func() *config.Config
	Backend func() ddns.Backend
	Store   *store.Store
	GetCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)

	// API, when set, serves /api/v1/ on this listener (internal/api).
	API http.Handler

	// TokenAllowed decides whether a looked-up record's token may still be
	// used (service.DDNSTokenAllowed: a login-owned record needs its owner
	// active and holding the zone). false = refused (answered like a wrong
	// token); an error = couldn't decide (a server error). When TokenAllowed
	// is nil only records with no owner (admin/CLI) are accepted: fail closed.
	TokenAllowed func(store.Record) (bool, error)

	// Logf receives the per-request update-result lines (nil ⇒ log.Printf).
	Logf func(format string, a ...any)

	resMu      sync.Mutex
	resWindow  int64        // unix second of the current rate window
	resCount   int          // result lines logged in it
	resDropped int          // lines suppressed since the last summary
	now        func() int64 // test clock (unix seconds); nil ⇒ time.Now
}

// maxResultLinesPerSec caps the update-result lines an unauthenticated flood
// (a scanner trying tokens) can write at update_log = changes/all; the rest
// are counted and summarised in one line, so the log can't fill the disk.
const maxResultLinesPerSec = 20

func (s *Server) logf(format string, a ...any) {
	if s.Logf != nil {
		s.Logf(format, a...)
		return
	}
	log.Printf(format, a...)
}

// allowResult reports whether one more result line fits this second, and
// logs a summary of what the previous windows suppressed.
func (s *Server) allowResult() bool {
	now := time.Now().Unix()
	if s.now != nil {
		now = s.now()
	}
	s.resMu.Lock()
	defer s.resMu.Unlock()
	if now != s.resWindow {
		if s.resDropped > 0 {
			s.logf("update: %d result lines suppressed (more than %d/s)", s.resDropped, maxResultLinesPerSec)
			s.resDropped = 0
		}
		s.resWindow, s.resCount = now, 0
	}
	if s.resCount >= maxResultLinesPerSec {
		s.resDropped++
		return false
	}
	s.resCount++
	return true
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/update/", s.handleSimple)
	mux.HandleFunc("/nic/update", s.handleDynDNS2)
	if s.API != nil {
		mux.Handle("/api/v1/", s.API)
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	return mux
}

// Run blocks serving the DDNS endpoint on the listen address from the
// startup config: HTTPS, or plain HTTP with tls_mode = "none" (a TLS-
// terminating reverse proxy in front, on loopback or a unix socket — config
// validation allows nothing else).
func (s *Server) Run() error {
	cfg := s.Cfg()
	ln, err := Listen(cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Printf("goddns listening on %s (tls=%s dns=%s key=%s)",
		cfg.Listen, cfg.TLSMode, cfg.DNSServer, cfg.TSIGName)
	if cfg.TLSMode == config.TLSNone {
		log.Printf("tls_mode = \"none\": serving plain HTTP on %s — TLS must be terminated by the reverse proxy in front; "+
			"its X-Forwarded-For names the client", cfg.Listen)
		if ignored := cfg.IgnoredTLSSettings(); len(ignored) > 0 {
			log.Printf("WARNING: tls_mode = \"none\" ignores %s — no certificate is loaded, issued or renewed",
				strings.Join(ignored, ", "))
		}
		return srv.Serve(ln)
	}
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.GetCert}
	// ServeTLS with empty paths -> uses GetCertificate.
	return srv.ServeTLS(ln, "", "")
}

// Listen opens the DDNS listener: "unix:<path>" is a unix socket (a stale
// socket file from a previous run is replaced; anything else at the path is
// refused), mode 0666 — a local proxy must be able to connect, and plain
// HTTP on loopback is just as reachable from the host; the token still
// guards every update. Anything else is a TCP address.
func Listen(cfg *config.Config) (net.Listener, error) {
	path, ok := cfg.UnixListen()
	if !ok {
		return net.Listen("tcp", cfg.Listen)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("listen %s: exists and is not a socket", path)
		}
		// Only a DEAD socket is stale: if something answers, another goddns
		// is serving it, and unlinking it would leave that one unreachable.
		if c, err := net.DialTimeout("unix", path, 500*time.Millisecond); err == nil {
			c.Close()
			return nil, fmt.Errorf("listen %s: in use (another goddns is serving it)", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("listen %s: remove stale socket: %w", path, err)
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		if errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("%w — the packaged unit (ProtectSystem=strict) can only create the socket under /run/goddns-serve/", err)
		}
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, fmt.Errorf("listen %s: chmod: %w", path, err)
	}
	return ln, nil
}

// ClientIP is the caller's address as goddns resolves it (trusted proxies,
// tls_mode none), or nil when there is none; the API uses it for token CIDR
// checks, the auth-failure lockout and audit.
func (s *Server) ClientIP(r *http.Request) net.IP {
	ip, err := s.clientIP(r, "")
	if err != nil {
		return nil
	}
	return ip
}

// clientIP returns the source IP to register. Priority:
//  1. explicit override (param), validated
//  2. X-Forwarded-For, ONLY if the peer is a configured trusted proxy
//  3. the raw connection peer
func (s *Server) clientIP(r *http.Request, override string) (net.IP, error) {
	if override != "" {
		ip := net.ParseIP(strings.TrimSpace(override))
		if ip == nil {
			return nil, fmt.Errorf("invalid ip %q", override)
		}
		// RFC1918 is allowed (VPN/internal DDNS is a legitimate use), but
		// loopback/unspecified/multicast/link-local in a public record is
		// only ever a rebinding primitive — reject.
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return nil, fmt.Errorf("refusing non-routable ip %q", override)
		}
		return ip, nil
	}
	cfg := s.Cfg()
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	// With tls_mode = "none" the connection can only come from the local
	// reverse proxy (loopback or a unix socket, which has no peer IP), so it
	// is trusted to name the client. Spoofing it gains nothing a token
	// holder doesn't already have: ?myip= sets the IP explicitly anyway.
	proxied := cfg.TLSMode == config.TLSNone || (peer != nil && cfg.IsTrusted(peer))
	if proxied {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			// Walk right-to-left; first hop that is NOT a trusted proxy is the client.
			for i := len(parts) - 1; i >= 0; i-- {
				cand := net.ParseIP(strings.TrimSpace(parts[i]))
				if cand != nil && !cfg.IsTrusted(cand) {
					return cand, nil
				}
			}
		}
		// Behind our own reverse proxy the peer is the proxy, never the
		// client: falling back to it would point every record at 127.0.0.1
		// when the proxy doesn't send X-Forwarded-For.
		if cfg.TLSMode == config.TLSNone {
			return nil, fmt.Errorf("no client address: the reverse proxy must send X-Forwarded-For (or the client ?myip=)")
		}
	}
	if peer == nil {
		return nil, fmt.Errorf("could not determine client ip")
	}
	return peer, nil
}

// logResult writes one update-result line if update_log asks for it:
//
//	update result=badauth proto=simple peer=203.0.113.9 fqdn=- ip=-
//
// Never the token. Values the client chose (a bad ip=, a hostname=) are
// quoted so they can't split the line or forge fields.
func (s *Server) logResult(r *http.Request, proto, result string, rec *store.Record, ip, detail string) {
	// "good" keeps its historical "updated <fqdn> -> <ip>" line (logged at
	// every level but none), so existing log searches still match.
	lvl := s.Cfg().UpdateLog
	switch result {
	case "nochg":
		if lvl != config.UpdateLogAll {
			return
		}
	default: // badauth, badip, nohost, missing token ...
		if lvl != config.UpdateLogAll && lvl != config.UpdateLogChanges {
			return
		}
	}
	if !s.allowResult() {
		return
	}
	// peer is the client as goddns resolves it (X-Forwarded-For from a
	// trusted proxy), so a guesser behind the proxy is named, not the proxy;
	// via= carries the raw connection peer when it differs.
	raw, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		raw = r.RemoteAddr
	}
	peer := raw
	if c, err := s.clientIP(r, ""); err == nil && c.String() != raw {
		peer = c.String() + " via=" + raw
	}
	fqdn := "-"
	if rec != nil {
		fqdn = rec.FQDN
	}
	if ip == "" {
		ip = "-"
	}
	line := fmt.Sprintf("update result=%s proto=%s peer=%s fqdn=%s ip=%s", result, proto, peer, fqdn, ip)
	if detail != "" {
		line += " detail=" + strconv.Quote(detail)
	}
	s.logf("%s", line)
}

func (s *Server) doUpdate(rec store.Record, ip net.IP) (changed bool, err error) {
	if rec.LastIP == ip.String() {
		// nochg: skip the DNS write, but still record the check-in so the
		// dashboard's "last seen" reflects that the client is alive and
		// polling even when its IP is stable. Best-effort: a stamp failure
		// here must not turn a healthy nochg into an error to the client.
		if err := s.Store.MarkSeen(rec.ID); err != nil {
			log.Printf("warning: could not persist last-seen for %s "+
				"(check /var/lib/goddns ownership): %v", rec.FQDN, err)
		}
		return false, nil
	}
	if err := s.Backend().Update(rec.FQDN, rec.Zone, ip, rec.TTL); err != nil {
		return false, err
	}
	// The DNS update succeeded; persist last-seen for the dashboard/CLI.
	// A failure here is NOT fatal (DNS is already updated) but must be
	// surfaced: a silent write failure (e.g. a root-owned WAL when the
	// daemon runs as goddns) leaves the record permanently "changed", so
	// every poll re-writes DNS and the dashboard shows stale "never".
	if err := s.Store.MarkUpdated(rec.ID, ip.String()); err != nil {
		log.Printf("warning: DNS updated but could not persist last-seen for %s "+
			"(dashboard will show stale data; check /var/lib/goddns ownership — the "+
			"daemon runs as the goddns user): %v", rec.FQDN, err)
	}
	return true, nil
}

// maxAgentLen bounds the stored User-Agent.
const maxAgentLen = 120

// noteClient records who made an accepted update: the caller's address (the
// one the name gets may be another, ?myip=), the protocol and its
// User-Agent. Written only when it changed since the last call; best-effort,
// like last-seen.
func (s *Server) noteClient(r *http.Request, proto string, rec store.Record) {
	peer := ""
	if ip, err := s.clientIP(r, ""); err == nil {
		peer = ip.String()
	}
	agent := strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return '?'
		}
		return c
	}, strings.ToValidUTF8(r.UserAgent(), "?"))
	if rs := []rune(agent); len(rs) > maxAgentLen {
		agent = string(rs[:maxAgentLen])
	}
	if peer == rec.LastPeer && proto == rec.LastProto && agent == rec.LastAgent {
		return
	}
	if err := s.Store.MarkClient(rec.ID, peer, proto, agent); err != nil {
		log.Printf("warning: could not persist the client of %s: %v", rec.FQDN, err)
	}
}

// errTokenRefused marks a token that matched a record whose use is refused
// (its owner was disabled, deleted or lost the zone). Callers answer it
// exactly like a wrong token.
var errTokenRefused = errors.New("token refused")

// lookupToken finds the record a token updates and checks it may still be
// used. It returns store.ErrNotFound for a wrong token, errTokenRefused for
// a refused one, and any other error for a failure to decide.
func (s *Server) lookupToken(tok string) (store.Record, error) {
	rec, err := s.Store.Lookup(tok)
	if err != nil {
		return store.Record{}, err
	}
	if s.TokenAllowed == nil {
		if rec.Owner != "" {
			return store.Record{}, errTokenRefused
		}
		return rec, nil
	}
	ok, err := s.TokenAllowed(rec)
	if err != nil {
		return store.Record{}, err
	}
	if !ok {
		return store.Record{}, errTokenRefused
	}
	return rec, nil
}

func (s *Server) handleSimple(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/update/")
	rest = strings.Trim(rest, "/")
	if rest == "" {
		s.logResult(r, "simple", "notoken", nil, "", "")
		http.Error(w, "missing token", http.StatusBadRequest)
		return
	}
	segs := strings.SplitN(rest, "/", 2)
	token := segs[0]
	override := r.URL.Query().Get("ip")
	if override == "" {
		override = r.URL.Query().Get("myip")
	}
	if override == "" && len(segs) == 2 {
		override = segs[1]
	}

	rec, err := s.lookupToken(token)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, errTokenRefused) {
		s.logResult(r, "simple", "badauth", nil, "", "")
		http.Error(w, "badauth", http.StatusForbidden)
		return
	} else if err != nil {
		http.Error(w, "911", http.StatusInternalServerError)
		s.logf("lookup error: %v", err)
		return
	}

	ip, err := s.clientIP(r, override)
	if err != nil {
		s.logResult(r, "simple", "badip", &rec, "", err.Error())
		http.Error(w, "badip", http.StatusBadRequest)
		return
	}

	changed, err := s.doUpdate(rec, ip)
	if err != nil {
		s.logf("update %s -> %s failed: %v", rec.FQDN, ip, err)
		http.Error(w, "dnserr", http.StatusBadGateway)
		return
	}
	s.noteClient(r, "simple", rec)
	status := "nochg"
	if changed {
		status = "good"
		if s.Cfg().UpdateLog != config.UpdateLogNone {
			s.logf("updated %s -> %s", rec.FQDN, ip)
		}
	} else {
		s.logResult(r, "simple", "nochg", &rec, ip.String(), "")
	}
	fmt.Fprintf(w, "%s %s\n", status, ip)
}

// handleDynDNS2 implements the de-facto DynDNS2 update protocol so off-the-shelf
// router DDNS clients can be pointed straight at this server.
func (s *Server) handleDynDNS2(w http.ResponseWriter, r *http.Request) {
	// Token may arrive as Basic-auth password (username ignored) or ?token=.
	token := r.URL.Query().Get("token")
	if token == "" {
		if _, pass, ok := r.BasicAuth(); ok {
			token = pass
		}
	}
	if token == "" {
		s.logResult(r, "dyndns2", "badauth", nil, "", "no token")
		fmt.Fprintln(w, "badauth")
		return
	}
	rec, err := s.lookupToken(token)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) && !errors.Is(err, errTokenRefused) {
			// Couldn't decide (the account store failed): a temporary
			// server error, not "badauth" — a router told badauth may stop
			// retrying, and the token isn't wrong.
			s.logf("lookup error: %v", err)
			fmt.Fprintln(w, "911")
			return
		}
		s.logResult(r, "dyndns2", "badauth", nil, "", "")
		fmt.Fprintln(w, "badauth")
		return
	}
	// Optional hostname check: if supplied it must match the token's FQDN.
	if h := r.URL.Query().Get("hostname"); h != "" && store.FQDN(h) != rec.FQDN {
		s.logResult(r, "dyndns2", "nohost", &rec, "", "hostname="+h)
		fmt.Fprintln(w, "nohost")
		return
	}

	override := r.URL.Query().Get("myip")
	ip, err := s.clientIP(r, override)
	if err != nil {
		s.logResult(r, "dyndns2", "badip", &rec, "", err.Error())
		fmt.Fprintln(w, "badip")
		return
	}
	changed, err := s.doUpdate(rec, ip)
	if err != nil {
		s.logf("dyndns2 update %s -> %s failed: %v", rec.FQDN, ip, err)
		fmt.Fprintln(w, "dnserr 911")
		return
	}
	s.noteClient(r, "dyndns2", rec)
	if changed {
		if s.Cfg().UpdateLog != config.UpdateLogNone {
			s.logf("updated %s -> %s", rec.FQDN, ip)
		}
		fmt.Fprintf(w, "good %s\n", ip)
	} else {
		s.logResult(r, "dyndns2", "nochg", &rec, ip.String(), "")
		fmt.Fprintf(w, "nochg %s\n", ip)
	}
}
