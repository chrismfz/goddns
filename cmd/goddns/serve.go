package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/admin"
	"github.com/chrismfz/goddns/internal/api"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/filewatch"
	"github.com/chrismfz/goddns/internal/history"
	"github.com/chrismfz/goddns/internal/proxy"
	"github.com/chrismfz/goddns/internal/server"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
	"github.com/chrismfz/goddns/internal/tlsmgr"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

// runtime is the hot-swappable bundle the request handlers read through an
// atomic pointer: a config edit is picked up by the cfm-style polling loop
// below and swapped in without dropping the listener.
type runtime struct {
	cfg     *config.Config
	backend ddns.Backend
}

// tlsSource is what buildTLS hands back: the handshake callback plus, in
// acme mode, the ability to bring new hostnames under management at reload.
type tlsSource struct {
	getCert    func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	manage     func(context.Context, []string) error // nil outside acme mode
	setAllowed func([]string)                        // nil outside hybrid mode; updates the on-demand allowlist
	status     func(string) tlsmgr.CertStatus        // nil outside hybrid mode; a host's certificate, for the proxy page
	alpn       bool                                  // the proxy listener answers TLS-ALPN-01 (offers acme-tls/1)
}

// logTarget owns one hot-swappable log file (log_file / access_log in the
// config). Empty path = the fallback (stderr/journald for the main log,
// merged-into-main for the access log). Rotation is handled by the shipped
// logrotate config with copytruncate, so no reopen signal is needed.
type logTarget struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

// swap opens path and returns (writer, changed). nil writer with
// changed=true means "path cleared, revert to the fallback".
func (t *logTarget) swap(path string) (*os.File, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if path == t.path {
		return nil, false, nil
	}
	var f *os.File
	if path != "" {
		var err error
		f, err = os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			return nil, false, err
		}
	}
	if t.f != nil {
		t.f.Close()
	}
	t.f, t.path = f, path
	return f, true, nil
}

var (
	mainLogTarget   logTarget
	accessLogTarget logTarget
)

func applyLogConfig(cfg *config.Config) error {
	if f, changed, err := mainLogTarget.swap(cfg.LogFile); err != nil {
		return fmt.Errorf("log_file %s: %w", cfg.LogFile, err)
	} else if changed {
		if f == nil {
			log.SetOutput(os.Stderr)
		} else {
			log.SetOutput(f)
		}
	}
	if f, changed, err := accessLogTarget.swap(cfg.AccessLog); err != nil {
		return fmt.Errorf("access_log %s: %w", cfg.AccessLog, err)
	} else if changed {
		if f == nil {
			proxy.SetAccessLogger(nil)
		} else {
			proxy.SetAccessLogger(log.New(f, "", log.LstdFlags))
		}
	}
	return nil
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConf, "config file")
	fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal("%v", err)
	}
	if err := applyLogConfig(cfg); err != nil {
		fatal("%v", err)
	}
	backend, err := ddns.NewRFC2136(cfg.DNSServer, cfg.TSIGName, cfg.TSIGAlgo, cfg.TSIGSecret)
	if err != nil {
		fatal("%v", err)
	}

	var cur atomic.Pointer[runtime]
	cur.Store(&runtime{cfg: cfg, backend: backend})

	st := openStore(cfg)
	defer st.Close()

	// Zone history poller (read-only): snapshots zones on SOA-serial change.
	// Self-disables when history_interval <= 0, re-checked at reload.
	go (&history.Poller{Cfg: func() *config.Config { return cur.Load().cfg }, Store: st}).Run(context.Background())

	src, err := buildTLS(cfg)
	if err != nil {
		fatal("%v", err)
	}

	go pruneActivity(st)
	srv := &server.Server{
		Cfg:     func() *config.Config { return cur.Load().cfg },
		Backend: func() ddns.Backend { return cur.Load().backend },
		Store:   st,
		GetCert: src.getCert,
	}
	// Logins, sessions and second factors live in goauth (auth.db,
	// sessions.db, mfa.key next to goddns.db). Opened even without the admin
	// UI: every API token belongs to a login.
	// If the auth store can't open (a corrupt auth.db or mfa.key), DDNS,
	// the proxy and zone serving don't depend on it: they keep running, and
	// only the admin UI and API tokens are off until it's fixed.
	am, err := tryOpenAccounts(cfg)
	var acct service.Accounts
	if err != nil {
		log.Printf("ERROR: %v — the admin UI and API tokens are DISABLED until this is fixed; DDNS keeps running", err)
	} else {
		defer am.Close()
		a := accounts.Store{U: am.Users}
		acct = a
		migrateLegacyUsers(cfg, st, a)
	}
	if len(cfg.Admin.Users) > 0 {
		log.Printf("WARNING: goddns.conf [admin] users is no longer used (logins live in goauth's auth.db) — " +
			"remove the line; `goddns user list` shows the logins")
	}

	// Machine API (/api/v1/) on the same listener, over the same service
	// layer as the admin UI: same role/grant rules, same audit lines.
	apiSvc := service.New(func() *config.Config { return cur.Load().cfg }, st)
	apiSvc.Accounts = acct
	insightsState := service.NewInsightsState() // the page and the API share it
	apiSvc.ShareInsights(insightsState)
	// Automatic Insights checks of the zones served here ([insights]
	// auto_hours), for "needs a look"; they fill the shared cache too.
	go apiSvc.RunZoneInsights(context.Background())
	if cfg.ProxyEnabled { // vhost endpoints only where the proxy (and so proxy.d/) is in use
		apiSvc.ConfPath = *cfgPath
		apiSvc.Reload = func() { _ = syscall.Kill(os.Getpid(), syscall.SIGHUP) }
	}
	srv.API = api.New(apiSvc, srv.ClientIP).Mux()
	// A login-owned DDNS token works only while its owner (in goauth) is
	// active and holds the zone: the service decides at each use.
	srv.TokenAllowed = apiSvc.DDNSTokenAllowed

	var px *proxy.Proxy
	var cm *consoleManager
	if cfg.ProxyEnabled {
		px = proxy.New()
		if err := px.Update(cfg); err != nil {
			fatal("proxy: %v", err)
		}
		var adminH http.Handler
		if cfg.Admin.Enabled && am == nil {
			log.Printf("ERROR: admin UI not started: the account store (goauth) didn't open")
		}
		if cfg.Admin.Enabled && am != nil {
			secret, err := admin.LoadSecret(filepath.Join(filepath.Dir(cfg.DBPath), "admin.secret"))
			if err != nil {
				fatal("admin secret: %v", err)
			}
			ah := admin.New(func() *config.Config { return cur.Load().cfg }, st, am, secret, Version)
			// Live per-host proxy traffic counters for the dashboard panel.
			ah.SetProxyStats(px.Stats)
			if src.status != nil {
				ah.SetCertStatus(src.status)
			}
			ah.ShareInsights(insightsState)
			// Let the admin UI manage proxy.d/ vhost fragments, and reload
			// immediately after a write (SIGHUP, same path the poll uses).
			ah.EnableVhostEditing(*cfgPath, func() {
				_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
			})
			adminH = ah
			for _, ah := range cfg.Admin.Hosts {
				log.Printf("admin UI enabled at https://%s%s", ah, cfg.ProxyListen)
			}
			if cfg.ZonedSocket != "" {
				if _, err := os.Stat(cfg.ZonedSocket); err != nil {
					log.Printf("WARNING: zoned_socket %s: %v — static-zone edits and zone create/delete from the UI "+
						"will fail until goddns-zoned runs (systemctl enable --now goddns-zoned), or set zoned_socket = \"\"",
						cfg.ZonedSocket, err)
				}
			}
			if prob := zonemgr.EditableFileProblem(cfg.EditableZonesFile); prob != "" {
				log.Printf("WARNING: editable_zones_file %s: %s — zones listed there are NOT editable from the UI until fixed",
					cfg.EditableZonesFile, prob)
			}
			if cfg.Admin.Serves(tlsmgr.NormName(cfg.PublicHost)) {
				// Browsers scope cookies by host, not port: the session cookie
				// also reaches every other web service on this name.
				log.Printf("note: the admin UI shares public_host %s — its session cookie is also sent to any "+
					"other web service on that name (any port, e.g. a Webmin on :10000). If one runs "+
					"there, give the admin its own name: [admin] host = \"admin.<domain>\"", tlsmgr.NormName(cfg.PublicHost))
			}
			if ok, err := ah.Service().HasAdminLogin(); err == nil && !ok {
				log.Printf("WARNING: admin UI has no enabled admin login. Create one: goddns user add <name> -role admin")
			}
			// With admins required to use an authenticator, a login reachable
			// from anywhere is the normal setup (password + code, rate-limited);
			// without it, say so.
			if len(cfg.Admin.Allow) == 0 && len(cfg.Admin.BasicAuth) == 0 && !cfg.Admin.RequireMFA {
				log.Printf("WARNING: admin has no 'allow' CIDR list, no 'basic_auth' and require_mfa = false — " +
					"a password alone opens the admin UI from anywhere (login throttling is on); set " +
					"require_mfa = true, or allow / basic_auth for an internet-facing host")
			}
		}
		go runProxy(cfg, px, src, adminH, srv.Handler())
		cm = newConsoleManager(cfg, px, src)
		cm.sync(cfg.ConsolePorts())
		go runTrafficFlusher(px, st)
	}

	go reloadLoop(*cfgPath, &cur, px, src, cm)

	if err := srv.Run(); err != nil {
		fatal("server: %v", err)
	}
}

func buildTLS(cfg *config.Config) (*tlsSource, error) {
	switch cfg.TLSMode {
	case config.TLSACME:
		var extra []string
		if cfg.ProxyEnabled {
			extra = cfg.ProxyHosts()
		}
		a, err := tlsmgr.NewACME(context.Background(), tlsmgr.ACMEOptions{
			Domain:       cfg.ACMEDomain,
			ExtraDomains: extra,
			Email:        cfg.ACMEEmail,
			CA:           cfg.ACMECA,
			Storage:      cfg.ACMEStorage,
			DNSServer:    cfg.DNSServer,
			TSIGName:     cfg.ACMETSIGName,
			TSIGAlgo:     cfg.ACMETSIGAlgo,
			TSIGSecret:   cfg.ACMETSIGSecret,
		})
		if err != nil {
			return nil, err
		}
		return &tlsSource{getCert: a.GetCertificate, manage: a.Manage}, nil
	case config.TLSHybrid:
		// Static file cert is the base; ACME on-demand is the gated fallback.
		// A bad file pair shouldn't kill TLS if ACME can still serve, so a load
		// failure degrades to ACME-only with a warning rather than a fatal.
		f, err := tlsmgr.NewFiles(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			log.Printf("hybrid: file cert unusable (%v) — relying on ACME on-demand", err)
			f = nil
		}
		h := tlsmgr.NewHybrid(f)
		h.SetAllowed(hybridNames(cfg))
		acmeOn := false
		if cfg.ACMETSIGSecret == "" {
			log.Printf("hybrid: ACME fallback disabled (no acme_tsig_secret / tsig_secret) — " +
				"serving the file cert only until a TSIG secret is set")
		} else {
			a, err := tlsmgr.NewACME(context.Background(), tlsmgr.ACMEOptions{
				Domain:     cfg.ACMEDomain,
				Email:      cfg.ACMEEmail,
				CA:         cfg.ACMECA,
				Storage:    cfg.ACMEStorage,
				DNSServer:  cfg.DNSServer,
				TSIGName:   cfg.ACMETSIGName,
				TSIGAlgo:   cfg.ACMETSIGAlgo,
				TSIGSecret: cfg.ACMETSIGSecret,
				OnDemand:   true,
				Decide:     h.Decide,
				// our own names (the file cert's, acme_domain) by DNS-01 as
				// before; any other listed name — a customer's domain that
				// points here — by TLS-ALPN-01 on the proxy listener
				UseDNS01: func(n string) bool {
					return h.FileCovers(n) || (cfg.ACMEDomain != "" && tlsmgr.NormName(n) == tlsmgr.NormName(cfg.ACMEDomain))
				},
				TLSALPNListen: cfg.ProxyListen,
			})
			if err != nil {
				log.Printf("hybrid: ACME fallback disabled (%v) — serving the file cert only", err)
			} else {
				h.SetACME(a)
				acmeOn = true
			}
		}
		return &tlsSource{getCert: h.GetCertificate, setAllowed: h.SetAllowed, status: h.Status, alpn: acmeOn}, nil
	case config.TLSNone:
		// plain HTTP behind a reverse proxy; proxy_enabled is refused with
		// it, so nothing here ever asks for a certificate
		return &tlsSource{}, nil
	default: // config.TLSFiles (validated in config.Load)
		f, err := tlsmgr.NewFiles(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		return &tlsSource{getCert: f.GetCertificate}, nil
	}
}

// hybridNames is the on-demand allowlist for tls_mode = hybrid: every name
// goddns already knows about and would legitimately terminate TLS for. Any SNI
// outside this set is refused an ACME order (the public-listener rate-limit
// guard). Recomputed on each reload so new proxy hosts become eligible.
func hybridNames(cfg *config.Config) []string {
	set := map[string]struct{}{}
	add := func(s string) {
		if s = tlsmgr.NormName(s); s != "" {
			set[s] = struct{}{}
		}
	}
	if cfg.ProxyEnabled {
		for _, h := range cfg.ProxyHosts() {
			add(h)
		}
	}
	add(cfg.ACMEDomain)
	add(cfg.PublicHost)
	if cfg.Admin.Enabled {
		for _, ah := range cfg.Admin.Hosts {
			add(ah)
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// migrateLegacyUsers moves the logins of goddns.db's old users table into
// goauth on the first start of this version (idempotent: an existing goauth
// login is left alone, the old table is kept for a rollback).
func migrateLegacyUsers(cfg *config.Config, st *store.Store, acct accounts.Store) {
	svc := service.New(func() *config.Config { return cfg }, st)
	svc.Accounts = acct
	res, err := svc.MigrateLegacyUsers(st)
	if err != nil {
		log.Printf("WARNING: moving logins to goauth: %v (the ones done so far stay)", err)
	}
	for _, r := range res {
		switch r.Action {
		case "migrated":
			log.Printf("login %s moved to goauth (same password)", r.Name)
		case "needs-password":
			log.Printf("WARNING: login %s moved to goauth WITHOUT a usable password (its old bcrypt hash can't be "+
				"verified by goauth) — set one: goddns user passwd %s", r.Name, r.Name)
		}
	}
}

// machineTimeout bounds a machine request on the HTTPS listener, as the DDNS
// listener's ReadTimeout/WriteTimeout do there.
const machineTimeout = 30 * time.Second

// machinePath: what the DDNS listener serves for machines — the JSON API and
// the DDNS update endpoints (dyndns2 /nic/update, the simple /update/).
func machinePath(p string) bool {
	return p == "/api/v1" || strings.HasPrefix(p, "/api/v1/") || p == "/nic/update" || strings.HasPrefix(p, "/update/")
}

// frontHandler routes the HTTPS listener: the admin UI is a built-in vhost
// (requests for any of its names go to it, everything else to the reverse
// proxy), and on those same names the machine paths (machinePath) go to the
// DDNS listener's own handler, so curl/routers/WHMCS need no :8245. They go
// ahead of the UI's gates (allowlist, Basic, sessions): each authenticates
// itself (token, scopes, per-token CIDR, lockout), and a Basic gate would
// fight them for the Authorization header. A proxied vhost's paths stay its
// upstream's.
func frontHandler(admin config.AdminConfig, px, adminH, machineH http.Handler) http.Handler {
	if adminH == nil {
		return px
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if admin.Serves(host) {
			if machineH != nil && machinePath(r.URL.Path) {
				// the DDNS listener's 30 s limits (this listener has none:
				// consoles stream), so a slow client can't hold a request open
				rc := http.NewResponseController(w)
				_ = rc.SetReadDeadline(time.Now().Add(machineTimeout))
				_ = rc.SetWriteDeadline(time.Now().Add(machineTimeout))
				machineH.ServeHTTP(w, r)
				// a kept-alive HTTP/1 connection keeps a deadline into its next
				// request (this server sets no WriteTimeout to reset it): clear
				_ = rc.SetReadDeadline(time.Time{})
				_ = rc.SetWriteDeadline(time.Time{})
				return
			}
			adminH.ServeHTTP(w, r)
			return
		}
		px.ServeHTTP(w, r)
	})
}

// noPlainAPI keeps the plain-HTTP listener from redirecting goddns' own API
// and DDNS calls (the admin UI's names): a token must not travel in clear,
// and a redirect would only teach a client that it works. It answers 403,
// telling to use https. A proxied vhost's paths keep their redirect.
func noPlainAPI(admin config.AdminConfig, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if admin.Enabled && admin.Serves(host) && machinePath(r.URL.Path) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"HTTPS only: use https://"}` + "\n"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// runProxy blocks serving the reverse-proxy listener; fatal on exit, same
// contract as the DDNS listener. The optional plain-HTTP redirect listener
// is a convenience: failure to bind logs and is otherwise ignored.
func runProxy(cfg *config.Config, px *proxy.Proxy, src *tlsSource, adminH, machineH http.Handler) {
	handler := frontHandler(cfg.Admin, px, adminH, machineH)
	if cfg.ProxyRedirectListen != "" {
		httpsPort := "443"
		if _, p, err := net.SplitHostPort(cfg.ProxyListen); err == nil {
			httpsPort = p
		}
		go func() {
			rs := &http.Server{
				Addr:              cfg.ProxyRedirectListen,
				Handler:           noPlainAPI(cfg.Admin, px.RedirectHandler(httpsPort)),
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       2 * time.Minute,
			}
			if err := rs.ListenAndServe(); err != nil {
				log.Printf("proxy redirect listener (%s) failed: %v — continuing without it",
					cfg.ProxyRedirectListen, err)
			}
		}()
	}
	ps := &http.Server{
		Addr:              cfg.ProxyListen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// No WriteTimeout: BMC console sessions are long-lived streams.
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: src.getCert,
		},
	}
	if src.alpn {
		// the CA's TLS-ALPN-01 validation negotiates "acme-tls/1"; h2 and
		// http/1.1 are what the server would offer on its own
		ps.TLSConfig.NextProtos = []string{"h2", "http/1.1", tlsmgr.ACMETLS1}
	}
	log.Printf("goddns proxy listening on %s (%d hosts)", cfg.ProxyListen, len(cfg.Proxy))
	if err := ps.ListenAndServeTLS("", ""); err != nil {
		fatal("proxy server: %v", err)
	}
}

// consoleManager owns the TLS listeners that carry BMC virtual-console (KVM)
// streams. Each listens on a port from console_ports and hands accepts to the
// proxy's SNI-routed splicer. The set of listeners is reconciled on every config
// reload (sync): a newly-added port opens immediately and a removed one closes —
// no restart needed. Established console sessions on a closed port keep running
// (only the accepting socket is closed). sync runs only on the reload goroutine
// (and once at startup before it begins), so active needs no lock.
type consoleManager struct {
	bindHost string
	px       *proxy.Proxy
	open     func(port int) (net.Listener, error) // injectable for tests
	active   map[int]net.Listener
}

func newConsoleManager(cfg *config.Config, px *proxy.Proxy, src *tlsSource) *consoleManager {
	host, _, err := net.SplitHostPort(cfg.ProxyListen)
	if err != nil {
		host = "" // a bare ":443"-style listen address has no host part
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: src.getCert}
	return &consoleManager{
		bindHost: host,
		px:       px,
		open: func(port int) (net.Listener, error) {
			return tls.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)), tlsCfg)
		},
		active: map[int]net.Listener{},
	}
}

// sync opens listeners for ports not yet active and closes those no longer wanted.
func (m *consoleManager) sync(ports []int) {
	want := make(map[int]bool, len(ports))
	for _, p := range ports {
		want[p] = true
	}
	for p, ln := range m.active {
		if !want[p] {
			ln.Close()
			delete(m.active, p)
			log.Printf("console proxy on :%d closed (no longer in console_ports)", p)
		}
	}
	for _, p := range ports {
		if _, ok := m.active[p]; ok {
			continue
		}
		ln, err := m.open(p)
		if err != nil {
			log.Printf("console proxy on :%d failed to bind: %v — the console on that port won't work", p, err)
			continue
		}
		m.active[p] = ln
		log.Printf("goddns console proxy listening on %s:%d", m.bindHost, p)
		go m.accept(ln, p)
	}
}

func (m *consoleManager) accept(ln net.Listener, port int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return // listener closed (reload removed the port, or shutdown)
		}
		go m.px.ServeConsole(conn, port)
	}
}

// pruneActivity drops audited actions older than service.ActivityKeep, at
// start and once a day.
func pruneActivity(st *store.Store) {
	for {
		if err := st.AuditPrune(time.Now().Add(-service.ActivityKeep)); err != nil {
			log.Printf("activity prune: %v", err)
		}
		time.Sleep(24 * time.Hour)
	}
}

// runTrafficFlusher periodically persists the proxy's in-memory traffic
// counters to the store so per-day/per-month history survives restarts. It
// writes only the DELTA since the last flush into the current UTC day's row, so
// a process restart (which resets the in-memory counters to 0, and this map
// with them) simply resumes accumulating — the already-persisted days are
// untouched. At most one flush-interval of counters is lost on a hard kill.
func runTrafficFlusher(px *proxy.Proxy, st *store.Store) {
	type snap struct{ req, in, out int64 }
	last := map[string]snap{}
	flush := func() {
		day := time.Now().UTC().Format("2006-01-02")
		for _, s := range px.Stats() {
			prev := last[s.Host]
			dReq, dIn, dOut := s.Requests-prev.req, s.BytesIn-prev.in, s.BytesOut-prev.out
			if dReq <= 0 && dIn <= 0 && dOut <= 0 {
				last[s.Host] = snap{s.Requests, s.BytesIn, s.BytesOut} // advance (also covers a reset to lower)
				continue
			}
			if dReq < 0 {
				dReq = 0
			}
			if dIn < 0 {
				dIn = 0
			}
			if dOut < 0 {
				dOut = 0
			}
			if err := st.AddTraffic(s.Host, day, dReq, dIn, dOut); err != nil {
				log.Printf("traffic flush %s: %v — will retry", s.Host, err)
				continue // don't advance last; retry the delta next tick
			}
			last[s.Host] = snap{s.Requests, s.BytesIn, s.BytesOut}
		}
	}
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	ticks := 0
	for range t.C {
		flush()
		if ticks++; ticks >= 60*24 { // ~once a day at a 60s tick
			if err := st.PruneTraffic(400); err != nil {
				log.Printf("traffic prune: %v", err)
			}
			ticks = 0
		}
	}
}

// watchSig is a cheap signature of the side files the reload poll must track
// even though filewatch only hashes the main config file: the proxy.d/*.conf
// fragments and the tsig_keys_file. A change in either triggers a reload (so a
// `goddns rotate-key` is picked up by the running daemon automatically).
func watchSig(confPath string, cfg *config.Config) string {
	var b strings.Builder
	files, _ := config.FragmentFiles(filepath.Join(filepath.Dir(confPath), "proxy.d")) // sorted
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d\n", f, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	if cfg.TSIGKeysFile != "" {
		if fi, err := os.Stat(cfg.TSIGKeysFile); err == nil {
			fmt.Fprintf(&b, "tsig:%d:%d\n", fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return b.String()
}

// reloadLoop polls the config file (mtime+sha256, like cfm's main tick loop)
// and swaps the runtime bundle on change. SIGHUP forces an immediate check.
func reloadLoop(path string, cur *atomic.Pointer[runtime], px *proxy.Proxy, src *tlsSource, cm *consoleManager) {
	w := filewatch.New(path)
	w.Changed() // prime with the already-loaded state

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)

	// Proxy state is tracked separately from cur so that a failed apply
	// (route compile error, transient ACME failure) is retried on every
	// tick instead of being masked by the already-stored new config.
	appliedHosts := cur.Load().cfg.ProxyHosts()
	proxyDirty := false

	applyProxy := func(cfg *config.Config) {
		if px == nil {
			return
		}
		if !cfg.ProxyEnabled {
			// Fail-safe: flipping the knob off empties the table (all 404)
			// even though dropping the listener itself needs a restart.
			if len(appliedHosts) > 0 {
				_ = px.Update(&config.Config{})
				appliedHosts = nil
			}
			proxyDirty = false
			return
		}
		if err := px.Update(cfg); err != nil {
			log.Printf("proxy reload failed, keeping previous routes (will retry): %v", err)
			proxyDirty = true
			return
		}
		hosts := cfg.ProxyHosts()
		if src.manage != nil && !slices.Equal(hosts, appliedHosts) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			err := src.manage(ctx, hosts)
			cancel()
			if err != nil {
				log.Printf("acme: managing proxy hosts (will retry): %v", err)
				proxyDirty = true
				return
			}
		}
		appliedHosts = hosts
		proxyDirty = false
	}

	interval := time.Duration(cur.Load().cfg.ReloadInterval) * time.Second
	if interval <= 0 {
		interval = 20 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()

	// proxy.d/ fragments and the tsig key file aren't the watched file, so
	// track their signature separately and reload when it changes (matches
	// inline-edit ergonomics; picks up a key rotation automatically).
	lastSig := watchSig(path, cur.Load().cfg)

	for {
		select {
		case <-t.C:
			_, mainChanged := w.Changed()
			sig := watchSig(path, cur.Load().cfg)
			if !mainChanged && sig == lastSig {
				if proxyDirty {
					applyProxy(cur.Load().cfg)
				}
				continue
			}
			lastSig = sig
		case <-hup:
			log.Printf("SIGHUP: re-reading config")
			w.Changed() // refresh watcher state so the ticker doesn't re-fire
			lastSig = watchSig(path, cur.Load().cfg)
		}

		old := cur.Load()
		cfg, err := config.Load(path)
		if err != nil {
			log.Printf("config reload failed, keeping previous config: %v", err)
			continue
		}
		backend, err := ddns.NewRFC2136(cfg.DNSServer, cfg.TSIGName, cfg.TSIGAlgo, cfg.TSIGSecret)
		if err != nil {
			log.Printf("config reload failed, keeping previous config: %v", err)
			continue
		}
		if fields := cfg.NeedsRestart(old.cfg); len(fields) > 0 {
			log.Printf("config reloaded, but changes to %s need a restart to take effect",
				strings.Join(fields, ", "))
		}
		if err := applyLogConfig(cfg); err != nil {
			log.Printf("%v — keeping current log output", err)
		}

		applyProxy(cfg)

		// hybrid mode: a reload may have added/removed proxy hosts (or moved
		// the admin/public name), so refresh the on-demand allowlist.
		if src.setAllowed != nil {
			src.setAllowed(hybridNames(cfg))
		}

		// Open/close console-port listeners to match the new config — a port
		// added in the admin UI starts working without a restart.
		if cm != nil {
			cm.sync(cfg.ConsolePorts())
		}

		cur.Store(&runtime{cfg: cfg, backend: backend})
		log.Printf("config reloaded from %s", path)

		if d := time.Duration(cfg.ReloadInterval) * time.Second; d > 0 && d != interval {
			interval = d
			t.Reset(interval)
		}
	}
}
