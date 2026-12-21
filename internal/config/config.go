// Package config loads /etc/goddns/goddns.conf (flat TOML, key = "value")
// and applies environment overrides for secrets. The serve loop re-loads it
// on change (cfm-style polling hot reload) — see cmd/goddns.
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/chrismfz/goddns/internal/tsig"
)

// TLS modes.
const (
	TLSFiles  = "files"  // cert_file/key_file from disk, hot-reloaded on renewal
	TLSACME   = "acme"   // self-issued Let's Encrypt cert via DNS-01 over RFC2136
	TLSHybrid = "hybrid" // file cert when it covers the SNI, else ACME on-demand (gated)
	// TLSNone serves the DDNS endpoint as plain HTTP for a reverse proxy in
	// front that terminates TLS (issue #60). The token is in the URL, so it
	// is only allowed on a unix socket or a loopback address, and not with
	// proxy_enabled (the built-in proxy and admin UI are TLS-only).
	TLSNone = "none"

	// UnixListenPrefix marks a unix-socket listen address:
	// listen = "unix:/run/goddns-serve/goddns.sock".
	UnixListenPrefix = "unix:"
)

// update_log levels: which DDNS update results get a log line. A failed
// DNS write is an application error and is logged at every level.
const (
	UpdateLogAll     = "all"     // every result, including nochg
	UpdateLogChanges = "changes" // everything except nochg: good, badauth, badip, nohost, ...
	UpdateLogUpdates = "updates" // only good (the IP changed) — the historical behaviour
	UpdateLogNone    = "none"    // no per-request results
)

// Config holds the server configuration. Secrets can be overridden by env
// (GODDNS_TSIG_SECRET, GODDNS_ACME_TSIG_SECRET) so they never have to live
// in the config file on disk.
type Config struct {
	Listen         string `toml:"listen"`          // e.g. ":8245" or "84.54.49.3:8245"
	DBPath         string `toml:"db_path"`         // SQLite token store
	ReloadInterval int    `toml:"reload_interval"` // config re-check period, seconds
	LogFile        string `toml:"log_file"`        // dedicated log file; empty = stderr/journald. Hot-swappable.
	AccessLog      string `toml:"access_log"`      // separate file for proxy-access lines; empty = into log_file. Hot-swappable.
	UpdateLog      string `toml:"update_log"`      // which DDNS update results are logged: all | changes | updates (default) | none. Hot-swappable.
	PublicHost     string `toml:"public_host"`     // hostname clients use to reach the DDNS endpoint (e.g. dns.example.com); fills the admin help snippets. Optional.
	NamedConf      string `toml:"named_conf"`      // path to named.conf for the read-only Zones view (default /etc/named.conf)

	// Zone history (Phase 1): the serve loop snapshots every master zone whose
	// SOA serial moved, for diff/rollback. Read-only (AXFR + SOA queries).
	HistoryInterval int `toml:"history_interval"` // poll period in seconds; 0 disables. Default 300.
	HistoryKeep     int `toml:"history_keep"`     // snapshots retained per zone. Default 50.

	// TLS
	TLSMode  string `toml:"tls_mode"`  // "files" or "acme"
	CertFile string `toml:"cert_file"` // files mode: TLS cert (fullchain)
	KeyFile  string `toml:"key_file"`  // files mode: TLS private key

	// ACME (tls_mode = "acme"): the DNS-01 challenge TXT record is written
	// through the same BIND via RFC2136, so no port 80/443 is ever needed.
	ACMEDomain     string `toml:"acme_domain"`      // certificate hostname, e.g. dns.example.com
	ACMEEmail      string `toml:"acme_email"`       // account contact (optional)
	ACMECA         string `toml:"acme_ca"`          // directory URL; empty = Let's Encrypt production
	ACMEStorage    string `toml:"acme_storage"`     // cert/account storage dir
	ACMETSIGName   string `toml:"acme_tsig_name"`   // defaults to tsig_name
	ACMETSIGAlgo   string `toml:"acme_tsig_algo"`   // defaults to tsig_algo
	ACMETSIGSecret string `toml:"acme_tsig_secret"` // defaults to tsig_secret; prefer env

	// DNS / TSIG (the DDNS update key)
	DNSServer    string `toml:"dns_server"`     // where to send the UPDATE, e.g. 127.0.0.1:53
	TSIGName     string `toml:"tsig_name"`      // key name as defined in named.conf
	TSIGAlgo     string `toml:"tsig_algo"`      // hmac-sha256 (default)
	TSIGSecret   string `toml:"tsig_secret"`    // base64; prefer env GODDNS_TSIG_SECRET
	TSIGKeysFile string `toml:"tsig_keys_file"` // goddns-owned key file, the single source of truth for the keyring (also included once by named.conf). When set it supplies tsig_name's secret/algo — no separate tsig_secret/env.

	// Trusted proxies: if the request comes from one of these CIDRs we honour
	// X-Forwarded-For. Leave empty when goddns is exposed directly (the safe
	// default), so the connection peer IP is always the client.
	TrustedProxies []string `toml:"trusted_proxies"`

	// Static zones the operator has enabled for goddns to edit IN PLACE
	// (Phase 4, file-as-truth). goddns only edits a static master zone listed
	// here — never a dynamic zone (those use RFC2136), a slave, a panel-managed
	// zone, or one not on this list. Set it yourself after `goddns zone enable`.
	EditableZones []string `toml:"editable_zones"`
	// The UI-managed part of that allowlist: a plain list (one zone per line)
	// written only by root — goddns-zoned for the admin UI, or `goddns zone
	// enable|disable`. Merged with editable_zones and the managed include.
	EditableZonesFile string `toml:"editable_zones_file"` // default /etc/goddns/editable-zones

	// Path to the goddns-zoned privileged-helper socket. When set, the admin web
	// UI sends static-zone edits to that root helper (which writes /var/named +
	// reloads) instead of writing the file itself — so the internet-facing daemon
	// never touches the zone directory. Empty = the daemon writes directly (needs
	// the perms; CLI editing as root is unaffected either way).
	ZonedSocket string `toml:"zoned_socket"`

	// Zones goddns creates and deletes (admin only). Their stanzas live in
	// ONE managed include — a plain named.conf fragment the operator includes
	// once from named.conf and may edit by hand — and their files in
	// managed_zone_dir. They are static master zones, editable in place
	// without listing them in editable_zones. goddns never edits named.conf.
	ManagedInclude string   `toml:"managed_include"`  // default /etc/named/goddns-zones.conf
	ManagedZoneDir string   `toml:"managed_zone_dir"` // default /var/named (files are <zone>.hosts)
	ZoneNS         []string `toml:"zone_ns"`          // default apex NS for a new zone (overridable per zone)
	ZoneHostmaster string   `toml:"zone_hostmaster"`  // SOA contact for a new zone, e.g. "admin.example.com" (default hostmaster.<zone>)

	// Reverse proxy mode: a second TLS listener that routes by SNI/Host to
	// internal upstreams (iDRAC, switches, anything without proper TLS).
	// Off by default — pure-DDNS deployments are unaffected.
	ProxyEnabled        bool                 `toml:"proxy_enabled"`
	ProxyListen         string               `toml:"proxy_listen"`          // e.g. ":443" (CAP_NET_BIND_SERVICE in the unit covers low ports)
	ProxyRedirectListen string               `toml:"proxy_redirect_listen"` // optional plain-HTTP listener (e.g. ":80") that 308-redirects to https
	Proxy               map[string]ProxyRule `toml:"proxy"`                 // host -> rule; hot-reloadable. Load moves disabled rules out, to ProxyDisabled
	ProxyDisabled       map[string]ProxyRule `toml:"-"`                     // rules with disabled = true: listed in the admin UI, never served
	ProxyNotes          []string             `toml:"-"`                     // what Load decided about proxy.d that an admin should see (shown on the proxy page)
	ProxyGuardDeny      []string             `toml:"proxy_guard_deny"`      // CIDRs a customer's (guarded) proxy host may never reach, on top of loopback/private/CGNAT/link-local: your own networks, whose services may trust this server's address
	proxyGuardNets      []*net.IPNet

	// Admin web UI: a built-in vhost on the proxy listener that shows the
	// DDNS records + proxy table + logs and allows DDNS token CRUD. Off by
	// default; this is high-value (can rewrite DNS), so it stacks CIDR
	// allow + optional HTTP Basic + a login session.
	Admin AdminConfig `toml:"admin"`

	// Insights (/insights, /api/v1/insights): who may check domains.
	Insights InsightsConfig `toml:"insights"`

	trustedNets []*net.IPNet
	tsigKeys    []tsig.Key
}

// TSIGKeys returns the keyring loaded from tsig_keys_file (empty if unset).
func (c *Config) TSIGKeys() []tsig.Key { return c.tsigKeys }

// AdminConfig configures the admin web UI (see internal/admin).
type AdminConfig struct {
	Enabled    bool     `toml:"enabled"`
	Host       string   `toml:"host"`        // vhost served on the proxy listener, e.g. admin.example.com (the primary name)
	Hosts      []string `toml:"hosts"`       // more names the UI answers on, e.g. ["dns.example.com"]; after Load: every name, the primary first
	Allow      []string `toml:"allow"`       // client CIDRs (a real filter, not obscurity); empty = anywhere
	BasicAuth  []string `toml:"basic_auth"`  // optional outer HTTP Basic gate ("user:bcrypt"); keeps scanners off the login form
	Users      []string `toml:"users"`       // DEPRECATED, not read: logins live in goauth (goddns user add); kept so an old config still loads (serve warns)
	SessionTTL int      `toml:"session_ttl"` // session lifetime in hours (default 8)
	RequireMFA bool     `toml:"require_mfa"` // admins must enrol an authenticator (TOTP) before using the UI; default true (set false to opt out)

	allowNets []*net.IPNet
}

// AllowNets returns the parsed admin allow CIDRs.
func (a *AdminConfig) AllowNets() []*net.IPNet { return a.allowNets }

// Serves reports whether host (a request's Host or an Origin's name) is one
// of the admin UI's names.
func (a *AdminConfig) Serves(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return host != "" && slices.Contains(a.Hosts, host)
}

// IsAllowed reports whether ip passes the admin CIDR allowlist. An empty
// list allows everyone (the operator relies on auth instead).
func (a *AdminConfig) IsAllowed(ip net.IP) bool {
	if len(a.allowNets) == 0 {
		return true
	}
	for _, n := range a.allowNets {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// InsightsConfig: Insights is always there for signed-in logins; public
// opens it (the page and the JSON) to anyone, within these limits. The admin
// UI's own gates (allow, basic_auth) still apply to the page.
type InsightsConfig struct {
	Public       bool     `toml:"public"`         // anyone may check, without signing in
	PerHour      int      `toml:"per_hour"`       // public checks per client address per hour (a cached report is free); 0 = no public checks
	TotalPerHour int      `toml:"total_per_hour"` // all public checks together per hour; 0 = no public checks
	CORS         []string `toml:"cors"`           // origins whose pages may read /api/v1/insights (e.g. "https://myip.gr")
	AutoHours    int      `toml:"auto_hours"`     // check every zone served here this often, for "needs a look"; 0 = off
}

// ProxyRule routes one public hostname to one internal upstream, or (with
// redirect) answers every request for it with a redirect to another URL.
type ProxyRule struct {
	Upstream       string   `toml:"upstream"`        // http(s)://ip-or-host[:port]; empty for a redirect host
	Redirect       string   `toml:"redirect"`        // redirect host: send visitors to this http(s) URL instead of proxying (a parked domain → the real site)
	RedirectCode   int      `toml:"redirect_code"`   // 301 (default, permanent), 302, 307 or 308
	KeepPath       bool     `toml:"keep_path"`       // redirect: append the request's path and query to the target
	UpstreamVerify bool     `toml:"upstream_verify"` // verify the upstream's TLS cert (default off: BMCs are self-signed)
	PreserveHost   bool     `toml:"preserve_host"`   // keep the inbound Host header instead of the upstream's
	BMCCompat      bool     `toml:"bmc_compat"`      // iDRAC/iLO mode: rewrite outbound Origin/Referer to the upstream and self-referential Location redirects back to this vhost, so a BMC that validates same-origin and emits absolute redirects to its own IP works through the proxy (its virtual console otherwise returns 400). Forces Host=upstream (ignores preserve_host).
	ConsolePorts   []int    `toml:"console_ports"`   // extra TLS ports to proxy for this host to the SAME upstream host (e.g. [5900] for an iDRAC8 HTML5 KVM; other BMCs use other ports). goddns opens a TLS listener per port, routes by SNI, and splices to upstream:port. Empty = none.
	Allow          []string `toml:"allow"`           // client CIDRs; empty = allow everyone (set it for BMCs!)
	RateLimit      int      `toml:"rate_limit"`      // max requests/sec per client IP (burst 2x); 0 = unlimited
	BasicAuth      []string `toml:"basic_auth"`      // "user:bcrypt-hash" entries (generate: goddns passwd); for clients on CGNAT/mobile where CIDRs can't work
	Disabled       bool     `toml:"disabled"`        // kept but not served: the name answers like an unknown host, its console ports close
	Guarded        bool     `toml:"guarded"`         // a customer's host (made by a user login's plan): its upstream is dialed only at a public address, never loopback, private, CGNAT or proxy_guard_deny (checked at each dial); no console_ports, bmc_compat or redirect
}

func defaults() Config {
	return Config{
		Listen:          ":8245",
		DBPath:          "/var/lib/goddns/goddns.db",
		ReloadInterval:  20,
		TLSMode:         TLSFiles,
		ACMEStorage:     "/var/lib/goddns/acme",
		DNSServer:       "127.0.0.1:53",
		TSIGName:        "ddns-update",
		TSIGAlgo:        "hmac-sha256",
		NamedConf:       "/etc/named.conf",
		HistoryInterval: 300,
		HistoryKeep:     50,
		Insights:        InsightsConfig{PerHour: 20, TotalPerHour: 300, AutoHours: 6},
		UpdateLog:       UpdateLogUpdates,
		ManagedInclude:  "/etc/named/goddns-zones.conf",
		ManagedZoneDir:  "/var/named",

		EditableZonesFile: "/etc/goddns/editable-zones",
	}
}

// Load reads the config file (missing file = pure defaults), applies env
// overrides and validates. Used both at startup and by the hot-reload loop.
func Load(path string) (*Config, error) {
	c := defaults()
	var md toml.MetaData // zero (nothing defined) when there is no file
	if path != "" {
		var err error
		md, err = toml.DecodeFile(path, &c)
		if err != nil {
			if !os.IsNotExist(err) {
				return nil, fmt.Errorf("config %s: %w", path, err)
			}
		} else if undec := md.Undecoded(); len(undec) > 0 {
			// Reject unrecognised keys loudly. The classic footgun is a
			// top-level key placed AFTER a [section] header, which TOML then
			// scopes into that section (e.g. proxy_enabled written under
			// [admin] becomes admin.proxy_enabled and is silently ignored).
			keys := make([]string, 0, len(undec))
			for _, k := range undec {
				keys = append(keys, k.String())
			}
			return nil, fmt.Errorf("config %s: unrecognised key(s): %s — in TOML every key "+
				"after a [section] header belongs to that section, so put top-level keys "+
				"(listen, proxy_enabled, proxy_listen, log_file, tsig_*, ...) ABOVE the first "+
				"[admin] or [proxy.\"...\"] section", path, strings.Join(keys, ", "))
		}
	}
	if v := os.Getenv("GODDNS_TSIG_SECRET"); v != "" {
		c.TSIGSecret = v
	}
	if v := os.Getenv("GODDNS_ACME_TSIG_SECRET"); v != "" {
		c.ACMETSIGSecret = v
	}

	// tsig_keys_file is the single source of truth when set: load the keyring
	// and take tsig_name's secret/algo from it (the file BIND also includes),
	// instead of a separate tsig_secret/env.
	if c.TSIGKeysFile != "" {
		keys, err := tsig.LoadFile(c.TSIGKeysFile)
		if err != nil {
			return nil, fmt.Errorf("tsig_keys_file %s: %w", c.TSIGKeysFile, err)
		}
		c.tsigKeys = keys
		k := tsig.Find(keys, c.TSIGName)
		if k == nil {
			return nil, fmt.Errorf("tsig_keys_file %s has no key %q (tsig_name)", c.TSIGKeysFile, c.TSIGName)
		}
		if k.Secret == "" {
			return nil, fmt.Errorf("tsig_keys_file %s: key %q has no secret", c.TSIGKeysFile, c.TSIGName)
		}
		c.TSIGSecret = k.Secret
		if k.Algo != "" {
			c.TSIGAlgo = k.Algo
		}
	}

	// ACME TSIG falls back to the main DDNS key. A dedicated key is better
	// (the DDNS key then never needs TXT grants), but one key works too.
	if c.ACMETSIGName == "" {
		c.ACMETSIGName = c.TSIGName
	}
	if c.ACMETSIGAlgo == "" {
		c.ACMETSIGAlgo = c.TSIGAlgo
	}
	if c.ACMETSIGSecret == "" {
		c.ACMETSIGSecret = c.TSIGSecret
	}

	c.TSIGName = canonKeyName(c.TSIGName)
	c.ACMETSIGName = canonKeyName(c.ACMETSIGName)

	if h := strings.TrimSpace(c.ZoneHostmaster); h != "" {
		h = strings.ToLower(strings.TrimSuffix(strings.ReplaceAll(h, "@", "."), "."))
		if !hostnameRe.MatchString(h) {
			return nil, fmt.Errorf("zone_hostmaster %q: give a mailbox like admin.example.com or admin@example.com", c.ZoneHostmaster)
		}
		c.ZoneHostmaster = h
	}

	c.UpdateLog = strings.ToLower(strings.TrimSpace(c.UpdateLog))
	switch c.UpdateLog {
	case UpdateLogAll, UpdateLogChanges, UpdateLogUpdates, UpdateLogNone:
	case "":
		c.UpdateLog = UpdateLogUpdates
	default:
		return nil, fmt.Errorf("update_log must be %q, %q, %q or %q (got %q)",
			UpdateLogAll, UpdateLogChanges, UpdateLogUpdates, UpdateLogNone, c.UpdateLog)
	}

	if strings.TrimSpace(c.Listen) == "" {
		return nil, fmt.Errorf("listen must not be empty (e.g. \":8245\")")
	}
	if strings.HasPrefix(c.Listen, UnixListenPrefix) && c.TLSMode != TLSNone {
		return nil, fmt.Errorf("listen %q: a unix socket needs tls_mode = \"none\" (TLS terminated by the proxy in front)", c.Listen)
	}
	switch c.TLSMode {
	case TLSNone:
		if c.ProxyEnabled {
			return nil, fmt.Errorf("tls_mode \"none\" can't be combined with proxy_enabled (the built-in proxy and admin UI are TLS-only)")
		}
		if err := plainListenOK(c.Listen); err != nil {
			return nil, err
		}
	case TLSFiles:
		if c.CertFile == "" || c.KeyFile == "" {
			return nil, fmt.Errorf("tls_mode \"files\" requires cert_file and key_file")
		}
	case TLSACME:
		if c.ACMEDomain == "" {
			return nil, fmt.Errorf("tls_mode \"acme\" requires acme_domain")
		}
	case TLSHybrid:
		// hybrid serves the static file cert whenever it covers the requested
		// name, and falls back to ACME on-demand for anything it doesn't. The
		// file pair is the base and is required; the ACME fallback degrades to
		// a warning (files-only) at startup if its TSIG secret isn't set.
		if c.CertFile == "" || c.KeyFile == "" {
			return nil, fmt.Errorf("tls_mode \"hybrid\" requires cert_file and key_file (the static base; ACME is the fallback)")
		}
	default:
		return nil, fmt.Errorf("tls_mode must be %q, %q, %q or %q (got %q)", TLSFiles, TLSACME, TLSHybrid, TLSNone, c.TLSMode)
	}

	for _, cidr := range c.TrustedProxies {
		_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies %q: %w", cidr, err)
		}
		c.trustedNets = append(c.trustedNets, n)
	}
	for _, cidr := range c.ProxyGuardDeny {
		_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			return nil, fmt.Errorf("proxy_guard_deny %q: %w", cidr, err)
		}
		c.proxyGuardNets = append(c.proxyGuardNets, n)
	}

	if c.ProxyListen == "" {
		c.ProxyListen = ":443"
	}
	// Merge drop-in proxy vhost fragments from proxy.d/ next to the config
	// file. Each fragment may contain ONLY [proxy."..."] sections; they are
	// validated together with the main file below, so a broken fragment fails
	// the whole load and the previous config stays live.
	if path != "" {
		if err := mergeProxyFragments(&c, filepath.Dir(path)); err != nil {
			return nil, err
		}
	}
	applyAutoDefaults(&c, md.IsDefined)
	// Normalise host keys (lowercase, no trailing dot) and validate rules so
	// a broken reload is rejected as a whole and the old config stays live.
	if len(c.Proxy) > 0 {
		norm := make(map[string]ProxyRule, len(c.Proxy))
		for host, rule := range c.Proxy {
			h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
			if h == "" || strings.ContainsAny(h, "/: \t") {
				return nil, fmt.Errorf("proxy: invalid hostname key %q", host)
			}
			if _, dup := norm[h]; dup {
				return nil, fmt.Errorf("proxy: duplicate hostname %q after normalisation", h)
			}
			if rule.Redirect != "" {
				if err := CheckRedirect(h, rule); err != nil {
					return nil, fmt.Errorf("proxy %q: %w", h, err)
				}
			} else if rule.RedirectCode != 0 || rule.KeepPath {
				return nil, fmt.Errorf("proxy %q: redirect_code and keep_path are for redirect hosts (set redirect, not upstream)", h)
			} else if u, err := url.Parse(rule.Upstream); err != nil || u.Host == "" || u.User != nil ||
				(u.Scheme != "http" && u.Scheme != "https") {
				return nil, fmt.Errorf("proxy %q: upstream must be http(s)://host[:port] (got %q)", h, rule.Upstream)
			}
			for _, cidr := range rule.Allow {
				if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
					return nil, fmt.Errorf("proxy %q: allow %q: %w", h, cidr, err)
				}
			}
			for _, cred := range rule.BasicAuth {
				user, hash, ok := strings.Cut(cred, ":")
				// bcrypt only — refuse anything that could be a plaintext
				// password pasted into the config by mistake.
				if !ok || user == "" || !strings.HasPrefix(hash, "$2") {
					return nil, fmt.Errorf("proxy %q: basic_auth entries must be \"user:bcrypt-hash\" (generate with: goddns passwd)", h)
				}
			}
			if rule.Guarded && (len(rule.ConsolePorts) > 0 || rule.BMCCompat || rule.Redirect != "") {
				return nil, fmt.Errorf("proxy %q: a guarded (customer) host has no console_ports, bmc_compat or redirect", h)
			}
			_, plPort, _ := net.SplitHostPort(c.ProxyListen)
			for _, p := range rule.ConsolePorts {
				if p < 1 || p > 65535 {
					return nil, fmt.Errorf("proxy %q: console_ports value %d out of range (1-65535)", h, p)
				}
				if fmt.Sprintf("%d", p) == plPort {
					return nil, fmt.Errorf("proxy %q: console_ports %d collides with proxy_listen", h, p)
				}
			}
			norm[h] = rule
		}
		// A disabled rule is validated like any other (a broken one still
		// fails the load), then kept apart: everything that serves reads
		// c.Proxy (routes, console ports, certificate names) and never sees it.
		c.Proxy, c.ProxyDisabled = map[string]ProxyRule{}, map[string]ProxyRule{}
		for h, rule := range norm {
			if rule.Disabled {
				c.ProxyDisabled[h] = rule
			} else {
				c.Proxy[h] = rule
			}
		}
	}

	if c.Insights.PerHour < 0 || c.Insights.TotalPerHour < 0 || c.Insights.AutoHours < 0 {
		return nil, fmt.Errorf("insights: per_hour, total_per_hour and auto_hours can't be negative")
	}
	for _, o := range c.Insights.CORS {
		if u, err := url.Parse(o); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.RawQuery != "" {
			return nil, fmt.Errorf("insights: cors %q must be an origin like https://www.example.com", o)
		}
	}
	if c.Admin.Enabled {
		if !c.ProxyEnabled {
			return nil, fmt.Errorf("admin requires proxy_enabled = true (it is served as a vhost on proxy_listen)")
		}
		// The UI's names: host (the primary: TOTP label, the future passkey
		// relying party) plus any extra hosts = [...]. No host: the first of
		// hosts, else public_host — the name clients already use for the
		// DDNS endpoint (the UI answers on proxy_listen, DDNS on listen —
		// distinct ports, same name and cert).
		norm := func(h string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".") }
		source := "host"
		if norm(c.Admin.Host) == "" {
			if len(c.Admin.Hosts) > 0 {
				c.Admin.Host, source = c.Admin.Hosts[0], "hosts"
			} else {
				c.Admin.Host, source = c.PublicHost, "public_host"
			}
		}
		c.Admin.Host = norm(c.Admin.Host)
		if c.Admin.Host == "" {
			return nil, fmt.Errorf("admin: set public_host (the UI is served there) or [admin] host")
		}
		all := []string{c.Admin.Host}
		for _, h := range c.Admin.Hosts {
			if h = norm(h); h != "" && !slices.Contains(all, h) {
				all = append(all, h)
			}
		}
		c.Admin.Hosts = all
		for i, h := range all {
			src := source
			if i > 0 {
				src = "hosts"
			}
			if strings.ContainsAny(h, "/: \t") {
				return nil, fmt.Errorf("admin: %s %q must be a bare hostname (e.g. dns.example.com)", src, h)
			}
			_, dup := c.Proxy[h]
			_, dupOff := c.ProxyDisabled[h]
			if dup || dupOff {
				return nil, fmt.Errorf("admin: %s %q also has a [proxy] rule — pick a distinct name", src, h)
			}
		}
		// [admin] users is no longer read (logins live in goauth) and isn't
		// validated, so a stale line can't stop goddns from starting; serve
		// warns while it is there. basic_auth is still the outer gate.
		for _, cred := range c.Admin.BasicAuth {
			user, hash, ok := strings.Cut(cred, ":")
			if !ok || user == "" || !strings.HasPrefix(hash, "$2") {
				return nil, fmt.Errorf("admin: basic_auth entries must be \"user:bcrypt-hash\" (generate with: goddns passwd)")
			}
			// '|' is the session field separator and whitespace is a footgun;
			// the username is everything before the first ':' so ':' is moot.
			if strings.ContainsAny(user, "| \t") {
				return nil, fmt.Errorf("admin: username %q must not contain '|' or whitespace", user)
			}
		}
		for _, cidr := range c.Admin.Allow {
			_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
			if err != nil {
				return nil, fmt.Errorf("admin: allow %q: %w", cidr, err)
			}
			c.Admin.allowNets = append(c.Admin.allowNets, n)
		}
		if c.Admin.SessionTTL <= 0 {
			c.Admin.SessionTTL = 8
		}
	}
	return &c, nil
}

// Defaults that depend on the rest of the config. Each applies only when
// the key is absent from goddns.conf — an explicit value, including false or
// "", always wins — so a config that sets them behaves exactly as before.
const (
	DefaultZonedSocket    = "/run/goddns/zoned.sock" // where goddns-zoned listens (its own default too)
	DefaultRedirectListen = ":80"
)

func applyAutoDefaults(c *Config, defined func(key ...string) bool) {
	// proxy_enabled: on when something needs the TLS listener — the admin UI
	// or at least one proxy vhost (goddns.conf or proxy.d/). Never with
	// tls_mode = "none" (that mode is for running behind another proxy).
	if !defined("proxy_enabled") {
		c.ProxyEnabled = c.TLSMode != TLSNone && (c.Admin.Enabled || len(c.Proxy) > 0)
	}
	// proxy_redirect_listen: the plain-HTTP -> HTTPS redirect, but only for
	// the standard https port (a proxy on :8443 doesn't claim :80 for itself).
	// A bind failure is logged and otherwise ignored, as before.
	if !defined("proxy_redirect_listen") && c.ProxyEnabled {
		if _, p, err := net.SplitHostPort(c.ProxyListen); err == nil && p == "443" {
			c.ProxyRedirectListen = DefaultRedirectListen
		}
	}
	// [admin] require_mfa: an admin login can do DNS-wide damage, so it
	// needs a second factor (TOTP) unless this is explicitly set to false.
	if !defined("admin", "require_mfa") {
		c.Admin.RequireMFA = true
	}
	// zoned_socket: the packaged daemon runs with ProtectSystem=strict and
	// can't write zone files itself, so static-zone and zone create/delete
	// writes go through the root helper by default. Set zoned_socket = "" to
	// have the daemon write directly (it then needs the rights).
	if !defined("zoned_socket") {
		c.ZonedSocket = DefaultZonedSocket
	}
}

// RedirectCodes are the statuses a redirect host may answer with.
var RedirectCodes = []int{301, 302, 307, 308}

// CheckRedirect validates a redirect host's rule: an absolute http(s) URL
// with a host, other than host itself (that would loop), no credentials or
// fragment, and none of the proxy-only settings.
func CheckRedirect(host string, r ProxyRule) error {
	u, err := url.Parse(strings.TrimSpace(r.Redirect))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("redirect must be an http(s)://host[/path] URL (got %q)", r.Redirect)
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("redirect %q: no credentials or #fragment", r.Redirect)
	}
	if strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") == host {
		return fmt.Errorf("redirect %q points back at %s itself", r.Redirect, host)
	}
	if r.Upstream != "" {
		return fmt.Errorf("set either upstream (proxy) or redirect, not both")
	}
	if r.RedirectCode != 0 && !slices.Contains(RedirectCodes, r.RedirectCode) {
		return fmt.Errorf("redirect_code %d: want 301, 302, 307 or 308", r.RedirectCode)
	}
	if r.BMCCompat || r.PreserveHost || r.UpstreamVerify || len(r.ConsolePorts) > 0 {
		return fmt.Errorf("bmc_compat, preserve_host, upstream_verify and console_ports are for proxy hosts, not redirects")
	}
	return nil
}

// Code is the redirect's status (301 when unset).
func (r ProxyRule) Code() int {
	if r.RedirectCode == 0 {
		return 301
	}
	return r.RedirectCode
}

// ConsolePorts returns the distinct extra TLS ports any proxied host wants
// proxied (its BMC console port), sorted. goddns opens one listener per port.
func (c *Config) ConsolePorts() []int {
	seen := map[int]struct{}{}
	for _, r := range c.Proxy {
		for _, p := range r.ConsolePorts {
			seen[p] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// ProxyHosts returns the proxied hostnames, sorted (stable for comparisons
// and for handing the set to the ACME manager).
func (c *Config) ProxyHosts() []string {
	hosts := make([]string, 0, len(c.Proxy))
	for h := range c.Proxy {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return hosts
}

// DisabledProxyHosts returns the hosts whose rule says disabled = true, sorted.
func (c *Config) DisabledProxyHosts() []string {
	hosts := make([]string, 0, len(c.ProxyDisabled))
	for h := range c.ProxyDisabled {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return hosts
}

// mergeProxyFragments folds every proxy.d/*.conf fragment (next to the main
// config) into c.Proxy. Fragments may contain ONLY [proxy."..."] sections; a
// host defined in two places is rejected so the UI/CLI and a hand-edited base
// never silently clobber each other. The main goddns.conf is never touched.
func mergeProxyFragments(c *Config, dir string) error {
	files, err := FragmentFiles(filepath.Join(dir, "proxy.d"))
	if err != nil {
		return err
	}
	from := map[string]string{} // host → the fragment that defined it
	for _, f := range files {
		var frag struct {
			Proxy map[string]ProxyRule `toml:"proxy"`
		}
		md, err := toml.DecodeFile(f, &frag)
		if err != nil {
			return fmt.Errorf("proxy.d/%s: %w", filepath.Base(f), err)
		}
		if undec := md.Undecoded(); len(undec) > 0 {
			keys := make([]string, 0, len(undec))
			for _, k := range undec {
				keys = append(keys, k.String())
			}
			return fmt.Errorf("proxy.d/%s: only [proxy.\"...\"] sections are allowed (got: %s)",
				filepath.Base(f), strings.Join(keys, ", "))
		}
		if c.Proxy == nil && len(frag.Proxy) > 0 {
			c.Proxy = map[string]ProxyRule{}
		}
		for host, rule := range frag.Proxy {
			// <host>.conf beside <host>.conf.disabled: the .conf is the newer
			// intent (re-created on a goddns from before disabling existed,
			// which doesn't see the .disabled file). Keep it, say so; a start
			// must not fail on this. Any other duplicate still does.
			if _, dup := c.Proxy[host]; dup && strings.HasSuffix(f, DisabledSuffix) && from[host] == strings.TrimSuffix(f, ".disabled") {
				c.ProxyNotes = append(c.ProxyNotes, fmt.Sprintf("proxy.d/%s is ignored: proxy.d/%s defines %s too (delete the one you don't want)",
					filepath.Base(f), filepath.Base(from[host]), host))
				continue
			}
			if _, dup := c.Proxy[host]; dup {
				return fmt.Errorf("proxy.d/%s: host %q is already defined (in goddns.conf or another fragment)",
					filepath.Base(f), host)
			}
			if strings.HasSuffix(f, DisabledSuffix) {
				rule.Disabled = true
			}
			c.Proxy[host] = rule
			from[host] = f
		}
	}
	return nil
}

// DisabledSuffix marks a disabled vhost's fragment: proxy.d/<host>.conf.disabled.
// The name, not only the disabled = true inside, says it, so a goddns from
// before disabling existed skips the file (it reads *.conf) instead of
// refusing an unknown key and failing to start after a rollback.
const DisabledSuffix = ".conf.disabled"

// FragmentFiles lists the vhost fragments in dir (proxy.d): *.conf and
// *.conf.disabled, sorted (the merge order).
func FragmentFiles(dir string) ([]string, error) {
	on, err := filepath.Glob(filepath.Join(dir, "*.conf"))
	if err != nil {
		return nil, err
	}
	off, err := filepath.Glob(filepath.Join(dir, "*"+DisabledSuffix))
	if err != nil {
		return nil, err
	}
	files := append(on, off...)
	sort.Strings(files)
	return files, nil
}

func canonKeyName(s string) string {
	s = strings.TrimSpace(s)
	if s != "" && !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

// GuardDenied reports whether ip is in proxy_guard_deny.
func (c *Config) GuardDenied(ip net.IP) bool {
	for _, n := range c.proxyGuardNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IsTrusted reports whether ip belongs to a configured trusted proxy.
func (c *Config) IsTrusted(ip net.IP) bool {
	for _, n := range c.trustedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IgnoredTLSSettings names the TLS settings that are set but do nothing
// because tls_mode is "none" (a startup warning, so switching modes doesn't
// silently stop certificate issuance/renewal someone relied on).
func (c *Config) IgnoredTLSSettings() []string {
	if c.TLSMode != TLSNone {
		return nil
	}
	var out []string
	if c.CertFile != "" || c.KeyFile != "" {
		out = append(out, "cert_file/key_file")
	}
	if c.ACMEDomain != "" {
		out = append(out, "acme_domain")
	}
	return out
}

// hostnameRe: letters, digits, '-' and '_' labels, at least two (mirrors the
// zone writer's check, so a bad zone_hostmaster fails at load, not at create).
var hostnameRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$`)

// UnixListen returns the socket path when listen is "unix:<path>".
func (c *Config) UnixListen() (string, bool) {
	if p, ok := strings.CutPrefix(c.Listen, UnixListenPrefix); ok {
		return p, true
	}
	return "", false
}

// plainListenOK allows a plain-HTTP (tls_mode = "none") listener only where
// the network can't reach it: an absolute unix-socket path, or a loopback
// host. ":8245" or a public address would send tokens in clear text.
func plainListenOK(listen string) error {
	if p, ok := strings.CutPrefix(listen, UnixListenPrefix); ok {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("listen %q: the unix socket path must be absolute", listen)
		}
		return nil
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("listen %q: %v", listen, err)
	}
	// A literal loopback IP only: a name like "localhost" binds whatever it
	// resolves to, and a broken hosts file can map it to a public address.
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("listen %q: tls_mode \"none\" sends tokens in clear text, so it may only listen on a loopback address given as an IP (127.0.0.1:8245, [::1]:8245) or a unix socket (unix:/run/goddns-serve/goddns.sock)", listen)
}

// NeedsRestart reports whether switching from old to new requires a process
// restart (listener/TLS plumbing cannot be swapped live in v1).
func (c *Config) NeedsRestart(old *Config) []string {
	var fields []string
	if c.Listen != old.Listen {
		fields = append(fields, "listen")
	}
	if c.TLSMode != old.TLSMode {
		fields = append(fields, "tls_mode")
	}
	if (c.TLSMode == TLSFiles || c.TLSMode == TLSHybrid) && (c.CertFile != old.CertFile || c.KeyFile != old.KeyFile) {
		fields = append(fields, "cert_file/key_file")
	}
	if (c.TLSMode == TLSACME || c.TLSMode == TLSHybrid) &&
		(c.ACMEDomain != old.ACMEDomain || c.ACMECA != old.ACMECA ||
			c.ACMEEmail != old.ACMEEmail ||
			c.ACMEStorage != old.ACMEStorage || c.ACMETSIGName != old.ACMETSIGName ||
			c.ACMETSIGAlgo != old.ACMETSIGAlgo || c.ACMETSIGSecret != old.ACMETSIGSecret) {
		fields = append(fields, "acme_*")
	}
	if c.DBPath != old.DBPath {
		fields = append(fields, "db_path")
	}
	if c.ProxyEnabled != old.ProxyEnabled || c.ProxyListen != old.ProxyListen ||
		c.ProxyRedirectListen != old.ProxyRedirectListen {
		fields = append(fields, "proxy_enabled/proxy_listen")
	}
	// admin.users / allow / basic_auth hot-reload via the live config
	// accessor; only enabling/disabling or moving the vhost needs a restart.
	if c.Admin.Enabled != old.Admin.Enabled || !slices.Equal(c.Admin.Hosts, old.Admin.Hosts) {
		fields = append(fields, "admin.enabled/host")
	}
	return fields
}
