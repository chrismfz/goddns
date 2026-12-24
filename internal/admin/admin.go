// Package admin is the optional built-in web UI: a read-only dashboard
// (DDNS records, proxy table, log tail) plus DDNS token CRUD. It is served
// as a vhost on the proxy listener and gated by, in order: a CIDR allowlist,
// an optional outer HTTP Basic gate, and a goauth login session.
// It can rewrite DNS, so the layers are deliberate — see README.
package admin

import (
	"bufio"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/chrismfz/goauth"
	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/proxy"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
	"github.com/chrismfz/goddns/internal/tlsmgr"
	"github.com/chrismfz/goddns/internal/vhostmut"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

// The admin session cookie is goauth's: __Host-sid (Secure, HttpOnly,
// SameSite=Strict, Path=/), held server-side in sessions.db.

//go:embed static/login.js
var loginJS []byte

//go:embed static/security.js
var securityJS []byte

//go:embed static/proxykind.js
var proxyKindJS []byte

//go:embed static/goddns.css
var goddnsCSS []byte

// goddnsCSSTag validates the stylesheet's cache (it changes only with a new
// build): a page view revalidates it instead of downloading it again.
var goddnsCSSTag = fmt.Sprintf(`"%x"`, sha256.Sum256(goddnsCSS))

// Store is the slice of the token store the admin UI needs.
type Store = service.Store

// Handler serves the admin UI. Construct with New. It owns only the HTTP
// concerns (gates, sessions, CSRF, forms, templates); every operation goes
// through the service layer, which the machine API and the CLI share.
type Handler struct {
	cfg      func() *config.Config // live config (admin auth + proxy table)
	svc      *service.Service
	auth     *goauth.Manager // logins, sessions, MFA
	secret   []byte          // signs CSRF tokens
	version  string
	throttle *loginThrottle // current-password re-checks on the account page
	inner    http.Handler   // the session-wrapped router
	secMux   http.Handler   // goauth's /me/security routes

	onLoginFail func(reason string) // test hook: why a login failed (the answer hides it)

	// proxyStats returns the live per-host traffic snapshot; nil ⇒ the proxy is
	// off (or stats not wired) and the dashboard hides the traffic panel.
	proxyStats func() []proxy.HostStat
	// certStatus says how a host's certificate is served (tls_mode = hybrid);
	// nil ⇒ the proxy page shows no certificate column.
	certStatus func(string) tlsmgr.CertStatus
}

// New builds the admin UI over st (goddns.db) and auth (goauth: the logins,
// sessions and second factors).
func New(cfg func() *config.Config, st Store, auth *goauth.Manager, secret []byte, version string) *Handler {
	svc := service.New(cfg, st)
	svc.Accounts = accounts.Store{U: auth.Users}
	h := &Handler{cfg: cfg, svc: svc, auth: auth, secret: secret, version: version, throttle: newLoginThrottle()}
	// LoadAndSave must wrap everything that reads or writes the session.
	h.secMux = h.securityMux()
	h.inner = auth.LoadAndSave(http.HandlerFunc(h.route))
	return h
}

// Service is the operation layer the UI runs on (the startup migration and
// checks use it too).
func (h *Handler) Service() *service.Service { return h.svc }

// SetProxyStats wires the live per-host proxy traffic counters into the
// dashboard's "Proxy traffic" panel.
func (h *Handler) SetProxyStats(fn func() []proxy.HostStat) { h.proxyStats = fn }

// SetCertStatus wires the per-host certificate status into the proxy page.
func (h *Handler) SetCertStatus(fn func(string) tlsmgr.CertStatus) { h.certStatus = fn }

// ShareInsights makes the UI's Insights use st, shared with the API (one
// cache, one set of public quotas per process).
func (h *Handler) ShareInsights(st *service.InsightsState) { h.svc.ShareInsights(st) }

// EnableVhostEditing turns on proxy-vhost CRUD in the UI: confPath locates
// proxy.d/, and reload (optional) is called after a successful write so the
// change applies immediately instead of waiting for the poll.
func (h *Handler) EnableVhostEditing(confPath string, reload func()) {
	h.svc.ConfPath = confPath
	h.svc.Reload = reload
}

// credFP is the credential fingerprint sessions and CSRF tokens are bound to
// (the service changes it on a password or role change).
func (h *Handler) credFP(user string) string {
	_, fp, _ := h.svc.Lookup(user)
	return fp
}

func (h *Handler) csrfFor(user string) string {
	return csrfToken(h.secret, h.credFP(user), user)
}

func (h *Handler) csrfOK(user, got string) bool {
	_, fp, ok := h.svc.Lookup(user)
	return ok && csrfValid(h.secret, fp, user, got)
}

func clientIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(host)
}

// audit logs a session event (login) through the service's audit funnel, so
// the admin-audit format is defined in one place.
func (h *Handler) audit(user, peer, format string, args ...any) {
	h.svc.Audit(service.Actor{User: user, Peer: peer}, format, args...)
}

// renderOpErr renders a service error: a missing required field is a plain
// 400 (what the handlers always answered), a role refusal a plain 403,
// anything else the result page.
func (h *Handler) renderOpErr(w http.ResponseWriter, err error) {
	switch {
	case service.IsForbidden(err):
		http.Error(w, "forbidden", http.StatusForbidden)
	case service.IsMissing(err):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		renderRecordErr(w, h.version, "%v", err)
	}
}

// userPaths are the only pages a non-admin login reaches. Everything else is
// refused here AND by the service's role check (two layers: some admin pages
// — logs, the hash helper, proxy stats — read files without the service).
var userPaths = map[string]bool{
	"/": true, "/account": true, "/account/apitoken": true,
	// zone pages: the service scopes every one of these to the user's grants
	"/zones": true, "/zone": true, "/zone/record": true, "/zone/record/form": true, "/ptr": true, "/zone/restore": true, "/zone/undo": true, "/zone/import": true, "/zone/export": true, "/zone/dyndns": true,
	"/insights": true, "/insights/ignore": true,
	"/ddns": true, "/ddns/add": true, "/ddns/del": true, "/ddns/rotate": true, "/ddns/help": true,
	// proxy hosts assigned by name grant: a user's own page and its off/on switch
	"/proxy": true, "/proxy/toggle": true, "/proxy/mine/set": true, "/proxy/mine/del": true,
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ad := &h.cfg().Admin
	peer := clientIP(r)

	// Layer 1: CIDR allowlist (a real filter, not obscurity).
	if !ad.IsAllowed(peer) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// Layer 2: optional outer HTTP Basic gate — keeps scanners off the
	// login form entirely.
	if len(ad.BasicAuth) > 0 && !checkBasic(r, ad.BasicAuth) {
		w.Header().Set("WWW-Authenticate", `Basic realm="goddns-admin"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	h.inner.ServeHTTP(w, r)
}

// route is everything behind the two gates, inside goauth's session
// middleware: the public login endpoints, then the authenticated pages.
func (h *Handler) route(w http.ResponseWriter, r *http.Request) {
	peerStr := "?"
	if peer := clientIP(r); peer != nil {
		peerStr = peer.String()
	}
	switch r.URL.Path {
	case "/login":
		if h.auth.IsAuthenticated(r) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		render(w, loginTmpl, map[string]any{"Version": h.version})
		return
	case "/static/login.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(loginJS)
		return
	case "/auth/login": // user + password + code in one step (login.go)
		h.handleAuthLogin(w, r, peerStr)
		return
	case "/static/goddns.css": // the one stylesheet; served before sign-in too (the login page)
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", goddnsCSSTag)
		if r.Header.Get("If-None-Match") == goddnsCSSTag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(goddnsCSS)
		return
	case "/static/security.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(securityJS)
		return
	case "/static/proxykind.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(proxyKindJS)
		return
	case "/logout":
		if h.auth.IsAuthenticated(r) {
			_ = h.auth.Destroy(r)
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if r.URL.Path == "/sso" { // a one-time link from the billing system
		h.handleSSO(w, r, peerStr)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/me/security/") {
		h.serveSecurity(w, r, peerStr)
		return
	}
	// Insights without signing in, when [insights] public is on.
	if r.URL.Path == "/insights" && !h.auth.IsAuthenticated(r) {
		if public, _ := h.svc.InsightsPublic(); public {
			h.handlePublicInsights(w, r)
			return
		}
	}
	// Not signed in: always the login page (goauth's own Require answers
	// 401 to a non-browser request; this UI is browser-only).
	if !h.auth.IsAuthenticated(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	h.auth.Require()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.protected(w, r, peerStr)
	})).ServeHTTP(w, r)
}

// protected serves an authenticated request: goauth has checked the session
// (active login, current session epoch); goddns resolves its role.
func (h *Handler) protected(w http.ResponseWriter, r *http.Request, peerStr string) {
	u, ok := goauth.UserFromContext(r.Context())
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	p, _, ok := h.svc.Lookup(u.Username)
	if !ok { // no goddns role (or just disabled): not a usable login here
		_ = h.auth.Destroy(r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a := service.Actor{User: p.Name, Peer: peerStr, Role: p.Role}

	// Admin MFA policy: an admin without a second factor can only set one
	// up (the account page) or sign out.
	if r.URL.Path != "/account" && h.mfaMissing(p.Name) {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}

	// Layer 4: role. A non-admin reaches only its home, account and the zone
	// pages (which the service scopes to its grants); nothing server-wide.
	if p.Role != service.RoleAdmin {
		if !userPaths[r.URL.Path] {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/" {
			h.handleUserHome(w, r, a)
			return
		}
	}

	switch r.URL.Path {
	case "/":
		h.handleDashboard(w, r, a)
	case "/ddns":
		h.handleDDNS(w, r, a)
	case "/ddns/add":
		h.handleAdd(w, r, a)
	case "/ddns/del":
		h.handleDel(w, r, a)
	case "/ddns/rotate":
		h.handleRotate(w, r, a)
	case "/ddns/help":
		h.handleHelp(w, r, a)
	case "/ddns/shared":
		h.handleShared(w, r, a)
	case "/ddns/note":
		h.handleDDNSNote(w, r, a)
	case "/activity":
		h.handleActivity(w, r, a)
	case "/logs":
		h.handleLogs(w, r, a)
	case "/traffic":
		h.handleTraffic(w, r, a)
	case "/zones":
		h.handleZones(w, r, a)
	case "/zone":
		h.handleZone(w, r, a)
	case "/zone/record":
		h.handleRecord(w, r, a)
	case "/zone/record/form":
		h.handleRecordForm(w, r, a)
	case "/ptr":
		h.handlePTR(w, r, a)
	case "/zone/restore":
		h.handleRestore(w, r, a)
	case "/zone/undo":
		h.handleUndo(w, r, a)
	case "/zone/import":
		h.handleZoneImport(w, r, a)
	case "/zone/dyndns":
		h.handleDynSetup(w, r, a)
	case "/zone/export":
		h.handleZoneExport(w, r, a)
	case "/zones/import":
		h.handleZoneImportNew(w, r, a)
	case "/passwd":
		h.handlePasswd(w, r, a)
	case "/insights":
		h.handleInsights(w, r, a)
	case "/insights/ignore":
		h.handleInsightsIgnore(w, r, a)
	case "/proxy":
		h.handleProxyPage(w, r, a)
	case "/proxy/edit":
		h.handleProxyEdit(w, r, a)
	case "/proxy/toggle":
		h.handleProxyToggle(w, r, a)
	case "/proxy/set":
		h.handleProxySet(w, r, a)
	case "/proxy/del":
		h.handleProxyDel(w, r, a)
	case "/proxy/mine/set":
		h.handleMyProxySet(w, r, a)
	case "/proxy/mine/del":
		h.handleMyProxyDel(w, r, a)
	case "/proxy/shared":
		h.handleProxyShared(w, r, a)
	case "/users":
		h.handleUsers(w, r, a)
	case "/zones/create":
		h.handleZoneCreate(w, r, a)
	case "/zones/delete":
		h.handleZoneDelete(w, r, a)
	case "/zone/editable":
		h.handleZoneEditable(w, r, a)
	case "/account":
		h.handleAccount(w, r, a)
	case "/account/apitoken":
		h.handleAPIToken(w, r, a)
	default:
		http.NotFound(w, r)
	}
}

type zoneRow struct {
	View, Name, Kind, File, Status, Keys string
	NS, NSClass                          string // on-demand live NS-serial verdict
	Dynamic                              bool
	Managed                              bool // in the managed include: goddns may delete it
}
type keyRow struct{ Name, Algorithm string }
type findRow struct{ Mark, Class, Zone, Message string }
type rrRow struct {
	Name, Type, Data, Full string // Full = zone-file line, for the delete form
	TTL                    uint32
	Form                   bool   // the record forms can edit it
	Rel                    string // the name relative to the zone ("@", "www")
	TTLText                string // "5 min", "1 h"
	Note                   string // "SPF · 2/10 lookups", "DMARC · p=none"
}

// recGroup is a zone's records at one name, as the zone page lists them.
type recGroup struct {
	Name    string
	Records []rrRow
}

type filterChip struct{ Key, Label string }

// zoneList is a zone's records as the zone page lists them.
type zoneList struct {
	Groups        []recGroup
	ApexNS        []string // the zone's own NS (shown in the side panel)
	Hidden, Shown int      // the server's records folded away; the rows listed
}

// listZone groups zone's records by name (they come sorted), keeps those
// matching q (in the name or the value, as it reads — Greek too) and the type
// filter tf (service.TypeGroup), and folds away SOA, the zone's NS and DNSSEC
// unless showAll.
func listZone(zone string, recs []dns.RR, q, tf string, showAll bool) zoneList {
	var l zoneList
	lq := strings.ToLower(q)
	for _, rr := range recs {
		row := named.Rows([]dns.RR{rr})[0]
		kind := service.TypeGroup(zone, rr)
		if ns, ok := rr.(*dns.NS); ok && kind == "managed" {
			l.ApexNS = append(l.ApexNS, strings.TrimSuffix(ns.Ns, "."))
		}
		if kind == "managed" && !showAll {
			l.Hidden++
			continue
		}
		if tf != "" && kind != tf {
			continue
		}
		if lq != "" && !strings.Contains(strings.ToLower(row.Name+" "+service.PrettyRR(row.Data)+" "+row.Data), lq) {
			continue
		}
		l.Shown++
		rec := rrRow{
			Name: row.Name, TTL: row.TTL, Type: row.Type, Data: row.Data,
			Full:    fmt.Sprintf("%s %d IN %s %s", row.Name, row.TTL, row.Type, row.Data),
			Form:    formTypes[row.Type],
			Rel:     relativeName(row.Name, zone),
			TTLText: service.HumanTTL(row.TTL),
			Note:    service.RecordNote(rr),
		}
		if n := len(l.Groups); n > 0 && strings.EqualFold(l.Groups[n-1].Name, row.Name) {
			l.Groups[n-1].Records = append(l.Groups[n-1].Records, rec)
		} else {
			l.Groups = append(l.Groups, recGroup{Name: row.Name, Records: []rrRow{rec}})
		}
	}
	return l
}

// relativeName shows a record's name relative to its zone: "@" for the
// apex, "www" for www.<zone>., the full name otherwise.
func relativeName(name, zone string) string {
	n, z := strings.ToLower(strings.TrimSuffix(name, ".")), strings.ToLower(strings.TrimSuffix(zone, "."))
	switch {
	case n == z:
		return "@"
	case strings.HasSuffix(n, "."+z):
		return strings.TrimSuffix(n, "."+z)
	}
	return name
}

type nsRow struct {
	Name, Addr, Note string
	Serial           uint32
	OK               bool
}
type snapRow struct {
	Serial uint32
	Taken  string
	ID     int64
}

// handleZoneHistory is the read-only per-zone history view: the stored snapshot
// list plus the diff of the most recent change (what records moved, with the
// SOA serial noise filtered out). Snapshots are captured by the serve poller.
func (h *Handler) handleZoneHistory(w http.ResponseWriter, a service.Actor, name string) {
	user := a.User
	hist, err := h.svc.History(a, name)
	if service.IsForbidden(err) {
		h.renderOpErr(w, err)
		return
	}
	if err != nil {
		render(w, zoneHistTmpl, map[string]any{"Version": h.version, "User": user, "Name": name, "Error": err.Error(), "Restricted": a.Role != service.RoleAdmin})
		return
	}
	data := map[string]any{"Version": h.version, "User": user, "Active": "zones", "Name": name, "Restricted": a.Role != service.RoleAdmin}
	rows := make([]snapRow, 0, len(hist.Snapshots))
	for _, s := range hist.Snapshots {
		rows = append(rows, snapRow{Serial: s.Serial, Taken: s.TakenAt.Format("2006-01-02 15:04"), ID: s.ID})
	}
	data["Snaps"] = rows

	// Show restore controls only where goddns can actually write (dynamic zone
	// with a held key, or an enabled static zone). The restore POST is
	// CSRF-checked like every mutating action.
	if hist.Restorable {
		data["Editable"] = true
		data["CSRF"] = h.csrfFor(user)
	}
	if hist.Pending {
		data["Pending"], data["LiveSerial"], data["PollSeconds"] = true, hist.LiveSerial, hist.PollSeconds
	}
	changes, err := h.svc.Changes(a, name)
	if err != nil {
		data["ChangesErr"] = err.Error()
	}
	cv := make([]changeView, len(changes))
	for i, c := range changes {
		cv[i] = changeView{Change: c, Ago: agoText(c.At), When: c.At.Local().Format("2006-01-02 15:04")}
	}
	data["Changes"] = cv
	render(w, zoneHistTmpl, data)
}

var sevMark = map[named.Severity]string{named.OK: "✓", named.Info: "·", named.Warn: "⚠", named.Error: "✗"}

// handleZone is the read-only per-zone viewer: it pulls the LIVE records from
// BIND via AXFR (journal-merged) so the operator sees exactly what the server
// answers, including anything written dynamically. Read-only: AXFR is a query.
func (h *Handler) handleZone(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	name := service.NormalizeZone(r.URL.Query().Get("name"))
	if name == "" {
		http.Redirect(w, r, "/zones", http.StatusSeeOther)
		return
	}
	if r.URL.Query().Get("history") == "1" {
		h.handleZoneHistory(w, a, name)
		return
	}

	// Tier 2 (the live per-nameserver SOA probe) only on demand — N DNS queries.
	v, err := h.svc.Zone(a, name, r.URL.Query().Get("check") == "1")
	if service.IsForbidden(err) {
		h.renderOpErr(w, err)
		return
	}
	if err != nil {
		render(w, zoneViewTmpl, map[string]any{
			"Version": h.version, "User": user, "Name": name, "Error": err.Error(), "Restricted": a.Role != service.RoleAdmin,
		})
		return
	}

	// The records, grouped by name, filtered by ?q= (name or value) and
	// ?t= (addr, mail, txt, other); SOA, the apex NS and DNSSEC records are
	// the server's own and stay folded away unless ?all=1.
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	tf := r.URL.Query().Get("t")
	showAll := r.URL.Query().Get("all") == "1"
	zr := listZone(name, v.Records, q, tf, showAll)
	groups, apexNS, hidden, shown := zr.Groups, zr.ApexNS, zr.Hidden, zr.Shown
	filters := []filterChip{{"", "All"}, {"addr", "A / AAAA / CNAME"}, {"mail", "Mail"}, {"txt", "TXT"}, {"other", "Other"}}
	chips := make([]map[string]any, len(filters))
	for i, f := range filters {
		qv := url.Values{"name": {name}}
		if q != "" {
			qv.Set("q", q)
		}
		if f.Key != "" {
			qv.Set("t", f.Key)
		}
		if showAll {
			qv.Set("all", "1")
		}
		chips[i] = map[string]any{"Label": f.Label, "On": f.Key == tf, "Href": "/zone?" + qv.Encode()}
	}
	allV := url.Values{"name": {name}, "all": {"1"}}
	data := map[string]any{
		"Version": h.version, "User": user, "Active": "zones", "Name": name, "Restricted": a.Role != service.RoleAdmin,
		"InConf": v.Conf != nil, "Groups": groups, "Count": len(v.Records), "Shown": shown, "Hidden": hidden,
		"Q": q, "T": tf, "All": showAll, "Chips": chips, "AllHref": "/zone?" + allV.Encode(),
		"ApexNS": apexNS, "RecordTypes": service.RecordTypes, "Helpers": service.Helpers,
	}
	// The mail panel only for a domain that has mail (an MX, or any of
	// SPF/DKIM/DMARC): a DynDNS, ACME or reverse zone has none to set up.
	if m := service.ZoneMailSetup(name, v.Records); m.MX > 0 || m.SPF || len(m.DKIM) > 0 || m.DMARC {
		data["Mail"] = &m
	}
	if z := v.Conf; z != nil {
		data["Kind"] = z.Kind()
		data["Dynamic"] = z.Dynamic
		if a.Role == service.RoleAdmin {
			data["Keys"] = strings.Join(z.UpdateKeys, ", ")
		}
	}
	if a.Role == service.RoleAdmin { // names the TSIG key used for the transfer
		data["Auth"] = v.Auth
	}
	if a.Role == service.RoleAdmin && (v.CanEnable || v.EditSource != "" || v.Blocked != "" || v.ListErr != "") {
		data["EditCSRF"] = h.csrfFor(user)
		data["CanEnable"] = v.CanEnable
		data["EditSource"] = v.EditSource
		data["InList"] = v.InList
		data["Blocked"] = v.Blocked
		data["ListErr"] = v.ListErr
	}
	if z := v.Conf; z != nil {
		if v.Editable {
			data["Editable"] = true
			data["CSRF"] = h.csrfFor(user)
			data["FileEdit"] = v.FileEdit // static, edited in place
			if v.FileEdit {               // the DynDNS wizard: a dynamic zone below this one
				if c, err := h.svc.DynChild(a, name); err == nil {
					data["DynChild"], data["DynOffer"] = c, true
				}
			}
		}
	}
	if soa := named.SOAOf(v.Records); soa != nil {
		data["Serial"] = soa.Serial
		data["Primary"] = strings.TrimSuffix(soa.Ns, ".")
	}
	if signed, n := named.Signed(v.Records); signed {
		data["Signed"] = true
		data["SignedCount"] = n
	}

	// Tier 1: offline SOA-vs-NS checks (always, no network).
	var dr []findRow
	for _, f := range v.Delegation {
		dr = append(dr, findRow{Mark: sevMark[f.Severity], Class: f.Severity.String(), Message: f.Message})
	}
	data["Delegation"] = dr

	if v.Checked {
		var nsr []nsRow
		for _, c := range v.NS {
			addr := ""
			if len(c.Addrs) > 0 {
				addr = c.Addrs[0]
			}
			nsr = append(nsr, nsRow{Name: c.Name, Addr: addr, Serial: c.Serial, OK: c.OK, Note: c.Note})
		}
		data["Checked"] = true
		data["NS"] = nsr
		data["Agree"] = v.Agree
		data["NoAuth"] = v.NoAuth
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("imported")); err == nil {
		data["Imported"] = n
	}
	render(w, zoneViewTmpl, data)
}

// handleRecord adds or deletes a record. Like the destructive token actions it
// is two-phase: the first POST renders a diff/confirm page, and only confirm=1
// applies (CSRF-checked; the service routes by zone ownership, snapshots or
// backs up first, and audits).
func (h *Handler) handleRecord(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	zone := strings.TrimSpace(r.FormValue("zone"))
	action := r.FormValue("action")
	line := strings.TrimSpace(r.FormValue("rr"))
	old := strings.TrimSpace(r.FormValue("old"))
	apply := r.FormValue("confirm") == "1"
	// An added (or replacing) record is checked against the live zone first,
	// on the preview and again on apply: a CNAME conflict is refused, the
	// rest are warnings on the confirm page.
	var warns []string
	if action == service.ActionAdd || action == service.ActionReplace {
		var err error
		if warns, err = h.svc.CheckRecord(a, zone, old, line); err != nil {
			h.renderZoneErr(w, zone, err)
			return
		}
	}
	var res *service.RecordResult
	var err error
	if action == service.ActionReplace {
		res, err = h.svc.ReplaceRecord(a, zone, old, line, apply)
	} else {
		res, err = h.svc.EditRecord(a, zone, action, line, apply)
	}
	if err != nil {
		h.renderZoneErr(w, zone, err)
		return
	}
	if !apply {
		render(w, recordConfirmTmpl, map[string]any{
			"Version": h.version, "CSRF": h.csrfFor(user), "Zone": zone,
			"Action": action, "RR": line, "Old": old, "Added": res.Added, "Removed": res.Removed, "Warnings": warns,
		})
		return
	}
	http.Redirect(w, r, "/zone?name="+url.QueryEscape(zone), http.StatusSeeOther)
}

// formTypes are the record types the forms can edit (the rest: a raw line).
var formTypes = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range service.RecordTypes {
		m[t] = true
	}
	return m
}()

// handleZoneEditable turns in-place editing of a static zone on or off
// (admin only; /zone/editable is not a user path). Two-phase like the other
// writes: the first POST validates and shows what it does, confirm=1 applies.
func (h *Handler) handleZoneEditable(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	zone := strings.TrimSpace(r.FormValue("zone"))
	action := r.FormValue("action")
	if action != "enable" && action != "disable" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	apply := r.FormValue("confirm") == "1"
	p, err := h.svc.ZoneSetEditable(a, zone, action == "enable", apply)
	if err != nil {
		h.renderOpErr(w, err)
		return
	}
	if !apply || !p.Changed {
		// Preview, or nothing to do: the root helper already has it in that
		// state — say so instead of a silent redirect (if this page claimed
		// otherwise, the daemon couldn't read the list).
		render(w, editableConfTmpl, map[string]any{
			"Version": h.version, "User": user, "Active": "zones", "CSRF": h.csrfFor(user),
			"Zone": p.Zone, "Action": action, "File": p.File, "List": p.List,
			"Already": !p.Changed, "ListErr": zonemgr.EditableFileProblem(h.cfg().EditableZonesFile),
			"Stale": p.Stale,
		})
		return
	}
	http.Redirect(w, r, "/zone?name="+url.QueryEscape(p.Zone), http.StatusSeeOther)
}

// handleRestore rolls a dynamic zone back to a Phase-1 snapshot. Two-phase like
// handleRecord: the first POST previews the forward delta (what records the
// restore would add/remove) and only confirm=1 applies it — CSRF-checked,
// audited, and itself snapshotted-before (so a restore is undoable).
func (h *Handler) handleRestore(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	zone := strings.TrimSpace(r.FormValue("zone"))
	var id int64
	if _, err := fmt.Sscan(strings.TrimSpace(r.FormValue("id")), &id); err != nil {
		http.Error(w, "missing fields", http.StatusBadRequest)
		return
	}
	apply := r.FormValue("confirm") == "1"
	res, err := h.svc.Restore(a, zone, id, apply)
	if err != nil {
		h.renderZoneErr(w, zone, err)
		return
	}
	if !apply {
		render(w, restoreConfirmTmpl, map[string]any{
			"Version": h.version, "CSRF": h.csrfFor(user), "Zone": zone,
			"ID": id, "Serial": res.Snapshot.Serial, "Taken": res.Snapshot.TakenAt.Format("2006-01-02 15:04"),
			"Added": res.Added, "Removed": res.Removed,
		})
		return
	}
	http.Redirect(w, r, "/zone?name="+url.QueryEscape(zone)+"&history=1", http.StatusSeeOther)
}

// renderZoneErr is renderOpErr for a zone's pages: the error page leads back
// to the zone (not to the dashboard), where the change can be tried again.
func (h *Handler) renderZoneErr(w http.ResponseWriter, zone string, err error) {
	if service.IsForbidden(err) || zone == "" {
		h.renderOpErr(w, err)
		return
	}
	code := 0
	if service.IsInvalid(err) {
		code = http.StatusBadRequest
	}
	renderStatus(w, code, resultTmpl, map[string]any{"Version": h.version, "Error": err.Error(),
		"Back": "/zone?name=" + url.QueryEscape(zone), "BackLabel": zone})
}

func renderRecordErr(w http.ResponseWriter, version, format string, a ...any) {
	render(w, resultTmpl, map[string]any{"Version": version, "Error": fmt.Sprintf(format, a...)})
}

// handleZones is the read-only BIND introspection page (zones, dynamic flags,
// TSIG health). It shells out to `named-checkconf -p`; if goddns can't read
// named.conf (it runs as the goddns user) the page explains how to allow it.
func (h *Handler) handleZones(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	check := r.URL.Query().Get("check") == "1"
	zl, err := h.svc.Zones(a)
	if err != nil {
		render(w, zonesTmpl, map[string]any{"Version": h.version, "User": user, "Error": err.Error(), "Restricted": a.Role != service.RoleAdmin})
		return
	}

	zr := make([]zoneRow, len(zl.Zones))
	hasViews := false
	for i, z := range zl.Zones {
		if z.View != "" {
			hasViews = true
		}
		zr[i] = zoneRow{View: z.View, Name: z.Name, Kind: z.Kind(), Dynamic: z.Dynamic, Managed: zl.Managed[z.Name]}
		if a.Role == service.RoleAdmin { // file paths and key names are server detail
			zr[i].File, zr[i].Status = z.Path, named.FileStatus(z.Path, z.Dynamic)
			zr[i].Keys = strings.Join(z.UpdateKeys, ", ")
		}
	}
	// On demand: probe every zone's nameservers for serial agreement. Off by
	// default to keep the list snappy.
	if check {
		vs, err := h.svc.NSVerdicts(a, zl.Zones)
		if err != nil {
			h.renderOpErr(w, err)
			return
		}
		for i, v := range vs {
			zr[i].NS, zr[i].NSClass = nsVerdictView(v)
		}
	}
	var kr []keyRow
	for _, k := range zl.Keys {
		kr = append(kr, keyRow{Name: k.Name, Algorithm: k.Algorithm}) // secret never exposed
	}
	var fr []findRow
	for _, f := range zl.Findings {
		fr = append(fr, findRow{Mark: sevMark[f.Severity], Class: f.Severity.String(), Zone: f.Zone, Message: f.Message})
	}

	render(w, zonesTmpl, map[string]any{
		"Version": h.version, "User": user, "Active": "zones", "Directory": zl.Directory, "Restricted": a.Role != service.RoleAdmin,
		"CSRF": h.csrfFor(user), "ZoneNS": strings.Join(h.cfg().ZoneNS, ", "), "Assignable": h.assignable(a),
		"ManagedInclude": h.cfg().ManagedInclude,
		"Zones":          zr, "Keys": kr, "Findings": fr, "HasViews": hasViews,
		"Builtin": zl.Builtin, "Checked": check,
	})
}

// nsVerdictView renders a live NS-serial verdict as a short status and a CSS
// class (blank for zones with no apex NS set to compare).
func nsVerdictView(v service.NSVerdict) (status, class string) {
	switch v.Status {
	case service.NSAgree:
		return fmt.Sprintf("✓ %d", v.Serial), "ok"
	case service.NSMismatch:
		return "✗ mismatch", "err"
	case service.NSUnreachable:
		return "unreachable", "warn"
	case service.NSNone:
		return "no NS", "muted"
	default:
		return "", ""
	}
}

// sameOrigin reports whether a browser Origin header is this admin UI (any
// of its names).
func (h *Handler) sameOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" {
		return false
	}
	return h.cfg().Admin.Serves(u.Hostname())
}

// loginRecorder keeps the status and (small, JSON) body of a login step.
type loginRecorder struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (l *loginRecorder) WriteHeader(code int) { l.status = code; l.ResponseWriter.WriteHeader(code) }
func (l *loginRecorder) Write(b []byte) (int, error) {
	if len(l.body) < 4096 {
		l.body = append(l.body, b...)
	}
	return l.ResponseWriter.Write(b)
}

// never: the store keeps "never" as Unix 0 (1970), not Go's zero time.
func never(t time.Time) bool { return t.IsZero() || t.Unix() <= 0 }

func stampTime(t time.Time) string {
	if never(t) {
		return "never"
	}
	return t.Format("2006-01-02 15:04")
}

// recordViews renders DDNS records for the ddnstable template.
func recordViews(recs []store.Record) []recordView {
	var rv []recordView
	for _, rec := range recs {
		state := "enabled"
		if rec.Disabled {
			state = "disabled"
		}
		rv = append(rv, recordView{
			FQDN: rec.FQDN, Zone: rec.Zone, TTL: rec.TTL, LastIP: rec.LastIP,
			LastChange: stampTime(rec.LastUpdate), LastSeen: stampTime(rec.LastSeen), State: state,
			ChangeAgo: agoText(rec.LastUpdate), SeenAgo: agoText(rec.LastSeen),
			Quiet: !never(rec.LastSeen) && time.Since(rec.LastSeen) > quietAfter,
			Owner: rec.Owner, Note: rec.Note,
			CreatedBy: rec.CreatedBy, CreatedHow: createdHow(rec), Created: stampTime(rec.CreatedAt), CreatedAgo: agoText(rec.CreatedAt),
			Peer: rec.LastPeer, OtherPeer: rec.LastPeer != "" && rec.LastPeer != rec.LastIP,
			Proto: protoText(rec.LastProto), Agent: rec.LastAgent,
		})
	}
	return rv
}

type recordView struct {
	FQDN, Zone, LastIP, LastChange, LastSeen, State string
	ChangeAgo, SeenAgo                              string // "4 min ago"; "" = never
	Quiet                                           bool   // the router hasn't called for quietAfter
	TTL                                             uint32
	Assigned                                        bool     // a user's: held only by name grant (lent: no Delete)
	Holders                                         []string // an admin's: the logins it's assigned to
	Owner                                           string   // the user login that made it for itself ("" = staff did)
	Note                                            string   // staff's (admins only)

	CreatedBy, CreatedHow, Created, CreatedAgo string // CreatedBy "" = not recorded (or not this login's to see)
	Peer, Proto, Agent                         string // the client of the last accepted update
	OtherPeer                                  bool   // it calls from another address than the one it sets
}

// createdHow says how a DynDNS name was made.
func createdHow(r store.Record) string {
	switch {
	case r.CreatedBy == "":
		return ""
	case r.CreatedVia != "":
		return "API token " + strings.TrimPrefix(r.CreatedVia, "api:")
	case strings.HasPrefix(r.CreatedBy, "cli"):
		return "command line"
	}
	return "web UI"
}

// protoText names the update protocol as the set-up help does.
func protoText(p string) string {
	switch p {
	case "dyndns2":
		return "DynDNS2"
	case "simple":
		return "update URL"
	}
	return p
}

// markDDNS fills in who a DynDNS name is assigned to (admin) or that it is
// assigned to you (a user's, then without Delete). Best effort: on an error
// the table shows without the marks, and the service still enforces.
func (h *Handler) markDDNS(a service.Actor, rv []recordView) {
	if a.Role == service.RoleAdmin {
		holders, err := h.svc.NameHolders(a, service.NameKindDDNS)
		if err != nil {
			log.Printf("admin: ddns holders: %v", err)
			return
		}
		for i := range rv {
			rv[i].Holders = holders[strings.TrimSuffix(strings.ToLower(rv[i].FQDN), ".")]
		}
		return
	}
	assigned, err := h.svc.DDNSAssigned(a)
	if err != nil {
		log.Printf("admin: ddns assigned: %v", err)
		return
	}
	for i := range rv {
		rv[i].Assigned = assigned[strings.TrimSuffix(strings.ToLower(rv[i].FQDN), ".")]
	}
}

// quietAfter is how long a DynDNS name's router may stay silent before the
// overview flags it ("router quiet?"): routers call at least daily.
const quietAfter = 7 * 24 * time.Hour

// agoText is a time as people say it: "just now", "12 min ago", "3 h ago",
// "2 days ago"; "" for the zero time (never).
func agoText(t time.Time) string {
	if never(t) {
		return ""
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d/time.Hour))
	}
	return fmt.Sprintf("%d days ago", int(d/(24*time.Hour)))
}

// zoneCardView is a ZoneCard with its time as people read it.
type zoneCardView struct {
	service.ZoneCard
	Ago string
}

// overview fills the overview section (zone cards, DynDNS, recent changes)
// shared by the admin dashboard and a user's home page.
func (h *Handler) overview(a service.Actor, recs []store.Record, data map[string]any) error {
	cards, err := h.svc.ZoneCards(a)
	if err != nil {
		return err
	}
	view := func(cs []service.ZoneCard, lines int) []zoneCardView {
		out := make([]zoneCardView, len(cs))
		for i, c := range cs {
			if len(c.Added) > lines {
				c.Added = c.Added[:lines]
			}
			if len(c.Removed) > lines {
				c.Removed = c.Removed[:lines]
			}
			out[i] = zoneCardView{ZoneCard: c, Ago: agoText(c.Changed)}
		}
		return out
	}
	rv := recordViews(recs)
	h.markDDNS(a, rv)
	quiet := 0
	for _, r := range rv {
		if r.Quiet {
			quiet++
		}
	}
	data["Cards"], data["Recent"], data["Records"], data["Quiet"] = view(cards, 3), view(service.RecentChanges(cards, 6), 2), rv, quiet
	var quietNames []string
	for _, r := range rv {
		if r.Quiet {
			quietNames = append(quietNames, r.FQDN)
		}
	}
	names := make([]string, len(cards))
	for i, c := range cards {
		names[i] = c.Name
	}
	data["Attention"] = service.Attention(cards, quietNames, h.svc.ZoneProblems(names, h.svc.ProblemsMaxAge()))
	data["CanDDNS"] = a.Role == service.RoleAdmin || len(cards) > 0
	switch len(cards) {
	case 0:
	case 1:
		data["AddHref"] = "/zone/record/form?" + url.Values{"zone": {cards[0].Name}, "type": {"A"}}.Encode()
	default:
		data["AddHref"] = "/zones"
	}
	return nil
}

// joinInts renders a port list as comma-separated text for the vhost form.
func joinInts(ns []int) string {
	parts := make([]string, len(ns))
	for i, n := range ns {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
}

// humanBytes renders a byte count as B/KB/MB/GB/TB/PB/EB (1024-based, one
// decimal). int64 maxes out in the exabyte range, so the units string covers
// every representable value; exp is clamped as belt-and-braces so an oversized
// total can never index past it (a panic in the dashboard handler).
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	const units = "KMGTPE"
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit && exp < len(units)-1; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), units[exp])
}

type trafficView struct {
	Host, Period string
	Requests     int64
	In, Out      string
}

// handleTraffic renders the persisted proxy-traffic history: per-month totals
// (last 12) and per-day rows (last 30), summed from the daily store rows.
func (h *Handler) handleTraffic(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	conv := func(rows []store.TrafficRow) []trafficView {
		out := make([]trafficView, 0, len(rows))
		for _, t := range rows {
			out = append(out, trafficView{
				Host: t.Host, Period: t.Period, Requests: t.Requests,
				In: humanBytes(t.BytesIn), Out: humanBytes(t.BytesOut),
			})
		}
		return out
	}
	monthly, err := h.svc.TrafficMonthly(a, 12)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		log.Printf("admin: traffic monthly: %v", err)
		return
	}
	daily, err := h.svc.TrafficDaily(a, 30)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		log.Printf("admin: traffic daily: %v", err)
		return
	}
	render(w, trafficTmpl, map[string]any{
		"Version": h.version, "User": user, "Active": "traffic",
		"Monthly": conv(monthly), "Daily": conv(daily),
	})
}

// handlePasswd is the in-UI equivalent of `goddns passwd`: type a user and a
// password, get a `user:bcrypt` entry to drop into [admin] users or a vhost's
// basic_auth — so you never need shell access to mint one. It's a pure helper:
// nothing is written (goddns never rewrites your goddns.conf) and the password
// is never stored or logged.
func (h *Handler) handlePasswd(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	data := map[string]any{"Version": h.version, "User": user, "Active": "passwd", "CSRF": h.csrfFor(user)}
	if r.Method == http.MethodPost {
		if !h.csrfOK(user, r.FormValue("csrf")) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		u := strings.TrimSpace(r.FormValue("u"))
		pw := r.FormValue("pw")
		data["U"] = u
		switch {
		case u == "" || pw == "":
			data["Error"] = "user and password are both required"
		case strings.Contains(u, ":"):
			data["Error"] = "user must not contain ':'"
		case len(pw) < 8:
			data["Error"] = "password too short (min 8 characters)"
		default:
			hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
			if err != nil {
				data["Error"] = err.Error()
			} else {
				data["Entry"] = u + ":" + string(hash)
			}
		}
	}
	render(w, passwdTmpl, data)
}

// proxyRuleFromForm builds a ProxyRule + host from the vhost form fields. A
// plaintext auth_user/auth_pass pair is bcrypt-hashed here and appended to
// basic_auth, so the operator never has to run `goddns passwd` by hand.
func proxyRuleFromForm(r *http.Request) (string, config.ProxyRule, error) {
	host := strings.TrimSpace(r.FormValue("host"))
	rate, _ := strconv.Atoi(r.FormValue("rate"))
	splitLines := func(s string) []string {
		var out []string
		for _, f := range strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == '\n' || c == '\r' }) {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, f)
			}
		}
		return out
	}
	var ports []int
	for _, f := range strings.FieldsFunc(r.FormValue("console_ports"), func(c rune) bool {
		return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t'
	}) {
		if p, err := strconv.Atoi(f); err == nil {
			ports = append(ports, p)
		} else {
			return host, config.ProxyRule{}, fmt.Errorf("console_ports: %q is not a number", f)
		}
	}
	rule := config.ProxyRule{
		Upstream:       strings.TrimSpace(r.FormValue("upstream")),
		UpstreamVerify: r.FormValue("verify") == "1",
		PreserveHost:   r.FormValue("preserve") == "1",
		BMCCompat:      r.FormValue("bmc") == "1",
		ConsolePorts:   ports,
		Allow:          splitLines(r.FormValue("allow")),
		BasicAuth:      splitLines(r.FormValue("auth")),
		RateLimit:      rate,
		Disabled:       r.FormValue("disabled") == "1",
	}
	if r.FormValue("kind") == "redirect" {
		// a redirect host: the proxy-only settings don't apply (the form
		// hides them; a stale value must not fail the validation)
		code, _ := strconv.Atoi(r.FormValue("code"))
		rule.Upstream, rule.UpstreamVerify, rule.PreserveHost, rule.BMCCompat, rule.ConsolePorts = "", false, false, false, nil
		rule.Redirect = strings.TrimSpace(r.FormValue("redirect"))
		rule.RedirectCode = code
		rule.KeepPath = r.FormValue("keep_path") == "1"
		if rule.Redirect == "" {
			return host, rule, fmt.Errorf("a redirect host needs the address to send visitors to")
		}
	}
	if pw := r.FormValue("auth_pass"); pw != "" {
		u := strings.TrimSpace(r.FormValue("auth_user"))
		switch {
		case u == "":
			return host, rule, fmt.Errorf("a login user is required when you set a password")
		case strings.Contains(u, ":"):
			return host, rule, fmt.Errorf("login user must not contain ':'")
		case len(pw) < 8:
			return host, rule, fmt.Errorf("login password too short (min 8 characters)")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			return host, rule, fmt.Errorf("hash login password: %w", err)
		}
		rule.BasicAuth = append(rule.BasicAuth, u+":"+string(hash))
	}
	return host, rule, nil
}

// handleProxyEdit serves the vhost form pre-filled for an existing managed
// vhost (GET /proxy/edit?host=). The dashboard's inline form covers "add".
func (h *Handler) handleProxyEdit(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if !h.svc.VhostEditing() {
		http.NotFound(w, r)
		return
	}
	e, err := h.svc.VhostGet(a, r.URL.Query().Get("host"))
	if err != nil {
		renderRecordErr(w, h.version, "%v", err)
		return
	}
	render(w, proxyFormTmpl, map[string]any{
		"Version": h.version, "User": user, "Active": "proxy", "CSRF": h.csrfFor(user), "Edit": true,
		"Host": e.Host, "Upstream": e.Rule.Upstream,
		"Allow": strings.Join(e.Rule.Allow, ", "), "Auth": strings.Join(e.Rule.BasicAuth, "\n"),
		"Rate": e.Rule.RateLimit, "Verify": e.Rule.UpstreamVerify, "Preserve": e.Rule.PreserveHost,
		"BMC": e.Rule.BMCCompat, "Console": joinInts(e.Rule.ConsolePorts), "Disabled": e.Rule.Disabled,
		"IsRedirect": e.Rule.Redirect != "", "Redirect": e.Rule.Redirect, "Code": e.Rule.Code(), "KeepPath": e.Rule.KeepPath,
		"Codes": config.RedirectCodes,
	})
}

// handleProxyToggle disables or enables a managed vhost: the rule as it is,
// with disabled flipped, through the usual preview → confirm of /proxy/set.
func (h *Handler) handleProxyToggle(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if a.Role != service.RoleAdmin {
		h.handleMyProxyToggle(w, r, a)
		return
	}
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) || !h.svc.VhostEditing() {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	e, err := h.svc.VhostGet(a, r.FormValue("host"))
	if err != nil {
		renderRecordErr(w, h.version, "%v", err)
		return
	}
	rule := e.Rule
	rule.Disabled = !rule.Disabled
	res, err := h.svc.VhostSet(a, e.Host, rule, false)
	if err != nil {
		renderRecordErr(w, h.version, "%v", err)
		return
	}
	verb := "Disable"
	if !rule.Disabled {
		verb = "Enable"
	}
	h.renderProxyConfirm(w, user, verb, []*vhostmut.Result{res}, rule, false)
}

// renderProxyConfirm shows the vhost fragment(s) before they are written —
// two with "also www" — with whether each name points here and how its
// certificate will come; its form re-posts the rule to /proxy/set with
// confirm=1.
func (h *Handler) renderProxyConfirm(w http.ResponseWriter, user, action string, res []*vhostmut.Result, rule config.ProxyRule, www bool) {
	type frag struct {
		Host, Fragment, Cert string
		Point                service.Pointing
	}
	var frags []frag
	for _, r := range res {
		f := frag{Host: r.Host, Fragment: r.Fragment}
		if !rule.Disabled {
			f.Point = h.svc.PointsHere(r.Host)
		}
		if h.certStatus != nil {
			f.Cert = certPlan(h.certStatus(r.Host))
		}
		frags = append(frags, f)
	}
	render(w, proxyConfirmTmpl, map[string]any{
		"Version": h.version, "User": user, "Active": "proxy", "CSRF": h.csrfFor(user),
		"Action": action, "Host": res[0].Host, "Frags": frags, "WWW": www,
		"Upstream": rule.Upstream, "Allow": strings.Join(rule.Allow, ", "),
		"Auth": strings.Join(rule.BasicAuth, "\n"), "Rate": rule.RateLimit,
		"Verify": rule.UpstreamVerify, "Preserve": rule.PreserveHost,
		"BMC": rule.BMCCompat, "Console": joinInts(rule.ConsolePorts), "Disabled": rule.Disabled,
		"IsRedirect": rule.Redirect != "", "Redirect": rule.Redirect, "Code": rule.Code(), "KeepPath": rule.KeepPath,
	})
}

// certPlan says, for the confirm page, how a name's certificate is or will
// be served.
func certPlan(st tlsmgr.CertStatus) string {
	switch {
	case st.Source == "file":
		return "Our certificate covers it (the wildcard file)."
	case st.Source == "" && !st.ACME:
		return "ACME is off here, so none is issued: only names our certificate file covers work."
	case st.Source == "acme":
		return "Let's Encrypt certificate on hand (" + st.Challenge + "), valid until " + st.NotAfter.Format("2006-01-02") + "."
	case st.Challenge == "TLS-ALPN-01":
		return "Let's Encrypt issues it on the first visit after the name points here (TLS-ALPN-01, on port 443; nothing to add in DNS)."
	case st.Challenge != "":
		return "Let's Encrypt issues it on the first visit (" + st.Challenge + ")."
	}
	return ""
}

// redirectHost is the lowercased host of a redirect target ("" if unparsable).
func redirectHost(target string) string {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// wwwOf is the www name that "also www" adds for host ("" when host is a
// www name already).
func wwwOf(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || strings.HasPrefix(host, "www.") {
		return ""
	}
	return "www." + host
}

// handleProxySet creates/replaces a managed vhost. Two-phase like the record
// editor: the first POST previews the rendered fragment, confirm=1 writes it
// (CSRF-checked; the service audits and triggers an immediate reload). "also
// www" sets the same rule for www.<host>: both are previewed before either
// is written.
func (h *Handler) handleProxySet(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) || !h.svc.VhostEditing() {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	host, rule, err := proxyRuleFromForm(r)
	if err != nil {
		renderRecordErr(w, h.version, "%v", err)
		return
	}
	hosts := []string{host}
	www := r.FormValue("also_www") == "1" && wwwOf(host) != ""
	if www && rule.Redirect != "" && redirectHost(rule.Redirect) == wwwOf(host) {
		// example.com → https://www.example.com: the www name is the target
		// itself (a redirect there would loop), so "also www" adds nothing
		www = false
	}
	if www {
		hosts = append(hosts, wwwOf(host))
	}
	var res []*vhostmut.Result
	for _, hn := range hosts {
		p, err := h.svc.VhostSet(a, hn, rule, false)
		if err != nil {
			renderRecordErr(w, h.version, "%v", err)
			return
		}
		res = append(res, p)
	}
	if r.FormValue("confirm") != "1" {
		h.renderProxyConfirm(w, user, res[0].Action, res, rule, www)
		return
	}
	for i, hn := range hosts {
		if _, err := h.svc.VhostSet(a, hn, rule, true); err != nil {
			if i > 0 {
				renderRecordErr(w, h.version, "%s is saved, but %s was not: %v", strings.Join(hosts[:i], ", "), hn, err)
				return
			}
			renderRecordErr(w, h.version, "%v", err)
			return
		}
	}
	http.Redirect(w, r, "/proxy", http.StatusSeeOther)
}

// handleProxyDel removes a managed vhost (two-phase confirm; the service
// audits and reloads).
func (h *Handler) handleProxyDel(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) || !h.svc.VhostEditing() {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	apply := r.FormValue("confirm") == "1"
	res, err := h.svc.VhostRemove(a, r.FormValue("host"), apply)
	if err != nil {
		renderRecordErr(w, h.version, "%v", err)
		return
	}
	if !apply {
		render(w, confirmTmpl, map[string]any{
			"Version": h.version, "CSRF": h.csrfFor(user), "FQDN": res.Host, "Host": res.Host,
			"Action": "/proxy/del", "Verb": "yes, remove", "Back": "/proxy",
			"Msg": "Remove this proxy vhost? Its " + relBase(res.File) + " fragment is deleted and the route stops on the next reload.",
		})
		return
	}
	http.Redirect(w, r, "/proxy", http.StatusSeeOther)
}

func relBase(f string) string { return "proxy.d/" + filepath.Base(f) }

// handleShared declares a zone shared for DynDNS, or takes it back (admin:
// the service refuses anyone else; the path isn't in userPaths either).
func (h *Handler) handleShared(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var err error
	switch r.FormValue("op") {
	case "add":
		err = h.svc.SharedAdd(a, service.SharedDDNS, r.FormValue("zone"))
	case "del":
		err = h.svc.SharedDel(a, service.SharedDDNS, r.FormValue("zone"))
	default:
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err != nil && !service.IsNoChange(err) {
		h.renderOpErr(w, err)
		return
	}
	http.Redirect(w, r, "/ddns", http.StatusSeeOther)
}

func (h *Handler) handleAdd(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ttl, _ := strconv.Atoi(r.FormValue("ttl"))
	n := service.NewDDNS{FQDN: r.FormValue("fqdn"), Zone: r.FormValue("zone"), TTL: ttl}
	if a.Role == service.RoleAdmin {
		n.For, n.Note = strings.TrimSpace(r.FormValue("for")), strings.TrimSpace(r.FormValue("note"))
		// A name staff make must say whom it is for, or a month later
		// nobody knows (a user's own name says it by its owner).
		if n.For == "" && n.Note == "" {
			renderRecordErr(w, h.version, "Say whom the name is for: pick a login, or write a note (the customer, the site, the device).")
			return
		}
	}
	rec, tok, err := h.svc.DDNSCreate(a, n)
	if err != nil {
		h.renderOpErr(w, err)
		return
	}
	h.renderDDNS(w, r, a, &rec, tok, true)
}

// endpoint returns the host:port clients use to reach the DDNS update
// endpoint, for the copy-paste help. PublicHost fills it when set; the port
// comes from the listen address.
func (h *Handler) endpoint() (host, port string) {
	cfg := h.cfg()
	host = cfg.PublicHost
	if host == "" {
		host = "<your-goddns-host>"
	}
	if _, p, err := net.SplitHostPort(cfg.Listen); err == nil && p != "" {
		port = p
	} else {
		port = "8245"
	}
	return host, port
}

func (h *Handler) handleHelp(w http.ResponseWriter, r *http.Request, a service.Actor) {
	rec, err := h.svc.DDNSGet(a, r.URL.Query().Get("fqdn"))
	if service.IsForbidden(err) {
		h.renderOpErr(w, err)
		return
	}
	if err != nil {
		http.Error(w, "no such record", http.StatusNotFound)
		return
	}
	h.renderDDNS(w, r, a, &rec, "", false) // the old help URL: the DynDNS page with this name's set-up
}

func (h *Handler) handleRotate(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	fqdn := strings.TrimSpace(r.FormValue("fqdn"))
	if r.FormValue("confirm") != "1" {
		render(w, confirmTmpl, map[string]any{
			"Version": h.version, "CSRF": h.csrfFor(user), "FQDN": store.FQDN(fqdn),
			"Action": "/ddns/rotate", "Verb": "yes, rotate", "Back": "/ddns",
			"Msg": "Rotate the token? The current token stops working immediately — update your client with the new one.",
		})
		return
	}
	rec, tok, err := h.svc.DDNSRotate(a, fqdn)
	if service.IsForbidden(err) {
		h.renderOpErr(w, err)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.renderDDNS(w, r, a, &rec, tok, true)
}

func (h *Handler) handleDel(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	if r.Method != http.MethodPost || !h.csrfOK(user, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	fqdn := strings.TrimSpace(r.FormValue("fqdn"))
	// No-JS confirmation: the first POST (CSRF-checked) renders a confirm
	// page; only confirm=1 actually deletes. Replaces an inline onsubmit
	// confirm() that the page CSP (no scripts) would block anyway.
	if r.FormValue("confirm") != "1" {
		render(w, confirmTmpl, map[string]any{
			"Version": h.version, "CSRF": h.csrfFor(user), "FQDN": store.FQDN(fqdn),
			"Action": "/ddns/del", "Verb": "yes, delete", "Back": "/ddns",
			"Msg": "Delete this record? Its token stops working immediately (you can re-add it later).",
		})
		return
	}
	if err := h.svc.DDNSDel(a, fqdn); service.IsForbidden(err) {
		h.renderOpErr(w, err)
		return
	} else if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/ddns", http.StatusSeeOther)
}

func (h *Handler) handleLogs(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	cfg := h.cfg()
	which := r.URL.Query().Get("which")
	path := cfg.LogFile
	title := "event log"
	if which == "access" {
		path = cfg.AccessLog
		title = "access log"
	}
	if path == "" {
		http.Error(w, "that log is not configured (journald)", http.StatusNotFound)
		return
	}
	lines := tailFile(path, 300)
	render(w, logsTmpl, map[string]any{
		"Version": h.version, "User": user, "Active": "logs", "Title": title, "Which": which, "Lines": lines,
	})
}

// --- helpers ---

func checkBasic(r *http.Request, creds []string) bool {
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	return verifyCred(creds, u, p)
}

// verifyCred matches user+pass against a "user:bcrypt" list. On an unknown
// user it still runs exactly one bcrypt compare, against a REAL entry's hash
// so the cost (and therefore the timing) matches an existing-user wrong-
// password attempt — closing the username-enumeration channel.
func verifyCred(creds []string, user, pass string) bool {
	dummy := "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	for i, c := range creds {
		u, hash, ok := strings.Cut(c, ":")
		if !ok {
			continue
		}
		if i == 0 || dummy == "" {
			dummy = hash // first real entry sets the dummy cost
		}
		if u == user {
			return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass)) == nil
		}
	}
	_ = bcrypt.CompareHashAndPassword([]byte(dummy), []byte(pass))
	return false
}

// tailFile returns the last n lines of path (best-effort, bounded read).
func tailFile(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		return []string{"(cannot read " + path + ": " + err.Error() + ")"}
	}
	defer f.Close()
	// Read the tail of the file only, so a huge log doesn't blow memory.
	const window = 256 * 1024
	if st, err := f.Stat(); err == nil && st.Size() > window {
		_, _ = f.Seek(-window, os.SEEK_END)
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	// newest first
	sort.SliceStable(lines, func(i, j int) bool { return i > j })
	return lines
}
