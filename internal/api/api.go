// Package api is goddns's machine API, /api/v1/..., served on the DDNS
// listener. It is a thin JSON front-end over internal/service, like the
// admin UI: the service enforces role and zone grants; this package adds
// only what is specific to machines — bearer-token authentication, a scope
// per endpoint, rate limits and JSON.
//
// Auth: "Authorization: Bearer gdapi_..." (never in the URL — it would end
// up in proxy and access logs). A token acts as its owner login, narrowed by
// its scopes; see service.AuthenticateAPI.
package api

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

// Handler serves /api/v1/.
type Handler struct {
	svc *service.Service
	// clientIP resolves the caller's address the way the DDNS endpoint does
	// (trusted proxies / tls_mode none), for token CIDR checks and audit.
	clientIP func(*http.Request) net.IP

	mu      sync.Mutex
	fails   map[string]*failState // auth failures per source address
	buckets map[string]*bucket    // request rate per token
}

// bucket is a token bucket: reqPerSec refill, 2*reqPerSec burst.
type bucket struct {
	tokens float64
	last   time.Time
}

type failState struct {
	n     int
	until time.Time
	seen  time.Time
}

// Per-token request rate (burst 2x), and the auth-failure lockout per source.
const (
	reqPerSec    = 10
	failLimit    = 10               // failures before a source is locked out
	failWindow   = 10 * time.Minute // failures older than this are forgotten
	failLockout  = 5 * time.Minute
	maxBodyBytes = 64 << 10
)

// New builds the API handler.
func New(svc *service.Service, clientIP func(*http.Request) net.IP) *Handler {
	return &Handler{svc: svc, clientIP: clientIP, fails: map[string]*failState{}, buckets: map[string]*bucket{}}
}

type ctxActor struct {
	a      service.Actor
	scopes []string
}

// endpoint is one route: the scope it needs and the function serving it.
type endpoint func(w http.ResponseWriter, r *http.Request, c ctxActor)

// heavy marks an endpoint that does a zone transfer (AXFR) or a zone write
// behind one cheap request; it also spends from a much smaller budget.
const heavy = true

// Expensive endpoints: 1 per second per token, burst 3.
const heavyPerSec = 1

// Mux returns the routes, mounted under /api/v1/.
func (h *Handler) Mux() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern, scope string, fn endpoint, heavy ...bool) {
		mux.HandleFunc(pattern, h.auth(scope, len(heavy) > 0 && heavy[0], fn))
	}
	route("GET /api/v1/me", "", h.me)
	route("GET /api/v1/zones", service.ScopeZonesRead, h.zones)
	route("GET /api/v1/zones/{zone}", service.ScopeZonesRead, h.zone, heavy)
	route("POST /api/v1/zones", service.ScopeZonesAdmin, h.zoneCreate, heavy)
	route("DELETE /api/v1/zones/{zone}", service.ScopeZonesAdmin, h.zoneDelete, heavy)
	route("GET /api/v1/zones/{zone}/history", service.ScopeZonesRead, h.history)
	route("POST /api/v1/zones/{zone}/records", service.ScopeRecordsWrite, h.record, heavy)
	route("POST /api/v1/zones/{zone}/restore", service.ScopeRecordsWrite, h.restore, heavy)
	route("GET /api/v1/ddns", service.ScopeDDNSRead, h.ddnsList)
	route("POST /api/v1/ddns", service.ScopeDDNSWrite, h.ddnsAdd)
	route("POST /api/v1/ddns/{fqdn}/rotate", service.ScopeDDNSWrite, h.ddnsRotate)
	route("DELETE /api/v1/ddns/{fqdn}", service.ScopeDDNSWrite, h.ddnsDel)
	route("GET /api/v1/vhosts", service.ScopeProxyRead, h.vhosts)
	route("PUT /api/v1/vhosts/{host}", service.ScopeProxyWrite, h.vhostSet)
	route("DELETE /api/v1/vhosts/{host}", service.ScopeProxyWrite, h.vhostDel)
	route("GET /api/v1/users", service.ScopeUsersAdmin, h.users)
	route("PUT /api/v1/users/{user}/zones/{zone}", service.ScopeUsersAdmin, h.grant)
	route("DELETE /api/v1/users/{user}/zones/{zone}", service.ScopeUsersAdmin, h.revoke)
	route("PUT /api/v1/users/{user}/names/{kind}/{name}", service.ScopeUsersAdmin, h.nameGrant)
	route("DELETE /api/v1/users/{user}/names/{kind}/{name}", service.ScopeUsersAdmin, h.nameRevoke)
	route("POST /api/v1/provision", service.ScopeProvision, h.provision, heavy)
	route("POST /api/v1/sso", service.ScopeProvision, h.sso)
	route("POST /api/v1/provision/suspend", service.ScopeProvision, h.provisionSuspend(true))
	route("POST /api/v1/provision/unsuspend", service.ScopeProvision, h.provisionSuspend(false))
	route("POST /api/v1/provision/limits", service.ScopeProvision, h.provisionLimits)
	route("POST /api/v1/provision/purge", service.ScopeProvision, h.provisionPurge, heavy)
	route("GET /api/v1/shared", service.ScopeZonesAdmin, h.sharedList)
	route("PUT /api/v1/shared/{kind}/{name}", service.ScopeZonesAdmin, h.sharedPut)
	route("DELETE /api/v1/shared/{kind}/{name}", service.ScopeZonesAdmin, h.sharedDel)
	// Insights: any token; without one, only when [insights] public is on
	insightsAuth := h.auth("", true, h.insights)
	mux.HandleFunc("GET /api/v1/insights", func(w http.ResponseWriter, r *http.Request) {
		h.insightsCORS(w, r)
		if _, ok := bearer(r); ok {
			insightsAuth(w, r)
			return
		}
		h.publicInsights(w, r)
	})
	mux.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "no such endpoint")
	})
	return mux
}

// auth authenticates the bearer token, applies the failure lockout and the
// per-token rate limit, and checks the endpoint's scope ("" = any token).
func (h *Handler) auth(scope string, expensive bool, fn endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ip := h.clientIP(r)
		if ip == nil {
			// e.g. a unix-socket proxy that sends no X-Forwarded-For: such
			// requests can't be attributed (CIDR checks, lockout, audit), and
			// pooling them under one key would let one bad client lock out all
			writeErr(w, http.StatusBadRequest, "no client address: the reverse proxy must send X-Forwarded-For")
			return
		}
		src := sourceKey(ip)
		if h.lockedOut(src) {
			w.Header().Set("Retry-After", strconv.Itoa(int(failLockout.Seconds())))
			writeErr(w, http.StatusTooManyRequests, "too many failed authentications — wait and retry")
			return
		}
		tok, ok := bearer(r)
		if !ok {
			h.failed(src)
			w.Header().Set("WWW-Authenticate", `Bearer realm="goddns"`)
			writeErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		a, scopes, err := h.svc.AuthenticateAPI(tok, ip)
		if err != nil {
			h.failed(src)
			w.Header().Set("WWW-Authenticate", `Bearer realm="goddns", error="invalid_token"`)
			writeErr(w, http.StatusUnauthorized, "invalid token")
			return
		}
		key := a.Via + "|" + a.User
		if !h.allow(key, reqPerSec) || (expensive && !h.allow("heavy|"+key, heavyPerSec)) {
			w.Header().Set("Retry-After", "1")
			writeErr(w, http.StatusTooManyRequests, "rate limit")
			return
		}
		if scope != "" && !service.HasScope(scopes, scope) {
			writeErr(w, http.StatusForbidden, "this token lacks the "+scope+" scope")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		fn(w, r, ctxActor{a: a, scopes: scopes})
	}
}

// sourceKey buckets auth failures by source: an IPv4 address, or the /64 of
// an IPv6 one (a single host usually holds a whole /64 and could otherwise
// rotate addresses to dodge the lockout — the proxy limiter's lesson).
func sourceKey(ip net.IP) string {
	switch {
	case ip == nil:
		return "?"
	case ip.To4() != nil:
		return ip.String()
	default:
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
}

func bearer(r *http.Request) (string, bool) {
	v := r.Header.Get("Authorization")
	if len(v) < 7 || !strings.EqualFold(v[:7], "bearer ") {
		return "", false
	}
	t := strings.TrimSpace(v[7:])
	return t, t != ""
}

func (h *Handler) lockedOut(src string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	f := h.fails[src]
	return f != nil && time.Now().Before(f.until)
}

func (h *Handler) failed(src string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	f := h.fails[src]
	if f == nil || now.Sub(f.seen) > failWindow {
		f = &failState{}
		h.fails[src] = f
	}
	f.n++
	f.seen = now
	if f.n >= failLimit {
		f.until, f.n = now.Add(failLockout), 0
	}
	if len(h.fails) > 10000 { // bound memory under a wide scan
		for k, v := range h.fails {
			if now.Sub(v.seen) > failWindow && now.After(v.until) {
				delete(h.fails, k)
			}
		}
	}
}

// allow takes one request from key's bucket (perSec refill, burst
// 2*perSec, at least 3). Keys are tokens, so the map is bounded by the
// number of tokens that exist.
func (h *Handler) allow(key string, perSec float64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	burst := max(2*perSec, 3)
	b := h.buckets[key]
	if b == nil {
		b = &bucket{tokens: burst, last: now}
		h.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * perSec
	if b.tokens > burst {
		b.tokens = burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// --- JSON helpers ---

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// writeOpErr maps a service error to a status. A caller mistake says what
// was wrong (400); any other failure is a 500, with the detail (paths,
// command output, BIND's answer) in the server log and, for an admin token,
// in the response — a user-role token gets a generic message.
func writeOpErr(w http.ResponseWriter, c ctxActor, err error) {
	switch {
	case service.IsForbidden(err):
		writeErr(w, http.StatusForbidden, "forbidden")
	case service.IsConflict(err):
		writeErr(w, http.StatusConflict, err.Error())
	case service.IsInvalid(err):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		log.Printf("api: user=%s auth=%s: %v", c.a.User, c.a.Via, err)
		msg := "operation failed (details in the server log)"
		if c.a.Role == service.RoleAdmin {
			msg = err.Error()
		}
		writeErr(w, http.StatusInternalServerError, msg)
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "body too large")
		} else {
			writeErr(w, http.StatusBadRequest, "bad JSON body: "+err.Error())
		}
		return false
	}
	return true
}

// --- endpoints ---

func (h *Handler) me(w http.ResponseWriter, r *http.Request, c ctxActor) {
	out := map[string]any{"user": c.a.User, "role": c.a.Role, "token": strings.TrimPrefix(c.a.Via, "api:"), "scopes": c.scopes}
	if !service.HasScope(c.scopes, service.ScopeProvision) || service.HasScope(c.scopes, service.ScopeZonesRead) { // a provisioning token reads nothing
		out["zones"], _ = h.svc.MyZones(c.a)
	}
	writeJSON(w, http.StatusOK, out)
}

type zoneJSON struct {
	Name    string `json:"name"`
	View    string `json:"view,omitempty"`
	Kind    string `json:"kind"`
	Dynamic bool   `json:"dynamic"`
}

func (h *Handler) zones(w http.ResponseWriter, r *http.Request, c ctxActor) {
	zl, err := h.svc.Zones(c.a)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	out := make([]zoneJSON, 0, len(zl.Zones))
	for _, z := range zl.Zones {
		out = append(out, zoneJSON{Name: z.Name, View: z.View, Kind: z.Kind(), Dynamic: z.Dynamic})
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": out})
}

type rrJSON struct {
	Name string `json:"name"`
	TTL  uint32 `json:"ttl"`
	Type string `json:"type"`
	Data string `json:"data"`
}

func (h *Handler) zone(w http.ResponseWriter, r *http.Request, c ctxActor) {
	name := service.NormZone(r.PathValue("zone"))
	v, err := h.svc.Zone(c.a, name, false)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	var rrs []rrJSON
	for _, rr := range v.Records {
		hd := rr.Header()
		rrs = append(rrs, rrJSON{Name: hd.Name, TTL: hd.Ttl, Type: dns.TypeToString[hd.Rrtype],
			Data: strings.TrimSpace(strings.TrimPrefix(rr.String(), hd.String()))})
	}
	out := map[string]any{"zone": name, "editable": v.Editable, "in_place": v.FileEdit, "records": rrs}
	if v.Conf != nil {
		out["kind"], out["dynamic"] = v.Conf.Kind(), v.Conf.Dynamic
	}
	writeJSON(w, http.StatusOK, out)
}

// zoneCreate: {"zone":"example.org","ns":["ns1.example.com"],"assign_to":"alice","dry_run":true}
func (h *Handler) zoneCreate(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in struct {
		Zone     string   `json:"zone"`
		NS       []string `json:"ns"`
		AssignTo string   `json:"assign_to"`
		DryRun   bool     `json:"dry_run"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	p, err := h.svc.ZoneCreate(c.a, in.Zone, in.NS, in.AssignTo, !in.DryRun)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	code := http.StatusCreated
	if in.DryRun {
		code = http.StatusOK
	}
	writeJSON(w, code, map[string]any{"zone": p.Zone, "applied": !in.DryRun, "file": p.File, "stanza": p.Stanza,
		"content": p.Content, "parent": p.Parent, "shadow_checked": p.ShadowChecked, "shadowed": p.Shadowed, "delegated": p.Delegated, "assigned_to": p.AssignedTo,
		"warning": p.Warning})
}

// provision: POST /api/v1/provision {login, password, client, domain?,
// limits?, dry_run} — a billing system's order: the client's login (made
// once), a zone given to it when domain is set, and the login's limits when
// given (every key, absolute: the client's total). 201 when a login or zone
// was made, 200 otherwise (a retry, or limits only), 409 when the login or
// zone is someone else's.
func (h *Handler) provision(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in struct {
		Login    string               `json:"login"`
		Password string               `json:"password"`
		Client   string               `json:"client"`
		Domain   string               `json:"domain"`
		Limits   *service.LimitsInput `json:"limits"`
		DryRun   bool                 `json:"dry_run"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	var lim *store.Limits
	if in.Limits != nil {
		l, err := in.Limits.Limits()
		if err != nil {
			writeOpErr(w, c, err)
			return
		}
		lim = &l
	}
	res, err := h.svc.ProvisionWithLimits(c.a, in.Login, in.Password, in.Client, in.Domain, lim, in.DryRun)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	code := http.StatusOK
	if !in.DryRun && (res.LoginCreated || res.ZoneCreated) {
		code = http.StatusCreated
	}
	writeJSON(w, code, map[string]any{"login": res.Login, "zone": res.Zone, "login_created": res.LoginCreated,
		"zone_created": res.ZoneCreated, "limits_set": res.LimitsSet, "applied": !in.DryRun, "warning": res.Warning})
}

// provisionLimits: POST /api/v1/provision/limits {login, client, limits} —
// a billing system's change of plan (upgrade, downgrade, a product added or
// terminated): the login's limits, every key, absolute (the client's total
// over its products; 0 = none, -1 = unlimited). Lowering one deletes
// nothing. 200 with changed false when they already were so; 409 for a login
// that isn't that client's.
func (h *Handler) provisionLimits(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in struct {
		Login  string               `json:"login"`
		Client string               `json:"client"`
		Limits *service.LimitsInput `json:"limits"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Limits == nil {
		writeErr(w, http.StatusBadRequest, "limits required")
		return
	}
	l, err := in.Limits.Limits()
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	changed, err := h.svc.ProvisionLimits(c.a, in.Login, in.Client, l)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"login": strings.TrimSpace(in.Login), "limits": l, "changed": changed})
}

// provisionSuspend: POST /api/v1/provision/suspend|unsuspend {login,
// client} — a billing system's suspended (or reactivated) service: the
// client's own login switched off (or on). Its zones keep answering. 200
// with changed false when it already was so; 409 for a login that isn't
// that client's.
func (h *Handler) provisionSuspend(suspend bool) func(http.ResponseWriter, *http.Request, ctxActor) {
	return func(w http.ResponseWriter, r *http.Request, c ctxActor) {
		var in struct {
			Login  string `json:"login"`
			Client string `json:"client"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		changed, err := h.svc.ProvisionSuspend(c.a, in.Login, in.Client, suspend)
		if err != nil {
			writeOpErr(w, c, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"login": strings.TrimSpace(in.Login), "suspended": suspend, "changed": changed})
	}
}

// sso: POST /api/v1/sso {login, client} — a one-time sign-on link for a
// customer's login (the billing system's own customer only): the browser
// opens path on the admin UI's host within a minute, once.
func (h *Handler) sso(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in struct {
		Login  string `json:"login"`
		Client string `json:"client"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	tok, err := h.svc.SSOIssue(c.a, in.Login, in.Client)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": "/sso?t=" + tok, "expires_in": int(service.SSOTTL.Seconds())})
}

// zoneDelete: DELETE /api/v1/zones/{zone}[?dry_run=1] — managed zones only.
func (h *Handler) zoneDelete(w http.ResponseWriter, r *http.Request, c ctxActor) {
	dry := r.URL.Query().Get("dry_run") == "1"
	p, err := h.svc.ZoneDelete(c.a, r.PathValue("zone"), !dry)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": p.Zone, "applied": !dry, "file": p.File, "stanza": p.Stanza, "moved_to": p.MovedTo})
}

func (h *Handler) history(w http.ResponseWriter, r *http.Request, c ctxActor) {
	hist, err := h.svc.History(c.a, service.NormZone(r.PathValue("zone")))
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	type snap struct {
		ID      int64     `json:"id"`
		Serial  uint32    `json:"serial"`
		TakenAt time.Time `json:"taken_at"`
	}
	snaps := make([]snap, 0, len(hist.Snapshots))
	for _, sn := range hist.Snapshots {
		snaps = append(snaps, snap{sn.ID, sn.Serial, sn.TakenAt})
	}
	out := map[string]any{"zone": hist.Name, "restorable": hist.Restorable, "snapshots": snaps}
	if hist.HasDiff {
		out["last_change"] = map[string]any{"from_serial": hist.FromSerial, "to_serial": hist.ToSerial,
			"added": hist.Added, "removed": hist.Removed}
	}
	writeJSON(w, http.StatusOK, out)
}

// record: {"action":"add"|"del", "rr":"www 300 IN A 192.0.2.1", "dry_run":true}
func (h *Handler) record(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in struct {
		Action string `json:"action"`
		RR     string `json:"rr"`
		DryRun bool   `json:"dry_run"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	zone := r.PathValue("zone")
	warns := []string{}
	if in.Action == service.ActionAdd {
		// the same checks as the UI: a CNAME conflict is refused, the
		// SPF/DMARC warnings come back with the result.
		ws, err := h.svc.CheckRecord(c.a, zone, "", in.RR)
		if err != nil {
			writeOpErr(w, c, err)
			return
		}
		warns = append(warns, ws...)
	}
	res, err := h.svc.EditRecord(c.a, zone, in.Action, in.RR, !in.DryRun)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": res.Zone, "applied": !in.DryRun,
		"added": res.Added, "removed": res.Removed, "in_place": res.Static, "serial": res.Serial, "snapshot": res.Snapshot,
		"warnings": warns})
}

// restore: {"id": 42, "dry_run": true}
func (h *Handler) restore(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in struct {
		ID     int64 `json:"id"`
		DryRun bool  `json:"dry_run"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	res, err := h.svc.Restore(c.a, r.PathValue("zone"), in.ID, !in.DryRun)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zone": res.Zone, "applied": !in.DryRun, "snapshot": res.Snapshot.ID,
		"added": res.Added, "removed": res.Removed, "pre_snapshot": res.PreSnapshot})
}

type ddnsJSON struct {
	FQDN       string    `json:"fqdn"`
	Zone       string    `json:"zone"`
	TTL        uint32    `json:"ttl"`
	LastIP     string    `json:"last_ip,omitempty"`
	LastUpdate time.Time `json:"last_update,omitzero"`
	LastSeen   time.Time `json:"last_seen,omitzero"`
	Disabled   bool      `json:"disabled"`
	Owner      string    `json:"owner,omitempty"` // the user login that made it for itself
	CreatedAt  time.Time `json:"created_at,omitzero"`
	CreatedBy  string    `json:"created_by,omitempty"`
	Note       string    `json:"note,omitempty"`      // staff's: an admin's token only
	LastPeer   string    `json:"last_peer,omitempty"` // who made the last accepted update
	LastAgent  string    `json:"last_agent,omitempty"`
	Token      string    `json:"token,omitempty"` // only right after add / rotate
}

func (h *Handler) ddnsList(w http.ResponseWriter, r *http.Request, c ctxActor) {
	recs, err := h.svc.DDNSList(c.a)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	out := make([]ddnsJSON, 0, len(recs))
	for _, rec := range recs {
		out = append(out, ddnsJSON{FQDN: rec.FQDN, Zone: rec.Zone, TTL: rec.TTL, LastIP: rec.LastIP,
			LastUpdate: nonEpoch(rec.LastUpdate), LastSeen: nonEpoch(rec.LastSeen), Disabled: rec.Disabled,
			Owner: rec.Owner, CreatedAt: nonEpoch(rec.CreatedAt), CreatedBy: rec.CreatedBy, Note: rec.Note,
			LastPeer: rec.LastPeer, LastAgent: rec.LastAgent})
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": out})
}

// ddnsAdd: {"fqdn":"home", "zone":"ddns.example.com", "ttl":60} → the token,
// once. An admin's token may add "note" and "for" (a login, which then holds
// the name).
func (h *Handler) ddnsAdd(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in struct {
		FQDN string `json:"fqdn"`
		Zone string `json:"zone"`
		TTL  int    `json:"ttl"`
		Note string `json:"note"`
		For  string `json:"for"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	rec, tok, err := h.svc.DDNSCreate(c.a, service.NewDDNS{FQDN: in.FQDN, Zone: in.Zone, TTL: in.TTL, Note: in.Note, For: in.For})
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusCreated, ddnsJSON{FQDN: rec.FQDN, Zone: rec.Zone, TTL: rec.TTL, Token: tok})
}

func (h *Handler) ddnsRotate(w http.ResponseWriter, r *http.Request, c ctxActor) {
	rec, tok, err := h.svc.DDNSRotate(c.a, r.PathValue("fqdn"))
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, ddnsJSON{FQDN: rec.FQDN, Zone: rec.Zone, TTL: rec.TTL, Token: tok})
}

func (h *Handler) ddnsDel(w http.ResponseWriter, r *http.Request, c ctxActor) {
	if err := h.svc.DDNSDel(c.a, r.PathValue("fqdn")); err != nil {
		writeOpErr(w, c, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type vhostJSON struct {
	Host           string   `json:"host,omitempty"`
	Managed        bool     `json:"managed"`
	Upstream       string   `json:"upstream"`
	Redirect       string   `json:"redirect,omitempty"`      // a redirect host's target (then upstream is "")
	RedirectCode   int      `json:"redirect_code,omitempty"` // 301 (default), 302, 307, 308
	KeepPath       bool     `json:"keep_path,omitempty"`
	Disabled       *bool    `json:"disabled,omitempty"` // PUT without it keeps the host's current state
	UpstreamVerify bool     `json:"upstream_verify,omitempty"`
	PreserveHost   bool     `json:"preserve_host,omitempty"`
	BMCCompat      bool     `json:"bmc_compat,omitempty"`
	ConsolePorts   []int    `json:"console_ports,omitempty"`
	Allow          []string `json:"allow,omitempty"`
	RateLimit      int      `json:"rate_limit,omitempty"`
	BasicAuth      []string `json:"basic_auth,omitempty"` // "user:bcrypt" entries (hashes, never passwords)
}

func (v vhostJSON) rule() config.ProxyRule {
	r := config.ProxyRule{Upstream: v.Upstream, UpstreamVerify: v.UpstreamVerify, PreserveHost: v.PreserveHost,
		BMCCompat: v.BMCCompat, ConsolePorts: v.ConsolePorts, Allow: v.Allow, RateLimit: v.RateLimit, BasicAuth: v.BasicAuth,
		Redirect: v.Redirect, RedirectCode: v.RedirectCode, KeepPath: v.KeepPath}
	if v.Disabled != nil {
		r.Disabled = *v.Disabled
	}
	return r
}

func (h *Handler) vhosts(w http.ResponseWriter, r *http.Request, c ctxActor) {
	es, err := h.svc.VhostList(c.a)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	out := make([]vhostJSON, 0, len(es))
	for _, e := range es {
		ru := e.Rule
		v := vhostJSON{Host: e.Host, Managed: e.Managed, Upstream: ru.Upstream, UpstreamVerify: ru.UpstreamVerify,
			PreserveHost: ru.PreserveHost, BMCCompat: ru.BMCCompat, ConsolePorts: ru.ConsolePorts, Allow: ru.Allow,
			RateLimit: ru.RateLimit, BasicAuth: ru.BasicAuth, Redirect: ru.Redirect, KeepPath: ru.KeepPath, Disabled: &ru.Disabled}
		if ru.Redirect != "" {
			v.RedirectCode = ru.Code()
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"vhosts": out})
}

// vhostSet: PUT /api/v1/vhosts/{host}?dry_run=1 with the rule as the body.
func (h *Handler) vhostSet(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in vhostJSON
	if !readJSON(w, r, &in) {
		return
	}
	dry := r.URL.Query().Get("dry_run") == "1"
	rule := in.rule()
	if in.Disabled == nil {
		// as the CLI: changing a disabled host mustn't put it back online
		if e, err := h.svc.VhostGet(c.a, r.PathValue("host")); err == nil {
			rule.Disabled = e.Rule.Disabled
		}
	}
	res, err := h.svc.VhostSet(c.a, r.PathValue("host"), rule, !dry)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": res.Host, "action": res.Action, "applied": !dry, "fragment": res.Fragment})
}

func (h *Handler) vhostDel(w http.ResponseWriter, r *http.Request, c ctxActor) {
	dry := r.URL.Query().Get("dry_run") == "1"
	res, err := h.svc.VhostRemove(c.a, r.PathValue("host"), !dry)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"host": res.Host, "action": res.Action, "applied": !dry})
}

func (h *Handler) users(w http.ResponseWriter, r *http.Request, c ctxActor) {
	us, err := h.svc.Users(c.a)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	type userJSON struct {
		Name     string   `json:"name"`
		Role     string   `json:"role"`
		Disabled bool     `json:"disabled"`
		MFA      bool     `json:"mfa"`
		Source   string   `json:"source"` // always "db" now (goddns.conf logins are gone); kept for API compatibility
		Zones    []string `json:"zones"`
		DDNS     []string `json:"ddns_names"`  // assigned by name grant
		Proxy    []string `json:"proxy_hosts"` // assigned by name grant
	}
	out := make([]userJSON, 0, len(us))
	for _, u := range us {
		out = append(out, userJSON{Name: u.Name, Role: u.Role, Disabled: u.Disabled, MFA: u.MFA, Source: "db", Zones: u.Zones,
			DDNS: nonNil(u.Names.DDNS), Proxy: nonNil(u.Names.Proxy)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (h *Handler) grant(w http.ResponseWriter, r *http.Request, c ctxActor) {
	if err := h.svc.Grant(c.a, r.PathValue("user"), r.PathValue("zone")); err != nil {
		writeOpErr(w, c, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request, c ctxActor) {
	if err := h.svc.Revoke(c.a, r.PathValue("user"), r.PathValue("zone")); err != nil {
		writeOpErr(w, c, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// provisionPurge: POST /api/v1/provision/purge {login, client, kinds} — a
// billing system's terminated plan: what that client's login made on shared
// domains, of the kinds given ("ddns": its DynDNS names on shared zones),
// is deleted. Never a zone, never a name in a zone the login holds. 200
// {deleted}; 409 for a login that isn't that client's.
func (h *Handler) provisionPurge(w http.ResponseWriter, r *http.Request, c ctxActor) {
	var in struct {
		Login  string   `json:"login"`
		Client string   `json:"client"`
		Kinds  []string `json:"kinds"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	res, err := h.svc.ProvisionPurge(c.a, in.Login, in.Client, in.Kinds)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"login": strings.TrimSpace(in.Login), "deleted": res})
}

// sharedList: GET /api/v1/shared — the domains declared shared (admin).
func (h *Handler) sharedList(w http.ResponseWriter, r *http.Request, c ctxActor) {
	list, err := h.svc.SharedList(c.a, "")
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, d := range list {
		out = append(out, map[string]any{"name": d.Name, "kind": d.Kind, "created_at": d.CreatedAt.UTC().Format(time.RFC3339), "created_by": d.CreatedBy})
	}
	writeJSON(w, http.StatusOK, map[string]any{"shared": out})
}

// sharedPut / sharedDel: PUT|DELETE /api/v1/shared/{kind}/{name} — declare
// a zone shared for DynDNS, or take it back (refused while customers' names
// are in it). 204; already so: 204 too.
func (h *Handler) sharedPut(w http.ResponseWriter, r *http.Request, c ctxActor) {
	if err := h.svc.SharedAdd(c.a, r.PathValue("kind"), r.PathValue("name")); err != nil && !service.IsNoChange(err) {
		writeOpErr(w, c, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) sharedDel(w http.ResponseWriter, r *http.Request, c ctxActor) {
	if err := h.svc.SharedDel(c.a, r.PathValue("kind"), r.PathValue("name")); err != nil && !service.IsNoChange(err) {
		writeOpErr(w, c, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// nameGrant assigns one DynDNS name or proxy host to a login.
func (h *Handler) nameGrant(w http.ResponseWriter, r *http.Request, c ctxActor) {
	if err := h.svc.NameGrant(c.a, r.PathValue("user"), r.PathValue("kind"), r.PathValue("name")); err != nil {
		writeOpErr(w, c, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// nameRevoke takes one back. For a DynDNS name the token is replaced unless
// ?keep_token=1; the new one is in the answer, the only time it's shown.
func (h *Handler) nameRevoke(w http.ResponseWriter, r *http.Request, c ctxActor) {
	kind := r.PathValue("kind")
	rotate := kind == service.NameKindDDNS && r.URL.Query().Get("keep_token") != "1"
	tok, err := h.svc.NameRevoke(c.a, r.PathValue("user"), kind, r.PathValue("name"), rotate)
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	if tok == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok})
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonEpoch(t time.Time) time.Time {
	if t.Unix() <= 0 {
		return time.Time{}
	}
	return t
}
