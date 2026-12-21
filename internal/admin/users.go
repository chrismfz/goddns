package admin

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chrismfz/goddns/internal/service"
)

// handleUsers is the admin's login management page. GET lists every login
// (goddns.conf admins read-only, database users editable) with an add form;
// POST op=add|role|disable|enable|passwd|del changes one (CSRF-checked; the
// service enforces the role, the last-admin guard and audits). Delete is
// two-phase like every destructive action.
func (h *Handler) handleUsers(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method != http.MethodPost {
		h.renderUsers(w, a, 0, "")
		return
	}
	if !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	var err error
	switch r.FormValue("op") {
	case "add":
		err = h.svc.UserAdd(a, name, r.FormValue("pass"), r.FormValue("role"))
	case "role":
		err = h.svc.UserSetRole(a, name, r.FormValue("role"))
	case "disable":
		err = h.svc.UserSetDisabled(a, name, true)
	case "enable":
		err = h.svc.UserSetDisabled(a, name, false)
	case "passwd":
		// Resetting your own password here ends your session too (goauth
		// signs out every session of a login whose password changes).
		err = h.svc.UserSetPassword(a, name, r.FormValue("pass"))
	case "mfareset":
		err = h.svc.UserResetMFA(a, name)
	case "grant":
		err = h.svc.Grant(a, name, r.FormValue("zone"))
	case "revoke":
		err = h.svc.Revoke(a, name, r.FormValue("zone"))
	case "assign":
		err = h.svc.NameGrant(a, name, r.FormValue("kind"), r.FormValue("item"))
	case "unassign":
		kind, item := r.FormValue("kind"), r.FormValue("item")
		// A DynDNS name: confirm first, offering (on by default) to
		// replace its token — the login may know the current one.
		if kind == service.NameKindDDNS && r.FormValue("confirm") != "1" {
			var others []string
			if hs, err := h.svc.NameHolders(a, kind); err == nil {
				for _, u := range hs[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(item)), ".")] {
					if u != name {
						others = append(others, u)
					}
				}
			}
			render(w, userUnassignTmpl, map[string]any{"Version": h.version, "User": a.User, "Active": "users",
				"CSRF": h.csrfFor(a.User), "Name": name, "Kind": kind, "Item": item, "Others": others})
			return
		}
		var tok string
		tok, err = h.svc.NameRevoke(a, name, kind, item, r.FormValue("rotate") == "1")
		if err == nil && tok != "" {
			render(w, userUnassignTmpl, map[string]any{"Version": h.version, "User": a.User, "Active": "users",
				"CSRF": h.csrfFor(a.User), "Name": name, "Kind": kind, "Item": item, "Done": true, "Token": tok})
			return
		}
	case "link":
		err = h.svc.ProvisionLink(a, name, r.FormValue("client"))
	case "unlink":
		err = h.svc.ProvisionUnlink(a, name)
	case "del":
		if r.FormValue("confirm") != "1" {
			render(w, userDelTmpl, map[string]any{"Version": h.version, "CSRF": h.csrfFor(a.User), "Name": name})
			return
		}
		err = h.svc.UserDel(a, name)
	default:
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err != nil && !service.IsNoChange(err) {
		if service.IsForbidden(err) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h.renderUsers(w, a, http.StatusBadRequest, err.Error())
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (h *Handler) renderUsers(w http.ResponseWriter, a service.Actor, code int, msg string) {
	users, err := h.svc.Users(a)
	if err != nil {
		h.renderOpErr(w, err)
		return
	}
	// what can be assigned: every DynDNS name and proxy host configured here
	var ddnsNames []string
	if recs, err := h.svc.DDNSList(a); err == nil {
		for _, r := range recs {
			ddnsNames = append(ddnsNames, strings.TrimSuffix(r.FQDN, "."))
		}
	}
	cfg := h.cfg()
	hosts := append(cfg.ProxyHosts(), cfg.DisabledProxyHosts()...)
	sort.Strings(hosts)
	renderStatus(w, code, usersTmpl, map[string]any{
		"Version": h.version, "User": a.User, "Active": "users", "CSRF": h.csrfFor(a.User),
		"Users": users, "Error": msg, "DDNSNames": ddnsNames, "ProxyHosts": hosts,
	})
}

// handleAccount lets any login change its own password (database users; a
// goddns.conf admin is told to change it in the file). The session is
// re-issued afterwards, because the password change rotates the credential
// fingerprint the old cookie was bound to.
func (h *Handler) accountData(a service.Actor) map[string]any {
	toks, _ := h.svc.APITokens(a, a.User)
	f, _ := h.factors(a.User)
	return map[string]any{
		"Version": h.version, "User": a.User, "Active": "account", "CSRF": h.csrfFor(a.User),
		"Role": a.Role, "Restricted": a.Role != service.RoleAdmin,
		"Factors": f, "MFAMissing": h.mfaMissing(a.User), "MFALocked": h.mfaRequiredFor(a.User),
		"Tokens": toks, "Scopes": service.ScopesFor(a.Role),
	}
}

// handleAPIToken creates (op=add) or revokes (op=revoke) one of your own API
// tokens. A new token is shown once, on the account page.
func (h *Handler) handleAPIToken(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var data map[string]any
	switch r.FormValue("op") {
	case "add":
		days, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("expires")))
		var nets []string
		for _, f := range strings.FieldsFunc(r.FormValue("allow"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' }) {
			nets = append(nets, f)
		}
		t, tok, err := h.svc.APITokenCreate(a, a.User, r.FormValue("name"), r.Form["scope"], nets, days)
		if err != nil {
			data = h.accountData(a)
			if service.IsForbidden(err) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			data["TokenError"] = err.Error()
			renderStatus(w, http.StatusBadRequest, accountTmpl, data)
			return
		}
		data = h.accountData(a) // now including the new token
		data["NewToken"], data["NewTokenName"] = tok, t.Name
		render(w, accountTmpl, data)
	case "revoke":
		id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err := h.svc.APITokenRevoke(a, id); err != nil {
			data = h.accountData(a)
			if service.IsForbidden(err) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			data["TokenError"] = err.Error()
			renderStatus(w, http.StatusBadRequest, accountTmpl, data)
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	default:
		http.Error(w, "bad request", http.StatusBadRequest)
	}
}

func (h *Handler) handleAccount(w http.ResponseWriter, r *http.Request, a service.Actor) {
	data := h.accountData(a)
	if r.Method != http.MethodPost {
		render(w, accountTmpl, data)
		return
	}
	if !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// The current-password check is a password oracle like /login, so it is
	// throttled like one: per account (a stolen session must not get unlimited
	// guesses) and per source IP.
	keys := []string{"acct:" + a.User, "ip:" + a.Peer}
	for _, k := range keys {
		if until := h.throttle.blockedUntil(k); !until.IsZero() {
			w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(until).Seconds())+1))
			data["Error"] = "too many attempts — wait a minute"
			renderStatus(w, http.StatusTooManyRequests, accountTmpl, data)
			return
		}
	}
	next := r.FormValue("new")
	if next != r.FormValue("repeat") {
		data["Error"] = "the new passwords don't match"
		renderStatus(w, http.StatusBadRequest, accountTmpl, data)
		return
	}
	err := h.svc.ChangeOwnPassword(a, r.FormValue("current"), next)
	switch {
	case errors.Is(err, service.ErrBusy):
		w.Header().Set("Retry-After", "5")
		data["Error"] = "busy — try again in a few seconds"
		renderStatus(w, http.StatusServiceUnavailable, accountTmpl, data)
		return
	case errors.Is(err, service.ErrWrongPassword):
		for _, k := range keys {
			h.throttle.fail(k)
		}
		h.audit(a.User, a.Peer, "account-passwd-failed")
		fallthrough
	case err != nil:
		data["Error"] = err.Error()
		renderStatus(w, http.StatusBadRequest, accountTmpl, data)
		return
	}
	h.throttle.ok("acct:" + a.User)
	// goauth has ended every session of this login, this one included.
	data["Done"] = true
	render(w, accountTmpl, data)
}

// handleUserHome is a non-admin login's landing page: its granted zones and
// the DDNS records in them, with the add form limited to those zones.
func (h *Handler) handleUserHome(w http.ResponseWriter, r *http.Request, a service.Actor) {
	zones, err := h.svc.MyZones(a)
	if err != nil {
		h.renderOpErr(w, err)
		return
	}
	recs, err := h.svc.DDNSList(a)
	if err != nil {
		h.renderOpErr(w, err)
		return
	}
	data := map[string]any{
		"Version": h.version, "User": a.User, "Active": "home", "Restricted": true, "Role": a.Role,
		"MyZones": zones, "CSRF": h.csrfFor(a.User),
	}
	if err := h.overview(a, recs, data); err != nil {
		h.renderOpErr(w, err)
		return
	}
	render(w, userHomeTmpl, data)
}

const userPages = `
{{define "user-unassign"}}{{template "head" .}}{{template "topbar" .}}
<main>
{{if .Done}}<div class="card"><h2>Revoked <span class="mono">{{.Item}}</span> from {{.Name}}</h2>
<p>The token was replaced. The new one, shown <b>once</b> — give it to whoever keeps the router:</p>
<pre class="mono" style="user-select:all">{{.Token}}</pre>
<p><a href="/users">Back to users</a> · <a href="/ddns?name={{.Item}}#setup">Set-up help</a></p></div>
{{else}}<div class="card"><h2>Revoke <span class="mono">{{.Item}}</span> from {{.Name}}?</h2>
<p>{{.Name}} stops seeing this DynDNS name. The name and its address stay.</p>
<form method="post" action="/users"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="unassign"><input type="hidden" name="kind" value="{{.Kind}}"><input type="hidden" name="item" value="{{.Item}}"><input type="hidden" name="confirm" value="1">
<p><label><input type="checkbox" name="rotate" value="1" checked> <b>Also replace the token</b></label><br><span class="muted">{{.Name}} may know the current one. The name's router stops updating until it gets the new token.</span></p>
{{if .Others}}<p class="warn">▲ Also assigned to {{range $i, $u := .Others}}{{if $i}}, {{end}}<b>{{$u}}</b>{{end}}: a new token stops their router too until they get it. Untick the box to keep it.</p>{{end}}
<button class="danger" type="submit">Revoke</button> <a class="btn ghost" href="/users">Cancel</a></form></div>{{end}}
</main></body></html>{{end}}

{{define "users"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><span class="here">users</span><span class="sp"></span><span class="muted">goddns {{.Version}}</span></div>
<main>
<div class="page-head"><div><h1>Users</h1><div class="muted">Who can sign in, and what each login reaches. Changes are in each row's <b>Actions</b> menu.</div></div>
<div class="actions"><a class="btn" href="#add">+ Add user</a></div></div>
{{if .Error}}<div class="note err">{{.Error}}</div>{{end}}
<div class="card users-card"><table class="users">
<thead><tr><th>user</th><th>role</th><th>state</th><th>MFA</th><th>created</th><th>access</th><th title="the billing customer (WHMCS) this login belongs to: their later orders add zones here">customer</th><th><span class="sr">actions</span></th></tr></thead>
<tbody>
{{range .Users}}{{$u := .Name}}<tr>
<td><b>{{.Name}}</b></td>
<td><span class="badge">{{.Role}}</span></td>
<td>{{if .Disabled}}<span class="badge warn">disabled</span>{{else}}<span class="muted">enabled</span>{{end}}</td>
<td>{{if .MFA}}<span class="ok">on</span>{{else}}<span class="muted">off</span>{{end}}</td>
<td class="muted nowrap">{{.Created}}</td>
<td><div class="chips-row">
{{range .Zones}}<form class="chip" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{$u}}"><input type="hidden" name="op" value="revoke"><input type="hidden" name="zone" value="{{.}}"><span title="zone">{{.}}</span><button class="x" type="submit" title="revoke" aria-label="Revoke zone {{.}} from {{$u}}">×</button></form>
{{end}}{{range .Names.DDNS}}<form class="chip ddns" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{$u}}"><input type="hidden" name="op" value="unassign"><input type="hidden" name="kind" value="ddns"><input type="hidden" name="item" value="{{.}}"><span title="DynDNS name">{{.}}</span><button class="x" type="submit" title="revoke" aria-label="Revoke DynDNS name {{.}} from {{$u}}">×</button></form>
{{end}}{{range .Names.Proxy}}<form class="chip proxy" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{$u}}"><input type="hidden" name="op" value="unassign"><input type="hidden" name="kind" value="proxy"><input type="hidden" name="item" value="{{.}}"><span title="proxy host">⇄ {{.}}</span><button class="x" type="submit" title="revoke" aria-label="Revoke proxy host {{.}} from {{$u}}">×</button></form>
{{end}}{{if eq .Role "admin"}}<span class="muted" title="an admin reaches every zone, name and proxy host">{{if or .Zones .Names.DDNS .Names.Proxy}}(unused while admin){{else}}everything (admin){{end}}</span>{{else if not (or .Zones .Names.DDNS .Names.Proxy)}}<span class="muted">nothing yet</span>{{end}}
</div></td>
<td>{{if .Client}}<form class="chip" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="unlink"><span>{{.Client}}</span><button class="x" type="submit" title="unlink: later orders of this customer no longer reach this login" aria-label="Unlink customer {{.Client}} from {{.Name}}">×</button></form>{{else}}<span class="muted">—</span>{{end}}{{if .Limits}}<div class="muted hint mono" title="limits (its plan): goddns user limits {{.Name}}">{{.Limits}}</div>{{end}}</td>
<td class="acts"><details class="menu" name="user-actions"><summary class="btn ghost sm">Actions<span class="sr"> for {{.Name}}</span> ▾</summary>
<div class="menu-body umenu">
<div class="label">Access</div>
<form class="mrow" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="grant"><input name="zone" placeholder="zone" aria-label="Zone to grant to {{.Name}}"><button class="ghost sm" type="submit">Grant</button></form>
{{if eq .Role "user"}}<form class="mrow" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="assign"><input type="hidden" name="kind" value="ddns"><select name="item" aria-label="DynDNS name to assign to {{.Name}}"><option value="">DynDNS name…</option>{{range $.DDNSNames}}<option>{{.}}</option>{{end}}</select><button class="ghost sm" type="submit">Assign</button></form>
<form class="mrow" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="assign"><input type="hidden" name="kind" value="proxy"><select name="item" aria-label="Proxy host to assign to {{.Name}}"><option value="">proxy host…</option>{{range $.ProxyHosts}}<option>{{.}}</option>{{end}}</select><button class="ghost sm" type="submit">Assign</button></form>
{{if not .Client}}<form class="mrow" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="link"><input name="client" placeholder="customer, e.g. whmcs:842" class="mono" aria-label="Billing customer to link to {{.Name}}"><button class="ghost sm" type="submit" title="this login is that customer's: their next orders (mydns) add zones to it">Link</button></form>{{end}}
{{else}}<div class="muted hint">An admin reaches every zone and name; DynDNS names, proxy hosts and a customer are for user logins.</div>{{end}}
<hr>
<div class="label">Account</div>
<form class="mrow" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="role"><select name="role" aria-label="Role of {{.Name}}"><option value="admin" {{if eq .Role "admin"}}selected{{end}}>admin</option><option value="user" {{if eq .Role "user"}}selected{{end}}>user</option></select><button class="ghost sm" type="submit">Set role</button></form>
<form class="mrow" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="passwd"><input name="pass" type="password" placeholder="new password" autocomplete="new-password" aria-label="New password for {{.Name}}"><button class="ghost sm" type="submit">Reset</button></form>
<div class="mrow">
<form method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}">{{if .Disabled}}<input type="hidden" name="op" value="enable"><button class="ghost sm" type="submit">Enable login</button>{{else}}<input type="hidden" name="op" value="disable"><button class="ghost sm" type="submit">Disable login</button>{{end}}</form>
{{if .MFA}}<form method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="mfareset"><button class="danger sm" type="submit" title="remove their authenticator, recovery codes and passkeys (lost phone)">Reset MFA</button></form>{{end}}
</div>
<hr>
<form class="mrow spread" method="post" action="/users"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="del"><span class="muted hint">Asks again before it deletes.</span><button class="danger sm" type="submit">Delete user…</button></form>
</div></details></td>
</tr>{{end}}
</tbody></table></div>
<div class="card" id="add"><h3>Add a user</h3><form method="post" action="/users" class="row">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="op" value="add">
<div><label for="add-name">user</label><input id="add-name" name="name" autocomplete="off"></div>
<div><label for="add-pass">password</label><input id="add-pass" name="pass" type="password" autocomplete="new-password"></div>
<div><label for="add-role">role</label><select id="add-role" name="role"><option value="user">user</option><option value="admin">admin</option></select></div>
<button type="submit">add user</button>
</form>
<div class="muted" style="font-size:.72rem;margin-top:.6rem">An <b>admin</b> can do everything. A <b>user</b> manages only the zones granted to it — view, history, record edits, restore, and the DDNS tokens in those zones — plus their own password; nothing server-wide. A grant is one zone, not its subzones. Changing a role, password or state ends that user's sessions.</div>
</div>
</main></body></html>{{end}}

{{define "userdel"}}{{template "head" .}}
<header><div><a href="/" class="logo">goddns</a></div><div><a href="/users">cancel</a></div></header>
<main><h2>{{.Name}}</h2>
<div class="card"><p>Delete this user? Their sessions end at once.</p>
<form method="post" action="/users">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}">
<input type="hidden" name="op" value="del"><input type="hidden" name="confirm" value="1">
<button class="danger" type="submit">yes, delete</button>
<a href="/users" style="margin-left:1rem;color:#9aa4b2">cancel</a>
</form></div></main></body></html>{{end}}

{{define "account"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><span class="here">account</span><span class="sp"></span><span class="muted">{{.User}} · {{.Role}}</span></div>
<main>
{{if .MFAMissing}}<div class="card" style="border-color:#5a4a22"><b class="warn">Set up two-factor sign-in to continue.</b> Admin logins need an authenticator app (TOTP) — the rest of the admin UI opens once it's set up.</div>{{end}}
<h2>two-factor sign-in</h2>
<div class="card" id="sec" data-totp="{{.Factors.TOTP}}">
<div>authenticator app (TOTP): {{if .Factors.TOTP}}<span class="ok">on</span> · recovery codes left: <b>{{.Factors.RecoveryCodes}}</b>{{else}}<span class="warn">off</span>{{end}}</div>
<div style="margin-top:.7rem"><label>your current password</label> <input id="sec-password" type="password" autocomplete="current-password" size="24"> <span class="muted">every change here asks for it</span></div>
<div style="margin-top:.6rem">
{{if not .Factors.TOTP}}<button type="button" id="totp-start">set up authenticator</button>{{else}}<button type="button" id="codes-regen">new recovery codes</button>{{if not .MFALocked}} <button type="button" class="danger" id="mfa-disable">turn off two-factor</button>{{end}}{{end}}
</div>
<div id="sec-msg" class="warn" style="margin-top:.6rem;display:none"></div>
<div id="totp-enrol" style="display:none;margin-top:.8rem">
<div>Scan this with your authenticator app (Google Authenticator, Aegis, 1Password, ...):</div>
<img id="totp-qr" alt="QR code" style="background:#fff;padding:8px;margin:.5rem 0;width:200px;height:200px;image-rendering:pixelated">
<div class="muted" style="font-size:.78rem">or enter this key by hand: <code id="totp-secret"></code></div>
<div style="margin-top:.5rem"><label>then the 6-digit code it shows</label> <input id="totp-code" inputmode="numeric" autocomplete="one-time-code" size="8"> <button type="button" id="totp-confirm">confirm</button></div>
</div>
<div id="codes-box" style="display:none;margin-top:.8rem">
<div class="warn">Recovery codes — save them now (each works once if you lose your phone); they are not shown again:</div>
<pre id="codes" class="tok" style="white-space:pre-wrap"></pre>
<a href="/account">done</a>
</div>
{{if .MFALocked}}<div class="muted" style="font-size:.72rem;margin-top:.5rem">Admins can't turn two-factor off themselves (require_mfa); if you lose your phone, use a recovery code, or another admin can reset it on the users page.</div>{{end}}
</div>
<noscript><div class="card warn">This section needs JavaScript (one small script from this server).</div></noscript>
<script src="/static/security.js"></script>

<h2>change your password</h2>
{{if .Error}}<div class="card" style="border-color:#5a2230;color:#ff8aa6">{{.Error}}</div>{{end}}
{{if .Done}}<div class="card">Password changed. Every session of your login has been signed out, this one too — <a href="/login">sign in again</a>.</div>
{{else}}<div class="card"><form method="post" action="/account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div><label>current password</label><input name="current" type="password" autocomplete="current-password" style="width:100%"></div>
<div style="margin-top:.6rem"><label>new password</label><input name="new" type="password" autocomplete="new-password" style="width:100%"></div>
<div style="margin-top:.6rem"><label>repeat</label><input name="repeat" type="password" autocomplete="new-password" style="width:100%"></div>
<div style="margin-top:.8rem"><button type="submit">change password</button></div>
</form></div>{{end}}

<h2>API tokens</h2>
{{if .NewToken}}<div class="card">
<div class="warn">Token <b>{{.NewTokenName}}</b> — copy it now, it is shown once (only its hash is stored):</div>
<div class="tok">{{.NewToken}}</div>
<div class="muted" style="font-size:.78rem;margin-top:.4rem">Send it as a header, never in a URL: <code>curl -H "Authorization: Bearer &lt;token&gt;" https://&lt;goddns-host&gt;:8245/api/v1/me</code></div>
</div>{{end}}
{{if .TokenError}}<div class="card" style="border-color:#5a2230;color:#ff8aa6">{{.TokenError}}</div>{{end}}
<div class="card"><table>
<tr><th>name</th><th>scopes</th><th>allow</th><th>expires</th><th>last used</th><th></th></tr>
{{range .Tokens}}<tr><td><b>{{.Name}}</b></td><td class="muted">{{range $i, $s := .Scopes}}{{if $i}}, {{end}}{{$s}}{{end}}</td>
<td class="muted">{{if .AllowNets}}{{range $i, $n := .AllowNets}}{{if $i}}, {{end}}{{$n}}{{end}}{{else}}anywhere{{end}}</td>
<td>{{if .Expired}}<span class="warn">{{.Expires}} (expired)</span>{{else}}{{.Expires}}{{end}}</td><td class="muted">{{.LastUsed}}</td>
<td><form method="post" action="/account/apitoken" style="display:inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="op" value="revoke"><input type="hidden" name="id" value="{{.ID}}"><button class="danger sm" type="submit">revoke</button></form></td></tr>
{{else}}<tr><td colspan="6" class="muted">(no API tokens)</td></tr>{{end}}
</table></div>
<div class="card"><form method="post" action="/account/apitoken">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="op" value="add">
<div><label>name</label> <input name="name" placeholder="e.g. ci" autocomplete="off"></div>
<div style="margin-top:.4rem"><label>scopes</label> {{range .Scopes}}<label style="margin-right:.8rem"><input type="checkbox" name="scope" value="{{.}}"> {{.}}</label>{{end}}</div>
<div style="margin-top:.4rem"><label>allow</label> <input name="allow" placeholder="optional: 203.0.113.0/24, 2001:db8::/48" size="40"></div>
<div style="margin-top:.4rem"><label>expires in</label> <input name="expires" value="90" size="4"> days <span class="muted">(0 = never)</span></div>
<div style="margin-top:.6rem"><button type="submit">create API token</button></div>
</form>
<div class="muted" style="font-size:.72rem;margin-top:.5rem">A token acts as you — never with more than your role and zones — narrowed to the scopes you tick. Revoking it, or disabling your login, stops it at once.</div>
</div>
</main></body></html>{{end}}

{{define "userhome"}}{{template "head" .}}{{template "topbar" .}}
<main>
{{template "overview" .}}
</main></body></html>{{end}}
`
