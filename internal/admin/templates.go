package admin

import (
	"html/template"
	"log"
	"net/http"

	"github.com/chrismfz/goddns/internal/service"
)

const (
	loginTmpl          = "login"
	dashTmpl           = "dash"
	resultTmpl         = "result"
	logsTmpl           = "logs"
	trafficTmpl        = "traffic"
	confirmTmpl        = "confirm"
	helpTmpl           = "help"
	zonesTmpl          = "zones"
	zoneViewTmpl       = "zoneview"
	zoneHistTmpl       = "zonehist"
	recordConfirmTmpl  = "recordconfirm"
	restoreConfirmTmpl = "restoreconfirm"
	proxyFormTmpl      = "proxyform"
	proxyConfirmTmpl   = "proxyconfirm"
	passwdTmpl         = "passwd"
	usersTmpl          = "users"
	userDelTmpl        = "userdel"
	accountTmpl        = "account"
	userHomeTmpl       = "userhome"
	zoneConfirmTmpl    = "zoneconfirm"
	editableConfTmpl   = "editableconfirm"
	recordFormTmpl     = "recordform"
	ptrTmpl            = "ptr"
)

var tmpls = template.Must(template.Must(template.Must(template.Must(template.New("").Funcs(template.FuncMap{"pretty": service.PrettyRR}).Parse(pages)).Parse(userPages)).Parse(zonePages)).Parse(recordPages))

func render(w http.ResponseWriter, name string, data any) { renderStatus(w, 0, name, data) }

// renderStatus renders with a non-200 status. The security headers must be set
// BEFORE WriteHeader — headers added after it are silently dropped — so an
// error page goes through here, never WriteHeader-then-render.
func renderStatus(w http.ResponseWriter, code int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	// Locked-down CSP: no scripts at all, inline styles only, forms only to
	// self. Defence in depth behind html/template auto-escaping.
	// The login and account pages load one script each from this server
	// (goauth's JSON login / second factors): script-src 'self' there, no
	// scripts anywhere else.
	script := ""
	if name == loginTmpl || name == accountTmpl {
		script = "; script-src 'self'; connect-src 'self'"
	}
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"+script)
	if code != 0 {
		w.WriteHeader(code)
	}
	if err := tmpls.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("admin: template %s: %v", name, err)
	}
}

const pages = `
{{define "head"}}<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>goddns</title>
<link rel="stylesheet" href="/static/goddns.css"></head><body>{{end}}

{{/* topbar: the persistent main nav, identical on every signed-in page so the
   menu never disappears. .Active selects which link is highlighted;
   .Restricted (a non-admin login) shows only the pages that role reaches. */}}
{{define "topbar"}}<header>
<a href="/" class="logo" aria-label="goddns home">goddns</a>
<nav aria-label="Main">
{{if .Restricted}}<a href="/" {{if eq .Active "home"}}class="on" aria-current="page"{{end}}>Overview</a>
<a href="/zones" {{if eq .Active "zones"}}class="on" aria-current="page"{{end}}>Zones</a>
{{else}}<a href="/" {{if eq .Active "dash"}}class="on" aria-current="page"{{end}}>Overview</a>
<a href="/zones" {{if eq .Active "zones"}}class="on" aria-current="page"{{end}}>Zones</a>
<a href="/logs?which=access" {{if eq .Active "logs"}}class="on" aria-current="page"{{end}}>Logs</a>
<a href="/traffic" {{if eq .Active "traffic"}}class="on" aria-current="page"{{end}}>Traffic</a>
<a href="/users" {{if eq .Active "users"}}class="on" aria-current="page"{{end}}>Users</a>
<a href="/passwd" {{if eq .Active "passwd"}}class="on" aria-current="page"{{end}}>Hash</a>{{end}}
<a href="/account" {{if eq .Active "account"}}class="on" aria-current="page"{{end}}>Settings</a>
</nav>
<span class="grow"></span>
<div class="who"><span>{{.User}}</span><a href="/logout">Sign out</a></div>
</header>{{end}}

{{define "login"}}{{template "head" .}}
<main style="max-width:340px;margin-top:12vh">
<div style="display:flex;align-items:center;gap:10px;font-family:var(--mono);font-size:22px;font-weight:500;margin-bottom:1rem"><span aria-hidden="true" style="width:12px;height:12px;border-radius:50%;background:var(--accent)"></span>goddns</div>
<div id="msg" class="card" style="border-color:#5a2230;color:#ff8aa6;display:none"></div>
<form id="pw-form" class="card" method="post" action="/auth/login" autocomplete="on">
<div><label for="login-username">user</label><input id="login-username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" autofocus required style="width:100%"></div>
<div style="margin-top:.6rem"><label for="login-password">password</label><input id="login-password" name="password" type="password" autocomplete="current-password" required style="width:100%"></div>
<div style="margin-top:.6rem"><label for="login-code" id="login-code-label">code</label><input id="login-code" name="code" type="text" inputmode="numeric" autocomplete="off" pattern="[0-9]*" maxlength="6" style="width:100%;font-size:1.2rem;letter-spacing:.35em;text-align:center"></div>
<div class="muted" style="font-size:.72rem;margin-top:.3rem"><a href="#" id="use-recovery">use a recovery code instead</a> · leave empty if your login has no authenticator</div>
<div style="margin-top:.9rem"><button type="submit">sign in</button></div>
</form>
<noscript><div class="card warn">Signing in needs JavaScript (one small script from this server).</div></noscript>
<div class="muted" style="font-size:.7rem;margin-top:1rem">goddns {{.Version}}</div>
<script src="/static/login.js"></script>
</main></body></html>{{end}}

{{/* ddnstable: the DDNS records with help/rotate/delete — the dashboard and a
   user's home both render it from .Records + .CSRF. */}}
{{define "ddnstable"}}<div class="tablebox"><table>
<thead><tr><th scope="col">Name</th><th scope="col">Points to</th><th scope="col">Last update</th><th scope="col">Router last seen</th><th scope="col"><span class="sr">Actions</span></th></tr></thead><tbody>
{{range .Records}}<tr>
<td><span class="mono">{{.FQDN}}</span>{{if ne .State "enabled"}} <span class="badge warn">{{.State}}</span>{{end}}<div class="muted" style="font-size:12px">{{.Zone}} · TTL {{.TTL}}</div></td>
<td class="mono">{{if .LastIP}}{{.LastIP}}{{else}}<span class="muted">—</span>{{end}}</td>
<td class="muted" title="{{.LastChange}}">{{.ChangeAgo}}</td>
<td title="{{.LastSeen}}">{{if .Quiet}}<span class="warn">● {{.SeenAgo}}</span><div class="muted" style="font-size:12px">router quiet?</div>{{else if .SeenAgo}}<span class="ok">●</span> {{.SeenAgo}}{{else}}<span class="muted">never</span>{{end}}</td>
<td class="acts" style="white-space:nowrap;text-align:right">
<a href="/ddns/help?fqdn={{.FQDN}}" class="btn ghost sm">Update URL</a>
<form class="inline" method="post" action="/ddns/rotate"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="fqdn" value="{{.FQDN}}"><button type="submit" class="ghost sm">New token</button></form>
<form class="inline" method="post" action="/ddns/del"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="fqdn" value="{{.FQDN}}"><button class="danger sm" type="submit" aria-label="Delete {{.FQDN}}">Delete</button></form>
</td>
</tr>{{else}}<tr><td colspan="5" class="muted">No DynDNS names yet.</td></tr>{{end}}
</tbody></table></div>{{end}}

{{define "overview"}}
<div class="page-head"><div>
<h1>Overview</h1>
<div class="muted">{{len .Cards}} zone{{if ne (len .Cards) 1}}s{{end}} · {{len .Records}} DynDNS name{{if ne (len .Records) 1}}s{{end}}{{if .Quiet}} · <span class="warn">{{.Quiet}} quiet</span>{{end}}</div>
</div>
<div class="actions">
{{if .AddHref}}<a class="btn" href="{{.AddHref}}">+ Add record</a>{{end}}
{{if .CanDDNS}}<a class="btn ghost" href="#ddns-add">+ DynDNS name</a>{{end}}
<a class="btn ghost" href="/ptr">Reverse DNS (PTR)</a>
</div></div>

<h2 class="label">Zones</h2>
{{if .OverviewErr}}<div class="note warn">{{.OverviewErr}}</div>{{end}}
{{if .Cards}}<div class="cards">
{{range .Cards}}<a class="card zone-card" href="/zone?name={{.Name}}">
<div class="zc-head"><span class="mono zc-name">{{.Name}}</span>{{if .Snapshot}}<span class="badge">{{.Records}} records</span>{{end}}</div>
{{if .HasMail}}<div class="zc-mail"><span class="muted">Mail</span>
<span class="{{if gt .Mail.SPFCount 1}}err{{else if .Mail.SPF}}ok{{else}}warn{{end}}">SPF {{if gt .Mail.SPFCount 1}}✗{{else if .Mail.SPF}}✓{{else}}▲{{end}}</span>
<span class="{{if .Mail.DKIM}}ok{{else}}warn{{end}}">DKIM {{if .Mail.DKIM}}✓{{else}}▲{{end}}</span>
<span class="{{if .Mail.DMARC}}ok{{else}}warn{{end}}">DMARC {{if .Mail.DMARC}}✓{{else}}▲{{end}}</span></div>{{end}}
<div class="muted zc-foot">{{if .Snapshot}}serial {{.Serial}} · {{if .FromSerial}}changed {{.Ago}}{{else}}recorded since {{.Ago}}{{end}}{{else}}no history yet{{end}}</div>
</a>{{end}}
</div>
{{else}}<div class="card">No zones are assigned to your account yet, so there is nothing to manage here. Ask an admin to grant you a zone.</div>{{end}}

<div class="layout" style="margin-top:8px">
<section class="main-col" id="ddns" aria-labelledby="ddns-h">
<h2 class="label" id="ddns-h">DynDNS names</h2>
{{template "ddnstable" .}}
{{if .CanDDNS}}<form method="post" action="/ddns/add" class="card row" id="ddns-add" style="margin:0">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div style="flex:2 1 200px"><label for="dd-fqdn">Name</label><input id="dd-fqdn" name="fqdn" placeholder="home" autocomplete="off" style="width:100%" title="a name in the zone (home), @ for the zone itself, or the full name"></div>
<div style="flex:2 1 200px"><label for="dd-zone">Zone</label>{{if .MyZones}}<select id="dd-zone" name="zone" style="width:100%">{{range .MyZones}}<option value="{{.}}">{{.}}</option>{{end}}</select>{{else}}<input id="dd-zone" name="zone" placeholder="ddns.example.com" style="width:100%">{{end}}</div>
<div style="flex:1 1 90px"><label for="dd-ttl">TTL</label><input id="dd-ttl" name="ttl" type="number" value="60" style="width:100%"></div>
<div><button type="submit">Add DynDNS name</button></div>
<div class="muted" style="flex-basis:100%;font-size:12px">A DynDNS name keeps one hostname pointed at a router's current IP; its update URL is shown once.</div>
</form>{{end}}
</section>
<aside class="side-col" aria-labelledby="act-h">
<h2 class="label" id="act-h">Recent changes</h2>
<div class="card" style="gap:0;padding:6px 0">
{{range .Recent}}<a class="act" href="/zone?name={{.Name}}&amp;history=1">
{{range .Added}}<div class="mono add act-line">+ {{pretty .}}</div>{{end}}{{range .Removed}}<div class="mono del act-line">− {{pretty .}}</div>{{end}}
<div class="muted" style="font-size:12px">{{.Name}} · {{.Ago}}</div></a>
{{else}}<div class="muted" style="padding:10px 18px">No changes recorded yet.</div>{{end}}
</div></aside>
</div>
{{end}}

{{define "dash"}}{{template "head" .}}{{template "topbar" .}}
<main>
{{template "overview" .}}
<p class="muted" style="font-size:12px;margin:8px 0 0">goddns {{.Version}}</p>

{{if .ProxyOn}}<h2>proxy hosts</h2>
<table><thead><tr><th>host</th><th>upstream</th><th>allow</th><th>auth</th><th>rate</th>{{if .ProxyEdit}}<th></th>{{end}}</tr></thead><tbody>
{{range .Proxies}}<tr>
<td>{{.Host}}</td><td class="muted">{{.Upstream}}</td>
<td>{{if .Allow}}{{.Allow}}{{else}}<span class="warn">any</span>{{end}}</td>
<td>{{if .Auth}}<span class="ok">basic</span>{{else}}<span class="muted">—</span>{{end}}</td>
<td>{{if .Rate}}{{.Rate}}/s{{else}}<span class="muted">—</span>{{end}}</td>
{{if $.ProxyEdit}}<td style="white-space:nowrap">{{if .Managed}}
<a href="/proxy/edit?host={{.Host}}">edit</a>
<form class="inline" method="post" action="/proxy/del"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="host" value="{{.Host}}"><button class="danger" type="submit">del</button></form>
{{else}}<span class="muted" title="defined in goddns.conf">conf</span>{{end}}</td>{{end}}
</tr>{{else}}<tr><td colspan="{{if .ProxyEdit}}6{{else}}5{{end}}" class="muted">(no proxy hosts)</td></tr>{{end}}
</tbody></table>
{{if .ProxyEdit}}
<div class="card"><form method="post" action="/proxy/set"><input type="hidden" name="csrf" value="{{.CSRF}}"><div class="row">
<div><label>host</label><input name="host" placeholder="idrac.internal.example.com" size="26"></div>
<div><label>upstream</label><input name="upstream" placeholder="https://10.23.0.5" size="22"></div>
<div><label>allow (CIDRs)</label><input name="allow" placeholder="10.0.0.0/8" size="16"></div>
<div><label>rate/s</label><input name="rate" type="number" value="0" style="width:5rem"></div>
<div><label>verify</label><input type="checkbox" name="verify" value="1"></div>
<div><label>preserve host</label><input type="checkbox" name="preserve" value="1"></div>
<div><label title="iDRAC/iLO: rewrite Origin/Referer + redirects so the BMC console works">bmc compat</label><input type="checkbox" name="bmc" value="1"></div>
<div><label title="extra TLS ports to proxy to the same upstream (e.g. 5900 for an iDRAC8 KVM)">console ports</label><input name="console_ports" placeholder="5900" size="8"></div>
<div><button type="submit">add vhost</button></div>
</div>
<div class="row" style="margin-top:.4rem">
<div><label>login user (optional)</label><input name="auth_user" placeholder="chris" size="14" autocomplete="off"></div>
<div><label>login password</label><input name="auth_pass" type="password" placeholder="bcrypt-hashed for you" size="20" autocomplete="new-password"></div>
<div class="muted" style="font-size:.7rem;align-self:center">→ stored bcrypt-hashed; leave blank for IP-only</div>
</div>
</form></div>
<div class="muted" style="font-size:.72rem;margin-top:.4rem">goddns manages <code>proxy.d/&lt;host&gt;.conf</code> fragments; vhosts marked <span class="muted">conf</span> live in goddns.conf and stay read-only here.</div>
{{else}}<div class="muted" style="font-size:.72rem;margin-top:.4rem">proxy hosts are read-only here — edit goddns.conf (hot-reloaded). DDNS records are managed above.</div>{{end}}

{{if .HasStats}}
<h2>Proxy traffic <span class="muted" style="font-size:.7rem;font-weight:normal">since start · live</span></h2>
<table><thead><tr><th>host</th><th>active</th><th>requests</th><th>in</th><th>out</th><th>2xx / 3xx / 4xx / 5xx</th><th>last seen</th></tr></thead><tbody>
{{range .ProxyStats}}<tr>
<td>{{.Host}}</td>
<td>{{.Active}}</td>
<td>{{.Requests}}</td>
<td>{{.In}}</td>
<td>{{.Out}}</td>
<td class="muted">{{.Codes}}</td>
<td class="muted">{{.LastSeen}}</td>
</tr>{{else}}<tr><td colspan="7" class="muted">(no traffic yet)</td></tr>{{end}}
</tbody></table>
{{end}}
{{end}}

</main></body></html>{{end}}

{{define "proxyform"}}{{template "head" .}}
<header><div><a href="/" class="logo">goddns</a> <span class="muted">{{if .Edit}}edit{{else}}add{{end}} vhost</span></div><div><a href="/">cancel</a></div></header>
<main><h2>{{if .Edit}}edit {{.Host}}{{else}}add a proxy vhost{{end}}</h2>
<div class="card"><form method="post" action="/proxy/set"><input type="hidden" name="csrf" value="{{.CSRF}}">
<div><label>host</label><input name="host" value="{{.Host}}" {{if .Edit}}readonly{{end}} placeholder="idrac.internal.example.com" style="width:100%"></div>
<div style="margin-top:.6rem"><label>upstream</label><input name="upstream" value="{{.Upstream}}" placeholder="https://10.23.0.5" style="width:100%"></div>
<div style="margin-top:.6rem"><label>allow (CIDRs, comma/space separated)</label><input name="allow" value="{{.Allow}}" placeholder="10.0.0.0/8" style="width:100%"></div>
<div style="margin-top:.6rem"><label>basic_auth (user:bcrypt, one per line — existing entries; edit/clear to remove)</label><textarea name="auth" rows="2" style="width:100%;background:#0c0e12;color:#d7dae0;border:1px solid #2a313c;border-radius:4px;padding:.35rem .5rem;font:inherit">{{.Auth}}</textarea></div>
<div class="row" style="margin-top:.6rem">
<div><label>+ add login user</label><input name="auth_user" placeholder="chris" autocomplete="off"></div>
<div><label>+ password</label><input name="auth_pass" type="password" placeholder="bcrypt-hashed for you" autocomplete="new-password"></div>
<div class="muted" style="font-size:.7rem;align-self:center">appended to basic_auth on save</div>
</div>
<div class="row" style="margin-top:.6rem">
<div><label>rate/s</label><input name="rate" type="number" value="{{.Rate}}" style="width:5rem"></div>
<div><label>verify upstream TLS</label><input type="checkbox" name="verify" value="1" {{if .Verify}}checked{{end}}></div>
<div><label>preserve host</label><input type="checkbox" name="preserve" value="1" {{if .Preserve}}checked{{end}}></div>
<div><label title="iDRAC/iLO: rewrite Origin/Referer + redirects so the BMC console works">bmc compat</label><input type="checkbox" name="bmc" value="1" {{if .BMC}}checked{{end}}></div>
<div><label title="extra TLS ports to proxy to the same upstream (e.g. 5900 for an iDRAC8 KVM)">console ports</label><input name="console_ports" value="{{.Console}}" placeholder="5900" size="8"></div>
</div>
<div style="margin-top:.8rem"><button type="submit">preview</button><a href="/" style="margin-left:1rem;color:#9aa4b2">cancel</a></div>
</form></div></main></body></html>{{end}}

{{define "proxyconfirm"}}{{template "head" .}}
<header><div><a href="/" class="logo">goddns</a> <span class="muted">confirm</span></div><div><a href="/">cancel</a></div></header>
<main><h2>{{.Action}} vhost {{.Host}}</h2>
<div class="card">
<pre>{{.Fragment}}</pre>
<form method="post" action="/proxy/set">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="host" value="{{.Host}}">
<input type="hidden" name="upstream" value="{{.Upstream}}">
<input type="hidden" name="allow" value="{{.Allow}}">
<input type="hidden" name="auth" value="{{.Auth}}">
<input type="hidden" name="rate" value="{{.Rate}}">
{{if .Verify}}<input type="hidden" name="verify" value="1">{{end}}
{{if .Preserve}}<input type="hidden" name="preserve" value="1">{{end}}
{{if .BMC}}<input type="hidden" name="bmc" value="1">{{end}}
<input type="hidden" name="console_ports" value="{{.Console}}">
<input type="hidden" name="confirm" value="1">
<button type="submit">{{.Action}}</button>
<a href="/" style="margin-left:1rem;color:#9aa4b2">cancel</a>
</form></div></main></body></html>{{end}}

{{define "result"}}{{template "head" .}}
<header><div><a href="/" class="logo">goddns</a></div><div><a href="{{if .Back}}{{.Back}}{{else}}/{{end}}">&larr; {{if .BackLabel}}{{.BackLabel}}{{else}}back{{end}}</a></div></header>
<main>
{{if .Error}}<div class="card" style="border-color:#5a2230;color:#ff8aa6">{{.Error}}</div>{{if .Back}}<div><a href="{{.Back}}">&larr; back to {{.BackLabel}}</a></div>{{end}}
{{else}}
<h2>token created</h2>
<div class="card">
<div><b>{{.FQDN}}</b> <span class="muted">zone {{.Zone}}, ttl {{.TTL}}</span></div>
<div style="margin:.7rem 0 .3rem" class="warn">Copy it now — shown once, never stored in clear:</div>
<div class="tok">{{.Token}}</div>
<div class="muted" style="margin-top:.7rem">test: <code>curl "https://&lt;host&gt;:8245/update/{{.Token}}"</code></div>
<div class="warn" style="margin-top:.5rem;font-size:.78rem">The URL is the credential — never paste it into chats (link previews will fetch it).</div>
</div>{{end}}
<a href="/">&larr; back to dashboard</a>
</main></body></html>{{end}}

{{define "confirm"}}{{template "head" .}}
<header><div><a href="/" class="logo">goddns</a></div><div><a href="/">cancel</a></div></header>
<main><h2>{{.FQDN}}</h2>
<div class="card">
<p>{{.Msg}}</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="fqdn" value="{{.FQDN}}">
{{if .Host}}<input type="hidden" name="host" value="{{.Host}}">{{end}}
<input type="hidden" name="confirm" value="1">
<button class="danger" type="submit">{{.Verb}}</button>
<a href="/" style="margin-left:1rem;color:#9aa4b2">cancel</a>
</form></div></main></body></html>{{end}}

{{define "help"}}{{template "head" .}}
<header><div><a href="/" class="logo">goddns</a> <span class="muted">{{.Name}}</span></div><div><a href="/">&larr; dashboard</a></div></header>
<main>
{{if .NewToken}}<h2>token for {{.Name}}</h2>
<div class="card"><div class="warn" style="margin-bottom:.4rem">Save it now — shown once, only the hash is stored:</div>
<div class="tok">{{.Token}}</div>
<div class="warn" style="margin-top:.5rem;font-size:.78rem">The URL below IS the credential — never paste it into chats (link previews will fetch it and flip your record).</div></div>
{{else}}<h2>client setup for {{.Name}}</h2>
<div class="muted" style="margin-bottom:.6rem">goddns stores only the token's hash, so it can't be shown again. Lost it? Use <b>rotate</b> on the dashboard to mint a new one — then this page fills in below.</div>
{{end}}

<h2>curl (one-shot / cron)</h2>
<pre># server uses the source IP of the connection — the client needn't know its own
curl "https://{{.Host}}:{{.Port}}/update/{{.Token}}"

# explicit IP instead
curl "https://{{.Host}}:{{.Port}}/update/{{.Token}}?ip=203.0.113.10"

# cron, every 3 minutes (nochg responses cost nothing):
*/3 * * * * curl -fsS "https://{{.Host}}:{{.Port}}/update/{{.Token}}" >/dev/null 2>&1</pre>

<h2>MikroTik RouterOS (one import)</h2>
<pre>/system script add name=goddns source="/tool fetch url=\"https://{{.Host}}:{{.Port}}/update/{{.Token}}\" output=none"
/system scheduler add name=goddns interval=3m on-event=goddns comment="goddns DDNS"</pre>

<h2>Router with "Custom DDNS" (DynDNS2)</h2>
<pre>server / hostname : {{.Host}}:{{.Port}}
update URL        : /nic/update?hostname={{.Name}}&myip=&lt;ip&gt;
username          : (anything)
password          : {{.Token}}
# or as a plain URL with the token in the query:
curl "https://{{.Host}}:{{.Port}}/nic/update?hostname={{.Name}}&token={{.Token}}&myip=203.0.113.10"</pre>

<div class="muted" style="font-size:.74rem">Responses: good &lt;ip&gt; (updated), nochg &lt;ip&gt; (no change), badauth (bad token), nohost (hostname mismatch).{{if not .NewToken}} Replace <b>&lt;token&gt;</b> above with the record's token (or rotate to get a fresh one).{{end}}</div>
<p style="margin-top:1rem"><a href="/">&larr; back to dashboard</a></p>
</main></body></html>{{end}}

{{define "zones"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><span class="here">Zones</span><span class="sp"></span><a href="/zones">Refresh</a></div>
<main>
{{if .Error}}
<div class="card" style="border-color:#5a2230">
<div class="warn">Can't read the BIND config:</div>
<pre style="margin:.5rem 0">{{.Error}}</pre>
{{if not .Restricted}}<div class="muted" style="font-size:.8rem">goddns runs as the <code>goddns</code> user. To let it read named.conf for this
read-only view, add it to the named group:<br>
&nbsp;&nbsp;<code>usermod -aG named goddns &amp;&amp; systemctl restart goddns</code><br>
(or just use the CLI as root: <code>goddns zones</code>). This page never edits anything.</div>{{end}}
</div>
{{else}}

<h2>{{if .Restricted}}your zones{{else}}zones{{end}}{{if .Directory}} <span class="muted">(directory {{.Directory}})</span>{{end}}</h2>
<table><thead><tr>{{if .HasViews}}<th>view</th>{{end}}<th>zone</th><th>kind</th><th>file</th><th>update key(s)</th>{{if .Checked}}<th>NS (live)</th>{{end}}{{if not .Restricted}}<th></th>{{end}}</tr></thead><tbody>
{{range .Zones}}<tr>
{{if $.HasViews}}<td class="muted">{{if .View}}{{.View}}{{else}}_default{{end}}</td>{{end}}
<td><a href="/zone?name={{.Name}}">{{.Name}}</a></td>
<td>{{if .Dynamic}}<span class="ok">{{.Kind}}</span>{{else}}<span class="muted">{{.Kind}}</span>{{end}}</td>
<td>{{if .File}}{{.File}}{{if .Status}} <span class="{{if eq .Status "missing"}}err{{else if eq .Status "no journal yet"}}warn{{else}}muted{{end}}">({{.Status}})</span>{{end}}{{else}}<span class="muted">—</span>{{end}}</td>
<td>{{if .Keys}}{{.Keys}}{{else}}<span class="muted">—</span>{{end}}</td>
{{if $.Checked}}<td>{{if .NS}}<span class="{{.NSClass}}">{{.NS}}</span>{{else}}<span class="muted">—</span>{{end}}</td>{{end}}
{{if not $.Restricted}}<td>{{if .Managed}}<form method="post" action="/zones/delete" style="display:inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="zone" value="{{.Name}}"><span class="muted" title="in the managed include">goddns</span> <button class="danger" type="submit">delete</button></form>{{end}}</td>{{end}}
</tr>{{else}}<tr><td class="muted">(no zones)</td></tr>{{end}}
</tbody></table>
{{if .Checked}}<div class="muted" style="font-size:.72rem;margin-top:.3rem">live NS check: <span class="ok">✓ serial</span> = all nameservers agree · <span class="err">✗ mismatch</span> = a secondary is out of sync · <a href="/zones?check=1">re-check</a> · <a href="/zones">clear</a></div>
{{else}}<div style="font-size:.78rem;margin-top:.3rem"><a href="/zones?check=1">▸ check nameservers live</a> <span class="muted">(probe every zone's NS for serial agreement)</span></div>{{end}}
<div style="font-size:.78rem;margin-top:.3rem"><a href="/ptr">▸ add a PTR by IP address</a> <span class="muted">(finds the reverse zone for you)</span></div>
{{if not .Restricted}}<div class="card" style="margin-top:.8rem"><form method="post" action="/zones/create">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<b>new zone</b> <input name="zone" placeholder="example.org  or  192.0.2.0/24" autocomplete="off">
<label>NS</label> <input name="ns" value="{{.ZoneNS}}" placeholder="ns1.example.com, ns2.example.com" size="34">
{{if .Assignable}}<label>assign to</label> <select name="assign"><option value="">—</option>{{range .Assignable}}<option>{{.}}</option>{{end}}</select>{{end}}
<button type="submit">create…</button>
<div class="muted" style="font-size:.72rem;margin-top:.4rem">A static master zone in <code>{{.ManagedInclude}}</code> (include it once from named.conf). You see the file and what it changes before it is created; zones defined elsewhere in named.conf are never created or deleted here. For a reverse zone give the prefix (<code>192.0.2.0/24</code>, <code>2001:db8:1::/48</code>): it becomes the in-addr.arpa / ip6.arpa name.</div>
</form></div>{{end}}
{{if and .Builtin (not .Restricted)}}<div class="muted" style="font-size:.72rem;margin-top:.3rem">(+ {{.Builtin}} built-in empty zones hidden; <code>goddns zones -all</code> on the CLI to show)</div>{{end}}

{{if not .Restricted}}<h2>TSIG keys</h2>
<table><thead><tr><th>key</th><th>algorithm</th></tr></thead><tbody>
{{range .Keys}}<tr><td>{{.Name}}</td><td class="muted">{{.Algorithm}}</td></tr>
{{else}}<tr><td colspan="2" class="muted">(none)</td></tr>{{end}}
</tbody></table>
<div class="muted" style="font-size:.72rem;margin-top:.3rem">secrets are never read into this page</div>

<h2>checks</h2>
<div class="card">
{{range .Findings}}<div class="{{if eq .Class "ok"}}ok{{else if eq .Class "error"}}err{{else if eq .Class "warn"}}warn{{else}}muted{{end}}" style="padding:.15rem 0">{{.Mark}} {{if .Zone}}<b>{{.Zone}}</b>: {{end}}{{.Message}}</div>
{{else}}<div class="muted">(nothing to report)</div>{{end}}
</div>{{end}}
{{end}}
</main></body></html>{{end}}

{{define "editableconfirm"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><a href="/zone?name={{.Zone}}">&larr; {{.Zone}}</a><span class="here">{{.Action}} in-place editing</span></div>
<main><div class="card" style="font-size:.86rem">
{{if .Already}}<div><b>{{.Zone}}</b> is already {{.Action}}d for in-place editing (per the root helper).</div>
{{if .ListErr}}<div class="warn" style="margin-top:.4rem">The daemon can't read <code>{{.List}}</code>: {{.ListErr}}</div>{{end}}
<div style="margin-top:.8rem"><a href="/zone?name={{.Zone}}">back to {{.Zone}}</a></div>
</div></main></body></html>{{else}}
{{if eq .Action "enable"}}<div><b>{{.Zone}}</b> is a static master zone goddns can edit in place.</div>
<div class="muted" style="margin-top:.3rem">file: <code>{{.File}}</code></div>
<div style="margin-top:.5rem">Enabling adds it to <code>{{.List}}</code> (through the root helper). From then on record add/del and restore here edit the zone file in place: only the changed lines are rewritten, it is checkzoned, backed up and reloaded, and a concurrent hand edit is refused, not clobbered. Your own <code>nano</code> edits keep working.</div>
{{else}}<div>Disabling removes <b>{{.Zone}}</b> from <code>{{.List}}</code>. The zone itself is not touched; goddns just stops editing it (read-only view and history stay).</div>{{end}}
{{if .Stale}}<div class="warn" style="margin-top:.5rem">Also in <code>{{.List}}</code> but not served by named.conf right now: {{range $i, $z := .Stale}}{{if $i}}, {{end}}<code>{{$z}}</code>{{end}}. They stay listed (maybe just commented out); if one is gone for good, <code>goddns zone disable &lt;zone&gt;</code>.</div>{{end}}
<form method="post" action="/zone/editable" style="margin-top:.8rem"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="zone" value="{{.Zone}}"><input type="hidden" name="action" value="{{.Action}}"><input type="hidden" name="confirm" value="1">
<button {{if eq .Action "disable"}}class="danger" {{end}}type="submit">{{.Action}} {{.Zone}}</button> <a href="/zone?name={{.Zone}}" style="margin-left:.6rem">cancel</a></form>
</div></main></body></html>{{end}}{{end}}

{{define "zoneview"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><a href="/zones">&larr; Zones</a><span class="here">{{.Name}}</span><span class="sp"></span><a href="/zone?name={{.Name}}&amp;history=1">History</a><a href="/zone?name={{.Name}}">Refresh</a></div>
<main>
{{if .Error}}
<div class="note err">
<div>Couldn't transfer <b>{{.Name}}</b> from BIND:</div>
<pre style="margin:.5rem 0">{{.Error}}</pre>
<div style="font-size:13px">If this is REFUSED, the live view uses AXFR (zone transfer) and the server isn't
allowing it. Add this once in BIND (covers every zone), then refresh:<br>
&nbsp;&nbsp;<code>options { ... allow-transfer { localhost; }; };</code> &nbsp;or key-only:
&nbsp;<code>allow-transfer { key "ddns-update."; };</code><br>
This page never edits BIND — it only reads.</div>
</div>
{{else}}
<div class="page-head">
<div>
<h1 class="mono" style="font-weight:500">{{.Name}}</h1>
<div class="badges">
{{if .InConf}}{{if .Dynamic}}<span class="badge ok">dynamic · updated live</span>{{else if .FileEdit}}<span class="badge ok">static · editable here</span>{{else}}<span class="badge">static · read-only here</span>{{end}}{{else}}<span class="badge warn">not in named.conf</span>{{end}}
{{if .Serial}}<span class="badge">serial {{.Serial}}</span>{{end}}
<span class="badge">{{.Count}} records</span>
{{if .Signed}}<span class="badge warn">DNSSEC-signed</span>{{end}}
</div>
</div>
<div class="actions">
<a class="btn ghost" href="/zone?name={{.Name}}&amp;history=1">History</a>
{{if .Editable}}<details class="menu"><summary class="btn">+ Add record</summary>
<div class="menu-body">
<div class="label">Record</div>
<div class="menu-grid">{{range .RecordTypes}}<a href="/zone/record/form?zone={{$.Name}}&amp;type={{.}}">{{.}}</a>{{end}}</div>
<div class="label">Mail setup</div>
<div class="menu-grid">{{range .Helpers}}<a href="/zone/record/form?zone={{$.Name}}&amp;type={{.}}">{{.}}</a>{{end}}</div>
</div></details>{{end}}
</div>
</div>

<div class="layout">
<section class="main-col" aria-label="Records">
<form method="get" action="/zone" class="toolbar">
<input type="hidden" name="name" value="{{.Name}}">{{if .T}}<input type="hidden" name="t" value="{{.T}}">{{end}}{{if .All}}<input type="hidden" name="all" value="1">{{end}}
<label for="zq" class="sr">Search records</label>
<input id="zq" type="search" name="q" value="{{.Q}}" placeholder="Search name or value…">
<button type="submit" class="ghost">Search</button>
</form>
<nav class="chips" aria-label="Filter by type">{{range .Chips}}<a href="{{.Href}}" {{if .On}}class="on" aria-current="true"{{end}}>{{.Label}}</a>{{end}}</nav>

<div class="tablebox">
<table class="records">
<thead><tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Value</th><th scope="col">TTL</th>{{if .Editable}}<th scope="col"><span class="sr">Actions</span></th>{{end}}</tr></thead>
<tbody>
{{range .Groups}}<tr class="grp"><td colspan="{{if $.Editable}}5{{else}}4{{end}}" class="mono">{{.Name}}</td></tr>
{{range .Records}}<tr>
<td class="mono muted">{{.Rel}}</td>
<td><span class="type t-{{.Type}}">{{.Type}}</span></td>
<td class="mono val">{{pretty .Data}}{{if .Note}} <span class="badge ok note-b">{{.Note}}</span>{{end}}</td>
<td class="muted ttl" title="{{.TTL}} seconds">{{.TTLText}}</td>
{{if $.Editable}}<td class="acts">{{if .Form}}<a href="/zone/record/form?zone={{$.Name}}&amp;rr={{.Full}}" aria-label="Edit {{.Type}} {{.Rel}}">Edit</a>{{end}}<form class="inline" method="post" action="/zone/record"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="zone" value="{{$.Name}}"><input type="hidden" name="action" value="del"><input type="hidden" name="rr" value="{{.Full}}"><button class="danger sm" type="submit" aria-label="Delete {{.Type}} {{.Rel}}">Delete</button></form></td>{{end}}
</tr>{{end}}
{{else}}<tr><td colspan="{{if .Editable}}5{{else}}4{{end}}" class="muted">{{if or .Q .T}}No records match.{{else}}(no records){{end}}</td></tr>{{end}}
</tbody></table>
<div class="tablefoot">Showing {{.Shown}}{{if .Hidden}} · SOA, the zone's NS and DNSSEC records are kept for you — <a href="{{.AllHref}}">show them</a>{{end}}{{if .All}} · <a href="/zone?name={{.Name}}">hide the server's records</a>{{end}}</div>
</div>

{{if .Editable}}<details class="card advanced"><summary>Advanced: add a zone-file line</summary>
<form method="post" action="/zone/record" class="row" style="margin-top:10px">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="zone" value="{{.Name}}"><input type="hidden" name="action" value="add">
<label for="zline" class="sr">Zone-file line</label>
<input id="zline" name="rr" class="mono" placeholder="host.{{.Name}}. 60 IN A 203.0.113.9" style="flex:1">
<button type="submit">Add</button>
</form>
<p class="muted" style="margin:.6rem 0 0;font-size:13px">{{if .FileEdit}}Static zone: goddns rewrites only the changed line(s), checks the zone, backs it up and reloads it; every change shows a diff first. Whole-file edits stay on the CLI (<code>goddns zone edit</code>).{{else}}Dynamic zone: changes go as a signed RFC 2136 UPDATE, snapshotted first; every change shows a diff first.{{end}}</p>
</details>{{end}}
</section>

<aside class="side-col" aria-label="Zone health">
{{with .Mail}}<section class="card">
<h3>Mail setup</h3>
<div class="kv"><span>MX</span>{{if .MX}}<span class="ok">✓ {{.MX}} server{{if gt .MX 1}}s{{end}}</span>{{else}}<span class="muted">none</span>{{end}}</div>
<div class="kv"><span>SPF</span>{{if gt .SPFCount 1}}<span class="err">✗ {{.SPFCount}} records — keep one</span>{{else if .SPF}}<span class="{{if gt .SPFLookups 10}}err{{else}}ok{{end}}">{{if gt .SPFLookups 10}}✗{{else}}✓{{end}} {{.SPFLookups}} of 10 lookups</span>{{else}}<span class="warn">▲ missing</span>{{end}}</div>
<div class="kv"><span>DKIM</span>{{if .DKIM}}<span class="ok">✓ {{range $i, $s := .DKIM}}{{if $i}}, {{end}}{{$s}}{{end}}</span>{{else}}<span class="warn">▲ missing</span>{{end}}</div>
<div class="kv"><span>DMARC</span>{{if .DMARC}}<span class="ok">✓ p={{.DMARCPolicy}}</span>{{else}}<span class="warn">▲ missing</span>{{end}}</div>
{{if $.Editable}}{{if not .SPF}}<a class="btn ghost sm" href="/zone/record/form?zone={{$.Name}}&amp;type=SPF">Set up SPF</a>{{else if not .DKIM}}<a class="btn ghost sm" href="/zone/record/form?zone={{$.Name}}&amp;type=DKIM">Set up DKIM</a>{{else if not .DMARC}}<a class="btn ghost sm" href="/zone/record/form?zone={{$.Name}}&amp;type=DMARC">Set up DMARC</a>{{end}}{{end}}
</section>{{end}}

<section class="card">
<h3>Nameservers</h3>
{{if .Checked}}{{range .NS}}<div class="kv mono"><span>{{.Name}}{{if .Addr}} <span class="muted" style="font-size:12px">{{.Addr}}</span>{{end}}</span>{{if .OK}}<span class="ok">{{.Serial}} ✓</span>{{else}}<span class="warn">{{if .Serial}}{{.Serial}} {{end}}{{if .Note}}{{.Note}}{{else}}?{{end}}</span>{{end}}</div>{{else}}<div class="muted">(no nameservers)</div>{{end}}
{{if .NoAuth}}<div class="warn">⚠ no nameserver answered authoritatively</div>{{else if .Agree}}<div class="ok">✓ all agree on the serial</div>{{else}}<div class="err">✗ serial mismatch — a secondary is out of sync</div>{{end}}
{{else}}{{range .ApexNS}}<div class="kv mono"><span>{{.}}</span></div>{{end}}
<a href="/zone?name={{.Name}}&amp;check=1">Check them live</a>{{end}}
{{range .Delegation}}<div class="{{if eq .Class "ok"}}ok{{else if eq .Class "error"}}err{{else if eq .Class "warn"}}warn{{else}}muted{{end}}" style="font-size:13px">{{.Mark}} {{.Message}}</div>{{end}}
</section>

{{if not .Restricted}}<details class="card">
<summary><b>Zone settings</b> <span class="muted">(admin)</span></summary>
<div style="font-size:13px;margin-top:10px;display:flex;flex-direction:column;gap:8px">
{{if .Primary}}<div>Primary {{.Primary}}</div>{{end}}
{{if .InConf}}{{if .Dynamic}}<div>Updated live{{if .Keys}} via key(s) {{.Keys}}{{end}}; the records are journal-merged (what BIND serves).</div>
{{else if .FileEdit}}<div>Edited in place: only the changed lines are rewritten (comments and layout kept), checked, backed up and reloaded; a concurrent <code>nano</code> edit is refused, not overwritten.</div>
{{else}}<div>Edited by hand in the zone file (nano → serial+1 → rndc reload).</div>{{end}}{{end}}
{{if .Signed}}<div class="warn">DNSSEC-signed ({{.SignedCount}} signing records): RRSIG/DNSKEY/NSEC are BIND's and expire — restore the unsigned source and let BIND re-sign.</div>{{end}}
{{if .EditCSRF}}<div>
{{if .ListErr}}<span class="warn">can't read the editable-zones list: {{.ListErr}}</span>
{{else if eq .EditSource "managed"}}<span class="muted">A zone goddns created — always editable.</span>
{{else if .CanEnable}}{{if eq .EditSource "config"}}<span class="muted">Enabled by <code>editable_zones</code> in goddns.conf. Copy it to the UI-managed list, then drop it from that line:</span> {{end}}<form class="inline" method="post" action="/zone/editable"><input type="hidden" name="csrf" value="{{.EditCSRF}}"><input type="hidden" name="zone" value="{{.Name}}"><input type="hidden" name="action" value="enable"><button class="sm" type="submit">{{if eq .EditSource "config"}}Manage here{{else}}Enable in-place editing{{end}}</button></form>
{{else if eq .EditSource "config"}}<span class="muted">In the UI-managed list and in goddns.conf <code>editable_zones</code> — drop it from that line to be able to disable it here.</span>
{{else if .InList}}<form class="inline" method="post" action="/zone/editable"><input type="hidden" name="csrf" value="{{.EditCSRF}}"><input type="hidden" name="zone" value="{{.Name}}"><input type="hidden" name="action" value="disable"><button class="danger sm" type="submit">Disable in-place editing</button></form>
{{else if .Blocked}}<span class="muted">In-place editing can't be enabled: {{.Blocked}}</span>{{end}}
</div>{{end}}
<div class="muted">Live via AXFR{{if .Auth}} ({{.Auth}}){{end}}. CLI: <code>goddns zone {{.Name}}</code> / <code>goddns record …</code></div>
</div></details>{{end}}
</aside>
</div>
{{end}}
</main></body></html>{{end}}

{{define "zonehist"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><a href="/zones">&larr; zones</a><a href="/zone?name={{.Name}}">{{.Name}}</a><span class="here">history</span><span class="sp"></span><a href="/zone?name={{.Name}}&amp;history=1">refresh</a></div>
<main>
{{if .Error}}<div class="card" style="border-color:#5a2230"><pre style="margin:.5rem 0">{{.Error}}</pre></div>
{{else}}
{{if .Pending}}<div class="card muted" style="font-size:.84rem">The zone has changed since the newest snapshot: BIND serves serial <b>{{.LiveSerial}}</b> now. The history captures it {{if .PollSeconds}}within {{.PollSeconds}} s{{else}}when history is on (history_interval){{end}} — <a href="/zone?name={{.Name}}&amp;history=1">refresh</a>.</div>{{end}}

{{if .HasDiff}}<h2>latest change <span class="muted">serial {{.FromSerial}} &rarr; {{.ToSerial}}</span></h2>
<pre>{{range .Removed}}<span class="err">- {{pretty .}}</span>
{{end}}{{range .Added}}<span class="ok">+ {{pretty .}}</span>
{{end}}{{if and (not .Removed) (not .Added)}}<span class="muted">(no record changes; serial bumped only)</span>{{end}}</pre>
{{end}}

<h2>snapshots</h2>
<table><thead><tr><th>serial</th><th>captured</th>{{if .Editable}}<th></th>{{end}}</tr></thead><tbody>
{{range .Snaps}}<tr><td>{{.Serial}}</td><td class="muted">{{.Taken}}</td>{{if $.Editable}}<td><form method="post" action="/zone/restore" style="margin:0">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="zone" value="{{$.Name}}">
<input type="hidden" name="id" value="{{.ID}}">
<button type="submit">restore</button></form></td>{{end}}</tr>
{{else}}<tr><td colspan="{{if .Editable}}3{{else}}2{{end}}" class="muted">(no snapshots yet — the serve loop captures them on SOA-serial change)</td></tr>{{end}}
</tbody></table>
{{if .Editable}}<div class="muted" style="font-size:.72rem;margin-top:.4rem">restore re-creates a snapshot's records as a new change (the SOA serial moves forward; DNSSEC stays with BIND). The restore is itself snapshotted, so it is undoable.</div>{{end}}
<div class="muted" style="font-size:.72rem;margin-top:.4rem">CLI: <code>goddns zone {{.Name}} -history</code> / <code>-diff</code>{{if .Editable}} / <code>goddns record restore {{.Name}} &lt;id&gt;</code>{{end}}.</div>
{{end}}
</main></body></html>{{end}}

{{define "recordconfirm"}}{{template "head" .}}
<header><div><a href="/" class="logo">goddns</a> <span class="muted">confirm</span></div>
<div><a href="/zone?name={{.Zone}}">cancel</a></div></header>
<main><h2>{{if eq .Action "replace"}}edit{{else}}{{.Action}}{{end}} record in {{.Zone}}</h2>
{{range .Warnings}}<div class="card warn" style="border-color:#5a4a22">⚠ {{.}}</div>{{end}}
<div class="card">
<pre>{{range .Removed}}<span class="err">- {{pretty .}}</span>
{{end}}{{range .Added}}<span class="ok">+ {{pretty .}}</span>
{{end}}{{if and (not .Removed) (not .Added)}}<span class="muted">(nothing would change)</span>{{end}}</pre>
<form method="post" action="/zone/record">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="zone" value="{{.Zone}}">
<input type="hidden" name="action" value="{{.Action}}">
<input type="hidden" name="rr" value="{{.RR}}">
{{if .Old}}<input type="hidden" name="old" value="{{.Old}}">{{end}}
<input type="hidden" name="confirm" value="1">
<button class="{{if .Removed}}danger{{end}}" type="submit">apply</button>
<a href="/zone?name={{.Zone}}" style="margin-left:1rem;color:#9aa4b2">cancel</a>
</form></div></main></body></html>{{end}}

{{define "restoreconfirm"}}{{template "head" .}}
<header><div><a href="/" class="logo">goddns</a> <span class="muted">confirm restore</span></div>
<div><a href="/zone?name={{.Zone}}&amp;history=1">cancel</a></div></header>
<main><h2>restore {{.Zone}} to snapshot #{{.ID}} <span class="muted">serial {{.Serial}} &middot; {{.Taken}}</span></h2>
<div class="card">
<pre>{{range .Removed}}<span class="err">- {{pretty .}}</span>
{{end}}{{range .Added}}<span class="ok">+ {{pretty .}}</span>
{{end}}</pre>
<div class="muted" style="font-size:.72rem">SOA &amp; DNSSEC are left to BIND — the serial moves forward and this restore is itself snapshotted (undoable).</div>
<form method="post" action="/zone/restore">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="zone" value="{{.Zone}}">
<input type="hidden" name="id" value="{{.ID}}">
<input type="hidden" name="confirm" value="1">
<button class="{{if .Removed}}danger{{end}}" type="submit">restore</button>
<a href="/zone?name={{.Zone}}&amp;history=1" style="margin-left:1rem;color:#9aa4b2">cancel</a>
</form></div></main></body></html>{{end}}

{{define "logs"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav">
<a href="/logs?which=access" {{if eq .Which "access"}}class="here"{{end}}>access log</a>
<a href="/logs?which=event" {{if eq .Which "event"}}class="here"{{end}}>event log</a>
<span class="sp"></span><a href="/logs?which={{.Which}}">refresh</a></div>
<main><h2>{{.Title}} <span class="muted">(newest first, last 300)</span></h2>
<pre>{{range .Lines}}{{.}}
{{end}}</pre></main></body></html>{{end}}

{{define "traffic"}}{{template "head" .}}{{template "topbar" .}}
<main>
<h2>Proxy traffic — per month <span class="muted" style="font-size:.7rem;font-weight:normal">last 12 months · persisted</span></h2>
<table><thead><tr><th>month</th><th>host</th><th>requests</th><th>in</th><th>out</th></tr></thead><tbody>
{{range .Monthly}}<tr><td>{{.Period}}</td><td>{{.Host}}</td><td>{{.Requests}}</td><td>{{.In}}</td><td>{{.Out}}</td></tr>{{else}}<tr><td colspan="5" class="muted">(no traffic recorded yet — it accrues as the proxy is used)</td></tr>{{end}}
</tbody></table>

<h2 style="margin-top:1.4rem">per day <span class="muted" style="font-size:.7rem;font-weight:normal">last 30 days</span></h2>
<table><thead><tr><th>day</th><th>host</th><th>requests</th><th>in</th><th>out</th></tr></thead><tbody>
{{range .Daily}}<tr><td>{{.Period}}</td><td>{{.Host}}</td><td>{{.Requests}}</td><td>{{.In}}</td><td>{{.Out}}</td></tr>{{else}}<tr><td colspan="5" class="muted">(no traffic recorded yet)</td></tr>{{end}}
</tbody></table>
<div class="muted" style="font-size:.72rem;margin-top:.6rem">Totals are flushed from the live counters every ~60s and survive restarts; the live "since start" panel is on the dashboard.</div>
</main></body></html>{{end}}

{{define "passwd"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><span class="here">password hash</span><span class="sp"></span></div>
<main><h2>generate a password hash</h2>
{{if .Error}}<div class="card" style="border-color:#5a2230;color:#ff8aa6">{{.Error}}</div>{{end}}
{{if .Entry}}<div class="card">
<div class="muted">bcrypt entry for <b>{{.U}}</b> — paste into a vhost's or the admin's <code>basic_auth</code> gate:</div>
<div class="tok">{{.Entry}}</div>
<div class="warn" style="font-size:.78rem;margin-top:.5rem">goddns never rewrites your goddns.conf — paste this yourself; it hot-reloads. (For a proxy vhost you can skip this and just type the password in the vhost form.)</div>
</div>{{end}}
<div class="card"><form method="post" action="/passwd">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div><label>user</label><input name="u" value="{{.U}}" autocomplete="off" style="width:100%"></div>
<div style="margin-top:.6rem"><label>password</label><input name="pw" type="password" autocomplete="new-password" style="width:100%"></div>
<div style="margin-top:.8rem"><button type="submit">generate hash</button></div>
</form></div>
<div class="muted" style="font-size:.72rem">Same as <code>goddns passwd -user …</code> on the console — bcrypt, computed here so you don't need shell access. The password is never stored or logged.</div>
</main></body></html>{{end}}
`
