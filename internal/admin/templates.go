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
	zonesTmpl          = "zones"
	zoneViewTmpl       = "zoneview"
	zoneHistTmpl       = "zonehist"
	recordConfirmTmpl  = "recordconfirm"
	restoreConfirmTmpl = "restoreconfirm"
	proxyFormTmpl      = "proxyform"
	proxyConfirmTmpl   = "proxyconfirm"
	passwdTmpl         = "passwd"
	usersTmpl          = "users"
	userUnassignTmpl   = "user-unassign"
	userDelTmpl        = "userdel"
	accountTmpl        = "account"
	userHomeTmpl       = "userhome"
	zoneConfirmTmpl    = "zoneconfirm"
	editableConfTmpl   = "editableconfirm"
	recordFormTmpl     = "recordform"
	ptrTmpl            = "ptr"
)

var tmpls = template.Must(template.Must(template.Must(template.Must(template.New("").Funcs(template.FuncMap{"pretty": service.PrettyRR, "ignoreArgs": ignoreArgs, "ignoreKey": service.IgnoreKey}).Parse(pages)).Parse(userPages)).Parse(zonePages)).Parse(recordPages))

func init() {
	for _, p := range []string{ddnsPages, proxyPages, activityPages, myProxyPage, statsPages, historyPages, insightsPages, zoneImportPages, dynSetupPages} {
		template.Must(tmpls.Parse(p))
	}
}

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
<a href="/ddns" {{if eq .Active "ddns"}}class="on" aria-current="page"{{end}}>DynDNS</a>
<a href="/proxy" {{if eq .Active "proxy"}}class="on" aria-current="page"{{end}}>Proxy hosts</a>
<a href="/insights" {{if eq .Active "insights"}}class="on" aria-current="page"{{end}}>Insights</a>
{{else}}<a href="/" {{if eq .Active "dash"}}class="on" aria-current="page"{{end}}>Overview</a>
<a href="/zones" {{if eq .Active "zones"}}class="on" aria-current="page"{{end}}>Zones</a>
<a href="/ddns" {{if eq .Active "ddns"}}class="on" aria-current="page"{{end}}>DynDNS</a>
<a href="/proxy" {{if eq .Active "proxy"}}class="on" aria-current="page"{{end}}>Proxy hosts</a>
<a href="/insights" {{if eq .Active "insights"}}class="on" aria-current="page"{{end}}>Insights</a>
<a href="/logs?which=access" {{if eq .Active "logs"}}class="on" aria-current="page"{{end}}>Logs</a>
<a href="/traffic" {{if eq .Active "traffic"}}class="on" aria-current="page"{{end}}>Traffic</a>
<a href="/users" {{if eq .Active "users"}}class="on" aria-current="page"{{end}}>Users</a>
<a href="/activity" {{if eq .Active "activity"}}class="on" aria-current="page"{{end}}>Activity</a>
<a href="/passwd" {{if eq .Active "passwd"}}class="on" aria-current="page"{{end}}>Hash</a>{{end}}
<a href="/account" {{if eq .Active "account"}}class="on" aria-current="page"{{end}}>Settings</a>
</nav>
<span class="grow"></span>
<div class="who"><span>{{.User}}</span><a href="/logout">Sign out</a></div>
</header>{{end}}

{{define "login"}}{{template "head" .}}
<main style="max-width:340px;margin-top:12vh">
<div style="display:flex;align-items:center;gap:10px;font-family:var(--mono);font-size:22px;font-weight:500;margin-bottom:1rem"><span aria-hidden="true" style="width:12px;height:12px;border-radius:50%;background:var(--accent)"></span>goddns</div>
{{if .Note}}<div class="card" style="border-color:#5a4a22;color:#F5D08B">{{.Note}}</div>{{end}}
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
   user's home both render it from .Records + .CSRF. .Staff (an admin's page)
   adds whom each name is for and who made it. */}}
{{define "ddnstable"}}<div class="tablebox"><table>
<thead><tr><th scope="col">Name</th>{{if .Staff}}<th scope="col">For</th><th scope="col">Created by</th>{{end}}<th scope="col">Points to</th><th scope="col">Last update</th><th scope="col">Router last seen</th><th scope="col"><span class="sr">Actions</span></th></tr></thead><tbody>
{{range .Records}}<tr>
<td><span class="mono">{{.FQDN}}</span>{{if ne .State "enabled"}} <span class="badge warn">{{.State}}</span>{{end}}{{if .Assigned}} <span class="badge" title="lent to you by staff: you can set it up and replace its token">assigned to you</span>{{end}}<div class="muted" style="font-size:12px">{{.Zone}} · TTL {{.TTL}}</div></td>
{{if $.Staff}}<td style="max-width:240px;overflow-wrap:anywhere">{{if or .Owner .Holders}}{{template "ddnsfor" .}}{{if .Note}}<div class="muted" style="font-size:12px">{{.Note}}</div>{{end}}{{else if .Note}}{{.Note}}{{else}}{{template "ddnsfor" .}}{{end}}</td>
<td title="{{if .CreatedBy}}{{.Created}}{{end}}">{{if .CreatedBy}}<a href="/activity?q={{.FQDN}}">{{.CreatedBy}}</a><div class="muted" style="font-size:12px">{{.CreatedHow}} · {{.CreatedAgo}}</div>{{else}}<span class="muted">not recorded</span>{{end}}</td>{{end}}
<td class="mono">{{if .LastIP}}{{.LastIP}}{{else}}<span class="muted">—</span>{{end}}</td>
<td class="muted" title="{{.LastChange}}">{{if .ChangeAgo}}{{.ChangeAgo}}{{else}}never{{end}}</td>
<td title="{{.LastSeen}}">{{if .Quiet}}<span class="warn">● {{.SeenAgo}}</span><div class="muted" style="font-size:12px">router quiet?</div>{{else if .SeenAgo}}<span class="ok">●</span> {{.SeenAgo}}{{else}}<span class="muted">never</span>{{end}}{{if and $.Staff .Peer}}<div class="muted" style="font-size:12px" title="{{.Proto}}{{if .Agent}} · {{.Agent}}{{end}}">{{if .OtherPeer}}from <span class="mono">{{.Peer}}</span>{{else}}from that address{{end}}</div>{{end}}</td>
<td class="acts" style="white-space:nowrap;text-align:right">
<a href="/ddns?name={{.FQDN}}#setup" class="btn ghost sm">Set up</a>
<form class="inline" method="post" action="/ddns/rotate"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="fqdn" value="{{.FQDN}}"><button type="submit" class="ghost sm">New token</button></form>
{{if not .Assigned}}<form class="inline" method="post" action="/ddns/del"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="fqdn" value="{{.FQDN}}"><button class="danger sm" type="submit" aria-label="Delete {{.FQDN}}">Delete</button></form>{{end}}
</td>
</tr>{{else}}<tr><td colspan="{{if .Staff}}7{{else}}5{{end}}" class="muted">No DynDNS names yet.</td></tr>{{end}}
</tbody></table></div>{{end}}

{{/* ddnsfor: whom a DynDNS name is for — the user login that made it, the
   logins it is assigned to, or nobody with a login (then the note says). */}}
{{define "ddnsfor"}}{{if .Owner}}<a href="/users">{{.Owner}}</a>{{end}}{{range $i, $u := .Holders}}{{if or $i $.Owner}}, {{end}}<a href="/users">{{$u}}</a>{{end}}{{if not (or .Owner .Holders)}}{{if .Note}}<span class="muted">no login</span>{{else}}<span class="warn">not set</span>{{end}}{{end}}{{end}}

{{define "overview"}}
<div class="page-head"><div>
<h1>Overview</h1>
<div class="muted">{{len .Cards}} zone{{if ne (len .Cards) 1}}s{{end}} · {{len .Records}} DynDNS name{{if ne (len .Records) 1}}s{{end}}{{if .Quiet}} · <span class="warn">{{.Quiet}} quiet</span>{{end}}</div>
</div>
<div class="actions">
{{if .AddHref}}<a class="btn" href="{{.AddHref}}">+ Add record</a>{{end}}
{{if .CanDDNS}}<a class="btn ghost" href="/ddns#ddns-add">+ DynDNS name</a>{{end}}
<a class="btn ghost" href="/ptr">Reverse DNS (PTR)</a>
</div></div>

{{if .Attention}}<section class="card" style="margin-bottom:20px"><h2 class="label">Needs a look</h2>
<ul class="checklist">{{range .Attention}}<li class="{{.State}}"><span class="ic" aria-hidden="true">{{if eq .State "err"}}✗{{else}}▲{{end}}</span><span><b>{{.Title}}</b><br><span class="muted">{{.Detail}}{{if .Href}} · <a href="{{.Href}}">open</a>{{end}}</span></span></li>{{end}}</ul></section>{{end}}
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
<a href="/ddns" style="font-size:13px">All DynDNS names and set-up help →</a>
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

{{define "proxyform"}}{{template "head" .}}{{template "topbar" .}}
<main style="max-width:860px">
<div class="page-head"><div><h1>{{if .Edit}}Edit <span class="mono">{{.Host}}</span>{{if .IsRedirect}} <span class="badge">redirect</span>{{end}}{{else}}New proxy host{{end}}</h1>
<div class="muted">Changes are previewed first; goddns writes proxy.d/&lt;name&gt;.conf and reloads.</div></div></div>
<form method="post" action="/proxy/set" class="card" style="display:flex;flex-direction:column;gap:14px"><input type="hidden" name="csrf" value="{{.CSRF}}">
<div><label for="pf-host">Public name</label><input id="pf-host" name="host" value="{{.Host}}" {{if .Edit}}readonly{{end}} placeholder="idrac.internal.example.com" class="mono" style="width:100%"></div>
{{if .IsRedirect}}<input type="hidden" name="kind" value="redirect">
<div><label for="pf-rd">Send visitors to</label><input id="pf-rd" name="redirect" value="{{.Redirect}}" placeholder="https://www.example.com" class="mono" style="width:100%"></div>
<div class="row" style="align-items:center">
<div style="flex:0 1 220px"><label for="pf-code">Kind of redirect</label><select id="pf-code" name="code" style="width:100%">{{range .Codes}}<option value="{{.}}" {{if eq . $.Code}}selected{{end}}>{{.}}</option>{{end}}</select></div>
<div class="check"><input type="checkbox" id="pf-keep" name="keep_path" value="1" {{if .KeepPath}}checked{{end}}><label for="pf-keep">Keep the path and query</label></div>
</div>{{else}}
<div><label for="pf-up">Goes to (inside address)</label><input id="pf-up" name="upstream" value="{{.Upstream}}" placeholder="https://10.0.0.5" class="mono" style="width:100%"></div>{{end}}
<div><label for="pf-allow">Who can open it: IP ranges (comma or space separated)</label><input id="pf-allow" name="allow" value="{{.Allow}}" placeholder="198.51.100.0/24" class="mono" style="width:100%"></div>
<div><label for="pf-auth">Logins (user:bcrypt, one per line; delete a line to remove that login)</label><textarea id="pf-auth" name="auth" rows="2" class="mono" style="width:100%">{{.Auth}}</textarea></div>
<div class="row">
<div style="flex:1 1 160px"><label for="pf-au">+ add a login</label><input id="pf-au" name="auth_user" placeholder="user" autocomplete="off" style="width:100%"></div>
<div style="flex:1 1 200px"><label for="pf-ap">password</label><input id="pf-ap" name="auth_pass" type="password" placeholder="stored as a hash" autocomplete="new-password" style="width:100%"></div>
</div>
<div class="row" style="align-items:center">
{{if not .IsRedirect}}<div class="check"><input type="checkbox" id="pf-verify" name="verify" value="1" {{if .Verify}}checked{{end}}><label for="pf-verify">Check the inside certificate</label></div>
<div class="check"><input type="checkbox" id="pf-pres" name="preserve" value="1" {{if .Preserve}}checked{{end}}><label for="pf-pres">Keep the public name (Host header)</label></div>
<div class="check"><input type="checkbox" id="pf-bmc" name="bmc" value="1" {{if .BMC}}checked{{end}}><label for="pf-bmc">BMC mode (iDRAC / iLO)</label></div>{{end}}
<div class="check"><input type="checkbox" id="pf-dis" name="disabled" value="1" {{if .Disabled}}checked{{end}}><label for="pf-dis">Disabled (kept, not served)</label></div>
</div>
<div class="row">
{{if not .IsRedirect}}<div style="flex:0 1 160px"><label for="pf-cp">Console ports</label><input id="pf-cp" name="console_ports" value="{{.Console}}" placeholder="5900" class="mono" style="width:100%"></div>{{end}}
<div style="flex:0 1 180px"><label for="pf-rate">Limit, req/s per visitor</label><input id="pf-rate" name="rate" type="number" value="{{.Rate}}" style="width:100%"></div>
</div>
{{if not .IsRedirect}}<div class="note warn">A console port also needs the firewall opened for the people using it (staff: cfm.allow / cfm.dyndns).</div>{{end}}
<div><button type="submit">Preview</button> <a class="btn ghost" href="/proxy">Cancel</a></div>
</form></main></body></html>{{end}}

{{define "proxyconfirm"}}{{template "head" .}}{{template "topbar" .}}
<main style="max-width:860px"><div class="page-head"><div><h1>{{.Action}} <span class="mono">{{.Host}}</span>{{if .WWW}} + www{{end}}</h1><div class="muted">{{if .WWW}}These are the files{{else}}This is the file{{end}} goddns will write. Nothing has changed yet.</div></div></div>
{{range .Frags}}<div class="card" style="margin-bottom:14px">
<pre>{{.Fragment}}</pre>
{{if not $.Disabled}}<div style="display:flex;flex-direction:column;gap:6px;font-size:14px">
{{if .Point.Here}}<div class="ok">✓ <span class="mono">{{.Host}}</span> points here ({{range $i, $a := .Point.Addrs}}{{if $i}}, {{end}}{{$a}}{{end}}).</div>
{{else if .Point.Err}}<div class="warn">▲ <span class="mono">{{.Host}}</span> doesn't resolve yet. Visitors arrive once it has an A / AAAA record to this server{{if .Point.Ours}} ({{range $i, $a := .Point.Ours}}{{if $i}}, {{end}}{{$a}}{{end}}){{end}}; you can save it now.</div>
{{else if not .Point.Ours}}<div class="muted"><span class="mono">{{.Host}}</span> resolves to {{range $i, $a := .Point.Addrs}}{{if $i}}, {{end}}{{$a}}{{end}}; this server's own address isn't known (no public_host), so check that it's this one.</div>
{{else}}<div class="warn">▲ <span class="mono">{{.Host}}</span> points elsewhere ({{range $i, $a := .Point.Addrs}}{{if $i}}, {{end}}{{$a}}{{end}}){{if .Point.Ours}}, not to this server ({{range $i, $a := .Point.Ours}}{{if $i}}, {{end}}{{$a}}{{end}}){{end}}. Saving is fine; it works once the record changes.</div>{{end}}
{{if .Cert}}<div class="muted">Certificate: {{.Cert}}</div>{{end}}
</div>{{end}}
</div>{{end}}
{{if .IsRedirect}}<div class="note" style="margin-bottom:14px">Visitors get a <b>{{.Code}}</b> to <span class="mono">{{.Redirect}}</span>{{if .KeepPath}} with their path and query added{{end}}. Plain http:// goes there directly{{if or .Allow .Auth .Rate}}, except that a host with IP ranges, logins or a limit goes through https first{{end}}.{{if eq .Code 301}} Browsers remember a 301: changing the target later reaches returning visitors only when their cache expires.{{end}}</div>{{end}}
<div class="card">
<form method="post" action="/proxy/set">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="host" value="{{.Host}}">
{{if .IsRedirect}}<input type="hidden" name="kind" value="redirect">
<input type="hidden" name="redirect" value="{{.Redirect}}">
<input type="hidden" name="code" value="{{.Code}}">
{{if .KeepPath}}<input type="hidden" name="keep_path" value="1">{{end}}{{else}}
<input type="hidden" name="upstream" value="{{.Upstream}}">{{end}}
{{if .WWW}}<input type="hidden" name="also_www" value="1">{{end}}
<input type="hidden" name="allow" value="{{.Allow}}">
<input type="hidden" name="auth" value="{{.Auth}}">
<input type="hidden" name="rate" value="{{.Rate}}">
{{if .Verify}}<input type="hidden" name="verify" value="1">{{end}}
{{if .Preserve}}<input type="hidden" name="preserve" value="1">{{end}}
{{if .BMC}}<input type="hidden" name="bmc" value="1">{{end}}
{{if .Disabled}}<input type="hidden" name="disabled" value="1">{{end}}
<input type="hidden" name="console_ports" value="{{.Console}}">
<input type="hidden" name="confirm" value="1">
<button type="submit">{{.Action}}</button>
<a class="btn ghost" href="/proxy">Cancel</a>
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
<a href="{{if .Back}}{{.Back}}{{else}}/{{end}}" style="margin-left:1rem;color:#9aa4b2">cancel</a>
</form></div></main></body></html>{{end}}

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
{{if not $.Restricted}}<td>{{if .Managed}}<form method="post" action="/zones/delete" style="display:inline"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="zone" value="{{.Name}}"><span class="muted" title="in the managed include">goddns</span> <button class="danger sm" type="submit">delete</button></form>{{end}}</td>{{end}}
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
 <a href="/zones/import" style="margin-left:.6rem">or from a zone file (cPanel, BIND) →</a>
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
<a class="btn ghost" href="/zone/export?name={{.Name}}">Export</a>
{{if .DynOffer}}{{if .DynChild}}<a class="btn ghost" href="/zone/dyndns?name={{.Name}}" title="the DynDNS zone below this one">DynDNS: {{.DynChild}}</a>{{else}}<a class="btn ghost" href="/zone/dyndns?name={{.Name}}">DynDNS on this domain…</a>{{end}}{{end}}
{{if .Editable}}<a class="btn ghost" href="/zone/import?name={{.Name}}">Import…</a>{{end}}
{{if .Editable}}<details class="menu"><summary class="btn">+ Add record</summary>
<div class="menu-body">
<div class="label">Record</div>
<div class="menu-grid">{{range .RecordTypes}}<a href="/zone/record/form?zone={{$.Name}}&amp;type={{.}}">{{.}}</a>{{end}}</div>
<div class="label">Mail setup</div>
<div class="menu-grid">{{range .Helpers}}<a href="/zone/record/form?zone={{$.Name}}&amp;type={{.}}">{{.}}</a>{{end}}</div>
</div></details>{{end}}
</div>
</div>

{{if .Imported}}<div class="note" style="margin-bottom:16px">✓ Imported: {{.Imported}} record change{{if ne .Imported 1}}s{{end}} written. It's in the zone's history (Undo takes it back).{{if .Checked}} The nameservers on the right should show the new serial{{if not .Agree}} — not all of them do yet: a new zone takes a minute or two, and a domain still on cPanel hosting keeps the cPanel copy until that account is terminated; <a href="/zone?name={{.Name}}&amp;check=1&amp;imported={{.Imported}}">check again</a>{{end}}.{{end}}</div>{{end}}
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

// ignoreArgs is what the Insights page's "ignore" button needs: the page's
// data ($) and the finding's title.
func ignoreArgs(page map[string]any, title string) map[string]any {
	ign, _ := page["Ignored"].(map[string]bool)
	zone := ""
	if r, ok := page["R"].(*service.InsightsResult); ok && r != nil {
		zone = r.ServedHere
	}
	return map[string]any{"CSRF": page["CSRF"], "Zone": zone, "Title": title, "On": ign[title]}
}
