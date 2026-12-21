package admin

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/proxy"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/tlsmgr"
)

const (
	proxyTmpl   = "proxy"
	myProxyTmpl = "proxy-mine"
)

// proxyRow is one proxy host on the proxy page.
type proxyRow struct {
	Host, Upstream string
	Redirect       string // a redirect host's target ("" = a proxy host)
	Code           int    // its status
	KeepPath       bool
	Cert           string // the certificate column ("" = no column)
	CertWarn       bool   // no certificate yet / not listed
	CertTitle      string
	Allow          []string
	Logins         int
	Rate           int
	BMC, Verify    bool
	Preserve       bool
	Console        string // "5900" or "5900, 5901"
	Managed        bool   // goddns owns its proxy.d/ fragment (editable)
	Disabled       bool   // kept, not served
	Week           int64  // requests over the last 7 days (stored daily)
	Active         int64  // in flight now (live counters)
	SeenAgo        string // the last request, live
	Live           bool   // live counters exist (the host had traffic since goddns started)
	LiveReq        int64  // requests since goddns started
	Live4xx        int64
	Live5xx        int64
	LiveOut        string // bytes sent, human-readable
}

// handleProxyPage is the proxy hosts page (admin only): the hosts with who can
// open them and their traffic, the add form, and the "what do you want to
// reach?" guide with an SSH tunnel helper for what the proxy can't carry.
func (h *Handler) handleProxyPage(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if a.Role != service.RoleAdmin {
		h.handleMyProxy(w, r, a)
		return
	}
	cfg := h.cfg()
	managed := h.svc.VhostManaged(a)

	week := map[string]int64{}
	if rows, err := h.svc.TrafficDaily(a, 6); err == nil { // today and the 6 days before
		for _, t := range rows {
			week[strings.ToLower(t.Host)] += t.Requests
		}
	} else {
		log.Printf("admin: proxy page traffic: %v", err)
	}
	now := map[string]proxy.HostStat{}
	if h.proxyStats != nil {
		for _, s := range h.proxyStats() {
			now[strings.ToLower(s.Host)] = s
		}
	}

	var rows []proxyRow
	open := 0
	hosts := append(cfg.ProxyHosts(), cfg.DisabledProxyHosts()...)
	sort.Strings(hosts)
	for _, host := range hosts {
		rule, served := cfg.Proxy[host]
		if !served {
			rule = cfg.ProxyDisabled[host]
		}
		key := strings.TrimSuffix(strings.ToLower(host), ".")
		row := proxyRow{
			Host: host, Upstream: rule.Upstream, Allow: rule.Allow, Logins: len(rule.BasicAuth), Rate: rule.RateLimit,
			BMC: rule.BMCCompat, Verify: rule.UpstreamVerify, Preserve: rule.PreserveHost, Console: joinInts(rule.ConsolePorts),
			Managed: managed[key], Week: week[strings.ToLower(host)], Disabled: !served,
			Redirect: rule.Redirect, Code: rule.Code(), KeepPath: rule.KeepPath,
		}
		if h.certStatus != nil && served {
			row.Cert, row.CertWarn, row.CertTitle = certCell(h.certStatus(host))
		}
		if st, ok := now[strings.ToLower(host)]; ok {
			row.Live, row.Active, row.SeenAgo = true, st.Active, agoText(st.LastSeen)
			row.LiveReq, row.Live4xx, row.Live5xx, row.LiveOut = st.Requests, st.Status4xx, st.Status5xx, humanBytes(st.BytesOut)
		}
		if served && rule.Redirect == "" && len(rule.Allow) == 0 && len(rule.BasicAuth) == 0 {
			open++
		}
		rows = append(rows, row)
	}

	q := r.URL.Query()
	tun, terr := tunnelPlan(q.Get("target"), q.Get("port"), q.Get("other"), q.Get("jump"), q.Get("local"))
	data := map[string]any{
		"Version": h.version, "User": a.User, "Active": "proxy", "CSRF": h.csrfFor(a.User),
		"ProxyOn": cfg.ProxyEnabled, "Edit": h.svc.VhostEditing(), "Certs": h.certStatus != nil, "Codes": config.RedirectCodes, "Rows": rows, "Open": open, "Notes": cfg.ProxyNotes,
		"Tunnel": tun, "Services": tunnelServices, "TunnelAsked": q.Get("target") != "",
	}
	if shared, err := h.svc.SharedList(a, service.SharedProxy); err == nil {
		names := make([]string, 0, len(shared))
		for _, d := range shared {
			names = append(names, d.Name)
		}
		data["Shared"] = names
	}
	if terr != nil {
		data["TunnelErr"] = terr.Error()
	}
	render(w, proxyTmpl, data)
}

// certCell is a host's certificate on the proxy page: the label, whether it
// needs a look, and a tooltip.
func certCell(st tlsmgr.CertStatus) (string, bool, string) {
	switch {
	case st.Source == "file":
		return "our certificate", false, "the wildcard file covers it" + until(st.NotAfter)
	case st.Source == "acme" && time.Until(st.NotAfter) < 7*24*time.Hour:
		// renewal runs from 30 days out: this close, it is failing
		return "Let's Encrypt · " + st.Challenge, true, "expires" + until(st.NotAfter) + ": renewal is failing (does the name still point here?)"
	case st.Source == "acme":
		return "Let's Encrypt · " + st.Challenge, false, "valid" + until(st.NotAfter)
	case !st.ACME:
		return "none", true, "ACME is off (no acme_tsig_secret, or it failed at startup): no certificate is issued"
	case !st.Listed:
		return "none", true, "not on the certificate list"
	case !st.RetryAt.IsZero():
		return "waiting · retry " + st.RetryAt.Format("15:04"), true, "the last issuance failed (does the name point here?); the next try is after " +
			st.RetryAt.Format("15:04") + ", or right after any change is saved"
	case st.Challenge == "TLS-ALPN-01":
		return "waiting", true, "issued on the first visit after the name points here (TLS-ALPN-01)"
	}
	return "waiting", true, "issued on the first visit (" + st.Challenge + ")"
}

func until(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return ", until " + t.Format("2006-01-02")
}

// tunnelService is a common service behind a tunnel, and how to connect to it
// once the tunnel is up.
type tunnelService struct {
	Port  int
	Hint  string // %[1]s = localhost:<local port>, %[2]d = the local port
	Label string
}

var tunnelServices = []tunnelService{
	{3389, "Remote Desktop → %[1]s", "Remote Desktop (3389)"},
	{22, "ssh -p %[2]d you@localhost", "SSH (22)"},
	{443, "open https://%[1]s in the browser", "a web page, HTTPS (443)"},
	{5900, "a VNC viewer → %[1]s", "VNC (5900)"},
	{5432, "psql -h localhost -p %[2]d", "PostgreSQL (5432)"},
	{3306, "mysql -h 127.0.0.1 -P %[2]d", "MySQL / MariaDB (3306)"},
}

// tunnel is the helper's answer: the commands for one target.
type tunnel struct {
	Target, Jump string
	Port, Local  int
	Other        string // the "other port" field as typed
	Forward      string // ssh -N -L …
	Connect      string // how to use it once it's up
	Direct       string // ssh -J …, for an SSH target
	Config       string // ~/.ssh/config block
	PuTTYDest    string // host:port for PuTTY's tunnel destination
}

var (
	reTarget = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
	reJump   = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9._-]{0,31}@)?[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`) // never a leading "-" (an ssh option)
)

// tunnelPlan builds the SSH tunnel commands from the helper's form. Values go
// into commands people paste into a shell, so they are checked strictly
// (hostname or IP, user@host, port numbers); on a bad value the error says
// which, and the example values are used instead.
func tunnelPlan(target, port, other, jump, local string) (tunnel, error) {
	t := tunnel{Target: "10.0.0.5", Jump: "you@bastion.example.net", Port: 3389}
	var bad []string
	if target = strings.TrimSpace(target); target != "" {
		if ip := net.ParseIP(strings.Trim(target, "[]")); ip != nil {
			t.Target = ip.String()
		} else if reTarget.MatchString(target) {
			t.Target = target
		} else {
			bad = append(bad, "the inside address")
		}
	}
	if jump = strings.TrimSpace(jump); jump != "" {
		if reJump.MatchString(jump) {
			t.Jump = jump
		} else {
			bad = append(bad, "the jump host (user@host)")
		}
	}
	if port != "" {
		if p, err := strconv.Atoi(port); err == nil && p > 0 && p < 65536 {
			t.Port = p
		} else {
			bad = append(bad, "the service")
		}
	}
	if t.Other = strings.TrimSpace(other); t.Other != "" {
		if p, err := strconv.Atoi(t.Other); err == nil && p > 0 && p < 65536 {
			t.Port = p
		} else {
			bad = append(bad, "the other port")
		}
	}
	t.Local = t.Port + 10000 // 3389 → 13389: unprivileged, and easy to match up
	if t.Local > 65535 {
		t.Local = t.Port - 10000
	}
	if local = strings.TrimSpace(local); local != "" {
		if p, err := strconv.Atoi(local); err == nil && p >= 1024 && p < 65536 {
			t.Local = p
		} else {
			bad = append(bad, "the local port (1024–65535)")
		}
	}

	dest := t.Target
	if strings.Contains(dest, ":") { // IPv6 in -L and LocalForward needs brackets
		dest = "[" + dest + "]"
	}
	t.PuTTYDest = fmt.Sprintf("%s:%d", dest, t.Port)
	t.Forward = fmt.Sprintf("ssh -N -L %d:%s:%d %s", t.Local, dest, t.Port, t.Jump)
	lh := fmt.Sprintf("localhost:%d", t.Local)
	t.Connect = "connect to " + lh + " instead of " + t.Target
	for _, s := range tunnelServices {
		if s.Port == t.Port {
			t.Connect = fmt.Sprintf(s.Hint, lh, t.Local)
		}
	}
	if t.Port == 22 {
		t.Direct = "ssh -J " + t.Jump + " you@" + t.Target
	}
	user, host, ok := strings.Cut(t.Jump, "@")
	if !ok {
		user, host = "", t.Jump
	}
	cfg := fmt.Sprintf("Host inside-%d\n    HostName %s\n", t.Port, host)
	if user != "" {
		cfg += "    User " + user + "\n"
	}
	cfg += fmt.Sprintf("    LocalForward %d %s:%d\n    ExitOnForwardFailure yes\n# then: ssh -N inside-%d", t.Local, dest, t.Port, t.Port)
	t.Config = cfg
	if len(bad) > 0 {
		return t, fmt.Errorf("couldn't use %s, so the commands use the example value there", strings.Join(bad, ", "))
	}
	return t, nil
}

const proxyPages = `
{{define "proxy"}}{{template "head" .}}{{template "topbar" .}}
<main>
<div class="page-head"><div>
<h1>Proxy hosts &amp; redirects</h1>
<div class="muted">A web page on the inside network served at a public name, or a name (a parked domain) that sends its visitors on to another site.</div>
</div>
<div class="actions">{{if .Edit}}<a class="btn" href="#proxy-add">+ New host</a>{{end}}</div></div>
{{range .Notes}}<div class="note warn" style="margin-bottom:16px">{{.}}</div>{{end}}
{{if not .ProxyOn}}<div class="note warn" style="margin-bottom:16px">The proxy is off in goddns.conf (proxy_enabled), so these hosts are not served.</div>{{end}}
{{if .Open}}<div class="note warn" style="margin-bottom:16px">{{.Open}} host{{if ne .Open 1}}s are{{else}} is{{end}} open to anyone (no IP ranges, no password). Fine for a public page; not for an admin UI or a BMC.</div>{{end}}

<div class="tablebox"><table>
<thead><tr><th scope="col">Public name</th><th scope="col">Goes to</th>{{if .Certs}}<th scope="col">Certificate</th>{{end}}<th scope="col">Who can open it</th><th scope="col">Mode</th><th scope="col" style="text-align:right">Requests · 7 d</th><th scope="col">Since goddns started</th><th scope="col"><span class="sr">Actions</span></th></tr></thead><tbody>
{{range .Rows}}<tr>
<td class="mono">{{.Host}}{{if .Disabled}} <span class="badge warn">disabled</span>{{end}}</td>
<td class="mono muted" style="font-size:13px">{{if .Redirect}}<span class="badge">{{.Code}}</span> {{.Redirect}}{{if .KeepPath}}<span class="muted">/…</span>{{end}}{{else}}{{.Upstream}}{{end}}</td>
{{if $.Certs}}<td style="font-size:13px">{{if .Cert}}<span class="{{if .CertWarn}}warn{{else}}ok{{end}}" title="{{.CertTitle}}">{{.Cert}}</span>{{else}}<span class="muted">—</span>{{end}}</td>{{end}}
<td>{{if .Disabled}}<span class="muted">nobody: not served</span>{{else}}{{if .Allow}}<span class="ok" title="{{range $i, $n := .Allow}}{{if $i}}, {{end}}{{$n}}{{end}}">IP ranges · {{len .Allow}}</span>{{end}}{{if and .Allow .Logins}}<br>{{end}}{{if .Logins}}<span class="ok">password · {{.Logins}} login{{if ne .Logins 1}}s{{end}}</span>{{end}}{{if and (not .Allow) (not .Logins)}}{{if .Redirect}}<span class="muted">anyone (redirect)</span>{{else}}<span class="warn">▲ anyone</span>{{end}}{{end}}{{if .Rate}}<div class="muted" style="font-size:12px">≤ {{.Rate}} req/s per visitor</div>{{end}}{{end}}</td>
<td>{{if .Redirect}}<span class="badge">redirect</span>{{else}}{{if .BMC}}<span class="badge">BMC</span> {{end}}{{if .Console}}<span class="badge">console :{{.Console}}</span> {{end}}{{if .Verify}}<span class="badge">checks inside cert</span> {{end}}{{if .Preserve}}<span class="badge">keeps Host</span>{{end}}{{if not (or .BMC .Console .Verify .Preserve)}}<span class="muted">web</span>{{end}}{{end}}</td>
<td style="text-align:right">{{.Week}}</td>
<td class="muted" style="font-size:13px">{{if .Live}}{{if .Active}}<span class="ok">● {{.Active}} open</span>{{else}}last {{.SeenAgo}}{{end}}
<div style="font-size:12px">{{.LiveReq}} req · {{.LiveOut}} out · 4xx {{.Live4xx}} · {{if .Live5xx}}<span class="warn">5xx {{.Live5xx}}</span>{{else}}5xx 0{{end}}</div>{{else}}—{{end}}</td>
<td class="acts" style="white-space:nowrap;text-align:right">{{if and $.Edit .Managed}}<form class="inline" method="post" action="/proxy/toggle"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="host" value="{{.Host}}"><button class="ghost sm" type="submit" aria-label="{{if .Disabled}}Enable{{else}}Disable{{end}} {{.Host}}">{{if .Disabled}}Enable{{else}}Disable{{end}}</button></form>
<a class="btn ghost sm" href="/proxy/edit?host={{.Host}}">Edit</a>
<form class="inline" method="post" action="/proxy/del"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="host" value="{{.Host}}"><button class="danger sm" type="submit" aria-label="Remove {{.Host}}">Remove</button></form>{{else if not .Managed}}<span class="muted" style="font-size:12px" title="defined in goddns.conf: edit it there">in goddns.conf</span>{{else}}<span class="muted" style="font-size:12px">read-only</span>{{end}}</td>
</tr>{{else}}<tr><td colspan="{{if .Certs}}8{{else}}7{{end}}" class="muted">No proxy hosts yet.</td></tr>{{end}}
</tbody></table></div>
<p class="muted" style="font-size:12px;margin:8px 0 0">The 7 days are stored; the last column counts since goddns last started. Traffic by month is on <a href="/traffic">Traffic</a>.</p>

<section class="card" id="reach" aria-labelledby="reach-h" style="margin-top:28px;display:flex;flex-direction:column;gap:16px">
<div><h2 id="reach-h" style="margin:0;font-size:18px">What do you want to reach?</h2>
<div class="muted">The proxy carries web pages (HTTP/HTTPS) and BMC consoles. Anything else goes through an SSH tunnel.</div></div>
<div class="reach">
<div><span class="label">Through the proxy</span><b>A web page or admin UI</b><span class="muted">Router, NAS, Grafana, Home Assistant… → a proxy host{{if .Edit}}, <a href="#proxy-add">below</a>{{end}}.</span></div>
<div><span class="label">Through the proxy</span><b>A server console</b><span class="muted">iDRAC / iLO with its virtual KVM → a proxy host in BMC mode, plus its console port (5900 for an iDRAC8).</span></div>
<div class="on"><span class="label">SSH tunnel</span><b>SSH, Remote Desktop, a database…</b><span class="muted">Not a web page, so not through the proxy. The helper writes the command.</span></div>
</div>

<div class="tunnel" id="tunnel">
<form method="get" action="/proxy#tunnel" class="tunnel-form">
<b>SSH tunnel helper</b>
<div><label for="tn-target">What's on the inside (name or IP)</label><input id="tn-target" name="target" value="{{.Tunnel.Target}}" class="mono" autocomplete="off" style="width:100%"></div>
<div><label for="tn-port">Service</label><select id="tn-port" name="port" style="width:100%">{{range .Services}}<option value="{{.Port}}" {{if eq .Port $.Tunnel.Port}}selected{{end}}>{{.Label}}</option>{{end}}</select></div>
<div><label for="tn-other">…or another port</label><input id="tn-other" name="other" value="{{.Tunnel.Other}}" inputmode="numeric" placeholder="8080" class="mono" style="width:100%"></div>
<div><label for="tn-jump">Jump host (one you can SSH to)</label><input id="tn-jump" name="jump" value="{{.Tunnel.Jump}}" class="mono" autocomplete="off" style="width:100%"></div>
<div><label for="tn-local">Port on your own computer</label><input id="tn-local" name="local" value="{{.Tunnel.Local}}" inputmode="numeric" class="mono" style="width:100%"></div>
<div><button type="submit">Write the commands</button></div>
<div class="muted" style="font-size:13px">The jump host must reach {{.Tunnel.Target}} and let you in with an SSH key. Nothing here is saved or sent anywhere: the page only writes the commands.</div>
</form>
<div class="tunnel-out">
{{if .TunnelErr}}<div class="note warn">{{.TunnelErr}}</div>{{else if not .TunnelAsked}}<div class="muted" style="font-size:13px">Example values; fill in yours on the left.</div>{{end}}
<div><div class="label">1 · Open the tunnel and leave it running (macOS, Linux, Windows 10+)</div>
<pre>{{.Tunnel.Forward}}</pre></div>
<div><div class="label">2 · Then</div>
<pre>{{.Tunnel.Connect}}</pre></div>
{{if .Tunnel.Direct}}<div><div class="label">Only need a shell? One hop, nothing to keep open</div>
<pre>{{.Tunnel.Direct}}</pre></div>{{end}}
<details><summary>Make it permanent (~/.ssh/config)</summary><pre>{{.Tunnel.Config}}</pre></details>
<details><summary>PuTTY on Windows</summary><p class="muted" style="margin:8px 0 0">Session → Host Name: the jump host. Connection → SSH → Tunnels: Source port <span class="mono">{{.Tunnel.Local}}</span>, Destination <span class="mono">{{.Tunnel.PuTTYDest}}</span>, Add. Open, sign in, and leave the window open while you work.</p></details>
</div>
</div>
</section>

{{if .Edit}}<form method="post" action="/proxy/set" class="card" id="proxy-add" style="margin-top:28px;display:flex;flex-direction:column;gap:14px">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<h2 style="margin:0;font-size:18px">New host</h2>
<div class="row" role="radiogroup" aria-label="What this name does" style="align-items:center">
<div class="check"><input type="radio" id="px-k-proxy" name="kind" value="proxy" checked><label for="px-k-proxy"><b>Proxy</b>: serve a web page from the inside network</label></div>
<div class="check"><input type="radio" id="px-k-redir" name="kind" value="redirect"><label for="px-k-redir"><b>Redirect</b>: send visitors on to another address (a parked domain)</label></div>
</div>
<div class="row">
<div style="flex:2 1 240px"><label for="px-host">Public name</label><input id="px-host" name="host" placeholder="grafana.internal.example.com" class="mono" style="width:100%"></div>
<div style="flex:2 1 220px" data-kind="proxy"><label for="px-up">Goes to (inside address)</label><input id="px-up" name="upstream" placeholder="http://10.0.0.30:3000" class="mono" style="width:100%"></div>
<div style="flex:2 1 220px" data-kind="redirect"><label for="px-rd">Send visitors to</label><input id="px-rd" name="redirect" placeholder="https://www.example.com" class="mono" style="width:100%"></div>
</div>
<div class="row" data-kind="redirect" style="align-items:center">
<div style="flex:0 1 220px"><label for="px-code">Kind of redirect</label><select id="px-code" name="code" style="width:100%">{{range .Codes}}<option value="{{.}}">{{.}}{{if eq . 301}} · permanent{{else if eq . 302}} · temporary{{else if eq . 307}} · temporary, keeps the method{{else}} · permanent, keeps the method{{end}}</option>{{end}}</select></div>
<div class="check"><input type="checkbox" id="px-keep" name="keep_path" value="1" checked><label for="px-keep">Keep the path and query (/shop?id=7 → target/shop?id=7)</label></div>
</div>
<div class="check"><input type="checkbox" id="px-www" name="also_www" value="1"><label for="px-www">Also the www name (www.&lt;public name&gt;, same settings)</label></div>
<div class="row">
<div style="flex:2 1 240px"><label for="px-allow">Who can open it: IP ranges</label><input id="px-allow" name="allow" placeholder="198.51.100.0/24, 2001:db8::/32" class="mono" style="width:100%"></div>
<div style="flex:1 1 140px"><label for="px-au">…and/or a login</label><input id="px-au" name="auth_user" placeholder="user" autocomplete="off" style="width:100%"></div>
<div style="flex:1 1 160px"><label for="px-ap">password</label><input id="px-ap" name="auth_pass" type="password" placeholder="stored as a hash" autocomplete="new-password" style="width:100%"></div>
</div>
<div class="muted" style="font-size:13px;margin-top:-6px">IP ranges for people on fixed addresses; a login for phones and changing addresses. Both empty = anyone (the usual for a redirect).</div>
<div class="row" style="align-items:center" data-kind="proxy">
<div class="check"><input type="checkbox" id="px-verify" name="verify" value="1"><label for="px-verify">Check the inside certificate</label></div>
<div class="check"><input type="checkbox" id="px-pres" name="preserve" value="1"><label for="px-pres">Keep the public name (Host header)</label></div>
<div class="check"><input type="checkbox" id="px-bmc" name="bmc" value="1"><label for="px-bmc">BMC mode (iDRAC / iLO)</label></div>
<div style="flex:0 1 150px"><label for="px-cp">Console ports</label><input id="px-cp" name="console_ports" placeholder="5900" class="mono" style="width:100%"></div>
</div>
<div style="flex:0 1 150px;max-width:200px"><label for="px-rate">Limit, req/s per visitor</label><input id="px-rate" name="rate" type="number" value="0" style="width:100%"></div>
<div class="note warn" data-kind="proxy">A console port (5900 for an iDRAC KVM) also needs the firewall opened for the people using it: staff add them to cfm.allow or cfm.dyndns. Ports are never opened to everyone.</div>
<div class="note" data-kind="redirect">The name must point here (an A / AAAA record to this server) for visitors to arrive. Its certificate comes from Let's Encrypt on the first visit after that: nothing else to set in DNS.</div>
<div><button type="submit">Preview</button></div>
<div class="muted" style="font-size:12px">goddns writes proxy.d/&lt;name&gt;.conf after the preview; hosts in goddns.conf stay read-only here.</div>
</form>
<script src="/static/proxykind.js"></script>
{{else}}<div class="note" style="margin-top:28px">Proxy hosts are read-only here: goddns runs without a config path to write proxy.d fragments to. Edit goddns.conf (it is hot-reloaded).</div>{{end}}
<p class="muted" style="font-size:12px;margin:16px 0 0">goddns {{.Version}}</p>
<div class="card" id="proxy-shared" style="margin-top:28px">
<h2 style="margin:0 0 6px;font-size:18px">Shared proxy domains</h2>
<p class="muted" style="font-size:12px;margin:0 0 8px">Customers whose plan gives proxy hosts make <span class="mono">&lt;name&gt;.&lt;domain&gt;</span> here themselves (dialed only at public addresses). The domain's wildcard must point here and the certificate (cert_file) must cover it.</p>
<div class="chips-row">{{range .Shared}}<form class="chip" method="post" action="/proxy/shared"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="op" value="del"><input type="hidden" name="domain" value="{{.}}"><span class="mono">{{.}}</span><button class="x" type="submit" title="no longer shared (refused while customers' hosts are on it)" aria-label="Stop sharing {{.}}">×</button></form>
{{else}}<span class="muted">none</span>{{end}}</div>
<form class="row" method="post" action="/proxy/shared" style="margin-top:8px"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="op" value="add"><input name="domain" placeholder="free.example.net" class="mono" aria-label="Domain to share for proxy hosts"><button class="ghost sm" type="submit">Share</button></form>
</div>
</main></body></html>{{end}}
`

// myProxyRow is one proxy host on a user's proxy page.
type myProxyRow struct {
	Host, Upstream string
	Own            bool // the customer's own host: it changes and removes it
	Allow          int  // IP ranges
	Logins         int  // basic-auth logins
	Managed        bool // goddns owns its fragment: can be switched off/on
	Disabled       bool
	Redirect       bool // a redirect host: open to anyone is the normal case
	Week           int64
}

// handleMyProxy is a user's proxy page: the hosts assigned to it by name
// grant, read-only, with an off / on switch (the service checks the grant
// and that the host is goddns-managed).
func (h *Handler) handleMyProxy(w http.ResponseWriter, r *http.Request, a service.Actor) {
	// ?host= : «Change» on one of its own hosts fills the form in
	if host := strings.TrimSpace(r.URL.Query().Get("host")); host != "" {
		if entries, err := h.svc.MyVhosts(a); err == nil {
			for _, e := range entries {
				if strings.EqualFold(e.Host, host) && e.Managed && e.Rule.Guarded {
					h.renderMyProxy(w, a, 0, "", myProxyForm{Host: e.Host, Upstream: e.Rule.Upstream, Allow: strings.Join(e.Rule.Allow, ", ")})
					return
				}
			}
		}
	}
	h.renderMyProxy(w, a, 0, "")
}

// renderMyProxy renders a user's proxy page, with msg in the error box (a
// failed switch is shown here directly, never carried in the URL).
func (h *Handler) renderMyProxy(w http.ResponseWriter, a service.Actor, code int, msg string, form ...myProxyForm) {
	entries, err := h.svc.MyVhosts(a)
	if err != nil {
		h.renderOpErr(w, err)
		return
	}
	week, err := h.svc.MyVhostTraffic(a)
	if err != nil {
		log.Printf("admin: my proxy traffic: %v", err)
	}
	rows := make([]myProxyRow, 0, len(entries))
	for _, e := range entries {
		key := strings.TrimSuffix(strings.ToLower(e.Host), ".")
		up := e.Rule.Upstream
		if e.Rule.Redirect != "" {
			up = fmt.Sprintf("%d → %s", e.Rule.Code(), e.Rule.Redirect)
		}
		rows = append(rows, myProxyRow{Host: e.Host, Upstream: up, Allow: len(e.Rule.Allow), Own: e.Managed && e.Rule.Guarded,
			Logins: len(e.Rule.BasicAuth), Managed: e.Managed, Disabled: e.Rule.Disabled, Redirect: e.Rule.Redirect != "", Week: week[key]})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Host < rows[j].Host })
	var f myProxyForm
	if len(form) > 0 {
		f = form[0]
	}
	domains, canAdd, err := h.svc.MyProxyDomains(a)
	if err != nil {
		log.Printf("admin: my proxy domains: %v", err)
	}
	renderStatus(w, code, myProxyTmpl, map[string]any{
		"Version": h.version, "User": a.User, "Active": "proxy", "Restricted": true, "CSRF": h.csrfFor(a.User),
		"Rows": rows, "Error": msg, "Domains": domains, "CanAdd": canAdd, "Form": f,
	})
}

// myProxyForm is what the add/change form shows again after a refusal (never
// the password).
type myProxyForm struct {
	Host, Upstream, Allow, Login string
}

// handleMyProxySet makes a customer's own proxy host, or changes one.
func (h *Handler) handleMyProxySet(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	in := service.CustomerRule{
		Upstream: r.FormValue("upstream"), BasicUser: strings.TrimSpace(r.FormValue("login")), BasicPass: r.FormValue("password"),
		KeepAuth: r.FormValue("keep_login") == "1", PreserveHost: r.FormValue("preserve_host") == "1",
	}
	for _, c := range strings.FieldsFunc(r.FormValue("allow"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' }) {
		in.Allow = append(in.Allow, c)
	}
	if _, err := h.svc.CustomerHostSet(a, r.FormValue("host"), in, true); err != nil {
		if service.IsForbidden(err) {
			h.renderOpErr(w, err)
			return
		}
		h.renderMyProxy(w, a, http.StatusBadRequest, err.Error(), myProxyForm{Host: r.FormValue("host"), Upstream: in.Upstream, Allow: r.FormValue("allow"), Login: in.BasicUser})
		return
	}
	http.Redirect(w, r, "/proxy", http.StatusSeeOther)
}

// handleMyProxyDel removes a customer's own proxy host (two-phase confirm).
func (h *Handler) handleMyProxyDel(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	apply := r.FormValue("confirm") == "1"
	res, err := h.svc.CustomerHostRemove(a, r.FormValue("host"), apply)
	if err != nil {
		if service.IsForbidden(err) {
			h.renderOpErr(w, err)
			return
		}
		h.renderMyProxy(w, a, http.StatusBadRequest, err.Error())
		return
	}
	if !apply {
		render(w, confirmTmpl, map[string]any{
			"Version": h.version, "CSRF": h.csrfFor(a.User), "FQDN": res.Host, "Host": res.Host,
			"Action": "/proxy/mine/del", "Verb": "yes, remove", "Back": "/proxy",
			"Msg": "Remove this proxy host? Its name stops answering at once.",
		})
		return
	}
	http.Redirect(w, r, "/proxy", http.StatusSeeOther)
}

// handleProxyShared declares a domain shared for customers' proxy hosts, or
// takes it back (admin: the service refuses anyone else; not in userPaths).
func (h *Handler) handleProxyShared(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var err error
	switch r.FormValue("op") {
	case "add":
		err = h.svc.SharedAdd(a, service.SharedProxy, r.FormValue("domain"))
	case "del":
		err = h.svc.SharedDel(a, service.SharedProxy, r.FormValue("domain"))
	default:
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err != nil && !service.IsNoChange(err) {
		h.renderOpErr(w, err)
		return
	}
	http.Redirect(w, r, "/proxy", http.StatusSeeOther)
}

// handleMyProxyToggle turns a user's assigned proxy host off or on. It's
// reversible, so it applies at once (no preview step, unlike an admin's
// edit of the whole fragment).
func (h *Handler) handleMyProxyToggle(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	off := r.FormValue("state") == "off"
	if _, err := h.svc.VhostSetDisabled(a, r.FormValue("host"), off, true); err != nil {
		if service.IsForbidden(err) {
			h.renderOpErr(w, err)
			return
		}
		h.renderMyProxy(w, a, http.StatusBadRequest, err.Error())
		return
	}
	http.Redirect(w, r, "/proxy", http.StatusSeeOther)
}

const myProxyPage = `
{{define "proxy-mine"}}{{template "head" .}}{{template "topbar" .}}
<main>
<div class="page-head"><div><h1>Proxy hosts</h1><p class="muted">Your inside pages, served at a public name. Ask us to change where one goes or who can open it.</p></div></div>
{{if .Error}}<div class="card" style="border-color:#5a2230;color:#ff8aa6">{{.Error}}</div>{{end}}
<div class="tablebox"><table>
<thead><tr><th scope="col">Public name</th><th scope="col">Goes to</th><th scope="col">Who can open it</th><th scope="col">State</th><th scope="col" style="text-align:right">Requests · 7 d</th><th scope="col"><span class="sr">Actions</span></th></tr></thead><tbody>
{{range .Rows}}<tr>
<td class="mono">{{.Host}}</td>
<td class="mono muted" title="only staff can change this">{{.Upstream}}</td>
<td>{{if .Allow}}<span class="ok">IP ranges · {{.Allow}}</span>{{end}}{{if and .Allow .Logins}}<br>{{end}}{{if .Logins}}<span class="ok">password · {{.Logins}} login{{if ne .Logins 1}}s{{end}}</span>{{end}}{{if and (not .Allow) (not .Logins)}}{{if .Redirect}}<span class="muted">anyone (redirect)</span>{{else}}<span class="warn">▲ anyone</span>{{end}}{{end}}</td>
<td>{{if .Disabled}}<span class="warn">● off</span>{{else}}<span class="ok">●</span> on{{end}}</td>
<td style="text-align:right">{{.Week}}</td>
<td class="acts" style="text-align:right;white-space:nowrap">{{if .Own}}<a class="btn ghost sm" href="/proxy?host={{.Host}}#mine-form" aria-label="Change {{.Host}}">Change</a> <form class="inline" method="post" action="/proxy/mine/del"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="host" value="{{.Host}}"><button class="ghost sm" type="submit" aria-label="Remove {{.Host}}">Remove</button></form> {{end}}{{if .Managed}}<form class="inline" method="post" action="/proxy/toggle"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="host" value="{{.Host}}"><input type="hidden" name="state" value="{{if .Disabled}}on{{else}}off{{end}}"><button class="ghost sm" type="submit" aria-label="Turn {{if .Disabled}}on{{else}}off{{end}} {{.Host}}">Turn {{if .Disabled}}on{{else}}off{{end}}</button></form>{{else}}<span class="muted" title="defined in the base config">ask us to switch it</span>{{end}}</td>
</tr>{{else}}<tr><td colspan="6" class="muted">No proxy host yet.{{if not .CanAdd}} Ask us if you need one.{{end}}</td></tr>{{end}}
</tbody></table></div>
<p class="muted">Turning a host off: its name answers like an unknown host until you turn it back on.</p>
{{if .CanAdd}}<form method="post" action="/proxy/mine/set" class="card" id="mine-form" style="margin-top:20px;display:flex;flex-direction:column;gap:12px">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<h2 style="margin:0;font-size:18px">A proxy host of yours</h2>
<p class="muted" style="margin:0;font-size:13px">A new name{{if .Domains}} on {{range $i, $d := .Domains}}{{if $i}}, {{end}}<span class="mono">&lt;name&gt;.{{$d}}</span>{{end}}, or{{end}} in one of your own zones; type one of yours to change it. It goes to one of your DynDNS names or a public address, never an inside one.</p>
<div class="row">
<div style="flex:2 1 220px"><label for="mp-host">Public name</label><input id="mp-host" name="host" value="{{.Form.Host}}" placeholder="{{if .Domains}}cam.{{index .Domains 0}}{{else}}cam.example.com{{end}}" class="mono" style="width:100%"></div>
<div style="flex:2 1 220px"><label for="mp-up">Goes to</label><input id="mp-up" name="upstream" value="{{.Form.Upstream}}" placeholder="http://home.dyn.example.net:8080" class="mono" style="width:100%"></div>
</div>
<div class="row">
<div style="flex:2 1 220px"><label for="mp-allow">Who can open it: IP ranges (optional)</label><input id="mp-allow" name="allow" value="{{.Form.Allow}}" placeholder="203.0.113.0/24, 198.51.100.7/32" class="mono" style="width:100%"></div>
<div style="flex:1 1 140px"><label for="mp-login">Login (optional)</label><input id="mp-login" name="login" value="{{.Form.Login}}" autocomplete="off" style="width:100%"></div>
<div style="flex:1 1 160px"><label for="mp-pass">Password (10+ characters)</label><input id="mp-pass" name="password" type="password" autocomplete="new-password" style="width:100%"></div>
</div>
<div class="row" style="align-items:center">
<div class="check"><input type="checkbox" id="mp-keep" name="keep_login" value="1"><label for="mp-keep">Changing a host: keep its current login</label></div>
<div class="check"><input type="checkbox" id="mp-ph" name="preserve_host" value="1"><label for="mp-ph">Send the public name to it (Host header)</label></div>
</div>
<div><button type="submit">Save</button></div>
<p class="muted" style="margin:0;font-size:12px">With neither IP ranges nor a login, anyone on the internet can open it.</p>
</form>{{end}}
</main></body></html>{{end}}
`
