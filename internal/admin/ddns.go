package admin

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

const ddnsTmpl = "ddns"

// handleDDNS is the DynDNS page: the names (filtered by ?show=quiet and
// ?zone=), the add form, and — for ?name= — the set-up help for one name.
func (h *Handler) handleDDNS(w http.ResponseWriter, r *http.Request, a service.Actor) {
	var sel *store.Record
	if n := strings.TrimSpace(r.URL.Query().Get("name")); n != "" {
		rec, err := h.svc.DDNSGet(a, n)
		if service.IsForbidden(err) {
			h.renderOpErr(w, err)
			return
		}
		if err != nil {
			http.Error(w, "no such DynDNS name", http.StatusNotFound)
			return
		}
		sel = &rec
	}
	h.renderDDNS(w, r, a, sel, "", false)
}

// renderDDNS renders the DynDNS page. token is the real value only right
// after add/rotate (fresh): goddns stores only the hash, so otherwise the
// set-up snippets carry a "<token>" placeholder.
func (h *Handler) renderDDNS(w http.ResponseWriter, r *http.Request, a service.Actor, sel *store.Record, token string, fresh bool) {
	recs, err := h.svc.DDNSList(a)
	if err != nil {
		if !fresh {
			h.renderOpErr(w, err)
			return
		}
		// a token exists only now: show it even without the list
		log.Printf("admin: ddns list: %v", err)
		recs = nil
	}
	all := recordViews(recs)
	h.markDDNS(a, all)
	q := r.URL.Query()
	show, zf := q.Get("show"), strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q.Get("zone"))), ".")

	quiet, zoneSet := 0, map[string]bool{}
	for _, v := range all {
		if v.Quiet {
			quiet++
		}
		zoneSet[strings.TrimSuffix(v.Zone, ".")] = true
	}
	shown := filterDDNS(all, show, zf)

	href := func(show, zone string) string {
		v := url.Values{}
		if show != "" {
			v.Set("show", show)
		}
		if zone != "" {
			v.Set("zone", zone)
		}
		if len(v) == 0 {
			return "/ddns"
		}
		return "/ddns?" + v.Encode()
	}
	type chip struct {
		Label, Href string
		On          bool
	}
	chips := []chip{
		{"All · " + strconv.Itoa(len(all)), href("", zf), show != "quiet"},
		{"Quiet · " + strconv.Itoa(quiet), href("quiet", zf), show == "quiet"},
	}
	var zoneChips []chip
	if len(zoneSet) > 1 {
		zones := make([]string, 0, len(zoneSet))
		for z := range zoneSet {
			zones = append(zones, z)
		}
		sort.Strings(zones)
		zoneChips = append(zoneChips, chip{"All zones", href(show, ""), zf == ""})
		for _, z := range zones {
			zoneChips = append(zoneChips, chip{z, href(show, z), zf == strings.ToLower(z)})
		}
	}

	user := a.User
	data := map[string]any{
		"Version": h.version, "User": user, "Active": "ddns", "Restricted": a.Role != service.RoleAdmin,
		"CSRF": h.csrfFor(user), "Records": shown, "Total": len(all), "Chips": chips, "ZoneChips": zoneChips,
		"Filtered": show == "quiet" || zf != "",
	}
	if a.Role == service.RoleAdmin {
		data["CanDDNS"], data["Staff"] = true, true
		if us, err := h.svc.Users(a); err == nil { // "For" in the add form; without it the note still says
			logins := make([]string, 0, len(us))
			for _, u := range us {
				logins = append(logins, u.Name)
			}
			data["Logins"] = logins
		}
		if shared, err := h.svc.SharedList(a, service.SharedDDNS); err == nil {
			names := make([]string, 0, len(shared))
			for _, d := range shared {
				names = append(names, d.Name)
			}
			data["Shared"], data["ShowShared"] = names, true
		}
	} else {
		zones, err := h.svc.DDNSZones(a)
		if err != nil && !fresh {
			h.renderOpErr(w, err)
			return
		}
		data["MyZones"], data["CanDDNS"] = zones, len(zones) > 0
		if li, err := h.svc.LimitsOf(a, a.User); err == nil && li.Set && li.Limits.DDNSNames != store.Unlimited {
			data["Plan"] = fmt.Sprintf("Your plan: %d of %d DynDNS names.", li.Used.DDNSNames, li.Limits.DDNSNames)
		}
	}
	if sel != nil {
		host, port := h.endpoint()
		if !fresh {
			token = "<token>"
		}
		sv := recordViews([]store.Record{*sel})
		h.markDDNS(a, sv)
		data["Sel"] = sv[0]
		data["Name"] = strings.TrimSuffix(sel.FQDN, ".")
		data["Host"], data["Port"], data["Token"], data["NewToken"] = host, port, token, fresh
	}
	render(w, ddnsTmpl, data)
}

// filterDDNS keeps the names ?show=quiet and ?zone= ask for (zone: lower
// case, no trailing dot).
func filterDDNS(all []recordView, show, zone string) []recordView {
	var out []recordView
	for _, v := range all {
		if show == "quiet" && !v.Quiet {
			continue
		}
		if zone != "" && strings.TrimSuffix(strings.ToLower(v.Zone), ".") != zone {
			continue
		}
		out = append(out, v)
	}
	return out
}

const ddnsPages = `
{{define "ddns"}}{{template "head" .}}{{template "topbar" .}}
<main>
<div class="page-head"><div>
<h1>DynDNS</h1>
<div class="muted">A DynDNS name follows a changing address: your router calls goddns whenever its IP changes.</div>
</div>
<div class="actions">{{if .CanDDNS}}<a class="btn" href="#ddns-add">+ New DynDNS name</a>{{end}}</div></div>

{{with .Sel}}<div class="layout" id="setup" style="margin-bottom:28px">
<section class="card main-col" aria-labelledby="setup-h">
<h2 id="setup-h" style="margin:0;font-size:18px">{{if $.NewToken}}New token for <span class="mono">{{$.Name}}</span>{{else}}Set up <span class="mono">{{$.Name}}</span>{{end}}</h2>
{{if $.NewToken}}<div class="note warn">Save it now: it is shown only this once, goddns keeps only its hash.</div>
<div class="tok">{{$.Token}}</div>
<div class="muted" style="font-size:13px">The update URL below contains the token, so it is a password: don't paste it into a chat (link previews open it and move the name).</div>
{{else}}<div class="muted">goddns keeps only the token's hash, so <span class="mono">&lt;token&gt;</span> below stands for it. Lost it? <b>New token</b> makes another one and fills it in here (the old one stops working).</div>{{end}}

<div class="howto">
<div class="chips how-tabs" role="radiogroup" aria-label="What will do the updating">
<label><input type="radio" name="how" value="router" checked> Router (DynDNS2)</label>
<label><input type="radio" name="how" value="mikrotik"> MikroTik</label>
<label><input type="radio" name="how" value="cron"> Linux / macOS</label>
<label><input type="radio" name="how" value="windows"> Windows</label>
<label><input type="radio" name="how" value="url"> Just a URL</label>
</div>

<div class="how-p p-router">
<p>Most home routers (and Synology, pfSense, OPNsense, UniFi) have a <b>Custom DDNS</b> or <b>DynDNS</b> setting. Fill it in like this:</p>
<div class="kvs">
<div class="kv"><span>Service / provider</span><span>Custom (DynDNS2 / dyndns2)</span></div>
<div class="kv"><span>Server</span><span class="mono">{{$.Host}}:{{$.Port}}</span></div>
<div class="kv"><span>Hostname</span><span class="mono">{{$.Name}}</span></div>
<div class="kv"><span>Username</span><span>anything (not checked)</span></div>
<div class="kv"><span>Password</span><span class="mono">{{$.Token}}</span></div>
<div class="kv"><span>Update every</span><span>5–10 min (an unchanged address costs nothing)</span></div>
</div>
<p class="muted" style="font-size:13px">If it asks for an update URL or path: <span class="mono">/nic/update?hostname={{$.Name}}&amp;myip=&lt;ip&gt;</span> over HTTPS.</p>
</div>

<div class="how-p p-mikrotik">
<p>Paste into the RouterOS terminal. It calls every 3 minutes; goddns uses the address the call comes from.</p>
<pre>/system script add name=goddns source="/tool fetch url=\"https://{{$.Host}}:{{$.Port}}/update/{{$.Token}}\" output=none"
/system scheduler add name=goddns interval=3m on-event=goddns comment="goddns DynDNS"</pre>
</div>

<div class="how-p p-cron">
<p>On an always-on machine in that network (a NAS, a Raspberry Pi), add to <span class="mono">crontab -e</span>:</p>
<pre>*/3 * * * * curl -fsS "https://{{$.Host}}:{{$.Port}}/update/{{$.Token}}" >/dev/null 2>&amp;1</pre>
</div>

<div class="how-p p-windows">
<p>In PowerShell, once to try it, then as a scheduled task every 5 minutes:</p>
<pre>Invoke-WebRequest -UseBasicParsing "https://{{$.Host}}:{{$.Port}}/update/{{$.Token}}"

schtasks /create /tn goddns-dyndns /sc minute /mo 5 /tr "powershell -NoProfile -WindowStyle Hidden -Command Invoke-WebRequest -UseBasicParsing https://{{$.Host}}:{{$.Port}}/update/{{$.Token}}"</pre>
</div>

<div class="how-p p-url">
<p>Anything that can open a URL can update the name:</p>
<pre># the address the call comes from
https://{{$.Host}}:{{$.Port}}/update/{{$.Token}}

# a given address
https://{{$.Host}}:{{$.Port}}/update/{{$.Token}}?ip=203.0.113.10
https://{{$.Host}}:{{$.Port}}/update/{{$.Token}}/203.0.113.10</pre>
</div>
</div>

<div>
<div class="label" style="margin-bottom:6px">Test it</div>
<pre>curl "https://{{$.Host}}:{{$.Port}}/nic/update?hostname={{$.Name}}&amp;token={{$.Token}}"</pre>
<div class="muted" style="font-size:13px;margin-top:6px">Run it from the network the router is on: the name moves to the address the test comes from. The answer should be <span class="ok">good</span> or <span class="ok">nochg</span>.</div>
</div>
</section>

<aside class="side-col">
{{if $.Staff}}<div class="card" id="about"><h2 class="label" style="margin:0">About this name</h2>
<div class="kv"><span>For</span><span>{{template "ddnsfor" .}}</span></div>
<div class="kv"><span>Created</span><span>{{if .CreatedBy}}{{.CreatedBy}} · {{.CreatedHow}} · {{.Created}}{{else}}<span class="muted">not recorded</span>{{end}}</span></div>
<div class="kv"><span>Last update from</span><span>{{if .Peer}}<span class="mono">{{.Peer}}</span> · {{.Proto}}{{else}}<span class="muted">not recorded yet</span>{{end}}</span></div>
{{if .Agent}}<div class="kv"><span>Client</span><span class="mono" style="overflow-wrap:anywhere;text-align:right">{{.Agent}}</span></div>{{end}}
{{if .OtherPeer}}<div class="muted" style="font-size:13px">It calls from another address than the one it sets.</div>{{end}}
<form method="post" action="/ddns/note"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="fqdn" value="{{.FQDN}}">
<label for="dd-note-edit">Note (staff only)</label><input id="dd-note-edit" name="note" value="{{.Note}}" maxlength="200" style="width:100%" placeholder="customer, site, device">
<button type="submit" class="ghost sm" style="margin-top:8px">Save note</button></form>
<div style="font-size:13px"><a href="/activity?q={{$.Name}}">Everything done to this name →</a></div>
</div>{{end}}
<div class="card"><h2 class="label" style="margin:0">What the answers mean</h2>
<div class="kv"><span class="mono ok">good &lt;ip&gt;</span><span>Updated to the new address.</span></div>
<div class="kv"><span class="mono ok">nochg &lt;ip&gt;</span><span>Same address; nothing written.</span></div>
<div class="kv"><span class="mono warn">badauth</span><span>Wrong token, or it was replaced.</span></div>
<div class="kv"><span class="mono warn">nohost</span><span>The hostname isn't this token's name.</span></div>
</div>
<div class="card"><h2 class="label" style="margin:0">Router quiet?</h2>
<ol style="margin:0;padding-left:18px;display:flex;flex-direction:column;gap:6px;color:var(--muted)">
<li>Look at the router's DDNS status for the last answer above.</li>
<li><b style="color:var(--text)">badauth</b>: the token was replaced. Paste the new one.</li>
<li>Behind a carrier's shared address (CGNAT, many 4G/5G lines) the name gets the carrier's IP, and the router can't be reached from outside anyway.</li>
<li>A router that calls only when its IP changes can stay quiet for weeks. That's fine if the address is still right.</li>
</ol>
<div class="muted" style="font-size:13px">This name: last call {{if .SeenAgo}}{{.SeenAgo}}{{else}}never{{end}}, address {{if .LastIP}}<span class="mono">{{.LastIP}}</span>{{else}}not set yet{{end}}.</div>
</div>
</aside>
</div>{{end}}

<div style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:12px">
<nav class="chips" aria-label="Show">{{range .Chips}}<a href="{{.Href}}" {{if .On}}class="on" aria-current="page"{{end}}>{{.Label}}</a>{{end}}</nav>
{{if .ZoneChips}}<nav class="chips" aria-label="Zone">{{range .ZoneChips}}<a href="{{.Href}}" {{if .On}}class="on" aria-current="page"{{end}}>{{.Label}}</a>{{end}}</nav>{{end}}
</div>
{{if and .Filtered (not .Records) .Total}}<div class="card muted">No DynDNS name matches. <a href="/ddns">Show all</a></div>{{else}}{{template "ddnstable" .}}{{end}}

{{if .CanDDNS}}<form method="post" action="/ddns/add" class="card row" id="ddns-add" style="margin-top:16px">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div style="flex:2 1 200px"><label for="dd-fqdn">Name</label><input id="dd-fqdn" name="fqdn" placeholder="home" autocomplete="off" style="width:100%" title="a name in the zone (home), @ for the zone itself, or the full name"></div>
<div style="flex:2 1 200px"><label for="dd-zone">Zone</label>{{if .MyZones}}<select id="dd-zone" name="zone" style="width:100%">{{range .MyZones}}<option value="{{.}}">{{.}}</option>{{end}}</select>{{else}}<input id="dd-zone" name="zone" placeholder="ddns.example.com" style="width:100%">{{end}}</div>
{{if .Staff}}<div style="flex:1 1 150px"><label for="dd-for">For (login)</label><select id="dd-for" name="for" style="width:100%"><option value="">no login</option>{{range .Logins}}<option value="{{.}}">{{.}}</option>{{end}}</select></div>
<div style="flex:3 1 220px"><label for="dd-note">Note (staff only)</label><input id="dd-note" name="note" maxlength="200" placeholder="customer, site, device" autocomplete="off" style="width:100%"></div>{{end}}
<div style="flex:1 1 90px"><label for="dd-ttl">TTL</label><input id="dd-ttl" name="ttl" type="number" value="60" style="width:100%"></div>
<div><button type="submit">Add DynDNS name</button></div>
<div class="muted" style="flex-basis:100%;font-size:12px">The new name's token is shown once, with the set-up help for it.{{if .Staff}} Pick the login it is for, or write a note: one of the two is needed. The login then sees the name and may replace its token.{{end}}{{with .Plan}} {{.}}{{end}}</div>
</form>{{end}}
{{if .ShowShared}}<div class="card" id="ddns-shared" style="margin-top:16px">
<h3 style="margin-top:0">Shared DynDNS zones</h3>
<p class="muted" style="font-size:12px;margin-top:0">Customers whose plan gives DynDNS names make <span class="mono">&lt;name&gt;.&lt;zone&gt;</span> here themselves, without holding the zone (dynamic zones only; reserved names and names already in the zone are refused).</p>
<div class="chips-row">{{range .Shared}}<form class="chip" method="post" action="/ddns/shared"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="op" value="del"><input type="hidden" name="zone" value="{{.}}"><span class="mono">{{.}}</span><button class="x" type="submit" title="no longer shared (refused while customers' names are in it)" aria-label="Stop sharing {{.}}">×</button></form>
{{else}}<span class="muted">none</span>{{end}}</div>
<form class="row" method="post" action="/ddns/shared" style="margin-top:8px"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="op" value="add"><input name="zone" placeholder="dyn.example.net" class="mono" aria-label="Zone to share for DynDNS"><button class="ghost sm" type="submit">Share</button></form>
</div>{{end}}
<p class="muted" style="font-size:12px;margin:16px 0 0">goddns {{.Version}}</p>
</main></body></html>{{end}}
`
