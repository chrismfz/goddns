package admin

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/chrismfz/goddns/internal/service"
)

const dynSetupTmpl = "dynsetup"

// handleDynSetup is the DynDNS wizard (/zone/dyndns?name=<parent>): GET shows
// the form, or the zone already made; POST op=setup|remove checks and shows
// what it does; confirm=1 does it. CSRF-checked; the service checks the
// grant on the parent and audits.
func (h *Handler) handleDynSetup(w http.ResponseWriter, r *http.Request, a service.Actor) {
	parent := service.NormZone(r.FormValue("name"))
	data := map[string]any{"Version": h.version, "User": a.User, "Active": "zones", "Restricted": a.Role != service.RoleAdmin,
		"CSRF": h.csrfFor(a.User), "Name": parent, "Label": "dyn"}
	child, err := h.svc.DynChild(a, parent)
	if err != nil {
		h.renderZoneErr(w, parent, err)
		return
	}
	data["Child"] = child
	if r.Method != http.MethodPost {
		render(w, dynSetupTmpl, data)
		return
	}
	if !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	apply := r.FormValue("confirm") == "1"
	switch r.FormValue("op") {
	case "setup":
		label := strings.TrimSpace(r.FormValue("label"))
		data["Label"] = label
		res, err := h.svc.DynSetup(a, parent, label, apply)
		if err != nil {
			if service.IsInvalid(err) && !apply {
				data["Error"] = err.Error()
				renderStatus(w, http.StatusUnprocessableEntity, dynSetupTmpl, data)
				return
			}
			h.renderZoneErr(w, parent, err)
			return
		}
		if apply {
			http.Redirect(w, r, "/zone/dyndns?name="+url.QueryEscape(parent)+"&done=1", http.StatusSeeOther)
			return
		}
		data["Setup"] = res
	case "remove":
		res, err := h.svc.DynRemove(a, child, apply)
		if err != nil {
			h.renderZoneErr(w, parent, err)
			return
		}
		if apply {
			http.Redirect(w, r, "/zone?name="+url.QueryEscape(parent), http.StatusSeeOther)
			return
		}
		data["Remove"] = res
	default:
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	render(w, dynSetupTmpl, data)
}

const dynSetupPages = `
{{define "dynsetup"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><a href="/zones">&larr; Zones</a><a href="/zone?name={{.Name}}">{{.Name}}</a><span class="here">DynDNS on this domain</span></div>
<main style="max-width:1000px">
<div class="page-head"><div>
<h1>DynDNS on <span class="mono" style="font-weight:500">{{.Name}}</span></h1>
<div class="muted">Names like <span class="mono">home.dyn.{{.Name}}</span> that a router keeps up to date — under your own domain. {{.Name}} stays as it is; DynDNS gets a small zone of its own below it (like ddns.myip.gr under myip.gr), and only DynDNS updates can change that one.</div>
</div></div>
{{if .Error}}<div class="note err" style="margin-bottom:16px">{{.Error}}</div>{{end}}

{{if .Remove}}
<section class="card" style="display:flex;flex-direction:column;gap:12px">
<div class="label">Remove {{.Remove.Child}}</div>
<div>The zone is deleted (its file kept aside), its delegation leaves {{.Remove.Parent}}{{if .Remove.Names}}, and these DynDNS names stop working, their tokens with them: {{range $i, $n := .Remove.Names}}{{if $i}}, {{end}}<span class="mono">{{$n}}</span>{{end}}{{else}}. It has no DynDNS names{{end}}.</div>
{{if .Remove.Delegation}}<pre class="tl-diff">{{range .Remove.Delegation}}<span class="del">− {{pretty .}}</span>
{{end}}</pre>{{end}}
<form method="post" action="/zone/dyndns"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="remove"><input type="hidden" name="confirm" value="1">
<button type="submit" class="danger">Remove {{.Remove.Child}}</button> <a class="btn ghost" href="/zone/dyndns?name={{.Name}}">Cancel</a></form>
</section>

{{else if .Setup}}
<section class="card" style="display:flex;flex-direction:column;gap:12px">
<div class="label">What will be made</div>
<div><b>A new zone</b> <span class="muted">— only DynDNS updates (A/AAAA) can change it; nothing else in {{.Name}} can be touched through it</span></div>
<pre class="tl-diff">{{.Setup.Stanza}}</pre>
<div><b>Its delegation</b> <span class="muted">in {{.Name}} (one checked write, in the zone's history)</span></div>
<pre class="tl-diff">{{range .Setup.Delegation}}<span class="add">+ {{pretty .}}</span>
{{end}}</pre>
{{if .Setup.PublicHere}}<div class="note">✓ {{.Name}} is answered on the internet by our nameservers: nothing else to do.</div>
{{else if .Setup.PublicNS}}<div class="note warn">▲ {{.Name}} is answered on the internet by <b>{{range $i, $n := .Setup.PublicNS}}{{if $i}}, {{end}}{{$n}}{{end}}</b>, not by us. Add the records above <b>there</b> too, so the world finds {{.Setup.Child}} here.</div>
{{else}}<div class="note warn">▲ Couldn't tell who answers for {{.Name}} on the internet ({{.Setup.PublicErr}}). If it isn't our nameservers, add the records above at the provider that does.</div>{{end}}
<form method="post" action="/zone/dyndns"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="setup"><input type="hidden" name="label" value="{{.Label}}"><input type="hidden" name="confirm" value="1">
<button type="submit">Create {{.Setup.Child}}</button> <a class="btn ghost" href="/zone/dyndns?name={{.Name}}">Back</a> <span class="muted" style="font-size:13px">Nothing is written before this button.</span></form>
</section>

{{else if .Child}}
<section class="card" style="display:flex;flex-direction:column;gap:12px">
<div class="label">DynDNS zone</div>
<div><span class="mono">{{.Child}}</span> is this domain's DynDNS zone. Create names in it on the <a href="/ddns">DynDNS page</a> (zone: {{.Child}}).</div>
<div><a class="btn ghost" href="/zone?name={{.Child}}&amp;check=1">Check its nameservers</a>
<form method="post" action="/zone/dyndns" class="inline"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="remove"><button type="submit" class="ghost">Remove…</button></form></div>
</section>

{{else}}
<form method="post" action="/zone/dyndns" class="card" style="display:flex;flex-direction:column;gap:12px">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="op" value="setup">
<label>DynDNS names will end in<br><input name="label" value="{{.Label}}" size="12" class="mono" autocomplete="off" required> <span class="mono muted">.{{.Name}}</span></label>
<span class="muted" style="font-size:12px">one label: a-z 0-9 - · e.g. dyn, home, ddns</span>
<div><button type="submit">Check</button> <a class="btn ghost" href="/zone?name={{.Name}}">Cancel</a></div>
</form>
{{end}}
<p class="muted" style="font-size:12px;margin:16px 0 0">goddns {{.Version}}</p>
</main></body></html>{{end}}
`
