package admin

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/zoneimport"
)

const zoneImportTmpl, zoneExportTmpl = "zoneimport", "zoneexport"

// importBody caps an import request: the file plus the form around it.
const importBody = zoneimport.MaxBytes + 64<<10

// importFile is the zone file of an import form: an uploaded file ("file")
// wins over the pasted text ("data").
func importFile(r *http.Request) ([]byte, error) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(importBody); err != nil {
			return nil, err
		}
		if f, _, err := r.FormFile("file"); err == nil {
			defer f.Close()
			b, err := io.ReadAll(io.LimitReader(f, zoneimport.MaxBytes+1))
			if err != nil {
				return nil, err
			}
			if len(b) > 0 {
				return b, nil
			}
		}
	} else if err := r.ParseForm(); err != nil {
		return nil, err
	}
	return []byte(r.FormValue("data")), nil
}

// importKeep is the ticked records: nil (the defaults) on the form's first
// post, the "keep" boxes once the check page was shown ("ticks" set).
func importKeep(r *http.Request) map[int]bool {
	if r.FormValue("ticks") != "1" {
		return nil
	}
	m := map[int]bool{}
	for _, v := range r.Form["keep"] {
		if id, err := strconv.Atoi(v); err == nil {
			m[id] = true
		}
	}
	return m
}

// importView is the check page's data for one result.
func (h *Handler) importView(a service.Actor, res *service.ImportResult, data []byte) map[string]any {
	total, kept, flagged, replaced := res.File.Counts()
	if res.Keep != nil {
		kept = 0
		for _, r := range res.File.Records {
			if r.Importable() && res.Keep[r.ID] {
				kept++
			}
		}
	}
	return map[string]any{"R": res, "F": res.File, "Data": string(data), "Total": total, "Kept": kept, "Flagged": flagged, "Replaced": replaced}
}

// handleZoneImportNew is "New zone from a zone file" (admin): GET the form;
// POST checks the file (what would be imported, what is flagged, the zone's
// creation); confirm=1 creates the zone and writes the ticked records.
func (h *Handler) handleZoneImportNew(w http.ResponseWriter, r *http.Request, a service.Actor) {
	base := map[string]any{"Version": h.version, "User": a.User, "Active": "zones", "Restricted": a.Role != service.RoleAdmin,
		"CSRF": h.csrfFor(a.User), "New": true, "Assignable": h.assignable(a), "NS": strings.Join(h.cfg().ZoneNS, ", ")}
	if r.Method != http.MethodPost {
		render(w, zoneImportTmpl, base)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, importBody)
	data, err := importFile(r)
	if err != nil || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, importBodyErr(err), http.StatusBadRequest)
		return
	}
	zone, ns, assign := strings.TrimSpace(r.FormValue("zone")), splitNS(r.FormValue("ns")), r.FormValue("assign")
	base["Zone"], base["NS"], base["Assign"] = zone, strings.Join(ns, ", "), assign
	apply := r.FormValue("confirm") == "1"
	res, err := h.svc.ZoneImportNew(a, zone, ns, assign, data, importKeep(r), apply)
	if err != nil {
		if service.IsInvalid(err) && !apply { // the form again, with the mistake
			base["Error"], base["Data"] = err.Error(), string(data)
			renderStatus(w, http.StatusUnprocessableEntity, zoneImportTmpl, base)
			return
		}
		h.renderOpErr(w, err)
		return
	}
	if apply {
		if res.Warning != "" {
			renderRecordErr(w, h.version, "%s", res.Warning)
			return
		}
		http.Redirect(w, r, "/zone?name="+url.QueryEscape(res.Zone)+"&check=1&imported="+strconv.Itoa(len(res.Added)), http.StatusSeeOther)
		return
	}
	for k, v := range h.importView(a, res, data) {
		base[k] = v
	}
	base["Zone"] = res.Zone
	base["Check"] = true
	render(w, zoneImportTmpl, base)
}

// handleZoneImport imports a zone file into an existing zone (any login that
// may edit it: add; admins: replace). Same three steps as a new zone.
func (h *Handler) handleZoneImport(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method == http.MethodPost { // before anything reads the form
		r.Body = http.MaxBytesReader(w, r.Body, importBody)
	}
	zone := strings.TrimSpace(r.URL.Query().Get("name"))
	base := map[string]any{"Version": h.version, "User": a.User, "Active": "zones", "Restricted": a.Role != service.RoleAdmin,
		"CSRF": h.csrfFor(a.User), "Zone": zone, "Mode": service.ImportAdd}
	if r.Method != http.MethodPost {
		render(w, zoneImportTmpl, base)
		return
	}
	data, err := importFile(r)
	if err != nil || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, importBodyErr(err), http.StatusBadRequest)
		return
	}
	zone = strings.TrimSpace(r.FormValue("name"))
	mode := r.FormValue("mode")
	base["Zone"], base["Mode"] = zone, mode
	apply := r.FormValue("confirm") == "1"
	res, err := h.svc.ZoneImport(a, zone, data, importKeep(r), mode, apply)
	if err != nil {
		if (service.IsInvalid(err) || service.IsNoChange(err)) && !apply {
			base["Error"], base["Data"] = err.Error(), string(data)
			renderStatus(w, http.StatusUnprocessableEntity, zoneImportTmpl, base)
			return
		}
		h.renderZoneErr(w, zone, err)
		return
	}
	if apply {
		http.Redirect(w, r, "/zone?name="+url.QueryEscape(res.Zone)+"&imported="+strconv.Itoa(len(res.Added)+len(res.Removed)), http.StatusSeeOther)
		return
	}
	for k, v := range h.importView(a, res, data) {
		base[k] = v
	}
	base["Zone"] = res.Zone
	base["Check"] = true
	render(w, zoneImportTmpl, base)
}

func importBodyErr(err error) string {
	var mb *http.MaxBytesError
	if errors.As(err, &mb) {
		return fmt.Sprintf("the zone file is too big: at most %d KB", zoneimport.MaxBytes/1024)
	}
	return "bad request"
}

// handleZoneExport is GET /zone/export?name=: the page with the format
// choices and a preview; &dl=1 downloads the file (fmt=zone|csv|json,
// nosoa=1 leaves out SOA and NS, snap=<id> an older version).
func (h *Handler) handleZoneExport(w http.ResponseWriter, r *http.Request, a service.Actor) {
	q := r.URL.Query()
	zone := strings.TrimSpace(q.Get("name"))
	snap, _ := strconv.ParseInt(q.Get("snap"), 10, 64)
	format, noSOA := q.Get("fmt"), q.Get("nosoa") == "1"
	if format == "" {
		format = service.ExportZone
	}
	e, err := h.svc.ZoneExport(a, zone, snap)
	if err != nil {
		h.renderZoneErr(w, zone, err)
		return
	}
	name, ctype, body, err := e.Render(format, noSOA)
	if err != nil {
		h.renderZoneErr(w, zone, err)
		return
	}
	if q.Get("dl") == "1" {
		if snap > 0 {
			name = strings.Replace(name, e.Zone, fmt.Sprintf("%s-%d", e.Zone, e.Serial), 1)
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
		return
	}
	var snaps []snapRow
	if hist, err := h.svc.History(a, e.Zone); err == nil {
		for i, s := range hist.Snapshots {
			if i == 50 {
				break
			}
			snaps = append(snaps, snapRow{Serial: s.Serial, Taken: s.TakenAt.Local().Format("2 Jan 2006 15:04"), ID: s.ID})
		}
	}
	render(w, zoneExportTmpl, map[string]any{"Version": h.version, "User": a.User, "Active": "zones", "Restricted": a.Role != service.RoleAdmin,
		"Zone": e.Zone, "E": e, "Fmt": format, "NoSOA": noSOA, "Snap": snap, "Snaps": snaps, "Body": string(body), "Name": name,
		"Lines": len(e.Records)})
}

const zoneImportPages = `
{{define "zoneimport"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><a href="/zones">&larr; Zones</a>{{if not .New}}<a href="/zone?name={{.Zone}}">{{.Zone}}</a>{{end}}<span class="here">{{if .New}}New zone from a zone file{{else}}Import{{end}}</span></div>
<main style="max-width:1240px">
<div class="page-head"><div>
<h1>{{if .New}}New zone from a zone file{{else}}Import into <span class="mono" style="font-weight:500">{{.Zone}}</span>{{end}}</h1>
<div class="muted">{{if .New}}Bring a zone over from where it's served now: a cPanel / BIND zone file, or <span class="mono">dig AXFR</span> output. You see what would be imported before anything is written.{{else}}Records from a zone file, into this zone. You see what changes before anything is written.{{end}}</div>
</div></div>
<ol class="steps"><li {{if not .Check}}class="on"{{end}}>The {{if .New}}zone and its {{end}}file</li><li {{if .Check}}class="on"{{end}}>Check</li><li>{{if .New}}Create{{else}}Import{{end}}</li></ol>
{{if .Error}}<div class="note err" style="margin-bottom:16px">{{.Error}}</div>{{end}}

{{if not .Check}}
<form method="post" action="{{if .New}}/zones/import{{else}}/zone/import{{end}}" enctype="multipart/form-data" class="card imp-form">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="imp-cols">
<div class="imp-col">
{{if .New}}<label>Domain <input name="zone" value="{{.Zone}}" placeholder="example.com" class="mono" required autocomplete="off"></label>
<label>Nameservers <input name="ns" value="{{.NS}}" class="mono"></label>
{{if .Assignable}}<label>Give it to <select name="assign"><option value="">— nobody yet (staff only)</option>{{range .Assignable}}<option {{if eq . $.Assign}}selected{{end}}>{{.}}</option>{{end}}</select></label>{{end}}
{{else}}<input type="hidden" name="name" value="{{.Zone}}">
<fieldset class="imp-mode"><legend class="label">What to do</legend>
<label><input type="radio" name="mode" value="add" {{if ne .Mode "replace"}}checked{{end}}> <b>Add what's missing</b><br><span class="muted">records in the file that the zone doesn't have are added; nothing is deleted. Safe to run twice.</span></label>
{{if not .Restricted}}<label><input type="radio" name="mode" value="replace" {{if eq .Mode "replace"}}checked{{end}}> <b>Replace the zone</b> <span class="badge">staff only</span><br><span class="muted">the zone becomes the file: records the file doesn't have are deleted. SOA and NS stay the zone's. The change is in the history, so it can be undone.</span></label>{{end}}
</fieldset>{{end}}
<div class="note" style="font-size:13px"><b>Where to get the file</b><br>cPanel: <span class="mono">/var/named/&lt;domain&gt;.db</span> on the old server (WHM → DNS Functions shows the same). Any BIND zone file works, or <span class="mono">dig AXFR &lt;domain&gt; @&lt;server&gt;</span> where transfers are allowed.</div>
</div>
<div class="imp-col">
<label>Zone file <textarea name="data" rows="16" spellcheck="false" placeholder="$TTL 14400&#10;example.com. 86400 IN SOA …&#10;www IN A 192.0.2.10">{{.Data}}</textarea></label>
<label>…or upload it <input type="file" name="file" accept=".db,.zone,.txt,.hosts,text/plain"></label>
<span class="muted" style="font-size:12px">at most 2,000 records / 512 KB · no $INCLUDE · names outside the zone are refused</span>
</div></div>
<div><button type="submit">Check the file</button> <a class="btn ghost" href="{{if .New}}/zones{{else}}/zone?name={{.Zone}}{{end}}">Cancel</a></div>
</form>

{{else}}
<form method="post" action="{{if .New}}/zones/import{{else}}/zone/import{{end}}" class="imp-check">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="ticks" value="1">
{{if .New}}<input type="hidden" name="zone" value="{{.Zone}}"><input type="hidden" name="ns" value="{{.NS}}"><input type="hidden" name="assign" value="{{.Assign}}">{{else}}<input type="hidden" name="name" value="{{.Zone}}"><input type="hidden" name="mode" value="{{.Mode}}">{{end}}
<textarea name="data" hidden aria-hidden="true">{{.Data}}</textarea>

<div class="tiles">
<div class="tile"><span class="t-k">Records in the file</span><span class="t-v">{{.Total}}</span><span class="t-s">{{len .F.Records}} lines read</span></div>
<div class="tile"><span class="t-k">Ticked</span><span class="t-v ok">{{.Kept}}</span><span class="t-s">untick what shouldn't come along</span></div>
<div class="tile"><span class="t-k">Flagged</span><span class="t-v {{if .Flagged}}warn{{end}}">{{if .Flagged}}▲ {{end}}{{.Flagged}}</span><span class="t-s">old server, panel names</span></div>
<div class="tile"><span class="t-k">Kept by goddns</span><span class="t-v">{{.Replaced}}</span><span class="t-s">SOA, NS, DNSSEC, other zones</span></div>
</div>

{{if .R.CheckErr}}<div class="note err">✗ {{.R.CheckErr}}<br><span style="font-size:13px">Nothing can be written as it is: untick the record(s) and check again, or fix the file.</span></div>{{end}}
{{if .F.OldIPs}}<div class="note warn">▲ <b>{{.Flagged}} record{{if ne .Flagged 1}}s are{{else}} is{{end}} left over from the server this zone comes from</b> ({{range $i, $ip := .F.OldIPs}}{{if $i}}, {{end}}<span class="mono">{{$ip}}</span>{{end}}): they point at it, name it (SPF) or are cPanel's own. If that hosting is going away, those names will point at nothing. cPanel's own names are unticked for you; the site, MX, SPF and DKIM are kept so nothing changes the moment you switch — edit them once the new hosts are ready.</div>{{end}}

<div class="card" style="padding:0;overflow:auto">
<table class="imp"><thead><tr><th><span class="sr">Import</span></th><th>Name</th><th>Type</th><th>Data</th><th>Flag</th><th>Note</th></tr></thead><tbody>
{{range .F.Records}}<tr class="{{if or (eq .Flag "old") (eq .Flag "panel")}}flag{{end}} {{if not .Importable}}off{{end}}">
<td>{{if .Importable}}<input type="checkbox" name="keep" value="{{.ID}}" {{if index $.R.Keep .ID}}checked{{end}} aria-label="import {{.Name}} {{.Type}}">{{end}}</td>
<td class="mono">{{.Name}}</td><td class="mono">{{.Type}}</td><td class="mono imp-data">{{.Data}}</td>
<td>{{if eq .Flag "old"}}<span class="badge warn">▲ old server</span>{{else if eq .Flag "panel"}}<span class="badge warn">▲ cPanel only</span>{{else if or (eq .Flag "replaced") (eq .Flag "dnssec")}}<span class="badge">kept by goddns</span>{{else if eq .Flag "other"}}<span class="badge">another zone</span>{{end}}</td>
<td class="muted">{{.Note}}</td></tr>{{end}}
</tbody></table></div>

{{if not .New}}{{if or .R.Added .R.Removed}}<section class="card"><div class="label">The zone will change like this</div>
<pre class="tl-diff">{{range .R.Removed}}<span class="del">− {{pretty .}}</span>
{{end}}{{range .R.Added}}<span class="add">+ {{pretty .}}</span>
{{end}}</pre></section>{{end}}{{end}}

{{if .New}}<section class="card imp-next">
<div class="label">Create, then switch</div>
<div class="imp-cols3">
<div><b>This server</b><br><span class="muted">the zone <span class="mono">{{.Zone}}</span> is created ({{.R.Create.File}}, NS {{.NS}}), then the ticked records go in as one checked write. The import is in the zone's history.</span></div>
<div><b>The public nameservers</b><br><span class="muted">a domain new to us: they must transfer the zone from here (the zone page checks each one for its serial). A domain still on cPanel hosting: they keep answering with the cPanel copy (the cluster marks this one a duplicate), so edits here don't show outside yet — check the copy here first: it is what they'll serve.</span></div>
<div class="warnbox"><b>The old hosting</b><br><span class="muted">moving off cPanel: terminate the account <b>without</b> "Keep DNS zones": its copy leaves the cluster and this one takes over. The zone page's nameserver check shows when they serve this zone's serial.</span></div>
</div>
{{if .R.Create.Parent}}<div class="note warn">This zone is inside <b>{{.R.Create.Parent}}</b>, served here too: its records under {{.Zone}} stop being answered.</div>{{end}}
</section>{{end}}

<div class="imp-actions">
<button type="submit" name="confirm" value="0" class="ghost">Check again with these ticks</button>
<button type="submit" name="confirm" value="1" {{if .R.CheckErr}}disabled{{end}} {{if .R.Removed}}class="danger"{{end}}>{{if .New}}Create {{.Zone}} with the ticked records{{else if eq .Mode "replace"}}Replace the zone{{else}}Import the ticked records{{end}}</button>
<a class="btn ghost" href="{{if .New}}/zones{{else}}/zone?name={{.Zone}}{{end}}">Cancel</a>
<span class="muted" style="font-size:13px">Nothing is written before this button.</span>
</div>
</form>
{{end}}
<p class="muted" style="font-size:12px;margin:16px 0 0">goddns {{.Version}}</p>
</main></body></html>{{end}}

{{define "zoneexport"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><a href="/zones">&larr; Zones</a><a href="/zone?name={{.Zone}}">{{.Zone}}</a><span class="here">Export</span></div>
<main style="max-width:1240px">
<div class="page-head"><div>
<h1>Export <span class="mono" style="font-weight:500">{{.Zone}}</span></h1>
<div class="muted">The zone as a file: to keep a copy, or to take it to another DNS provider.</div>
</div><div class="actions"><a class="btn ghost" href="/zone/import?name={{.Zone}}">Import into this zone…</a></div></div>
<div class="exp-cols">
<form method="get" action="/zone/export" class="card exp-form">
<input type="hidden" name="name" value="{{.Zone}}">
<div class="label">Format</div>
<label class="exp-opt"><input type="radio" name="fmt" value="zone" {{if eq .Fmt "zone"}}checked{{end}}> <span><b>Zone file (.zone)</b><br><span class="muted">BIND syntax: BIND, PowerDNS, Knot, cPanel, Cloudflare and most providers' import</span></span></label>
<label class="exp-opt"><input type="radio" name="fmt" value="csv" {{if eq .Fmt "csv"}}checked{{end}}> <span><b>CSV</b><br><span class="muted">name, type, TTL, data: for a spreadsheet</span></span></label>
<label class="exp-opt"><input type="radio" name="fmt" value="json" {{if eq .Fmt "json"}}checked{{end}}> <span><b>JSON</b><br><span class="muted">for a script</span></span></label>
<label><input type="checkbox" name="nosoa" value="1" {{if .NoSOA}}checked{{end}}> leave out SOA and NS (the new provider sets its own)</label>
{{if .Snaps}}<label>Version <select name="snap"><option value="0">now (serial as served)</option>{{range .Snaps}}<option value="{{.ID}}" {{if eq .ID $.Snap}}selected{{end}}>{{.Taken}} · serial {{.Serial}}</option>{{end}}</select></label>{{end}}
<div style="display:flex;gap:10px;flex-wrap:wrap"><button type="submit" name="dl" value="1">Download {{.Name}}</button><button type="submit" class="ghost">Preview</button></div>
<span class="muted" style="font-size:12px">{{.Lines}} records · serial {{.E.Serial}} · from {{.E.From}}. DNSSEC signatures are left out: they'd be wrong anywhere else.</span>
</form>
<section class="card"><div class="label">Preview</div><pre class="tl-diff exp-pre">{{.Body}}</pre></section>
</div>
<p class="muted" style="font-size:12px;margin:16px 0 0">goddns {{.Version}}</p>
</main></body></html>{{end}}
`
