package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/chrismfz/goddns/internal/service"
)

// changeView is one card of the zone timeline.
type changeView struct {
	service.Change
	Ago, When string
}

// handleUndo reverts one change of a zone's history (POST zone, id): the first
// POST previews what the undo adds back and deletes, confirm=1 applies it.
// CSRF-checked; the service checks the grant, refuses when the records moved
// since, snapshots first and audits.
func (h *Handler) handleUndo(w http.ResponseWriter, r *http.Request, a service.Actor) {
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
	res, err := h.svc.Undo(a, zone, id, apply)
	if err != nil {
		h.renderZoneErr(w, zone, err)
		return
	}
	if !apply {
		render(w, undoConfirmTmpl, map[string]any{
			"Version": h.version, "User": user, "Active": "zones", "Restricted": a.Role != service.RoleAdmin,
			"CSRF": h.csrfFor(user), "Zone": zone, "ID": id, "R": res,
			"When": res.Change.At.Local().Format("2006-01-02 15:04"), "Ago": agoText(res.Change.At),
		})
		return
	}
	http.Redirect(w, r, "/zone?name="+url.QueryEscape(zone)+"&history=1", http.StatusSeeOther)
}

const undoConfirmTmpl = "undoconfirm"

const historyPages = `
{{define "zonehist"}}{{template "head" .}}{{template "topbar" .}}
<main>
<div class="page-head"><div>
<h1>History of <span class="mono">{{.Name}}</span></h1>
<div class="muted">Every change BIND served, newest first. Undo takes back one change and leaves the rest of the zone as it is.</div>
</div>
<div class="actions"><a class="btn ghost" href="/zone?name={{.Name}}">Back to the zone</a><a class="btn ghost" href="/zone?name={{.Name}}&amp;history=1">Refresh</a></div></div>
{{if .Error}}<div class="note err">{{.Error}}</div>
{{else}}
{{if .Pending}}<div class="note" style="margin-bottom:16px">BIND serves serial <b>{{.LiveSerial}}</b> now, newer than the last recorded change. It shows up here {{if .PollSeconds}}within {{.PollSeconds}} s{{else}}once history is on (history_interval){{end}}.</div>{{end}}
{{if .ChangesErr}}<div class="note warn" style="margin-bottom:16px">{{.ChangesErr}}</div>{{end}}

<ol class="timeline">
{{range .Changes}}<li class="card">
<div class="tl-head"><b title="{{.When}}">{{.Ago}}</b><span class="muted">{{.When}} · serial {{.FromSerial}} → {{.ToSerial}}</span></div>
<pre class="tl-diff">{{range .Removed}}<span class="del">− {{pretty .}}</span>
{{end}}{{range .Added}}<span class="add">+ {{pretty .}}</span>
{{end}}</pre>
{{if $.Editable}}<div class="tl-acts">
{{if .Undoable}}<form class="inline" method="post" action="/zone/undo"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="zone" value="{{$.Name}}"><input type="hidden" name="id" value="{{.ID}}"><button type="submit" class="ghost sm">Undo this change</button></form>{{else}}<span class="muted" style="font-size:12px;align-self:center">{{if .TTLOnly}}Only TTLs changed: edit them in the zone{{else}}Nothing here for Undo (another zone's records){{end}}</span>{{end}}
<form class="inline" method="post" action="/zone/restore"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="zone" value="{{$.Name}}"><input type="hidden" name="id" value="{{.PrevID}}"><button type="submit" class="ghost sm" title="the whole zone as it was before this change, later changes included">Restore the zone to before this</button></form>
</div>{{end}}
</li>{{else}}<li class="card muted">No changes recorded yet. The history records the zone whenever its serial changes.</li>{{end}}
</ol>
{{if .Editable}}<p class="muted" style="font-size:12px">Both show what they'd change before doing it. Undo refuses if those records changed since; restore puts back the whole zone as it was (later changes are lost). Either is recorded here too, so it can be undone. SOA and DNSSEC stay with BIND.</p>{{end}}

<details class="advanced" style="margin-top:16px"><summary>All snapshots ({{len .Snaps}})</summary>
<div class="tablebox" style="margin-top:8px"><table><thead><tr><th scope="col">Serial</th><th scope="col">Recorded</th>{{if .Editable}}<th scope="col"><span class="sr">Actions</span></th>{{end}}</tr></thead><tbody>
{{range .Snaps}}<tr><td class="mono">{{.Serial}}</td><td class="muted">{{.Taken}}</td>{{if $.Editable}}<td class="acts" style="text-align:right"><form class="inline" method="post" action="/zone/restore">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="zone" value="{{$.Name}}"><input type="hidden" name="id" value="{{.ID}}">
<button type="submit" class="ghost sm">Restore to this</button></form></td>{{end}}</tr>
{{else}}<tr><td colspan="3" class="muted">No snapshots yet.</td></tr>{{end}}
</tbody></table></div>
<div class="muted" style="font-size:12px;margin-top:6px">CLI: <span class="mono">goddns zone {{.Name}} -history</span> / <span class="mono">-diff</span></div>
</details>
{{end}}
</main></body></html>{{end}}

{{define "undoconfirm"}}{{template "head" .}}{{template "topbar" .}}
<main style="max-width:900px">
<div class="page-head"><div>
<h1>Undo a change in <span class="mono">{{.Zone}}</span></h1>
<div class="muted">The change from {{.Ago}} ({{.When}}, serial {{.R.Change.FromSerial}} → {{.R.Change.ToSerial}}). Nothing has changed yet.</div>
</div></div>
<section class="card" style="display:flex;flex-direction:column;gap:12px">
<div class="label">The undo will</div>
<pre class="tl-diff">{{range .R.Removed}}<span class="del">− {{pretty .}}</span>
{{end}}{{range .R.Added}}<span class="add">+ {{pretty .}}</span>
{{end}}</pre>
{{if .R.TTLOnly}}<div class="note">Left as they are (only their TTL changed): {{range $i, $l := .R.TTLOnly}}{{if $i}}; {{end}}<span class="mono">{{pretty $l}}</span>{{end}}</div>{{end}}
<div class="muted" style="font-size:13px">Only these records move. {{if .R.Static}}The zone file is edited in one guarded write{{else}}One signed DNS UPDATE{{end}}, refused if any of them changed in the meantime. The zone is recorded first, so this undo shows in the history and can itself be undone.</div>
<form method="post" action="/zone/undo">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="zone" value="{{.Zone}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="confirm" value="1">
<button type="submit" {{if .R.Removed}}class="danger"{{end}}>Undo the change</button> <a class="btn ghost" href="/zone?name={{.Zone}}&amp;history=1">Cancel</a>
</form>
</section>
</main></body></html>{{end}}
`
