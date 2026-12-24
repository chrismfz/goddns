package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

const activityTmpl = "activity"

// activityPageSize is how many actions one page shows.
const activityPageSize = 100

type activityRow struct {
	When, Ago, User, How, Peer, Action, Detail string
}

// handleActivity lists who did what (admins only: not in userPaths, and the
// service refuses anyone else): ?q= any text, ?user= one login, ?page=.
func (h *Handler) handleActivity(w http.ResponseWriter, r *http.Request, a service.Actor) {
	v := r.URL.Query()
	q, user := strings.TrimSpace(v.Get("q")), strings.TrimSpace(v.Get("user"))
	// names are stored with and without the trailing dot, by action: match both
	text := q
	if len(text) > 1 {
		text = strings.TrimSuffix(text, ".")
	}
	page, _ := strconv.Atoi(v.Get("page"))
	page = min(max(page, 1), 1_000_000)
	es, err := h.svc.Activity(a, store.AuditFilter{Text: text, User: user,
		Limit: activityPageSize + 1, Offset: (page - 1) * activityPageSize})
	if err != nil {
		h.renderOpErr(w, err)
		return
	}
	href := func(q, user string, page int) string {
		u := url.Values{}
		if q != "" {
			u.Set("q", q)
		}
		if user != "" {
			u.Set("user", user)
		}
		if page > 1 {
			u.Set("page", strconv.Itoa(page))
		}
		if len(u) == 0 {
			return "/activity"
		}
		return "/activity?" + u.Encode()
	}
	data := map[string]any{"Version": h.version, "User": a.User, "Active": "activity", "Q": q, "Who": user}
	if len(es) > activityPageSize {
		es = es[:activityPageSize]
		data["Older"] = href(q, user, page+1)
	}
	if page > 1 {
		data["Newer"] = href(q, user, page-1)
	}
	rows := make([]activityRow, len(es))
	for i, e := range es {
		how := "web UI"
		switch {
		case e.Via != "":
			how = "API token " + strings.TrimPrefix(e.Via, "api:")
		case strings.HasPrefix(e.User, "cli"):
			how = "command line"
		case e.User == "migration":
			how = "goddns itself"
		}
		rows[i] = activityRow{When: e.At.Format("2006-01-02 15:04:05"), Ago: agoText(e.At), User: e.User, How: how,
			Peer: e.Peer, Action: e.Action, Detail: e.Detail}
	}
	data["Rows"] = rows
	type chip struct {
		Label, Href string
		On          bool
	}
	var chips []chip
	for _, c := range [][2]string{{"All", ""}, {"DynDNS", "ddns-"}, {"Records", "record-"}, {"Zones", "zone-"}, {"Proxy hosts", "host="}, {"Users", "user-"}, {"Sign-ins", "login-ok"}} {
		chips = append(chips, chip{c[0], href(c[1], user, 1), q == c[1]})
	}
	data["Chips"] = chips
	render(w, activityTmpl, data)
}

// handleDDNSNote saves staff's note on a DynDNS name (admin: the service
// refuses anyone else; the path isn't in userPaths either).
func (h *Handler) handleDDNSNote(w http.ResponseWriter, r *http.Request, a service.Actor) {
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	fqdn := r.FormValue("fqdn")
	if err := h.svc.DDNSSetNote(a, fqdn, r.FormValue("note")); err != nil {
		h.renderOpErr(w, err)
		return
	}
	http.Redirect(w, r, "/ddns?"+url.Values{"name": {store.FQDN(fqdn)}}.Encode()+"#about", http.StatusSeeOther)
}

const activityPages = `
{{define "activity"}}{{template "head" .}}{{template "topbar" .}}
<main>
<div class="page-head"><div>
<h1>Activity</h1>
<div class="muted">Who did what, and when: DynDNS names, records, zones, proxy hosts, users, sign-ins. Kept for two years. Failed sign-ins and the updates routers make are in the <a href="/logs?which=event">event log</a>.</div>
</div></div>
<div style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:12px">
<nav class="chips" aria-label="Show">{{range .Chips}}<a href="{{.Href}}" {{if .On}}class="on" aria-current="page"{{end}}>{{.Label}}</a>{{end}}</nav>
<form method="get" action="/activity" class="row" style="margin:0">
<input name="q" value="{{.Q}}" placeholder="name, zone, address…" aria-label="Text to find">
<input name="user" value="{{.Who}}" placeholder="login" aria-label="Login" style="width:120px">
<button type="submit" class="ghost sm">Filter</button>
</form></div>
<div class="tablebox"><table>
<thead><tr><th scope="col">When</th><th scope="col">Who</th><th scope="col">From</th><th scope="col">What</th></tr></thead><tbody>
{{range .Rows}}<tr>
<td style="white-space:nowrap" title="{{.When}}">{{.Ago}}<div class="muted" style="font-size:12px">{{.When}}</div></td>
<td><a href="/activity?user={{.User}}">{{.User}}</a><div class="muted" style="font-size:12px">{{.How}}</div></td>
<td class="mono">{{.Peer}}</td>
<td><b>{{.Action}}</b><div class="mono muted" style="font-size:12.5px;overflow-wrap:anywhere">{{.Detail}}</div></td>
</tr>{{else}}<tr><td colspan="4" class="muted">Nothing recorded{{if or .Q .Who}} that matches{{end}}.</td></tr>{{end}}
</tbody></table></div>
<div style="display:flex;gap:12px;margin-top:12px">{{with .Newer}}<a href="{{.}}">← Newer</a>{{end}}{{with .Older}}<a href="{{.}}">Older →</a>{{end}}</div>
<p class="muted" style="font-size:12px;margin:16px 0 0">goddns {{.Version}}</p>
</main></body></html>{{end}}
`
