package admin

import (
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/chrismfz/goddns/internal/service"
)

// handleDashboard is the admin overview: figures, charts, health and what
// needs a look. Zones, DynDNS and proxy hosts have pages of their own.
func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request, a service.Actor) {
	user := a.User
	cfg := h.cfg()
	recs, err := h.svc.DDNSList(a)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		log.Printf("admin: list: %v", err)
		return
	}
	rv := recordViews(recs)
	var quiet []string
	for _, v := range rv {
		if v.Quiet {
			quiet = append(quiet, v.FQDN)
		}
	}
	data := map[string]any{
		"Version": h.version, "User": user, "Active": "dash", "CSRF": h.csrfFor(user),
		"Names": len(rv), "Quiet": len(quiet), "ProxyCount": len(cfg.ProxyHosts()),
	}
	cards, cardsErr := h.svc.ZoneCards(a)
	if cardsErr != nil {
		log.Printf("admin: overview: %v", cardsErr)
		data["OverviewErr"] = "The zone list couldn't be read from BIND's config: " + cardsErr.Error()
	}
	recent := service.RecentChanges(cards, 6)
	rc := make([]zoneCardView, len(recent))
	for i, c := range recent {
		if len(c.Added) > 2 {
			c.Added = c.Added[:2]
		}
		if len(c.Removed) > 2 {
			c.Removed = c.Removed[:2]
		}
		rc[i] = zoneCardView{ZoneCard: c, Ago: agoText(c.Changed)}
	}
	data["Recent"] = rc
	names := make([]string, len(cards))
	for i, c := range cards {
		names[i] = c.Name
	}
	attention := service.Attention(cards, quiet, h.svc.ZoneProblems(names, h.svc.ProblemsMaxAge()))
	data["Attention"] = attention

	st, err := h.svc.Stats(a, cards, cardsErr)
	if err != nil {
		h.renderOpErr(w, err)
		return
	}
	data["S"] = st
	data["DDNSChart"] = barChart(st.DDNSChanges, "address changes")
	data["ZoneChart"] = barChart(st.ZoneChanges, "zone changes")
	var top int64
	for _, hc := range st.TopHosts {
		if hc.Requests > top {
			top = hc.Requests
		}
	}
	type hostBar struct {
		Host     string
		Requests int64
		Pct      int
	}
	var bars []hostBar
	for _, hc := range st.TopHosts {
		pct := 0
		if top > 0 {
			pct = int(hc.Requests * 100 / top)
		}
		bars = append(bars, hostBar{hc.Host, hc.Requests, pct})
	}
	data["HostBars"] = bars
	bad := len(attention)
	for _, c := range st.Health {
		if c.State == "warn" || c.State == "err" {
			bad++
		}
	}
	data["Bad"] = bad
	if st.Backup != nil {
		data["BackupAgo"] = agoText(st.Backup.Time)
	}
	render(w, dashTmpl, data)
}

// barChart draws one daily series as an SVG bar chart: one colour (a single
// series needs no legend; the card's title names it), a recessive grid, a
// tooltip on every bar, rounded data ends on the baseline. Everything in it
// is a number or a date this code formats, never input.
func barChart(d service.DaySeries, unit string) template.HTML {
	const w, h, left, top, base = 560, 170, 34, 10, 146
	n := len(d.Days)
	if n == 0 {
		return ""
	}
	max := d.Max
	if max < 4 {
		max = 4 // small counts don't fill the chart with one bar
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %d %d" role="img" aria-label="%s per day, last %d days: %d in total">`, w, h, unit, n, d.Total)
	for _, f := range []float64{0.5, 1} {
		y := float64(base) - float64(base-top)*f
		fmt.Fprintf(&b, `<line class="grid" x1="%d" x2="%d" y1="%.1f" y2="%.1f"/><text class="tick" x="%d" y="%.1f" text-anchor="end">%d</text>`,
			left, w, y, y, left-6, y+4, int64(float64(max)*f+0.5))
	}
	fmt.Fprintf(&b, `<line class="axis" x1="%d" x2="%d" y1="%d" y2="%d"/>`, left, w, base, base)
	slot := float64(w-left-4) / float64(n)
	bw := slot - 6
	for i, day := range d.Days {
		x := float64(left+4) + float64(i)*slot + 3
		c := d.Count[i]
		label := dayLabel(day)
		fmt.Fprintf(&b, `<g class="bar-g"><title>%s: %d %s</title><rect class="hit" x="%.1f" y="%d" width="%.1f" height="%d"/>`, label, c, unit, x-3, top, slot, base-top)
		if c > 0 {
			bh := float64(base-top) * float64(c) / float64(max)
			if bh < 4 {
				bh = 4
			}
			y := float64(base) - bh
			fmt.Fprintf(&b, `<path class="bar" d="M%.1f %d V%.1f q0 -4 4 -4 H%.1f q4 0 4 4 V%d Z"/>`, x, base, y+4, x+bw-4, base)
		}
		b.WriteString(`</g>`)
		if i%2 == (n-1)%2 { // every other day, always the last (today)
			fmt.Fprintf(&b, `<text class="tick" x="%.1f" y="%d" text-anchor="middle">%s</text>`, x+bw/2, h-6, label)
		}
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}

// dayLabel turns "2026-12-07" into "7 Dec".
func dayLabel(day string) string {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return day
	}
	return t.Format("2 Jan")
}

const statsPages = `
{{define "dash"}}{{template "head" .}}{{template "topbar" .}}
<main>
<div class="page-head"><div>
<h1>Overview</h1>
<div class="muted">{{if .Bad}}<span class="warn">●</span> {{.Bad}} thing{{if ne .Bad 1}}s{{end}} want{{if eq .Bad 1}}s{{end}} a look{{else}}<span class="ok">●</span> Everything is answering, nothing needs a look{{end}}</div>
</div>
<div class="actions">
<a class="btn" href="/zones">+ Add record</a>
<a class="btn ghost" href="/ddns#ddns-add">+ DynDNS name</a>
<a class="btn ghost" href="/ptr">Reverse DNS (PTR)</a>
</div></div>
{{if .OverviewErr}}<div class="note warn" style="margin-bottom:16px">{{.OverviewErr}}</div>{{end}}

<div class="tiles">
<a class="tile" href="/zones"><span class="t-k">Zones</span><span class="t-v">{{.S.Zones}}</span><span class="t-s">{{.S.Static}} static · {{.S.Dynamic}} dynamic</span></a>
<a class="tile" href="/ddns"><span class="t-k">DynDNS names</span><span class="t-v">{{.Names}}</span><span class="t-s">{{if .Quiet}}<span class="warn">▲ {{.Quiet}} quiet</span>{{else}}all calling in{{end}}</span></a>
<a class="tile" href="/ddns"><span class="t-k">Address changes · 14 days</span><span class="t-v">{{.S.DDNSChanges.Total}}</span><span class="t-s">DynDNS names that moved</span></a>
<a class="tile" href="/proxy"><span class="t-k">Proxy requests · 14 days</span><span class="t-v">{{.S.Requests.Total}}</span><span class="t-s">{{.ProxyCount}} host{{if ne .ProxyCount 1}}s{{end}}</span></a>
<div class="tile"><span class="t-k">Last backup</span>{{with .S.Backup}}<span class="t-v">{{$.BackupAgo}}</span><span class="t-s">{{if .OK}}<span class="ok">✓ verified</span> · {{.Files}} files{{else}}<span class="err">✗ failed</span>{{end}}</span>{{else}}<span class="t-v">—</span><span class="t-s"><span class="warn">none recorded yet</span></span>{{end}}</div>
<div class="tile"><span class="t-k">Certificate</span>{{if ge .S.CertDays 0}}<span class="t-v">{{.S.CertDays}} days</span><span class="t-s">until it expires</span>{{else}}<span class="t-v">—</span><span class="t-s">not read</span>{{end}}</div>
</div>

<div class="charts">
<section class="card"><h2 class="label">DynDNS address changes per day</h2><div class="muted" style="font-size:13px">Updates that moved a name. "No change" answers aren't counted. Counted since this version.</div>
{{.DDNSChart}}
<details class="as-table"><summary>As a table</summary><table><tbody>{{range $i, $d := .S.DDNSChanges.Days}}<tr><td>{{$d}}</td><td>{{index $.S.DDNSChanges.Count $i}}</td></tr>{{end}}</tbody></table></details></section>
<section class="card"><h2 class="label">Zone changes per day</h2><div class="muted" style="font-size:13px">New serials the history recorded, all zones.</div>
{{.ZoneChart}}
<details class="as-table"><summary>As a table</summary><table><tbody>{{range $i, $d := .S.ZoneChanges.Days}}<tr><td>{{$d}}</td><td>{{index $.S.ZoneChanges.Count $i}}</td></tr>{{end}}</tbody></table></details></section>
</div>

<div class="panels">
<section class="card"><h2 class="label">Proxy requests by host · 7 days</h2>
{{range .HostBars}}<div class="hbar" title="{{.Host}}: {{.Requests}} requests in 7 days"><span class="mono">{{.Host}}</span><span class="hbar-track"><span style="width:{{.Pct}}%"></span></span><span>{{.Requests}}</span></div>
{{else}}<div class="muted">No proxy traffic in the last 7 days.</div>{{end}}
<a href="/proxy" style="font-size:13px">All proxy hosts →</a></section>
<section class="card"><h2 class="label">Health</h2>
<ul class="checklist">{{range .S.Health}}<li class="{{.State}}"><span class="ic" aria-hidden="true">{{if eq .State "ok"}}✓{{else if eq .State "err"}}✗{{else if eq .State "warn"}}▲{{else}}i{{end}}</span><span><b>{{.Title}}</b><span class="sr"> ({{.State}})</span><br><span class="muted">{{.Detail}}</span></span></li>{{end}}</ul></section>
<section class="card"><h2 class="label">Needs a look</h2>
<ul class="checklist">{{range .Attention}}<li class="{{.State}}"><span class="ic" aria-hidden="true">{{if eq .State "err"}}✗{{else}}▲{{end}}</span><span><b>{{.Title}}</b><br><span class="muted">{{.Detail}}{{if .Href}} · <a href="{{.Href}}">open</a>{{end}}</span></span></li>{{else}}<li class="ok"><span class="ic" aria-hidden="true">✓</span><span class="muted">Mail records and DynDNS routers look fine.</span></li>{{end}}</ul></section>
</div>

<section style="margin-top:24px"><h2 class="label">Recent changes</h2>
<div class="card" style="gap:0;padding:6px 0">
{{range .Recent}}<a class="act" href="/zone?name={{.Name}}&amp;history=1">
{{range .Added}}<div class="mono add act-line">+ {{pretty .}}</div>{{end}}{{range .Removed}}<div class="mono del act-line">− {{pretty .}}</div>{{end}}
<div class="muted" style="font-size:12px">{{.Name}} · {{.Ago}}</div></a>
{{else}}<div class="muted" style="padding:10px 18px">No changes recorded yet.</div>{{end}}
</div></section>
<p class="muted" style="font-size:12px;margin:16px 0 0">goddns {{.Version}}</p>
</main></body></html>{{end}}
`
