package admin

import (
	"net/http"
	"strings"

	"github.com/chrismfz/goddns/internal/insights"
	"github.com/chrismfz/goddns/internal/service"
)

const insightsTmpl = "insights"

// certView is a certificate card: its names folded after the first few (a
// shared mail server's certificate can name dozens of domains).
type certView struct {
	insights.Cert
	Shown, More      []string
	Valid, NotBefore string
}

// handleInsights is the Insights page: GET /insights?d=domain checks a domain
// (any domain, for any signed-in login) and shows the report; &fresh=1 skips
// the 10-minute cache.
func (h *Handler) handleInsights(w http.ResponseWriter, r *http.Request, a service.Actor) {
	q := strings.TrimSpace(r.URL.Query().Get("d"))
	data := map[string]any{"Version": h.version, "User": a.User, "Active": "insights", "Restricted": a.Role != service.RoleAdmin, "Q": q}
	if a.Role == service.RoleAdmin {
		data["PublicOn"], _ = h.svc.InsightsPublic()
		data["PerHour"], data["TotalPerHour"] = h.cfg().Insights.PerHour, h.cfg().Insights.TotalPerHour
	}
	if q != "" {
		res, err := h.svc.Insights(a, q, r.URL.Query().Get("fresh") == "1")
		if service.IsForbidden(err) {
			h.renderOpErr(w, err)
			return
		}
		h.fillInsights(data, res, err)
	}
	render(w, insightsTmpl, data)
}

// handlePublicInsights is the page for someone not signed in ([insights]
// public): the same report, no menu, no re-check, quotas per address.
func (h *Handler) handlePublicInsights(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("d"))
	data := map[string]any{"Version": h.version, "Public": true, "Q": q}
	if q != "" {
		res, err := h.svc.PublicInsights(clientIP(r), q)
		h.fillInsights(data, res, err)
		if service.IsRateLimited(err) {
			renderStatus(w, http.StatusTooManyRequests, insightsTmpl, data)
			return
		}
	}
	render(w, insightsTmpl, data)
}

// fillInsights puts a report (or its error) into the page's data.
func (h *Handler) fillInsights(data map[string]any, res *service.InsightsResult, err error) {
	switch {
	case err != nil:
		data["Error"] = err.Error()
	default:
		data["R"] = res
		data["Ago"] = agoText(res.At)
		var cv []certView
		for _, c := range res.Certs {
			v := certView{Cert: c}
			if !c.NotAfter.IsZero() {
				v.Valid, v.NotBefore = c.NotAfter.Local().Format("2 Jan 2006"), c.NotBefore.Local().Format("2 Jan 2006")
			}
			v.Shown = c.Names
			if len(c.Names) > 4 {
				v.Shown, v.More = c.Names[:4], c.Names[4:]
			}
			cv = append(cv, v)
		}
		data["Certs"] = cv
		var errs, warns []string
		for _, p := range res.Problems() {
			if p.State == insights.Err {
				errs = append(errs, p.Title)
			} else {
				warns = append(warns, p.Title)
			}
		}
		data["ErrList"], data["WarnList"] = strings.Join(errs, " · "), strings.Join(warns, " · ")
	}
}

const insightsPages = `
{{define "insights"}}{{template "head" .}}{{if .Public}}<header>
<a href="/insights" class="logo" aria-label="goddns Insights">goddns</a>
<nav aria-label="Main"><a href="/insights" class="on" aria-current="page">Insights</a></nav>
<span class="grow"></span>
<div class="who"><a href="/login">Sign in</a></div>
</header>{{else}}{{template "topbar" .}}{{end}}
<main>
<div class="page-head"><div>
<h1>Insights</h1>
<div class="muted">DNS and certificates of any domain, the way the rest of the internet sees them: from the root servers down, and over TLS.</div>
</div>{{if not .Public}}{{if .Restricted}}{{else}}<div class="actions"><span class="badge {{if .PublicOn}}warn{{end}}" title="[insights] public in goddns.conf">{{if .PublicOn}}public · {{.PerHour}} an hour per address, {{.TotalPerHour}} in all{{else}}signed-in only{{end}}</span></div>{{end}}{{end}}</div>
<form method="get" action="/insights" class="ins-form"><input name="d" value="{{.Q}}" placeholder="example.com" aria-label="Domain" class="mono" autocomplete="off" autofocus><button type="submit">Check</button></form>
{{if .Error}}<div class="note warn" style="margin-top:16px">{{.Error}}</div>{{end}}
{{with .R}}
<div class="muted ins-meta">{{if .Cached}}checked {{$.Ago}} (results are kept 10 minutes){{if not $.Public}} · <a href="/insights?d={{.Domain}}&amp;fresh=1">Check again</a>{{end}}{{else}}checked just now{{end}} · <span class="mono">/insights?d={{.Domain}}</span></div>

<div class="tiles" style="margin-top:16px">
<div class="tile"><span class="t-k">Errors</span><span class="t-v {{if .Errors}}err{{end}}">{{if .Errors}}✗ {{end}}{{.Errors}}</span><span class="t-s">{{if $.ErrList}}{{$.ErrList}}{{else}}none{{end}}</span></div>
<div class="tile"><span class="t-k">Warnings</span><span class="t-v {{if .Warnings}}warn{{end}}">{{if .Warnings}}▲ {{end}}{{.Warnings}}</span><span class="t-s">{{if $.WarnList}}{{$.WarnList}}{{else}}none{{end}}</span></div>
<div class="tile"><span class="t-k">Passed</span><span class="t-v ok">✓ {{.Passed}}</span><span class="t-s">of {{.Total}} checks</span></div>
{{if not $.Public}}<div class="tile"><span class="t-k">Served by</span>{{if .ServedHere}}<span class="t-v" style="font-size:18px;margin-top:6px">us (goddns)</span><span class="t-s"><a href="/zone?name={{.ServedHere}}">the zone {{.ServedHere}} →</a></span>{{else}}<span class="t-v" style="font-size:18px;margin-top:6px">elsewhere</span><span class="t-s">not a zone you have here</span>{{end}}</div>{{end}}
</div>

{{if $.Certs}}<section class="card ins-certs"><div class="ins-sec-head"><h2 class="label">Certificates</h2><span class="muted">443 on the web host · 25, 465, 587, 993 on the first MX (those that answer)</span></div>
<div class="ins-cards">{{range $.Certs}}<div class="ins-cert {{.State}}">
<div class="ins-cert-head"><b>{{.Label}} <span class="muted mono">{{.Host}}:{{.Port}}</span></b><span class="st {{.State}}">{{if eq .State "ok"}}✓ {{.DaysLeft}} days{{else if eq .State "err"}}✗{{else if eq .State "warn"}}▲{{else}}i{{end}}</span></div>
{{if .Issuer}}<div class="kv"><span>Issued by</span><span>{{.Issuer}}{{if .Trusted}} <span class="muted">(trusted)</span>{{end}}</span></div>
<div class="kv"><span>Valid</span><span>{{.NotBefore}} → {{.Valid}}</span></div>
<div class="kv"><span>Chain</span><span>{{.Chain}}{{if .TLS}} · {{.TLS}}{{end}}</span></div>
<div class="kv"><span>Covers</span><span class="ins-names">{{range .Shown}}<span class="chip-s mono">{{.}}</span> {{end}}{{if .More}}<details><summary>+{{len .More}} more</summary>{{range .More}}<span class="chip-s mono">{{.}}</span> {{end}}</details>{{end}}</span></div>{{end}}
{{if .Note}}<div class="muted" style="font-size:13px">{{.Note}}</div>{{end}}
</div>{{end}}</div></section>{{end}}

<div class="ins-groups">
{{range .Groups}}<section class="card ins-group"><div class="ins-sec-head"><h2 class="label">{{.Name}}</h2><span class="muted">{{if .Errors}}{{.Errors}} error{{if ne .Errors 1}}s{{end}}{{if .Warnings}}, {{end}}{{end}}{{if .Warnings}}{{.Warnings}} warning{{if ne .Warnings 1}}s{{end}}{{end}}{{if not (or .Errors .Warnings)}}ok{{end}}</span></div>
<ul class="checklist">{{range .Checks}}<li class="{{.State}}"><span class="ic" aria-hidden="true">{{if eq .State "ok"}}✓{{else if eq .State "err"}}✗{{else if eq .State "warn"}}▲{{else}}i{{end}}</span><span><b>{{.Title}}</b><span class="sr"> ({{.State}})</span><br><span class="muted">{{.Detail}}</span>{{if .Fix}}<br><span class="fix">Fix: <span class="mono">{{.Fix}}</span></span>{{end}}</span></li>{{end}}</ul>
</section>{{end}}
</div>
{{end}}
<p class="muted" style="font-size:12px;margin:16px 0 0">goddns {{.Version}}</p>
</main></body></html>{{end}}
`
