package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/chrismfz/goddns/internal/service"
)

// Record forms: one page per record type (and the SPF / DKIM / DMARC
// helpers), no JavaScript. A form builds one zone-file line
// (service.BuildRecord), is checked against the live zone
// (service.CheckRecord: CNAME conflicts refused, SPF/DMARC warnings), and
// then goes through the usual confirm page — the diff, then apply — via
// EditRecord (add) or ReplaceRecord (edit: one change, never delete-then-add).

// recordFields are the form fields each type shows, in order.
var recordFields = map[string][]formField{
	"A":     {{"address", "IPv4 address", "203.0.113.9", ""}},
	"AAAA":  {{"address", "IPv6 address", "2001:db8::1", ""}},
	"CNAME": {{"target", "points to (host name)", "www  or  host.other.net.", "a name relative to the zone, or a full name ending in a dot"}},
	"NS":    {{"target", "name server", "ns1.example.net.", ""}},
	"PTR": {{"ip", "IP address", "192.0.2.9  or  2001:db8::9", "sets the record's name for you (the name above is then ignored); leave empty to give the name yourself"},
		{"target", "host name", "mail.example.com", "the full host name the address belongs to"}},
	"MX":  {{"priority", "priority", "10", "lower is tried first"}, {"target", "mail server", "mail  or  mx.provider.net.", ""}},
	"TXT": {{"text", "text", "any text", "long values are split into 255-byte strings for you"}},
	"SRV": {{"priority", "priority", "10", ""}, {"weight", "weight", "5", ""}, {"port", "port", "5060", ""},
		{"target", "target host", "sip", "the name of this record is _service._proto, e.g. _sip._tcp"}},
	"CAA": {{"flags", "flags", "0", "0, or 128 = critical"}, {"tag", "tag", "issue", "issue, issuewild or iodef"},
		{"value", "value", "letsencrypt.org", "a CA's domain (issue/issuewild), or mailto:/https:// (iodef)"}},
	"SPF": {{"import", "import an existing SPF", "v=spf1 include:_spf.example.net ip4:192.0.2.0/24 ~all", "paste what your provider gives (the value or the whole TXT, quoted or not) and press review: the fields below are filled from it to check first"},
		{"mx", "the domain's MX servers may send", "on", "checkbox"}, {"a", "the domain's A/AAAA may send", "on", "checkbox"},
		{"ip4", "IPv4 senders", "192.0.2.0/24 198.51.100.7", "addresses or networks, space or comma separated"},
		{"ip6", "IPv6 senders", "2001:db8::/32", ""},
		{"include", "include (providers)", "_spf.google.com spf.protection.outlook.com", "each include costs DNS lookups — receivers stop at 10"},
		{"other", "other terms", "a:relay.example.com redirect=_spf.example.com", "optional; kept as written: a:/mx: with a host, exists:, redirect=, ptr, exp="},
		{"all", "everything else", "~all", "-all (reject), ~all (soft fail), ?all (neutral)"}},
	"DKIM": {{"selector", "selector", "default", "the name your mail server / provider signs with"},
		{"keytype", "key type", "rsa", "rsa or ed25519"},
		{"key", "public key", "MIIBIjANBgkqh...", "paste it as the panel shows it: PEM, a p=... value or the whole record"}},
	"DMARC": {{"p", "policy", "quarantine", "none (monitor), quarantine or reject"}, {"sp", "subdomain policy", "", "optional; defaults to the policy"},
		{"rua", "aggregate reports to", "dmarc@example.com", "optional; comma separated addresses"},
		{"ruf", "failure reports to", "", "optional"}, {"pct", "percent", "100", "optional"},
		{"adkim", "DKIM alignment", "r", "r (relaxed) or s (strict); optional"}, {"aspf", "SPF alignment", "r", "optional"}},
}

type formField struct{ Key, Label, Placeholder, Help string }

type formFieldView struct {
	formField
	Value    string
	Checkbox bool
}

// helperIntro explains each helper and where its record goes.
var helperIntro = map[string]string{
	"SPF":   "Which servers may send mail for this name. One SPF record per name — edit the existing one rather than adding a second.",
	"DKIM":  "The public key receivers check your mail's signatures with. It goes at <selector>._domainkey.<name>.",
	"DMARC": "What receivers do with mail that fails SPF/DKIM, and where they report it. It goes at _dmarc.<name>.",
}

// handleRecordForm: GET shows a form (new, or ?rr= to edit a record); POST
// builds the record, checks it and shows the confirm page.
func (h *Handler) handleRecordForm(w http.ResponseWriter, r *http.Request, a service.Actor) {
	zone := strings.TrimSpace(r.FormValue("zone"))
	if r.Method == http.MethodGet {
		if err := h.svc.CanEditZone(a, zone); err != nil { // the form is for a zone the user may edit
			h.renderZoneErr(w, zone, err)
			return
		}
		f := service.RecordForm{Type: strings.ToUpper(r.FormValue("type")), Name: "@", TTL: 3600, F: map[string]string{}}
		old := strings.TrimSpace(r.FormValue("rr"))
		if old != "" { // edit: start from the record
			rr, err := service.ParseRR(service.NormalizeRRLine(old, zone), zone)
			if err != nil {
				h.renderZoneErr(w, zone, err)
				return
			}
			f = service.FormFromRR(zone, rr)
		}
		if _, ok := recordFields[f.Type]; !ok {
			http.Error(w, "unknown record type", http.StatusBadRequest)
			return
		}
		h.renderRecordForm(w, a, zone, f, old, "")
		return
	}
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	f := service.RecordForm{Type: strings.ToUpper(r.FormValue("type")), Name: r.FormValue("name"), F: map[string]string{}}
	for _, fld := range recordFields[f.Type] {
		f.F[fld.Key] = r.FormValue("f_" + fld.Key)
	}
	old := strings.TrimSpace(r.FormValue("old"))
	// SPF import: fill the fields from a pasted record and show the form
	// again to check — nothing is built or written from the paste itself.
	if f.Type == "SPF" && strings.TrimSpace(f.F["import"]) != "" {
		if t, err := strconv.ParseUint(strings.TrimSpace(r.FormValue("ttl")), 10, 32); err == nil {
			f.TTL = uint32(t)
		}
		fields, err := service.SPFImport(f.F["import"])
		if err != nil {
			h.renderRecordForm(w, a, zone, f, old, err.Error())
			return
		}
		f.F = fields
		h.renderRecordFormNote(w, a, zone, f, old, "", "Filled from the pasted record — check the fields, then review.")
		return
	}
	h.submitRecordForm(w, r, a, zone, f, old)
}

// submitRecordForm builds and checks a form's record and shows the confirm
// page (or the form again, with the error and the values kept).
func (h *Handler) submitRecordForm(w http.ResponseWriter, r *http.Request, a service.Actor, zone string, f service.RecordForm, old string) {
	if t := strings.TrimSpace(r.FormValue("ttl")); t != "" {
		ttl, err := strconv.ParseUint(t, 10, 32)
		if err != nil {
			h.renderRecordForm(w, a, zone, f, old, "the TTL is a number of seconds (got "+strconv.Quote(t)+")")
			return
		}
		f.TTL = uint32(ttl)
	}
	line, err := service.BuildRecord(zone, f)
	var warns []string
	if err == nil {
		warns, err = h.svc.CheckRecord(a, zone, old, line)
		warns = append(service.FormWarnings(zone, f), warns...)
	}
	var res *service.RecordResult
	if err == nil {
		if old != "" {
			res, err = h.svc.ReplaceRecord(a, zone, old, line, false)
		} else {
			res, err = h.svc.EditRecord(a, zone, service.ActionAdd, line, false)
		}
	}
	if err != nil {
		if service.IsForbidden(err) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if service.IsInvalid(err) || service.IsMissing(err) {
			h.renderRecordForm(w, a, zone, f, old, err.Error()) // back to the form, values kept
			return
		}
		h.renderZoneErr(w, zone, err)
		return
	}
	action := service.ActionAdd
	if old != "" {
		action = service.ActionReplace
	}
	// The same page again, values kept, with the preview beside the form:
	// the change, its warnings, the checks it passed, and Apply.
	h.renderRecordPage(w, a, zone, f, old, "", "", &recordPreview{
		Action: action, RR: line, Added: res.Added, Removed: res.Removed, Warnings: warns,
		Static: res.Static, Lookups: service.SPFLookupsOf(line, zone),
	})
}

// recordPreview is what the record page shows beside the form after Review.
type recordPreview struct {
	Action, RR     string
	Added, Removed []string
	Warnings       []string
	Static         bool // a static zone: named-checkzone already passed in the preview
	Lookups        int  // an SPF record's DNS lookups (the meter), -1 otherwise
}

// LookupPct is the meter's fill, capped at 100.
func (p *recordPreview) LookupPct() int { return min(100, p.Lookups*10) }

// handlePTR is the PTR helper: an address and a host name, wherever the
// address's reverse zone is — the service finds the zone, the rest is the
// PTR form's own path (checks, confirm, apply).
func (h *Handler) handlePTR(w http.ResponseWriter, r *http.Request, a service.Actor) {
	view := func(code int, ip, host, ttl, msg string) {
		renderStatus(w, code, ptrTmpl, map[string]any{
			"Version": h.version, "User": a.User, "Active": "zones", "Restricted": a.Role != service.RoleAdmin,
			"CSRF": h.csrfFor(a.User), "IP": ip, "Host": host, "TTL": ttl, "Error": msg,
		})
	}
	if r.Method == http.MethodGet {
		view(0, r.FormValue("ip"), "", "3600", "")
		return
	}
	if r.Method != http.MethodPost || !h.csrfOK(a.User, r.FormValue("csrf")) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	ip, host := strings.TrimSpace(r.FormValue("ip")), strings.TrimSpace(r.FormValue("host"))
	zone, err := h.svc.PTRZone(a, ip)
	if err != nil {
		if service.IsInvalid(err) || service.IsMissing(err) {
			view(http.StatusBadRequest, ip, host, r.FormValue("ttl"), err.Error())
			return
		}
		h.renderZoneErr(w, zone, err)
		return
	}
	f := service.RecordForm{Type: "PTR", Name: "@", F: map[string]string{"ip": ip, "target": host}}
	h.submitRecordForm(w, r, a, zone, f, "")
}

func (h *Handler) renderRecordForm(w http.ResponseWriter, a service.Actor, zone string, f service.RecordForm, old, errMsg string) {
	h.renderRecordPage(w, a, zone, f, old, errMsg, "", nil)
}

func (h *Handler) renderRecordFormNote(w http.ResponseWriter, a service.Actor, zone string, f service.RecordForm, old, errMsg, note string) {
	h.renderRecordPage(w, a, zone, f, old, errMsg, note, nil)
}

// typeTab is one of the record page's type links.
type typeTab struct {
	Type, Href string
	On         bool
}

// renderRecordPage is the record form, its type tabs, and — after Review —
// the preview panel (pv) with Apply.
func (h *Handler) renderRecordPage(w http.ResponseWriter, a service.Actor, zone string, f service.RecordForm, old, errMsg, note string, pv *recordPreview) {
	tabs := func(types []string) []typeTab {
		out := make([]typeTab, len(types))
		for i, t := range types {
			out[i] = typeTab{Type: t, On: t == f.Type,
				Href: "/zone/record/form?" + url.Values{"zone": {zone}, "type": {t}}.Encode()}
		}
		return out
	}
	// SPF "everything else": ~all for a new record, none for one that ends
	// in redirect= (an all would make receivers ignore the redirect).
	allChoice := f.F["all"]
	if allChoice == "" && !strings.Contains(strings.ToLower(f.F["other"]), "redirect=") {
		allChoice = "~all"
	}
	var fields []formFieldView
	for _, fld := range recordFields[f.Type] {
		fields = append(fields, formFieldView{formField: fld, Value: f.F[fld.Key], Checkbox: fld.Help == "checkbox"})
	}
	code := 0
	if errMsg != "" {
		code = http.StatusBadRequest
	}
	renderStatus(w, code, recordFormTmpl, map[string]any{
		"Version": h.version, "User": a.User, "Active": "zones", "Restricted": a.Role != service.RoleAdmin,
		"CSRF": h.csrfFor(a.User), "Zone": zone, "Type": f.Type, "Name": f.Name, "TTL": f.TTL,
		"Fields": fields, "Old": old, "Error": errMsg, "Note": note, "Intro": helperIntro[f.Type],
		"Tabs": tabs(service.RecordTypes), "HelperTabs": tabs(service.Helpers), "Preview": pv, "AllChoice": allChoice,
		"Helper": helperIntro[f.Type] != "", "Back": "/zone?name=" + url.QueryEscape(zone),
	})
}

const recordPages = `
{{define "ptr"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><a href="/zones">&larr; zones</a><span class="here">PTR by address</span></div>
<main>
{{if .Error}}<div class="card" style="border-color:#5a2230;color:#ff8aa6">{{.Error}}</div>{{end}}
<div class="card muted" style="font-size:.84rem">The reverse record of an address (what its IP resolves back to). Give the address and the host name: the record goes in the reverse zone served here that holds the address{{if .Restricted}}, if it is one of yours{{end}}. You see the change before it is made.</div>
<form method="post" action="/ptr" class="card">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<div><label for="p-ip">IP address</label> <input id="p-ip" name="ip" value="{{.IP}}" placeholder="192.0.2.9  or  2001:db8::9" size="40"></div>
<div style="margin-top:.5rem"><label for="p-host">host name</label> <input id="p-host" name="host" value="{{.Host}}" placeholder="mail.example.com" size="40"></div>
<div style="margin-top:.5rem"><label for="p-ttl">TTL</label> <input id="p-ttl" name="ttl" value="{{.TTL}}" size="8"> <span class="muted" style="font-size:.75rem">seconds</span></div>
<div style="margin-top:.9rem"><button type="submit">review</button> <a href="/zones" style="margin-left:.6rem">cancel</a></div>
</form>
</main></body></html>{{end}}

{{define "recordform"}}{{template "head" .}}{{template "topbar" .}}
<div class="subnav"><a href="/zones">&larr; Zones</a><a href="{{.Back}}">{{.Zone}}</a><span class="here">{{if .Old}}Edit{{else}}Add{{end}} {{.Type}}{{if .Helper}} (TXT){{end}}</span></div>
<main>
<div class="page-head"><div>
<h1>{{if .Old}}Edit a record in{{else}}Add a record to{{end}} <span class="mono" style="font-weight:500">{{.Zone}}</span></h1>
{{if .Old}}<div class="muted" style="font-size:13px">Replacing <code>{{pretty .Old}}</code> — in one step, never delete-then-add.</div>{{end}}
</div></div>

{{if not .Old}}<nav class="chips type-tabs" aria-label="Record type">
{{range .Tabs}}<a href="{{.Href}}" {{if .On}}class="on" aria-current="page"{{end}}>{{.Type}}</a>{{end}}
<span class="tab-sep" aria-hidden="true"></span><span class="label" style="align-self:center">Mail</span>
{{range .HelperTabs}}<a href="{{.Href}}" {{if .On}}class="on" aria-current="page"{{end}}>{{.Type}}</a>{{end}}
</nav>{{end}}

<div class="layout" style="margin-top:16px">
<form method="post" action="/zone/record/form" class="card main-col" style="margin:0">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="zone" value="{{.Zone}}">
<input type="hidden" name="type" value="{{.Type}}"><input type="hidden" name="old" value="{{.Old}}">
{{if .Error}}<div class="note err" role="alert">{{.Error}}</div>{{end}}
{{if .Note}}<div class="note">{{.Note}}</div>{{end}}
{{if .Intro}}<p class="muted" style="margin:0">{{.Intro}}</p>{{end}}
<div class="row">
<div style="flex:2 1 220px"><label for="rf-name">Name</label><input id="rf-name" name="name" value="{{.Name}}" placeholder="@" class="mono" style="width:100%"></div>
<div style="flex:1 1 100px"><label for="rf-ttl">TTL <span class="muted">(seconds)</span></label><input id="rf-ttl" name="ttl" value="{{.TTL}}" inputmode="numeric" style="width:100%"></div>
</div>
<div class="muted" style="font-size:12px;margin-top:-6px">@ = {{.Zone}} itself; a short name is inside the zone{{if .Helper}} (the record goes at the helper's own name under it){{end}}</div>
{{range .Fields}}
{{if .Checkbox}}<div class="check"><input type="checkbox" id="rf-{{.Key}}" name="f_{{.Key}}" value="on" {{if eq .Value "on"}}checked{{end}}> <label for="rf-{{.Key}}">{{.Label}}</label></div>
{{else if and (eq $.Type "SPF") (eq .Key "all")}}<fieldset class="choices"><legend>Everything else</legend>
<label class="choice"><input type="radio" name="f_all" value="-all" {{if eq $.AllChoice "-all"}}checked{{end}}><span><b>Reject</b><span class="muted">-all · strict</span></span></label>
<label class="choice"><input type="radio" name="f_all" value="~all" {{if eq $.AllChoice "~all"}}checked{{end}}><span><b>Mark as suspicious</b><span class="muted">~all · a good start</span></span></label>
<label class="choice"><input type="radio" name="f_all" value="?all" {{if eq $.AllChoice "?all"}}checked{{end}}><span><b>No opinion</b><span class="muted">?all · neutral</span></span></label>
<label class="choice"><input type="radio" name="f_all" value="" {{if eq $.AllChoice ""}}checked{{end}}><span><b>None</b><span class="muted">the record ends in redirect=</span></span></label>
</fieldset>
{{else}}<div>
<label for="rf-{{.Key}}">{{.Label}}</label>
{{if eq .Key "key" "text" "import"}}<textarea id="rf-{{.Key}}" name="f_{{.Key}}" rows="{{if eq .Key "import"}}2{{else}}4{{end}}" style="width:100%" placeholder="{{.Placeholder}}">{{.Value}}</textarea>{{else}}<input id="rf-{{.Key}}" name="f_{{.Key}}" value="{{.Value}}" placeholder="{{.Placeholder}}" style="width:100%">{{end}}
{{if .Help}}<div class="muted" style="font-size:12px;margin-top:4px">{{.Help}}</div>{{end}}
</div>{{end}}
{{end}}
<div class="row"><button type="submit">{{if .Preview}}Review again{{else}}Review{{end}}</button><a class="btn ghost" href="{{.Back}}">Cancel</a></div>
</form>

<aside class="card side-col preview" aria-label="What will change" style="margin:0">
<h3>What will change</h3>
{{with .Preview}}
<pre>{{range .Removed}}<span class="err">− {{pretty .}}</span>
{{end}}{{range .Added}}<span class="ok">+ {{pretty .}}</span>
{{end}}{{if and (not .Removed) (not .Added)}}<span class="muted">(nothing would change)</span>{{end}}</pre>
{{range .Warnings}}<div class="note warn">▲ {{.}}</div>{{end}}
<ul class="checks">
<li><span class="ok">✓</span> A valid {{$.Type}} record{{if $.Helper}} (TXT){{end}}</li>
{{if .Static}}<li><span class="ok">✓</span> The zone passes the server's check (named-checkzone)</li>{{else}}<li><span class="muted">·</span> BIND checks it as it applies the update</li>{{end}}
{{if ge .Lookups 0}}<li><span class="{{if gt .Lookups 10}}err{{else}}ok{{end}}">{{if gt .Lookups 10}}✗{{else}}✓{{end}}</span> DNS lookups: {{.Lookups}} of 10
<span class="meter" role="img" aria-label="{{.Lookups}} of 10 lookups"><span style="width:{{.LookupPct}}%"></span></span></li>{{end}}
</ul>
<form method="post" action="/zone/record" class="row">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="zone" value="{{$.Zone}}">
<input type="hidden" name="action" value="{{.Action}}"><input type="hidden" name="rr" value="{{.RR}}">
{{if $.Old}}<input type="hidden" name="old" value="{{$.Old}}">{{end}}
<input type="hidden" name="confirm" value="1">
<button type="submit">Apply change</button><a class="btn ghost" href="{{$.Back}}">Cancel</a>
</form>
<p class="muted" style="margin:0;font-size:12px">Apply writes what is shown above — changed the form since? Review again first. {{if .Static}}A backup of the zone file is kept{{else}}The zone is snapshotted first{{end}}; you can undo it from History.</p>
{{else}}
<p class="muted" style="margin:0">Fill in the record and press <b>Review</b>: the change, its checks and the Apply button show here. Nothing is written before Apply.</p>
{{end}}
</aside>
</div>
</main></body></html>{{end}}
`
