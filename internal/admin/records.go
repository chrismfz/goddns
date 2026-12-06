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
	render(w, recordConfirmTmpl, map[string]any{
		"Version": h.version, "CSRF": h.csrfFor(a.User), "Zone": zone, "Action": action,
		"RR": line, "Old": old, "Added": res.Added, "Removed": res.Removed, "Warnings": warns,
	})
}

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
	h.renderRecordFormNote(w, a, zone, f, old, errMsg, "")
}

func (h *Handler) renderRecordFormNote(w http.ResponseWriter, a service.Actor, zone string, f service.RecordForm, old, errMsg, note string) {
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
<div class="subnav"><a href="{{.Back}}">&larr; {{.Zone}}</a><span class="here">{{if .Old}}edit{{else}}add{{end}} {{.Type}}{{if .Helper}} (TXT){{end}}</span></div>
<main>
{{if .Error}}<div class="card" style="border-color:#5a2230;color:#ff8aa6">{{.Error}}</div>{{end}}
{{if .Note}}<div class="card" style="border-color:#22543a;font-size:.84rem">{{.Note}}</div>{{end}}
{{if .Intro}}<div class="card muted" style="font-size:.84rem">{{.Intro}}</div>{{end}}
{{if .Old}}<div class="card" style="font-size:.84rem">editing <code>{{pretty .Old}}</code> — the change replaces it in one step (the confirm page shows the diff).</div>{{end}}
<form method="post" action="/zone/record/form" class="card">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="zone" value="{{.Zone}}">
<input type="hidden" name="type" value="{{.Type}}"><input type="hidden" name="old" value="{{.Old}}">
<div><label for="rf-name">name</label> <input id="rf-name" name="name" value="{{.Name}}" placeholder="@" size="30"> <span class="muted" style="font-size:.75rem">@ = {{.Zone}} itself; a short name is inside the zone{{if .Helper}} (the record goes at the helper's own name under it){{end}}</span></div>
<div style="margin-top:.5rem"><label for="rf-ttl">TTL</label> <input id="rf-ttl" name="ttl" value="{{.TTL}}" size="8"> <span class="muted" style="font-size:.75rem">seconds</span></div>
{{range .Fields}}<div style="margin-top:.5rem">
{{if .Checkbox}}<input type="checkbox" id="rf-{{.Key}}" name="f_{{.Key}}" value="on" {{if eq .Value "on"}}checked{{end}}> <label for="rf-{{.Key}}">{{.Label}}</label>
{{else}}<label for="rf-{{.Key}}">{{.Label}}</label> {{if eq .Key "key" "text" "import"}}<textarea id="rf-{{.Key}}" name="f_{{.Key}}" rows="4" style="width:100%" placeholder="{{.Placeholder}}">{{.Value}}</textarea>{{else}}<input id="rf-{{.Key}}" name="f_{{.Key}}" value="{{.Value}}" placeholder="{{.Placeholder}}" size="40">{{end}}
{{if .Help}}<div class="muted" style="font-size:.72rem">{{.Help}}</div>{{end}}{{end}}
</div>{{end}}
<div style="margin-top:.9rem"><button type="submit">review</button> <a href="{{.Back}}" style="margin-left:.6rem">cancel</a></div>
</form>
</main></body></html>{{end}}
`
