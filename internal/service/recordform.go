package service

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/mail"
	"regexp"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/named"
)

// Record forms: a record described field by field (what the UI's per-type
// forms and helpers send), validated per type and turned into one zone-file
// line — which then goes through the very same EditRecord / ReplaceRecord
// pipeline as a hand-typed line (diff, confirm, snapshot or backup, audit).

// RecordTypes are the types the forms offer, in menu order.
var RecordTypes = []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS", "PTR"}

// Helpers are TXT records with a known shape, built from their own fields.
var Helpers = []string{"SPF", "DKIM", "DMARC"}

// RecordForm is one record as a form sends it. F holds the type's fields:
//
//	A, AAAA     address
//	CNAME/NS    target
//	PTR         ip (sets the name; optional), target
//	MX          priority, target
//	TXT         text
//	SRV         priority, weight, port, target
//	CAA         flags, tag, value
//	SPF         mx, a (on/""), ip4, ip6, include (space/comma lists), all (-all|~all|?all)
//	DKIM        selector, keytype (rsa|ed25519), key (base64, PEM armour allowed)
//	DMARC       p, sp, rua, ruf (comma lists of addresses), pct, adkim, aspf (r|s)
type RecordForm struct {
	Type string // one of RecordTypes or Helpers
	Name string // "@", relative ("www") or absolute ("www.example.com.")
	TTL  uint32 // 0 = default (3600)
	F    map[string]string
}

func (f RecordForm) get(k string) string { return strings.TrimSpace(f.F[k]) }

// BuildRecord validates f and returns the zone-file line for zone.
func BuildRecord(zone string, f RecordForm) (string, error) {
	zone = NormZone(zone)
	typ := strings.ToUpper(strings.TrimSpace(f.Type))
	ttl := f.TTL
	if ttl == 0 {
		ttl = 3600
	}
	if ttl > 2147483647 {
		return "", invalid("TTL %d is too large", ttl)
	}
	name := strings.TrimSpace(f.Name)
	var rdata string
	var err error
	switch typ {
	case "A":
		rdata, err = ipOf(f.get("address"), false)
	case "AAAA":
		rdata, err = ipOf(f.get("address"), true)
	case "CNAME", "NS":
		rdata, err = hostOf(f.get("target"), zone, "target")
	case "PTR":
		if a := f.get("ip"); a != "" { // the name from the address
			ip := net.ParseIP(a)
			if ip == nil {
				return "", invalid("%q is not an IP address", a)
			}
			name, _ = dns.ReverseAddr(ip.String())
			if !dns.IsSubDomain(dns.Fqdn(zone), name) {
				return "", invalid("%s is not in this zone (%s): its PTR goes in another reverse zone", ip, zone)
			}
		}
		// A PTR points out of the reverse zone: the target is always a full
		// host name ("mail.example.com" means mail.example.com.).
		t := f.get("target")
		if t != "" && !strings.HasSuffix(t, ".") {
			if !strings.Contains(t, ".") {
				return "", invalid("give the full host name (e.g. mail.example.com), not %q", t)
			}
			t += "."
		}
		rdata, err = hostOf(t, zone, "host name")
	case "MX":
		var pri uint16
		if pri, err = u16(f.get("priority"), "priority"); err == nil {
			var t string
			if t, err = hostOf(f.get("target"), zone, "mail server"); err == nil {
				rdata = fmt.Sprintf("%d %s", pri, t)
			}
		}
	case "TXT":
		if f.get("text") == "" {
			return "", missing("the text is required")
		}
		rdata, err = txtStrings(f.F["text"])
	case "SRV":
		rdata, err = srvData(f, zone)
		if err == nil && !srvName(name) {
			err = invalid("an SRV name is _service._proto[.name], e.g. _sip._tcp (got %q)", name)
		}
	case "CAA":
		rdata, err = caaData(f)
	case "SPF":
		typ = "TXT"
		var v string
		if v, err = spfValue(f); err == nil {
			rdata, err = txtStrings(v)
		}
	case "DKIM":
		typ = "TXT"
		var sel, v string
		if sel, v, err = dkimValue(f); err == nil {
			name = sel + "._domainkey" + subOf(name)
			rdata, err = txtStrings(v)
		}
	case "DMARC":
		typ = "TXT"
		var v string
		if v, err = dmarcValue(f); err == nil {
			name = "_dmarc" + subOf(name)
			rdata, err = txtStrings(v)
		}
	default:
		return "", invalid("unsupported record type %q", f.Type)
	}
	if err != nil {
		return "", err
	}
	owner := QualifyName(name, zone)
	if _, ok := dns.IsDomainName(owner); !ok || strings.ContainsAny(owner, " \t") {
		return "", invalid("%q is not a valid name", name)
	}
	if !dns.IsSubDomain(dns.Fqdn(zone), owner) {
		return "", invalid("%q is not inside %s", owner, zone)
	}
	line := fmt.Sprintf("%s %d IN %s %s", owner, ttl, typ, rdata)
	if _, err := ParseRR(line, zone); err != nil {
		return "", err
	}
	return line, nil
}

// subOf turns the name typed for a DKIM/DMARC helper into the suffix after
// "_dmarc" / "sel._domainkey": the apex ("" or "@") adds nothing.
func subOf(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || name == "@" {
		return ""
	}
	return "." + name
}

func ipOf(s string, v6 bool) (string, error) {
	ip := net.ParseIP(s)
	switch {
	case s == "":
		return "", missing("the address is required")
	case ip == nil:
		return "", invalid("%q is not an IP address", s)
	case v6 && ip.To4() != nil:
		return "", invalid("%q is an IPv4 address — use an A record", s)
	case !v6 && ip.To4() == nil:
		return "", invalid("%q is an IPv6 address — use an AAAA record", s)
	}
	return ip.String(), nil
}

// hostOf qualifies a target hostname against zone ("mail" → mail.zone.);
// "@" is the apex.
func hostOf(s, zone, what string) (string, error) {
	if s == "" {
		return "", missing("the " + what + " is required")
	}
	h := QualifyName(s, zone)
	if _, ok := dns.IsDomainName(h); !ok || strings.ContainsAny(h, " \t") {
		return "", invalid("%q is not a valid %s", s, what)
	}
	return h, nil
}

func u16(s, what string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, invalid("%s must be 0-65535 (got %q)", what, s)
	}
	return uint16(n), nil
}

// txtStrings quotes a TXT value as zone-file character-strings, split into
// 255-byte pieces (a DKIM key is longer than one string may be).
func txtStrings(v string) (string, error) {
	if q := strings.TrimSpace(v); strings.HasPrefix(q, `"`) && strings.HasSuffix(q, `"`) && len(q) >= 2 {
		// already in zone-file form, the user's own quoting: line breaks
		// between the strings (a pasted DKIM key) are just separators.
		return quotedTXT(q)
	}
	v = strings.Trim(v, "\r\n") // a textarea's trailing newline
	if strings.ContainsAny(v, "\r\n") {
		return "", invalid(`the text has a line break — a TXT record is one line; for several strings quote each one: "first" "second"`)
	}
	if hasControl(v) {
		return "", invalid("the text has control characters (tab, ...) — remove them")
	}
	var parts []string
	for len(v) > 0 {
		n := min(255, len(v))
		chunk := strings.ReplaceAll(strings.ReplaceAll(v[:n], `\`, `\\`), `"`, `\"`)
		parts = append(parts, `"`+chunk+`"`)
		v = v[n:]
	}
	return strings.Join(parts, " "), nil
}

// quotedTXT checks a TXT value the user gave in zone-file form: line breaks
// and tabs between the strings become spaces, one inside a string is refused
// (it would change the text), as is any other control character.
func quotedTXT(q string) (string, error) {
	var b strings.Builder
	in, esc := false, false
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case esc:
			esc = false
		case in && c == '\\':
			esc = true
		case c == '"':
			in = !in
		case c == '\r' || c == '\n' || c == '\t':
			if in {
				return "", invalid(`the text has a line break inside a quoted string — close the quote first: "first" "second"`)
			}
			if b.Len() > 0 && b.String()[b.Len()-1] == ' ' {
				continue // CRLF, or a break after a space: one separator
			}
			c = ' '
		}
		if c < 0x20 || c == 0x7f {
			return "", invalid("the text has control characters — use \\DDD escapes inside the quotes")
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}

func hasControl(s string) bool {
	for _, c := range []byte(s) {
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func srvName(name string) bool {
	l := strings.Split(strings.TrimSuffix(name, "."), ".")
	return len(l) >= 2 && strings.HasPrefix(l[0], "_") && (l[1] == "_tcp" || l[1] == "_udp" || l[1] == "_tls" || l[1] == "_sctp")
}

func srvData(f RecordForm, zone string) (string, error) {
	pri, err := u16(f.get("priority"), "priority")
	if err != nil {
		return "", err
	}
	w, err := u16(f.get("weight"), "weight")
	if err != nil {
		return "", err
	}
	port, err := u16(f.get("port"), "port")
	if err != nil {
		return "", err
	}
	t := f.get("target")
	if t != "." { // "." = service not available here
		if t, err = hostOf(t, zone, "target"); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%d %d %d %s", pri, w, port, t), nil
}

func caaData(f RecordForm) (string, error) {
	flags := f.get("flags")
	if flags == "" {
		flags = "0"
	}
	if flags != "0" && flags != "128" {
		return "", invalid("CAA flags are 0 or 128 (critical)")
	}
	tag := strings.ToLower(f.get("tag"))
	if tag != "issue" && tag != "issuewild" && tag != "iodef" {
		return "", invalid("CAA tag is issue, issuewild or iodef")
	}
	v := f.get("value")
	for _, c := range []byte(v) {
		if c < 0x20 || c > 0x7e {
			return "", invalid("a CAA value is printable ASCII (a domain, mailto: or https:// URL)")
		}
	}
	switch {
	case tag == "iodef" && !strings.HasPrefix(v, "mailto:") && !strings.HasPrefix(v, "https://"):
		return "", invalid("a CAA iodef value is mailto:... or https://...")
	case tag != "iodef" && v != ";" && (v == "" || strings.ContainsAny(v, " \t\"")):
		return "", invalid("a CAA issue value is a CA's domain, e.g. letsencrypt.org (or ; for none)")
	}
	q := strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`) // zone-file quoting, not Go's
	return fmt.Sprintf(`%s %s "%s"`, flags, tag, q), nil
}

func list(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' })
}

func on(s string) bool { return s == "on" || s == "1" || s == "true" || s == "yes" }

// spfValue builds "v=spf1 [mx] [a] ip4:.. ip6:.. include:.. <all>".
func spfValue(f RecordForm) (string, error) {
	parts := []string{"v=spf1"}
	if on(f.get("mx")) {
		parts = append(parts, "mx")
	}
	if on(f.get("a")) {
		parts = append(parts, "a")
	}
	for _, x := range list(f.get("ip4")) {
		ip, n, err := net.ParseCIDR(x)
		if err != nil {
			ip = net.ParseIP(x)
		}
		if ip == nil || ip.To4() == nil {
			return "", invalid("ip4 %q is not an IPv4 address or network", x)
		}
		if n != nil {
			parts = append(parts, "ip4:"+n.String())
		} else {
			parts = append(parts, "ip4:"+ip.String())
		}
	}
	for _, x := range list(f.get("ip6")) {
		ip, n, err := net.ParseCIDR(x)
		if err != nil {
			ip = net.ParseIP(x)
		}
		if ip == nil || ip.To4() != nil {
			return "", invalid("ip6 %q is not an IPv6 address or network", x)
		}
		if n != nil {
			parts = append(parts, "ip6:"+n.String())
		} else {
			parts = append(parts, "ip6:"+ip.String())
		}
	}
	for _, x := range list(f.get("include")) {
		if _, ok := dns.IsDomainName(x); !ok || !strings.Contains(x, ".") {
			return "", invalid("include %q is not a domain", x)
		}
		parts = append(parts, "include:"+strings.TrimSuffix(x, "."))
	}
	redirect := false
	for _, x := range strings.Fields(f.get("other")) {
		l := strings.ToLower(x)
		if !spfTermRe.MatchString(x) || strings.HasPrefix(l, "v=") ||
			strings.HasSuffix(l, "all") && !strings.Contains(x, ":") && !strings.Contains(x, "=") {
			return "", invalid("other term %q isn't an SPF term goddns keeps (a:/mx: with a host, exists:, redirect=, ptr, exp=; \"all\" goes below)", x)
		}
		redirect = redirect || strings.HasPrefix(l, "redirect=")
		parts = append(parts, x)
	}
	if len(parts) == 1 {
		return "", missing("say who may send: mx, a, an ip4/ip6 or an include")
	}
	all := f.get("all")
	if redirect {
		// RFC 7208 §6.1: redirect= is ignored when the record has an "all";
		// a record that redirects ends without one.
		if all != "" {
			return "", invalid("redirect= is ignored when the record also has %s — leave \"everything else\" empty", all)
		}
		return strings.Join(parts, " "), nil
	}
	if all == "" {
		all = "~all"
	}
	if all != "-all" && all != "~all" && all != "?all" {
		return "", invalid("all is -all (reject), ~all (soft fail) or ?all (neutral)")
	}
	return strings.Join(append(parts, all), " "), nil
}

// spfTermRe is an SPF term the helper keeps verbatim ("other"): an optional
// qualifier, a mechanism or modifier name, and its argument (macros allowed);
// no spaces, quotes or backslashes.
var spfTermRe = regexp.MustCompile(`^[+\-~?]?[A-Za-z][A-Za-z0-9._-]*([:=/][A-Za-z0-9.%{}_:=/+\-]*)?$`)

// SPFImport fills the SPF helper's fields from a record a provider gives —
// the value or the whole TXT, quoted or not, split into strings or not — so
// it can be checked and adjusted before review. Terms the fields don't model
// (a:host, mx:host, exists:, redirect=, ptr, exp=) go to "other", verbatim.
func SPFImport(text string) (map[string]string, error) {
	v := strings.TrimSpace(text)
	if i := strings.Index(v, `"`); i >= 0 { // the whole TXT: join its strings
		var s []string
		for _, m := range quotedRe.FindAllStringSubmatch(v, -1) {
			s = append(s, m[1])
		}
		v = strings.Join(s, "")
	}
	terms := strings.Fields(v)
	if len(terms) == 0 || !strings.EqualFold(terms[0], "v=spf1") {
		return nil, invalid("that isn't an SPF record: it must start with v=spf1")
	}
	f := map[string]string{}
	// SPF evaluates its terms in order (the first match wins). The fields
	// reorder them (mx, a, ip4, ip6, include, then the rest), which is only
	// harmless when every mechanism passes. A record with -/~/? on anything
	// but "all" keeps all its terms, in order, in "other terms".
	for _, t := range terms[1:] {
		l := strings.ToLower(t)
		if strings.HasPrefix(l, "v=") {
			return nil, invalid("%q: an SPF record has one version tag", t)
		}
		if l == "all" || l == "+all" {
			return nil, invalid("%q lets anyone send as this domain — the helper doesn't write that", t)
		}
		if strings.ContainsAny(l[:1], "-~?") && l != "-all" && l != "~all" && l != "?all" {
			var other []string
			for _, t := range terms[1:] {
				switch l := strings.ToLower(t); l {
				case "-all", "~all", "?all":
					f["all"] = l
				default:
					other = append(other, t)
				}
			}
			f["other"] = strings.Join(other, " ")
			return f, nil
		}
	}
	add := func(k, x string) {
		if f[k] != "" {
			f[k] += " "
		}
		f[k] += x
	}
	for _, t := range terms[1:] {
		l := strings.ToLower(t)
		switch {
		case l == "mx" || l == "+mx":
			f["mx"] = "on"
		case l == "a" || l == "+a":
			f["a"] = "on"
		case strings.HasPrefix(l, "ip4:") || strings.HasPrefix(l, "+ip4:"):
			add("ip4", t[strings.Index(l, ":")+1:])
		case strings.HasPrefix(l, "ip6:") || strings.HasPrefix(l, "+ip6:"):
			add("ip6", t[strings.Index(l, ":")+1:])
		case strings.HasPrefix(l, "include:") || strings.HasPrefix(l, "+include:"):
			add("include", t[strings.Index(l, ":")+1:])
		case l == "-all" || l == "~all" || l == "?all":
			f["all"] = l
		case l == "all" || l == "+all":
			return nil, invalid("%q lets anyone send as this domain — the helper doesn't write that", t)
		default:
			add("other", t)
		}
	}
	return f, nil
}

var quotedRe = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

// dkimValue returns the selector and "v=DKIM1; k=..; p=<key>".
func dkimValue(f RecordForm) (string, string, error) {
	sel := strings.ToLower(f.get("selector"))
	if sel == "" {
		return "", "", missing("the selector is required (e.g. default, mail, google)")
	}
	if _, ok := dns.IsDomainName(sel + ".x"); !ok || strings.ContainsAny(sel, " \t_") {
		return "", "", invalid("selector %q is not a valid label", sel)
	}
	kt := strings.ToLower(f.get("keytype"))
	if kt == "" {
		kt = "rsa"
	}
	if kt != "rsa" && kt != "ed25519" {
		return "", "", invalid("key type is rsa or ed25519")
	}
	// Accept the key as a panel shows it: PEM armour, a "p=..." value, or a
	// whole "v=DKIM1; ...; p=..." record — keep only the base64 key.
	k := f.F["key"]
	if i := strings.Index(k, "p="); i >= 0 {
		k = k[i+2:]
		if j := strings.IndexByte(k, ';'); j >= 0 {
			k = k[:j]
		}
	}
	var b strings.Builder
	for _, line := range strings.Split(k, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "-----") {
			continue
		}
		for _, r := range line {
			if r != ' ' && r != '\t' && r != '\r' && r != '"' {
				b.WriteRune(r)
			}
		}
	}
	key := b.String()
	if key == "" {
		return "", "", missing("the public key is required")
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", "", invalid("the public key isn't valid base64: %v", err)
	}
	if kt == "rsa" && len(raw) < 128 {
		return "", "", invalid("that RSA key is too short (%d bytes) — is it the whole public key?", len(raw))
	}
	if kt == "ed25519" && len(raw) != 32 {
		return "", "", invalid("an ed25519 DKIM key is 32 bytes (got %d)", len(raw))
	}
	return sel, fmt.Sprintf("v=DKIM1; k=%s; p=%s", kt, key), nil
}

// dmarcValue builds "v=DMARC1; p=..; [sp=..;] [rua=mailto:..;] ...".
func dmarcValue(f RecordForm) (string, error) {
	pol := func(k string, required bool) (string, error) {
		v := strings.ToLower(f.get(k))
		if v == "" && !required {
			return "", nil
		}
		if v != "none" && v != "quarantine" && v != "reject" {
			return "", invalid("%s is none, quarantine or reject", k)
		}
		return v, nil
	}
	p, err := pol("p", true)
	if err != nil {
		return "", err
	}
	parts := []string{"v=DMARC1", "p=" + p}
	sp, err := pol("sp", false)
	if err != nil {
		return "", err
	}
	if sp != "" {
		parts = append(parts, "sp="+sp)
	}
	for _, k := range []string{"rua", "ruf"} {
		var addrs []string
		for _, a := range list(f.get(k)) {
			a = strings.TrimPrefix(a, "mailto:")
			if _, err := mail.ParseAddress(a); err != nil || strings.ContainsAny(a, ",;!") {
				return "", invalid("%s %q is not an email address", k, a)
			}
			addrs = append(addrs, "mailto:"+a)
		}
		if len(addrs) > 0 {
			parts = append(parts, k+"="+strings.Join(addrs, ","))
		}
	}
	if pct := f.get("pct"); pct != "" && pct != "100" {
		n, err := strconv.Atoi(pct)
		if err != nil || n < 0 || n > 100 {
			return "", invalid("pct is 0-100")
		}
		parts = append(parts, "pct="+pct)
	}
	for _, k := range []string{"adkim", "aspf"} {
		v := strings.ToLower(f.get(k))
		switch v {
		case "":
		case "r", "s":
			parts = append(parts, k+"="+v)
		default:
			return "", invalid("%s is r (relaxed) or s (strict)", k)
		}
	}
	return strings.Join(parts, "; "), nil
}

// FormWarnings are notes on the form's own values, shown on the confirm
// page: a target typed with dots but no final dot is inside the zone
// ("mx.other.net" → mx.other.net.example.com.), which is seldom meant.
func FormWarnings(zone string, f RecordForm) []string {
	switch strings.ToUpper(f.Type) {
	case "CNAME", "NS", "MX", "SRV": // a PTR target is always absolute
	default:
		return nil
	}
	t := f.get("target")
	if t == "" || t == "@" || t == "." || strings.HasSuffix(t, ".") || !strings.Contains(t, ".") {
		return nil
	}
	return []string{fmt.Sprintf("the target %q has no final dot, so it means %s — if you meant the host %s outside the zone, end it with a dot (%s.)",
		t, QualifyName(t, NormZone(zone)), t, t)}
}

// FormFromRR describes an existing record as a form (to edit it), in zone.
func FormFromRR(zone string, rr dns.RR) RecordForm {
	h := rr.Header()
	f := RecordForm{Type: dns.TypeToString[h.Rrtype], Name: relName(h.Name, zone), TTL: h.Ttl, F: map[string]string{}}
	switch r := rr.(type) {
	case *dns.A:
		f.F["address"] = r.A.String()
	case *dns.AAAA:
		f.F["address"] = r.AAAA.String()
	case *dns.CNAME:
		f.F["target"] = relName(r.Target, zone)
	case *dns.NS:
		f.F["target"] = relName(r.Ns, zone)
	case *dns.PTR:
		f.F["target"] = r.Ptr
		if ip := IPFromReverse(h.Name); ip != nil {
			f.F["ip"] = ip.String()
		}
	case *dns.MX:
		f.F["priority"], f.F["target"] = strconv.Itoa(int(r.Preference)), relName(r.Mx, zone)
	case *dns.TXT:
		f.F["text"] = txtField(r.Txt)
	case *dns.SRV:
		f.F["priority"], f.F["weight"], f.F["port"] = strconv.Itoa(int(r.Priority)), strconv.Itoa(int(r.Weight)), strconv.Itoa(int(r.Port))
		f.F["target"] = relName(r.Target, zone)
	case *dns.CAA:
		f.F["flags"], f.F["tag"], f.F["value"] = strconv.Itoa(int(r.Flag)), r.Tag, r.Value
	}
	return f
}

// txtField shows a TXT record's strings in the form so that saving it
// unchanged writes the same record: one plain string as it is, anything else
// (several strings, quotes, backslashes, \DDD bytes) in zone-file form —
// miekg keeps the strings escaped, and txtStrings passes a quoted value
// through untouched.
func txtField(txt []string) string {
	// Non-ASCII text is shown as itself (PrettyRR), not as \DDD escapes: raw
	// UTF-8 typed back in — plain or between quotes — is the same bytes.
	if len(txt) == 1 {
		p := PrettyRR(txt[0])
		if p != "" && !strings.ContainsAny(p, `\"`) && strings.TrimSpace(p) == p {
			return p
		}
	}
	q := make([]string, len(txt))
	for i, s := range txt {
		q[i] = `"` + PrettyRR(s) + `"`
	}
	return strings.Join(q, " ")
}

// relName shows a name relative to zone where it is inside it ("@" for the
// apex), absolute (with the dot) otherwise.
func relName(name, zone string) string {
	n, z := dns.Fqdn(strings.ToLower(name)), dns.Fqdn(NormZone(zone))
	switch {
	case n == z:
		return "@"
	case strings.HasSuffix(n, "."+z):
		return strings.TrimSuffix(n, "."+z)
	}
	return name
}

// FormEditable reports whether the forms can edit this record type (others
// are edited as a raw line).
func FormEditable(rr dns.RR) bool {
	switch rr.(type) {
	case *dns.A, *dns.AAAA, *dns.CNAME, *dns.NS, *dns.PTR, *dns.MX, *dns.TXT, *dns.SRV, *dns.CAA:
		return true
	}
	return false
}

// zoneRecords reads a zone's live records (AXFR), or the test seam's.
func (s *Service) zoneRecords(zone string) ([]dns.RR, error) {
	cfg := s.cfg()
	if s.ZoneRecords != nil {
		return s.ZoneRecords(cfg, zone)
	}
	inv := &named.Inventory{}
	if i, err := s.inventory(cfg); err == nil {
		inv = i
	}
	recs, _, err := named.TransferAuto(zone, server(cfg), inv.AXFRKeys(inv.ZoneByName(zone), cfg.TSIGName))
	return recs, err
}

// CheckRecord looks at a record about to be added (or to replace old)
// against the zone's live records. A CNAME sharing its name with anything
// else is refused — BIND drops such an UPDATE silently on a dynamic zone and
// checkzone rejects it on a static one; the rest are warnings shown before
// the confirm: a second SPF record at a name (receivers then fail SPF
// altogether), an SPF needing more than 10 DNS lookups, DMARC outside
// _dmarc.
func (s *Service) CheckRecord(a Actor, zone, old, line string) ([]string, error) {
	if err := s.authZone(a, zone); err != nil {
		return nil, err
	}
	rr, err := ParseRR(NormalizeRRLine(line, zone), zone)
	if err != nil {
		return nil, err
	}
	var oldRR dns.RR
	if old != "" {
		if oldRR, err = ParseRR(NormalizeRRLine(old, zone), zone); err != nil {
			return nil, err
		}
	}
	live, err := s.zoneRecords(zone)
	if err != nil {
		return nil, fmt.Errorf("read %s to check the record: %w", zone, err)
	}
	name := strings.ToLower(rr.Header().Name)
	isCNAME := rr.Header().Rrtype == dns.TypeCNAME
	var warns []string
	ttlWarned := false
	for _, x := range live {
		if !strings.EqualFold(x.Header().Name, name) || (oldRR != nil && dns.IsDuplicate(x, oldRR)) {
			continue
		}
		t := x.Header().Rrtype
		if t == dns.TypeRRSIG || t == dns.TypeNSEC || t == dns.TypeNSEC3 {
			continue
		}
		switch {
		case isCNAME && !dns.IsDuplicate(x, rr):
			return nil, invalid("%s already has a %s record — a CNAME can't share its name with any other record", name, dns.TypeToString[t])
		case !isCNAME && t == dns.TypeCNAME:
			return nil, invalid("%s is a CNAME — no other record can live at that name (edit or delete the CNAME first)", name)
		}
		if t == rr.Header().Rrtype && !isCNAME && x.Header().Ttl != rr.Header().Ttl && !ttlWarned {
			ttlWarned = true
			warns = append(warns, fmt.Sprintf("the other %s records at %s have TTL %d — records of one name and type share one TTL, so BIND won't keep %d for this one alone (a dynamic zone changes them all to it); set the same TTL on all of them",
				dns.TypeToString[t], name, x.Header().Ttl, rr.Header().Ttl))
		}
		if txt, ok := x.(*dns.TXT); ok && isSPF(rr) && isSPF(txt) {
			warns = append(warns, fmt.Sprintf("%s already has an SPF record — two of them make receivers fail SPF (permerror): change the existing one instead", name))
		}
	}
	if isSPF(rr) {
		if n := spfLookups(strings.Join(rr.(*dns.TXT).Txt, "")); n > 10 {
			warns = append(warns, fmt.Sprintf("this SPF needs %d DNS lookups; receivers stop at 10 (permerror) — use fewer includes or ip4/ip6", n))
		}
	}
	if p, ok := rr.(*dns.PTR); ok {
		warns = append(warns, s.ptrWarnings(a, p)...)
	}
	if w := s.shadowWarning(zone, rr); w != "" {
		warns = append(warns, w)
	}
	if txt, ok := rr.(*dns.TXT); ok && strings.HasPrefix(strings.Join(txt.Txt, ""), "v=DMARC1") && !strings.HasPrefix(name, "_dmarc.") {
		warns = append(warns, "a DMARC record only counts at _dmarc.<domain> — this one is at "+name)
	}
	return warns, nil
}

func isSPF(rr dns.RR) bool {
	t, ok := rr.(*dns.TXT)
	return ok && strings.HasPrefix(strings.ToLower(strings.Join(t.Txt, "")), "v=spf1")
}

// spfLookups counts the mechanisms that cost a DNS lookup (RFC 7208 §4.6.4),
// in this record only (includes add their own, unknown here).
func spfLookups(v string) int {
	n := 0
	for _, term := range strings.Fields(strings.ToLower(v)) {
		term = strings.TrimLeft(term, "+-~?")
		if strings.HasPrefix(term, "redirect=") {
			n++
			continue
		}
		mech := term
		if i := strings.IndexAny(term, ":/"); i >= 0 {
			mech = term[:i]
		}
		switch mech {
		case "include", "a", "mx", "exists", "ptr":
			n++
		}
	}
	return n
}
