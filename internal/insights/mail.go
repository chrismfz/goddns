package insights

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// txt is name's TXT records, each joined into one string.
func (c *Checker) txt(ctx context.Context, name string) []string {
	rrs, _, _ := c.lookup(ctx, name, dns.TypeTXT)
	var out []string
	for _, rr := range rrs {
		out = append(out, strings.Join(rr.(*dns.TXT).Txt, ""))
	}
	return out
}

// dkimSelectors are the selectors common mail services use; DKIM keys can't
// be listed, only guessed.
var dkimSelectors = []string{"default", "selector1", "selector2", "google", "k1", "k2", "mail", "dkim", "s1", "s2", "mx", "smtp", "zoho", "zmail"}

// mailChecks: MX, the MX hosts' addresses and PTRs, SPF, DMARC, DKIM. It
// returns the preferred MX host for the certificate checks ("" if none).
// parent is the zone that delegates domain: for a sub-zone (its parent is
// itself a domain, not a TLD), receivers fall back to the parent's DMARC.
func (c *Checker) mailChecks(ctx context.Context, domain, parent string) ([]Check, string) {
	var out []Check
	add := func(s State, title, detail, fix string) {
		out = append(out, Check{Group: GMail, State: s, Title: title, Detail: detail, Fix: fix})
	}
	rrs, _, err := c.lookup(ctx, domain, dns.TypeMX)
	if err != nil {
		add(Warn, "MX", "the resolver gave no answer: "+err.Error(), "")
		return out, ""
	}
	var mx []*dns.MX
	for _, rr := range rrs {
		mx = append(mx, rr.(*dns.MX))
	}
	sort.Slice(mx, func(i, j int) bool { return mx[i].Preference < mx[j].Preference })
	hasMail := len(mx) > 0
	first := ""
	switch {
	case len(mx) == 0:
		add(Info, "MX", "none: mail for @"+domain+" goes to its A record, if anywhere", "")
	case len(mx) == 1 && mx[0].Mx == ".":
		add(Info, "MX", "null MX (RFC 7505): "+domain+" receives no mail", "")
		hasMail = false
	default:
		var lines, noAddr, isCNAME, noPTR []string
		for _, m := range mx {
			host := strings.TrimSuffix(strings.ToLower(m.Mx), ".")
			if first == "" {
				first = host
			}
			if net.ParseIP(host) != nil {
				add(Err, "MX is a name", host+" is an address: MX must name a host", "point the MX at a hostname with an A record")
				continue
			}
			if cn, _, _ := c.lookup(ctx, host, dns.TypeCNAME); len(cn) > 0 {
				isCNAME = append(isCNAME, host)
			}
			ips := c.addrs4(ctx, host)
			if len(ips) == 0 {
				noAddr = append(noAddr, host)
			}
			for _, ip := range ips {
				ptr := c.ptr(ctx, ip)
				if ptr == "" {
					noPTR = append(noPTR, ip)
				}
				lines = append(lines, fmt.Sprintf("%d %s → %s%s", m.Preference, host, ip, map[bool]string{true: "", false: " (PTR " + ptr + ")"}[ptr == ""]))
			}
			if len(ips) == 0 {
				lines = append(lines, fmt.Sprintf("%d %s → (no address)", m.Preference, host))
			}
		}
		add(Info, "MX", strings.Join(lines, " · "), "")
		if len(noAddr) > 0 {
			add(Err, "MX hosts resolve", strings.Join(noAddr, ", ")+" has no address: mail to it can't be delivered", "")
		}
		if len(isCNAME) > 0 {
			add(Err, "MX names a CNAME", strings.Join(isCNAME, ", ")+" is a CNAME (RFC 2181 forbids it; some servers refuse)", "point the MX at the real hostname")
		}
		if len(noPTR) > 0 {
			add(Warn, "PTR of the mail server", strings.Join(noPTR, ", ")+" has no reverse name: many receivers reject or mark mail from it", "ask whoever owns the address for a PTR")
		} else if len(lines) > 0 && len(noAddr) == 0 {
			add(OK, "PTR of the mail server", "every MX address has a reverse name", "")
		}
		if len(mx) == 1 {
			add(Info, "One MX", "if it's down for long, senders retry for days and then bounce", "")
		}
	}

	// SPF
	var spf []string
	for _, t := range c.txt(ctx, domain) {
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			spf = append(spf, t)
		}
	}
	switch {
	case len(spf) == 0 && hasMail:
		add(Warn, "SPF", "none: anyone can send as @"+domain+" and receivers can't tell", "e.g. "+domain+". TXT \"v=spf1 mx -all\"")
	case len(spf) == 0:
		add(Info, "SPF", "none (and no mail): a \"v=spf1 -all\" says this domain sends none", "")
	case len(spf) > 1:
		add(Err, "SPF", fmt.Sprintf("%d SPF records: receivers fail SPF altogether", len(spf)), "merge them into one")
	default:
		budget := spfFetchMax
		n, nested := c.spfLookups(ctx, spf[0], map[string]bool{domain: true}, 0, &budget)
		all := spfAll(spf[0])
		detail := fmt.Sprintf("%s · %d of 10 DNS lookups", spf[0], n)
		if n > 10 {
			detail = spf[0] + " · more than 10 DNS lookups"
		}
		if nested {
			detail += " (includes counted)"
		}
		switch {
		case n > 10:
			add(Err, "SPF", detail+": over the limit, receivers fail it", "flatten includes, or drop the ones not sending")
		case all == "+all":
			add(Err, "SPF", detail+": +all lets the whole internet send as @"+domain, "end with -all or ~all")
		case all == "" && !strings.Contains(strings.ToLower(spf[0]), "redirect="):
			add(Warn, "SPF", detail+": no \"all\" at the end, so mail from elsewhere is neutral", "end with -all or ~all")
		case n >= 9:
			add(Warn, "SPF", detail+": one more include and receivers fail it", "")
		default:
			add(OK, "SPF", detail, "")
		}
	}

	// DMARC
	var dmarc string
	for _, t := range c.txt(ctx, "_dmarc."+domain) {
		if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
			dmarc = t
		}
	}
	inherited := ""
	if p := strings.TrimSuffix(parent, "."); dmarc == "" && strings.Count(p, ".") >= 1 {
		for _, t := range c.txt(ctx, "_dmarc."+p) {
			if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
				inherited = p
			}
		}
	}
	switch {
	case inherited != "":
		add(Info, "DMARC", "none of its own: receivers use "+inherited+"'s policy", "")
	case dmarc == "" && hasMail:
		add(Warn, "DMARC", "none: receivers can't tell forged @"+domain+" mail from real, and you get no reports", "_dmarc."+domain+". TXT \"v=DMARC1; p=none; rua=mailto:…\" to start")
	case dmarc == "":
		add(Info, "DMARC", "none", "")
	default:
		p := tag(dmarc, "p")
		switch p {
		case "reject", "quarantine":
			add(OK, "DMARC", dmarc, "")
		case "none":
			add(Info, "DMARC", dmarc+" · p=none only reports; nothing is refused yet", "")
		default:
			add(Warn, "DMARC", dmarc+" · no valid p= policy", "add p=none, quarantine or reject")
		}
	}

	// DKIM: common selectors only
	if hasMail || len(spf) > 0 {
		var found []string
		for _, sel := range dkimSelectors {
			for _, t := range c.txt(ctx, sel+"._domainkey."+domain) {
				lt := strings.ToLower(t)
				if strings.Contains(lt, "p=") && (strings.HasPrefix(lt, "v=dkim1") || strings.Contains(lt, "k=")) {
					found = append(found, sel)
					break
				}
			}
		}
		if len(found) > 0 {
			add(OK, "DKIM", "key found for selector "+strings.Join(found, ", "), "")
		} else {
			add(Info, "DKIM", "no key under the common selectors ("+strings.Join(dkimSelectors[:6], ", ")+", …); yours may use another", "")
		}
	}
	return out, first
}

// ptr is ip's reverse name, if it has one ("" otherwise).
func (c *Checker) ptr(ctx context.Context, ip string) string {
	rev, err := dns.ReverseAddr(ip)
	if err != nil {
		return ""
	}
	rrs, _, _ := c.lookup(ctx, rev, dns.TypePTR)
	for _, rr := range rrs {
		return strings.TrimSuffix(rr.(*dns.PTR).Ptr, ".")
	}
	return ""
}

// spfFetchMax caps the SPF records one check fetches: enough for any record
// within the limit of 10 lookups, and a crafted include tree can't turn one
// check into thousands of queries. Past it the count is "more than 10" anyway.
const spfFetchMax = 25

// spfLookups counts the DNS lookups an SPF record costs a receiver, following
// include: and redirect= (RFC 7208 §4.6.4 caps them at 10), fetching at most
// *budget records in all.
func (c *Checker) spfLookups(ctx context.Context, rec string, seen map[string]bool, depth int, budget *int) (int, bool) {
	n, nested := 0, false
	for _, term := range strings.Fields(strings.ToLower(rec))[1:] {
		term = strings.TrimLeft(term, "+-~?")
		var target string
		switch {
		case strings.HasPrefix(term, "include:"):
			n++
			target = strings.TrimPrefix(term, "include:")
		case strings.HasPrefix(term, "redirect="):
			n++
			target = strings.TrimPrefix(term, "redirect=")
		case term == "a" || strings.HasPrefix(term, "a:") || strings.HasPrefix(term, "a/"),
			term == "mx" || strings.HasPrefix(term, "mx:") || strings.HasPrefix(term, "mx/"),
			strings.HasPrefix(term, "exists:"), term == "ptr" || strings.HasPrefix(term, "ptr:"):
			n++
		}
		if target == "" || seen[target] || depth >= 10 || strings.Contains(target, "%{") || n > 10 {
			continue
		}
		if *budget <= 0 {
			n += 11 // more records than any record within the limit needs: over it
			continue
		}
		*budget--
		seen[target] = true
		for _, t := range c.txt(ctx, target) {
			if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
				m, _ := c.spfLookups(ctx, t, seen, depth+1, budget)
				n += m
				nested = true
				break
			}
		}
	}
	return n, nested
}

// spfAll is the record's all mechanism with its qualifier ("-all", "+all"…),
// "" when there is none.
func spfAll(rec string) string {
	for _, term := range strings.Fields(strings.ToLower(rec)) {
		switch term {
		case "all", "+all":
			return "+all"
		case "-all", "~all", "?all":
			return term
		}
	}
	return ""
}

// tag is a DMARC tag's value.
func tag(v, name string) string {
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.ToLower(strings.TrimSpace(val))
		}
	}
	return ""
}

func (c *Checker) caaCheck(ctx context.Context, domain string) Check {
	rrs, _, err := c.lookup(ctx, domain, dns.TypeCAA)
	ch := Check{Group: GSec, Title: "CAA"}
	if err != nil {
		ch.State, ch.Detail = Info, "the resolver gave no answer"
		return ch
	}
	if len(rrs) == 0 {
		ch.State, ch.Detail, ch.Fix = Info, "none: any certificate authority may issue for "+domain, "optional, e.g. "+domain+". CAA 0 issue \"letsencrypt.org\""
		return ch
	}
	var parts []string
	for _, rr := range rrs {
		a := rr.(*dns.CAA)
		parts = append(parts, fmt.Sprintf("%s \"%s\"", a.Tag, a.Value))
	}
	ch.State, ch.Detail = OK, "only these may issue: "+strings.Join(parts, " · ")
	return ch
}

func (c *Checker) webChecks(ctx context.Context, domain string) []Check {
	var out []Check
	apex := c.addrs4(ctx, domain)
	if len(apex) > 0 {
		out = append(out, Check{Group: GWeb, State: Info, Title: domain, Detail: "A " + strings.Join(apex, ", ")})
	}
	www := "www." + domain
	if cn, _, _ := c.lookup(ctx, www, dns.TypeCNAME); len(cn) > 0 {
		t := strings.TrimSuffix(cn[0].(*dns.CNAME).Target, ".")
		ips := c.addrs4(ctx, www)
		d := "CNAME " + t
		if len(ips) > 0 {
			d += " → " + strings.Join(ips, ", ")
			out = append(out, Check{Group: GWeb, State: OK, Title: www, Detail: d})
		} else {
			out = append(out, Check{Group: GWeb, State: Warn, Title: www, Detail: d + ", which doesn't resolve"})
		}
	} else if ips := c.addrs4(ctx, www); len(ips) > 0 {
		out = append(out, Check{Group: GWeb, State: OK, Title: www, Detail: "A " + strings.Join(ips, ", ")})
	} else if len(apex) > 0 {
		out = append(out, Check{Group: GWeb, State: Info, Title: www, Detail: "doesn't exist: people who type www." + domain + " get nothing"})
	}
	if len(out) == 0 {
		out = append(out, Check{Group: GWeb, State: Info, Title: "Web", Detail: "no address for " + domain + " or www." + domain})
	}
	return out
}
