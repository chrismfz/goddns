package service

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// MailSetup is what a zone says about its mail, for the zone page's panel:
// whether the domain itself has MX and SPF (and how many DNS lookups the SPF
// costs), which DKIM selectors are published, and the DMARC policy.
type MailSetup struct {
	MX          int
	SPF         bool
	SPFLookups  int
	SPFCount    int      // >1 = receivers fail SPF altogether
	DKIM        []string // selectors with a v=DKIM1 key
	DMARC       bool
	DMARCPolicy string // p=…
}

// ZoneMailSetup reads zone's mail records (the apex and _dmarc/_domainkey
// under it) from rrs.
func ZoneMailSetup(zone string, rrs []dns.RR) MailSetup {
	apex := dns.CanonicalName(zone)
	var m MailSetup
	for _, rr := range rrs {
		name := dns.CanonicalName(rr.Header().Name)
		switch r := rr.(type) {
		case *dns.MX:
			if name == apex {
				m.MX++
			}
		case *dns.TXT:
			v := strings.Join(r.Txt, "")
			lv := strings.ToLower(v)
			switch {
			case name == apex && strings.HasPrefix(lv, "v=spf1"):
				m.SPF = true
				m.SPFCount++
				m.SPFLookups = spfLookups(v)
			case name == "_dmarc."+apex && strings.HasPrefix(lv, "v=dmarc1"):
				m.DMARC = true
				m.DMARCPolicy = dmarcTag(v, "p")
			case strings.HasSuffix(name, "._domainkey."+apex) && strings.Contains(lv, "p="):
				m.DKIM = append(m.DKIM, strings.TrimSuffix(name, "._domainkey."+apex))
			}
		}
	}
	return m
}

func dmarcTag(v, tag string) string {
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

// RecordNote is a short label for a record the zone page explains:
// "SPF · 2/10 lookups", "DKIM", "DMARC · p=none". Empty for the rest.
func RecordNote(rr dns.RR) string {
	t, ok := rr.(*dns.TXT)
	if !ok {
		return ""
	}
	v := strings.Join(t.Txt, "")
	lv := strings.ToLower(v)
	switch {
	case strings.HasPrefix(lv, "v=spf1"):
		return fmt.Sprintf("SPF · %d/10 lookups", spfLookups(v))
	case strings.HasPrefix(lv, "v=dkim1") || strings.Contains(strings.ToLower(t.Hdr.Name), "._domainkey."):
		return "DKIM"
	case strings.HasPrefix(lv, "v=dmarc1"):
		if p := dmarcTag(v, "p"); p != "" {
			return "DMARC · p=" + p
		}
		return "DMARC"
	}
	return ""
}

// TypeGroup sorts a record type into the zone page's filters: "addr"
// (A, AAAA, CNAME), "mail" (MX and the SPF/DKIM/DMARC TXT), "txt" (other
// TXT), "managed" (SOA, the apex NS, DNSSEC — BIND's or the server's own),
// "other" (the rest).
func TypeGroup(zone string, rr dns.RR) string {
	h := rr.Header()
	switch h.Rrtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME:
		return "addr"
	case dns.TypeMX:
		return "mail"
	case dns.TypeTXT:
		if RecordNote(rr) != "" {
			return "mail"
		}
		return "txt"
	case dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeDNSKEY, dns.TypeCDS, dns.TypeCDNSKEY:
		return "managed"
	case dns.TypeNS:
		if dns.CanonicalName(h.Name) == dns.CanonicalName(zone) {
			return "managed"
		}
	}
	return "other"
}

// HumanTTL writes a TTL the way people read it: 300 → "5 min", 3600 → "1 h".
func HumanTTL(s uint32) string {
	switch {
	case s == 0:
		return "0 s"
	case s%86400 == 0:
		return fmt.Sprintf("%d d", s/86400)
	case s%3600 == 0:
		return fmt.Sprintf("%d h", s/3600)
	case s%60 == 0:
		return fmt.Sprintf("%d min", s/60)
	}
	return fmt.Sprintf("%d s", s)
}

// SPFLookupsOf is how many DNS lookups the SPF record in line costs, or -1
// when line is not an SPF record (the record page's lookup meter).
func SPFLookupsOf(line, zone string) int {
	rr, err := ParseRR(NormalizeRRLine(line, zone), zone)
	if err != nil || !isSPF(rr) {
		return -1
	}
	return spfLookups(strings.Join(rr.(*dns.TXT).Txt, ""))
}
