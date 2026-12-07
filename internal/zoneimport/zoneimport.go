// Package zoneimport reads a zone file someone brings from elsewhere (a
// cPanel / BIND zone file, or dig AXFR output) and says what of it goddns
// would import: the records, which ones goddns replaces (SOA, apex NS),
// and which look like leftovers of the hosting it comes from (cPanel panel
// names, records pointing at the old server). It writes nothing: the
// service turns the kept records into one guarded write.
package zoneimport

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// Limits of one import.
const (
	MaxBytes   = 512 << 10 // 512 KB of zone file (one zoned batch request is capped at 1 MB)
	MaxRecords = 2000
)

// Flags on a record.
const (
	FlagReplaced = "replaced" // SOA or apex NS: goddns sets its own, never imported
	FlagPanel    = "panel"    // a cPanel-only name: nothing to reach once the account is gone
	FlagOld      = "old"      // points at (or names) the old server
	FlagDNSSEC   = "dnssec"   // a signature or key: BIND signs, never imported
	FlagOther    = "other"    // belongs to another zone served here: never imported into this one
)

// Record is one record of the file and what the import would do with it.
type Record struct {
	ID   int    // its position in the file (the form's checkbox value)
	RR   dns.RR `json:"-"`
	Text string // the record as one zone-file line
	Name string // relative to the zone ("@" for the apex)
	Type string
	Data string // the record's data, without name, TTL, class and type
	Keep bool   // ticked by default
	Flag string // one of the Flag* constants, or ""
	Note string
}

// Importable: a record the import can write (not SOA, apex NS or DNSSEC).
func (r Record) Importable() bool {
	return r.Flag != FlagReplaced && r.Flag != FlagDNSSEC && r.Flag != FlagOther
}

// File is a parsed zone file.
type File struct {
	Zone    string // the zone, lower case, no trailing dot
	Records []Record
	OldIPs  []string // the old server's addresses (what the panel names point at)
}

// Counts of the file, for the summary.
func (f *File) Counts() (total, kept, flagged, replaced int) {
	for _, r := range f.Records {
		total++
		switch {
		case !r.Importable():
			replaced++
		case r.Keep:
			kept++
		}
		if r.Flag == FlagPanel || r.Flag == FlagOld {
			flagged++
		}
	}
	return
}

// panelLabels are the names cPanel adds to every account's zone.
var panelLabels = map[string]bool{"cpanel": true, "whm": true, "webmail": true, "webdisk": true,
	"cpcalendars": true, "cpcontacts": true, "autoconfig": true, "autodiscover": true}

// panelTXT are cPanel's own TXT names (AutoSSL's domain-control checks).
var panelTXT = []string{"_cpanel-dcv-test-record"}

// Parse reads data as the zone file of zone. A name outside zone, $INCLUDE,
// a parse error or more than the limits refuse the whole file; CNAME clashes
// among the ticked records are ProblemsFor's.
func Parse(zone string, data []byte) (*File, error) {
	zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if zone == "" {
		return nil, fmt.Errorf("a zone name is required")
	}
	if _, ok := dns.IsDomainName(zone); !ok {
		return nil, fmt.Errorf("%q is not a zone name", zone)
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("the file is %d KB: at most %d KB", len(data)/1024, MaxBytes/1024)
	}
	if strings.TrimSpace(string(data)) == "" {
		return nil, fmt.Errorf("the zone file is empty")
	}
	origin := dns.Fqdn(zone)
	zp := dns.NewZoneParser(strings.NewReader(string(data)), origin, "")
	zp.SetDefaultTTL(3600)
	zp.SetIncludeAllowed(false)
	f := &File{Zone: zone}
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if len(f.Records) >= MaxRecords {
			return nil, fmt.Errorf("more than %d records: import it in parts, or ask for it to be loaded by hand", MaxRecords)
		}
		h := rr.Header()
		h.Name = strings.ToLower(h.Name)
		if h.Class != dns.ClassINET {
			return nil, fmt.Errorf("line %q: only class IN", rr.String())
		}
		if !dns.IsSubDomain(origin, h.Name) {
			return nil, fmt.Errorf("%s is not in %s: is this %s's file?", strings.TrimSuffix(h.Name, "."), zone, zone)
		}
		f.Records = append(f.Records, Record{ID: len(f.Records) + 1, RR: rr})
	}
	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("not a zone file: %v", err)
	}
	if len(f.Records) == 0 {
		return nil, fmt.Errorf("no records in the file")
	}
	f.classify()
	return f, nil
}

// classify fills each record's text, flag, note and default Keep.
func (f *File) classify() {
	origin := dns.Fqdn(f.Zone)
	rel := func(name string) string {
		if strings.EqualFold(name, origin) {
			return "@"
		}
		return strings.TrimSuffix(strings.TrimSuffix(name, origin), ".")
	}
	// The old server: what the panel names point at.
	old := map[string]bool{}
	addrOf := map[string][]string{} // name → its A/AAAA in the file
	for _, r := range f.Records {
		var ip string
		switch v := r.RR.(type) {
		case *dns.A:
			ip = v.A.String()
		case *dns.AAAA:
			ip = v.AAAA.String()
		default:
			continue
		}
		addrOf[r.RR.Header().Name] = append(addrOf[r.RR.Header().Name], ip)
		if l := firstLabel(rel(r.RR.Header().Name)); panelLabels[l] && strings.Count(rel(r.RR.Header().Name), ".") == 0 && l != "autoconfig" && l != "autodiscover" {
			old[ip] = true
		}
	}
	for ip := range old {
		f.OldIPs = append(f.OldIPs, ip)
	}
	sort.Strings(f.OldIPs)
	pointsOld := func(name string) bool {
		for _, ip := range addrOf[strings.ToLower(dns.Fqdn(name))] {
			if old[ip] {
				return true
			}
		}
		return false
	}
	for i := range f.Records {
		r := &f.Records[i]
		h := r.RR.Header()
		r.Text = r.RR.String()
		r.Name = rel(h.Name)
		r.Type = dns.TypeToString[h.Rrtype]
		r.Data = strings.TrimSpace(strings.TrimPrefix(r.Text, h.String()))
		r.Keep = true
		apex := h.Name == origin
		switch {
		case h.Rrtype == dns.TypeSOA:
			r.Flag, r.Keep, r.Note = FlagReplaced, false, "goddns writes its own SOA (its primary, contact and serial)"
		case h.Rrtype == dns.TypeNS && apex:
			r.Flag, r.Keep, r.Note = FlagReplaced, false, "goddns sets the zone's nameservers"
		case dnssecType[h.Rrtype]:
			r.Flag, r.Keep, r.Note = FlagDNSSEC, false, "DNSSEC data is BIND's to make"
		case isPanelName(r.Name, h.Rrtype) && (h.Rrtype == dns.TypeTXT || pointsAt(r.RR, old, pointsOld)):
			r.Flag, r.Keep, r.Note = FlagPanel, false, "a cPanel name: nothing to reach once the account is gone"
		case pointsAt(r.RR, old, pointsOld):
			r.Flag, r.Note = FlagOld, oldNote(r.RR)
		case h.Rrtype == dns.TypeTXT && len(old) > 0 && spfNames(r.RR, old):
			r.Flag, r.Note = FlagOld, "the SPF names the old server: edit it once mail moves"
		case h.Rrtype == dns.TypeTXT && len(old) > 0 && strings.HasSuffix(r.Name, "._domainkey") && strings.HasPrefix(r.Name, "default."):
			r.Flag, r.Note = FlagOld, "cPanel's DKIM key: it signs only mail sent from the old server"
		}
	}
}

func oldNote(rr dns.RR) string {
	switch rr.Header().Rrtype {
	case dns.TypeMX:
		return "mail goes to the old server: change the MX when mail moves"
	case dns.TypeCNAME:
		return "an alias of a name on the old server"
	}
	return "the old server: change it once the new host is ready, or untick"
}

var dnssecType = map[uint16]bool{dns.TypeRRSIG: true, dns.TypeNSEC: true, dns.TypeNSEC3: true, dns.TypeNSEC3PARAM: true,
	dns.TypeDNSKEY: true, dns.TypeCDS: true, dns.TypeCDNSKEY: true}

func firstLabel(rel string) string {
	if i := strings.IndexByte(rel, '.'); i >= 0 {
		return rel[:i]
	}
	return rel
}

// isPanelName: a cPanel name at the first level (cpanel.example.com), or
// one of its TXT names.
func isPanelName(rel string, t uint16) bool {
	if t == dns.TypeTXT {
		for _, p := range panelTXT {
			if rel == p {
				return true
			}
		}
		return false
	}
	return !strings.Contains(rel, ".") && panelLabels[rel]
}

// pointsAt: an A/AAAA to an old address, or an MX/CNAME to a name in the
// file that has one.
func pointsAt(rr dns.RR, old map[string]bool, pointsOld func(string) bool) bool {
	switch v := rr.(type) {
	case *dns.A:
		return old[v.A.String()]
	case *dns.AAAA:
		return old[v.AAAA.String()]
	case *dns.MX:
		return pointsOld(v.Mx)
	case *dns.CNAME:
		return pointsOld(v.Target)
	}
	return false
}

// spfNames: an SPF record with ip4:/ip6: of an old address.
func spfNames(rr dns.RR, old map[string]bool) bool {
	t, ok := rr.(*dns.TXT)
	if !ok {
		return false
	}
	s := strings.Join(t.Txt, "")
	if !strings.HasPrefix(strings.ToLower(s), "v=spf1") {
		return false
	}
	for _, f := range strings.Fields(s) {
		f = strings.TrimLeft(strings.ToLower(f), "+-~?")
		for _, p := range []string{"ip4:", "ip6:"} {
			if strings.HasPrefix(f, p) {
				a := strings.TrimPrefix(f, p)
				if i := strings.IndexByte(a, '/'); i >= 0 {
					a = a[:i]
				}
				if ip := net.ParseIP(a); ip != nil && old[ip.String()] {
					return true
				}
			}
		}
	}
	return false
}

// ProblemsFor is what keeps the ticked records (keep) from being imported:
// a CNAME at the apex, or a CNAME next to other data at one name (RFC 1034
// §3.6.2) — BIND refuses either. Unticking a record clears its clash.
func (f *File) ProblemsFor(keep map[int]bool) []string {
	origin := dns.Fqdn(f.Zone)
	cname := map[string]bool{}
	other := map[string]bool{origin: true} // the apex always has SOA and NS
	for _, r := range f.Records {
		if !r.Importable() || !keep[r.ID] {
			continue
		}
		n := r.RR.Header().Name
		switch r.RR.Header().Rrtype {
		case dns.TypeCNAME:
			if cname[n] {
				other[n] = true // two CNAMEs at one name
			}
			cname[n] = true
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
		default:
			other[n] = true
		}
	}
	var out []string
	for n := range cname {
		switch {
		case n == origin:
			out = append(out, "a CNAME at the zone's apex ("+strings.TrimSuffix(n, ".")+"): the apex needs SOA and NS, so it can't be an alias — use A/AAAA")
		case other[n]:
			out = append(out, strings.TrimSuffix(n, ".")+" has a CNAME and other records: a CNAME must be the only record at its name")
		}
	}
	sort.Strings(out)
	return out
}

// MarkOther flags the records owner says belong to another zone (a more
// specific one served here): never imported into this zone.
func (f *File) MarkOther(owner func(name string) string) {
	for i := range f.Records {
		r := &f.Records[i]
		if !r.Importable() {
			continue
		}
		if z := owner(r.RR.Header().Name); z != "" && z != f.Zone {
			r.Flag, r.Keep, r.Note = FlagOther, false, "belongs to the zone "+z+", served here too: import it there"
		}
	}
}

// Selected is the importable records whose IDs are in keep.
func (f *File) Selected(keep map[int]bool) []dns.RR {
	var out []dns.RR
	for _, r := range f.Records {
		if r.Importable() && keep[r.ID] {
			out = append(out, r.RR)
		}
	}
	return out
}

// Defaults is the IDs ticked by default.
func (f *File) Defaults() map[int]bool {
	m := map[int]bool{}
	for _, r := range f.Records {
		if r.Importable() && r.Keep {
			m[r.ID] = true
		}
	}
	return m
}
